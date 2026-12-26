use super::common::{
    build_ws_opts, check_allowed_query_params, clean_server_host, collect_query_pairs_lower,
    decode_base64_flexible, fragment_name, insert_bool, insert_mapping, insert_str, insert_u64,
    parse_port, strip_scheme_prefix, unsupported_kind,
};
use serde_norway::Mapping;

fn json_field_string(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<String> {
    match obj.get(key)? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub(crate) fn parse_vmess(line: &str) -> Result<Mapping, String> {
    let rest =
        strip_scheme_prefix(line, "vmess").ok_or_else(|| "vmess scheme required".to_string())?;
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (encoded, outer_query) = match before_frag.split_once('?') {
        Some((e, q)) => (e, Some(q)),
        None => (before_frag, None),
    };
    if let Some(q) = outer_query {
        let outer_params = collect_query_pairs_lower(url::form_urlencoded::parse(q.as_bytes()))?;
        check_allowed_query_params(&outer_params, "vmess", &[])?;
    }
    let bytes = decode_base64_flexible(encoded)
        .ok_or_else(|| "vmess payload is not valid base64".to_string())?;
    let text = String::from_utf8(bytes)
        .map_err(|_| "vmess JSON payload is not valid UTF-8".to_string())?;
    let json: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| "vmess payload is not valid JSON".to_string())?;
    let obj = json
        .as_object()
        .ok_or_else(|| "vmess payload JSON must be an object".to_string())?;

    const VMESS_JSON_FIELDS: &[&str] = &[
        "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni",
    ];
    for key in obj.keys() {
        if !VMESS_JSON_FIELDS.contains(&key.as_str()) {
            return Err(unsupported_kind("vmess", "field", key));
        }
    }

    let server = clean_server_host(
        &json_field_string(obj, "add").ok_or("vmess link is missing 'add' (server)")?,
    )?;
    let port_raw = json_field_string(obj, "port").ok_or("vmess link is missing 'port'")?;
    let port = parse_port(&port_raw)?;
    let uuid = json_field_string(obj, "id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or("vmess link is missing 'id' (uuid)")?;

    let alter_id = match json_field_string(obj, "aid") {
        None => 0,
        Some(raw) if raw.trim().is_empty() => 0,
        Some(raw) => raw
            .trim()
            .parse::<u64>()
            .map_err(|_| "vmess 'aid' must be an integer or integer string".to_string())?,
    };

    let cipher = json_field_string(obj, "scy")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_string());

    let tls = match obj.get("tls") {
        None => false,
        Some(serde_json::Value::String(s)) => match s.trim() {
            "" | "none" => false,
            "tls" => true,
            other => return Err(unsupported_kind("vmess", "tls mode", other)),
        },
        Some(_) => return Err("vmess 'tls' field must be a string".to_string()),
    };

    let net = json_field_string(obj, "net")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".to_string());
    let header_type = json_field_string(obj, "type").unwrap_or_default();
    let ht = header_type.trim();
    if !ht.is_empty() && ht != "none" {
        return Err(unsupported_kind("vmess", "header type", ht));
    }
    let vmess_path = json_field_string(obj, "path").unwrap_or_default();
    let vmess_host = json_field_string(obj, "host").unwrap_or_default();
    let mut extra_network: Option<(&str, Mapping)> = None;
    match net.as_str() {
        "tcp" => {
            if !vmess_path.trim().is_empty() {
                return Err(unsupported_kind("vmess tcp", "field", "path"));
            }
            if !vmess_host.trim().is_empty() {
                return Err(unsupported_kind("vmess tcp", "field", "host"));
            }
        }
        "ws" => {
            let ws = build_ws_opts(Some(&vmess_path), Some(&vmess_host));
            extra_network = Some(("ws-opts", ws));
        }
        "grpc" => {
            if !vmess_host.trim().is_empty() {
                return Err(unsupported_kind("vmess grpc", "field", "host"));
            }
            let mut grpc = Mapping::new();
            if !vmess_path.trim().is_empty() {
                insert_str(&mut grpc, "grpc-service-name", vmess_path.trim());
            }
            extra_network = Some(("grpc-opts", grpc));
        }
        other => return Err(unsupported_kind("vmess", "transport", other)),
    }

    let fallback = format!("{server}:{port}");
    let fallback_name = json_field_string(obj, "ps")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback.clone());

    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(frag, &fallback_name));
    insert_str(&mut map, "type", "vmess");
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));
    insert_str(&mut map, "uuid", uuid);
    insert_u64(&mut map, "alterId", alter_id);
    insert_str(&mut map, "cipher", cipher);
    insert_str(&mut map, "network", net);
    insert_bool(&mut map, "tls", tls);
    if let Some(sni) = json_field_string(obj, "sni")
        && !sni.trim().is_empty()
    {
        insert_str(&mut map, "servername", sni.trim());
    }
    if let Some((key, opts)) = extra_network {
        insert_mapping(&mut map, key, opts);
    }
    Ok(map)
}
