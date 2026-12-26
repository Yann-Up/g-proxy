use super::common::{
    apply_skip_cert_verify, build_ws_opts, check_allowed_query_params, clean_server_host,
    fragment_name, has_nonempty_param, insert_bool, insert_mapping, insert_str, insert_u64,
    query_pairs_lower, raw_authority_userinfo, resolved_sni_param, unsupported_kind,
};
use percent_encoding::percent_decode_str;
use serde_norway::{Mapping, Value};
use url::Url;

pub(crate) fn parse_vless(line: &str) -> Result<Mapping, String> {
    let url = Url::parse(line).map_err(|_| "invalid vless share URL".to_string())?;
    if !url.scheme().eq_ignore_ascii_case("vless") {
        return Err("invalid vless share URL scheme".to_string());
    }
    let raw_user = raw_authority_userinfo(line).unwrap_or(url.username());
    let uuid = percent_decode_str(raw_user)
        .decode_utf8()
        .map_err(|_| "vless uuid is not valid UTF-8".to_string())?
        .trim()
        .to_string();
    if uuid.is_empty() {
        return Err("vless share link is missing a uuid".to_string());
    }
    let server = clean_server_host(url.host_str().ok_or("vless link missing host")?)?;
    let port = url.port().unwrap_or(443);
    if port == 0 {
        return Err("vless port must not be 0".to_string());
    }
    const VLESS_QUERY_KEYS: &[&str] = &[
        "type",
        "security",
        "encryption",
        "pbk",
        "sid",
        "sni",
        "peer",
        "fp",
        "flow",
        "path",
        "host",
        "servicename",
        "allowinsecure",
        "insecure",
        "alpn",
        "headertype",
    ];
    let params = query_pairs_lower(&url)?;
    check_allowed_query_params(&params, "vless", VLESS_QUERY_KEYS)?;

    if let Some(enc) = params.get("encryption").map(|s| s.trim())
        && !enc.is_empty()
        && !enc.eq_ignore_ascii_case("none")
    {
        return Err("unsupported vless encryption (only 'none' is supported)".to_string());
    }

    let network = params
        .get("type")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".to_string());
    if let Some(ht) = params.get("headertype").map(String::as_str)
        && !ht.trim().is_empty()
        && ht.trim() != "none"
    {
        return Err(unsupported_kind("vless", "header type", ht));
    }
    let mut network_opts: Option<(&str, Mapping)> = None;
    match network.as_str() {
        "tcp" => {
            for key in ["path", "host", "servicename"] {
                if has_nonempty_param(&params, key) {
                    return Err(unsupported_kind("vless tcp", "parameter", key));
                }
            }
        }
        "ws" => {
            if has_nonempty_param(&params, "servicename") {
                return Err(unsupported_kind("vless ws", "parameter", "servicename"));
            }
            let ws = build_ws_opts(
                params.get("path").map(String::as_str),
                params.get("host").map(String::as_str),
            );
            network_opts = Some(("ws-opts", ws));
        }
        "grpc" => {
            if has_nonempty_param(&params, "host") {
                return Err(unsupported_kind("vless grpc", "parameter", "host"));
            }
            if has_nonempty_param(&params, "servicename")
                && has_nonempty_param(&params, "path")
                && params.get("servicename").map(|s| s.trim())
                    != params.get("path").map(|s| s.trim())
            {
                return Err("conflicting serviceName and path on vless grpc".to_string());
            }
            let mut grpc = Mapping::new();
            let service = params
                .get("servicename")
                .or_else(|| params.get("path"))
                .map(|s| s.trim())
                .unwrap_or("");
            if !service.is_empty() {
                insert_str(&mut grpc, "grpc-service-name", service);
            }
            network_opts = Some(("grpc-opts", grpc));
        }
        other => return Err(unsupported_kind("vless", "transport", other)),
    }

    let security = params
        .get("security")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".to_string());
    let mut reality_opts: Option<Mapping> = None;
    let tls = match security.as_str() {
        "none" => false,
        "tls" => true,
        "reality" => {
            let pbk = params
                .get("pbk")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or("reality vless link is missing 'pbk' public key")?;
            let mut ro = Mapping::new();
            insert_str(&mut ro, "public-key", pbk);
            if let Some(sid) = params
                .get("sid")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut ro, "short-id", sid);
            }
            reality_opts = Some(ro);
            true
        }
        other => return Err(unsupported_kind("vless", "security mode", other)),
    };
    if security != "reality" {
        for key in ["pbk", "sid"] {
            if has_nonempty_param(&params, key) {
                return Err(unsupported_kind("vless non-reality", "parameter", key));
            }
        }
    }
    let sni = resolved_sni_param(&params)?;

    let fallback = format!("{server}:{port}");
    let frag = url.fragment().map(str::to_string);
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(frag.as_deref(), &fallback));
    insert_str(&mut map, "type", "vless");
    insert_str(&mut map, "uuid", uuid);
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));
    insert_str(&mut map, "network", network);
    insert_bool(&mut map, "udp", true);
    insert_bool(&mut map, "tls", tls);
    apply_skip_cert_verify(&params, &mut map)?;
    if let Some(ro) = reality_opts {
        insert_mapping(&mut map, "reality-opts", ro);
    }
    if let Some(sni) = sni {
        insert_str(&mut map, "servername", sni);
    }
    if let Some(alpn) = params
        .get("alpn")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let entries: Vec<Value> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Value::String(s.to_string()))
            .collect();
        if entries.is_empty() {
            return Err("vless 'alpn' parameter has no entries".to_string());
        }
        map.insert(Value::String("alpn".into()), Value::Sequence(entries));
    }
    if let Some(fp) = params.get("fp").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        insert_str(&mut map, "client-fingerprint", fp);
    }
    if let Some(flow) = params
        .get("flow")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        insert_str(&mut map, "flow", flow);
    }
    if let Some((key, opts)) = network_opts {
        insert_mapping(&mut map, key, opts);
    }
    Ok(map)
}
