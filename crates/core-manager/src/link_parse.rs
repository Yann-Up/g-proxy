use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;
use percent_encoding::percent_decode_str;
use serde_norway::{Mapping, Value};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedEntry {
    pub line: usize,
    pub scheme: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ShareLinkBatch {
    pub proxies: Vec<Value>,
    pub skipped: Vec<SkippedEntry>,
}

impl ShareLinkBatch {
    pub fn imported_count(&self) -> usize {
        self.proxies.len()
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    pub fn into_normalized_value(self) -> Value {
        share_links_to_config(self.proxies)
    }
}

pub fn share_links_to_config(proxies: Vec<Value>) -> Value {
    let mut group_targets: Vec<Value> = proxies
        .iter()
        .filter_map(|p| p.get("name").cloned())
        .collect();
    group_targets.push(Value::String("DIRECT".to_string()));

    let mut group = Mapping::new();
    group.insert(Value::String("name".into()), Value::String("Proxy".into()));
    group.insert(Value::String("type".into()), Value::String("select".into()));
    group.insert(
        Value::String("proxies".into()),
        Value::Sequence(group_targets),
    );

    let mut root = Mapping::new();
    root.insert(Value::String("proxies".into()), Value::Sequence(proxies));
    root.insert(
        Value::String("proxy-groups".into()),
        Value::Sequence(vec![Value::Mapping(group)]),
    );
    root.insert(
        Value::String("rules".into()),
        Value::Sequence(vec![Value::String("MATCH,Proxy".into())]),
    );
    Value::Mapping(root)
}

pub fn is_share_link_line(line: &str) -> bool {
    let trimmed = line.trim();
    let Some((scheme, _)) = trimmed.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

pub fn extract_scheme(line: &str) -> Option<String> {
    if !is_share_link_line(line) {
        return None;
    }
    line.trim()
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
}

pub fn parse_share_links(text: &str) -> ShareLinkBatch {
    let mut proxies = Vec::new();
    let mut skipped = Vec::new();
    let mut used_names = HashSet::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let scheme = extract_scheme(line);
        match parse_single_link(line) {
            Ok(mut mapping) => {
                let raw_name = mapping
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("proxy")
                    .to_string();
                let unique = dedup_name(&raw_name, &mut used_names);
                mapping.insert(Value::String("name".into()), Value::String(unique));
                proxies.push(Value::Mapping(mapping));
            }
            Err(reason) => skipped.push(SkippedEntry {
                line: line_no,
                scheme,
                reason,
            }),
        }
    }

    ShareLinkBatch { proxies, skipped }
}

fn dedup_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    for suffix in 2u32.. {
        let candidate = format!("{base} {suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!()
}

fn parse_single_link(line: &str) -> Result<Mapping, String> {
    if !is_share_link_line(line) {
        return Err("line is not a scheme:// share link".to_string());
    }
    match extract_scheme(line).as_deref() {
        Some("ss") => parse_ss(line),
        Some("trojan") => parse_trojan(line),
        Some("vmess") => parse_vmess(line),
        Some("vless") => parse_vless(line),
        Some(other) => Err(format!("unsupported share-link scheme '{other}'")),
        None => Err("line is not a scheme:// share link".to_string()),
    }
}

pub(crate) fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || cleaned.len() % 4 == 1 {
        return None;
    }
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .ok()
}

fn fragment_name(raw_fragment: Option<&str>, fallback: &str) -> String {
    raw_fragment
        .map(|f| percent_decode_str(f).decode_utf8_lossy().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn safe_token(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 32
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        Some(trimmed)
    } else {
        None
    }
}

fn unsupported_kind(kind: &str, category: &str, value: &str) -> String {
    match safe_token(value) {
        Some(token) => format!("unsupported {kind} {category} '{token}'"),
        None => format!("unsupported {kind} {category} value"),
    }
}

fn insert_str(map: &mut Mapping, key: &str, value: impl Into<String>) {
    map.insert(Value::String(key.into()), Value::String(value.into()));
}

fn insert_u64(map: &mut Mapping, key: &str, value: u64) {
    map.insert(Value::String(key.into()), Value::Number(value.into()));
}

fn insert_bool(map: &mut Mapping, key: &str, value: bool) {
    map.insert(Value::String(key.into()), Value::Bool(value));
}

fn insert_mapping(map: &mut Mapping, key: &str, value: Mapping) {
    map.insert(Value::String(key.into()), Value::Mapping(value));
}

fn clean_server_host(raw: &str) -> Result<String, String> {
    let host = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
        .trim();
    if host.is_empty()
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
        || host.contains('@')
    {
        return Err("share link has an invalid server host".to_string());
    }
    Ok(host.to_string())
}

fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16), String> {
    let hp = raw.split('/').next().unwrap_or(raw).trim();
    if hp.starts_with('[') {
        let close = hp
            .find(']')
            .ok_or_else(|| "unterminated IPv6 bracket in server address".to_string())?;
        let host = clean_server_host(&hp[..=close])?;
        let rest = hp[close + 1..].trim();
        let port = if rest.is_empty() {
            default_port
        } else if let Some(port_str) = rest.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err("unexpected characters after IPv6 host".to_string());
        };
        return Ok((host, port));
    }
    match hp.matches(':').count() {
        0 => Ok((clean_server_host(hp)?, default_port)),
        1 => {
            let (host, port_str) = hp.split_once(':').unwrap();
            Ok((clean_server_host(host)?, parse_port(port_str)?))
        }
        _ => Err("IPv6 server addresses must use brackets".to_string()),
    }
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let port = raw
        .trim()
        .parse::<u16>()
        .map_err(|_| "share link port is not a valid u16".to_string())?;
    if port == 0 {
        return Err("share link port must not be 0".to_string());
    }
    Ok(port)
}

fn query_pairs_lower(url: &Url) -> BTreeMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect()
}

fn split_after_authority_query(s: &str) -> (&str, Option<&str>) {
    let start = s.rfind('@').map(|at| at + 1).unwrap_or(0);
    match s[start..].find('?') {
        Some(rel) => {
            let pos = start + rel;
            (&s[..pos], Some(&s[pos + 1..]))
        }
        None => (s, None),
    }
}

fn parse_ss(line: &str) -> Result<Mapping, String> {
    let rest = &line[5..];
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (main_part, query) = split_after_authority_query(before_frag);
    check_ss_plugin(query)?;

    let (method, password, server, port) = if let Some(at) = main_part.rfind('@') {
        let userinfo_part = &main_part[..at];
        let server_part = &main_part[at + 1..];
        let (method, password) = parse_ss_userinfo(userinfo_part)?;
        let (server, port) = parse_host_port(server_part, 8388)?;
        (method, password, server, port)
    } else {
        let decoded_bytes = decode_base64_flexible(main_part)
            .ok_or_else(|| "ss legacy payload is not valid base64".to_string())?;
        let decoded = String::from_utf8(decoded_bytes)
            .map_err(|_| "ss legacy payload is not valid UTF-8".to_string())?;
        let (decoded_main, decoded_query) = split_after_authority_query(&decoded);
        check_ss_plugin(decoded_query)?;
        let (userinfo, server_part) = decoded_main
            .rsplit_once('@')
            .ok_or_else(|| "ss legacy payload is missing '@'".to_string())?;
        let (method, password) = parse_method_password(userinfo, false)?;
        let (server, port) = parse_host_port(server_part, 8388)?;
        (method, password, server, port)
    };

    let fallback = format!("{server}:{port}");
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(frag, &fallback));
    insert_str(&mut map, "type", "ss");
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));
    insert_str(&mut map, "cipher", method);
    insert_str(&mut map, "password", password);
    Ok(map)
}

fn check_ss_plugin(query: Option<&str>) -> Result<(), String> {
    let Some(query) = query else {
        return Ok(());
    };
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key.eq_ignore_ascii_case("plugin") && !value.trim().is_empty() {
            let plugin_name = value.split(';').next().unwrap_or(value.as_ref()).trim();
            return Err(unsupported_kind("ss", "plugin", plugin_name));
        }
    }
    Ok(())
}

fn parse_method_password(raw: &str, percent_decode: bool) -> Result<(String, String), String> {
    let decoded_owned;
    let text = if percent_decode {
        decoded_owned = percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| "ss userinfo percent-decoding is not valid UTF-8".to_string())?;
        decoded_owned.as_ref()
    } else {
        raw
    };
    let (method, password) = text
        .split_once(':')
        .ok_or_else(|| "ss userinfo must be method:password".to_string())?;
    if method.trim().is_empty() || password.is_empty() || method.contains(char::is_whitespace) {
        return Err("ss userinfo has an empty cipher or password".to_string());
    }
    Ok((method.trim().to_string(), password.to_string()))
}

fn parse_ss_userinfo(raw: &str) -> Result<(String, String), String> {
    if let Some(bytes) = decode_base64_flexible(raw)
        && let Ok(text) = String::from_utf8(bytes)
        && let Ok(parsed) = parse_method_password(&text, false)
    {
        return Ok(parsed);
    }
    parse_method_password(raw, true)
}

fn build_ws_opts(path: Option<&str>, host: Option<&str>) -> Mapping {
    let mut ws = Mapping::new();
    let path_value = path.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("/");
    insert_str(&mut ws, "path", path_value);
    if let Some(h) = host.map(str::trim).filter(|s| !s.is_empty()) {
        let mut headers = Mapping::new();
        insert_str(&mut headers, "Host", h);
        insert_mapping(&mut ws, "headers", headers);
    }
    ws
}

fn parse_trojan(line: &str) -> Result<Mapping, String> {
    let url = Url::parse(line).map_err(|_| "invalid trojan share URL".to_string())?;
    let raw_password = if !url.username().is_empty() {
        url.username()
    } else {
        url.password().unwrap_or("")
    };
    let password = percent_decode_str(raw_password)
        .decode_utf8()
        .map_err(|_| "trojan password is not valid UTF-8".to_string())?;
    if password.is_empty() {
        return Err("trojan share link is missing a password".to_string());
    }
    let server = clean_server_host(url.host_str().ok_or("trojan link missing host")?)?;
    let port = url.port().unwrap_or(443);
    if port == 0 {
        return Err("trojan port must not be 0".to_string());
    }
    let params = query_pairs_lower(&url);

    let transport = params.get("type").map(String::as_str).unwrap_or("tcp");
    let mut ws_opts = None;
    match transport.trim() {
        "" | "tcp" => {}
        "ws" => {
            ws_opts = Some(build_ws_opts(
                params.get("path").map(String::as_str),
                params.get("host").map(String::as_str),
            ));
        }
        other => return Err(unsupported_kind("trojan", "transport", other)),
    }

    if let Some(security) = params.get("security").map(|s| s.trim())
        && !security.is_empty()
        && security != "tls"
    {
        return Err(unsupported_kind("trojan", "security mode", security));
    }

    let fallback = format!("{server}:{port}");
    let name = url.fragment().map(str::to_string);
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(name.as_deref(), &fallback));
    insert_str(&mut map, "type", "trojan");
    insert_str(&mut map, "password", password.into_owned());
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));

    if let Some(sni) = params.get("sni").or_else(|| params.get("peer"))
        && !sni.trim().is_empty()
    {
        insert_str(&mut map, "sni", sni.trim());
    }
    if let Some(insecure) = params.get("allowinsecure") {
        let skip = matches!(insecure.trim(), "1" | "true" | "TRUE" | "True");
        insert_bool(&mut map, "skip-cert-verify", skip);
    }
    if let Some(ws) = ws_opts {
        insert_str(&mut map, "network", "ws");
        insert_mapping(&mut map, "ws-opts", ws);
    }
    Ok(map)
}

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

fn parse_vmess(line: &str) -> Result<Mapping, String> {
    let rest = &line[8..];
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let encoded = before_frag.split('?').next().unwrap_or(before_frag);
    let bytes = decode_base64_flexible(encoded)
        .ok_or_else(|| "vmess payload is not valid base64".to_string())?;
    let text = String::from_utf8(bytes)
        .map_err(|_| "vmess JSON payload is not valid UTF-8".to_string())?;
    let json: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| "vmess payload is not valid JSON".to_string())?;
    let obj = json
        .as_object()
        .ok_or_else(|| "vmess payload JSON must be an object".to_string())?;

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
    let mut extra_network: Option<(&str, Mapping)> = None;
    match net.as_str() {
        "tcp" => {
            let ht = header_type.trim();
            if !ht.is_empty() && ht != "none" {
                return Err(unsupported_kind("vmess tcp", "header type", ht));
            }
        }
        "ws" => {
            let ws = build_ws_opts(
                json_field_string(obj, "path").as_deref(),
                json_field_string(obj, "host").as_deref(),
            );
            extra_network = Some(("ws-opts", ws));
        }
        "grpc" => {
            let ht = header_type.trim();
            if !ht.is_empty() && ht != "none" {
                return Err(unsupported_kind("vmess grpc", "header type", ht));
            }
            let mut grpc = Mapping::new();
            if let Some(service) = json_field_string(obj, "path").map(|s| s.trim().to_string())
                && !service.is_empty()
            {
                insert_str(&mut grpc, "grpc-service-name", service);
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

fn parse_vless(line: &str) -> Result<Mapping, String> {
    let url = Url::parse(line).map_err(|_| "invalid vless share URL".to_string())?;
    let uuid = percent_decode_str(url.username())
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
    let params = query_pairs_lower(&url);

    let network = params
        .get("type")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".to_string());
    let mut network_opts: Option<(&str, Mapping)> = None;
    match network.as_str() {
        "tcp" => {
            if let Some(ht) = params.get("headertype").map(String::as_str)
                && !ht.trim().is_empty()
                && ht.trim() != "none"
            {
                return Err(unsupported_kind("vless tcp", "header type", ht));
            }
        }
        "ws" => {
            let ws = build_ws_opts(
                params.get("path").map(String::as_str),
                params.get("host").map(String::as_str),
            );
            network_opts = Some(("ws-opts", ws));
        }
        "grpc" => {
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
    if let Some(ro) = reality_opts {
        insert_mapping(&mut map, "reality-opts", ro);
    }
    if let Some(sni) = params
        .get("sni")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        insert_str(&mut map, "servername", sni);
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use serde_json::json;

    fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
        v.get(key).and_then(Value::as_str).unwrap()
    }

    fn port_field(v: &Value) -> u64 {
        v.get("port")
            .and_then(Value::as_u64)
            .expect("port must be u64")
    }

    #[test]
    fn ss_sip002_plain_percent_and_base64url_userinfo() {
        let uinfo = URL_SAFE_NO_PAD.encode(b"aes-256-gcm:p@ss:w0rd");
        let plain = format!("ss://{uinfo}@example.com:8388#%E8%8A%82%E7%82%B9A");
        let plain2 = format!(
            "ss://{}@1.2.3.4:9000#name2",
            percent_encoding::utf8_percent_encode(
                "chacha20-ietf-poly1305:p@ss:1",
                percent_encoding::NON_ALPHANUMERIC
            )
        );
        let batch = parse_share_links(&format!("{plain}\n{plain2}"));
        assert_eq!(batch.imported_count(), 2, "skipped: {:?}", batch.skipped);
        assert_eq!(batch.skipped_count(), 0);
        let p0 = &batch.proxies[0];
        assert_eq!(str_field(p0, "name"), "节点A");
        assert_eq!(str_field(p0, "type"), "ss");
        assert_eq!(str_field(p0, "cipher"), "aes-256-gcm");
        assert_eq!(str_field(p0, "password"), "p@ss:w0rd");
        assert_eq!(port_field(p0), 8388);
        let p1 = &batch.proxies[1];
        assert_eq!(str_field(p1, "cipher"), "chacha20-ietf-poly1305");
        assert_eq!(str_field(p1, "password"), "p@ss:1");
        assert_eq!(port_field(p1), 9000);
    }

    #[test]
    fn ss_legacy_base64_with_special_alphabet_and_plugin_skip() {
        let raw = "aes-256-gcm:p?ass~/word+123@10.0.0.2:8388";
        let b64 = STANDARD.encode(raw);
        assert!(b64.contains('+') || b64.contains('/'));
        let link = format!("ss://{b64}#legacy");
        let batch = parse_share_links(&link);
        assert_eq!(batch.imported_count(), 1, "skipped: {:?}", batch.skipped);
        assert_eq!(str_field(&batch.proxies[0], "password"), "p?ass~/word+123");
        assert_eq!(str_field(&batch.proxies[0], "server"), "10.0.0.2");

        let plugin_link = format!("ss://{b64}/?plugin=v2ray-plugin;mode=websocket#plug");
        let batch2 = parse_share_links(&plugin_link);
        assert_eq!(batch2.imported_count(), 0);
        assert_eq!(batch2.skipped_count(), 1);
        assert!(batch2.skipped[0].reason.contains("v2ray-plugin"));

        let plugin_sip002 =
            "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@example.com:8388?plugin=obfs-local;obfs=http#x";
        let batch3 = parse_share_links(plugin_sip002);
        assert_eq!(batch3.imported_count(), 0);
        assert!(batch3.skipped[0].reason.contains("obfs-local"));
    }

    #[test]
    fn trojan_defaults_sni_ws_and_unsupported_transport() {
        let links = [
            "trojan://secretpass@example.com#T1",
            "trojan://p2@example.com:8443?sni=edge.example.com&allowInsecure=1&type=ws&path=%2Fws%2Fpath&host=cdn.example.com#T2",
            "trojan://p3@example.com:443?type=quic&peer=peer.example#T3",
        ];
        let batch = parse_share_links(&links.join("\n"));
        assert_eq!(batch.imported_count(), 2);
        assert_eq!(batch.skipped_count(), 1);
        assert!(batch.skipped[0].reason.contains("quic"));
        let p0 = &batch.proxies[0];
        assert_eq!(port_field(p0), 443);
        assert_eq!(str_field(p0, "password"), "secretpass");
        assert_eq!(p0.get("skip-cert-verify"), None);
        let p1 = &batch.proxies[1];
        assert_eq!(port_field(p1), 8443);
        assert_eq!(str_field(p1, "sni"), "edge.example.com");
        assert_eq!(str_field(p1, "network"), "ws");
        assert_eq!(
            p1.get("skip-cert-verify").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            p1.get("ws-opts")
                .and_then(|w| w.get("path"))
                .and_then(Value::as_str),
            Some("/ws/path")
        );
    }

    #[test]
    fn vmess_string_and_number_fields_ws_tls_and_bad_values() {
        let v1 = json!({
            "ps": "vmess-1", "add": "vm.example.com", "port": "443", "id": "uuid-1",
            "aid": "0", "scy": "aes-128-gcm", "net": "ws", "type": "none",
            "host": "cdn.example.com", "path": "/vmess", "tls": "tls", "sni": "sni.example.com"
        });
        let v2 = json!({
            "ps": "vmess-2", "add": "10.0.0.3", "port": 8388, "id": "uuid-2",
            "aid": 64, "net": "tcp", "tls": ""
        });
        let v3 = json!({
            "ps": "bad-transport", "add": "h", "port": 80, "id": "u", "net": "xhttp"
        });
        let v4 = json!({
            "ps": "bad-tls", "add": "h", "port": 80, "id": "u", "net": "tcp", "tls": "reality"
        });
        let b1 = STANDARD.encode(v1.to_string());
        let b2 = STANDARD.encode(v2.to_string());
        let b3 = STANDARD.encode(v3.to_string());
        let b4 = STANDARD.encode(v4.to_string());
        let text = format!("vmess://{b1}\nvmess://{b2}\nvmess://{b3}\nvmess://{b4}\n");
        let batch = parse_share_links(&text);
        assert_eq!(batch.imported_count(), 2);
        assert_eq!(batch.skipped_count(), 2);
        assert!(batch.skipped[0].reason.contains("xhttp"));
        assert!(batch.skipped[1].reason.contains("tls"));

        let p0 = &batch.proxies[0];
        assert_eq!(port_field(p0), 443);
        assert_eq!(str_field(p0, "network"), "ws");
        assert_eq!(p0.get("tls").and_then(Value::as_bool), Some(true));
        assert_eq!(str_field(p0, "servername"), "sni.example.com");
        assert_eq!(
            p0.get("ws-opts")
                .and_then(|w| w.get("path"))
                .and_then(Value::as_str),
            Some("/vmess")
        );
        let p1 = &batch.proxies[1];
        assert_eq!(port_field(p1), 8388);
        assert_eq!(p1.get("alterId").and_then(Value::as_u64), Some(64));
        assert_eq!(str_field(p1, "cipher"), "auto");
        assert_eq!(p1.get("tls").and_then(Value::as_bool), Some(false));
    }

    #[test]
    fn vless_reality_ws_grpc_and_explicit_skips() {
        let reality = "vless://11111111-2222-3333-4444-555555555555@reality.example.com:443?type=tcp&security=reality&pbk=pubkey123&fp=chrome&sni=www.example.com&sid=ab12&flow=xtls-rprx-vision#Reality";
        let ws = "vless://22222222-2222-3333-4444-555555555555@ws.example.com:443?type=ws&security=tls&path=%2Fchat&host=ws.example.com&sni=ws.example.com#VlessWS";
        let grpc = "vless://33333333-2222-3333-4444-555555555555@grpc.example.com:443?type=grpc&security=tls&serviceName=my-grpc#VlessGrpc";
        let bad_transport = "vless://uuid@h.example.com:443?type=xhttp&security=tls#Skip1";
        let bad_reality = "vless://uuid@h.example.com:443?type=tcp&security=reality#Skip2";
        let hy2 = "hysteria2://supersecretpass@hy.example.com:443?sni=hy.example.com#Hy2";
        let batch =
            parse_share_links(&[reality, ws, grpc, bad_transport, bad_reality, hy2].join("\n"));
        assert_eq!(batch.imported_count(), 3);
        assert_eq!(batch.skipped_count(), 3);
        assert_eq!(batch.skipped[2].scheme.as_deref(), Some("hysteria2"));
        assert!(!batch.skipped[2].reason.contains("supersecretpass"));

        let r = &batch.proxies[0];
        assert_eq!(str_field(r, "type"), "vless");
        assert!(p_bool(r, "tls"));
        assert!(p_bool(r, "udp"));
        assert_eq!(str_field(r, "servername"), "www.example.com");
        assert_eq!(str_field(r, "client-fingerprint"), "chrome");
        assert_eq!(str_field(r, "flow"), "xtls-rprx-vision");
        assert_eq!(
            r.get("reality-opts")
                .and_then(|v| v.get("public-key"))
                .and_then(Value::as_str),
            Some("pubkey123")
        );

        let w = &batch.proxies[1];
        assert_eq!(str_field(w, "network"), "ws");
        assert_eq!(
            w.get("ws-opts")
                .and_then(|v| v.get("path"))
                .and_then(Value::as_str),
            Some("/chat")
        );

        let g = &batch.proxies[2];
        assert_eq!(str_field(g, "network"), "grpc");
        assert_eq!(
            g.get("grpc-opts")
                .and_then(|v| v.get("grpc-service-name"))
                .and_then(Value::as_str),
            Some("my-grpc")
        );
    }

    fn p_bool(v: &Value, k: &str) -> bool {
        v.get(k).and_then(Value::as_bool).unwrap()
    }

    #[test]
    fn dedup_and_normalized_group_structure() {
        let text = [
            "trojan://p1@h1.com:443#Same",
            "trojan://p2@h2.com:443#Same",
            "trojan://p3@h3.com:443#Same 2",
        ]
        .join("\n");
        let batch = parse_share_links(&text);
        assert_eq!(batch.imported_count(), 3);
        let names: Vec<&str> = batch.proxies.iter().map(|p| str_field(p, "name")).collect();
        let unique: HashSet<&&str> = names.iter().collect();
        assert_eq!(unique.len(), 3);

        let cfg = batch.into_normalized_value();
        let groups = cfg
            .get("proxy-groups")
            .and_then(Value::as_sequence)
            .unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(str_field(&groups[0], "name"), "Proxy");
        assert_eq!(str_field(&groups[0], "type"), "select");
        let targets = groups[0]
            .get("proxies")
            .and_then(Value::as_sequence)
            .unwrap();
        assert_eq!(targets.len(), 4);
        assert_eq!(targets.last().and_then(Value::as_str), Some("DIRECT"));
        let rules = cfg.get("rules").and_then(Value::as_sequence).unwrap();
        assert_eq!(rules[0].as_str(), Some("MATCH,Proxy"));
    }
}
