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

#[derive(Clone, PartialEq)]
pub struct ShareLinkBatch {
    pub proxies: Vec<Value>,
    pub skipped: Vec<SkippedEntry>,
}

impl std::fmt::Debug for ShareLinkBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareLinkBatch")
            .field("imported_count", &self.imported_count())
            .field("skipped_count", &self.skipped_count())
            .field("skipped", &self.skipped)
            .finish()
    }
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

const RESERVED_BUILTIN_NAMES: [&str; 4] = ["DIRECT", "REJECT", "GLOBAL", "Proxy"];

fn initial_used_names() -> HashSet<String> {
    RESERVED_BUILTIN_NAMES
        .iter()
        .map(|s| s.to_string())
        .collect()
}

pub fn share_links_to_config(proxies: Vec<Value>) -> Value {
    let mut group_targets: Vec<Value> = Vec::new();
    for name in proxies.iter().filter_map(|p| p.get("name").cloned()) {
        if name.as_str() != Some("DIRECT") && !group_targets.contains(&name) {
            group_targets.push(name);
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLinkPreviewItem {
    pub line: usize,
    pub scheme: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLinkSkipItem {
    pub line: usize,
    pub scheme: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareLinkPreview {
    pub items: Vec<ShareLinkPreviewItem>,
    pub skipped: Vec<ShareLinkSkipItem>,
}

/// Lightweight, bounded share-link preview using the real share-link parser so supported
/// transports and skip reasons match import semantics without YAML generation.
pub fn preview_share_links(text: &str) -> ShareLinkPreview {
    let max_bytes = crate::subscription::ParseLimits::default().max_input_bytes;
    let bounded_text = if text.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };

    let mut preview = ShareLinkPreview::default();
    let mut used_names = initial_used_names();
    for (idx, raw_line) in bounded_text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let scheme = extract_scheme(line);
        match parse_single_link(line) {
            Ok(mapping) => {
                let scheme_label = scheme.unwrap_or_else(|| {
                    mapping
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("proxy")
                        .to_string()
                });
                let fallback = format!("{} 节点 {line_no}", scheme_label.to_ascii_uppercase());
                let display_name =
                    preview_display_name(mapping.get("name").and_then(Value::as_str), fallback);
                let display_name = dedup_name(&display_name, &mut used_names);
                preview.items.push(ShareLinkPreviewItem {
                    line: line_no,
                    scheme: scheme_label,
                    display_name,
                });
            }
            Err(reason) => {
                preview.skipped.push(ShareLinkSkipItem {
                    line: line_no,
                    scheme: scheme.unwrap_or_else(|| "—".to_string()),
                    reason,
                });
            }
        }
    }
    preview
}

fn preview_display_name(raw: Option<&str>, fallback: String) -> String {
    let trimmed = raw.unwrap_or("").trim();
    if trimmed.is_empty() {
        return fallback;
    }
    let safe: String = trimmed
        .chars()
        .filter(|c| !c.is_control() && *c != '@')
        .take(48)
        .collect();
    if safe.is_empty() { fallback } else { safe }
}

pub fn parse_share_links(text: &str) -> ShareLinkBatch {
    let mut proxies = Vec::new();
    let mut skipped = Vec::new();
    let mut used_names = initial_used_names();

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
    for suffix in 2u32..=100_000 {
        let candidate = format!("{base} {suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    loop {
        let candidate = format!("{base} {}", uuid::Uuid::new_v4().simple());
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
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
        let host_slice = hp
            .get(..=close)
            .ok_or_else(|| "invalid IPv6 host slice".to_string())?;
        let host = clean_server_host(host_slice)?;
        let rest = hp.get(close + 1..).unwrap_or("").trim();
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
            let (host, port_str) = hp
                .split_once(':')
                .ok_or_else(|| "invalid server host:port".to_string())?;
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

fn query_pairs_lower(url: &Url) -> Result<BTreeMap<String, String>, String> {
    collect_query_pairs_lower(url.query_pairs())
}

fn collect_query_pairs_lower<I, K, V>(pairs: I) -> Result<BTreeMap<String, String>, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: Into<String>,
{
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        let key = k.as_ref().to_ascii_lowercase();
        let value: String = v.into();
        if map.contains_key(&key) {
            return Err(duplicate_param_reason(&key));
        }
        map.insert(key, value);
    }
    Ok(map)
}

fn duplicate_param_reason(key: &str) -> String {
    match safe_token(key) {
        Some(token) => format!("duplicate case-insensitive query parameter '{token}'"),
        None => "duplicate case-insensitive query parameter".to_string(),
    }
}

fn split_after_authority_query(s: &str) -> (&str, Option<&str>) {
    let start = s.rfind('@').map(|at| at + 1).unwrap_or(0);
    let tail = s.get(start..).unwrap_or("");
    match tail.find('?') {
        Some(rel) => {
            let pos = start + rel;
            (s.get(..pos).unwrap_or(s), s.get(pos + 1..))
        }
        None => (s, None),
    }
}

fn strip_scheme_prefix<'a>(line: &'a str, expected: &str) -> Option<&'a str> {
    let (scheme, rest) = line.split_once("://")?;
    if scheme.eq_ignore_ascii_case(expected) {
        Some(rest)
    } else {
        None
    }
}

fn raw_authority_userinfo(line: &str) -> Option<&str> {
    let (_, after_scheme) = line.split_once("://")?;
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme.get(..authority_end)?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    Some(userinfo)
}

fn parse_ss(line: &str) -> Result<Mapping, String> {
    let rest = strip_scheme_prefix(line, "ss").ok_or_else(|| "ss scheme required".to_string())?;
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (main_part, query) = split_after_authority_query(before_frag);
    check_ss_query(query)?;

    let (method, password, server, port) =
        if let Some((userinfo_part, server_part)) = main_part.rsplit_once('@') {
            let (method, password) = parse_ss_userinfo(userinfo_part)?;
            let (server, port) = parse_host_port(server_part, 8388)?;
            (method, password, server, port)
        } else {
            let decoded_bytes = decode_base64_flexible(main_part)
                .ok_or_else(|| "ss legacy payload is not valid base64".to_string())?;
            let decoded = String::from_utf8(decoded_bytes)
                .map_err(|_| "ss legacy payload is not valid UTF-8".to_string())?;
            let (decoded_main, decoded_query) = split_after_authority_query(&decoded);
            check_ss_query(decoded_query)?;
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

fn check_ss_query(query: Option<&str>) -> Result<(), String> {
    let Some(query) = query else {
        return Ok(());
    };
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let key_lower = key.to_ascii_lowercase();
        if key_lower.is_empty() {
            continue;
        }
        if key_lower == "plugin" {
            if !value.trim().is_empty() {
                let plugin_name = value.split(';').next().unwrap_or(value.as_ref()).trim();
                return Err(unsupported_kind("ss", "plugin", plugin_name));
            }
        } else {
            return Err(unsupported_kind("ss", "parameter", &key_lower));
        }
    }
    Ok(())
}

fn check_allowed_query_params(
    params: &BTreeMap<String, String>,
    label: &str,
    allowed: &[&str],
) -> Result<(), String> {
    for key in params.keys() {
        if !key.is_empty() && !allowed.contains(&key.as_str()) {
            return Err(unsupported_kind(label, "parameter", key));
        }
    }
    Ok(())
}

fn has_nonempty_param(params: &BTreeMap<String, String>, key: &str) -> bool {
    params.get(key).is_some_and(|v| !v.trim().is_empty())
}

fn parse_query_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" => Ok(true),
        "0" | "false" | "" => Ok(false),
        _ => Err("boolean query parameter has an unrecognized value".to_string()),
    }
}

fn apply_skip_cert_verify(
    params: &BTreeMap<String, String>,
    map: &mut Mapping,
) -> Result<(), String> {
    let mut resolved: Option<bool> = None;
    for key in ["insecure", "allowinsecure"] {
        if let Some(raw) = params.get(key) {
            let value = parse_query_bool(raw)?;
            if let Some(prev) = resolved
                && prev != value
            {
                return Err("conflicting insecure/allowInsecure query parameters".to_string());
            }
            resolved = Some(value);
        }
    }
    if let Some(value) = resolved {
        insert_bool(map, "skip-cert-verify", value);
    }
    Ok(())
}

fn resolved_sni_param(params: &BTreeMap<String, String>) -> Result<Option<&str>, String> {
    let sni = params
        .get("sni")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let peer = params
        .get("peer")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (sni, peer)
        && a != b
    {
        return Err("conflicting sni and peer query parameters".to_string());
    }
    Ok(sni.or(peer))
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
    if !url.scheme().eq_ignore_ascii_case("trojan") {
        return Err("invalid trojan share URL scheme".to_string());
    }
    let raw_password =
        raw_authority_userinfo(line).ok_or("trojan share link is missing a password")?;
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
    const TROJAN_QUERY_KEYS: &[&str] = &[
        "type",
        "sni",
        "peer",
        "allowinsecure",
        "insecure",
        "path",
        "host",
        "security",
    ];
    let params = query_pairs_lower(&url)?;
    check_allowed_query_params(&params, "trojan", TROJAN_QUERY_KEYS)?;

    let transport = params.get("type").map(String::as_str).unwrap_or("tcp");
    let mut ws_opts = None;
    match transport.trim() {
        "" | "tcp" => {
            for key in ["path", "host"] {
                if has_nonempty_param(&params, key) {
                    return Err(unsupported_kind("trojan tcp", "parameter", key));
                }
            }
        }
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
    let sni = resolved_sni_param(&params)?;

    let fallback = format!("{server}:{port}");
    let name = url.fragment().map(str::to_string);
    let mut map = Mapping::new();
    insert_str(&mut map, "name", fragment_name(name.as_deref(), &fallback));
    insert_str(&mut map, "type", "trojan");
    insert_str(&mut map, "password", password.into_owned());
    insert_str(&mut map, "server", server);
    insert_u64(&mut map, "port", u64::from(port));

    if let Some(sni) = sni {
        insert_str(&mut map, "sni", sni);
    }
    apply_skip_cert_verify(&params, &mut map)?;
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

fn parse_vless(line: &str) -> Result<Mapping, String> {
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

    #[test]
    fn vless_allowinsecure_and_encryption_none_are_preserved() {
        let links = [
            "vless://u1@v.example.com:443?type=tcp&security=tls&encryption=none&allowInsecure=1#InsecureTls",
            "vless://u2@v.example.com:443?type=tcp&security=reality&pbk=pk&allowInsecure=true&peer=peer.example.com&alpn=h2,http/1.1#RealityInsecure",
            "vless://u3@v.example.com:443?type=tcp&security=tls&allowInsecure=0#SecureFalse",
        ]
        .join("\n");
        let batch = parse_share_links(&links);
        assert_eq!(batch.imported_count(), 3, "skipped: {:?}", batch.skipped);
        assert_eq!(batch.skipped_count(), 0);
        assert!(p_bool(&batch.proxies[0], "skip-cert-verify"));
        assert!(p_bool(&batch.proxies[1], "skip-cert-verify"));
        assert_eq!(
            str_field(&batch.proxies[1], "servername"),
            "peer.example.com"
        );
        assert_eq!(
            batch.proxies[1]
                .get("alpn")
                .and_then(Value::as_sequence)
                .map(|s| s.len()),
            Some(2)
        );
        assert!(!p_bool(&batch.proxies[2], "skip-cert-verify"));

        let yaml = serde_norway::to_string(&batch.into_normalized_value()).unwrap();
        assert!(yaml.contains("skip-cert-verify: true"));
        assert!(yaml.contains("alpn:"));
    }

    #[test]
    fn vless_non_none_encryption_and_unknown_params_are_explicit_skips_without_leaks() {
        let links = [
            "vless://u@v.example.com:443?security=tls&encryption=xsecret-custom-key-material-123456#BadEnc",
            "vless://u@v.example.com:443?security=tls&pbk=pbk-on-tls#BadPbk",
            "vless://u@v.example.com:443?security=reality&pbk=pk&spx=%2Fsecretspider#BadSpx",
            "vless://u@v.example.com:443?type=tcp&path=%2Fws-path#BadTcpPath",
            "vless://u@v.example.com:443?type=ws&servicename=svc#BadWsService",
            "vless://u@v.example.com:443?type=grpc&host=grpc-host#BadGrpcHost",
            "vless://u@v.example.com:443?type=ws&headertype=http#BadHeader",
            "vless://u@v.example.com:443?type=tcp&allowInsecure=maybe#BadBool",
            "vless://u@v.example.com:443?type=tcp&allowInsecure=1&insecure=0#ConflictBool",
        ]
        .join("\n");
        let batch = parse_share_links(&links);
        assert_eq!(batch.imported_count(), 0);
        assert_eq!(batch.skipped_count(), 9);
        let r0 = &batch.skipped[0].reason;
        assert!(r0.contains("encryption"), "{r0}");
        assert!(!r0.contains("xsecret"), "encryption value leaked: {r0}");
        assert!(!batch.skipped[1].reason.contains("pbk-on-tls"));
        assert!(batch.skipped[2].reason.contains("spx"));
        assert!(!batch.skipped[2].reason.contains("secretspider"));
    }

    #[test]
    fn trojan_ss_and_vmess_parameter_audit_never_drops_or_leaks() {
        let b64_plugin_inner = STANDARD.encode("aes-256-gcm:pw@host.example:8388?uot=1");
        let trojan_plugin =
            "trojan://pw@t.example.com:443?plugin=obfsplugin&encryption=supersecretencryptionval#T";
        let trojan_tcp_path = "trojan://pw@t.example.com:443?path=%2Funexpected#T2";
        let ss_unknown_param = format!("ss://{b64_plugin_inner}#SS");
        let ss_plugin_opts = "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@h.example.com:8388?plugin=obfs-local;obfs=http;obfs-host=topsecret-obfs-host.example.org#P";
        let vmess_extra = json!({
            "ps": "v-extra", "add": "h", "port": 443, "id": "id-1",
            "pluginOpts": "supersecret-plugin-opt-value"
        });
        let vmess_tcp_path = json!({
            "ps": "v-tcp-path", "add": "h", "port": 443, "id": "id-1",
            "net": "tcp", "path": "/should-not-drop"
        });
        let vmess_extra_b64 = STANDARD.encode(vmess_extra.to_string());
        let vmess_tcp_path_b64 = STANDARD.encode(vmess_tcp_path.to_string());
        let vmess_outer_query = format!(
            "vmess://{}?plugin=x",
            STANDARD.encode("{\"add\":\"h\",\"port\":1,\"id\":\"x\"}".as_bytes())
        );
        let vmess_outer_b64 = format!(
            "vmess://{}?uot=1",
            STANDARD.encode("{\"add\":\"h\",\"port\":443,\"id\":\"x\"}".as_bytes())
        );

        let text = [
            trojan_plugin.to_string(),
            trojan_tcp_path.to_string(),
            ss_unknown_param,
            ss_plugin_opts.to_string(),
            format!("vmess://{vmess_extra_b64}"),
            format!("vmess://{vmess_tcp_path_b64}"),
            vmess_outer_query,
            vmess_outer_b64,
        ]
        .join("\n");
        let batch = parse_share_links(&text);
        assert_eq!(batch.imported_count(), 0);
        assert_eq!(batch.skipped_count(), 8);
        for skipped in &batch.skipped {
            assert!(
                !skipped.reason.contains("supersecret"),
                "leaked in {}",
                skipped.reason
            );
            assert!(
                !skipped.reason.contains("topsecret"),
                "leaked in {}",
                skipped.reason
            );
            assert!(
                !skipped.reason.contains("should-not-drop"),
                "leaked in {}",
                skipped.reason
            );
        }
        assert!(batch.skipped[3].reason.contains("obfs-local"));

        let ok_insecure = parse_share_links("trojan://pw@t.example.com:443?insecure=1#OkTrojan");
        assert_eq!(ok_insecure.imported_count(), 1);
        assert!(p_bool(&ok_insecure.proxies[0], "skip-cert-verify"));
    }

    #[test]
    fn duplicate_case_insensitive_query_keys_rejected_safely() {
        let b64 = STANDARD.encode("{\"add\":\"h\",\"port\":443,\"id\":\"id\"}");
        let links = [
            "vless://u@v.example.com:443?security=tls&encryption=secret-nonstandard-enc-value&encryption=none#DupEncOrder",
            "vless://u@v.example.com:443?security=tls&encryption=none&encryption=none#DupEncSame",
            "vless://u@v.example.com:443?security=tls&encryption=none&Encryption=other-secret-value#DupEncCase",
            "vless://u@v.example.com:443?security=tls&%65ncryption=none&encryption=none#DupEncPct",
            "vless://u@v.example.com:443?type=tcp&allowInsecure=1&allowInsecure=0#DupInsecureDiff",
            "vless://u@v.example.com:443?type=tcp&allowInsecure=1&allowInsecure=1#DupInsecureSame",
            "vless://u@v.example.com:443?type=tcp&allowInsecure=0&AllowInsecure=1#DupInsecureCase",
            "trojan://pw@t.example.com:443?allowInsecure=0&allowinsecure=1#DupTrojanInsecure",
            "trojan://pw@t.example.com:443?sni=first.example.com&snI=second.example.com#DupTrojanSni",
            &format!("vmess://{b64}?uot=1&uot=0#DupVmessOuter"),
        ]
        .join("\n");
        let batch = parse_share_links(&links);
        assert_eq!(batch.imported_count(), 0, "duplicates bypassed validation");
        assert_eq!(batch.skipped_count(), 10);
        for entry in &batch.skipped {
            assert!(
                entry.reason.contains("duplicate"),
                "expected duplicate reason, got: {}",
                entry.reason
            );
            for secret in [
                "secret-nonstandard-enc-value",
                "other-secret-value",
                "first.example.com",
                "second.example.com",
            ] {
                assert!(
                    !entry.reason.contains(secret),
                    "value leaked in {}",
                    entry.reason
                );
            }
        }
    }

    #[test]
    fn share_link_batch_debug_and_assert_failure_are_redacted() {
        use std::sync::{Arc, Mutex};

        let ss_marker = "SS_PASS_MARKER_aa99bb";
        let trojan_marker = "TROJAN_PASS_MARKER_cc88dd";
        let vmess_uuid = "vmess-uuid-marker-102030";
        let vless_uuid = "vless-uuid-marker-405060";
        let b64 = STANDARD.encode(
            format!(
                "{{\"ps\":\"m\",\"add\":\"h.example.com\",\"port\":443,\"id\":\"{vmess_uuid}\"}}"
            )
            .as_bytes(),
        );
        let text = format!(
            "ss://{}@h.example.com:8388#ss1\ntrojan://{trojan_marker}@t.example.com:443#t1\nvmess://{b64}\nvless://{vless_uuid}@v.example.com:443#v1\nhy2://unsupported-link-marker@hy.example:443#skip1\n",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!("aes-256-gcm:{ss_marker}"))
        );
        let batch = parse_share_links(&text);
        assert_eq!(batch.imported_count(), 4);
        assert_eq!(batch.skipped_count(), 1);

        let markers = [
            ss_marker,
            trojan_marker,
            vmess_uuid,
            vless_uuid,
            "unsupported-link-marker",
        ];
        for formatted in [format!("{batch:?}"), format!("{batch:#?}")] {
            assert!(formatted.contains("imported_count: 4"), "{formatted}");
            assert!(formatted.contains("skipped_count: 1"), "{formatted}");
            for m in &markers {
                assert!(
                    !formatted.contains(m),
                    "credential marker {m} leaked in {formatted}"
                );
            }
        }

        let captured = Arc::new(Mutex::new(String::new()));
        let captured_hook = captured.clone();
        type PanicFn = dyn for<'a> Fn(&std::panic::PanicHookInfo<'a>) + Send + Sync + 'static;
        let default_hook: Arc<PanicFn> = Arc::from(std::panic::take_hook());
        let default_hook_inner = default_hook.clone();
        std::panic::set_hook(Box::new(move |info| {
            let msg = info.to_string();
            if msg.contains("ShareLinkBatch") {
                *captured_hook.lock().unwrap() = msg;
            } else {
                default_hook_inner(info);
            }
        }));

        let left = batch.clone();
        let right = ShareLinkBatch {
            proxies: Vec::new(),
            skipped: Vec::new(),
        };
        let panicked = std::panic::catch_unwind(|| {
            assert_eq!(left, right);
        });
        let _installed_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| default_hook(info)));
        assert!(panicked.is_err());

        let failure_msg = captured.lock().unwrap().clone();
        assert!(
            failure_msg.contains("ShareLinkBatch"),
            "captured panic: {failure_msg}"
        );
        for m in &markers {
            assert!(
                !failure_msg.contains(m),
                "marker {m} leaked in assertion failure: {failure_msg}"
            );
        }
    }

    #[test]
    fn preview_share_links_matches_real_parser_and_redacts() {
        let secret_pw = "preview-secret-password-123";
        let text = format!(
            "trojan://{secret_pw}@t.example.com:443#My%40Node\nnot-a-link\nvmess://{}\n",
            base64::engine::general_purpose::STANDARD.encode(b"{\"ps\":\"VM1\",\"add\":\"v.example.com\",\"port\":443,\"id\":\"11111111-1111-1111-1111-111111111111\"}")
        );
        let preview = preview_share_links(&text);
        assert_eq!(preview.items.len(), 2);
        assert_eq!(preview.items[0].scheme, "trojan");
        assert_eq!(preview.items[0].display_name, "MyNode");
        assert_eq!(preview.items[0].line, 1);
        assert_eq!(preview.items[1].scheme, "vmess");
        assert_eq!(preview.items[1].display_name, "VM1");
        assert_eq!(preview.skipped.len(), 1);
        assert_eq!(preview.skipped[0].line, 2);

        let bad_plugin = preview_share_links(
            "ss://YWVzLTEyOC1nY206cGFzc3dvcmQtdG9wLXNlY3JldA==@s.example.com:8388/?plugin=evil%20%40name",
        );
        assert!(bad_plugin.items.is_empty());
        let rendered = format!("{bad_plugin:?}");
        assert!(!rendered.contains("passwd-top-secret"));
        assert!(!rendered.contains("evil name"));

        let batch = parse_share_links(&text);
        assert_eq!(preview.items.len(), batch.imported_count());
        assert_eq!(preview.skipped.len(), batch.skipped_count());
    }

    #[test]
    fn builtin_names_are_preserved_and_colliding_nodes_deduped() {
        let text = [
            "trojan://p1@h1.example:443#DIRECT",
            "trojan://p2@h2.example:443#REJECT",
            "trojan://p3@h3.example:443#GLOBAL",
            "trojan://p4@h4.example:443#Proxy",
            "trojan://p5@h5.example:443#DIRECT",
        ]
        .join("\n");
        let batch = parse_share_links(&text);
        assert_eq!(batch.imported_count(), 5, "skipped: {:?}", batch.skipped);
        let names: Vec<&str> = batch.proxies.iter().map(|p| str_field(p, "name")).collect();
        assert_eq!(names.len(), 5);
        for reserved in RESERVED_BUILTIN_NAMES {
            assert!(
                !names.contains(&reserved),
                "node name collided with built-in {reserved}: {names:?}"
            );
        }
        assert_ne!(names[0], names[4]);

        let cfg = share_links_to_config(batch.proxies.clone());
        let groups = cfg
            .get("proxy-groups")
            .and_then(Value::as_sequence)
            .unwrap();
        assert_eq!(str_field(&groups[0], "name"), "Proxy");
        let targets: Vec<&str> = groups[0]
            .get("proxies")
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            targets.iter().filter(|t| **t == "DIRECT").count(),
            1,
            "group targets must contain DIRECT exactly once: {targets:?}"
        );

        let preview = preview_share_links(&text);
        let preview_names: Vec<&str> = preview
            .items
            .iter()
            .map(|i| i.display_name.as_str())
            .collect();
        assert_eq!(preview_names, names);
    }

    #[test]
    fn trojan_and_vless_colon_userinfo_and_case_insensitive_schemes() {
        let text = [
            "TROJAN://pa:ss:word@trojan.example.com:443#TrojanColon",
            "trojan://pa%3Ass@trojan.example.com:443#TrojanPctColon",
            "SS://YWVzLTEyOC1nY206cGFzc3dvcmQ=@ss.example.com:8388#SsUpper",
            "VLESS://user:pass@vless.example.com:443#VlessColon",
        ]
        .join("\n");
        let batch = parse_share_links(&text);
        assert_eq!(batch.imported_count(), 4, "skipped: {:?}", batch.skipped);
        assert_eq!(str_field(&batch.proxies[0], "password"), "pa:ss:word");
        assert_eq!(str_field(&batch.proxies[1], "password"), "pa:ss");
        assert_eq!(str_field(&batch.proxies[2], "type"), "ss");
        assert_eq!(str_field(&batch.proxies[3], "uuid"), "user:pass");

        let vmess_payload = STANDARD.encode("{\"add\":\"h\",\"port\":443,\"id\":\"u\"}");
        let vmess = format!("VmEsS://{vmess_payload}");
        let vb = parse_share_links(&vmess);
        assert_eq!(vb.imported_count(), 1, "skipped: {:?}", vb.skipped);
    }
}
