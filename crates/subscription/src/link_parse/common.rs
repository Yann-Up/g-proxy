use std::collections::BTreeMap;

use base64::Engine as _;
use percent_encoding::percent_decode_str;
use serde_norway::{Mapping, Value};
use url::Url;

pub fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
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

pub(crate) fn fragment_name(raw_fragment: Option<&str>, fallback: &str) -> String {
    raw_fragment
        .map(|f| percent_decode_str(f).decode_utf8_lossy().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

pub(crate) fn safe_token(value: &str) -> Option<&str> {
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

pub(crate) fn unsupported_kind(kind: &str, category: &str, value: &str) -> String {
    match safe_token(value) {
        Some(token) => format!("unsupported {kind} {category} '{token}'"),
        None => format!("unsupported {kind} {category} value"),
    }
}

pub(crate) fn insert_str(map: &mut Mapping, key: &str, value: impl Into<String>) {
    map.insert(Value::String(key.into()), Value::String(value.into()));
}

pub(crate) fn insert_u64(map: &mut Mapping, key: &str, value: u64) {
    map.insert(Value::String(key.into()), Value::Number(value.into()));
}

pub(crate) fn insert_bool(map: &mut Mapping, key: &str, value: bool) {
    map.insert(Value::String(key.into()), Value::Bool(value));
}

pub(crate) fn insert_mapping(map: &mut Mapping, key: &str, value: Mapping) {
    map.insert(Value::String(key.into()), Value::Mapping(value));
}

pub(crate) fn clean_server_host(raw: &str) -> Result<String, String> {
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

pub(crate) fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16), String> {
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

pub(crate) fn parse_port(raw: &str) -> Result<u16, String> {
    let port = raw
        .trim()
        .parse::<u16>()
        .map_err(|_| "share link port is not a valid u16".to_string())?;
    if port == 0 {
        return Err("share link port must not be 0".to_string());
    }
    Ok(port)
}

pub(crate) fn query_pairs_lower(url: &Url) -> Result<BTreeMap<String, String>, String> {
    collect_query_pairs_lower(url.query_pairs())
}

pub(crate) fn collect_query_pairs_lower<I, K, V>(
    pairs: I,
) -> Result<BTreeMap<String, String>, String>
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

pub(crate) fn duplicate_param_reason(key: &str) -> String {
    match safe_token(key) {
        Some(token) => format!("duplicate case-insensitive query parameter '{token}'"),
        None => "duplicate case-insensitive query parameter".to_string(),
    }
}

pub(crate) fn split_after_authority_query(s: &str) -> (&str, Option<&str>) {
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

pub(crate) fn strip_scheme_prefix<'a>(line: &'a str, expected: &str) -> Option<&'a str> {
    let (scheme, rest) = line.split_once("://")?;
    if scheme.eq_ignore_ascii_case(expected) {
        Some(rest)
    } else {
        None
    }
}

pub(crate) fn raw_authority_userinfo(line: &str) -> Option<&str> {
    let (_, after_scheme) = line.split_once("://")?;
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme.get(..authority_end)?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    Some(userinfo)
}

pub(crate) fn check_allowed_query_params(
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

pub(crate) fn has_nonempty_param(params: &BTreeMap<String, String>, key: &str) -> bool {
    params.get(key).is_some_and(|v| !v.trim().is_empty())
}

pub(crate) fn parse_query_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" => Ok(true),
        "0" | "false" | "" => Ok(false),
        _ => Err("boolean query parameter has an unrecognized value".to_string()),
    }
}

pub(crate) fn apply_skip_cert_verify(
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

pub(crate) fn resolved_sni_param(
    params: &BTreeMap<String, String>,
) -> Result<Option<&str>, String> {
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

pub(crate) fn parse_method_password(
    raw: &str,
    percent_decode: bool,
) -> Result<(String, String), String> {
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

pub(crate) fn parse_ss_userinfo(raw: &str) -> Result<(String, String), String> {
    if let Some(bytes) = decode_base64_flexible(raw)
        && let Ok(text) = String::from_utf8(bytes)
        && let Ok(parsed) = parse_method_password(&text, false)
    {
        return Ok(parsed);
    }
    parse_method_password(raw, true)
}

pub(crate) fn percent_decode_credential(raw: &str, field: &str) -> Result<String, String> {
    let decoded = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| format!("{field} percent-decoding is not valid UTF-8"))?;
    if decoded.chars().any(char::is_control) || decoded.len() > 1024 {
        return Err(format!("{field} contains invalid characters"));
    }
    Ok(decoded.into_owned())
}

pub(crate) fn raw_query_value_strict(
    query: Option<&str>,
    target_key: &str,
    field: &str,
) -> Result<Option<String>, String> {
    let Some(query) = query else {
        return Ok(None);
    };
    for segment in query.split('&') {
        let (raw_key, raw_value) = segment.split_once('=').unwrap_or((segment, ""));
        let key_decoded = percent_decode_str(raw_key).decode_utf8_lossy();
        if key_decoded.eq_ignore_ascii_case(target_key) {
            let decoded = percent_decode_credential(raw_value, field)?;
            return Ok(Some(decoded));
        }
    }
    Ok(None)
}

pub(crate) fn validate_root_path(url: &Url, label: &str) -> Result<(), String> {
    if !url.has_host() {
        return Err(format!("{label} share link is missing a host"));
    }
    let path = url.path();
    if !path.is_empty() && path != "/" {
        return Err(format!("{label} share link must not contain a URL path"));
    }
    Ok(())
}

pub(crate) fn build_ws_opts(path: Option<&str>, host: Option<&str>) -> Mapping {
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
