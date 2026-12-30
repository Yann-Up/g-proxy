//! Strict `core_request` route/method/path/query/body whitelist (design §§7, 10.4, 11.4).
//!
//! Paths are canonicalized first, each segment is percent-decoded exactly once for route matching
//! (rejecting `.`/`..` after decoding and malformed escapes), and `PATCH /configs`, `PUT /configs`,
//! arbitrary config-path loading and unknown routes are denied by default.

use std::collections::{BTreeMap, BTreeSet};

use percent_encoding::{AsciiSet, CONTROLS, percent_decode, utf8_percent_encode};
use serde_json::Value;
use url::Url;

use crate::error::{ServiceError, ServiceErrorCode};
use crate::types::{CoreMethod, CoreRequestCommand, LogLevel};

pub const MAX_CORE_PATH_BYTES: usize = 8192;
pub const MAX_CORE_QUERY_BYTES: usize = 8192;
pub const MAX_NAME_SEGMENT_BYTES: usize = 1024;
pub const MAX_TEST_URL_BYTES: usize = 2048;
pub const MAX_EXPECTED_STATUS_BYTES: usize = 64;
pub const MIN_DELAY_TIMEOUT_MS: u32 = 1;
pub const MAX_DELAY_TIMEOUT_MS: u32 = 120_000;
pub const MAX_QUERY_PAIRS: usize = 16;

const SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

pub fn encode_segment(value: &str) -> String {
    utf8_percent_encode(value, SEGMENT_ENCODE_SET).to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreRoute {
    Version,
    RuntimeConfigs,
    Proxies,
    SelectProxy { group: String },
    NodeDelay { name: String },
    GroupDelay { group: String },
    ProxyProviders,
    UpdateProxyProvider { name: String },
    ProxyProviderHealthcheck { name: String },
    RuleProviders,
    UpdateRuleProvider { name: String },
    Connections,
    CloseAllConnections,
    CloseConnection { id: String },
    FlushFakeIpCache,
    Rules,
    Traffic,
    Memory,
    Logs { level: Option<LogLevel> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedCoreRequest {
    pub method: CoreMethod,
    pub route: CoreRoute,
    pub path: String,
    pub query: String,
    pub body: Option<Value>,
}

impl ValidatedCoreRequest {
    pub fn path_and_query(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, self.query)
        }
    }
}

impl CoreRequestCommand {
    pub fn validate(&self) -> Result<ValidatedCoreRequest, ServiceError> {
        validate_core_request(self)
    }
}

fn invalid_path(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidPath, msg)
}

fn invalid_query(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidQuery, msg)
}

fn invalid_body(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidBody, msg)
}

fn route_denied(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::RouteDenied, msg)
}

fn method_denied(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::MethodDenied, msg)
}

fn has_valid_percent_escapes(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

fn canonical_path(raw_path: &str) -> Result<(Vec<String>, String), ServiceError> {
    if raw_path.is_empty() || raw_path.len() > MAX_CORE_PATH_BYTES {
        return Err(invalid_path(format!(
            "path must be 1..={MAX_CORE_PATH_BYTES} bytes"
        )));
    }
    if !raw_path.starts_with('/') || raw_path.starts_with("//") {
        return Err(invalid_path(
            "path must be origin-form starting with a single '/' (no authority or scheme)",
        ));
    }
    if raw_path.contains('\\') || raw_path.contains('#') {
        return Err(invalid_path(
            "path must not contain backslashes or fragments",
        ));
    }
    if raw_path
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid_path(
            "path must not contain raw whitespace or control characters",
        ));
    }
    if !has_valid_percent_escapes(raw_path) {
        return Err(invalid_path("path contains malformed percent escape"));
    }

    let body = &raw_path[1..];
    let mut raw_segments: Vec<&str> = if body.is_empty() {
        Vec::new()
    } else {
        body.split('/').collect()
    };
    if raw_segments.len() > 1
        && raw_segments.last().is_some_and(|s| s.is_empty())
        && !raw_path.ends_with("//")
    {
        raw_segments.pop();
    }

    let mut decoded = Vec::with_capacity(raw_segments.len());
    let mut encoded = Vec::with_capacity(raw_segments.len());
    for seg in raw_segments {
        if seg.is_empty() {
            return Err(invalid_path("path contains an empty interior segment"));
        }
        let bytes = percent_decode(seg.as_bytes()).collect::<Vec<u8>>();
        let name = String::from_utf8(bytes)
            .map_err(|_| invalid_path("path segment is not valid UTF-8 after percent decoding"))?;
        if name == "." || name == ".." || name.split('/').any(|part| part == "." || part == "..") {
            return Err(invalid_path(
                "dot path segments ('.' / '..') are not allowed",
            ));
        }
        if name.chars().any(char::is_control)
            || name.chars().any(char::is_whitespace) && name.trim().is_empty()
        {
            return Err(invalid_path(
                "path segment contains control or blank characters",
            ));
        }
        if name.len() > MAX_NAME_SEGMENT_BYTES {
            return Err(invalid_path("path segment exceeds 1024 bytes"));
        }
        decoded.push(name.clone());
        encoded.push(encode_segment(&name));
    }
    Ok((decoded, format!("/{}", encoded.join("/"))))
}

fn parse_query_pairs(raw_query: &str) -> Result<BTreeMap<String, String>, ServiceError> {
    let raw = raw_query.strip_prefix('?').unwrap_or(raw_query);
    if raw.len() > MAX_CORE_QUERY_BYTES {
        return Err(invalid_query("query exceeds 8192 bytes"));
    }
    if raw.contains('#') || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid_query(
            "query must not contain fragments, raw whitespace or control characters",
        ));
    }
    if !has_valid_percent_escapes(raw) {
        return Err(invalid_query("query contains malformed percent escape"));
    }
    if raw.is_empty() {
        return Ok(BTreeMap::new());
    }
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(raw.as_bytes())
        .into_owned()
        .collect();
    if pairs.len() > MAX_QUERY_PAIRS {
        return Err(invalid_query("too many query parameters"));
    }
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        if k.is_empty() {
            return Err(invalid_query("query parameter names must not be empty"));
        }
        if map.insert(k, v).is_some() {
            return Err(invalid_query("duplicate query parameter keys are denied"));
        }
    }
    Ok(map)
}

fn ensure_no_query(params: &BTreeMap<String, String>) -> Result<(), ServiceError> {
    if params.is_empty() {
        Ok(())
    } else {
        Err(invalid_query(
            "query parameters are not accepted on this route",
        ))
    }
}

/// Validates mihomo's optional `expected` HTTP status expression (e.g. `204`, `200-399`,
/// `200/204/301-302`, or `*`). Rejects empty, oversized, malformed, or out-of-range status codes.
pub fn validate_expected_status(raw: &str) -> Result<String, ServiceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EXPECTED_STATUS_BYTES {
        return Err(invalid_query(
            "expected status must be 1..=64 bytes when provided",
        ));
    }
    if trimmed == "*" {
        return Ok("*".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'/' || b == b'-')
    {
        return Err(invalid_query(
            "expected status may only contain digits, '/', '-', or '*'",
        ));
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.is_empty() || parts.len() > 16 {
        return Err(invalid_query(
            "expected status must contain 1..=16 status entries",
        ));
    }
    for part in parts {
        if part.is_empty() {
            return Err(invalid_query("expected status contains an empty entry"));
        }
        if let Some((start_raw, end_raw)) = part.split_once('-') {
            if start_raw.is_empty() || end_raw.is_empty() || end_raw.contains('-') {
                return Err(invalid_query("expected status range is malformed"));
            }
            let start: u16 = start_raw
                .parse()
                .map_err(|_| invalid_query("expected status range start is invalid"))?;
            let end: u16 = end_raw
                .parse()
                .map_err(|_| invalid_query("expected status range end is invalid"))?;
            if !(100..=599).contains(&start) || !(100..=599).contains(&end) || start > end {
                return Err(invalid_query(
                    "expected status range must satisfy 100 <= start <= end <= 599",
                ));
            }
        } else {
            let code: u16 = part
                .parse()
                .map_err(|_| invalid_query("expected status code is invalid"))?;
            if !(100..=599).contains(&code) {
                return Err(invalid_query("expected status code must be in 100..=599"));
            }
        }
    }
    Ok(trimmed.to_string())
}

fn validate_delay_query(params: &BTreeMap<String, String>) -> Result<String, ServiceError> {
    let allowed: BTreeSet<&str> = ["url", "timeout", "expected"].into_iter().collect();
    for key in params.keys() {
        if !allowed.contains(key.as_str()) {
            return Err(invalid_query(format!(
                "unsupported delay query key '{key}'"
            )));
        }
    }
    let test_url = params
        .get("url")
        .ok_or_else(|| invalid_query("delay query requires 'url'"))?;
    if test_url.is_empty() || test_url.len() > MAX_TEST_URL_BYTES {
        return Err(invalid_query("delay test url is empty or too long"));
    }
    let parsed =
        Url::parse(test_url).map_err(|_| invalid_query("delay test url is not a valid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(invalid_query(
            "delay test url must be http(s) without credentials or fragment",
        ));
    }
    let timeout_raw = params
        .get("timeout")
        .ok_or_else(|| invalid_query("delay query requires 'timeout'"))?;
    let timeout_ms: u32 = timeout_raw
        .parse()
        .map_err(|_| invalid_query("delay timeout must be an integer in milliseconds"))?;
    if !(MIN_DELAY_TIMEOUT_MS..=MAX_DELAY_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(invalid_query(format!(
            "delay timeout must be in {MIN_DELAY_TIMEOUT_MS}..={MAX_DELAY_TIMEOUT_MS} ms"
        )));
    }
    let expected = match params.get("expected") {
        Some(raw) => Some(validate_expected_status(raw)?),
        None => None,
    };
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("url", test_url)
        .append_pair("timeout", &timeout_ms.to_string());
    if let Some(expected) = expected.as_deref() {
        serializer.append_pair("expected", expected);
    }
    Ok(serializer.finish())
}

fn validate_logs_query(
    params: &BTreeMap<String, String>,
) -> Result<(String, Option<LogLevel>), ServiceError> {
    for key in params.keys() {
        if key != "level" {
            return Err(invalid_query(format!("unsupported logs query key '{key}'")));
        }
    }
    let level = match params.get("level") {
        None => None,
        Some(v) => Some(match v.as_str() {
            "debug" => LogLevel::Debug,
            "info" => LogLevel::Info,
            "warning" => LogLevel::Warning,
            "error" => LogLevel::Error,
            "silent" => LogLevel::Silent,
            _ => {
                return Err(invalid_query(
                    "logs level must be debug/info/warning/error/silent",
                ));
            }
        }),
    };
    let query = match level {
        Some(l) => url::form_urlencoded::Serializer::new(String::new())
            .append_pair("level", l.as_str())
            .finish(),
        None => String::new(),
    };
    Ok((query, level))
}

fn validate_select_proxy_body(body: &Option<Value>) -> Result<Value, ServiceError> {
    let Some(Value::Object(map)) = body else {
        return Err(invalid_body(
            "PUT /proxies/{group} requires JSON object body",
        ));
    };
    if map.len() != 1 || !map.contains_key("name") {
        return Err(invalid_body("select proxy body must contain only 'name'"));
    }
    let Some(Value::String(name)) = map.get("name") else {
        return Err(invalid_body("select proxy 'name' must be a string"));
    };
    if name.is_empty()
        || name.len() > MAX_NAME_SEGMENT_BYTES
        || name.trim().is_empty()
        || name.chars().any(char::is_control)
    {
        return Err(invalid_body(
            "select proxy 'name' is empty, too long or has control characters",
        ));
    }
    Ok(serde_json::json!({ "name": name }))
}

fn ensure_no_body(body: &Option<Value>) -> Result<(), ServiceError> {
    match body {
        None | Some(Value::Null) => Ok(()),
        _ => Err(invalid_body("this route does not accept a request body")),
    }
}

pub fn validate_core_request(
    cmd: &CoreRequestCommand,
) -> Result<ValidatedCoreRequest, ServiceError> {
    let (raw_path, inline_query) = match cmd.path.find('?') {
        Some(idx) => (&cmd.path[..idx], Some(&cmd.path[idx + 1..])),
        None => (cmd.path.as_str(), None),
    };
    let explicit_query = cmd.query.trim_start_matches('?');
    let combined_query: String = match (inline_query, explicit_query.is_empty()) {
        (Some(iq), false) if !iq.is_empty() => {
            if iq == explicit_query {
                explicit_query.to_string()
            } else {
                return Err(invalid_query(
                    "query provided both inside path and in query field with conflicting values",
                ));
            }
        }
        (Some(iq), _) if !iq.is_empty() => iq.to_string(),
        _ => explicit_query.to_string(),
    };

    let (segments, canon_path) = canonical_path(raw_path)?;
    let params = parse_query_pairs(&combined_query)?;

    let strs: Vec<&str> = segments.iter().map(String::as_str).collect();
    if strs.first() == Some(&"configs") {
        if strs.len() != 1 {
            return Err(route_denied("unrecognized /configs sub-route"));
        }
        match cmd.method {
            CoreMethod::Get => {
                ensure_no_query(&params)?;
                ensure_no_body(&cmd.body)?;
                return Ok(ValidatedCoreRequest {
                    method: cmd.method,
                    route: CoreRoute::RuntimeConfigs,
                    path: canon_path,
                    query: String::new(),
                    body: None,
                });
            }
            CoreMethod::Patch | CoreMethod::Put => {
                return Err(method_denied(
                    "config mutation via core_request is denied; use apply_config",
                ));
            }
            _ => return Err(method_denied("only GET /configs is permitted")),
        }
    }

    let (route, query, body) = match (strs.as_slice(), cmd.method) {
        (["version"], CoreMethod::Get) => {
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (CoreRoute::Version, String::new(), None)
        }
        (["proxies"], CoreMethod::Get) => {
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (CoreRoute::Proxies, String::new(), None)
        }
        (["proxies", group], m) if !group.is_empty() => {
            if m != CoreMethod::Put {
                return Err(method_denied("only PUT is allowed on /proxies/{group}"));
            }
            ensure_no_query(&params)?;
            let body = validate_select_proxy_body(&cmd.body)?;
            (
                CoreRoute::SelectProxy {
                    group: (*group).to_string(),
                },
                String::new(),
                Some(body),
            )
        }
        (["proxies", name, "delay"], m) if !name.is_empty() => {
            if m != CoreMethod::Get {
                return Err(method_denied(
                    "only GET is allowed on /proxies/{name}/delay",
                ));
            }
            ensure_no_body(&cmd.body)?;
            let q = validate_delay_query(&params)?;
            (
                CoreRoute::NodeDelay {
                    name: (*name).to_string(),
                },
                q,
                None,
            )
        }
        (["group", group, "delay"], m) if !group.is_empty() => {
            if m != CoreMethod::Get {
                return Err(method_denied("only GET is allowed on /group/{group}/delay"));
            }
            ensure_no_body(&cmd.body)?;
            let q = validate_delay_query(&params)?;
            (
                CoreRoute::GroupDelay {
                    group: (*group).to_string(),
                },
                q,
                None,
            )
        }
        (["providers", "proxies"], m) => {
            if m != CoreMethod::Get {
                return Err(method_denied("only GET is allowed on /providers/proxies"));
            }
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (CoreRoute::ProxyProviders, String::new(), None)
        }
        (["providers", "proxies", name, "healthcheck"], m) if !name.is_empty() => {
            if m != CoreMethod::Get {
                return Err(method_denied(
                    "only GET is allowed on /providers/proxies/{provider}/healthcheck",
                ));
            }
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (
                CoreRoute::ProxyProviderHealthcheck {
                    name: (*name).to_string(),
                },
                String::new(),
                None,
            )
        }
        (["providers", "proxies", name], m) if !name.is_empty() => {
            if m != CoreMethod::Put {
                return Err(method_denied(
                    "only PUT is allowed on /providers/proxies/{provider}",
                ));
            }
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (
                CoreRoute::UpdateProxyProvider {
                    name: (*name).to_string(),
                },
                String::new(),
                None,
            )
        }
        (["providers", "rules"], m) => {
            if m != CoreMethod::Get {
                return Err(method_denied("only GET is allowed on /providers/rules"));
            }
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (CoreRoute::RuleProviders, String::new(), None)
        }
        (["providers", "rules", name], m) if !name.is_empty() => {
            if m != CoreMethod::Put {
                return Err(method_denied(
                    "only PUT is allowed on /providers/rules/{provider}",
                ));
            }
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (
                CoreRoute::UpdateRuleProvider {
                    name: (*name).to_string(),
                },
                String::new(),
                None,
            )
        }
        (["connections"], m) => {
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            match m {
                CoreMethod::Get => (CoreRoute::Connections, String::new(), None),
                CoreMethod::Delete => (CoreRoute::CloseAllConnections, String::new(), None),
                _ => {
                    return Err(method_denied(
                        "only GET or DELETE is allowed on /connections",
                    ));
                }
            }
        }
        (["connections", id], m) if !id.is_empty() => {
            if m != CoreMethod::Delete {
                return Err(method_denied("only DELETE is allowed on /connections/{id}"));
            }
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (
                CoreRoute::CloseConnection {
                    id: (*id).to_string(),
                },
                String::new(),
                None,
            )
        }
        (["cache", "fakeip", "flush"], m) => {
            if m != CoreMethod::Post {
                return Err(method_denied("only POST is allowed on /cache/fakeip/flush"));
            }
            ensure_no_query(&params)?;
            if cmd.body.is_some() {
                return Err(invalid_body(
                    "POST /cache/fakeip/flush does not accept a request body",
                ));
            }
            (CoreRoute::FlushFakeIpCache, String::new(), None)
        }
        (["rules"], m) => {
            if m != CoreMethod::Get {
                return Err(method_denied("only GET is allowed on /rules"));
            }
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (CoreRoute::Rules, String::new(), None)
        }
        (["traffic"], m) => {
            if m != CoreMethod::Get {
                return Err(method_denied("only GET is allowed on /traffic"));
            }
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (CoreRoute::Traffic, String::new(), None)
        }
        (["memory"], m) => {
            if m != CoreMethod::Get {
                return Err(method_denied("only GET is allowed on /memory"));
            }
            ensure_no_query(&params)?;
            ensure_no_body(&cmd.body)?;
            (CoreRoute::Memory, String::new(), None)
        }
        (["logs"], m) => {
            if m != CoreMethod::Get {
                return Err(method_denied("only GET is allowed on /logs"));
            }
            ensure_no_body(&cmd.body)?;
            let (q, level) = validate_logs_query(&params)?;
            (CoreRoute::Logs { level }, q, None)
        }
        _ => return Err(route_denied("route is not on the service allowlist")),
    };

    Ok(ValidatedCoreRequest {
        method: cmd.method,
        route,
        path: canon_path,
        query,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn delay_cmd(path: &str, query: &str) -> CoreRequestCommand {
        CoreRequestCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 1,
            core_generation: Uuid::new_v4(),
            method: CoreMethod::Get,
            path: path.to_string(),
            query: query.to_string(),
            body: None,
        }
    }

    #[test]
    fn expected_status_validation_accepts_valid_and_rejects_malformed() {
        for valid in ["204", "200", "200-399", "200/204/301-302/401/404", "*"] {
            assert_eq!(validate_expected_status(valid).unwrap(), valid);
        }
        for invalid in [
            "",
            "   ",
            "99",
            "600",
            "400-200",
            "200-",
            "-200",
            "200--300",
            "200//204",
            "200;drop",
            "*200",
            "200/201/202/203/204/205/206/207/208/209/210/211/212/213/214/215/216",
        ] {
            assert!(
                validate_expected_status(invalid).is_err(),
                "expected invalid: {invalid}"
            );
        }
    }

    #[test]
    fn delay_route_accepts_optional_expected_query_param() {
        let with_expected = delay_cmd(
            "/proxies/NodeA/delay",
            "url=https%3A%2F%2Fapi.openai.com&timeout=5000&expected=200%2F204%2F401%2F404",
        );
        let validated = with_expected.validate().expect("valid delay with expected");
        assert!(validated.query.contains("expected=200%2F204%2F401%2F404"));

        let bad_expected = delay_cmd(
            "/group/Proxy/delay",
            "url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000&expected=999",
        );
        assert!(bad_expected.validate().is_err());
    }
}
