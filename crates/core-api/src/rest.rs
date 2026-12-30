use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use url::Url;

use crate::error::{ApiError, ApiErrorKind};

/// Path-segment percent-encoding set. Spaces become `%20` (never `+`), `/` becomes `%2F`, `%` becomes
/// `%25`, and `+` becomes `%2B` so neither routers nor form-style decoders can misinterpret names
/// (design §7). Unreserved characters stay literal.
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

fn validated_segment(value: &str) -> Result<String, ApiError> {
    if value.is_empty() || value == "." || value == ".." {
        return Err(ApiErrorKind::InvalidPathEncoding.into());
    }
    Ok(encode_segment(value))
}

pub fn version_path() -> String {
    "/version".to_string()
}

pub fn configs_path() -> String {
    "/configs".to_string()
}

pub fn fakeip_flush_path() -> String {
    "/cache/fakeip/flush".to_string()
}

pub fn proxies_path() -> String {
    "/proxies".to_string()
}

pub fn rules_path() -> String {
    "/rules".to_string()
}

pub fn connections_path() -> String {
    "/connections".to_string()
}

pub fn connection_path(id: &str) -> Result<String, ApiError> {
    Ok(format!("/connections/{}", validated_segment(id)?))
}

pub fn proxy_providers_path() -> String {
    "/providers/proxies".to_string()
}

pub fn proxy_provider_path(name: &str) -> Result<String, ApiError> {
    Ok(format!("/providers/proxies/{}", validated_segment(name)?))
}

pub fn proxy_provider_healthcheck_path(name: &str) -> Result<String, ApiError> {
    Ok(format!(
        "/providers/proxies/{}/healthcheck",
        validated_segment(name)?
    ))
}

pub fn rule_providers_path() -> String {
    "/providers/rules".to_string()
}

pub fn rule_provider_path(name: &str) -> Result<String, ApiError> {
    Ok(format!("/providers/rules/{}", validated_segment(name)?))
}

pub fn traffic_path() -> String {
    "/traffic".to_string()
}

pub fn memory_path() -> String {
    "/memory".to_string()
}

pub fn logs_path() -> String {
    "/logs".to_string()
}

pub fn logs_query(level: Option<crate::types::LogLevel>) -> String {
    match level {
        Some(level) => {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("level", level.as_str())
                .finish();
            format!("?{query}")
        }
        None => String::new(),
    }
}

pub fn websocket_url(base: &Url, path: &str, query: &str) -> Result<Url, ApiError> {
    let mut url = endpoint_url(base, &format!("{path}{query}"))?;
    url.set_scheme("ws")
        .map_err(|_| ApiError::from(ApiErrorKind::InvalidControllerUrl))?;
    if let Some(url::Host::Domain(domain)) = url.host()
        && domain.eq_ignore_ascii_case("localhost")
    {
        url.set_host(Some("127.0.0.1"))
            .map_err(|_| ApiError::from(ApiErrorKind::InvalidControllerUrl))?;
    }
    Ok(url)
}

pub fn select_proxy_path(group: &str) -> Result<String, ApiError> {
    Ok(format!("/proxies/{}", validated_segment(group)?))
}

pub fn node_delay_path(name: &str) -> Result<String, ApiError> {
    Ok(format!("/proxies/{}/delay", validated_segment(name)?))
}

pub fn group_delay_path(group: &str) -> Result<String, ApiError> {
    Ok(format!("/group/{}/delay", validated_segment(group)?))
}

pub fn reload_configs_query(force: bool) -> String {
    if force {
        "?force=true".to_string()
    } else {
        String::new()
    }
}

pub fn delay_query(test_url: &str, timeout_ms: u32) -> String {
    delay_query_with_expected(test_url, timeout_ms, None)
}

pub fn delay_query_with_expected(
    test_url: &str,
    timeout_ms: u32,
    expected: Option<&str>,
) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("url", test_url)
        .append_pair("timeout", &timeout_ms.to_string());
    if let Some(expected) = expected.map(str::trim).filter(|s| !s.is_empty()) {
        serializer.append_pair("expected", expected);
    }
    format!("?{}", serializer.finish())
}

pub fn endpoint_url(base: &Url, path_and_query: &str) -> Result<Url, ApiError> {
    let base_str = base.as_str().trim_end_matches('/');
    Url::parse(&format!("{base_str}{path_and_query}"))
        .map_err(|_| ApiErrorKind::InvalidControllerUrl.into())
}

pub fn validate_controller_base(url: &Url) -> Result<(), ApiError> {
    if url.scheme() != "http"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ApiErrorKind::InvalidControllerUrl.into());
    }
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if !loopback {
        return Err(ApiErrorKind::InvalidControllerUrl.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use percent_encoding::percent_decode_str;

    #[test]
    fn path_segments_round_trip_special_characters() {
        let names = [
            "香港 01",
            "name with space and + plus",
            "slash/inside",
            "emoji 🚀 测试",
            "100% literal %2F %20",
            "q?uery#fragment",
            "...",
            "..hidden",
            "a\\b:c",
        ];
        for name in names {
            let encoded = encode_segment(name);
            assert!(!encoded.contains('/'), "slash leaked in {encoded}");
            assert!(!encoded.contains(' '), "raw space leaked in {encoded}");
            let decoded = percent_decode_str(&encoded).decode_utf8().unwrap();
            assert_eq!(decoded, name, "round trip failed for {name:?}");
            let url = endpoint_url(
                &Url::parse("http://127.0.0.1:19090").unwrap(),
                &format!("{}/delay", select_proxy_path(name).unwrap()),
            )
            .unwrap();
            let segments: Vec<_> = url.path_segments().unwrap().collect();
            assert_eq!(segments[1], encode_segment(name));
            let decoded_seg = percent_decode_str(segments[segments.len() - 2])
                .decode_utf8()
                .unwrap()
                .into_owned();
            assert_eq!(
                decoded_seg, name,
                "Url decoded segment mismatch for {name:?}: {segments:?}"
            );
        }
        assert!(encode_segment("").is_empty());
        assert!(select_proxy_path("").is_err());
        assert!(node_delay_path("").is_err());
        assert!(group_delay_path("").is_err());
        assert!(connection_path("").is_err());
        assert!(proxy_provider_path("").is_err());
        assert!(proxy_provider_healthcheck_path("").is_err());
    }

    #[test]
    fn query_encoding_uses_form_rules_not_path_rules() {
        let q = delay_query("http://www.example.com/generate_204?a=b c+d", 5000);
        assert!(q.starts_with("?url="));
        assert!(q.contains("timeout=5000"));
        assert!(!q.contains("c+d"));
        assert!(q.contains("c%2Bd") || q.contains("c++d") || q.contains("b+c%2Bd"));
        let parsed = Url::parse(&format!("http://127.0.0.1:19090/group/x/delay{q}")).unwrap();
        let pairs: Vec<_> = parsed.query_pairs().into_owned().collect();
        assert_eq!(
            pairs,
            vec![
                (
                    "url".to_string(),
                    "http://www.example.com/generate_204?a=b c+d".to_string()
                ),
                ("timeout".to_string(), "5000".to_string())
            ]
        );

        let q_expected =
            delay_query_with_expected("https://api.openai.com", 4000, Some("200/204/401/404"));
        let parsed_exp = Url::parse(&format!(
            "http://127.0.0.1:19090/proxies/n/delay{q_expected}"
        ))
        .unwrap();
        let exp_pairs: Vec<_> = parsed_exp.query_pairs().into_owned().collect();
        assert_eq!(
            exp_pairs,
            vec![
                ("url".to_string(), "https://api.openai.com".to_string()),
                ("timeout".to_string(), "4000".to_string()),
                ("expected".to_string(), "200/204/401/404".to_string()),
            ]
        );
        assert_eq!(
            delay_query_with_expected("https://api.openai.com", 4000, Some("   ")),
            delay_query("https://api.openai.com", 4000)
        );
    }

    #[test]
    fn dot_traversal_segments_rejected() {
        assert!(select_proxy_path(".").is_err());
        assert!(select_proxy_path("..").is_err());
        assert!(node_delay_path("..").is_err());
        assert!(group_delay_path(".").is_err());
    }

    #[test]
    fn new_endpoint_paths_and_websocket_urls_are_encoded() {
        assert_eq!(connections_path(), "/connections");
        assert_eq!(proxy_providers_path(), "/providers/proxies");
        assert_eq!(traffic_path(), "/traffic");
        assert_eq!(memory_path(), "/memory");
        assert_eq!(
            logs_query(Some(crate::types::LogLevel::Info)),
            "?level=info"
        );
        assert_eq!(logs_query(None), "");
        let provider = proxy_provider_path("prov / + 香港").unwrap();
        assert_eq!(
            percent_decode_str(provider.strip_prefix("/providers/proxies/").unwrap())
                .decode_utf8()
                .unwrap(),
            "prov / + 香港"
        );
        assert!(proxy_provider_healthcheck_path("..").is_err());
        assert_eq!(rule_providers_path(), "/providers/rules");
        assert!(rule_provider_path("").is_err());
        assert!(rule_provider_path(".").is_err());
        assert!(rule_provider_path("..").is_err());
        assert_eq!(
            rule_provider_path("规则 / + %").unwrap(),
            "/providers/rules/%E8%A7%84%E5%88%99%20%2F%20%2B%20%25"
        );
        assert!(connection_path(".").is_err());
        let ws = websocket_url(
            &Url::parse("http://localhost:19090").unwrap(),
            &logs_path(),
            &logs_query(Some(crate::types::LogLevel::Debug)),
        )
        .unwrap();
        assert_eq!(ws.scheme(), "ws");
        assert_eq!(ws.host_str(), Some("127.0.0.1"));
        assert_eq!(ws.path(), "/logs");
        assert_eq!(ws.query(), Some("level=debug"));
    }

    #[test]
    fn controller_base_must_be_loopback_http() {
        assert!(validate_controller_base(&Url::parse("http://127.0.0.1:19090").unwrap()).is_ok());
        assert!(validate_controller_base(&Url::parse("http://[::1]:19090").unwrap()).is_ok());
        assert!(validate_controller_base(&Url::parse("http://localhost:19090").unwrap()).is_ok());
        for bad in [
            "http://192.168.1.10:19090",
            "http://example.com:19090",
            "https://127.0.0.1:19090",
            "http://127.0.0.1:19090/?x=1",
        ] {
            assert!(
                validate_controller_base(&Url::parse(bad).unwrap()).is_err(),
                "{bad}"
            );
        }
    }
}
