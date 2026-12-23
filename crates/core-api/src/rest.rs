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
    if value == "." || value == ".." {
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

pub fn proxies_path() -> String {
    "/proxies".to_string()
}

pub fn rules_path() -> String {
    "/rules".to_string()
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
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("url", test_url)
        .append_pair("timeout", &timeout_ms.to_string())
        .finish();
    format!("?{encoded}")
}

pub fn endpoint_url(base: &Url, path_and_query: &str) -> Result<Url, ApiError> {
    let base_str = base.as_str().trim_end_matches('/');
    Url::parse(&format!("{base_str}{path_and_query}"))
        .map_err(|_| ApiErrorKind::InvalidControllerUrl.into())
}

pub fn validate_controller_base(url: &Url) -> Result<(), ApiError> {
    if url.scheme() != "http" || url.query().is_some() || url.fragment().is_some() {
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
            "",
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
    }

    #[test]
    fn dot_traversal_segments_rejected() {
        assert!(select_proxy_path(".").is_err());
        assert!(select_proxy_path("..").is_err());
        assert!(node_delay_path("..").is_err());
        assert!(group_delay_path(".").is_err());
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
