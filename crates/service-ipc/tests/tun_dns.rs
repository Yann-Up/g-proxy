// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use service_ipc::tun_dns::{
    DEFAULT_FAKE_IP_FILTER, MAX_FAKE_IP_FILTER_APPEND, MAX_UPSTREAM_DNS,
    validate_fake_ip_filter_entry, validate_upstream_dns_entry,
};
use service_ipc::{
    CoreMethod, CoreRequestCommand, CoreRoute, CoreSettingsSnapshot, ServiceErrorCode,
    validate_core_request,
};
use uuid::Uuid;

fn core_cmd(
    method: CoreMethod,
    path: &str,
    query: &str,
    body: Option<Value>,
) -> CoreRequestCommand {
    CoreRequestCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        core_generation: Uuid::new_v4(),
        method,
        path: path.to_string(),
        query: query.to_string(),
        body,
    }
}

#[test]
fn default_baseline_is_documented_bounded_deduplicated_and_valid() {
    assert_eq!(DEFAULT_FAKE_IP_FILTER.len(), 16);
    assert!(DEFAULT_FAKE_IP_FILTER.len() <= MAX_FAKE_IP_FILTER_APPEND);
    let mut seen = std::collections::BTreeSet::new();
    for entry in DEFAULT_FAKE_IP_FILTER {
        assert!(seen.insert(entry.to_ascii_lowercase()), "duplicate {entry}");
        validate_fake_ip_filter_entry(entry).unwrap();
    }
    for required in [
        "time.windows.com",
        "pool.ntp.org",
        "dns.msftncsi.com",
        "+.lan",
        "+.local",
        "localhost.ptlogin2.qq.com",
    ] {
        assert!(
            DEFAULT_FAKE_IP_FILTER.contains(&required),
            "missing {required}"
        );
    }
    // Narrow host/suffix exceptions only, never whole-vendor bypasses in defaults.
    for forbidden_broad in ["+.qq.com", "*.qq.com", "+.google.com", "*.com", "+.cn"] {
        assert!(!DEFAULT_FAKE_IP_FILTER.contains(&forbidden_broad));
    }
    for public_suffix in ["*.com", "+.cn"] {
        assert!(validate_fake_ip_filter_entry(public_suffix).is_err());
    }
}

#[test]
fn fake_ip_filter_syntax_accepts_valid_patterns_and_rejects_broad_or_injection() {
    for valid in [
        "example.com",
        "sub.example.co.uk",
        "*.example.com",
        "+.example.com",
        "+.lan",
        "+.local",
        "*.lan",
        "localhost",
        "xn--fiqs8s.example",
        "localhost.ptlogin2.qq.com",
        "*.n.n.srv.nintendo.net",
        "foo.*.example.com",
    ] {
        assert!(
            validate_fake_ip_filter_entry(valid).is_ok(),
            "expected valid: {valid}"
        );
    }

    for invalid in [
        "",
        "*",
        "+",
        "+.",
        "*.",
        ".",
        "..",
        ".example.com",
        "example.com.",
        "a..b",
        "com",
        "lan",
        "*.com",
        "+.com",
        "+.cn",
        "+.co.uk",
        "*.co.uk",
        "foo+bar.com",
        "sub.+.example.com",
        "foo*bar.com",
        "foo.+bar.example",
    ] {
        assert!(
            validate_fake_ip_filter_entry(invalid).is_err(),
            "expected invalid: {invalid}"
        );
    }

    for injection in [
        "http://example.com",
        "https://example.com/dns-query",
        "example.com:53",
        "example.com/path",
        "example.com?x=1",
        "example.com#frag",
        "user@example.com",
        "geosite:cn",
        "rule-set:foo",
        " example.com",
        "example.com ",
        "exa mple.com",
        "example.com\n",
        "example.com\r\ninjected: true",
        "example.com\0",
        "例子.中国",
        "192.168.1.1",
        "-bad.example.com",
        "bad-.example.com",
        "foo.*",
    ] {
        assert!(
            validate_fake_ip_filter_entry(injection).is_err(),
            "expected injection/invalid rejection: {injection:?}"
        );
    }

    let long_label = format!("{}.com", "a".repeat(64));
    let long_entry = format!("{}.example.com", "a".repeat(250));
    let numeric_tld = "node.123";
    assert!(validate_fake_ip_filter_entry(&long_label).is_err());
    assert!(validate_fake_ip_filter_entry(&long_entry).is_err());
    assert!(validate_fake_ip_filter_entry(numeric_tld).is_err());
}

#[test]
fn filter_and_dns_list_bounds_are_enforced() {
    let ok_filter: Vec<String> = (0..MAX_FAKE_IP_FILTER_APPEND)
        .map(|i| format!("host{i}.example.com"))
        .collect();
    assert!(service_ipc::tun_dns::validate_fake_ip_filter_append(&ok_filter).is_ok());
    let too_many_filter = vec!["a.example.com".to_string(); MAX_FAKE_IP_FILTER_APPEND + 1];
    assert!(service_ipc::tun_dns::validate_fake_ip_filter_append(&too_many_filter).is_err());

    let ok_dns: Vec<String> = (0..MAX_UPSTREAM_DNS)
        .map(|i| format!("10.0.0.{i}"))
        .collect();
    assert!(service_ipc::tun_dns::validate_upstream_dns_list(&ok_dns).is_ok());
    let too_many_dns = vec!["223.5.5.5".to_string(); MAX_UPSTREAM_DNS + 1];
    assert!(service_ipc::tun_dns::validate_upstream_dns_list(&too_many_dns).is_err());
}

#[test]
fn upstream_dns_accepts_mihomo_schemes_and_rejects_credentials_fragments_ports_and_bad_schemes() {
    for valid in [
        "223.5.5.5",
        "119.29.29.29:53",
        "2001:4860:4860::8888",
        "[2001:4860:4860::8888]:53",
        "udp://223.5.5.5",
        "udp://223.5.5.5:53",
        "tcp://119.29.29.29:53",
        "tls://223.5.5.5:853",
        "tls://dns.example.com",
        "https://dns.alidns.com/dns-query",
        "https://doh.pub/dns-query",
        "quic://dns.adguard-dns.com",
        "system",
        "system://",
        "dhcp://system",
        "router.lan:53",
    ] {
        assert!(
            validate_upstream_dns_entry(valid).is_ok(),
            "expected valid DNS upstream: {valid}"
        );
    }

    for invalid in [
        "",
        "https://user:pass@dns.example.com/dns-query",
        "https://user@dns.example.com/dns-query",
        "udp://:53",
        "https://",
        "https://dns.example.com/dns-query#proxy",
        "https://dns.example.com/dns-query#",
        "https://dns.example.com/dns-query?x=1",
        "ftp://dns.example.com",
        "file:///etc/resolv.conf",
        "gopher://127.0.0.1",
        "http://[::1",
        "udp://example.com:0",
        "udp://example.com:99999",
        "udp://example.com:abc",
        "tls://example.com:853/extra",
        "quic://example.com:443/path",
        "udp://exa mple.com",
        "223.5.5.5\n",
        "udp://223.5.5.5#fragment",
        "https://*.example.com/dns-query",
    ] {
        assert!(
            validate_upstream_dns_entry(invalid).is_err(),
            "expected invalid DNS upstream: {invalid}"
        );
    }
}

#[test]
fn snapshot_defaults_unknown_fields_and_validation_redaction() {
    let legacy = r#"{"mixed_port":7891,"controller_port":19091}"#;
    let snap: CoreSettingsSnapshot = serde_json::from_str(legacy).unwrap();
    assert!(!snap.tun_strict_route && !snap.dns_ipv6);
    assert_eq!(snap.dns_enhanced_mode, "fake-ip");
    assert!(snap.custom_fake_ip_filter.is_empty() && snap.upstream_dns.is_empty());
    snap.validate().unwrap();

    let with_unknown = r#"{"mixed_port":7891,"controller_port":19091,"bogus":1}"#;
    assert!(serde_json::from_str::<CoreSettingsSnapshot>(with_unknown).is_err());

    let mut bad = snap.clone();
    bad.dns_enhanced_mode = "redir_host".into();
    assert!(bad.validate().is_err());
    bad = snap.clone();
    bad.custom_fake_ip_filter = vec!["https://secret.example.com".into()];
    let err = bad.validate().unwrap_err();
    assert_eq!(err.code, ServiceErrorCode::InvalidRequest);
    assert!(!err.message.contains("secret.example.com"));
    assert!(!format!("{bad:?}").contains("secret.example.com"));
}

#[test]
fn fakeip_flush_route_allows_exact_post_and_denies_method_query_body_and_deeper_paths() {
    let ok = validate_core_request(&core_cmd(CoreMethod::Post, "/cache/fakeip/flush", "", None))
        .unwrap();
    assert_eq!(ok.route, CoreRoute::FlushFakeIpCache);
    assert_eq!(ok.path_and_query(), "/cache/fakeip/flush");
    assert!(ok.body.is_none() && ok.query.is_empty());

    let canon_slash = validate_core_request(&core_cmd(
        CoreMethod::Post,
        "/cache/fakeip/flush/",
        "",
        None,
    ))
    .unwrap();
    assert_eq!(canon_slash.path, "/cache/fakeip/flush");

    for method in [
        CoreMethod::Get,
        CoreMethod::Put,
        CoreMethod::Patch,
        CoreMethod::Delete,
        CoreMethod::Head,
        CoreMethod::Options,
    ] {
        let err =
            validate_core_request(&core_cmd(method, "/cache/fakeip/flush", "", None)).unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::MethodDenied);
    }

    for (path, query) in [
        ("/cache/fakeip/flush?force=true", ""),
        ("/cache/fakeip/flush", "force=true"),
        ("/cache/fakeip/flush?foo=bar&foo=baz", ""),
    ] {
        let err =
            validate_core_request(&core_cmd(CoreMethod::Post, path, query, None)).unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::InvalidQuery);
    }

    for body in [Some(json!(null)), Some(json!({})), Some(json!(""))] {
        let err =
            validate_core_request(&core_cmd(CoreMethod::Post, "/cache/fakeip/flush", "", body))
                .unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::InvalidBody);
    }

    for path in [
        "/cache/fakeip/flush/extra",
        "/cache/fakeip",
        "/cache",
        "/cache/fakeip/flush%2Fextra",
        "/cache/fakeip/%2e%2e/flush",
        "/cache/fakeip/flush%00",
    ] {
        assert!(
            validate_core_request(&core_cmd(CoreMethod::Post, path, "", None)).is_err(),
            "path must be denied: {path}"
        );
    }
}
