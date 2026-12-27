use super::*;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

const SAMPLE_YAML: &str = "proxies:\n  - name: NodeA\n    type: ss\n    server: example.com\n    port: 8388\n    cipher: aes-256-gcm\n    password: secret-pw\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [NodeA]\nrules:\n  - MATCH,Proxy\n";

#[test]
fn parses_valid_mihomo_yaml_without_dropping_fields() {
    let norm = parse_subscription(SAMPLE_YAML.as_bytes(), &ParseLimits::default()).unwrap();
    assert_eq!(norm.format(), SourceFormat::MihomoYaml);
    assert_eq!(norm.proxy_count(), 1);
    assert_eq!(norm.skipped_count(), 0);
    assert_eq!(
        norm.value().get("rules").unwrap()[0].as_str(),
        Some("MATCH,Proxy")
    );
    assert!(norm.yaml().contains("secret-pw"));
    let dbg = format!("{:?}", norm);
    assert!(!dbg.contains("secret-pw"));

    let err = parse_subscription(b"proxies:\n  - name: ok\n", &ParseLimits::default()).unwrap_err();
    assert!(matches!(
        err,
        ParseError::InvalidStructure {
            entry_index: Some(0),
            ..
        }
    ));
}

#[test]
fn provider_only_yaml_is_valid() {
    let yaml = "proxy-providers:\n  airport:\n    type: http\n    url: https://provider.example/sub\n    interval: 3600\n    path: ./providers/airport.yaml\n";
    let norm = parse_subscription(yaml.as_bytes(), &ParseLimits::default()).unwrap();
    assert_eq!(norm.format(), SourceFormat::MihomoYaml);
    assert_eq!(norm.proxy_count(), 0);
    assert_eq!(norm.skipped_count(), 0);
    assert!(
        norm.value()
            .get("proxy-providers")
            .unwrap()
            .get("airport")
            .is_some()
    );
}

#[test]
fn base64_and_base64url_subscriptions_and_partial_skips() {
    let links = "ss://YWVzLTI1Ni1nY206cDE=@h1.example.com:8388#N1\nnot-a-link-line\nwireguard://secretpw@h2:51820#W\n";
    let b64 = STANDARD.encode(links.as_bytes());
    let norm = parse_subscription(b64.as_bytes(), &ParseLimits::default()).unwrap();
    assert_eq!(norm.format(), SourceFormat::ShareLinks);
    assert_eq!(norm.imported_count(), 1);
    assert_eq!(norm.skipped_count(), 2);
    assert_eq!(norm.skipped()[0].line, 2);
    assert_eq!(norm.skipped()[1].line, 3);

    let b64url = URL_SAFE_NO_PAD.encode(links.as_bytes());
    let norm2 = parse_subscription(b64url.as_bytes(), &ParseLimits::default()).unwrap();
    assert_eq!(norm2.imported_count(), 1);

    let b64_of_yaml = STANDARD.encode(SAMPLE_YAML.as_bytes());
    let norm3 = parse_subscription(b64_of_yaml.as_bytes(), &ParseLimits::default()).unwrap();
    assert_eq!(norm3.format(), SourceFormat::MihomoYaml);
    assert_eq!(norm3.proxy_count(), 1);

    let raw_links = parse_subscription(links.as_bytes(), &ParseLimits::default()).unwrap();
    assert_eq!(raw_links.imported_count(), 1);
    assert_eq!(raw_links.skipped_count(), 2);
}

#[test]
fn all_unsupported_links_fail_without_producing_config() {
    let links = "wireguard://secretpw@h:51820#1\nssr://u:p@h2:443#2\n";
    let err = parse_subscription(links.as_bytes(), &ParseLimits::default()).unwrap_err();
    match err {
        ParseError::NoUsableNodes {
            skipped_count,
            skipped,
        } => {
            assert_eq!(skipped_count, 2);
            assert_eq!(skipped.len(), 2);
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn empty_and_malformed_inputs_have_clear_errors() {
    assert_eq!(
        parse_subscription(b"", &ParseLimits::default()).unwrap_err(),
        ParseError::EmptyResponse
    );
    assert_eq!(
        parse_subscription(b"  \n\t \r\n", &ParseLimits::default()).unwrap_err(),
        ParseError::EmptyResponse
    );
    assert_eq!(
        parse_subscription(&[0xff, 0xfe, 0x80], &ParseLimits::default()).unwrap_err(),
        ParseError::InvalidUtf8
    );
    assert!(parse_subscription(b"proxies: [unclosed\n  bad", &ParseLimits::default()).is_err());
    let garbage_b64 = STANDARD.encode(b"hello world this is not a link");
    let err = parse_subscription(garbage_b64.as_bytes(), &ParseLimits::default()).unwrap_err();
    assert!(matches!(err, ParseError::NoUsableNodes { .. }));
    let err2 = parse_subscription(b"{ definitely : [broken", &ParseLimits::default()).unwrap_err();
    assert!(matches!(
        err2,
        ParseError::InvalidYaml { .. } | ParseError::InvalidSubscription
    ));
}

#[test]
fn yaml_depth_node_and_size_limits() {
    let deep_yaml = format!("{}leaf{}", "[".repeat(40), "]".repeat(40));
    let limits = ParseLimits {
        max_yaml_depth: 16,
        ..ParseLimits::default()
    };
    let doc = format!("proxies: []\nextra: {deep_yaml}\n");
    assert_eq!(
        parse_subscription(doc.as_bytes(), &limits).unwrap_err(),
        ParseError::YamlTooDeep { max_depth: 16 }
    );

    let many_nodes = format!("proxies: []\nlist: [{}]\n", vec!["1"; 500].join(", "));
    let limits2 = ParseLimits {
        max_yaml_nodes: 100,
        ..ParseLimits::default()
    };
    assert_eq!(
        parse_subscription(many_nodes.as_bytes(), &limits2).unwrap_err(),
        ParseError::YamlTooManyNodes { max_nodes: 100 }
    );

    let limits3 = ParseLimits {
        max_input_bytes: 16,
        ..ParseLimits::default()
    };
    assert_eq!(
        parse_subscription(SAMPLE_YAML.as_bytes(), &limits3).unwrap_err(),
        ParseError::InputTooLarge { limit: 16 }
    );

    let very_deep = format!(
        "proxies: []\nextra: {}x{}\n",
        "[".repeat(500),
        "]".repeat(500)
    );
    assert!(parse_subscription(very_deep.as_bytes(), &ParseLimits::default()).is_err());
}

#[test]
fn vless_fields_in_subscription_yaml_and_skips_are_explicit() {
    let links = [
        "vless://u1@v.example.com:443?type=tcp&security=tls&encryption=none&allowInsecure=1#Keep",
        "vless://u2@v.example.com:443?type=tcp&security=tls&encryption=nonstandard-superkey-xyz#SkipEnc",
    ]
    .join("\n");
    let b64 = base64::engine::general_purpose::STANDARD.encode(links.as_bytes());
    let norm = parse_subscription(b64.as_bytes(), &ParseLimits::default()).unwrap();
    assert_eq!(norm.imported_count(), 1);
    assert_eq!(norm.skipped_count(), 1);
    assert!(norm.yaml().contains("skip-cert-verify: true"));
    let reparsed: Value = serde_norway::from_str(norm.yaml()).unwrap();
    assert_eq!(
        reparsed
            .get("proxies")
            .and_then(Value::as_sequence)
            .and_then(|seq| seq.first())
            .and_then(|p| p.get("skip-cert-verify"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(norm.skipped()[0].reason.contains("encryption"));
    assert!(!norm.skipped()[0].reason.contains("superkey"));
}

#[test]
fn yaml_alias_expansion_hits_node_budget() {
    let mut doc = String::from("n0: &n0 [x]\n");
    for i in 1..9 {
        doc.push_str(&format!("n{i}: &n{i} [*n{}, *n{}]\n", i - 1, i - 1));
    }
    doc.push_str("proxies: []\n");
    let limits = ParseLimits {
        max_yaml_nodes: 500,
        ..ParseLimits::default()
    };
    let err = parse_subscription(doc.as_bytes(), &limits).unwrap_err();
    assert_eq!(err, ParseError::YamlTooManyNodes { max_nodes: 500 });
}

#[test]
fn large_anchor_alias_bomb_rejected_via_subscription_parser() {
    let big = "B".repeat(500 * 1024);
    let mut doc = format!("proxies: []\nanchor: &big {big}\nrefs:\n");
    for _ in 0..2000 {
        doc.push_str("  - *big\n");
    }
    let start = std::time::Instant::now();
    let err = parse_subscription(doc.as_bytes(), &ParseLimits::default()).unwrap_err();
    assert!(
        matches!(err, ParseError::NormalizedTooLarge { .. }),
        "unexpected error: {err:?}"
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn plain_share_links_with_colon_space_fragments_are_not_misparsed_as_yaml() {
    let links = [
        "trojan://pw@a.example.com:443#香港: 专线01",
        "TROJAN://pw2@b.example.com:443#香港: 备用02",
        "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@c.example.com:8388#节点C: 普通",
    ]
    .join("\n");
    let norm = parse_subscription(links.as_bytes(), &ParseLimits::default()).unwrap();
    assert_eq!(norm.format(), SourceFormat::ShareLinks);
    assert_eq!(norm.imported_count(), 3, "skipped: {:?}", norm.skipped());
    assert_eq!(norm.skipped_count(), 0);
    let names: Vec<&str> = norm
        .value()
        .get("proxies")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|p| p.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(names, vec!["香港: 专线01", "香港: 备用02", "节点C: 普通"]);

    let b64 = STANDARD.encode(links.as_bytes());
    let norm_b64 = parse_subscription(b64.as_bytes(), &ParseLimits::default()).unwrap();
    assert_eq!(norm_b64.imported_count(), 3);
    assert_eq!(norm_b64.format(), SourceFormat::ShareLinks);

    let non_mihomo_map = b"foo: bar\nbaz: qux\n";
    let err = parse_subscription(non_mihomo_map, &ParseLimits::default()).unwrap_err();
    assert!(
        matches!(err, ParseError::InvalidStructure { .. }),
        "{err:?}"
    );
}
