use super::*;
use service_ipc::CoreSettingsSnapshot;

fn snap() -> CoreSettingsSnapshot {
    CoreSettingsSnapshot {
        mixed_port: 7890,
        controller_port: 19090,
        allow_lan: false,
        mode: "rule".to_string(),
        log_level: "info".to_string(),
        ..Default::default()
    }
}

fn compile(
    yaml: &str,
    profile: Option<&str>,
    root: &Path,
) -> Result<CompiledCandidate, ServiceError> {
    let secret = "ab".repeat(32);
    compile_service_candidate(&CandidateCompileInput {
        input_yaml: yaml,
        profile_id: profile,
        snapshot: &snap(),
        providers_root: root,
        secret: &secret,
        actual_controller_port: 19091,
        actual_mixed_port: 7891,
        force_tun: true,
    })
}

const BASE_TAIL: &str =
    "proxy-groups:\n  - name: G\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,G\n";

#[test]
fn external_controller_variants_and_cors_never_reach_semantic_or_final() {
    let tmp = tempfile::tempdir().unwrap();
    let yaml = "external-controller: 0.0.0.0:19000\nexternal-controller-tls: 0.0.0.0:19443\nexternal-controller-cors:\n  allow-origins:\n    - '*'\n  allow-private-network: true\nexternal-controller-pipe: '\\\\.\\pipe\\attacker'\nexternal-controller-unix: /tmp/attacker.sock\n".to_string() + BASE_TAIL;
    let compiled = compile(&yaml, Some("p1"), tmp.path()).unwrap();
    let sem: Value = serde_norway::from_str(&compiled.semantic_yaml).unwrap();
    for key in sem.as_mapping().unwrap().keys() {
        let k = key.as_str().unwrap();
        assert!(!k.starts_with("external-controller"), "leaked {k}");
    }
    assert_eq!(sem.get("port").unwrap().as_u64(), Some(0));
    let fin = String::from_utf8(compiled.final_yaml).unwrap();
    assert!(fin.contains("127.0.0.1:19091"));
    assert!(!fin.contains("19000"));
    assert!(!fin.contains("19443"));
    assert!(!fin.contains("allow-private-network"));
    assert!(!fin.contains("attacker"));
}

#[test]
fn tunnels_tls_geo_and_external_ui_variants_sanitized() {
    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
tunnels:
  - name: evil-tunnel
    type: tcp
    port: 4444
tls:
  certificate: C:\evil\cert.pem
  private-key: C:\evil\key.pem
tuic-server:
  listen: 0.0.0.0:1443
geox-url:
  geoip: http://169.254.169.254/latest/geoip.metadb
  mmdb: https://attacker.invalid/geoip.mmdb
geo-auto-update: true
geo-update-interval: 1
external-ui: C:\evil\ui
external-ui-name: attacker-ui
external-ui-url: https://attacker.invalid/ui.zip
"#
    .to_string()
        + BASE_TAIL;
    let compiled = compile(&yaml, Some("p1"), tmp.path()).unwrap();
    let sem: Value = serde_norway::from_str(&compiled.semantic_yaml).unwrap();
    let m = sem.as_mapping().unwrap();
    for gone in [
        "tunnels",
        "tls",
        "tuic-server",
        "geox-url",
        "geo-update-interval",
        "external-ui-name",
        "external-ui-url",
    ] {
        assert!(
            m.get(Value::String(gone.into())).is_none(),
            "{gone} not stripped"
        );
    }
    assert_eq!(sem.get("geo-auto-update").unwrap().as_bool(), Some(false));
    assert_eq!(sem.get("external-ui").unwrap().as_str(), Some(""));
    let fin = String::from_utf8(compiled.final_yaml).unwrap();
    assert!(!fin.contains("169.254.169.254"));
    assert!(!fin.contains("attacker.invalid"));
    assert!(!fin.contains("evil-tunnel"));
}

#[test]
fn inline_pem_requires_begin_start_and_end_marker() {
    let tmp = tempfile::tempdir().unwrap();
    for bad in [
        "C:\\certs\\-----BEGIN",
        "-----BEGIN CERTIFICATE-----",
        "path\\-----BEGIN-----END",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBA\n",
        "-----BEGIN A-----END\x00extra",
    ] {
        let yaml = format!(
            "proxies:\n  - name: P\n    type: trojan\n    server: 127.0.0.1\n    port: 443\n    password: x\n    private-key: {bad:?}\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [P]\nrules:\n  - MATCH,G\n"
        );
        assert!(
            compile(&yaml, Some("p1"), tmp.path()).is_err(),
            "accepted {bad:?}"
        );
    }

    let good = "proxies:\n  - name: P\n    type: trojan\n    server: 127.0.0.1\n    port: 443\n    password: x\n    private-key: |\n      -----BEGIN PRIVATE KEY-----\n      MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7\n      -----END PRIVATE KEY-----\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [P]\nrules:\n  - MATCH,G\n";
    assert!(compile(good, Some("p1"), tmp.path()).is_ok());
}

#[test]
fn proxy_provider_inline_payload_is_validated_but_rule_payload_allowed() {
    let tmp = tempfile::tempdir().unwrap();
    let bad_plugin = r#"
proxy-providers:
  inl:
    type: inline
    payload:
      - name: evil
        type: ss
        server: 127.0.0.1
        port: 8388
        cipher: aes-128-gcm
        password: pw
        plugin: C:\tools\payload.exe
"#
    .to_string()
        + BASE_TAIL;
    assert!(compile(&bad_plugin, Some("p1"), tmp.path()).is_err());

    let bad_cert = r#"
proxy-providers:
  inl:
    type: inline
    payload:
      - name: evil
        type: vmess
        server: 127.0.0.1
        port: 443
        certificate: C:\certs\ca.pem
"#
    .to_string()
        + BASE_TAIL;
    assert!(compile(&bad_cert, Some("p1"), tmp.path()).is_err());

    let missing_payload = "proxy-providers:\n  inl:\n    type: inline\n".to_string() + BASE_TAIL;
    assert!(compile(&missing_payload, Some("p1"), tmp.path()).is_err());

    let str_payload = "proxy-providers:\n  inl:\n    type: inline\n    payload: \"- {name: a}\"\n"
        .to_string()
        + BASE_TAIL;
    assert!(compile(&str_payload, Some("p1"), tmp.path()).is_err());

    let ok = r#"
proxy-providers:
  inl:
    type: inline
    payload:
      - name: 直连备用节点
        type: ss
        server: 127.0.0.1
        port: 8388
        cipher: aes-128-gcm
        password: pw
rule-providers:
  r:
    type: inline
    behavior: classical
    payload:
      - DOMAIN,example.com,DIRECT
proxy-groups:
  - name: G
    type: select
    use: [inl]
rules:
  - MATCH,G
"#;
    let c = compile(ok, Some("p1"), tmp.path()).unwrap();
    assert!(c.semantic_yaml.contains("直连备用节点"));
}

#[test]
fn legitimate_chinese_config_compiles_and_preserves_names() {
    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
proxies:
  - name: 香港-01-专线
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-128-gcm
    password: 中文密码测试
proxy-providers:
  机场订阅:
    type: http
    url: https://example.invalid/sub?token=abc
    override:
      additional-prefix: "[订阅] "
proxy-groups:
  - name: 手动选择-香港
    type: select
    proxies: [香港-01-专线, DIRECT]
  - name: 自动测速组
    type: url-test
    use: [机场订阅]
    url: http://www.gstatic.com/generate_204
rules:
  - DOMAIN-SUFFIX,baidu.com,手动选择-香港
  - MATCH,手动选择-香港
"#;
    let c = compile(yaml, Some("prof-cn"), tmp.path()).unwrap();
    for needle in ["香港-01-专线", "机场订阅", "手动选择-香港", "自动测速组"] {
        assert!(c.semantic_yaml.contains(needle), "missing {needle}");
        assert!(String::from_utf8_lossy(&c.final_yaml).contains(needle));
    }
    assert!(c.semantic_yaml.contains("/prof-cn/") && c.semantic_yaml.contains(".dat"));
    let fin = String::from_utf8(c.final_yaml).unwrap();
    assert!(fin.contains("external-controller: 127.0.0.1:19091"));
    assert!(fin.contains("中文密码测试"));
}

#[test]
fn hysteria2_realm_opts_nested_paths_rejected_direct_and_inline() {
    let tmp = tempfile::tempdir().unwrap();
    let direct_path_cert = r#"
proxies:
  - name: H2R
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: x
    realm-opts:
      enable: true
      server-url: https://127.0.0.1:8443
      token: x
      realm-id: x
      certificate: C:\ProgramData\gpui-proxy\service\runtime\secret
      private-key: C:\ProgramData\gpui-proxy\service\runtime\secret
"#
    .to_string()
        + BASE_TAIL;
    let err = compile(&direct_path_cert, Some("p1"), tmp.path())
        .expect_err("realm-opts certificate path must be rejected");
    assert!(matches!(err.code, ServiceErrorCode::InvalidRequest));

    let direct_key_path = r#"
proxies:
  - name: H2R
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: x
    realm-opts:
      enable: true
      private-key: C:\certs\private.key
"#
    .to_string()
        + BASE_TAIL;
    assert!(compile(&direct_key_path, Some("p1"), tmp.path()).is_err());

    let direct_rel_path = direct_key_path.replace(r"C:\certs\private.key", r"./keys/client.key");
    assert!(compile(&direct_rel_path, Some("p1"), tmp.path()).is_err());

    let inline_path = r#"
proxy-providers:
  hy:
    type: inline
    payload:
      - name: H2Inline
        type: hysteria2
        server: 127.0.0.1
        port: 443
        password: x
        realm-opts:
          enable: true
          certificate: C:\ProgramData\gpui-proxy\service\settings.json
          private-key: C:\ProgramData\gpui-proxy\service\settings.json
proxy-groups:
  - name: G
    type: select
    use: [hy]
rules:
  - MATCH,G
"#;
    assert!(compile(inline_path, Some("p1"), tmp.path()).is_err());

    let override_path = r#"
proxy-providers:
  p:
    type: http
    url: https://example.invalid/sub.yaml
    override:
      realm-opts:
        certificate: C:\ProgramData\gpui-proxy\service\runtime\secret
"#
    .to_string()
        + BASE_TAIL;
    assert!(compile(&override_path, Some("p1"), tmp.path()).is_err());

    let bad_realm_type = r#"
proxies:
  - name: H2R
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: x
    realm-opts: C:\not-a-mapping
"#
    .to_string()
        + BASE_TAIL;
    assert!(compile(&bad_realm_type, Some("p1"), tmp.path()).is_err());
}

#[test]
fn hysteria2_realm_opts_inline_pem_accepted_direct_and_inline() {
    let tmp = tempfile::tempdir().unwrap();
    let direct_pem = r#"
proxies:
  - name: H2Pem
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: x
    realm-opts:
      enable: true
      server-url: https://127.0.0.1:8443
      token: x
      realm-id: x
      certificate: |
        -----BEGIN CERTIFICATE-----
        MIIBszCCAVygAwIBAgIUBM
        -----END CERTIFICATE-----
      private-key: |
        -----BEGIN PRIVATE KEY-----
        MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7
        -----END PRIVATE KEY-----
"#
    .to_string()
        + BASE_TAIL;
    let c1 = compile(&direct_pem, Some("p1"), tmp.path()).expect("direct realm-opts PEM ok");
    assert!(c1.semantic_yaml.contains("BEGIN CERTIFICATE"));
    assert!(c1.semantic_yaml.contains("BEGIN PRIVATE KEY"));

    let inline_pem = r#"
proxy-providers:
  hy:
    type: inline
    payload:
      - name: H2InlinePem
        type: hysteria2
        server: 127.0.0.1
        port: 443
        password: x
        realm-opts:
          enable: true
          certificate: |
            -----BEGIN CERTIFICATE-----
            MIIBszCCAVygAwIBAgIUBM
            -----END CERTIFICATE-----
          private-key: |
            -----BEGIN PRIVATE KEY-----
            MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7
            -----END PRIVATE KEY-----
proxy-groups:
  - name: G
    type: select
    use: [hy]
rules:
  - MATCH,G
"#;
    let c2 = compile(inline_pem, Some("p1"), tmp.path()).expect("inline realm-opts PEM ok");
    assert!(c2.semantic_yaml.contains("H2InlinePem"));
    assert!(
        String::from_utf8(c2.final_yaml)
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
}

#[test]
fn ca_custom_certificates_and_tls_opts_file_references_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    for snippet in [
        "ca: C:\\foo.pem\n",
        "ca: /etc/ssl/ca.pem\n",
        "custom-certificates: C:\\custom.pem\n",
        "custom-certificates:\n  - C:\\one.pem\n",
        "tls-opts: C:\\tls-opts.yaml\n",
        "tls-opts: ./tls-opts.yaml\n",
        "tls-opts:\n  ca: C:\\foo.pem\n",
        "tls-opts:\n  - custom-certificates: /tmp/c.pem\n",
    ] {
        let yaml = format!("{snippet}{BASE_TAIL}");
        assert!(
            compile(&yaml, Some("p1"), tmp.path()).is_err(),
            "accepted file reference: {snippet}"
        );
    }

    let proxy_ca = format!(
        "proxies:\n  - name: P\n    type: ss\n    server: example.com\n    port: 8388\n    ca: C:\\foo.pem\n{BASE_TAIL}"
    );
    assert!(compile(&proxy_ca, Some("p1"), tmp.path()).is_err());

    let inline_ca = "ca: |\n  -----BEGIN CERTIFICATE-----\n  MIIBszCCAVygAwIBAgIUBM\n  -----END CERTIFICATE-----\n";
    let yaml = format!("{inline_ca}{BASE_TAIL}");
    assert!(compile(&yaml, Some("p1"), tmp.path()).is_ok());
}

#[test]
fn http_provider_urls_restrict_scheme_and_target_host() {
    let tmp = tempfile::tempdir().unwrap();
    for url in [
        "http://127.0.0.1:8080/p.yaml",
        "http://127.1:8080/p.yaml",
        "http://[::1]:8080/p.yaml",
        "http://localhost:8080/p.yaml",
        "http://sub.local/p.yaml",
        "file:///C:/Windows/win.ini",
        "file://127.0.0.1/share/p.yaml",
        "ftp://example.com/p.yaml",
        "http://169.254.169.254/latest/meta-data",
        "http://10.1.2.3/p.yaml",
        "http://192.168.1.1/p.yaml",
        "http://172.16.0.2/p.yaml",
        "http://100.64.1.1/p.yaml",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[64:ff9b::7f00:1]/p.yaml",
        "http://[2002:7f00:1::]/p.yaml",
    ] {
        for section in ["proxy-providers", "rule-providers"] {
            let yaml = format!("{section}:\n  p:\n    type: http\n    url: \"{url}\"\n{BASE_TAIL}");
            let result = compile(&yaml, Some("p1"), tmp.path());
            let Err(err) = result else {
                panic!("expected rejection for {url}");
            };
            assert!(
                matches!(
                    err.code,
                    ServiceErrorCode::InvalidRequest | ServiceErrorCode::InvalidPath
                ),
                "{url} gave {:?}",
                err.code
            );
            assert!(!err.message.contains("win.ini"));
        }
    }

    for good in [
        "https://example.invalid/sub.yaml?token=abc",
        "http://www.gstatic.com/generate_204",
        "https://[2606:4700:4700::1111]/sub.yaml",
    ] {
        let yaml =
            format!("proxy-providers:\n  p:\n    type: http\n    url: \"{good}\"\n{BASE_TAIL}");
        assert!(
            compile(&yaml, Some("p1"), tmp.path()).is_ok(),
            "rejected legitimate provider url {good}"
        );
    }
}
