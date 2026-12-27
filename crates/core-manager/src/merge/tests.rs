use super::*;
use crate::merge::layers::item_name;
use serde_json::json;

fn v(yaml: &str) -> Value {
    serde_norway::from_str(yaml).unwrap()
}

#[test]
fn deep_merge_rules_match_spec() {
    let low = v("a: 1\nmap:\n  x: 1\n  y: 2\nlist: [1, 2, 3]\n");
    let high = v("a: 2\nmap:\n  y: 9\n  z: 3\nlist: [4]\n");
    let merged = deep_merge(&low, &high);
    assert_eq!(
        serde_json::to_value(&merged).unwrap(),
        json!({"a": 2, "map": {"x": 1, "y": 9, "z": 3}, "list": [4]})
    );
}

#[test]
fn directives_insert_dedupe_and_strip_keys() {
    let source = v(
        "proxies:\n  - {name: A, type: ss}\n  - {name: B, type: ss}\n  - {name: C, type: ss}\n\
             proxy-groups:\n  - {name: G1, type: select, proxies: [A, DIRECT]}\n  - {name: G2, type: select, proxies: [B]}\n\
         rules:\n  - DOMAIN,example.com,A\n  - MATCH,Proxy\n",
    );
    let merge = v("prepend-rules:\n  - DOMAIN-SUFFIX,company.com,DIRECT\n\
             append-rules:\n  - DOMAIN-SUFFIX,example.org,DIRECT\n\
             prepend-proxies:\n  - {name: B, type: vmess, tag: high}\n\
             append-proxies:\n  - {name: D, type: ss}\n\
             prepend-proxy-groups:\n  - {name: G2, type: select, proxies: [C]}\n\
             append-proxy-groups:\n  - {name: G3, type: select, proxies: [D]}\n\
         mixed-port: 9999\nallow-lan: true\n");
    let (merged, notices) = apply_merge_layer(&source, &merge).unwrap();
    let m = merged.as_mapping().unwrap();
    for key in EXTENSION_KEYS {
        assert!(!m.contains_key(Value::String(key.into())));
    }
    let rules: Vec<_> = m
        .get("rules")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert_eq!(
        rules,
        vec![
            "DOMAIN-SUFFIX,company.com,DIRECT",
            "DOMAIN,example.com,A",
            "DOMAIN-SUFFIX,example.org,DIRECT",
            "MATCH,Proxy"
        ]
    );
    let proxies = m.get("proxies").unwrap().as_sequence().unwrap();
    assert_eq!(item_name(&proxies[0]), Some("B"));
    assert_eq!(
        proxies[0].get("type").and_then(Value::as_str),
        Some("vmess")
    );
    assert_eq!(item_name(&proxies[1]), Some("A"));
    assert_eq!(item_name(&proxies[2]), Some("C"));
    assert_eq!(item_name(&proxies[3]), Some("D"));
    assert_eq!(proxies.len(), 4);

    let groups = m.get("proxy-groups").unwrap().as_sequence().unwrap();
    assert_eq!(item_name(&groups[0]), Some("G2"));
    assert_eq!(item_name(&groups[1]), Some("G1"));
    assert_eq!(item_name(&groups[2]), Some("G3"));

    assert!(notices.contains(&ConfigNotice::IgnoredMergeOwnedField {
        field: "mixed-port"
    }));
    assert!(notices.contains(&ConfigNotice::IgnoredMergeOwnedField { field: "allow-lan" }));
    assert_eq!(m.get("mixed-port"), None);
    assert_eq!(m.get("allow-lan"), None);
}

#[test]
fn duplicate_directive_names_rejected() {
    let source = v("proxies: []\nrules: [MATCH,DIRECT]\n");
    let dup_within = v("prepend-proxies:\n  - {name: X}\n  - {name: X}\n");
    assert!(matches!(
        apply_merge_layer(&source, &dup_within),
        Err(ConfigError::DuplicateDirectiveName { .. })
    ));
    let dup_across = v("prepend-proxies:\n  - {name: X}\nappend-proxies:\n  - {name: X}\n");
    assert!(matches!(
        apply_merge_layer(&source, &dup_across),
        Err(ConfigError::DuplicateDirectiveName { .. })
    ));
}

#[test]
fn static_reference_and_provider_checks() {
    let bad = v(
        "proxies: [{name: A}]\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [Missing]\n",
    );
    assert!(matches!(
        validate_static_config(&bad),
        Err(ConfigError::InvalidReference { .. })
    ));
    let builtin = v(
        "proxies: []\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [DIRECT, REJECT, GLOBAL]\n",
    );
    assert!(validate_static_config(&builtin).is_ok());

    let dyn_ok = v(
        "proxies: []\nproxy-providers:\n  prov1:\n    type: http\nproxy-groups:\n  - name: G\n    type: select\n    use: [prov1]\n    proxies: [ProviderNodeFromUpstream]\n",
    );
    assert!(validate_static_config(&dyn_ok).is_ok());
    let dyn_bad = v("proxies: []\nproxy-groups:\n  - name: G\n    type: select\n    use: [nope]\n");
    assert!(matches!(
        validate_static_config(&dyn_bad),
        Err(ConfigError::MissingProvider { .. })
    ));
}

#[test]
fn semantic_and_host_layers_enforce_ownership_and_loopback() {
    let source_yaml: String = "mixed-port: 1111\nexternal-controller: 0.0.0.0:9090\nsecret: attacker\ntun:\n  enable: true\n  stack: system\nmode: global\nallow-lan: true\nproxies:\n  - {name: N1, type: ss, server: example.com, port: 8388}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1, DIRECT]}\nrules: [MATCH,Proxy]\n".to_string();
    let settings = CoreSettingsSnapshot {
        mixed_port: 17890,
        controller_port: 29090,
        allow_lan: false,
        mode: "rule".to_string(),
        log_level: "warning".to_string(),
        ..Default::default()
    };
    let (semantic, notices, _) =
        generate_semantic_candidate(Some(&source_yaml), None, &settings, &ParseLimits::default())
            .unwrap();
    assert!(
        !semantic.contains("attacker"),
        "semantic candidate kept source secret"
    );
    let sv: Value = serde_norway::from_str(&semantic).unwrap();
    assert_eq!(sv.get("mixed-port").and_then(Value::as_u64), Some(17890));
    assert_eq!(sv.get("mode").and_then(Value::as_str), Some("rule"));
    assert_eq!(sv.get("allow-lan").and_then(Value::as_bool), Some(false));
    assert_eq!(sv.get("log-level").and_then(Value::as_str), Some("warning"));
    assert_eq!(
        sv.get("tun")
            .unwrap()
            .get("enable")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        sv.get("tun").unwrap().get("stack").and_then(Value::as_str),
        Some("system")
    );
    assert!(sv.get("secret").is_none());
    assert!(sv.get("external-controller").is_none());
    assert!(notices.contains(&ConfigNotice::ForcedOrdinaryNonTun));

    let final_bytes = inject_host_runtime(&semantic, 29091, "local-secret-64").unwrap();
    let fv: Value = serde_norway::from_slice(&final_bytes).unwrap();
    assert_eq!(
        fv.get("external-controller").and_then(Value::as_str),
        Some("127.0.0.1:29091")
    );
    assert_eq!(
        fv.get("secret").and_then(Value::as_str),
        Some("local-secret-64")
    );
    assert_eq!(fv.get("mixed-port").and_then(Value::as_u64), Some(17890));
}

#[test]
fn dangerous_merge_fields_are_sanitized_from_merge_and_source() {
    let source = v(
        "external-controller-tls: 0.0.0.0:9443\nexternal-ui: /tmp/ui\nredir-port: 7892\ntproxy-port: 7893\nlisteners:\n  - {name: extra, type: http, port: 18080}\nproxies: []\n",
    );
    let merge = v(
        "external-controller-tls: 127.0.0.1:9443\nexternal-ui: ./evil\nexternal-ui-name: custom\nexternal-ui-url: https://evil.example/ui.zip\nexternal-ui-custom: extra\nredir-port: 17892\ntproxy-port: 17893\nlisteners:\n  - {name: m, type: socks, port: 11080, listen: 0.0.0.0}\n",
    );
    let (merge_only_layered, _) = apply_merge_layer(&v("proxies: []\n"), &merge).unwrap();
    let mol = merge_only_layered.as_mapping().unwrap();
    for key in [
        "external-controller-tls",
        "external-ui",
        "external-ui-name",
        "external-ui-url",
        "external-ui-custom",
        "redir-port",
        "tproxy-port",
        "listeners",
    ] {
        assert!(
            !mol.contains_key(Value::String(key.to_string())),
            "merge layer kept {key}"
        );
    }

    let (_, notices) = apply_merge_layer(&source, &merge).unwrap();
    for key in [
        "external-controller-tls",
        "external-ui",
        "external-ui-name",
        "external-ui-url",
        "redir-port",
        "tproxy-port",
        "listeners",
    ] {
        assert!(notices.contains(&ConfigNotice::IgnoredMergeOwnedField { field: key }));
    }

    let settings = CoreSettingsSnapshot {
        mixed_port: 17890,
        controller_port: 19090,
        allow_lan: false,
        mode: "rule".to_string(),
        log_level: "info".to_string(),
        ..Default::default()
    };
    let (semantic, _, _) = generate_semantic_candidate(
        Some(&serde_norway::to_string(&source).unwrap()),
        Some(&serde_norway::to_string(&merge).unwrap()),
        &settings,
        &ParseLimits::default(),
    )
    .unwrap();
    let sv: Value = serde_norway::from_str(&semantic).unwrap();
    let sm = sv.as_mapping().unwrap();
    for key in [
        "external-controller-tls",
        "external-ui",
        "external-ui-name",
        "external-ui-url",
        "listeners",
        "secret",
        "external-controller",
    ] {
        assert!(sm.get(key).is_none(), "semantic candidate kept {key}");
    }
    assert_eq!(sm.get("redir-port").and_then(Value::as_u64), Some(0));
    assert_eq!(sm.get("tproxy-port").and_then(Value::as_u64), Some(0));
    assert_eq!(sm.get("port").and_then(Value::as_u64), Some(0));
    assert_eq!(sm.get("socks-port").and_then(Value::as_u64), Some(0));

    let host = inject_host_runtime(&semantic, 29090, "s3cr3t").unwrap();
    let hv: Value = serde_norway::from_slice(&host).unwrap();
    assert!(hv.get("external-controller-tls").is_none());
    assert!(hv.get("external-ui").is_none());
    assert_eq!(
        hv.get("external-controller").and_then(Value::as_str),
        Some("127.0.0.1:29090")
    );
}

#[test]
fn ordinary_candidate_strips_dangerous_fields_and_forces_geo_auto_update_false() {
    let source_yaml = r#"
script: ./evil.lua
tunnels:
  - name: evil-tunnel
    type: tcp
    port: 4444
tuic-server:
  listen: 0.0.0.0:1443
geox-url:
  geoip: http://169.254.169.254/geoip.metadb
geo-update-interval: 1
geo-auto-update: true
external-controller-cors:
  allow-origins: ['*']
external-controller-tls: 0.0.0.0:9443
proxies:
  - {name: N1, type: ss, server: example.com, port: 8388}
proxy-groups:
  - {name: Proxy, type: select, proxies: [N1, DIRECT]}
rules:
  - MATCH,Proxy
tun:
  stack: system
"#;
    let settings = CoreSettingsSnapshot {
        mixed_port: 17890,
        controller_port: 29090,
        allow_lan: false,
        mode: "rule".to_string(),
        log_level: "info".to_string(),
        ..Default::default()
    };
    let (semantic, _, _) =
        generate_semantic_candidate(Some(source_yaml), None, &settings, &ParseLimits::default())
            .unwrap();
    let sv: Value = parse_yaml_value_bounded(&semantic, &ParseLimits::default()).unwrap();
    let map = sv.as_mapping().unwrap();
    for key in [
        "script",
        "tunnels",
        "tuic-server",
        "geox-url",
        "geo-update-interval",
        "external-controller-cors",
        "external-controller-tls",
    ] {
        assert!(map.get(key).is_none(), "semantic candidate kept {key}");
    }
    assert_eq!(
        sv.get("geo-auto-update").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        sv.get("rules").and_then(Value::as_sequence).map(Vec::len),
        Some(1)
    );
    assert_eq!(
        sv.get("tun")
            .and_then(|t| t.get("stack"))
            .and_then(Value::as_str),
        Some("system")
    );
}

#[test]
fn shared_rehost_final_yaml_rehosts_ports_and_strips_controller_leftovers() {
    let stored = b"mixed-port: 1111\nexternal-controller: 127.0.0.1:1\nexternal-controller-tls: 0.0.0.0:9443\nexternal-controller-unix: /tmp/x.sock\nexternal-controller-pipe: '\\\\.\\pipe\\old'\nsecret: old-secret\nrules:\n  - MATCH,DIRECT\n";
    let out = rehost_final_yaml(stored, 39091, 37891, "fresh-secret").unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("old-secret"));
    assert!(!text.contains("9443"));
    assert!(!text.contains("pipe"));
    let value: Value = serde_norway::from_str(&text).unwrap();
    assert_eq!(value.get("mixed-port").and_then(Value::as_u64), Some(37891));
    assert_eq!(
        value.get("external-controller").and_then(Value::as_str),
        Some("127.0.0.1:39091")
    );
    assert_eq!(
        value.get("secret").and_then(Value::as_str),
        Some("fresh-secret")
    );
    assert_eq!(
        value
            .get("rules")
            .and_then(Value::as_sequence)
            .map(Vec::len),
        Some(1)
    );
    assert!(rehost_final_yaml(stored, 80, 37891, "s").is_err());
    assert!(rehost_final_yaml(stored, 39091, 80, "s").is_err());
}

#[test]
fn forward_candidate_and_group_names_match_host_contract() {
    use crate::settings::CoreSettingsSnapshot;
    use crate::supervisor::CandidateInput;
    use crate::transaction::CommittedMetadataHost;

    let input = CandidateInput {
        source_yaml: Some(
                "tun:\n  stack: system\n  mtu: 9000\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [DIRECT]\n  - name: Media\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,Proxy\n"
                .to_string(),
        ),
        merge_yaml: None,
        global_merge_yaml: None,
        settings: CoreSettingsSnapshot::default(),
        profile_id: None,
        source_revision: None,
        settings_revision: 0,
        op_seq: 1,
    };
    assert_eq!(
        extract_group_names(
            "proxy-groups:\n  - {name: Proxy}\n  - {name: Proxy}\n  - {name: Media}\n"
        )
        .unwrap(),
        vec!["Proxy".to_string(), "Media".to_string()]
    );
    let local = generate_forward_semantic_candidate(&input, CommittedMetadataHost::Local, "gvisor")
        .unwrap();
    let local_v = parse_yaml_mapping(&local, "test", &ParseLimits::default()).unwrap();
    assert_eq!(
        local_v
            .get("tun")
            .and_then(|v| v.get("stack"))
            .and_then(Value::as_str),
        Some("system")
    );

    let service =
        generate_forward_semantic_candidate(&input, CommittedMetadataHost::Service, "gvisor")
            .unwrap();
    let sv = parse_yaml_mapping(&service, "test", &ParseLimits::default()).unwrap();
    let tun = sv.get("tun").unwrap();
    assert_eq!(tun.get("enable").and_then(Value::as_bool), Some(true));
    assert_eq!(tun.get("stack").and_then(Value::as_str), Some("gvisor"));
    assert_eq!(tun.get("mtu").and_then(Value::as_u64), Some(9000));
    assert_eq!(
        sv.get("dns")
            .and_then(|d| d.get("enable"))
            .and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn layered_candidate_applies_global_then_profile_and_hashes_both_layers() {
    let source = r#"
proxies:
  - {name: N1, type: ss, server: example.com, port: 8388, password: keep-secret}
proxy-groups:
  - {name: Proxy, type: select, proxies: [N1, DIRECT]}
rules:
  - MATCH,Proxy
"#;
    let global = "prepend-rules:\n  - DOMAIN-SUFFIX,global.example,DIRECT\ndns:\n  nameserver: [1.1.1.1]\nmixed-port: 5555\n";
    let profile = "prepend-rules:\n  - DOMAIN-SUFFIX,profile.example,Proxy\nappend-rules:\n  - DOMAIN-SUFFIX,tail.example,DIRECT\n";
    let settings = crate::settings::CoreSettingsSnapshot {
        mixed_port: 7890,
        ..Default::default()
    };
    let limits = ParseLimits::default();

    let (yaml, notices, hash) = generate_semantic_candidate_with_layers(
        Some(source),
        Some(global),
        Some(profile),
        &settings,
        &limits,
    )
    .unwrap();
    let value = parse_yaml_value_bounded(&yaml, &limits).unwrap();
    let rules: Vec<&str> = value
        .get("rules")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        rules,
        vec![
            "DOMAIN-SUFFIX,profile.example,Proxy",
            "DOMAIN-SUFFIX,global.example,DIRECT",
            "DOMAIN-SUFFIX,tail.example,DIRECT",
            "MATCH,Proxy"
        ]
    );
    assert_eq!(
        value.get("mixed-port").and_then(Value::as_u64),
        Some(7890),
        "app-owned mixed-port must override merge"
    );
    assert!(notices.iter().any(|n| matches!(
        n,
        ConfigNotice::IgnoredMergeOwnedField {
            field: "mixed-port"
        }
    )));

    let (_, _, profile_only_hash) = generate_semantic_candidate_with_layers(
        Some(source),
        None,
        Some(profile),
        &settings,
        &limits,
    )
    .unwrap();
    let (yaml2, _, hash2) = generate_semantic_candidate_with_layers(
        Some(source),
        Some(&global.replace("global.example", "global2.example")),
        Some(profile),
        &settings,
        &limits,
    )
    .unwrap();
    assert!(hash.is_some() && hash != profile_only_hash && hash != hash2);
    assert_ne!(yaml, yaml2);
}

#[test]
fn layered_candidate_static_validation_rejects_bad_merge_without_touching_source() {
    let settings = crate::settings::CoreSettingsSnapshot::default();
    let global =
        "proxy-groups:\n  - {name: BrokenGlobal, type: select, proxies: [MissingTargetName]}\n";
    let err = generate_semantic_candidate_with_layers(
        None,
        Some(global),
        None,
        &settings,
        &ParseLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidReference { .. }));
    assert!(
        validate_merge_syntax("prepend-rules: [MATCH,DIRECT]\n")
            .unwrap()
            .is_some()
    );
    assert!(validate_merge_syntax("prepend-rules: scalar\n").is_err());
    assert!(validate_merge_syntax("   \n").unwrap().is_none());
    assert!(
        validate_merge_syntax(&format!(
            "append-rules:\n  - '{}'\n",
            "x".repeat(MAX_MERGE_YAML_BYTES)
        ))
        .is_err()
    );
}

#[test]
fn merge_file_store_is_bounded_atomic_and_path_confined() {
    let temp = tempfile::tempdir().unwrap();
    let paths = crate::AppPaths::new(temp.path().join("home"));
    assert_eq!(
        paths.global_merge_yaml(),
        paths.root().join("global-merge.yaml")
    );
    let target = MergeTarget::Profile {
        profile_id: "profile-1".to_string(),
    };
    assert_eq!(read_merge_file(&paths, &target).unwrap(), None);
    write_merge_file_atomic(&paths, &MergeTarget::Global, "prepend-rules: []\n").unwrap();
    write_merge_file_atomic(&paths, &target, "append-rules: []\n").unwrap();
    assert_eq!(
        read_merge_file(&paths, &target).unwrap().as_deref(),
        Some("append-rules: []\n")
    );
    assert_eq!(
        read_merge_file(&paths, &MergeTarget::Global)
            .unwrap()
            .as_deref(),
        Some("prepend-rules: []\n")
    );

    let prev = read_merge_file(&paths, &target).unwrap();
    let oversize = "a".repeat(MAX_MERGE_YAML_BYTES + 1);
    assert!(write_merge_file_atomic(&paths, &target, &oversize).is_err());
    assert_eq!(read_merge_file(&paths, &target).unwrap(), prev);

    let raw_path = target.merge_path(&paths).unwrap();
    std::fs::write(&raw_path, vec![b'x'; MAX_MERGE_YAML_BYTES + 1]).unwrap();
    assert!(read_merge_file(&paths, &target).is_err());
    std::fs::write(&raw_path, [0xff, 0xfe, 0xfd]).unwrap();
    assert!(read_merge_file(&paths, &target).is_err());

    let bad_target = MergeTarget::Profile {
        profile_id: "../escape".to_string(),
    };
    assert!(target.merge_path(&paths).is_ok());
    assert!(bad_target.merge_path(&paths).is_err());
    assert!(write_merge_file_atomic(&paths, &bad_target, "{}\n").is_err());
    assert!(ensure_merge_directory(&paths, &bad_target).is_err());
    assert!(!temp.path().join("escape").exists());

    let leftovers: Vec<_> = std::fs::read_dir(target.directory(&paths).unwrap())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn forward_service_candidate_includes_global_and_profile_layers() {
    let input = crate::supervisor::CandidateInput {
        source_yaml: None,
        global_merge_yaml: Some("prepend-rules:\n  - DOMAIN-SUFFIX,global.example,DIRECT\n".into()),
        merge_yaml: Some("append-rules:\n  - DOMAIN-SUFFIX,profile.example,DIRECT\n".into()),
        settings: crate::settings::CoreSettingsSnapshot::default(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        op_seq: 1,
    };
    let yaml = generate_forward_semantic_candidate(
        &input,
        crate::transaction::CommittedMetadataHost::Service,
        "mixed",
    )
    .unwrap();
    assert!(yaml.contains("global.example") && yaml.contains("profile.example"));
    let value = parse_yaml_value_bounded(&yaml, &ParseLimits::default()).unwrap();
    assert_eq!(
        value
            .get("tun")
            .and_then(|t| t.get("enable"))
            .and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn effective_config_redaction_masks_secrets_uuids_and_url_credentials() {
    let semantic = r#"
mixed-port: 7890
secret: host-secret-value
proxies:
  - name: KeepVisibleNode
    type: ss
    server: node.example.com
    port: 8388
    password: NodePasswordSecret99
    uuid: 550e8400-e29b-41d4-a716-446655440000
    ws-opts:
      headers:
        Authorization: BearerAuthToken123
proxy-providers:
  SubProvider:
    type: http
    url: https://sub.example.com/private/path?token=UrlQuerySecret
    path: ./cache.dat
custom-uri: trojan://trojanPassSecret@example.com:443?allowInsecure=1
"#;
    let redacted = redact_effective_config_yaml(semantic).unwrap();
    for forbidden in [
        "host-secret-value",
        "NodePasswordSecret99",
        "550e8400-e29b-41d4-a716-446655440000",
        "BearerAuthToken123",
        "UrlQuerySecret",
        "/private/path",
        "trojanPassSecret",
        "allowInsecure",
    ] {
        assert!(
            !redacted.contains(forbidden),
            "leaked {forbidden}: {redacted}"
        );
    }
    assert!(redacted.contains("KeepVisibleNode") && redacted.contains("node.example.com"));
    assert!(redacted.contains("<redacted>"));
}

#[test]
fn effective_config_redacts_shared_credential_key_aliases_and_preserves_rule_text() {
    let semantic = r#"
proxies:
  - name: CredVariants
    type: ss
    server: example.com
    port: 8388
    secret_key: SecretKeyUnder99
    secret-key: SecretKeyDash88
    shared_secret: SharedSecretUnder77
    shared-secret: SharedSecretDash66
    controller_secret: CtrlSecretUnder55
    controller-secret: CtrlSecretDash44
    apikey: ApiKeyPlain33
    pwd: PwdValue22
    api_key: ApiKeyUnder11
rules:
  - RULE-SET,https://provider.example/private/rules.yaml?token=RuleQuerySecret,Proxy
  - RULE-SET,https://user:EmbedUserPass@provider.example/rules2.yaml,Proxy
"#;
    let redacted = redact_effective_config_yaml(semantic).unwrap();
    for forbidden in [
        "SecretKeyUnder99",
        "SecretKeyDash88",
        "SharedSecretUnder77",
        "SharedSecretDash66",
        "CtrlSecretUnder55",
        "CtrlSecretDash44",
        "ApiKeyPlain33",
        "PwdValue22",
        "ApiKeyUnder11",
        "RuleQuerySecret",
        "EmbedUserPass",
        "/private/rules",
        "rules2.yaml",
        "<redacted-url>",
    ] {
        assert!(
            !redacted.contains(forbidden),
            "leaked {forbidden}: {redacted}"
        );
    }
    assert!(redacted.contains("RULE-SET,https://provider.example/<redacted>,Proxy"));
    assert!(redacted.contains("CredVariants"));
}

#[test]
fn embedded_and_whole_url_redaction_preserve_non_url_parts() {
    let yaml = "rule: RULE-SET,https://sub.example.com/a/b.yaml?x=secretquery,GroupPolicy
whole: https://u:p@example.com/private/path?token=qs
";
    let redacted = redact_effective_config_yaml(yaml).unwrap();
    assert!(
        redacted.contains("RULE-SET,https://sub.example.com/<redacted>,GroupPolicy"),
        "{redacted}"
    );
    assert!(
        redacted.contains("https://example.com/<redacted>"),
        "{redacted}"
    );
    for bad in ["secretquery", "a/b.yaml", "p@", "/private/path", "token=qs"] {
        assert!(!redacted.contains(bad), "{bad} leaked in {redacted}");
    }
}

fn rule_preview_scalar(rule: &str) -> String {
    let mut map = Mapping::new();
    map.insert(
        Value::String("rules".into()),
        Value::Sequence(vec![Value::String(rule.to_string())]),
    );
    let semantic = serde_norway::to_string(&Value::Mapping(map)).unwrap();
    let redacted = redact_effective_config_yaml(&semantic).unwrap();
    let value = parse_yaml_value_bounded(&redacted, &ParseLimits::default()).unwrap();
    value.get("rules").unwrap().as_sequence().unwrap()[0]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn adversarial_url_punctuation_never_leaks_suffixes_in_rule_previews() {
    let cases = [
        (
            "RULE-SET,https://provider.example/private?token=one;two=SemicolonSecret,Proxy",
            &["SemicolonSecret", "token=one", "/private"][..],
        ),
        (
            "RULE-SET,https://provider.example/a'b?token=ApostropheSecret'x,Proxy",
            &["ApostropheSecret", "token=", "a'b"][..],
        ),
        (
            "RULE-SET,https://provider.example/a)b?token=ParenSecret,Proxy",
            &["ParenSecret", ")b", "token="][..],
        ),
        (
            "RULE-SET,https://provider.example/{p}?token=BraceSecret},Proxy",
            &["BraceSecret", "{p}", "token="][..],
        ),
        (
            "RULE-SET,https://provider.example/a}b)c?x=MixBraceParenSecret,Proxy",
            &["MixBraceParenSecret", "a}b)c", "?x="][..],
        ),
        (
            "RULE-SET,https://UserCommaPart,SecondUserPart:PassCommaSecret@provider.example:9443/p,Proxy",
            &["UserCommaPart", "SecondUserPart", "PassCommaSecret"][..],
        ),
        (
            "RULE-SET,https://UserSemiPart;two:SemiPass@provider.example/p?x=SemiQ,Proxy",
            &["UserSemiPart", "SemiPass", "SemiQ"][..],
        ),
        (
            "RULE-SET,https://provider.example/p?q=QuerySecret#FragSecret,Proxy",
            &["QuerySecret", "FragSecret", "#Frag"][..],
        ),
        (
            "RULE-SET,https://[2001:db8::1]:8443/secret-path?q=Ipv6Secret#v6frag,Proxy",
            &["Ipv6Secret", "secret-path", "v6frag"][..],
        ),
        (
            "RULE-SET,http://192.0.2.55:8080/secret?x=Ipv4PortSecret,Proxy",
            &["Ipv4PortSecret", "/secret?"][..],
        ),
        (
            "RULE-SET,https://provider.example/path,WithComma?token=CommaPathSecret,Proxy",
            &["CommaPathSecret", "WithComma?"][..],
        ),
    ];
    for (rule, forbidden) in cases {
        let out = rule_preview_scalar(rule);
        assert!(
            out.starts_with("RULE-SET,")
                && (out.ends_with(",Proxy") || out.ends_with(",Proxy,no-resolve")),
            "RULE-SET prefix/policy lost: {rule} -> {out}"
        );
        for needle in forbidden {
            assert!(
                !out.contains(needle),
                "{needle} leaked in {out} from {rule}"
            );
        }
    }

    assert_eq!(
        rule_preview_scalar(
            "RULE-SET,https://provider.example/private?token=one;two=SemicolonSecret,Proxy"
        ),
        "RULE-SET,https://provider.example/<redacted>,Proxy"
    );
    assert_eq!(
        rule_preview_scalar(
            "RULE-SET,https://provider.example:9443/secret?x=PortSecret,PolicyGroup,no-resolve"
        ),
        "RULE-SET,https://provider.example:9443/<redacted>,PolicyGroup,no-resolve"
    );
    assert_eq!(
        rule_preview_scalar("RULE-SET,https://[2001:db8::1]:8443/secret?q=Ipv6Secret,Proxy"),
        "RULE-SET,https://[2001:db8::1]:8443/<redacted>,Proxy"
    );

    for standalone in [
        "https://example.test/a)b?token=ParenSecret",
        "https://example.test/a'b?token=ApostropheSecret",
        "https://example.test/a{b}?token=BraceSecret",
        "https://u,name:p;w@example.test:8443/a,b;c?token=UrlAllPunct",
        "https://[2001:db8::2]:9443/x?token=Ipv6WholeSecret#fragSecret",
    ] {
        let out = rule_preview_scalar(standalone);
        assert_eq!(out, rule_preview_scalar(standalone));
        assert!(!out.contains("Secret") && !out.contains("token="), "{out}");
        assert!(
            !out.contains("Paren") && !out.contains("Brace") && !out.contains("Ipv6Whole"),
            "{out}"
        );
        assert!(!out.contains("u,name") && !out.contains("p;w"), "{out}");
    }

    assert_eq!(
        rule_preview_scalar("prefix https://example.test/a,b?token=EmbedCommaSecret suffix"),
        "<redacted>"
    );
    assert_eq!(
        rule_preview_scalar("RULE-SET,https://provider.example/p?token=NoPolicyCommaSecret"),
        "<redacted>"
    );
    assert_eq!(
        rule_preview_scalar(
            "RULE-SET,https://provider.example/p,https://other.example/q?token=SecondUrlSecret"
        ),
        "<redacted>"
    );
}

fn tmp_files_left(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp"))
        .collect()
}

#[test]
fn conditional_hash_write_blocks_external_atomic_and_raw_writes_at_guard() {
    let temp = tempfile::tempdir().unwrap();
    let paths = crate::AppPaths::new(temp.path().join("home"));
    let target = MergeTarget::Global;
    let path = target.merge_path(&paths).unwrap();
    let initial = "append-rules:\n  - DOMAIN-SUFFIX,initial.example,DIRECT\n";
    write_merge_file_atomic(&paths, &target, initial).unwrap();
    let initial_sha = sha256_hex(initial.as_bytes());
    let draft_secret = "DraftSecretPasswordShoulNotLeak";
    let our_draft =
        format!("append-rules:\n  - \"DOMAIN-SUFFIX,ours.example,DIRECT,{draft_secret}\"\n");

    let external_atomic =
        "append-rules:\n  - DOMAIN-SUFFIX,external-atomic.example,DIRECT\n# ExtSecretA11\n";
    let path_for_atomic_hook = path.clone();
    let external_atomic_owned = external_atomic.to_owned();
    let err = write_merge_file_conditional_with_hook(
        &paths,
        &target,
        &our_draft,
        MergeWriteCondition::ExpectedSha256(initial_sha.clone()),
        move || {
            let tmp_ext = path_for_atomic_hook.with_file_name("external-editor-save.tmp");
            std::fs::write(&tmp_ext, external_atomic_owned.as_bytes())?;
            std::fs::rename(&tmp_ext, &path_for_atomic_hook)?;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(
        is_merge_external_conflict(&err),
        "expected external conflict: {err}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), external_atomic);
    assert_eq!(
        read_merge_file(&paths, &target).unwrap().as_deref(),
        Some(external_atomic)
    );
    for text in [err.to_string(), format!("{err:?}")] {
        assert!(
            !text.contains(draft_secret),
            "error leaked draft secret: {text}"
        );
        assert!(
            !text.contains("ExtSecretA11"),
            "error leaked external secret: {text}"
        );
        assert!(
            !text.contains(external_atomic),
            "error echoed external bytes"
        );
    }
    assert!(tmp_files_left(path.parent().unwrap()).is_empty());

    let external_raw = "append-rules:\r\n  - DOMAIN-SUFFIX,external-raw.example,DIRECT\r\n";
    let path_for_raw = path.clone();
    let external_raw_owned = external_raw.to_owned();
    let current_sha = sha256_hex(external_atomic.as_bytes());
    let err2 = write_merge_file_conditional_with_hook(
        &paths,
        &target,
        &our_draft,
        MergeWriteCondition::ExpectedSha256(current_sha),
        move || {
            std::fs::write(&path_for_raw, external_raw_owned.as_bytes())?;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(is_merge_external_conflict(&err2));
    assert_eq!(std::fs::read(&path).unwrap(), external_raw.as_bytes());
    assert!(tmp_files_left(path.parent().unwrap()).is_empty());

    let current_raw_sha = sha256_hex(external_raw.as_bytes());
    write_merge_file_conditional(
        &paths,
        &target,
        "append-rules:\n  - DOMAIN-SUFFIX,valid.example,DIRECT\n",
        MergeWriteCondition::ExpectedSha256(current_raw_sha),
    )
    .unwrap();
    assert_eq!(
        read_merge_file(&paths, &target).unwrap().as_deref(),
        Some("append-rules:\n  - DOMAIN-SUFFIX,valid.example,DIRECT\n")
    );

    let missing_err = write_merge_file_conditional(
        &paths,
        &MergeTarget::Profile {
            profile_id: "missing-hash".to_owned(),
        },
        "append-rules: []\n",
        MergeWriteCondition::ExpectedSha256("nonexistent".to_owned()),
    )
    .unwrap_err();
    assert!(is_merge_external_conflict(&missing_err));
    assert!(
        read_merge_file(
            &paths,
            &MergeTarget::Profile {
                profile_id: "missing-hash".to_owned()
            }
        )
        .unwrap()
        .is_none()
    );

    write_merge_file_conditional(
        &paths,
        &target,
        "append-rules: []\n# force\n",
        MergeWriteCondition::Unconditional,
    )
    .unwrap();
    assert_eq!(
        read_merge_file(&paths, &target).unwrap().as_deref(),
        Some("append-rules: []\n# force\n")
    );
}

#[test]
fn expected_absent_create_never_clobbers_file_created_between_check_and_commit() {
    let temp = tempfile::tempdir().unwrap();
    let paths = crate::AppPaths::new(temp.path().join("home"));
    let target = MergeTarget::Global;
    let path = target.merge_path(&paths).unwrap();

    assert_eq!(read_merge_file(&paths, &target).unwrap(), None);
    let external_bytes =
        b"# external-created\r\nappend-rules:\r\n  - DOMAIN-SUFFIX,winner.example,DIRECT\r\n"
            .to_vec();
    let path_for_hook = path.clone();
    let external_for_hook = external_bytes.clone();
    let err = write_merge_file_conditional_with_hook(
        &paths,
        &target,
        "",
        MergeWriteCondition::ExpectedAbsent,
        move || {
            std::fs::write(&path_for_hook, &external_for_hook)?;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(
        is_merge_external_conflict(&err),
        "expected create-new conflict: {err}"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        external_bytes,
        "external bytes must survive byte-for-byte"
    );
    assert!(tmp_files_left(path.parent().unwrap()).is_empty());

    let other_target = MergeTarget::Profile {
        profile_id: "create-absent".to_owned(),
    };
    write_merge_file_conditional(
        &paths,
        &other_target,
        "append-rules: []\n",
        MergeWriteCondition::ExpectedAbsent,
    )
    .unwrap();
    let second = write_merge_file_conditional(
        &paths,
        &other_target,
        "",
        MergeWriteCondition::ExpectedAbsent,
    )
    .unwrap_err();
    assert!(is_merge_external_conflict(&second));
    assert_eq!(
        read_merge_file(&paths, &other_target).unwrap().as_deref(),
        Some("append-rules: []\n")
    );
}

#[test]
fn effective_config_redacts_authentication_and_credential_suffix_keys() {
    let yaml = r#"
authentication:
  - admin:HttpAuthPassword123
custom-password: CustomPasswordSecret456
my_token: TokenSuffixSecret789
tls_secret: TlsSecretValue999
proxies:
  - name: NodeKeep
    type: ss
    server: example.com
    port: 8388
    password: NodePass
"#;
    let redacted = redact_effective_config_yaml(yaml).unwrap();
    for bad in [
        "HttpAuthPassword123",
        "CustomPasswordSecret456",
        "TokenSuffixSecret789",
        "TlsSecretValue999",
    ] {
        assert!(!redacted.contains(bad), "{bad} leaked in {redacted}");
    }
    assert!(redacted.contains("NodeKeep"));
}

#[test]
fn effective_config_redacts_process_path_rules_and_process_path_keys_with_spaces() {
    let yaml = r#"
processPath: C:\Program Files\PrivateApp\from-camel.exe
process_path: C:\Program Files\PrivateApp\from-snake.exe
process-path: C:\Program Files\PrivateApp\from-dash.exe
rules:
  - PROCESS-PATH,C:\Program Files\PrivateApp\payload.exe,Proxy
  - PROCESS-PATH,C:\Program Files\PrivateApp\no-policy.exe
  - 'PROCESS-PATH,C:\Program Files\PrivateApp\quoted.exe,Proxy'
  - PROCESS-PATH,C:\Program Files\PrivateApp,Secret
  - PROCESS-PATH,C:\Program Files\PrivateApp,Release
  - PROCESS-PATH,C:\Program Files\PrivateApp\part,Secret
  - PROCESS-PATH-WILDCARD,C:\Program Files\PrivateApp\*,DIRECT
  - PROCESS-NAME,keep-process-name.exe,Proxy
"#;
    let redacted = redact_effective_config_yaml(yaml).unwrap();
    for bad in [
        "PrivateApp",
        "payload.exe",
        "Program Files",
        "from-camel",
        "from-snake",
        "from-dash",
        "no-policy",
        "quoted",
        "Secret",
        "Release",
    ] {
        assert!(!redacted.contains(bad), "{bad} leaked in {redacted}");
    }
    assert!(redacted.contains("keep-process-name.exe"), "{redacted}");
    assert!(redacted.contains("<redacted>"));

    let diag = crate::logs::redact_diagnostic_text(&redacted, &[], None, 65_536);
    for bad in [
        "PrivateApp",
        "payload.exe",
        "Program Files",
        "Secret",
        "Release",
    ] {
        assert!(
            !diag.contains(bad),
            "diagnostic pass leaked {bad} in {diag}"
        );
    }

    let value = crate::parse_yaml_value_bounded(&redacted, &ParseLimits::default()).unwrap();
    let rules = value.get("rules").and_then(|v| v.as_sequence()).unwrap();
    let rule_texts: Vec<&str> = rules.iter().filter_map(|r| r.as_str()).collect();
    let path_rules: Vec<&&str> = rule_texts
        .iter()
        .filter(|r| !r.starts_with("PROCESS-NAME"))
        .collect();
    assert_eq!(path_rules.len(), 7, "{rule_texts:?}");
    for r in path_rules {
        assert!(r.ends_with("<redacted>"), "{rule_texts:?}");
        assert!(
            !r.contains(",Proxy") && !r.contains(",DIRECT"),
            "{rule_texts:?}"
        );
    }
    assert!(
        rule_texts.contains(&"PROCESS-NAME,keep-process-name.exe,Proxy"),
        "{rule_texts:?}"
    );
}
