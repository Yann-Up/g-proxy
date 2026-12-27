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
