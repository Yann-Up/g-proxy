// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use core_manager::merge::{
    DNS_DEFAULT_YAML, generate_forward_semantic_candidate, generate_semantic_candidate,
    generate_semantic_candidate_with_layers,
};
use core_manager::settings::{CoreSettingsSnapshot, SettingsStore};
use core_manager::subscription::ParseLimits;
use core_manager::supervisor::CandidateInput;
use core_manager::transaction::{
    CommittedMetadata, CommittedMetadataHost, RuntimeState, RuntimeStore,
    reconcile_committed_metadata,
};
use core_manager::{AppPaths, ConfigError};
use serde_norway::Value;
use std::collections::HashSet;

fn settings_with_tun_dns() -> CoreSettingsSnapshot {
    CoreSettingsSnapshot {
        mixed_port: 17890,
        controller_port: 19091,
        tun_strict_route: true,
        dns_ipv6: true,
        dns_enhanced_mode: "redir-host".to_string(),
        custom_fake_ip_filter: vec![
            "custom.example.org".to_string(),
            "CUSTOM.example.org".to_string(),
            "+.extra.example.net".to_string(),
        ],
        upstream_dns: vec![
            "https://doh.pub/dns-query".to_string(),
            "223.5.5.5".to_string(),
        ],
        ..Default::default()
    }
}

fn parse_yaml(text: &str) -> Value {
    serde_norway::from_str(text).unwrap()
}

fn str_seq<'a>(v: &'a Value, key: &str) -> Vec<&'a str> {
    v.get(key)
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect()
}

#[test]
fn default_yaml_filter_matches_documented_baseline_exactly() {
    let doc = parse_yaml(DNS_DEFAULT_YAML);
    let dns = doc.get("dns").unwrap();
    let filter = str_seq(dns, "fake-ip-filter");
    let expected: Vec<&str> = service_ipc::DEFAULT_FAKE_IP_FILTER.to_vec();
    assert_eq!(filter, expected);
    assert_eq!(
        core_manager::tun_dns::default_fake_ip_filter(),
        &service_ipc::DEFAULT_FAKE_IP_FILTER
    );
}

#[test]
fn app_fields_compose_after_global_and_profile_merge_and_preserve_filters() {
    let source = r#"proxies: []
proxy-groups:
  - name: Proxy
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,DIRECT
tun:
  strict-route: false
dns:
  enable: true
  ipv6: true
  enhanced-mode: redir-host
  fake-ip-filter:
    - from.source.example
    - custom.example.org
  nameserver: [1.1.1.1]
"#;
    let global = "tun:\n  strict-route: false\ndns:\n  enhanced-mode: redir-host\n";
    let profile = "dns:\n  ipv6: true\n";

    let mut settings = settings_with_tun_dns();
    settings.upstream_dns.clear();
    settings.dns_ipv6 = false;
    settings.dns_enhanced_mode = "fake-ip".into();

    let (yaml, _, _) = generate_semantic_candidate_with_layers(
        Some(source),
        Some(global),
        Some(profile),
        &settings,
        &ParseLimits::default(),
    )
    .unwrap();
    let val = parse_yaml(&yaml);
    let tun = val.get("tun").unwrap();
    let dns = val.get("dns").unwrap();
    assert_eq!(tun.get("enable").and_then(Value::as_bool), Some(false));
    assert_eq!(tun.get("strict-route").and_then(Value::as_bool), Some(true));
    assert_eq!(dns.get("ipv6").and_then(Value::as_bool), Some(false));
    assert_eq!(
        dns.get("enhanced-mode").and_then(Value::as_str),
        Some("fake-ip")
    );
    assert_eq!(
        dns.get("nameserver").and_then(Value::as_sequence).unwrap()[0].as_str(),
        Some("1.1.1.1")
    );

    let filter = str_seq(dns, "fake-ip-filter");
    for required in service_ipc::DEFAULT_FAKE_IP_FILTER {
        assert!(filter.contains(&required), "baseline missing {required}");
    }
    assert!(
        filter.contains(&"from.source.example"),
        "source filter lost when Merge does not override fake-ip-filter"
    );
    let lowercase: Vec<String> = filter.iter().map(|s| s.to_ascii_lowercase()).collect();
    let unique: HashSet<&String> = lowercase.iter().collect();
    assert_eq!(lowercase.len(), unique.len(), "filter not deduplicated");
    assert_eq!(
        lowercase
            .iter()
            .filter(|s| s.as_str() == "custom.example.org")
            .count(),
        1
    );
    assert!(filter.contains(&"custom.example.org"));
    assert!(filter.contains(&"+.extra.example.net"));

    settings.upstream_dns = vec!["tls://223.5.5.5:853".into(), "223.5.5.5".into()];
    settings.dns_enhanced_mode = "redir-host".into();
    settings.dns_ipv6 = false;
    settings.tun_strict_route = false;
    let yaml2 = generate_forward_semantic_candidate(
        &CandidateInput {
            source_yaml: Some(source.into()),
            global_merge_yaml: Some(global.into()),
            merge_yaml: Some(profile.into()),
            settings: settings.clone(),
            profile_id: None,
            source_revision: None,
            settings_revision: 1,
            op_seq: 1,
        },
        CommittedMetadataHost::Service,
        "mixed",
    )
    .unwrap();
    let v2 = parse_yaml(&yaml2);
    assert_eq!(
        v2.get("tun")
            .unwrap()
            .get("enable")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        v2.get("tun")
            .unwrap()
            .get("strict-route")
            .and_then(Value::as_bool),
        Some(false)
    );
    let d2 = v2.get("dns").unwrap();
    assert_eq!(d2.get("enable").and_then(Value::as_bool), Some(true));
    assert_eq!(
        d2.get("enhanced-mode").and_then(Value::as_str),
        Some("redir-host")
    );
    assert_eq!(d2.get("ipv6").and_then(Value::as_bool), Some(false));
    assert_eq!(
        str_seq(d2, "nameserver"),
        vec!["tls://223.5.5.5:853", "223.5.5.5"]
    );

    // Overrides applied a second time on top of already-composed YAML are idempotent.
    let mut root2 = v2.as_mapping().unwrap().clone();
    core_manager::tun_dns::apply_tun_dns_overrides(&mut root2, &settings).unwrap();
    assert_eq!(Value::Mapping(root2), v2);

    // When a profile Merge replaces fake-ip-filter, app custom entries and baseline still survive.
    let override_merge = "dns:\n  fake-ip-filter: [merge.override.example]\n";
    let (override_yaml, _, _) = generate_semantic_candidate_with_layers(
        Some(source),
        None,
        Some(override_merge),
        &settings,
        &ParseLimits::default(),
    )
    .unwrap();
    let ov_val = parse_yaml(&override_yaml);
    let ov_filter = str_seq(ov_val.get("dns").unwrap(), "fake-ip-filter");
    assert!(ov_filter.contains(&"merge.override.example"));
    assert!(ov_filter.contains(&"custom.example.org"));
    for required in service_ipc::DEFAULT_FAKE_IP_FILTER {
        assert!(ov_filter.contains(&required));
    }
}

#[test]
fn invalid_settings_rejected_before_candidate_and_never_overwrite_disk_settings() {
    let dir = tempfile::tempdir().unwrap();
    let store = SettingsStore::new(dir.path());
    let seed = store.load().unwrap();
    let before_bytes = std::fs::read(dir.path().join("settings.json")).unwrap();

    let mut invalid_snapshots = Vec::new();
    for mode in ["fakeip", "Fake-IP", "normal", ""] {
        invalid_snapshots.push(CoreSettingsSnapshot {
            dns_enhanced_mode: mode.into(),
            ..Default::default()
        });
    }
    for bad_filter in [
        "*",
        "+.com",
        "*.cn",
        "https://example.com",
        "example.com:53",
        "bad filter.example",
        "rule-set:foo",
    ] {
        invalid_snapshots.push(CoreSettingsSnapshot {
            custom_fake_ip_filter: vec![bad_filter.to_string()],
            ..Default::default()
        });
    }
    for bad_dns in [
        "https://user:pass@dns.example.com/dns-query",
        "https://dns.example.com/dns-query#proxy",
        "ftp://dns.example.com",
        "udp://223.5.5.5:0",
        "223.5.5.5:99999",
    ] {
        invalid_snapshots.push(CoreSettingsSnapshot {
            upstream_dns: vec![bad_dns.to_string()],
            ..Default::default()
        });
    }
    invalid_snapshots.push(CoreSettingsSnapshot {
        custom_fake_ip_filter: (0..=service_ipc::MAX_FAKE_IP_FILTER_APPEND)
            .map(|i| format!("h{i}.example.com"))
            .collect(),
        ..Default::default()
    });

    for snap in invalid_snapshots {
        assert!(snap.validate().is_err());
        let res = generate_semantic_candidate(None, None, &snap, &ParseLimits::default());
        assert!(matches!(res, Err(ConfigError::InvalidSettings(_))));

        let mut s = seed.clone();
        s.apply_core_settings_snapshot(&snap);
        assert!(store.save(&s).is_err());
        assert_eq!(
            std::fs::read(dir.path().join("settings.json")).unwrap(),
            before_bytes,
            "invalid settings must not touch settings.json"
        );
    }

    // Corrupt persisted TUN/DNS settings are treated as invalid rather than loaded.
    let mut raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("settings.json")).unwrap()).unwrap();
    raw["dns_enhanced_mode"] = serde_json::json!("broken-mode");
    let bad_bytes = serde_json::to_vec_pretty(&raw).unwrap();
    std::fs::write(dir.path().join("settings.json"), &bad_bytes).unwrap();
    std::fs::remove_file(dir.path().join("settings.json.bak")).ok();
    assert!(store.load().is_err());
    assert_eq!(
        std::fs::read(dir.path().join("settings.json")).unwrap(),
        bad_bytes
    );
}

#[test]
fn legacy_settings_json_defaults_and_unknown_fields_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let secret = core_manager::settings::generate_local_secret();
    let plain_legacy = format!(
        r#"{{"version":2,"controller_secret":"{secret}","unknown_ui_pref":{{"k":7}},"tun_stack":"gvisor"}}"#
    );
    std::fs::write(dir.path().join("settings.json"), plain_legacy).unwrap();
    let store = SettingsStore::new(dir.path());
    let loaded = store.load().unwrap();
    assert!(!loaded.tun_strict_route && !loaded.dns_ipv6);
    assert_eq!(loaded.dns_enhanced_mode, "fake-ip");
    assert!(loaded.custom_fake_ip_filter.is_empty() && loaded.upstream_dns.is_empty());
    assert_eq!(loaded.tun_stack, "gvisor");
    assert_eq!(
        loaded.extra.get("unknown_ui_pref").unwrap()["k"],
        serde_json::json!(7)
    );
    store.save(&loaded).unwrap();
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("settings.json")).unwrap()).unwrap();
    let obj = raw.as_object().unwrap();
    assert_eq!(obj.len(), 26);
    for k in [
        "tun_strict_route",
        "dns_ipv6",
        "dns_enhanced_mode",
        "custom_fake_ip_filter",
        "upstream_dns",
    ] {
        assert!(obj.contains_key(k));
    }
}

#[test]
fn startup_reconcile_replays_tun_dns_snapshot_fields_and_keeps_ui_preferences() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(dir.path());
    let store = SettingsStore::new(dir.path());
    let mut initial = store.load().unwrap();
    initial.close_to_tray = false;
    initial.tun_strict_route = false;
    initial.custom_fake_ip_filter.clear();
    store.save(&initial).unwrap();

    let mut committed_snap = initial.core_settings_snapshot();
    committed_snap.tun_strict_route = true;
    committed_snap.dns_ipv6 = true;
    committed_snap.dns_enhanced_mode = "redir-host".into();
    committed_snap.custom_fake_ip_filter = vec!["nas.lan.example".into()];
    committed_snap.upstream_dns = vec!["tls://223.5.5.5".into()];

    std::fs::create_dir_all(paths.runtime_dir()).unwrap();
    RuntimeStore::from_paths(paths.clone())
        .save_state(&RuntimeState {
            active_config_generation: Some("cfg-gen-1".into()),
            committed_metadata: Some(CommittedMetadata {
                operation_id: uuid::Uuid::new_v4().to_string(),
                op_seq: 3,
                profile_id: None,
                source_revision: None,
                settings_revision: 2,
                core_settings_snapshot: committed_snap.clone(),
                actual_mixed_port: committed_snap.mixed_port,
                actual_controller_port: committed_snap.controller_port,
                merge_hash: None,
            }),
            ..Default::default()
        })
        .unwrap();

    let changed = reconcile_committed_metadata(&paths, |_, _| Ok(false)).unwrap();
    assert!(changed);
    let after = store.load().unwrap();
    assert_eq!(after.tun_strict_route, committed_snap.tun_strict_route);
    assert_eq!(after.dns_ipv6, committed_snap.dns_ipv6);
    assert_eq!(after.dns_enhanced_mode, committed_snap.dns_enhanced_mode);
    assert_eq!(
        after.custom_fake_ip_filter,
        committed_snap.custom_fake_ip_filter
    );
    assert_eq!(after.upstream_dns, committed_snap.upstream_dns);
    assert!(!after.close_to_tray);
}
