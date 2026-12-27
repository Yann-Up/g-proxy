// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use core_manager::merge::generate_forward_semantic_candidate;
use core_manager::settings::CoreSettingsSnapshot as CmSnapshot;
use core_manager::supervisor::CandidateInput;
use core_manager::transaction::CommittedMetadataHost;
use serde_norway::Value;
use service_host::{CandidateCompileInput, DNS_DEFAULT_YAML, compile_service_candidate};
use service_ipc::{CoreSettingsSnapshot, ServiceErrorCode};

mod common;
use common::{basic_semantic_yaml, core_snapshot};

fn compile_with(
    input_yaml: &str,
    snap: &CoreSettingsSnapshot,
    force_tun: bool,
    root: &std::path::Path,
) -> Result<service_host::CompiledCandidate, service_ipc::ServiceError> {
    compile_service_candidate(&CandidateCompileInput {
        input_yaml,
        profile_id: Some("prof-tun"),
        snapshot: snap,
        providers_root: root,
        secret: &"ab".repeat(32),
        actual_controller_port: 19091,
        actual_mixed_port: 7891,
        force_tun,
    })
}

fn filter_vec(dns: &Value) -> Vec<String> {
    dns.get("fake-ip-filter")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn service_candidate_applies_snapshot_fields_and_is_idempotent_with_forward_yaml() {
    let tmp = tempfile::tempdir().unwrap();
    let cm_snap = CmSnapshot {
        mixed_port: 7890,
        controller_port: 19090,
        tun_strict_route: true,
        dns_ipv6: true,
        dns_enhanced_mode: "fake-ip".into(),
        custom_fake_ip_filter: vec!["my.lan.extra".into(), "+.voice.example".into()],
        upstream_dns: vec!["https://doh.pub/dns-query".into()],
        ..Default::default()
    };
    let source = format!(
        "{}\ndns:\n  fake-ip-filter: [profile.example.com, time.windows.com]\n  nameserver: [1.1.1.1]\n",
        basic_semantic_yaml()
    );
    let input = CandidateInput {
        source_yaml: Some(source.clone()),
        global_merge_yaml: None,
        merge_yaml: None,
        settings: cm_snap.clone(),
        profile_id: Some("prof-tun".into()),
        source_revision: None,
        settings_revision: 1,
        op_seq: 1,
    };
    let forward_yaml =
        generate_forward_semantic_candidate(&input, CommittedMetadataHost::Service, "gvisor")
            .unwrap();
    let local_yaml =
        generate_forward_semantic_candidate(&input, CommittedMetadataHost::Local, "gvisor")
            .unwrap();

    let snap = CoreSettingsSnapshot {
        mixed_port: 7890,
        controller_port: 19090,
        tun_strict_route: true,
        dns_ipv6: true,
        dns_enhanced_mode: "fake-ip".into(),
        custom_fake_ip_filter: vec!["my.lan.extra".into(), "+.voice.example".into()],
        upstream_dns: vec!["https://doh.pub/dns-query".into()],
        ..Default::default()
    };
    let compiled = compile_with(&forward_yaml, &snap, true, tmp.path()).unwrap();
    let sem: Value = serde_norway::from_str(&compiled.semantic_yaml).unwrap();
    let local_val: Value = serde_norway::from_str(&local_yaml).unwrap();

    // Local vs Service agree on all app TUN/DNS settings fields (differ only on tun/dns enable).
    assert_eq!(
        sem.get("tun").unwrap().get("strict-route"),
        local_val.get("tun").unwrap().get("strict-route")
    );
    for key in ["ipv6", "enhanced-mode", "fake-ip-filter", "nameserver"] {
        assert_eq!(
            sem.get("dns").unwrap().get(key),
            local_val.get("dns").unwrap().get(key),
            "dns.{key} mismatch between service and local"
        );
    }
    assert_eq!(
        sem.get("tun")
            .unwrap()
            .get("enable")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        local_val
            .get("tun")
            .unwrap()
            .get("enable")
            .and_then(Value::as_bool),
        Some(false)
    );

    let dns = sem.get("dns").unwrap();
    assert_eq!(dns.get("ipv6").and_then(Value::as_bool), Some(true));
    assert_eq!(
        dns.get("enhanced-mode").and_then(Value::as_str),
        Some("fake-ip")
    );
    assert_eq!(
        filter_vec(dns)
            .iter()
            .filter(|s| s.as_str() == "my.lan.extra")
            .count(),
        1
    );
    assert!(filter_vec(dns).contains(&"profile.example.com".to_string()));
    assert!(filter_vec(dns).contains(&"time.windows.com".to_string()));
    let ns: Vec<&str> = dns
        .get("nameserver")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(ns, vec!["https://doh.pub/dns-query"]);
    assert!(sem.get("secret").is_none());
    assert!(sem.get("external-controller").is_none());
    let service_secret = "ab".repeat(32);
    assert!(!compiled.semantic_yaml.contains(&service_secret));
    let final_text = String::from_utf8(compiled.final_yaml.clone()).unwrap();
    assert!(final_text.contains("127.0.0.1:19091") && final_text.contains(&service_secret));

    // Recompiling service semantic YAML with the same snapshot produces identical TUN/DNS blocks.
    let recompiled = compile_with(&compiled.semantic_yaml, &snap, true, tmp.path()).unwrap();
    let re_sem: Value = serde_norway::from_str(&recompiled.semantic_yaml).unwrap();
    assert_eq!(re_sem.get("tun"), sem.get("tun"));
    assert_eq!(re_sem.get("dns"), sem.get("dns"));

    // force_tun=false (service non-TUN path) keeps tun.enable=false while applying fields.
    let non_tun = compile_with(&source, &snap, false, tmp.path()).unwrap();
    let non_tun_val: Value = serde_norway::from_str(&non_tun.semantic_yaml).unwrap();
    assert_eq!(
        non_tun_val
            .get("tun")
            .unwrap()
            .get("enable")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        non_tun_val
            .get("tun")
            .unwrap()
            .get("strict-route")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(DNS_DEFAULT_YAML.contains("dns.msftncsi.com"));
    assert!(cm_snap.validate().is_ok());
}

#[test]
fn invalid_snapshot_rejected_before_filesystem_or_candidate_work_without_leaking() {
    let tmp = tempfile::tempdir().unwrap();
    let providers_root = tmp.path().join("never-created-providers");
    let base = core_snapshot(7890, 19090);

    let bad_values = [
        CoreSettingsSnapshot {
            dns_enhanced_mode: "invalid-mode".into(),
            ..base.clone()
        },
        CoreSettingsSnapshot {
            custom_fake_ip_filter: vec!["https://secret-token.example".into()],
            ..base.clone()
        },
        CoreSettingsSnapshot {
            upstream_dns: vec!["https://user:secretpass@dns.example/dns-query".into()],
            ..base.clone()
        },
    ];
    for snap in bad_values {
        let err = compile_with(&basic_semantic_yaml(), &snap, true, &providers_root)
            .expect_err("invalid snapshot must fail");
        assert_eq!(err.code, ServiceErrorCode::InvalidRequest);
        assert!(!err.message.contains("secret-token"));
        assert!(!err.message.contains("secretpass"));
        assert!(!providers_root.exists());
    }
}
