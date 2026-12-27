// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use service_host::{CandidateCompileInput, HostOptions, ServiceHost, compile_service_candidate};
use service_ipc::{
    CoreMethod, CoreSettingsSnapshot, ServiceCommand, ServiceCoreState, ServiceErrorCode,
    ServiceRequest, ServiceResult,
};

mod common;
use common::{
    apply_cmd, basic_semantic_yaml, core_req_cmd, core_snapshot, free_ports, start_cmd, test_sid,
    unique_pipe_name,
};

fn real_opts(dir: &std::path::Path) -> HostOptions {
    let core = common::workspace_core_path().expect("mihomo.exe available");
    let mut opts = HostOptions::for_testing(dir, core, unique_pipe_name("prov"), test_sid())
        .with_force_tun(false);
    opts.startup_timeout = Duration::from_secs(15);
    opts.readiness_interval = Duration::from_millis(150);
    opts.verify_timeout = Duration::from_secs(8);
    opts
}

fn provider_fixture_body(node_name: &str) -> String {
    format!(
        "proxies:\n  - name: {node_name}\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: provider-pass\n"
    )
}

fn rewritten_provider_paths(
    yaml: &str,
    profile_id: &str,
    providers_root: &Path,
    snap: &CoreSettingsSnapshot,
) -> BTreeMap<String, PathBuf> {
    let compiled = compile_service_candidate(&CandidateCompileInput {
        input_yaml: yaml,
        profile_id: Some(profile_id),
        snapshot: snap,
        providers_root,
        secret: &"ab".repeat(32),
        actual_controller_port: snap.controller_port,
        actual_mixed_port: snap.mixed_port,
        force_tun: false,
    })
    .expect("candidate compiles");
    let sem: serde_norway::Value = serde_norway::from_str(&compiled.semantic_yaml).unwrap();
    sem.get("proxy-providers")
        .and_then(serde_norway::Value::as_mapping)
        .expect("proxy-providers mapping")
        .iter()
        .map(|(k, v)| {
            let name = k.as_str().unwrap().to_string();
            let path = v
                .get("path")
                .and_then(serde_norway::Value::as_str)
                .expect("rewritten path")
                .to_string();
            (name, PathBuf::from(path))
        })
        .collect()
}

async fn get_providers_proxies_body(
    host: &ServiceHost,
    core_gen: uuid::Uuid,
    op_seq: u64,
) -> String {
    let resp = host
        .handle_request(ServiceRequest::new(core_req_cmd(
            uuid::Uuid::new_v4(),
            op_seq,
            core_gen,
            CoreMethod::Get,
            "/providers/proxies",
            "",
            None,
        )))
        .await
        .into_result()
        .unwrap();
    match resp {
        ServiceResult::CoreRequest(r) => {
            assert_eq!(r.status, 200);
            r.body.unwrap().to_string()
        }
        _ => panic!("expected core request result"),
    }
}

// Original end-to-end loopback HTTP download is intentionally impossible under WP04 SSRF policy.
// Cache-path and reload coverage now drives mihomo's post-download provider-cache stage directly:
// the exact content-hashed .dat cache files at the service-rewritten paths are pre-seeded with
// isolated YAML fixtures, and type:http providers use https://example.invalid/*.yaml (reserved
// non-resolving domain, never reachable as loopback or external Internet) so mihomo loads providers
// from the rewritten cache files on initial start and on PUT /configs hot reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_mihomo_provider_cache_paths_download_and_reload() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = real_opts(tmp.path());
    let providers_root = opts.paths.providers_dir.clone();
    let host = ServiceHost::open(opts).await.unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let supplied_path = tmp.path().join("user-supplied-provider.yaml");
    let mk_yaml = |extra_url: Option<String>| {
        let extra = extra_url
            .map(|u| format!("  subB:\n    type: http\n    url: {u}\n    interval: 3600\n"))
            .unwrap_or_default();
        format!(
            "proxy-providers:\n  subA:\n    type: http\n    url: https://example.invalid/a.yaml\n    interval: 3600\n    path: {}\n{extra}proxy-groups:\n  - name: G\n    type: select\n    use: [subA]\n    proxies: [DIRECT]\nrules:\n  - MATCH,G\n",
            supplied_path.display().to_string().replace('\\', "/")
        )
    };

    let yaml_v1 = mk_yaml(None);
    let paths_v1 = rewritten_provider_paths(&yaml_v1, "prov-prof", &providers_root, &snap);
    let cache_path_a = paths_v1["subA"].clone();
    std::fs::create_dir_all(cache_path_a.parent().unwrap()).unwrap();
    std::fs::write(&cache_path_a, provider_fixture_body("ProviderNode1")).unwrap();

    let start = host
        .handle_request(ServiceRequest::new(start_cmd(
            uuid::Uuid::new_v4(),
            1,
            &yaml_v1,
            "prov-prof",
            "rev1",
            1,
            snap.clone(),
        )))
        .await;
    assert!(
        start.error.is_none(),
        "provider start failed: {:?}",
        start.error
    );
    let core_gen = host.status().core_generation.unwrap();

    let prov_root_a = providers_root.join("prov-prof");
    let files_a: Vec<_> = std::fs::read_dir(&prov_root_a).unwrap().flatten().collect();
    assert_eq!(files_a.len(), 1, "one rewritten provider cache file");
    let fname_a = files_a[0].file_name().to_string_lossy().to_string();
    assert!(fname_a.ends_with(".dat"));
    assert_eq!(fname_a.len(), 68);
    assert!(fname_a.chars().take(64).all(|c| c.is_ascii_hexdigit()));
    assert_eq!(prov_root_a.join(&fname_a), cache_path_a);
    assert!(
        std::fs::read_to_string(&cache_path_a)
            .unwrap()
            .contains("ProviderNode1"),
        "mihomo loaded provider from rewritten provider cache path without overwriting fixture"
    );

    // User-supplied provider path must never be created or read by mihomo.
    assert!(!supplied_path.exists());

    let body = get_providers_proxies_body(&host, core_gen, 2).await;
    assert!(body.contains("subA"));
    assert!(body.contains("ProviderNode1"));

    let yaml_v2 = mk_yaml(Some("https://example.invalid/b.yaml".to_string()));
    let paths_v2 = rewritten_provider_paths(&yaml_v2, "prov-prof", &providers_root, &snap);
    let cache_path_b = paths_v2["subB"].clone();
    assert_ne!(cache_path_a, cache_path_b);
    assert_eq!(paths_v2["subA"], cache_path_a);
    std::fs::write(&cache_path_b, provider_fixture_body("ProviderNode2")).unwrap();

    let apply = host
        .handle_request(ServiceRequest::new(apply_cmd(
            uuid::Uuid::new_v4(),
            3,
            core_gen,
            &yaml_v2,
            "prov-prof",
            "rev2",
            2,
            snap,
        )))
        .await;
    assert!(
        apply.error.is_none(),
        "provider apply failed: {:?}",
        apply.error
    );
    assert_eq!(host.status().core_generation, Some(core_gen));
    let files_after: Vec<_> = std::fs::read_dir(&prov_root_a).unwrap().flatten().collect();
    assert_eq!(
        files_after.len(),
        2,
        "two distinct provider cache files isolated"
    );
    assert!(files_after.iter().any(|e| e.path() == cache_path_a));
    assert!(files_after.iter().any(|e| e.path() == cache_path_b));

    let mut body_after = String::new();
    for attempt in 0..20 {
        body_after = get_providers_proxies_body(&host, core_gen, 10 + attempt).await;
        if body_after.contains("ProviderNode2") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(body_after.contains("subA"));
    assert!(body_after.contains("subB"));
    assert!(body_after.contains("ProviderNode1"));
    assert!(
        body_after.contains("ProviderNode2"),
        "reloaded provider loaded nodes from second rewritten cache file: {body_after}"
    );
    assert!(!supplied_path.exists());

    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_mihomo_rejects_loopback_and_private_provider_urls() {
    let tmp = tempfile::tempdir().unwrap();
    let host = ServiceHost::open(real_opts(tmp.path())).await.unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let user_path = tmp.path().join("must-not-be-created.yaml");

    let mut seq = 1u64;
    for bad_url in [
        format!("http://127.0.0.1:{}/a.yaml", ports[0]),
        "http://127.1:8080/a.yaml".to_string(),
        "http://[::1]:8080/a.yaml".to_string(),
        "http://localhost:8080/a.yaml".to_string(),
        "http://10.1.2.3/a.yaml".to_string(),
        "http://192.168.1.1/a.yaml".to_string(),
        "http://169.254.169.254/latest/meta-data".to_string(),
        "file:///C:/Windows/win.ini".to_string(),
    ] {
        for section in ["proxy-providers", "rule-providers"] {
            let yaml = format!(
                "{section}:\n  subA:\n    type: http\n    url: {bad_url}\n    interval: 3600\n    path: {}\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,G\n",
                user_path.display().to_string().replace('\\', "/")
            );
            let resp = host
                .handle_request(ServiceRequest::new(start_cmd(
                    uuid::Uuid::new_v4(),
                    seq,
                    &yaml,
                    "prov-prof",
                    "rev-bad",
                    seq,
                    snap.clone(),
                )))
                .await;
            seq += 1;
            let err = resp
                .error
                .unwrap_or_else(|| panic!("loopback/private provider must be rejected: {bad_url}"));
            assert_eq!(
                err.code,
                ServiceErrorCode::InvalidRequest,
                "unexpected error for {bad_url}: {err:?}"
            );
            assert!(
                err.message.contains("type:http provider url"),
                "rejection must come from provider URL policy for {bad_url}: {err:?}"
            );
            assert_eq!(host.status().state, ServiceCoreState::Crashed);
            assert_eq!(host.status().pid, None);
            assert!(host.status().core_generation.is_none());
        }
    }

    let profile_dir = tmp.path().join("providers").join("prov-prof");
    if profile_dir.exists() {
        let leftover: Vec<_> = std::fs::read_dir(&profile_dir).unwrap().flatten().collect();
        assert!(leftover.is_empty(), "no cache files for rejected providers");
    }
    assert!(!user_path.exists());
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn journal_eviction_and_restart_still_block_old_seq_replay() {
    let tmp = tempfile::tempdir().unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let dir = tmp.path().to_path_buf();

    let first_op = uuid::Uuid::new_v4();
    let host1 = ServiceHost::open(real_opts(&dir)).await.unwrap();
    let start_r = host1
        .handle_request(ServiceRequest::new(start_cmd(
            first_op,
            1,
            &basic_semantic_yaml(),
            "ev",
            "r1",
            1,
            snap.clone(),
        )))
        .await;
    assert!(start_r.error.is_none());
    let c1 = host1.status().active_config_generation.unwrap();

    for seq in 2..=70u64 {
        let r = host1
            .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
                operation_id: uuid::Uuid::new_v4(),
                op_seq: seq,
            }))
            .await;
        assert!(r.error.is_none());
    }
    assert_eq!(host1.tracked_operation_count(), 64);

    host1.shutdown_for_service_stop().await.unwrap();
    let host2 = ServiceHost::open(real_opts(&dir)).await.unwrap();
    let st = host2.status();
    assert!(st.highest_received_op_seq >= 70);

    let replay_evicted = host2
        .handle_request(ServiceRequest::new(start_cmd(
            first_op,
            1,
            &basic_semantic_yaml(),
            "ev",
            "r1",
            1,
            snap,
        )))
        .await;
    assert_eq!(
        replay_evicted.error.map(|e| e.code),
        Some(ServiceErrorCode::StaleOperation)
    );
    assert_eq!(host2.status().active_config_generation, Some(c1));
    assert_eq!(host2.status().state, ServiceCoreState::Stopped);

    host2.shutdown_for_service_stop().await.unwrap();
}

#[test]
fn binary_boundary_hash_and_user_writable_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let core_src = common::workspace_core_path().unwrap();
    let copied = tmp.path().join("mihomo-copy.exe");
    std::fs::copy(&core_src, &copied).unwrap();

    // Binary boundary enabled rejects binaries in user-writable %TEMP% locations.
    let opts = HostOptions::for_testing(tmp.path(), &copied, unique_pipe_name("bin"), test_sid())
        .with_enforce_binary_boundary(true);
    let err = opts.validate().unwrap_err();
    assert!(err.to_string().contains("user-writable"));

    // With boundary enforcement off in validate() but hash expectation set, verify_runtime_core_boundary checks hash.
    let mut hash_opts =
        HostOptions::for_testing(tmp.path(), &copied, unique_pipe_name("bin2"), test_sid());
    hash_opts.enforce_binary_boundary = true;
    assert!(
        hash_opts.verify_runtime_core_boundary().is_err(),
        "user-writable core path rejected"
    );
    hash_opts.expected_core_sha256 = Some("0".repeat(64));
    assert!(hash_opts.verify_core_hash().is_err());
    let actual = gpui_proxy_platform::privilege::sha256_file(&copied).unwrap();
    hash_opts.expected_core_sha256 = Some(actual);
    assert!(hash_opts.verify_core_hash().is_ok());

    // Wrong hash fails verification.
    hash_opts.expected_core_sha256 = Some("f".repeat(64));
    assert!(hash_opts.verify_core_hash().is_err());
}
