use std::time::Duration;

use service_host::{HostOptions, ServiceHost};
use service_ipc::{
    CoreMethod, ServiceCommand, ServiceCoreState, ServiceErrorCode, ServiceRequest, ServiceResult,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_mihomo_provider_cache_paths_download_and_reload() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tmp = tempfile::tempdir().unwrap();
    let providers_root = tmp.path().join("providers");
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let srv_port = listener.local_addr().unwrap().port();
    let provider_body = "proxies:\n  - name: ProviderNode1\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: provider-pass\n";
    let body_bytes = provider_body.as_bytes().to_vec();
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = body_bytes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });

    let host = ServiceHost::open(real_opts(tmp.path())).await.unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let mk_yaml = |extra_url: Option<String>| {
        let extra = extra_url
            .map(|u| format!("  subB:\n    type: http\n    url: {u}\n    interval: 3600\n"))
            .unwrap_or_default();
        format!(
            "proxy-providers:\n  subA:\n    type: http\n    url: http://127.0.0.1:{srv_port}/a.yaml\n    interval: 3600\n    path: C:\\user-writable\\evil.yaml\n{extra}proxy-groups:\n  - name: G\n    type: select\n    use: [subA]\n    proxies: [DIRECT]\nrules:\n  - MATCH,G\n"
        )
    };

    let start = host
        .handle_request(ServiceRequest::new(start_cmd(
            uuid::Uuid::new_v4(),
            1,
            &mk_yaml(None),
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
    assert!(fname_a.chars().take(64).all(|c| c.is_ascii_hexdigit()));
    let cache_path_a = prov_root_a.join(&fname_a);
    assert!(
        cache_path_a.exists(),
        "mihomo populated rewritten provider cache path"
    );

    // Same provider path in source was user path; verify mihomo never created user-supplied path.
    assert!(!std::path::Path::new(r"C:\user-writable\evil.yaml").exists());

    let resp = host
        .handle_request(ServiceRequest::new(core_req_cmd(
            uuid::Uuid::new_v4(),
            2,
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
            assert!(r.body.unwrap().to_string().contains("subA"));
        }
        _ => panic!(),
    }

    let extra_url = format!("http://127.0.0.1:{srv_port}/b.yaml");
    let apply = host
        .handle_request(ServiceRequest::new(apply_cmd(
            uuid::Uuid::new_v4(),
            3,
            core_gen,
            &mk_yaml(Some(extra_url)),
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
    let files_after: Vec<_> = std::fs::read_dir(&prov_root_a).unwrap().flatten().collect();
    assert_eq!(
        files_after.len(),
        2,
        "two distinct provider cache files isolated"
    );
    assert!(files_after.iter().any(|e| e.path() == cache_path_a));

    srv_task.abort();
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

    // With boundary enforcement off in validate() but hash expectation set, verify_core_boundary checks hash.
    let mut hash_opts =
        HostOptions::for_testing(tmp.path(), &copied, unique_pipe_name("bin2"), test_sid());
    hash_opts.enforce_binary_boundary = true;
    assert!(
        hash_opts.verify_core_boundary().is_err(),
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
