#![cfg(windows)]
// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use core_api::{LogLevel, ServiceTransport, ServiceTransportOptions, StreamStatus, Transport};
use serde_json::json;
use service_ipc::{
    ApplyConfigCommand, CoreMethod, CoreRequestCommand, CoreSettingsSnapshot, OperationState,
    ServiceCoreState, ServiceErrorCode, ServiceResult, StartCoreCommand,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

fn workspace_core_path() -> Option<PathBuf> {
    for var in ["GPUI_PROXY_TEST_CORE", "GPUI_PROXY_TEST_CORE_PATH"] {
        if let Some(p) = std::env::var_os(var).filter(|s| !s.is_empty()) {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let local = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .join("resources/core/mihomo.exe");
    local.is_file().then_some(local)
}

fn free_ports(n: usize) -> Vec<u16> {
    let mut out = Vec::new();
    let mut listeners = Vec::new();
    while out.len() < n {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        if p >= 1024 && !out.contains(&p) {
            out.push(p);
        }
        listeners.push(l);
    }
    drop(listeners);
    out
}

fn semantic_yaml(order: &str) -> String {
    format!(
        "proxies: []\nproxy-groups:\n  - name: SelectGroup\n    type: select\n    proxies: [{order}]\nrules:\n  - MATCH,SelectGroup\n"
    )
}

async fn spawn_local_204_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, handle)
}

async fn exercise_trait_basics(t: &impl Transport) {
    let v = t.version().await.unwrap();
    assert!(!v.version.is_empty());
    let _ = t.configs().await.unwrap();
    assert!(
        t.proxies()
            .await
            .unwrap()
            .proxies
            .contains_key("SelectGroup")
    );
    assert!(!t.rules().await.unwrap().rules.is_empty());
    let _ = t.connections().await.unwrap();
    let _ = t.proxy_providers().await.unwrap();
    t.select_proxy("SelectGroup", "REJECT").await.unwrap();
    t.select_proxy("SelectGroup", "DIRECT").await.unwrap();
    t.close_all_connections().await.unwrap();
    let denied = t
        .reload_configs(Path::new("nonexistent.yaml"), true)
        .await
        .unwrap_err();
    assert_eq!(denied.service_code(), Some(ServiceErrorCode::MethodDenied));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_service_host_end_to_end_transport_without_secret_or_http_reload() {
    let Some(core_exe) = workspace_core_path() else {
        eprintln!("skipping real service host test: mihomo.exe not found");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let sid = gpui_proxy_platform::current_user_sid().unwrap();
    let pipe_name = format!(r"\\.\pipe\gpui-proxy-st-host-{}", Uuid::new_v4().simple());
    let mut opts = service_host::HostOptions::for_testing(tmp.path(), core_exe, &pipe_name, sid);
    opts.force_tun = false;
    opts.max_clients = 8;

    let host = service_host::ServiceHost::open(opts.clone()).await.unwrap();
    let pipe = host.start_named_pipe_server(&pipe_name, 8).await.unwrap();

    let transport_opts = ServiceTransportOptions {
        pipe_name: pipe_name.clone(),
        request_timeout: Duration::from_secs(30),
        connect_timeout: Duration::from_secs(10),
        reconcile_timeout: Duration::from_secs(10),
        io_timeout: Duration::from_secs(15),
        ..ServiceTransportOptions::default()
    };
    let transport = ServiceTransport::connect_with_options(transport_opts)
        .await
        .unwrap();

    let initial = transport.status().await.unwrap();
    assert_eq!(initial.state, ServiceCoreState::Stopped);
    assert!(!host.is_stopping());

    let ports = free_ports(2);
    let (mixed_port, controller_port) = (ports[0], ports[1]);
    let snap = CoreSettingsSnapshot {
        mixed_port,
        controller_port,
        allow_lan: false,
        mode: "rule".to_string(),
        log_level: "info".to_string(),
        ..Default::default()
    };

    let start_res = transport
        .start_core(StartCoreCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 0,
            semantic_yaml: semantic_yaml("DIRECT, REJECT"),
            profile_id: Some("prof-1".to_string()),
            source_revision: Some("rev-1".to_string()),
            settings_revision: 1,
            core_settings_snapshot: snap.clone(),
        })
        .await
        .unwrap();
    let core_gen = start_res.core_generation;
    assert_eq!(transport.core_generation(), Some(core_gen));
    let active_cfg1 = host.status().active_config_generation.unwrap();

    exercise_trait_basics(&transport).await;

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let unauth = http
        .put(format!(
            "http://127.0.0.1:{controller_port}/configs?force=true"
        ))
        .json(&json!({"path": "C:\\evil.yaml"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    for m in [CoreMethod::Put, CoreMethod::Patch] {
        let err = transport
            .core_request(CoreRequestCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 0,
                core_generation: core_gen,
                method: m,
                path: "/configs".to_string(),
                query: String::new(),
                body: Some(json!({"path": "C:\\evil.yaml"})),
            })
            .await
            .unwrap_err();
        assert_eq!(err.service_code(), Some(ServiceErrorCode::MethodDenied));
    }

    let bad_select = transport
        .select_proxy("SelectGroup", "DefinitelyMissingNode")
        .await
        .unwrap_err();
    assert!(bad_select.status().is_some_and(|s| (400..500).contains(&s)));
    assert_eq!(bad_select.core_generation, Some(core_gen));

    let (delay_port, delay_server) = spawn_local_204_server().await;
    let test_url = format!("http://127.0.0.1:{delay_port}/generate_204");
    let delay_ms = transport
        .node_delay("DIRECT", &test_url, 5000)
        .await
        .unwrap();
    assert!(delay_ms < 60_000);
    delay_server.abort();

    let wrong_gen_apply = transport
        .apply_config(ApplyConfigCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 0,
            expected_core_generation: Uuid::new_v4(),
            semantic_yaml: semantic_yaml("REJECT, DIRECT"),
            profile_id: Some("prof-1".to_string()),
            source_revision: Some("rev-2".to_string()),
            settings_revision: 2,
            core_settings_snapshot: snap.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(
        wrong_gen_apply.service_code(),
        Some(ServiceErrorCode::CoreGenerationMismatch)
    );

    let apply_op_id = Uuid::new_v4();
    let apply_res = transport
        .apply_config(ApplyConfigCommand {
            operation_id: apply_op_id,
            op_seq: 0,
            expected_core_generation: core_gen,
            semantic_yaml: semantic_yaml("REJECT, DIRECT"),
            profile_id: Some("prof-1".to_string()),
            source_revision: Some("rev-2".to_string()),
            settings_revision: 2,
            core_settings_snapshot: snap.clone(),
        })
        .await
        .unwrap();
    assert_eq!(apply_res.core_generation, core_gen);
    assert_ne!(apply_res.config_generation, active_cfg1);

    let report = transport.operation_status(apply_op_id).await.unwrap();
    assert_eq!(report.state, OperationState::Committed);
    assert!(matches!(
        report
            .result
            .and_then(|v| serde_json::from_value::<ServiceResult>(v).ok()),
        Some(ServiceResult::ApplyConfig(_))
    ));

    let tail = transport.get_log_tail(50).await.unwrap();
    assert_eq!(tail.core_generation, core_gen);
    assert!(tail.lines.len() <= 50);
    let tail_too_many = transport.get_log_tail(101).await.unwrap_err();
    assert_eq!(
        tail_too_many.service_code(),
        Some(ServiceErrorCode::InvalidRequest)
    );

    let traffic = transport.traffic_stream().await.unwrap();
    let memory = transport.memory_stream().await.unwrap();
    let logs = transport.logs_stream(LogLevel::Info).await.unwrap();
    assert_eq!(host.active_stream_count(), 3);

    let concurrent_proxies = transport.proxies().await.unwrap();
    assert!(concurrent_proxies.proxies.contains_key("SelectGroup"));

    let t_sample = tokio::time::timeout(Duration::from_secs(15), traffic.recv())
        .await
        .expect("traffic stream produced a sample within 15s")
        .unwrap();
    assert_eq!(t_sample.core_generation, core_gen);

    let m_sample = tokio::time::timeout(Duration::from_secs(15), memory.recv())
        .await
        .expect("memory stream produced a sample within 15s")
        .unwrap();
    assert_eq!(m_sample.core_generation, core_gen);
    assert!(!transport.proxies().await.unwrap().proxies.is_empty());

    traffic.cancel();
    memory.cancel();
    logs.cancel();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while host.active_stream_count() != 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        host.active_stream_count(),
        0,
        "all service streams unsubscribed"
    );

    let secret = std::fs::read_to_string(host.secret_file_path()).unwrap_or_default();
    let secret = secret.trim();
    if !secret.is_empty() {
        assert!(!format!("{transport:?}").contains(secret));
    }

    transport.stop_core().await.unwrap();
    let after_stop = transport.status().await.unwrap();
    assert_eq!(after_stop.state, ServiceCoreState::Stopped);
    assert!(!after_stop.desired_running);
    assert_eq!(transport.core_generation(), None);
    assert!(matches!(traffic.status(), StreamStatus::Cancelled));

    transport.close().await;
    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}
