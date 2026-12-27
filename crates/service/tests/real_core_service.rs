// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use serde_json::json;
use service_host::{HostOptions, ServiceHost};
use service_ipc::{
    CoreMethod, EventStreamKind, OperationState, ServerFrame, ServiceCommand, ServiceCoreState,
    ServiceErrorCode, ServiceRequest, ServiceResult, StreamEndReason, encode_request_frame,
};

mod common;
use common::{
    PipeTestClient, apply_cmd, basic_semantic_yaml, core_req_cmd, core_snapshot, free_ports,
    log_tail_cmd, process_is_running, start_cmd, subscribe_cmd, test_sid, unique_pipe_name,
    unsubscribe_cmd,
};

fn real_opts(dir: &std::path::Path) -> HostOptions {
    let core = common::workspace_core_path().expect("mihomo.exe available");
    let mut opts = HostOptions::for_testing(dir, core, unique_pipe_name("real"), test_sid())
        .with_force_tun(false);
    opts.startup_timeout = Duration::from_secs(15);
    opts.readiness_interval = Duration::from_millis(150);
    opts.verify_timeout = Duration::from_secs(8);
    opts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_core_transactions_core_request_secret_isolation_and_idempotency() {
    let tmp = tempfile::tempdir().unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let opts = real_opts(tmp.path());
    let pipe_name = opts.pipe_name.clone();
    let host = ServiceHost::open(opts).await.unwrap();
    let pipe = host.start_pipe_server().await.unwrap();
    let mut client = PipeTestClient::connect(&pipe_name).await.unwrap();

    // start_core with 32 MiB config frame capacity (real config small).
    let op_start = uuid::Uuid::new_v4();
    let start_command = start_cmd(
        op_id_val(op_start),
        1,
        &basic_semantic_yaml(),
        "prof-1",
        "rev-1",
        1,
        snap.clone(),
    );
    let start_req = ServiceRequest::new(start_command.clone());
    let start_frame = encode_request_frame(&start_req).unwrap();
    assert!(start_frame.len() > 4);
    client.send_request(&start_req).await;
    let resp = client
        .next_matching_response(start_req.request_id, Duration::from_secs(30))
        .await
        .unwrap();
    let start_res = match resp.into_result().expect("start_core ok") {
        ServiceResult::StartCore(r) => r,
        other => panic!("expected StartCore result, got {other:?}"),
    };
    assert!(!start_res.already_running);
    let g1 = start_res.core_generation;
    let c1 = start_res.config_generation;

    let st = host.status();
    assert_eq!(st.state, ServiceCoreState::Running);
    assert_eq!(st.core_generation, Some(g1));
    assert_eq!(st.active_config_generation, Some(c1));
    assert!(st.desired_running);
    let pid1 = st.pid.expect("running pid");
    let mixed_actual = st.actual_mixed_port.unwrap();
    let ctrl_actual = st.actual_controller_port.unwrap();
    assert!(process_is_running(pid1));

    // Second client reconnect with same metadata must not spawn or increment port.
    let mut client2 = PipeTestClient::connect(&pipe_name).await.unwrap();
    let reconnect = client2
        .call(start_cmd(
            uuid::Uuid::new_v4(),
            2,
            &basic_semantic_yaml(),
            "prof-1",
            "rev-1",
            1,
            snap.clone(),
        ))
        .await
        .into_result()
        .expect("reconnect start_core ok");
    match reconnect {
        ServiceResult::StartCore(r) => {
            assert!(r.already_running);
            assert_eq!(r.core_generation, g1);
            assert_eq!(r.config_generation, c1);
        }
        other => panic!("unexpected reconnect result {other:?}"),
    }
    assert_eq!(host.status().pid, Some(pid1));
    assert_eq!(host.status().actual_mixed_port, Some(mixed_actual));

    // Whitelisted core_request routes & non-2xx passthrough.
    let ver = client
        .call(core_req_cmd(
            uuid::Uuid::new_v4(),
            3,
            g1,
            CoreMethod::Get,
            "/version",
            "",
            None,
        ))
        .await
        .into_result()
        .unwrap();
    match ver {
        ServiceResult::CoreRequest(r) => {
            assert_eq!(r.status, 200);
            assert!(r.body.unwrap().get("version").is_some());
        }
        _ => panic!("expected CoreRequest"),
    }

    let sel = client
        .call(core_req_cmd(
            uuid::Uuid::new_v4(),
            4,
            g1,
            CoreMethod::Put,
            "/proxies/SelectGroup",
            "",
            Some(json!({"name": "REJECT"})),
        ))
        .await
        .into_result()
        .unwrap();
    match sel {
        ServiceResult::CoreRequest(r) => assert_eq!(r.status, 204),
        _ => panic!("expected CoreRequest for select"),
    }

    let bad_sel = client
        .call(core_req_cmd(
            uuid::Uuid::new_v4(),
            5,
            g1,
            CoreMethod::Put,
            "/proxies/SelectGroup",
            "",
            Some(json!({"name": "DefinitelyMissingNode"})),
        ))
        .await
        .into_result()
        .unwrap();
    match bad_sel {
        ServiceResult::CoreRequest(r) => assert!(
            (400..500).contains(&r.status),
            "expected non-2xx passthrough, got {}",
            r.status
        ),
        _ => panic!("expected CoreRequest for bad select"),
    }

    // Stale core_generation rejected.
    let wrong_gen = client
        .call(core_req_cmd(
            uuid::Uuid::new_v4(),
            6,
            uuid::Uuid::new_v4(),
            CoreMethod::Get,
            "/version",
            "",
            None,
        ))
        .await;
    assert_eq!(
        wrong_gen.error.map(|e| e.code),
        Some(ServiceErrorCode::CoreGenerationMismatch)
    );

    // Direct HTTP with no or wrong secret is unauthorized; cannot replace apply_config.
    let http = reqwest::Client::new();
    let no_auth = http
        .put(format!("http://127.0.0.1:{ctrl_actual}/configs?force=true"))
        .json(&json!({"path": "C:\\evil.yaml"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status(), 401);
    let bad_auth = http
        .put(format!("http://127.0.0.1:{ctrl_actual}/configs?force=true"))
        .bearer_auth("wrong-secret")
        .json(&json!({"path": "C:\\evil.yaml"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_auth.status(), 401);
    for m in [CoreMethod::Put, CoreMethod::Patch] {
        let denied = host
            .handle_request(ServiceRequest::new(core_req_cmd(
                uuid::Uuid::new_v4(),
                99,
                g1,
                m,
                "/configs",
                "force=true",
                Some(json!({"path": "C:\\evil.yaml"})),
            )))
            .await;
        assert!(denied.error.is_some());
        assert_ne!(denied.result.map(|_| 1), Some(1));
    }

    // Secret isolation across IPC, candidates, state files and logs.
    let secret = std::fs::read_to_string(host.secret_file_path()).unwrap();
    let secret = secret.trim();
    assert_eq!(secret.len(), 64);
    let status_json = serde_json::to_string(&host.status()).unwrap();
    assert!(!status_json.contains(secret));

    // start_core with different config metadata while healthy returns AlreadyRunning and leaves instance intact.
    let different = client2
        .call(start_cmd(
            uuid::Uuid::new_v4(),
            7,
            &basic_semantic_yaml(),
            "prof-1",
            "different-source-rev",
            1,
            snap.clone(),
        ))
        .await;
    assert_eq!(
        different.error.map(|e| e.code),
        Some(ServiceErrorCode::AlreadyRunning)
    );
    assert_eq!(host.status().pid, Some(pid1));

    let cfg_resp = client
        .call(core_req_cmd(
            uuid::Uuid::new_v4(),
            8,
            g1,
            CoreMethod::Get,
            "/configs",
            "",
            None,
        ))
        .await
        .into_result()
        .unwrap();
    assert!(!serde_json::to_string(&cfg_resp).unwrap().contains(secret));

    // Idempotent replay of original completed start_core (same command, new request_id).
    let replay_req = ServiceRequest::with_request_id(uuid::Uuid::new_v4(), start_command.clone());
    let replay_resp = client.call(replay_req.command.clone()).await;
    match replay_resp.result.unwrap() {
        ServiceResult::StartCore(r) => {
            assert_eq!(r.core_generation, g1);
            assert_eq!(r.config_generation, c1);
            assert!(
                !r.already_running,
                "journal replay returns original recorded result"
            );
        }
        _ => panic!("expected replayed StartCore"),
    }
    assert_eq!(host.status().pid, Some(pid1));

    // Same operation_id with different content -> IdempotencyConflict.
    let conflict = client
        .call(start_cmd(
            op_start,
            8,
            &format!("{}\n# changed\n", basic_semantic_yaml()),
            "prof-1",
            "rev-1",
            1,
            snap.clone(),
        ))
        .await;
    assert_eq!(
        conflict.error.map(|e| e.code),
        Some(ServiceErrorCode::IdempotencyConflict)
    );

    // Unknown operation_id with op_seq <= highest_received -> StaleOperation with current status.
    let stale = client
        .call(start_cmd(
            uuid::Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "prof-1",
            "rev-1",
            1,
            snap.clone(),
        ))
        .await;
    let stale_err = stale.error.unwrap();
    assert_eq!(stale_err.code, ServiceErrorCode::StaleOperation);
    assert!(stale_err.status.is_some());
    assert!(stale_err.status.unwrap().highest_received_op_seq >= 2);

    // operation_status known vs NotFound.
    let op_st = client
        .call(ServiceCommand::OperationStatus {
            operation_id: op_start,
        })
        .await
        .into_result()
        .unwrap();
    match op_st {
        ServiceResult::OperationStatus(r) => {
            assert_eq!(r.state, OperationState::Committed);
            assert!(r.result.is_some());
        }
        _ => panic!("expected OperationStatus"),
    }
    let not_found = client
        .call(ServiceCommand::OperationStatus {
            operation_id: uuid::Uuid::new_v4(),
        })
        .await
        .into_result()
        .unwrap();
    match not_found {
        ServiceResult::OperationStatus(r) => assert_eq!(r.state, OperationState::NotFound),
        _ => panic!("expected NotFound report"),
    }

    // Hot apply_config keeps core_generation and advances config_generation.
    let yaml2 = basic_semantic_yaml().replace("[DIRECT, REJECT]", "[REJECT, DIRECT]");
    let c2_resp = client
        .call(apply_cmd(
            uuid::Uuid::new_v4(),
            10,
            g1,
            &yaml2,
            "prof-1",
            "rev-2",
            2,
            snap.clone(),
        ))
        .await
        .into_result()
        .expect("apply_config ok");
    let c2 = match c2_resp {
        ServiceResult::ApplyConfig(r) => {
            assert_eq!(r.core_generation, g1);
            assert_ne!(r.config_generation, c1);
            r.config_generation
        }
        _ => panic!("expected ApplyConfig"),
    };
    assert_eq!(host.status().active_config_generation, Some(c2));
    assert_eq!(host.status().state, ServiceCoreState::Running);

    // Wrong expected_core_generation.
    let mismatch = client
        .call(apply_cmd(
            uuid::Uuid::new_v4(),
            11,
            uuid::Uuid::new_v4(),
            &yaml2,
            "prof-1",
            "rev-2",
            2,
            snap.clone(),
        ))
        .await;
    assert_eq!(
        mismatch.error.map(|e| e.code),
        Some(ServiceErrorCode::CoreGenerationMismatch)
    );

    // Bad candidate that mihomo rejects (400) rolls back to LKG without losing active or core.
    let bad_yaml = "proxies:\n  - name: Bogus\n    type: totally-bogus-type\n    server: 127.0.0.1\n    port: 12345\nproxy-groups:\n  - name: SelectGroup\n    type: select\n    proxies: [Bogus, DIRECT]\nrules: [MATCH,SelectGroup]\n";
    let bad_apply_op = uuid::Uuid::new_v4();
    let bad_apply = client
        .call(apply_cmd(
            bad_apply_op,
            12,
            g1,
            bad_yaml,
            "prof-1",
            "rev-bad",
            3,
            snap.clone(),
        ))
        .await;
    assert!(
        bad_apply.error.is_some(),
        "bad candidate must be rejected, got {:?}",
        bad_apply.result
    );
    assert_eq!(
        host.status().active_config_generation,
        Some(c2),
        "active LKG unchanged after reject"
    );
    assert_eq!(host.status().state, ServiceCoreState::Running);
    assert_eq!(host.status().core_generation, Some(g1));
    let ver_after = client
        .call(core_req_cmd(
            uuid::Uuid::new_v4(),
            13,
            g1,
            CoreMethod::Get,
            "/version",
            "",
            None,
        ))
        .await
        .into_result()
        .unwrap();
    match ver_after {
        ServiceResult::CoreRequest(r) => assert_eq!(r.status, 200),
        _ => panic!("core still healthy after reject"),
    }
    let bad_op_report = host.operation_status(bad_apply_op).await;
    assert!(matches!(
        bad_op_report.state,
        OperationState::Rejected | OperationState::Failed | OperationState::RolledBack
    ));

    // Candidate files and state JSON never contain secret.
    let candidates_dir = host.paths().runtime_dir.join("candidates");
    for entry in std::fs::read_dir(&candidates_dir).unwrap().flatten() {
        let text = std::fs::read_to_string(entry.path()).unwrap();
        assert!(!text.contains(secret), "secret leaked into candidate file");
    }
    let runtime_state_text =
        std::fs::read_to_string(host.paths().runtime_dir.join("state.json")).unwrap();
    assert!(!runtime_state_text.contains(secret));
    let svc_state_text = std::fs::read_to_string(&host.paths().service_state_file).unwrap();
    assert!(!svc_state_text.contains(secret));

    // Log tail redacted and capped at 100 lines.
    let tail = client
        .call(log_tail_cmd(g1, 30))
        .await
        .into_result()
        .expect("log tail ok");
    match tail {
        ServiceResult::GetLogTail(r) => {
            assert!(r.lines.len() <= 30);
            assert!(!serde_json::to_string(&r).unwrap().contains(secret));
        }
        _ => panic!("expected LogTail"),
    }
    let logs_dir = tmp.path().join("logs");
    if let Ok(entries) = std::fs::read_dir(&logs_dir) {
        for entry in entries.flatten() {
            if entry.path().extension().and_then(|s| s.to_str()) == Some("log") {
                let t = std::fs::read_to_string(entry.path()).unwrap();
                assert!(!t.contains(secret), "secret leaked into log file");
            }
        }
    }

    // Streams subscribe/unsubscribe/stop lifecycle.
    let sub_req = ServiceRequest::new(subscribe_cmd(uuid::Uuid::new_v4(), 20, g1));
    client.send_request(&sub_req).await;
    // First frame on the wire for this subscription must be its response envelope.
    let mut first_resp = None;
    for _ in 0..50 {
        match client.read_frame(Duration::from_secs(5)).await {
            Some(frame @ ServerFrame::Response(_)) => {
                if let ServerFrame::Response(ref r) = frame
                    && r.request_id == Some(sub_req.request_id)
                {
                    first_resp = Some(r.clone());
                    break;
                }
                client.pending_push(frame);
            }
            Some(ev) => {
                if let ServerFrame::Event(e) = ev {
                    client.events.push(e);
                }
            }
            None => panic!("timeout waiting for subscribe response"),
        }
    }
    let sub_resp = first_resp.expect("subscribe response");
    let streams = match sub_resp.into_result().unwrap() {
        ServiceResult::SubscribeEvents(r) => r.streams,
        _ => panic!("expected SubscribeEvents result"),
    };
    assert_eq!(streams.len(), 3);
    assert_eq!(host.active_stream_count(), 3);

    // Wait for at least one real traffic/memory/log event frame with matching core_generation.
    let saw_event = client
        .wait_for_event(Duration::from_secs(10), |e| e.core_generation == g1)
        .await
        .is_some();
    assert!(saw_event, "received real core stream event");

    let sid0 = streams
        .iter()
        .find(|s| s.kind == EventStreamKind::Traffic)
        .unwrap()
        .stream_id;
    let un1 = client
        .call(unsubscribe_cmd(uuid::Uuid::new_v4(), 21, sid0))
        .await
        .into_result()
        .unwrap();
    assert!(matches!(un1, ServiceResult::UnsubscribeEvents(r) if r.removed));
    let un2 = client
        .call(unsubscribe_cmd(uuid::Uuid::new_v4(), 22, sid0))
        .await
        .into_result()
        .unwrap();
    assert!(matches!(un2, ServiceResult::UnsubscribeEvents(r) if !r.removed));

    // Wait for StreamEnded Unsubscribed for sid0 (or observe registry shrink).
    let saw_unsub_end = client
        .wait_for_event(Duration::from_secs(5), |e| {
            e.stream_id == sid0
                && matches!(
                    e.event,
                    service_ipc::ServiceEvent::StreamEnded {
                        reason: StreamEndReason::Unsubscribed
                    }
                )
        })
        .await
        .is_some();
    assert!(saw_unsub_end, "received StreamEnded(Unsubscribed)");

    let stop_resp = client
        .call(ServiceCommand::StopCore {
            operation_id: uuid::Uuid::new_v4(),
            op_seq: 30,
        })
        .await;
    assert!(
        stop_resp.error.is_none(),
        "stop_core ok: {:?}",
        stop_resp.error
    );
    assert_eq!(host.status().state, ServiceCoreState::Stopped);
    assert!(!host.desired_running());
    assert!(!process_is_running(pid1), "mihomo exited after stop_core");
    let s_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while host.active_stream_count() != 0 && std::time::Instant::now() < s_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        host.active_stream_count(),
        0,
        "all streams cleaned after core stop"
    );

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
    assert!(host.last_exit_clean());
    assert!(!host.desired_running());
}

fn op_id_val(u: uuid::Uuid) -> uuid::Uuid {
    u
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scm_stop_preserves_desired_and_reopen_restores_active_lkg() {
    let tmp = tempfile::tempdir().unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let dir = tmp.path().to_path_buf();

    let host1 = ServiceHost::open(real_opts(&dir)).await.unwrap();
    let op_start = uuid::Uuid::new_v4();
    let started = host1
        .handle_request(ServiceRequest::new(start_cmd(
            op_start,
            1,
            &basic_semantic_yaml(),
            "prof-a",
            "rev-a",
            1,
            snap.clone(),
        )))
        .await
        .into_result()
        .unwrap();
    let (g1, c1) = match started {
        ServiceResult::StartCore(r) => (r.core_generation, r.config_generation),
        _ => panic!("start result"),
    };
    assert!(host1.desired_running());

    host1.shutdown_for_service_stop().await.unwrap();
    assert!(
        host1.desired_running(),
        "SCM stop must preserve desired_running"
    );
    assert!(
        host1.last_exit_clean(),
        "clean SCM stop sets last_exit_clean"
    );

    // Service "restart" after clean or abnormal stop with desired_running=true restores from active LKG.
    let host2 = ServiceHost::open(real_opts(&dir)).await.unwrap();
    assert_eq!(host2.status().state, ServiceCoreState::Running);
    assert!(host2.desired_running());
    assert_eq!(host2.status().active_config_generation, Some(c1));
    let g2 = host2.status().core_generation.unwrap();
    assert_ne!(
        g2, g1,
        "restart after service relaunch allocates new core_generation"
    );

    // Reconnecting UI start_core with matching metadata reconnects existing instance without port bump.
    let re = host2
        .handle_request(ServiceRequest::new(start_cmd(
            uuid::Uuid::new_v4(),
            5,
            &basic_semantic_yaml(),
            "prof-a",
            "rev-a",
            1,
            snap.clone(),
        )))
        .await
        .into_result()
        .unwrap();
    match re {
        ServiceResult::StartCore(r) => {
            assert!(r.already_running);
            assert_eq!(r.core_generation, g2);
            assert_eq!(r.config_generation, c1);
        }
        _ => panic!("expected StartCore"),
    }

    host2
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: uuid::Uuid::new_v4(),
            op_seq: 10,
        }))
        .await
        .into_result()
        .expect("stop_core");
    assert!(!host2.desired_running());
    host2.shutdown_for_service_stop().await.unwrap();

    let host3 = ServiceHost::open(real_opts(&dir)).await.unwrap();
    assert_eq!(host3.status().state, ServiceCoreState::Stopped);
    assert!(
        !host3.desired_running(),
        "explicit stop persisted desired_running=false"
    );
    host3.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_core_rotates_core_generation_and_keeps_active() {
    let tmp = tempfile::tempdir().unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let host = ServiceHost::open(real_opts(tmp.path())).await.unwrap();
    let started = host
        .handle_request(ServiceRequest::new(start_cmd(
            uuid::Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "p1",
            "r1",
            1,
            snap,
        )))
        .await
        .into_result()
        .unwrap();
    let (g1, c1) = match started {
        ServiceResult::StartCore(r) => (r.core_generation, r.config_generation),
        _ => panic!(),
    };
    let res = host
        .handle_request(ServiceRequest::new(ServiceCommand::RestartCore {
            operation_id: uuid::Uuid::new_v4(),
            op_seq: 2,
        }))
        .await;
    assert!(res.error.is_none(), "restart_core ok: {:?}", res.error);
    assert!(matches!(res.result, Some(ServiceResult::RestartCore)));
    let st = host.status();
    assert_eq!(st.state, ServiceCoreState::Running);
    assert!(st.core_generation.unwrap() != g1);
    assert_eq!(st.active_config_generation, Some(c1));
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipelined_requests_on_one_pipe_correlate_by_request_id() {
    let tmp = tempfile::tempdir().unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let opts = real_opts(tmp.path());
    let pipe_name = opts.pipe_name.clone();
    let host = ServiceHost::open(opts).await.unwrap();
    let pipe = host.start_named_pipe_server(&pipe_name, 4).await.unwrap();
    let mut client = PipeTestClient::connect(&pipe_name).await.unwrap();

    let started = client
        .call(start_cmd(
            uuid::Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "p",
            "r",
            1,
            snap,
        ))
        .await
        .into_result()
        .unwrap();
    let g = match started {
        ServiceResult::StartCore(r) => r.core_generation,
        _ => panic!(),
    };

    let mut sent_ids = Vec::new();
    for i in 0..8u64 {
        let req = ServiceRequest::new(core_req_cmd(
            uuid::Uuid::new_v4(),
            100 + i,
            g,
            CoreMethod::Get,
            "/version",
            "",
            None,
        ));
        sent_ids.push((req.request_id, 100 + i));
        client.send_request(&req).await;
    }
    let status_req = ServiceRequest::new(ServiceCommand::Status { operation_id: None });
    sent_ids.push((status_req.request_id, u64::MAX));
    client.send_request(&status_req).await;

    let mut seen = std::collections::HashMap::new();
    for _ in 0..sent_ids.len() {
        match client.read_frame(Duration::from_secs(10)).await {
            Some(ServerFrame::Response(env)) => {
                assert!(
                    env.error.is_none(),
                    "pipelined response error: {:?}",
                    env.error
                );
                let rid = env.request_id.unwrap();
                *seen
                    .entry((rid, env.op_seq.unwrap_or(u64::MAX)))
                    .or_insert(0) += 1;
            }
            _ => panic!("expected response frame"),
        }
    }
    assert_eq!(seen.len(), sent_ids.len());
    for (rid, seq) in sent_ids {
        assert_eq!(
            seen.get(&(rid, seq)).copied(),
            Some(1),
            "each pipelined request answered once"
        );
    }

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}
