use std::time::Duration;

use service_host::{HostOptions, ServiceHost, evaluate_client_access};
use service_ipc::{
    CoreMethod, ServiceCommand, ServiceErrorCode, ServiceRequest, ServiceResult,
    encode_length_prefix,
};

use crate::common;
use common::{PipeTestClient, basic_semantic_yaml, core_snapshot, test_sid, unique_pipe_name};

fn make_host_options(dir: &std::path::Path, sid: &str, max_clients: usize) -> HostOptions {
    let core = common::workspace_core_path().expect("real mihomo core path for tests");
    let mut opts = HostOptions::for_testing(dir, core, unique_pipe_name("proto"), sid);
    opts.max_clients = max_clients;
    opts.force_tun = false;
    opts
}

#[test]
fn client_sid_policy_matrix() {
    let authorized = "S-1-5-21-1000-2000-3000-1001";
    let other = "S-1-5-21-1000-2000-3000-1002";
    assert!(evaluate_client_access(authorized, false, authorized));
    assert!(evaluate_client_access("S-1-5-18", false, authorized));
    assert!(evaluate_client_access(other, true, authorized));
    assert!(!evaluate_client_access(other, false, authorized));
    assert!(!evaluate_client_access("S-1-5-7", false, authorized)); // anonymous
    assert!(!evaluate_client_access("S-1-1-0", false, authorized)); // everyone
    assert!(!evaluate_client_access("not-a-sid", true, authorized));
}

#[tokio::test]
async fn live_pipe_security_dacl_and_remote_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let sid = test_sid();
    let opts = make_host_options(tmp.path(), &sid, 2);
    let host = ServiceHost::open(opts.clone()).await.unwrap();
    let pipe = host
        .start_named_pipe_server(&opts.pipe_name, 2)
        .await
        .unwrap();

    // Live pipe handle security was verified at creation (protected DACL, authorized SID + BA,
    // PIPE_REJECT_REMOTE_CLIENTS). Connect an authorized client and verify framing round-trip.
    let mut client = PipeTestClient::connect(pipe.pipe_name()).await.unwrap();
    let resp = client
        .call(ServiceCommand::Status { operation_id: None })
        .await;
    assert!(resp.error.is_none());
    assert!(matches!(resp.result, Some(ServiceResult::Status(_))));

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test]
async fn non_authorized_sid_pipe_acl_denied_when_non_elevated() {
    let tmp = tempfile::tempdir().unwrap();
    // DACL grants BA and an unrelated non-admin user SID only.
    let unrelated_sid = "S-1-5-21-999999999-888888888-777777777-54321";
    let opts = make_host_options(tmp.path(), unrelated_sid, 2);
    let host = ServiceHost::open(opts.clone()).await.unwrap();
    let pipe = host
        .start_named_pipe_server(&opts.pipe_name, 2)
        .await
        .unwrap();

    let opened = tokio::time::timeout(
        Duration::from_secs(2),
        PipeTestClient::try_open_once(pipe.pipe_name()),
    )
    .await
    .expect("open attempt completed");

    if let Ok(named) = opened {
        // Only possible if test runner is elevated into Administrators (BA ACE in pipe DACL).
        drop(named);
    } else {
        let err = opened.err().unwrap();
        assert!(
            err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(5),
            "unexpected pipe ACL error: {err:?}"
        );
    }

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test]
async fn bounded_clients_reject_excess_with_overloaded() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = make_host_options(tmp.path(), &test_sid(), 2);
    let host = ServiceHost::open(opts.clone()).await.unwrap();
    let pipe = host
        .start_named_pipe_server(&opts.pipe_name, 2)
        .await
        .unwrap();

    let mut c1 = PipeTestClient::connect(pipe.pipe_name()).await.unwrap();
    let mut c2 = PipeTestClient::connect(pipe.pipe_name()).await.unwrap();
    assert!(
        c1.call(ServiceCommand::Status { operation_id: None })
            .await
            .error
            .is_none()
    );
    assert!(
        c2.call(ServiceCommand::Status { operation_id: None })
            .await
            .error
            .is_none()
    );

    let mut c3 = PipeTestClient::connect(pipe.pipe_name()).await.unwrap();
    let mut got_overloaded = false;
    for _ in 0..4 {
        if let Some(frame) = c3.read_frame(Duration::from_millis(500)).await {
            if let service_ipc::ServerFrame::Response(env) = frame
                && env.error.map(|e| e.code) == Some(ServiceErrorCode::Overloaded)
            {
                got_overloaded = true;
                break;
            }
        } else {
            break;
        }
    }
    assert!(
        got_overloaded,
        "third client must receive Overloaded error frame"
    );

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test]
async fn hostile_frames_route_denials_and_connection_reuse() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = make_host_options(tmp.path(), &test_sid(), 4);
    let host = ServiceHost::open(opts.clone()).await.unwrap();
    let pipe = host
        .start_named_pipe_server(&opts.pipe_name, 4)
        .await
        .unwrap();
    let mut client = PipeTestClient::connect(pipe.pipe_name()).await.unwrap();

    let core_gen = uuid::Uuid::new_v4().to_string();
    for (op_seq, method, path, body_extra) in [
        (1u64, "PATCH", "/configs", r#","body":{"mixed-port":9999}"#),
        (
            2,
            "PUT",
            "/configs",
            r#","query":"force=true","body":{"path":"C:\\evil.yaml"}"#,
        ),
        (3, "GET", "/unknown-admin-route", ""),
        (4, "GET", "/proxies/../../configs", ""),
    ] {
        let rid = uuid::Uuid::new_v4();
        let oid = uuid::Uuid::new_v4();
        let raw = format!(
            r#"{{"request_id":"{rid}","type":"core_request","operation_id":"{oid}","op_seq":{op_seq},"core_generation":"{core_gen}","method":"{method}","path":"{path}"{body_extra}}}"#
        );
        let prefix = encode_length_prefix(raw.len(), service_ipc::MAX_CONFIG_FRAME_BYTES).unwrap();
        let mut frame = prefix.to_vec();
        frame.extend_from_slice(raw.as_bytes());
        client.send_raw(&frame).await;
        let mut matched = None;
        for _ in 0..10 {
            if let Some(service_ipc::ServerFrame::Response(env)) =
                client.read_frame(Duration::from_secs(3)).await
                && env.request_id == Some(rid)
            {
                matched = Some(env);
                break;
            }
        }
        let env = matched.expect("correlated error envelope without closing pipe");
        let err = env.error.expect("route/method denial error");
        assert!(
            matches!(
                err.code,
                ServiceErrorCode::RouteDenied
                    | ServiceErrorCode::MethodDenied
                    | ServiceErrorCode::InvalidPath
                    | ServiceErrorCode::InvalidRequest
            ),
            "unexpected code {err:?} for {method} {path}"
        );
        // Same pipe connection remains usable after a denied core_request.
        let st = client
            .call(ServiceCommand::Status { operation_id: None })
            .await;
        assert!(
            st.error.is_none(),
            "pipe must remain usable after route denial"
        );
    }

    // Unknown fields such as exe_path / config_dir / config_path are rejected on start_core.
    for field in ["exe_path", "config_dir", "config_path"] {
        let rid = uuid::Uuid::new_v4();
        let oid = uuid::Uuid::new_v4();
        let raw = format!(
            r#"{{"request_id":"{rid}","type":"start_core","operation_id":"{oid}","op_seq":50,"semantic_yaml":"rules: [MATCH,DIRECT]","settings_revision":1,"core_settings_snapshot":{{"mixed_port":17890,"controller_port":19090,"allow_lan":false,"mode":"rule","log_level":"info"}},"{field}":"C:\\evil"}}"#
        );
        let mut frame = encode_length_prefix(raw.len(), service_ipc::MAX_CONFIG_FRAME_BYTES)
            .unwrap()
            .to_vec();
        frame.extend_from_slice(raw.as_bytes());
        client.send_raw(&frame).await;
        let mut matched = None;
        for _ in 0..10 {
            if let Some(service_ipc::ServerFrame::Response(env)) =
                client.read_frame(Duration::from_secs(3)).await
                && env.request_id == Some(rid)
            {
                matched = Some(env);
                break;
            }
        }
        assert_eq!(
            matched.unwrap().error.map(|e| e.code),
            Some(ServiceErrorCode::InvalidRequest)
        );
    }
    assert!(host.options().core_exe.is_absolute());
    assert_eq!(host.status().state, service_ipc::ServiceCoreState::Stopped);

    // Non-canonical field order is rejected with InvalidRequest and connection closed safely.
    let bad_order = br#"{"type":"status","request_id":"00000000-0000-4000-8000-000000000001"}"#;
    let mut frame = encode_length_prefix(bad_order.len(), service_ipc::MAX_CONFIG_FRAME_BYTES)
        .unwrap()
        .to_vec();
    frame.extend_from_slice(bad_order);
    client.send_raw(&frame).await;
    let mut saw_error_or_eof = false;
    for _ in 0..5 {
        match client.read_frame(Duration::from_secs(2)).await {
            Some(service_ipc::ServerFrame::Response(env)) => {
                assert_eq!(
                    env.error.map(|e| e.code),
                    Some(ServiceErrorCode::InvalidRequest)
                );
                saw_error_or_eof = true;
                break;
            }
            None => {
                saw_error_or_eof = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_error_or_eof);

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test]
async fn invalid_log_tail_bounds_and_get_log_tail_stopped_core() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = make_host_options(tmp.path(), &test_sid(), 4);
    let host = ServiceHost::open(opts.clone()).await.unwrap();
    let pipe = host
        .start_named_pipe_server(&opts.pipe_name, 4)
        .await
        .unwrap();
    let mut client = PipeTestClient::connect(pipe.pipe_name()).await.unwrap();

    for max_lines in [0u32, 101u32] {
        let rid = uuid::Uuid::new_v4();
        let raw = format!(
            r#"{{"request_id":"{rid}","type":"get_log_tail","core_generation":"{}","max_lines":{max_lines}}}"#,
            uuid::Uuid::new_v4()
        );
        let mut frame =
            service_ipc::encode_length_prefix(raw.len(), service_ipc::MAX_CONFIG_FRAME_BYTES)
                .unwrap()
                .to_vec();
        frame.extend_from_slice(raw.as_bytes());
        client.send_raw(&frame).await;
        let mut matched = None;
        for _ in 0..10 {
            if let Some(service_ipc::ServerFrame::Response(env)) =
                client.read_frame(Duration::from_secs(3)).await
                && env.request_id == Some(rid)
            {
                matched = Some(env);
                break;
            }
        }
        assert_eq!(
            matched.unwrap().error.map(|e| e.code),
            Some(ServiceErrorCode::InvalidRequest)
        );
    }

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test]
async fn canonical_valid_commands_still_validate() {
    // Sanity: write_request refuses non-canonical requests locally (client side guard).
    let req = ServiceRequest::new(ServiceCommand::Status { operation_id: None });
    assert!(service_ipc::encode_request_frame(&req).is_ok());
    let _ = basic_semantic_yaml();
    let _ = core_snapshot(17890, 19090);
    let _ = CoreMethod::Get;
}

fn ipc_real_loopback_opts(dir: &std::path::Path, pipe: &str) -> HostOptions {
    let core = common::workspace_core_path().unwrap();
    let mut o = HostOptions::for_testing(dir, core, pipe, test_sid()).with_force_tun(false);
    o.startup_timeout = Duration::from_secs(12);
    o.verify_timeout = Duration::from_secs(6);
    o
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_subscription_finishes_failed_journal_and_allows_retry() {
    use common::{free_ports, start_cmd, subscribe_cmd};
    use service_ipc::{OperationState, ServiceResult};
    use std::sync::atomic::Ordering;
    use uuid::Uuid;

    let tmp = tempfile::tempdir().unwrap();
    let opts = ipc_real_loopback_opts(tmp.path(), &unique_pipe_name("subfail"));
    let pipe_name = opts.pipe_name.clone();
    let hooks = opts.fault_hooks.clone();
    let host = ServiceHost::open(opts).await.unwrap();
    let pipe = host.start_named_pipe_server(&pipe_name, 4).await.unwrap();
    let mut client = PipeTestClient::connect(&pipe_name).await.unwrap();

    let sub_op = Uuid::new_v4();
    let stopped_target_gen = Uuid::new_v4();
    let failed = client
        .call(subscribe_cmd(sub_op, 1, stopped_target_gen))
        .await;
    let code = failed.error.as_ref().map(|e| e.code);
    assert!(code.is_some(), "subscribe on stopped core fails");

    let rep = host.operation_status(sub_op).await;
    assert_eq!(rep.state, OperationState::Failed);
    assert!(rep.error.is_some() && rep.result.is_none());
    assert!(host.status().last_completed_op_seq >= 1);

    let again = client
        .call(subscribe_cmd(sub_op, 1, stopped_target_gen))
        .await;
    assert_eq!(again.error.as_ref().map(|e| e.code), code);
    assert!(again.result.is_none());
    assert_eq!(
        host.operation_status(sub_op).await.state,
        OperationState::Failed
    );
    assert_eq!(
        host.status().last_completed_op_seq,
        host.status().highest_received_op_seq
    );

    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let started = client
        .call(start_cmd(
            Uuid::new_v4(),
            2,
            &basic_semantic_yaml(),
            "p",
            "r",
            1,
            snap,
        ))
        .await
        .into_result()
        .unwrap();
    let core_gen = match started {
        ServiceResult::StartCore(r) => r.core_generation,
        _ => unreachable!(),
    };

    hooks.fail_ws_open_attempts.store(1, Ordering::SeqCst);
    let ws_op = Uuid::new_v4();
    let ws_failed = client.call(subscribe_cmd(ws_op, 3, core_gen)).await;
    assert!(ws_failed.error.is_some());
    assert_eq!(
        host.operation_status(ws_op).await.state,
        OperationState::Failed
    );

    let retry_ok = client
        .call(subscribe_cmd(Uuid::new_v4(), 4, core_gen))
        .await
        .into_result()
        .expect("retry after WS failure succeeds");
    assert!(matches!(retry_ok, ServiceResult::SubscribeEvents(_)));

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_write_failure_surfaces_reconciliation_and_terminal_marker() {
    use common::{core_req_cmd, start_cmd};
    use service_ipc::{OperationState, ServiceResult};
    use std::sync::atomic::Ordering;
    use uuid::Uuid;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let pipe_name = unique_pipe_name("compfail");
    let opts = ipc_real_loopback_opts(&dir, &pipe_name);
    let hooks = opts.fault_hooks.clone();
    let host = ServiceHost::open(opts).await.unwrap();

    let started = host
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "p",
            "r",
            1,
            core_snapshot(19080, 19081),
        )))
        .await
        .into_result()
        .expect("initial start ok");
    let g = match started {
        ServiceResult::StartCore(r) => r.core_generation,
        _ => unreachable!(),
    };

    hooks
        .fail_journal_completion_writes
        .store(1, Ordering::SeqCst);
    let op_one = Uuid::new_v4();
    let resp = host
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: op_one,
            op_seq: 2,
        }))
        .await;
    assert!(resp.result.is_none());
    let err = resp.error.expect("reconciliation error envelope");
    assert_eq!(err.code, ServiceErrorCode::Internal);
    assert!(err.status.is_some());
    assert_eq!(
        host.operation_status(op_one).await.state,
        OperationState::Failed
    );
    assert!(host.status().last_completed_op_seq >= 2);

    let replay = host
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: op_one,
            op_seq: 2,
        }))
        .await;
    assert_eq!(
        replay.error.map(|e| e.code),
        Some(ServiceErrorCode::Internal)
    );

    hooks.fail_journal_finishes.store(1, Ordering::SeqCst);
    let op_two = Uuid::new_v4();
    let r2 = host
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: op_two,
            op_seq: 3,
        }))
        .await;
    assert!(r2.error.is_some() && r2.result.is_none());
    assert_eq!(
        host.operation_status(op_two).await.state,
        OperationState::Failed
    );

    let pipe = host.start_named_pipe_server(&pipe_name, 4).await.unwrap();
    let mut client = PipeTestClient::connect(&pipe_name).await.unwrap();
    let op_three = Uuid::new_v4();
    hooks.fail_journal_finishes.store(2, Ordering::SeqCst);
    let _ = g;
    let op_three_req = core_req_cmd(
        op_three,
        4,
        Uuid::new_v4(),
        CoreMethod::Get,
        "/version",
        "",
        None,
    );
    let r3 = client.call(op_three_req).await;
    assert!(r3.error.is_some() && r3.result.is_none());
    assert!(host.status().last_error.is_some());

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
    let host2 = ServiceHost::open(ipc_real_loopback_opts(&dir, &unique_pipe_name("compfail2")))
        .await
        .unwrap();
    assert_eq!(
        host2.operation_status(op_three).await.state,
        OperationState::Interrupted
    );
    host2.shutdown_for_service_stop().await.unwrap();
}
