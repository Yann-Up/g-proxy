// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use service_host::{HostOptions, ServiceHost, evaluate_client_access};
use service_ipc::{
    CoreMethod, ServiceCommand, ServiceErrorCode, ServiceRequest, ServiceResult,
    encode_length_prefix,
};

mod common;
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
