use super::*;
use crate::test_uwp_helpers::{open_uwp_test_host, sample_set_cmd};
use crate::uwp::test_support::{APP_A, APP_B, MockLoopbackBackend};
use service_ipc::{ServiceCommand, ServiceResult};
use std::os::windows::io::IntoRawHandle;

fn open_tokio_client(pipe_name: &str) -> tokio::net::windows::named_pipe::NamedPipeClient {
    let f = gpui_proxy_platform::privilege::open_service_pipe_client(pipe_name).unwrap();
    let raw = f.into_raw_handle();
    // SAFETY: raw is an owned pipe client handle moved out via into_raw_handle; exclusive ownership
    // transfers to NamedPipeClient which closes it once on drop or construction failure.
    unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw) }.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_pipe_roundtrip_lists_and_sets_uwp_exemptions() {
    let (_tmp, host) = open_uwp_test_host("pipe-rt").await;
    let mock = Arc::new(MockLoopbackBackend::new());
    host.set_uwp_loopback_backend(mock.clone());
    let pipe_name = format!(r"\\.\pipe\gpui-proxy-uwp-rt-{}", Uuid::new_v4().simple());
    let _server = host.start_named_pipe_server(&pipe_name, 4).await.unwrap();

    let mut client = open_tokio_client(&pipe_name);
    let list_req = ServiceRequest::new(ServiceCommand::ListUwpLoopback {
        operation_id: Some(Uuid::new_v4()),
    });
    service_ipc::write_request(&mut client, &list_req, Duration::from_secs(3))
        .await
        .unwrap();
    let list_resp = service_ipc::read_response(&mut client, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(list_resp.request_id, Some(list_req.request_id));
    assert!(list_resp.error.is_none());
    assert!(matches!(
        list_resp.result,
        Some(ServiceResult::ListUwpLoopback(_))
    ));

    let cmd = sample_set_cmd(101, APP_B, true);
    let set_req = ServiceRequest::new(ServiceCommand::SetUwpLoopback(cmd));
    service_ipc::write_request(&mut client, &set_req, Duration::from_secs(3))
        .await
        .unwrap();
    let set_resp = service_ipc::read_response(&mut client, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(set_resp.operation_id, set_req.operation_id());
    let Some(ServiceResult::SetUwpLoopback(r)) = set_resp.result else {
        panic!("expected SetUwpLoopback result");
    };
    assert!(r.container.exempt);
    assert_eq!(r.container.sid, APP_B);
    assert!(mock.exempt_now().contains(&APP_A.to_string()));
    assert_eq!(host.status().core_generation, None);

    // Invalid SID schema on pipe returns correlated InvalidRequest without closing pipe.
    let bad_raw = format!(
        r#"{{"request_id":"{}","type":"set_uwp_loopback","app_container_sid":"S-1-5-18","enabled":true,"op_seq":102,"operation_id":"{}"}}"#,
        Uuid::new_v4(),
        Uuid::new_v4()
    );
    let mut raw_frame = (bad_raw.len() as u32).to_le_bytes().to_vec();
    raw_frame.extend_from_slice(bad_raw.as_bytes());
    tokio::io::AsyncWriteExt::write_all(&mut client, &raw_frame)
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::flush(&mut client).await.unwrap();
    let bad_resp = service_ipc::read_response(&mut client, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(
        bad_resp.error.map(|e| e.code),
        Some(ServiceErrorCode::InvalidRequest)
    );

    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_uwp_set_is_rejected_after_prefix_before_dispatch() {
    let (_tmp, host) = open_uwp_test_host("pipe-unauth").await;
    let mock = Arc::new(MockLoopbackBackend::new());
    host.set_uwp_loopback_backend(mock.clone());

    let pipe_name = format!(
        r"\\.\pipe\gpui-proxy-uwp-unauth-{}",
        Uuid::new_v4().simple()
    );
    let sid = gpui_proxy_platform::current_user_sid().unwrap();
    let platform_server = create_service_pipe_server(
        &pipe_name,
        &sid,
        &ServicePipeOptions {
            max_instances: 4,
            io_timeout_ms: 5000,
            overlapped: true,
        },
    )
    .unwrap();
    let server_pipe = crate::pipe::connection::into_tokio_pipe(platform_server).unwrap();
    let mut client_pipe = open_tokio_client(&pipe_name);
    tokio::time::timeout(Duration::from_secs(3), server_pipe.connect())
        .await
        .unwrap()
        .unwrap();

    let cfg = PipeServerConfig::from_host_options(host.options());
    let task = tokio::spawn(
        crate::pipe::connection::run_client_connection_with_verifier(
            host.clone(),
            server_pipe,
            cfg,
            || false,
        ),
    );

    let req = ServiceRequest::new(ServiceCommand::SetUwpLoopback(sample_set_cmd(
        5, APP_B, true,
    )));
    let frame = service_ipc::encode_request_frame(&req).unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut client_pipe, &frame[..4])
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::flush(&mut client_pipe)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("unauthorized handler exits after prefix")
        .expect("join ok");
    assert_eq!(mock.set_call_count(), 0);
    assert!(!mock.exempt_now().contains(&APP_B.to_string()));
    let mut buf = [0u8; 16];
    let n = tokio::io::AsyncReadExt::read(&mut client_pipe, &mut buf)
        .await
        .unwrap();
    assert_eq!(n, 0);
    host.shutdown_for_service_stop().await.unwrap();
}
