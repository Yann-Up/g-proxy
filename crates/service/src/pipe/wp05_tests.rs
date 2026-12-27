use super::*;
use crate::pipe::auth::token_groups_have_enabled_admin;
use crate::pipe::auth::token_user_sid;
use crate::pipe::connection::read_client_frame;
use crate::pipe::connection::run_client_connection_with_verifier;
use std::os::windows::io::IntoRawHandle;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn unauthorized_client_rejected_right_after_4_byte_prefix_without_body_read() {
    let (mut client, mut server) = tokio::io::duplex(1024);
    let declared: u32 = service_ipc::MAX_CONFIG_FRAME_BYTES as u32; // 32 MiB
    client.write_all(&declared.to_le_bytes()).await.unwrap();
    client.flush().await.unwrap();

    let mut verified = false;
    let verify_calls = std::sync::atomic::AtomicUsize::new(0);
    let verify = || {
        verify_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        false
    };
    let start = std::time::Instant::now();
    let out = read_client_frame(&mut server, Duration::from_secs(2), &mut verified, &verify).await;
    assert!(out.is_none(), "unauthorized client must be rejected");
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "must not await 32 MiB body"
    );
    assert_eq!(verify_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(!verified, "client must not be marked verified");
    drop(server);
    let mut rest = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut client, &mut rest)
        .await
        .expect("client eof after drop");
    assert!(rest.is_empty(), "no error frame needed before close");
}

#[tokio::test]
async fn authorized_client_frame_replays_prefix_and_decodes_body() {
    let req = ServiceRequest::new(ServiceCommand::Status { operation_id: None });
    let frame = service_ipc::encode_request_frame(&req).unwrap();
    let (mut client, mut server) = tokio::io::duplex(4096);
    client.write_all(&frame).await.unwrap();

    let mut verified = false;
    let out = read_client_frame(&mut server, Duration::from_secs(2), &mut verified, &|| true)
        .await
        .expect("authorized client frame read");
    assert!(verified);
    let got = out.0.expect("valid status request after prefix replay");
    assert_eq!(got.request_id, req.request_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_named_pipe_unauthorized_client_disconnected_at_4_byte_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let core_exe = std::env::current_exe().unwrap();
    let sid = gpui_proxy_platform::current_user_sid().unwrap();
    let pipe_name = format!(
        r"\\.\pipe\gpui-proxy-wp05-unauth-{}",
        Uuid::new_v4().simple()
    );
    let opts = crate::config::HostOptions::for_testing(tmp.path(), core_exe, &pipe_name, &sid);
    let host = crate::host::ServiceHost::open(opts).await.unwrap();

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
    let server_pipe = into_tokio_pipe(platform_server).unwrap();

    let file_client = gpui_proxy_platform::privilege::open_service_pipe_client(&pipe_name)
        .expect("open client pipe");
    let raw_client = file_client.into_raw_handle();
    // SAFETY: raw_client is an owned pipe client handle moved out via into_raw_handle; NamedPipeClient
    // becomes sole owner and closes it once (never manually closed here).
    let mut client_pipe =
        unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw_client) }
            .unwrap();

    tokio::time::timeout(Duration::from_secs(3), server_pipe.connect())
        .await
        .expect("connect timeout")
        .expect("pipe connect ok");

    let cfg = PipeServerConfig::from_host_options(host.options());
    let task = tokio::spawn(run_client_connection_with_verifier(
        host.clone(),
        server_pipe,
        cfg,
        || false,
    ));

    let declared: u32 = service_ipc::MAX_CONFIG_FRAME_BYTES as u32;
    client_pipe
        .write_all(&declared.to_le_bytes())
        .await
        .expect("write 4-byte prefix");

    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("connection handler must exit promptly after 4-byte prefix")
        .expect("task join ok");

    let mut buf = [0u8; 64];
    let read_after_close = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut client_pipe, &mut buf),
    )
    .await;
    match read_after_close {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected closed pipe EOF/err, got {other:?}"),
    }

    drop(client_pipe);
    host.shutdown_for_service_stop().await.unwrap();
}

#[test]
fn aligned_token_info_queries_on_current_process_token() {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: opens current process token with TOKEN_QUERY; handle owned and closed by HandleGuard.
    let ok = unsafe {
        windows_sys::Win32::System::Threading::OpenProcessToken(
            windows_sys::Win32::System::Threading::GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        )
    };
    assert_ne!(ok, 0, "OpenProcessToken must succeed on current process");
    assert!(!token.is_null());
    // SAFETY: token is a fresh non-null token handle from OpenProcessToken above, exclusively
    // transferred to this HandleGuard (closed once via CloseHandle on drop).
    let guard = unsafe { HandleGuard::from_raw_handle(token) };
    let sid = token_user_sid(guard.as_raw()).expect("token_user_sid via aligned Vec<usize>");
    let expected = gpui_proxy_platform::current_user_sid().unwrap();
    assert_eq!(sid.to_ascii_lowercase(), expected.to_ascii_lowercase());
    let _admin = token_groups_have_enabled_admin(guard.as_raw())
        .expect("token_groups_have_enabled_admin via aligned Vec<usize>");
}
