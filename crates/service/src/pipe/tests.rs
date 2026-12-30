use super::*;
use crate::pipe::auth::group_grants_enabled_admin;
use crate::pipe::auth::query_pipe_client_principal;
use crate::pipe::connection::read_pipe_request;
use crate::pipe::connection::request_id_from_json_head;
use crate::pipe::connection::should_close_after_frame_error;
use service_ipc::{MAX_CONFIG_FRAME_BYTES, MAX_NORMAL_FRAME_BYTES};
use tokio::io::{AsyncWriteExt, duplex};

#[test]
fn group_attribute_check_requires_enabled_and_rejects_deny_only() {
    assert!(group_grants_enabled_admin(SE_GROUP_ENABLED));
    assert!(!group_grants_enabled_admin(0));
    assert!(!group_grants_enabled_admin(SE_GROUP_USE_FOR_DENY_ONLY));
    assert!(!group_grants_enabled_admin(
        SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY
    ));
    assert!(group_grants_enabled_admin(0x8000_0000 | SE_GROUP_ENABLED));
}

#[test]
fn request_id_head_extraction_and_close_policy() {
    let id = Uuid::new_v4();
    let s = format!(r#"{{"request_id":"{id}","type":"status"}}"#);
    assert_eq!(request_id_from_json_head(s.as_bytes()), Some(id));
    let s2 = format!("  {{ \"request_id\" : \"{id}\" , \"type\" : \"status\" }}");
    assert_eq!(request_id_from_json_head(s2.as_bytes()), Some(id));
    assert_eq!(
        request_id_from_json_head(br#"{"request_id":"bad-uuid","type":"status"}"#),
        None
    );
    assert_eq!(
        request_id_from_json_head(
            br#"{"request_id":"00000000-0000-4000-8000-000000000001\"x","type":"status"}"#
        ),
        None
    );

    assert!(!should_close_after_frame_error(
        &FrameError::RequestValidation(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            "bad param"
        ))
    ));
    assert!(!should_close_after_frame_error(
        &FrameError::InvalidSchema { line: 1, column: 1 }
    ));
    assert!(should_close_after_frame_error(&FrameError::InvalidSchema {
        line: 0,
        column: 0
    }));
    assert!(should_close_after_frame_error(&FrameError::FrameTooLarge {
        size: 100_000_000,
        limit: 65_536
    }));
    assert!(should_close_after_frame_error(
        &FrameError::NonCanonicalFieldOrder("bad order")
    ));
}

#[tokio::test]
async fn read_pipe_request_rejects_oversize_normal_on_prefix_without_body_read() {
    let (mut client, mut server) = duplex(64 * 1024);
    let declared = 8 * 1024 * 1024u32;
    client.write_all(&declared.to_le_bytes()).await.unwrap();
    let head = br#"{"request_id":"00000000-0000-4000-8000-000000000001","type":"status","x":"aaaa"#;
    client.write_all(head).await.unwrap();
    client.flush().await.unwrap();

    let start = std::time::Instant::now();
    let (res, head_bytes) = read_pipe_request(&mut server, Duration::from_secs(3)).await;
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "must not wait for body"
    );
    match res {
        Err(FrameError::FrameTooLarge { size, limit }) => {
            assert_eq!(size, declared as usize);
            assert_eq!(limit, MAX_NORMAL_FRAME_BYTES);
        }
        other => panic!("expected FrameTooLarge, got {other:?}"),
    }
    assert!(should_close_after_frame_error(&res.unwrap_err()));
    assert_eq!(
        request_id_from_json_head(&head_bytes),
        Some(Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap())
    );
}

#[tokio::test]
async fn read_pipe_request_rejects_over_32mib_on_length_prefix_only() {
    let (mut client, mut server) = duplex(1024);
    let declared = (MAX_CONFIG_FRAME_BYTES as u32) + 1;
    client.write_all(&declared.to_le_bytes()).await.unwrap();
    let start = std::time::Instant::now();
    let (res, _) = read_pipe_request(&mut server, Duration::from_secs(2)).await;
    assert!(start.elapsed() < Duration::from_millis(500));
    assert!(matches!(
        res,
        Err(FrameError::FrameTooLarge {
            limit: MAX_CONFIG_FRAME_BYTES,
            ..
        })
    ));
}

#[tokio::test]
async fn read_pipe_request_validation_error_correlates_id_and_small_chinese_ok() {
    let id = Uuid::new_v4();
    let raw = format!(
        r#"{{"request_id":"{id}","type":"get_log_tail","core_generation":"{}","max_lines":0}}"#,
        Uuid::new_v4()
    );
    let mut framed = (raw.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(raw.as_bytes());
    let (mut client, mut server) = duplex(64 * 1024);
    client.write_all(&framed).await.unwrap();
    let (res, head) = read_pipe_request(&mut server, Duration::from_secs(2)).await;
    assert!(matches!(
        res,
        Err(FrameError::RequestValidation(_) | FrameError::InvalidSchema { .. })
    ));
    assert_eq!(request_id_from_json_head(&head), Some(id));
    assert!(!should_close_after_frame_error(&res.unwrap_err()));

    let id2 = Uuid::new_v4();
    let yaml = "proxies: [{name: 香港节点, type: DIRECT}]\nproxy-groups: [{name: 策略, type: select, proxies: [香港节点]}]\nrules: [MATCH,策略]\n";
    let mut req = ServiceRequest::new(ServiceCommand::ApplyConfig(
        service_ipc::ApplyConfigCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 1,
            expected_core_generation: Uuid::new_v4(),
            semantic_yaml: yaml.to_string(),
            profile_id: None,
            source_revision: None,
            settings_revision: 1,
            core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
                mixed_port: 7890,
                controller_port: 19090,
                allow_lan: false,
                mode: "rule".into(),
                log_level: "info".into(),
                ..Default::default()
            },
        },
    ));
    req.request_id = id2;
    let frame = service_ipc::encode_request_frame(&req).unwrap();
    let (mut client2, mut server2) = duplex(64 * 1024);
    client2.write_all(&frame).await.unwrap();
    let (res2, _) = read_pipe_request(&mut server2, Duration::from_secs(2)).await;
    let got = res2.expect("small chinese config accepted");
    match got.command {
        ServiceCommand::ApplyConfig(c) => assert_eq!(c.semantic_yaml, yaml),
        other => panic!("unexpected command {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipe_impersonation_reads_client_sid_and_reverts_before_return() {
    use std::os::windows::io::IntoRawHandle;
    let sid = gpui_proxy_platform::current_user_sid().unwrap();
    let pipe_name = format!(
        r"\\.\pipe\gpui-proxy-m27-auth-test-{}",
        Uuid::new_v4().simple()
    );
    let server = create_service_pipe_server(
        &pipe_name,
        &sid,
        &ServicePipeOptions {
            max_instances: 4,
            io_timeout_ms: 5000,
            overlapped: true,
        },
    )
    .unwrap();
    let tokio_server = into_tokio_pipe(server).unwrap();

    let file_client = gpui_proxy_platform::privilege::open_service_pipe_client(&pipe_name)
        .expect("open_service_pipe_client with minimal 0x3 rights");
    let raw_client = file_client.into_raw_handle();
    // SAFETY: raw_client is an owned overlapped pipe client handle from into_raw_handle (no other
    // owner); NamedPipeClient takes sole ownership of closing it once.
    let client_pipe =
        unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw_client) }
            .expect("wrap client handle in tokio");

    tokio::time::timeout(Duration::from_secs(3), tokio_server.connect())
        .await
        .expect("connect completes")
        .expect("pipe connect ok");

    let (client_sid, _is_admin) = query_pipe_client_principal(tokio_server.as_raw_handle())
        .expect("query client principal via impersonation");
    assert_eq!(client_sid, sid);

    // Must have reverted to process token before returning (thread no longer impersonating).
    let mut t: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentThread() is a borrowed thread pseudo-handle; &mut t is a valid stack
    // out-pointer. Since RevertToSelf already ran, call must fail with ERROR_NO_TOKEN and leave
    // t unset (no handle ownership created or leaked); if unexpected success occurred, assert fails.
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 0, &mut t) };
    assert_eq!(opened, 0, "thread token still present after RevertToSelf");
    drop(client_pipe);
    drop(tokio_server);
}

#[tokio::test]
async fn early_probe_duplicate_key_closes_connection_after_error() {
    let id = Uuid::new_v4();
    let raw = format!(
        r#"{{"request_id":"{id}","type":"status","dup":1,"dup":2,"filler":"{}"}}"#,
        "x".repeat(4000)
    );
    let mut frame = (raw.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(raw.as_bytes());
    let (mut client, mut server) = duplex(64 * 1024);
    client.write_all(&frame).await.unwrap();
    let (res, head) = read_pipe_request(&mut server, Duration::from_secs(2)).await;
    let err = res.expect_err("duplicate early key must be rejected");
    assert!(matches!(err, FrameError::InvalidSchema { line: 0, .. }));
    assert!(should_close_after_frame_error(&err));
    assert_eq!(request_id_from_json_head(&head), Some(id));
}

#[tokio::test]
async fn large_chinese_config_crossing_1kib_probe_reads_via_bounded_request() {
    let id = Uuid::new_v4();
    let mut proxies = String::from(
        "proxies:
",
    );
    for i in 0..40 {
        proxies.push_str(&format!(
                "  - {{name: \"香港-节点-{i}-多字节中文填充标签\", type: ss, server: 127.0.0.1, port: 8388, cipher: aes-128-gcm, password: pw}}
"
        ));
    }
    let yaml = format!(
        "{proxies}proxy-groups:
  - {{name: \"主力中文策略组\", type: select, proxies: [DIRECT]}}
rules:
  - MATCH,主力中文策略组
"
    );
    assert!(yaml.len() > 2048);
    let mut req = ServiceRequest::new(ServiceCommand::ApplyConfig(
        service_ipc::ApplyConfigCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 7,
            expected_core_generation: Uuid::new_v4(),
            semantic_yaml: yaml.clone(),
            profile_id: None,
            source_revision: None,
            settings_revision: 3,
            core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
                mixed_port: 7890,
                controller_port: 19090,
                allow_lan: false,
                mode: "rule".into(),
                log_level: "info".into(),
                ..Default::default()
            },
        },
    ));
    req.request_id = id;
    let frame = service_ipc::encode_request_frame(&req).unwrap();
    let (mut client, mut server) = duplex(64 * 1024);
    client.write_all(&frame).await.unwrap();
    let (res, _) = read_pipe_request(&mut server, Duration::from_secs(2)).await;
    let got = res.expect("large Chinese apply_config must pass UTF-8-safe prefix probe");
    match got.command {
        ServiceCommand::ApplyConfig(c) => assert_eq!(c.semantic_yaml, yaml),
        other => panic!("unexpected command {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_pipe_rejects_oversize_normal_frame_closes_conn_and_stays_healthy() {
    use service_ipc::ServiceResult;
    use std::os::windows::io::IntoRawHandle;
    let tmp = tempfile::tempdir().unwrap();
    let core_exe = std::env::current_exe().unwrap();
    let sid = gpui_proxy_platform::current_user_sid().unwrap();
    let pipe_name = format!(
        r"\\.\pipe\gpui-proxy-m27-oversize-{}",
        Uuid::new_v4().simple()
    );
    let opts = crate::config::HostOptions::for_testing(tmp.path(), core_exe, &pipe_name, sid);
    let host = crate::host::ServiceHost::open(opts).await.unwrap();
    let pipe = host.start_named_pipe_server(&pipe_name, 2).await.unwrap();

    let open_client = || {
        let f = gpui_proxy_platform::privilege::open_service_pipe_client(&pipe_name).unwrap();
        let raw = f.into_raw_handle();
        // SAFETY: raw is an owned pipe client handle moved out via into_raw_handle; exclusive
        // ownership transfers to NamedPipeClient which closes it once on drop or construction failure.
        unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw) }.unwrap()
    };

    let mut c1 = open_client();
    let rid = Uuid::new_v4();
    let head = format!(r#"{{"request_id":"{rid}","type":"status","pad":""#);
    let declared: u32 = 2 * 1024 * 1024;
    let mut partial = declared.to_le_bytes().to_vec();
    partial.extend_from_slice(head.as_bytes());
    tokio::io::AsyncWriteExt::write_all(&mut c1, &partial)
        .await
        .unwrap();

    // Server rejects on tiny prefix probe (does not wait for 2 MiB body) and closes pipe.
    let mut buf = [0u8; 256];
    let got_err_frame = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match service_ipc::read_response(&mut c1, Duration::from_secs(2)).await {
                Ok(env) => {
                    if env.error.as_ref().map(|e| e.code) == Some(ServiceErrorCode::FrameTooLarge) {
                        break true;
                    }
                }
                Err(_) => {
                    break false;
                }
            }
        }
    })
    .await
    .unwrap_or(false);
    let mut saw_close_or_err = false;
    let eof_check = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::io::AsyncReadExt::read(&mut c1, &mut buf),
    )
    .await;
    match eof_check {
        Ok(Ok(0)) | Ok(Err(_)) => saw_close_or_err = true,
        Ok(Ok(_)) => {}
        Err(_) => {}
    }
    assert!(
        got_err_frame || saw_close_or_err,
        "oversize client must get error or closed pipe"
    );
    drop(c1);

    // Server accept loop remains healthy for subsequent authorized clients.
    let mut c2 = open_client();
    let req = ServiceRequest::new(ServiceCommand::Status { operation_id: None });
    service_ipc::write_request(&mut c2, &req, Duration::from_secs(3))
        .await
        .unwrap();
    let resp = service_ipc::read_response(&mut c2, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(
        resp.error.is_none(),
        "follow-up status failed: {:?}",
        resp.error
    );
    assert!(matches!(resp.result, Some(ServiceResult::Status(_))));
    drop(c2);

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test]
async fn unauthorized_client_rejected_right_after_4_byte_prefix_without_body_read() {
    use crate::pipe::connection::read_client_frame;
    use tokio::io::AsyncWriteExt;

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
    use crate::pipe::connection::read_client_frame;
    use tokio::io::AsyncWriteExt;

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
    use crate::pipe::connection::run_client_connection_with_verifier;
    use std::os::windows::io::IntoRawHandle;
    use tokio::io::AsyncWriteExt;

    let tmp = tempfile::tempdir().unwrap();
    let core_exe = std::env::current_exe().unwrap();
    let sid = gpui_proxy_platform::current_user_sid().unwrap();
    let pipe_name = format!(
        r"\\.\pipe\gpui-proxy-prefix-unauth-{}",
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
    use crate::pipe::auth::{token_groups_have_enabled_admin, token_user_sid};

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
