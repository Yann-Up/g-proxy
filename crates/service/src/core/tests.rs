use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn build_test_handle(
    tmp: &Path,
    controller_port: u16,
    secret_hex: &str,
    core_gen: Uuid,
) -> CoreHandle {
    let secret_path = tmp.join("secret");
    std::fs::write(&secret_path, secret_hex.as_bytes()).unwrap();
    let secret = Arc::new(ServiceSecret::load_or_create(&secret_path, false).unwrap());
    let mut opts = HostOptions::for_testing(
        tmp,
        tmp.join("mihomo.exe"),
        "gpui-proxy-core-unit-test-pipe",
        "S-1-5-18",
    );
    opts.request_timeout = Duration::from_secs(5);
    let state_store = Arc::new(ServiceStateStore::open(&tmp.join("state.json"), false).unwrap());
    let (status_tx, _) = watch::channel(ServiceStatus {
        state: ServiceCoreState::Running,
        core_generation: Some(core_gen),
        ..ServiceStatus::default()
    });
    let (cmd_tx, _cmd_rx) = mpsc::channel(1);
    CoreHandle {
        cmd_tx,
        status_tx,
        endpoint: Arc::new(RwLock::new(Some(RunningEndpoint {
            core_generation: core_gen,
            controller_port,
            mixed_port: controller_port,
            pid: std::process::id(),
        }))),
        logs: Arc::new(Mutex::new(LogSlot {
            core_generation: None,
            buffer: None,
        })),
        secret,
        options: Arc::new(opts),
        state_store,
    }
}

fn version_request(core_gen: Uuid) -> CoreRequestCommand {
    CoreRequestCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        core_generation: core_gen,
        method: CoreMethod::Get,
        path: "/version".to_string(),
        query: String::new(),
        body: None,
    }
}

async fn drain_request_headers(stream: &mut TcpStream) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 32 * 1024 {
        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
            break;
        }
        head.push(byte[0]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_request_streaming_response_over_budget_aborts_early() {
    let tmp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target_total = MAX_CORE_HTTP_BODY_BYTES * 4;

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        drain_request_headers(&mut stream).await;
        let headers = b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        stream.write_all(headers).await.unwrap();
        let chunk = vec![b'z'; 64 * 1024];
        let frame_head = format!("{:x}\r\n", chunk.len());
        let mut sent = 0usize;
        let (mut rx, mut tx) = stream.into_split();
        let mut close_probe = [0u8; 64];
        while sent < target_total {
            tokio::select! {
                read_res = rx.read(&mut close_probe) => {
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => continue,
                    }
                }
                write_res = async {
                    tx.write_all(frame_head.as_bytes()).await?;
                    tx.write_all(&chunk).await?;
                    tx.write_all(b"\r\n").await
                } => {
                    if write_res.is_err() {
                        break;
                    }
                    sent += chunk.len();
                }
            }
        }
        let _ = tx.shutdown().await;
        sent
    });

    let core_gen = Uuid::new_v4();
    let handle = build_test_handle(tmp.path(), port, &"ab".repeat(32), core_gen);
    let res = timeout(
        Duration::from_secs(10),
        handle.core_request(&version_request(core_gen)),
    )
    .await
    .expect("over-budget request must not hang until timeout");
    let err = res.expect_err("over-budget body must be rejected");
    assert_eq!(err.code, ServiceErrorCode::Overloaded, "{err:?}");
    let sent = server.await.unwrap();
    assert!(
        sent < target_total,
        "client should abort stream before consuming full declared body: sent {sent} of {target_total}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_request_non_json_preview_bounds_and_redacts_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_hex = "0123456789abcdef".repeat(4);
    // Secret sits inside the final 4,096-char window after password redaction shrinks the prefix;
    // multibyte chars cross the 16 KiB preview cut to exercise boundary-safe slicing.
    let mut body = b"password=hunter2-secret-value; ".to_vec();
    body.resize(4040, b'a');
    body.extend_from_slice(secret_hex.as_bytes());
    body.resize(NON_JSON_PREVIEW_MAX_BYTES - 8, b'b');
    body.extend_from_slice("中文测试".as_bytes());
    body.extend_from_slice(&vec![b'q'; 4096]);

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected_len = body.len();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        drain_request_headers(&mut stream).await;
        let headers = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {expected_len}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(headers.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        let _ = stream.shutdown().await;
    });

    let core_gen = Uuid::new_v4();
    let handle = build_test_handle(tmp.path(), port, &secret_hex, core_gen);
    let res = handle
        .core_request(&version_request(core_gen))
        .await
        .expect("non-json error preview should succeed");
    server.await.unwrap();
    assert_eq!(res.status, 400);
    let Value::String(text) = res.body.unwrap() else {
        panic!("expected string body");
    };
    assert!(text.chars().count() <= 4096);
    assert!(text.contains("<redacted>"), "{text}");
    assert!(!text.contains(&secret_hex), "full secret leaked");
    assert!(!text.contains(&secret_hex[..16]), "secret prefix leaked");
    assert!(!text.contains(&secret_hex[48..]), "secret suffix leaked");
    assert!(!text.contains("hunter2-secret-value"), "credential leaked");
}
