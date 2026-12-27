use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

fn build_handle(tmp: &Path, controller_port: u16, secret_hex: &str, core_gen: Uuid) -> CoreHandle {
    let secret_path = tmp.join("secret");
    std::fs::write(&secret_path, secret_hex.as_bytes()).unwrap();
    let secret = Arc::new(ServiceSecret::load_or_create(&secret_path, false).unwrap());
    let mut opts = HostOptions::for_testing(
        tmp,
        tmp.join("mihomo.exe"),
        "gpui-proxy-fakeip-test-pipe",
        "S-1-5-18",
    );
    opts.request_timeout = Duration::from_secs(3);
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

type RecordedReq = (String, String, Option<String>, usize);

fn flush_cmd(core_gen: Uuid, method: CoreMethod) -> CoreRequestCommand {
    CoreRequestCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        core_generation: core_gen,
        method,
        path: "/cache/fakeip/flush".to_string(),
        query: String::new(),
        body: None,
    }
}

async fn read_http_full(stream: &mut TcpStream) -> (String, String, Option<String>, usize) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return (String::new(), String::new(), None, 0);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return (String::new(), String::new(), None, 0);
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or_default().split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut auth = None;
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    (method, target, auth, content_len)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flush_dispatch_authenticated_post_redacts_and_checks_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_hex = "de".repeat(32);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests: Arc<Mutex<Vec<RecordedReq>>> = Arc::new(Mutex::new(Vec::new()));
    let reqs_clone = Arc::clone(&requests);
    let secret_server = secret_hex.clone();

    let server = tokio::spawn(async move {
        // 1: 204 flush; 2: 500 error with secret; 3: delayed 200 for generation change check.
        for round in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let reqs = Arc::clone(&reqs_clone);
            let sec = secret_server.clone();
            tokio::spawn(async move {
                let (method, target, auth, body_len) = read_http_full(&mut stream).await;
                reqs.lock().unwrap().push((method, target, auth, body_len));
                if round == 2 {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                let (status, body) = match round {
                    0 => (204, String::new()),
                    1 => (500, format!("{{\"message\":\"flush err secret={sec}\"}}")),
                    _ => (200, "{\"ok\":true}".to_string()),
                };
                let head = format!(
                    "HTTP/1.1 {status} S\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let core_gen = Uuid::new_v4();
    let handle = build_handle(tmp.path(), port, &secret_hex, core_gen);

    // Pre-dispatch denials never open a TCP connection to mihomo.
    for m in [
        CoreMethod::Get,
        CoreMethod::Put,
        CoreMethod::Patch,
        CoreMethod::Delete,
    ] {
        let err = handle
            .core_request(&flush_cmd(core_gen, m))
            .await
            .unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::MethodDenied);
    }
    let mut q = flush_cmd(core_gen, CoreMethod::Post);
    q.query = "force=true".into();
    assert_eq!(
        handle.core_request(&q).await.unwrap_err().code,
        ServiceErrorCode::InvalidQuery
    );
    let mut b = flush_cmd(core_gen, CoreMethod::Post);
    b.body = Some(Value::Null);
    assert_eq!(
        handle.core_request(&b).await.unwrap_err().code,
        ServiceErrorCode::InvalidBody
    );
    let mut deeper = flush_cmd(core_gen, CoreMethod::Post);
    deeper.path = "/cache/fakeip/flush/extra".into();
    assert_eq!(
        handle.core_request(&deeper).await.unwrap_err().code,
        ServiceErrorCode::RouteDenied
    );
    let wrong_gen = handle
        .core_request(&flush_cmd(Uuid::new_v4(), CoreMethod::Post))
        .await
        .unwrap_err();
    assert_eq!(wrong_gen.code, ServiceErrorCode::CoreGenerationMismatch);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(requests.lock().unwrap().is_empty());

    // Valid 204 dispatch.
    let ok = handle
        .core_request(&flush_cmd(core_gen, CoreMethod::Post))
        .await
        .unwrap();
    assert_eq!(ok.status, 204);
    assert!(ok.body.is_none());

    // Non-2xx 500 body is scrubbed for service secret and passwords.
    let failed = handle
        .core_request(&flush_cmd(core_gen, CoreMethod::Post))
        .await
        .unwrap();
    assert_eq!(failed.status, 500);
    let body_text = failed
        .body
        .as_ref()
        .map(Value::to_string)
        .unwrap_or_default();
    assert!(
        !body_text.contains(&secret_hex),
        "secret leaked: {body_text}"
    );
    assert!(body_text.contains("<redacted>"));

    // Generation replaced while response is in flight -> CoreGenerationMismatch, never fake success.
    let stale_handle = handle.clone();
    let slow_task = tokio::spawn(async move {
        stale_handle
            .core_request(&flush_cmd(core_gen, CoreMethod::Post))
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    handle
        .endpoint
        .write()
        .unwrap()
        .as_mut()
        .unwrap()
        .core_generation = Uuid::new_v4();
    let stale_err = slow_task.await.unwrap().unwrap_err();
    assert_eq!(stale_err.code, ServiceErrorCode::CoreGenerationMismatch);

    server.abort();
    {
        let reqs = requests.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        for (method, target, auth, len) in reqs.iter() {
            assert_eq!(method, "POST");
            assert_eq!(target, "/cache/fakeip/flush");
            assert_eq!(
                auth.as_deref(),
                Some(format!("Bearer {secret_hex}").as_str())
            );
            assert_eq!(*len, 0);
        }
    }

    // Stopped core rejects flush without forwarding.
    handle.status_tx.send_replace(ServiceStatus {
        state: ServiceCoreState::Stopped,
        core_generation: None,
        ..ServiceStatus::default()
    });
    let stopped = handle
        .core_request(&flush_cmd(core_gen, CoreMethod::Post))
        .await
        .unwrap_err();
    assert_eq!(stopped.code, ServiceErrorCode::CoreGenerationMismatch);
}
