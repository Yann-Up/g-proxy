// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_api::realtime::{StreamOptions, StreamStatus};
use core_api::{
    ApiErrorKind, CancellationToken, GenerationFilter, LocalTransport, LogLevel, RealtimeStream,
    ReconnectPolicy,
};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use url::Url;
use uuid::Uuid;

const FAKE_SECRET: &str = "fake-ws-controller-secret-0123456789abcdef";

type ServerWs = WebSocketStream<TcpStream>;
type HandlerFut = Pin<Box<dyn Future<Output = ()> + Send>>;
type Handler = Arc<dyn Fn(usize, String, ServerWs) -> HandlerFut + Send + Sync>;

#[derive(Debug, Clone)]
struct HandshakeRecord {
    uri: String,
    auth: Option<String>,
}

struct WsServer {
    url: Url,
    requests: Arc<Mutex<Vec<HandshakeRecord>>>,
    active: Arc<AtomicUsize>,
    task: JoinHandle<()>,
    children: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Drop for WsServer {
    fn drop(&mut self) {
        self.task.abort();
        for child in self.children.lock().unwrap().drain(..) {
            child.abort();
        }
    }
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn spawn_ws_server<F>(secret: &str, handler: F) -> WsServer
where
    F: Fn(usize, String, ServerWs) -> HandlerFut + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let active = Arc::new(AtomicUsize::new(0));
    let children: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let seq = Arc::new(AtomicUsize::new(0));
    let expected_auth = format!("Bearer {secret}");
    let handler: Handler = Arc::new(handler);

    let req_records = Arc::clone(&requests);
    let active_count = Arc::clone(&active);
    let child_tasks = Arc::clone(&children);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let conn_id = seq.fetch_add(1, Ordering::SeqCst);
            let expected_auth = expected_auth.clone();
            let req_records = Arc::clone(&req_records);
            let active_count = Arc::clone(&active_count);
            let handler = Arc::clone(&handler);
            let child = tokio::spawn(async move {
                let auth_expected = expected_auth.clone();
                let uri_slot = Arc::new(Mutex::new(String::new()));
                let uri_slot_cb = Arc::clone(&uri_slot);
                let callback = move |req: &Request, resp: Response| {
                    let auth = req
                        .headers()
                        .get(http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let authorized = auth.as_deref() == Some(auth_expected.as_str());
                    *uri_slot_cb.lock().unwrap() = req.uri().to_string();
                    req_records.lock().unwrap().push(HandshakeRecord {
                        uri: req.uri().to_string(),
                        auth,
                    });
                    if !authorized {
                        let err: ErrorResponse = http::Response::builder()
                            .status(http::StatusCode::UNAUTHORIZED)
                            .body(Some("unauthorized".to_string()))
                            .unwrap();
                        return Err(err);
                    }
                    Ok(resp)
                };
                let config = WebSocketConfig::default()
                    .max_message_size(Some(8 * 1024 * 1024))
                    .max_frame_size(Some(8 * 1024 * 1024));
                let Ok(ws) = accept_hdr_async_with_config(stream, callback, Some(config)).await
                else {
                    return;
                };
                active_count.fetch_add(1, Ordering::SeqCst);
                let _guard = ActiveGuard(active_count);
                let uri = uri_slot.lock().unwrap().clone();
                handler(conn_id, uri, ws).await;
            });
            children_push(&child_tasks, child);
        }
    });

    WsServer {
        url: Url::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
        requests,
        active,
        task,
        children,
    }
}

fn children_push(children: &Arc<Mutex<Vec<JoinHandle<()>>>>, child: JoinHandle<()>) {
    children.lock().unwrap().push(child);
}

async fn drain_until_closed(mut ws: ServerWs) {
    while let Some(item) = ws.next().await {
        if matches!(item, Ok(Message::Close(_)) | Err(_)) {
            break;
        }
    }
}

async fn send_json(ws: &mut ServerWs, text: String) {
    let _ = ws.send(Message::text(text)).await;
}

async fn recv_timeout<T>(
    stream: &RealtimeStream<T>,
    duration: Duration,
) -> core_api::GenerationEvent<T> {
    timeout(duration, stream.recv())
        .await
        .expect("timed out waiting for stream data")
        .expect("stream closed unexpectedly")
}

async fn wait_for_status<F>(rx: &mut watch::Receiver<StreamStatus>, pred: F) -> StreamStatus
where
    F: Fn(&StreamStatus) -> bool,
{
    timeout(Duration::from_secs(6), async {
        loop {
            {
                let current = rx.borrow().clone();
                if pred(&current) {
                    return current;
                }
            }
            if rx.changed().await.is_err() {
                panic!("status channel closed before expected status");
            }
        }
    })
    .await
    .expect("timed out waiting for stream status")
}

#[test]
fn reconnect_backoff_is_bounded_between_1_and_10_seconds() {
    let policy = ReconnectPolicy::default();
    let delays: Vec<Duration> = (1..=8).map(|n| policy.backoff_for_attempt(n)).collect();
    assert_eq!(
        delays,
        vec![
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(8),
            Duration::from_secs(10),
            Duration::from_secs(10),
            Duration::from_secs(10),
            Duration::from_secs(10),
        ]
    );
    let custom = ReconnectPolicy::new(Duration::from_millis(5), Duration::from_secs(60));
    assert_eq!(custom.backoff_for_attempt(1), Duration::from_secs(1));
    assert_eq!(custom.backoff_for_attempt(10), Duration::from_secs(10));
}

#[tokio::test]
async fn auth_paths_queries_and_log_redaction() {
    let server = spawn_ws_server(FAKE_SECRET, |_id, _unused, mut ws| {
        let uri = _unused;
        Box::pin(async move {
            match uri.split('?').next().unwrap_or("") {
                "/traffic" => {
                    send_json(&mut ws, r#"{"up":11,"down":22}"#.to_string()).await;
                    drain_until_closed(ws).await;
                }
                "/memory" => {
                    send_json(&mut ws, r#"{"inuse":1234,"oslimit":5678}"#.to_string()).await;
                    drain_until_closed(ws).await;
                }
                "/logs" => {
                    send_json(
                        &mut ws,
                        format!(
                            "{{\"type\":\"warning\",\"payload\":\"password=fake-node-password-value secret={FAKE_SECRET} https://example.invalid/private?token=fakequerytoken123\"}}"
                        ),
                    )
                    .await;
                    drain_until_closed(ws).await;
                }
                _ => drain_until_closed(ws).await,
            }
        })
    })
    .await;

    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET)
        .unwrap()
        .with_core_generation(Uuid::new_v4());

    let traffic = transport.traffic_stream().await.unwrap();
    assert_eq!(
        recv_timeout(&traffic, Duration::from_secs(2))
            .await
            .payload
            .up,
        11
    );
    assert_eq!(traffic.core_generation(), transport.core_generation());
    assert!(!format!("{traffic:?}").contains(FAKE_SECRET));

    let memory = transport.memory_stream().await.unwrap();
    let mem = recv_timeout(&memory, Duration::from_secs(2)).await.payload;
    assert_eq!((mem.in_use, mem.oslimit), (1234, 5678));

    let logs = transport.logs_stream(LogLevel::Warning).await.unwrap();
    let entry = recv_timeout(&logs, Duration::from_secs(2)).await.payload;
    assert_eq!(entry.log_type, "warning");
    for leaked in [
        "fake-node-password-value",
        FAKE_SECRET,
        "fakequerytoken123",
        "/private",
    ] {
        assert!(
            !entry.payload.contains(leaked),
            "{leaked} in {}",
            entry.payload
        );
        assert!(!format!("{entry:?}").contains(leaked));
    }

    let default_logs = transport
        .logs_stream_with_options(None, StreamOptions::default())
        .await
        .unwrap();
    let _ = recv_timeout(&default_logs, Duration::from_secs(2)).await;

    {
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests.len(), 4);
        assert!(
            requests
                .iter()
                .all(|r| r.auth.as_deref() == Some(&format!("Bearer {FAKE_SECRET}")))
        );
        assert!(requests.iter().any(|r| r.uri == "/traffic"));
        assert!(requests.iter().any(|r| r.uri == "/memory"));
        assert!(requests.iter().any(|r| r.uri == "/logs?level=warning"));
        assert!(requests.iter().any(|r| r.uri == "/logs"));
    }

    let wrong = LocalTransport::with_base_url(server.url.clone(), "wrong-test-secret")
        .unwrap()
        .with_core_generation(Uuid::new_v4());
    let err = wrong.traffic_stream().await.unwrap_err();
    assert_eq!(err.status(), Some(401));
    assert_eq!(err.core_generation, Some(wrong.core_generation()));
    assert!(!err.to_string().contains(FAKE_SECRET));
    assert!(!err.to_string().contains("wrong-test-secret"));
}

#[tokio::test]
async fn traffic_and_memory_are_latest_only_and_logs_drop_oldest_with_accounting() {
    let traffic_server = spawn_ws_server(FAKE_SECRET, |_id, uri, mut ws| {
        Box::pin(async move {
            if uri == "/traffic" {
                for i in 0..20u64 {
                    send_json(&mut ws, format!("{{\"up\":{},\"down\":{}}}", i + 1, i + 2)).await;
                }
            } else if uri == "/memory" {
                for i in 0..20u64 {
                    send_json(
                        &mut ws,
                        format!("{{\"inuse\":{},\"oslimit\":999}}", i + 100),
                    )
                    .await;
                }
            } else if uri.starts_with("/logs") {
                for i in 0..500u64 {
                    send_json(
                        &mut ws,
                        format!("{{\"type\":\"info\",\"payload\":\"entry-{i}\"}}"),
                    )
                    .await;
                }
            }
            drain_until_closed(ws).await;
        })
    })
    .await;
    let transport = LocalTransport::with_base_url(traffic_server.url.clone(), FAKE_SECRET).unwrap();

    let traffic = transport.traffic_stream().await.unwrap();
    timeout(Duration::from_secs(2), async {
        while traffic.receiver().len() + (traffic.dropped_count() as usize) < 20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(traffic.receiver().len(), 1);
    let t = traffic.try_recv().unwrap().payload;
    assert_eq!((t.up, t.down), (20, 21));

    let memory = transport.memory_stream().await.unwrap();
    timeout(Duration::from_secs(2), async {
        while memory.receiver().len() + (memory.dropped_count() as usize) < 20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(memory.receiver().len(), 1);
    assert_eq!(memory.try_recv().unwrap().payload.in_use, 119);

    let logs = transport
        .logs_stream_with_options(
            Some(LogLevel::Info),
            StreamOptions::default().with_channel_capacity(16),
        )
        .await
        .unwrap();
    timeout(Duration::from_secs(3), async {
        while logs.receiver().len() + (logs.dropped_count() as usize) < 500 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(logs.receiver().len() <= 16);
    let mut received = Vec::new();
    while let Ok(item) = logs.try_recv() {
        received.push(item.payload.payload);
    }
    assert_eq!(received.len() as u64 + logs.dropped_count(), 500);
    assert_eq!(received.last().map(String::as_str), Some("entry-499"));
    let dropped = logs.take_dropped_count();
    assert!(dropped > 0);
    assert_eq!(logs.dropped_count(), 0);
    drop(logs);
    drop(traffic_server);
}

#[tokio::test]
async fn malformed_and_oversized_frames_are_bounded() {
    let server = spawn_ws_server(FAKE_SECRET, |conn_id, _uri, mut ws| {
        Box::pin(async move {
            if conn_id == 0 {
                ws.send(Message::Text("{not-json".into())).await.unwrap();
                ws.send(Message::Binary(vec![0xff, 0xfe, b'{'].into()))
                    .await
                    .unwrap();
                send_json(&mut ws, r#"{"up":7,"down":8}"#.to_string()).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                let oversized = format!("{{\"up\":1,\"down\":2,\"pad\":\"{}\"}}", "x".repeat(4096));
                let _ = ws.send(Message::text(oversized)).await;
            }
            drain_until_closed(ws).await;
        })
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET)
        .unwrap()
        .with_core_generation(Uuid::new_v4());
    let options = StreamOptions::default().with_max_message_bytes(256);
    let stream = transport
        .traffic_stream_with_options(options)
        .await
        .unwrap();
    let mut statuses = stream.watch_status();
    let sample = recv_timeout(&stream, Duration::from_secs(2)).await;
    assert_eq!((sample.payload.up, sample.payload.down), (7, 8));
    assert_eq!(sample.core_generation, transport.core_generation());
    assert_eq!(stream.invalid_frame_count(), 2);

    let status = wait_for_status(&mut statuses, |s| {
        matches!(
            s,
            StreamStatus::Reconnecting { error, .. }
                if matches!(error.kind, ApiErrorKind::ResponseTooLarge { limit: 256 })
        )
    })
    .await;
    if let StreamStatus::Reconnecting { error, .. } = status {
        assert_eq!(error.core_generation, Some(transport.core_generation()));
        assert!(!error.to_string().contains(FAKE_SECRET));
    } else {
        unreachable!();
    }
}

#[tokio::test]
async fn ws_handshake_timeout_and_read_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stall_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });
    let url = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let transport = LocalTransport::with_base_url(url, FAKE_SECRET).unwrap();
    let options = StreamOptions::default().with_handshake_timeout(Duration::from_millis(120));
    let err = transport
        .traffic_stream_with_options(options)
        .await
        .unwrap_err();
    stall_task.abort();
    assert!(err.is_timeout(), "expected timeout, got {err:?}");
    assert_eq!(err.core_generation, Some(transport.core_generation()));

    let silent_server = spawn_ws_server(FAKE_SECRET, |_id, _uri, ws| {
        Box::pin(async move {
            drain_until_closed(ws).await;
        })
    })
    .await;
    let t2 = LocalTransport::with_base_url(silent_server.url.clone(), FAKE_SECRET).unwrap();
    let options = StreamOptions::default()
        .with_read_timeout(Some(Duration::from_millis(120)))
        .with_reconnect_policy(ReconnectPolicy::default().with_max_attempts(Some(1)));
    let stream = t2.traffic_stream_with_options(options).await.unwrap();
    let mut statuses = stream.watch_status();
    let status = wait_for_status(&mut statuses, |s| {
        matches!(
            s,
            StreamStatus::Reconnecting { error, .. } if matches!(error.kind, ApiErrorKind::Timeout)
        )
    })
    .await;
    assert!(matches!(status, StreamStatus::Reconnecting { .. }));
    stream.cancel();
    let mut statuses = stream.watch_status();
    wait_for_status(&mut statuses, |s| matches!(s, StreamStatus::Cancelled)).await;
}

#[tokio::test]
async fn reconnects_with_backoff_recovers_and_bounds_attempts() {
    let drop_first = Arc::new(tokio::sync::Notify::new());
    let drop_first_server = Arc::clone(&drop_first);
    let server = spawn_ws_server(FAKE_SECRET, move |conn_id, _uri, mut ws| {
        let drop_first = Arc::clone(&drop_first_server);
        Box::pin(async move {
            if conn_id == 0 {
                send_json(&mut ws, r#"{"up":1,"down":1}"#.to_string()).await;
                drop_first.notified().await;
                return;
            }
            if conn_id == 1 {
                send_json(&mut ws, r#"{"up":2,"down":2}"#.to_string()).await;
            }
            drain_until_closed(ws).await;
        })
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let stream = transport.traffic_stream().await.unwrap();
    let mut statuses = stream.watch_status();
    let first = recv_timeout(&stream, Duration::from_secs(2)).await;
    assert_eq!(first.payload.up, 1);
    drop_first.notify_one();
    let status = wait_for_status(&mut statuses, |s| {
        matches!(s, StreamStatus::Reconnecting { .. })
    })
    .await;
    if let StreamStatus::Reconnecting {
        attempt, retry_in, ..
    } = status
    {
        assert_eq!(attempt, 1);
        assert_eq!(retry_in, Duration::from_secs(1));
    }
    let second = recv_timeout(&stream, Duration::from_secs(4)).await;
    assert_eq!(second.payload.up, 2);
    assert_eq!(second.core_generation, stream.core_generation());
    assert_eq!(stream.status(), StreamStatus::Connected);
    drop(stream);

    let close_server = spawn_ws_server(FAKE_SECRET, |_id, _uri, _ws| Box::pin(async move {})).await;
    let close_transport =
        LocalTransport::with_base_url(close_server.url.clone(), FAKE_SECRET).unwrap();
    let bounded = close_transport
        .traffic_stream_with_options(
            StreamOptions::default()
                .with_reconnect_policy(ReconnectPolicy::default().with_max_attempts(Some(2))),
        )
        .await
        .unwrap();
    let mut close_status = bounded.watch_status();
    let closed = wait_for_status(&mut close_status, |s| {
        matches!(s, StreamStatus::Closed { .. })
    })
    .await;
    assert!(matches!(closed, StreamStatus::Closed { error: Some(_) }));
    assert_eq!(close_server.requests.lock().unwrap().len(), 3);
    assert!(
        timeout(Duration::from_secs(1), bounded.recv())
            .await
            .expect("data channel did not close after max attempts")
            .is_none()
    );
}

#[tokio::test]
async fn cancellation_drop_cleanup_and_stale_generations() {
    let server = spawn_ws_server(FAKE_SECRET, |_id, _uri, mut ws| {
        Box::pin(async move {
            send_json(&mut ws, r#"{"up":5,"down":6}"#.to_string()).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = send_json(&mut ws, r#"{"up":7,"down":8}"#.to_string()).await;
            drain_until_closed(ws).await;
        })
    })
    .await;

    let old_gen = Uuid::new_v4();
    let new_gen = Uuid::new_v4();
    let old_transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET)
        .unwrap()
        .with_core_generation(old_gen);
    let parent_cancel = CancellationToken::new();
    let old_stream = old_transport
        .traffic_stream_with_options(
            StreamOptions::default().with_cancellation(parent_cancel.clone()),
        )
        .await
        .unwrap();
    let first = recv_timeout(&old_stream, Duration::from_secs(2)).await;
    assert_eq!(first.core_generation, old_gen);
    assert!(first.is_for(old_gen));
    let filter = GenerationFilter::new(Some(new_gen));
    assert!(!filter.accept_event(&first));
    assert_eq!(
        timeout(Duration::from_millis(100), old_stream.recv_for(new_gen))
            .await
            .unwrap(),
        None
    );
    let second = timeout(Duration::from_secs(1), old_stream.recv_for(old_gen))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.payload.up, 7);
    assert!(old_stream.belongs_to(old_gen));
    assert!(!old_stream.belongs_to(new_gen));
    assert!(!old_stream.cancel_for_generation(new_gen));
    assert!(!old_stream.is_cancelled());

    parent_cancel.cancel();
    timeout(Duration::from_secs(2), async {
        while old_stream.recv().await.is_some() {}
    })
    .await
    .expect("stream did not close after cancellation");
    assert!(old_stream.is_cancelled());
    timeout(Duration::from_secs(2), async {
        while server.active.load(Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server socket remained open after cancellation");

    let second_transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let independent_parent = CancellationToken::new();
    let drop_stream = second_transport
        .traffic_stream_with_options(
            StreamOptions::default().with_cancellation(independent_parent.clone()),
        )
        .await
        .unwrap();
    drop(drop_stream);
    assert!(!independent_parent.is_cancelled());
    timeout(Duration::from_secs(2), async {
        while server.active.load(Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server socket remained open after handle drop");
}

#[tokio::test]
async fn websocket_ignores_environment_proxy_settings() {
    const CHILD_PORT_ENV: &str = "GPUI_PROXY_WS_NO_PROXY_CHILD_PORT";
    if let Some(port_str) = std::env::var_os(CHILD_PORT_ENV) {
        let proxy_port: u16 = port_str.to_str().unwrap().parse().unwrap();
        run_ws_no_proxy_env_checks(proxy_port).await;
        return;
    }

    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "websocket_ignores_environment_proxy_settings",
        "--nocapture",
    ])
    .env(CHILD_PORT_ENV, proxy_port.to_string());
    for key in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        cmd.env(key, &proxy_url);
    }
    for key in ["NO_PROXY", "no_proxy"] {
        cmd.env(key, "");
    }

    let output = tokio::task::spawn_blocking(move || cmd.output())
        .await
        .unwrap()
        .expect("spawn ws proxy-env test child");
    assert!(
        output.status.success(),
        "child ws proxy-env test failed: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn run_ws_no_proxy_env_checks(proxy_port: u16) {
    let std_listener = std::net::TcpListener::bind(("127.0.0.1", proxy_port)).unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&proxy_hits);
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });

    let server = spawn_ws_server(FAKE_SECRET, |_id, _uri, mut ws| {
        Box::pin(async move {
            send_json(&mut ws, r#"{"up":42,"down":24}"#.to_string()).await;
            drain_until_closed(ws).await;
        })
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let stream = transport.traffic_stream().await.unwrap();
    let sample = recv_timeout(&stream, Duration::from_secs(2)).await.payload;
    proxy_task.abort();

    assert_eq!((sample.up, sample.down), (42, 24));
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ws_log_payloads_redact_complete_quoted_credentials() {
    let payloads = [
        "password=\"wslogalpha wslogbeta wsloggamma\" token='tokalpha tokbeta'",
        "Authorization: \"Bearer wsfirstbearer wssecondbearer\" secret=\"escaped \\\"innerword\\\" tailsecret\"",
        "password=\"multia\nmultib\"",
    ];
    let server = spawn_ws_server(FAKE_SECRET, move |_id, _uri, mut ws| {
        Box::pin(async move {
            for payload in payloads {
                send_json(
                    &mut ws,
                    serde_json::json!({"type": "info", "payload": payload}).to_string(),
                )
                .await;
            }
            drain_until_closed(ws).await;
        })
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let stream = transport.logs_stream(LogLevel::Info).await.unwrap();
    for _ in 0..payloads.len() {
        let entry = recv_timeout(&stream, Duration::from_secs(2)).await.payload;
        for rendered in [entry.payload.clone(), format!("{entry:?}")] {
            for leaked in [
                "wslogalpha",
                "wslogbeta",
                "wsloggamma",
                "tokalpha",
                "tokbeta",
                "wsfirstbearer",
                "wssecondbearer",
                "innerword",
                "tailsecret",
                "multia",
                "multib",
                FAKE_SECRET,
            ] {
                assert!(!rendered.contains(leaked), "{leaked} leaked in {rendered}");
            }
        }
    }
}

fn share_link_fixtures() -> Vec<(&'static str, &'static [&'static str])> {
    vec![
        (
            "ss://method:ssuserpasssecret@example.com:8388?plugin=pluginsecret#frag",
            &["ssuserpasssecret", "pluginsecret"],
        ),
        (
            "ss://bWV0aG9kOnBhc3M@example.com:8388#frag",
            &["bWV0aG9kOnBhc3M"],
        ),
        (
            "ss://YWVzLTEyOC1nY206bGVnYWN5c2VjcmV0YmFzZTY0",
            &["YWVzLTEyOC1nY206bGVnYWN5c2VjcmV0YmFzZTY0"],
        ),
        (
            "ssr://c3NyLW9wYXF1ZS1zZWNyZXQtdG9rZW4=",
            &["c3NyLW9wYXF1ZS1zZWNyZXQtdG9rZW4="],
        ),
        (
            "vmess://eyJhZGQiOiJleGFtcGxlLmNvbSIsInBhc3MiOiJ2bWVzcy1pZC1zZWNyZXQifQ==",
            &["eyJhZGQiOiJleGFtcGxlLmNvbSIsInBhc3MiOiJ2bWVzcy1pZC1zZWNyZXQifQ=="],
        ),
        (
            "vless://vlessuuidsecrettoken@example.com:443?pbk=pbksecretvalue",
            &["vlessuuidsecrettoken", "pbksecretvalue"],
        ),
        (
            "trojan://trojanpasswordsecret@example.com:443?sni=example.com",
            &["trojanpasswordsecret"],
        ),
        (
            "hysteria2://hy2longpasswordsecret@example.com:443?auth=hyauthsecret",
            &["hy2longpasswordsecret", "hyauthsecret"],
        ),
        (
            "hy2://hyshortpasswordsecret@example.com:443",
            &["hyshortpasswordsecret"],
        ),
        (
            "tuic://tuicuuidsecret:tuicpasswordsecret@example.com:443",
            &["tuicuuidsecret", "tuicpasswordsecret"],
        ),
        (
            "snell://snellpskcredsecret@example.com:443",
            &["snellpskcredsecret"],
        ),
        (
            "snell://example.com:443?psk=snellquerypsksecret",
            &["snellquerypsksecret"],
        ),
    ]
}

#[tokio::test]
async fn ws_payloads_and_log_entry_debug_redact_all_share_links() {
    let fixtures = share_link_fixtures();
    let server_fixtures = fixtures.clone();
    let server = spawn_ws_server(FAKE_SECRET, move |_id, _uri, mut ws| {
        let links = server_fixtures.clone();
        Box::pin(async move {
            for (link, _) in links {
                send_json(
                    &mut ws,
                    serde_json::json!({"type": "warning", "payload": format!("node parse failed: {link}")}).to_string(),
                )
                .await;
            }
            drain_until_closed(ws).await;
        })
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let stream = transport.logs_stream(LogLevel::Warning).await.unwrap();

    for (link, forbidden) in &fixtures {
        let entry = recv_timeout(&stream, Duration::from_secs(2)).await.payload;
        for rendered in [entry.payload.clone(), format!("{entry:?}")] {
            assert!(!rendered.contains(link), "{link} leaked in {rendered}");
            for secret in *forbidden {
                assert!(!rendered.contains(secret), "{secret} leaked in {rendered}");
            }
        }

        let standalone = core_api::LogEntry {
            log_type: "info".to_string(),
            payload: format!("standalone debug {link}"),
        };
        let debug = format!("{standalone:?}");
        assert!(!debug.contains(link));
        for secret in *forbidden {
            assert!(!debug.contains(secret), "{secret} leaked in {debug}");
        }
    }
}

#[tokio::test]
async fn streamed_ws_payload_and_log_debug_redact_links_with_known_secret() {
    let server = spawn_ws_server(FAKE_SECRET, |_id, _uri, mut ws| {
        Box::pin(async move {
            let link =
                format!("trojan://node-prefix-{FAKE_SECRET}-nodepasswordtail@example.com:443");
            send_json(
                &mut ws,
                serde_json::json!({"type": "error", "payload": format!("outbound failed {link}")})
                    .to_string(),
            )
            .await;
            drain_until_closed(ws).await;
        })
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let stream = transport.logs_stream(LogLevel::Error).await.unwrap();
    let entry = recv_timeout(&stream, Duration::from_secs(2)).await.payload;

    for rendered in [entry.payload.clone(), format!("{entry:?}")] {
        for leaked in [
            FAKE_SECRET,
            "nodepasswordtail",
            "nodepassword",
            "node-prefix-",
            "<redacted>-",
        ] {
            assert!(!rendered.contains(leaked), "{leaked} leaked in {rendered}");
        }
    }
    assert_eq!(
        entry.payload,
        "outbound failed trojan://example.com:443/<redacted>"
    );
}
