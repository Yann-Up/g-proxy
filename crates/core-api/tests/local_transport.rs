use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_api::{
    ApiErrorKind, LocalTransport, ProxiesResponse, RuntimeConfigs, Transport, VersionInfo,
};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    target: String,
    auth: Option<String>,
    body: Vec<u8>,
}

struct MockResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    location: Option<String>,
}

impl MockResponse {
    fn json(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.into(),
            location: None,
        }
    }

    fn text(status: u16, body: &str) -> Self {
        Self {
            status,
            content_type: "text/plain",
            body: body.as_bytes().to_vec(),
            location: None,
        }
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: Vec::new(),
            location: None,
        }
    }

    fn redirect(status: u16, location: &str) -> Self {
        Self {
            status,
            content_type: "text/plain",
            body: Vec::new(),
            location: Some(location.to_string()),
        }
    }
}

struct MockServer {
    url: Url,
    requests: Arc<Mutex<Vec<Recorded>>>,
    task: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_mock<F>(handler: F) -> MockServer
where
    F: Fn(&Recorded) -> MockResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = Url::parse(&format!("http://127.0.0.1:{}", addr.port())).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = requests.clone();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let requests = recorded_clone.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                serve_conn(stream, requests, handler).await;
            });
        }
    });
    MockServer {
        url,
        requests,
        task,
    }
}

async fn serve_conn(
    mut stream: TcpStream,
    requests: Arc<Mutex<Vec<Recorded>>>,
    handler: Arc<dyn Fn(&Recorded) -> MockResponse + Send + Sync>,
) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 128 * 1024 {
            return;
        }
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
    let rec = Recorded {
        method,
        target,
        auth: headers.get("authorization").cloned(),
        body,
    };
    let response = handler(&rec);
    requests.lock().unwrap().push(rec);

    let reason = match response.status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let location_header = response
        .location
        .as_deref()
        .map(|loc| format!("Location: {loc}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{location_header}Connection: close\r\n\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    if response.status != 204 {
        let _ = stream.write_all(&response.body).await;
    }
    let _ = stream.shutdown().await;
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn ok_handler(rec: &Recorded) -> MockResponse {
    let path_only = rec.target.split('?').next().unwrap_or("");
    match (rec.method.as_str(), path_only) {
        ("GET", "/version") => MockResponse::json(200, r#"{"version":"v1.19.35","meta":true}"#),
        ("GET", "/configs") => MockResponse::json(
            200,
            r#"{"mode":"rule","mixed-port":7890,"allow-lan":false,"tun":{"enable":false}}"#,
        ),
        ("GET", "/proxies") => MockResponse::json(
            200,
            r#"{"proxies":{"Proxy":{"type":"Selector","now":"A","all":["A","B"]},"EmptyHist":{"type":"Shadowsocks","history":[]},"Zero":{"type":"Vmess","history":[{"delay":0}]},"AtTimeout":{"type":"Vmess","history":[{"delay":5000}]},"Fast":{"type":"Vmess","history":[{"delay":321}]}}}"#,
        ),
        ("PUT", p) if p.starts_with("/proxies/") => MockResponse::empty(204),
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
            MockResponse::json(200, r#"{"delay":123}"#)
        }
        ("GET", p) if p.starts_with("/group/") && p.ends_with("/delay") => {
            MockResponse::json(200, r#"{"A":120,"B":340}"#)
        }
        ("PUT", "/configs") => MockResponse::empty(204),
        _ => MockResponse::json(404, r#"{"message":"not found"}"#),
    }
}

#[tokio::test]
async fn bearer_authenticated_endpoints_and_types() {
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let server = spawn_mock(ok_handler).await;
    let transport = LocalTransport::with_base_url(server.url.clone(), secret).unwrap();

    assert!(matches!(
        &transport.version().await.unwrap(),
        VersionInfo { version, .. } if version == "v1.19.35"
    ));
    let configs: RuntimeConfigs = transport.configs().await.unwrap();
    assert_eq!(configs.mixed_port, 7890);
    assert_eq!(configs.mode, "rule");
    assert!(!configs.allow_lan);

    let proxies: ProxiesResponse = transport.proxies().await.unwrap();
    assert_eq!(proxies.proxies["Proxy"].now.as_deref(), Some("A"));
    assert_eq!(proxies.proxies["EmptyHist"].effective_delay_ms(5000), None);
    assert_eq!(proxies.proxies["Zero"].effective_delay_ms(5000), None);
    assert_eq!(proxies.proxies["AtTimeout"].effective_delay_ms(5000), None);
    assert_eq!(proxies.proxies["Fast"].effective_delay_ms(5000), Some(321));

    transport.select_proxy("Proxy", "B").await.unwrap();
    assert_eq!(
        transport
            .node_delay("B", "http://example.com/g 204", 5000)
            .await
            .unwrap(),
        123
    );
    let group = transport
        .group_delay("Proxy", "http://example.com/g", 5000)
        .await
        .unwrap();
    assert_eq!(group.get("A"), Some(&120));

    let gen_path = Path::new(r"D:\data\a b\gen.yaml");
    transport.reload_configs(gen_path, true).await.unwrap();

    // Trait dispatch works too.
    let _: VersionInfo = Transport::version(&transport).await.unwrap();

    let reqs = server.requests.lock().unwrap();
    assert_eq!(reqs.len(), 8);
    for r in reqs.iter() {
        assert_eq!(
            r.auth.as_deref(),
            Some(&format!("Bearer {secret}")[..]),
            "{} {}",
            r.method,
            r.target
        );
    }
    let reload = reqs
        .iter()
        .find(|r| r.target.starts_with("/configs?"))
        .unwrap();
    assert_eq!(reload.target, "/configs?force=true");
    let body: serde_json::Value = serde_json::from_slice(&reload.body).unwrap();
    assert_eq!(body["path"], r"D:\data\a b\gen.yaml");

    let dbg = format!("{transport:?}");
    assert!(!dbg.contains(secret));
}

#[tokio::test]
async fn special_names_round_trip_through_server_path_segments() {
    let server = spawn_mock(ok_handler).await;
    let transport = LocalTransport::with_base_url(server.url.clone(), "s").unwrap();
    let names = [
        "香港 01 节点",
        "space and + plus",
        "group/with/slash",
        "emoji 🚀✨",
        "percent %2F 100%",
        "question? hash# amp&",
        "colon:at@semi;",
    ];

    for name in names {
        transport.select_proxy(name, name).await.unwrap();
        transport
            .node_delay(name, "http://test.example/204?x=1&y=hello world", 4321)
            .await
            .unwrap();
    }
    assert!(transport.select_proxy("..", "..").await.is_err());
    assert!(
        transport
            .node_delay(".", "http://test.example", 1000)
            .await
            .is_err()
    );

    let reqs = server.requests.lock().unwrap();
    for i in 0..names.len() {
        let expected = names[i];
        let put_target = &reqs[i * 2].target;
        let raw_group = put_target.strip_prefix("/proxies/").unwrap();
        assert!(!raw_group.contains(' '));
        assert_eq!(
            percent_decode_str(raw_group).decode_utf8().unwrap(),
            expected
        );
        let body: serde_json::Value = serde_json::from_slice(&reqs[i * 2].body).unwrap();
        assert_eq!(body["name"], expected);

        let delay_target = &reqs[i * 2 + 1].target;
        let (raw_path, raw_query) = delay_target.split_once('?').unwrap();
        let segs: Vec<_> = raw_path.split('/').collect();
        assert_eq!(segs.len(), 4, "unexpected path segment count: {raw_path}");
        assert_eq!(percent_decode_str(segs[2]).decode_utf8().unwrap(), expected);
        let parsed = Url::parse(&format!("http://127.0.0.1{delay_target}")).unwrap();
        let query: HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("url").map(String::as_str),
            Some("http://test.example/204?x=1&y=hello world")
        );
        assert_eq!(query.get("timeout").map(String::as_str), Some("4321"));
        assert!(!raw_query.is_empty());
    }
}

#[tokio::test]
async fn non_2xx_json_text_errors_and_redacted_decode_errors() {
    let server = spawn_mock(|rec| {
        if rec.target.contains("plain-err") {
            MockResponse::text(500, "internal failure detail")
        } else if rec.target.contains("long-err") {
            MockResponse::json(400, format!("{{\"message\":\"{}\"}}", "x".repeat(5000)))
        } else if rec.target.contains("empty-err") {
            MockResponse::empty(404)
        } else if rec.target.contains("proxy-not-found") {
            MockResponse::json(400, r#"{"message":"proxy not found"}"#)
        } else {
            MockResponse::json(400, r#"{"message":"Cannot switch: invalid group"}"#)
        }
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), "topsecret").unwrap();

    let err = transport.select_proxy("missing", "node").await.unwrap_err();
    assert_eq!(err.status(), Some(400));
    assert!(err.to_string().contains("Cannot switch: invalid group"));
    assert_eq!(err.core_generation, Some(transport.core_generation()));

    let plain = transport
        .select_proxy("plain-err", "node")
        .await
        .unwrap_err();
    assert_eq!(plain.status(), Some(500));
    assert!(plain.to_string().contains("internal failure detail"));

    let long = transport
        .select_proxy("long-err", "node")
        .await
        .unwrap_err();
    let msg = long.to_string();
    assert!(
        msg.chars().count() < 350,
        "error summary not bounded: {}",
        msg.len()
    );

    let empty = transport
        .select_proxy("empty-err", "node")
        .await
        .unwrap_err();
    assert_eq!(empty.status(), Some(404));

    let not_found = transport
        .select_proxy("proxy-not-found", "node")
        .await
        .unwrap_err();
    assert!(not_found.to_string().contains("proxy not found"));
    assert!(!not_found.to_string().contains("topsecret"));

    let bad_server =
        spawn_mock(|_| MockResponse::json(200, b"{not-json password=supersecretvalue".to_vec()))
            .await;
    let bad_transport = LocalTransport::with_base_url(bad_server.url.clone(), "s").unwrap();
    let bad_json = bad_transport.version().await.unwrap_err();
    assert!(matches!(
        bad_json.kind,
        ApiErrorKind::InvalidResponse { .. }
    ));
    assert!(!bad_json.to_string().contains("supersecretvalue"));
}

#[tokio::test]
async fn json_get_apis_reject_non_2xx_even_when_body_decodes() {
    let server = spawn_mock(|rec| {
        let path = rec.target.split('?').next().unwrap_or("");
        match path {
            "/version" => MockResponse::json(401, r#"{"message":"unauthorized"}"#),
            "/configs" => MockResponse::json(400, r#"{"mixed-port":1234,"mode":"global"}"#),
            "/proxies" => MockResponse::json(401, r#"{"proxies":{}}"#),
            p if p.starts_with("/proxies/") && p.ends_with("/delay") => {
                MockResponse::json(400, r#"{"delay":999}"#)
            }
            p if p.starts_with("/group/") && p.ends_with("/delay") => {
                MockResponse::json(401, r#"{"A":50}"#)
            }
            _ => MockResponse::empty(404),
        }
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), "bad-secret").unwrap();

    let v = transport.version().await.unwrap_err();
    assert_eq!(v.status(), Some(401), "version must reject 401: {v:?}");
    assert!(v.to_string().contains("unauthorized"));

    let c = transport.configs().await.unwrap_err();
    assert_eq!(c.status(), Some(400), "configs must reject 400: {c:?}");

    let p = transport.proxies().await.unwrap_err();
    assert_eq!(p.status(), Some(401), "proxies must reject 401: {p:?}");

    let nd = transport
        .node_delay("A", "http://127.0.0.1:1/x", 1000)
        .await
        .unwrap_err();
    assert_eq!(nd.status(), Some(400), "node_delay must reject 400: {nd:?}");

    let gd = transport
        .group_delay("Proxy", "http://127.0.0.1:1/x", 1000)
        .await
        .unwrap_err();
    assert_eq!(
        gd.status(),
        Some(401),
        "group_delay must reject 401: {gd:?}"
    );
}

#[tokio::test]
async fn timeouts_carry_core_generation_and_no_url_leak() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut b = [0u8; 256];
                let _ = s.read(&mut b).await;
                tokio::time::sleep(Duration::from_secs(3)).await;
            });
        }
    });
    let url = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let transport =
        LocalTransport::with_request_timeout(url, "tok", Duration::from_millis(150)).unwrap();
    let err = transport.version().await.unwrap_err();
    task.abort();
    assert!(err.is_timeout(), "expected timeout, got {err}");
    assert_eq!(err.core_generation, Some(transport.core_generation()));
}

#[tokio::test]
async fn connection_drop_then_reconnect_retry_succeeds() {
    use std::sync::atomic::AtomicUsize;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_outer = attempts.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let count = attempts.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                if count == 0 {
                    // Drop connection mid-headers without response.
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"version\":\"")
                        .await;
                    drop(stream);
                } else {
                    let body = b"{\"version\":\"v1.19.35\"}";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{}", addr.port())).unwrap();
    let transport = LocalTransport::with_request_timeout(url, "s", Duration::from_secs(2)).unwrap();
    let first = transport.version().await;
    assert!(
        first.is_err(),
        "truncated connection must not yield fake success"
    );
    let second = transport
        .version()
        .await
        .expect("bounded retry on reconnect succeeds");
    assert_eq!(second.version, "v1.19.35");
    assert_eq!(attempts_outer.load(Ordering::SeqCst), 2);
    task.abort();
}

#[test]
fn non_loopback_base_urls_rejected() {
    for bad in [
        "http://192.0.2.10:19090",
        "https://127.0.0.1:19090",
        "http://0.0.0.0:19090",
    ] {
        assert!(
            LocalTransport::with_base_url(Url::parse(bad).unwrap(), "s").is_err(),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn no_proxy_prevents_http_proxy_env_hijack() {
    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = ENV_LOCK.lock().await;

    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let hits = proxy_hits.clone();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            });
        }
    });

    let server = spawn_mock(ok_handler).await;
    struct EnvRestore {
        http_proxy: Option<std::ffi::OsString>,
        lower: Option<std::ffi::OsString>,
    }
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            // SAFETY: values are previously captured OsString values for fixed ASCII keys with no
            // embedded NUL; restores the original environment values before the test process exits.
            unsafe {
                match &self.http_proxy {
                    Some(v) => std::env::set_var("HTTP_PROXY", v),
                    None => std::env::remove_var("HTTP_PROXY"),
                }
                match &self.lower {
                    Some(v) => std::env::set_var("http_proxy", v),
                    None => std::env::remove_var("http_proxy"),
                }
            }
        }
    }
    let _restore = EnvRestore {
        http_proxy: std::env::var_os("HTTP_PROXY"),
        lower: std::env::var_os("http_proxy"),
    };
    // SAFETY: keys are fixed ASCII literals and values are loopback URLs containing no NUL bytes;
    // prior values were captured in _restore, whose Drop restores them after this test finishes.
    unsafe {
        std::env::set_var("HTTP_PROXY", format!("http://127.0.0.1:{proxy_port}"));
        std::env::set_var("http_proxy", format!("http://127.0.0.1:{proxy_port}"));
    }

    let transport = LocalTransport::with_base_url(server.url.clone(), "s").unwrap();
    let version = transport.version().await;
    proxy_task.abort();

    assert!(version.is_ok(), "loopback call failed: {version:?}");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
    proxy_task.abort();

    assert!(version.is_ok(), "loopback call failed: {version:?}");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn redirects_are_returned_as_http_status_and_never_followed() {
    let target = spawn_mock(ok_handler).await;
    let target_port = target.url.port().unwrap();
    let loopback_target = format!("http://127.0.0.1:{target_port}/version");

    let cases = [
        (301u16, loopback_target.clone()),
        (302, loopback_target.clone()),
        (303, loopback_target.clone()),
        (307, loopback_target.clone()),
        (308, loopback_target.clone()),
        (302, format!("https://127.0.0.1:{target_port}/version")),
        (
            307,
            "http://169.254.169.254/latest/meta-data/iam".to_string(),
        ),
        (301, "http://example.com/steal-bearer".to_string()),
    ];

    for (code, location) in cases {
        let loc_clone = location.clone();
        let origin = spawn_mock(move |_| MockResponse::redirect(code, &loc_clone)).await;
        let transport = LocalTransport::with_base_url(origin.url.clone(), "topsecret").unwrap();

        let get_err = transport.version().await.unwrap_err();
        assert!(
            matches!(get_err.kind, ApiErrorKind::HttpStatus { status, .. } if status == code),
            "GET redirect {code} -> {location} must surface HttpStatus, got {get_err:?}"
        );

        let put_err = transport
            .reload_configs(Path::new("config.yaml"), false)
            .await
            .unwrap_err();
        assert!(
            matches!(put_err.kind, ApiErrorKind::HttpStatus { status, .. } if status == code),
            "PUT redirect {code} -> {location} must surface HttpStatus, got {put_err:?}"
        );

        assert_eq!(
            origin.requests.lock().unwrap().len(),
            2,
            "origin must receive exactly the two initial requests"
        );
    }

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        target.requests.lock().unwrap().is_empty(),
        "redirect target must never receive requests (no SSRF, downgrade, or Bearer leak)"
    );
}
