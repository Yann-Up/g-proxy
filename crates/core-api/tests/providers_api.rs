#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use core_api::{ApiErrorKind, LocalTransport, Transport};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;

const FAKE_SECRET: &str = "provider-test-secret-0123456789abcdef";

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    target: String,
    auth: Option<String>,
}

type MockHandler = dyn Fn(&str, &str) -> (u16, String) + Send + Sync;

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
    F: Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let requests = Arc::clone(&recorded);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                serve_conn(stream, requests, handler).await;
            });
        }
    });
    MockServer {
        url: Url::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
        requests,
        task,
    }
}

async fn serve_conn(
    mut stream: TcpStream,
    requests: Arc<Mutex<Vec<Recorded>>>,
    handler: Arc<MockHandler>,
) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 * 1024 {
            return;
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split_whitespace();
    let method = request_line.next().unwrap_or_default().to_string();
    let target = request_line.next().unwrap_or_default().to_string();
    let headers: HashMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let Ok(n) = stream.read(&mut chunk).await else {
            break;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let (status, body) = handler(&method, &target);
    requests.lock().unwrap().push(Recorded {
        method,
        target,
        auth: headers.get("authorization").cloned(),
    });
    let head = format!(
        "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn provider_fixture_json() -> String {
    serde_json::json!({
        "providers": {
            "http / + % 香港": {
                "name": "http / + % 香港",
                "type": "Proxy",
                "vehicleType": "HTTP",
                "updatedAt": "2026-12-27T08:00:00Z",
                "testUrl": "https://probe.example.com/check?token=testUrlSecret99",
                "subscriptionInfo": {
                    "Upload": 1024, "Download": 2048, "Total": 10737418240i64, "Expire": 1893456000
                },
                "proxies": [{
                    "name": "node-a", "type": "ss",
                    "password": "node-password-secret-abc",
                    "token": "node-extra-token-secret"
                }],
                "subscriptionUrl": "https://sub.example.com/credPathSecret?token=subUrlSecret77"
            },
            "inline-local": {
                "name": "inline-local",
                "type": "Proxy",
                "vehicleType": "Inline",
                "updatedAt": "0001-01-01T00:00:00Z",
                "proxies": []
            },
            "partial": {
                "name": "partial",
                "type": "Proxy",
                "vehicleType": "HTTP",
                "subscriptionInfo": { "upload": 5 },
                "proxies": []
            }
        }
    })
    .to_string()
}

fn rule_fixture_json() -> String {
    serde_json::json!({
        "providers": {
            "rule / + % 集合": {
                "name": "rule / + % 集合",
                "type": "Rule",
                "behavior": "Domain",
                "format": "Yaml",
                "vehicleType": "HTTP",
                "ruleCount": 4321,
                "updatedAt": "2026-12-27T07:30:00+00:00",
                "payload": ["token=inlineRulePayloadSecret", "https://u:p@example.com/x"]
            },
            "ip-inline": {
                "name": "ip-inline",
                "type": "Rule",
                "behavior": "IPCIDR",
                "format": "Inline",
                "vehicleType": "Inline",
                "ruleCount": 12,
                "updatedAt": "2026-12-27T07:00:00Z"
            }
        }
    })
    .to_string()
}

#[tokio::test]
async fn provider_endpoints_parse_usage_and_bounds_and_preserve_auth_and_encoding() {
    let server = spawn_mock(|method, target| match (method, target) {
        ("GET", "/providers/proxies") => (200, provider_fixture_json()),
        ("GET", "/providers/rules") => (200, rule_fixture_json()),
        ("PUT", p) if p.starts_with("/providers/proxies/") && !p.ends_with("/healthcheck") => {
            (204, String::new())
        }
        ("GET", p) if p.starts_with("/providers/proxies/") && p.ends_with("/healthcheck") => {
            (204, String::new())
        }
        ("PUT", p) if p.starts_with("/providers/rules/") => (204, String::new()),
        _ => (404, r#"{"message":"not found"}"#.to_string()),
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let generation = transport.core_generation();

    let proxies = Transport::proxy_providers(&transport).await.unwrap();
    assert_eq!(proxies.providers.len(), 3);
    let http = &proxies.providers["http / + % 香港"];
    let usage = http.subscription_info.unwrap();
    assert_eq!(usage.upload, Some(1024));
    assert_eq!(usage.download, Some(2048));
    assert_eq!(usage.total, Some(10737418240));
    assert_eq!(usage.expire, Some(1893456000));
    assert_eq!(http.proxies.len(), 1);
    assert!(
        proxies.providers["inline-local"]
            .subscription_info
            .is_none()
    );
    let partial = proxies.providers["partial"].subscription_info.unwrap();
    assert_eq!(partial.upload, Some(5));
    assert_eq!(partial.download, None);
    assert_eq!(partial.total, None);
    assert_eq!(partial.expire, None);

    let proxy_debug = format!("{proxies:?}");
    for forbidden in [
        "node-password-secret-abc",
        "node-extra-token-secret",
        "testUrlSecret99",
        "subUrlSecret77",
        "credPathSecret",
    ] {
        assert!(
            !proxy_debug.contains(forbidden),
            "leaked {forbidden}: {proxy_debug}"
        );
    }

    let rules = Transport::rule_providers(&transport).await.unwrap();
    assert_eq!(rules.providers.len(), 2);
    let rule = &rules.providers["rule / + % 集合"];
    assert_eq!(rule.behavior, "Domain");
    assert_eq!(rule.format, "Yaml");
    assert_eq!(rule.vehicle_type, "HTTP");
    assert_eq!(rule.rule_count, 4321);
    assert_eq!(rules.providers["ip-inline"].rule_count, 12);
    let rule_debug = format!("{rules:?}");
    assert!(
        !rule_debug.contains("inlineRulePayloadSecret"),
        "payload leaked: {rule_debug}"
    );
    assert!(
        !rule_debug.contains("https://"),
        "extra leaked: {rule_debug}"
    );

    let special_proxy = "http / + % 香港";
    Transport::update_proxy_provider(&transport, special_proxy)
        .await
        .unwrap();
    Transport::proxy_provider_healthcheck(&transport, special_proxy)
        .await
        .unwrap();
    let special_rule = "rule / + % 集合";
    Transport::update_rule_provider(&transport, special_rule)
        .await
        .unwrap();

    let bad_name_err = Transport::update_rule_provider(&transport, "..")
        .await
        .unwrap_err();
    assert_eq!(bad_name_err.kind, ApiErrorKind::InvalidPathEncoding);

    let recorded = server.requests.lock().unwrap();
    for rec in recorded.iter() {
        assert_eq!(
            rec.auth.as_deref(),
            Some(format!("Bearer {FAKE_SECRET}").as_str())
        );
        assert!(
            !rec.target.contains('?'),
            "unexpected query: {}",
            rec.target
        );
    }
    let decode_after = |prefix: &str, rec: &Recorded| {
        percent_decode_str(rec.target.strip_prefix(prefix).unwrap())
            .decode_utf8()
            .unwrap()
            .into_owned()
    };
    assert!(recorded.iter().any(|r| {
        r.method == "PUT"
            && r.target.starts_with("/providers/proxies/")
            && !r.target.ends_with("/healthcheck")
            && decode_after("/providers/proxies/", r) == special_proxy
    }));
    assert!(recorded.iter().any(|r| {
        r.method == "GET"
            && r.target.ends_with("/healthcheck")
            && decode_after("/providers/proxies/", r) == format!("{special_proxy}/healthcheck")
    }));
    assert!(recorded.iter().any(|r| {
        r.method == "PUT"
            && r.target.starts_with("/providers/rules/")
            && decode_after("/providers/rules/", r) == special_rule
    }));
    drop(recorded);
    assert_eq!(generation, transport.core_generation());
}

#[tokio::test]
async fn rule_provider_errors_and_count_limits_are_bounded_and_redacted() {
    let server = spawn_mock(|method, target| {
        if method == "PUT" && target.starts_with("/providers/rules/") {
            return (
                503,
                r#"{"message":"fetch https://sub.example.com/credPathSecret?token=querySecret99 failed password=hunter2Secret"}"#
                    .to_string(),
            );
        }
        if method == "GET" && target == "/providers/rules" {
            let mut map = serde_json::Map::new();
            for i in 0..4097 {
                map.insert(
                    format!("r{i}"),
                    serde_json::json!({"name": format!("r{i}"), "ruleCount": 0}),
                );
            }
            return (
                200,
                serde_json::json!({ "providers": map }).to_string(),
            );
        }
        (404, String::new())
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let err = Transport::update_rule_provider(&transport, "bad")
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(503));
    assert_eq!(err.core_generation, Some(transport.core_generation()));
    for rendered in [err.to_string(), format!("{err:?}")] {
        for secret in [
            FAKE_SECRET,
            "querySecret99",
            "credPathSecret",
            "hunter2Secret",
            "token=",
        ] {
            assert!(!rendered.contains(secret), "{secret} leaked in {rendered}");
        }
    }

    let limit_err = transport.rule_providers().await.unwrap_err();
    assert!(matches!(
        limit_err.kind,
        ApiErrorKind::InvalidResponse { ref detail } if detail.contains("4096")
    ));
}
