// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use core_api::{ApiErrorKind, LocalTransport, Transport};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;

const FAKE_SECRET: &str = "fake-controller-secret-0123456789abcdef";

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    target: String,
    auth: Option<String>,
    body: Vec<u8>,
}

struct MockResponse {
    status: u16,
    body: Vec<u8>,
}

impl MockResponse {
    fn json(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            body: body.into(),
        }
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            body: Vec::new(),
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
    handler: Arc<dyn Fn(&Recorded) -> MockResponse + Send + Sync>,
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
        if buf.len() > 128 * 1024 {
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
    let head = format!(
        "HTTP/1.1 {} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        response.body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&response.body).await;
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn typed_connections_providers_rules_and_trait_dispatch() {
    let server = spawn_mock(|rec| {
        let path = rec.target.split('?').next().unwrap_or("");
        match (rec.method.as_str(), path) {
            ("GET", "/connections") => MockResponse::json(
                200,
                r#"{
                    "downloadTotal": 1200,
                    "uploadTotal": 34,
                    "memory": 4096,
                    "connections": [{
                        "id": "conn-1",
                        "metadata": {
                            "network": "tcp", "type": "HTTP",
                            "sourceIP": "127.0.0.1", "destinationIP": "127.0.0.1",
                            "sourcePort": 59123, "destinationPort": "443",
                            "host": "example.invalid", "process": "browser.exe",
                            "processPath": "C:\\browser.exe"
                        },
                        "upload": 10, "download": 20, "start": "2026-12-24T00:00:00Z",
                        "chains": ["Node A", "Group"], "providerChains": ["", "prov"],
                        "rule": "DomainSuffix", "rulePayload": "example.invalid"
                    }]
                }"#,
            ),
            ("DELETE", "/connections") => MockResponse::empty(204),
            ("DELETE", p) if p.starts_with("/connections/") => MockResponse::empty(204),
            ("GET", "/providers/proxies") => MockResponse::json(
                200,
                r#"{"providers":{
                    "prov one/slash+": {
                        "name":"prov one/slash+", "type":"Proxy", "vehicleType":"HTTP",
                        "updatedAt":"2026-12-24T00:00:00Z",
                        "testUrl":"https://example.invalid/test?token=fake-subscription-token",
                        "expectedStatus":"*",
                        "proxies":[{"name":"Node A","type":"Shadowsocks","password":"fake-node-password-extra","history":[{"delay":123}]}]
                    }
                }}"#,
            ),
            ("PUT", p) if p.starts_with("/providers/proxies/") && !p.ends_with("healthcheck") => {
                MockResponse::empty(204)
            }
            ("GET", p) if p.starts_with("/providers/proxies/") && p.ends_with("/healthcheck") => {
                MockResponse::empty(204)
            }
            ("GET", "/rules") => MockResponse::json(
                200,
                r#"{"rules":[
                    {"index":0,"type":"DomainSuffix","payload":"example.invalid","proxy":"DIRECT","size":-1,"extra":{"disabled":false,"hitCount":7,"missCount":2,"hitAt":"2026-12-24T00:00:00Z","missAt":"2026-12-23T00:00:00Z"}},
                    {"index":1,"type":"Match","payload":"","proxy":"Group","size":0}
                ]}"#,
            ),
            _ => MockResponse::json(404, r#"{"message":"not found"}"#),
        }
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET)
        .unwrap()
        .with_core_generation(uuid::Uuid::new_v4());

    let snapshot = transport.connections().await.unwrap();
    assert_eq!(snapshot.download_total, 1200);
    assert_eq!(snapshot.upload_total, 34);
    assert_eq!(snapshot.connections.len(), 1);
    let conn = &snapshot.connections[0];
    assert_eq!(conn.id, "conn-1");
    assert_eq!(conn.metadata.source_port.as_deref(), Some("59123"));
    assert_eq!(conn.metadata.destination_port.as_deref(), Some("443"));
    assert_eq!(conn.chains, vec!["Node A", "Group"]);
    assert_eq!(conn.provider_chains, vec!["", "prov"]);
    assert_eq!(conn.rule_payload, "example.invalid");
    assert!(snapshot.extra.get("memory").is_some());

    let alias_snapshot = transport.connections_snapshot().await.unwrap();
    assert_eq!(alias_snapshot.connections.len(), 1);

    transport.close_connection("id /+中文🚀%").await.unwrap();
    assert!(transport.close_connection("..").await.is_err());
    transport.close_all_connections().await.unwrap();

    let providers = transport.proxy_providers().await.unwrap();
    assert_eq!(providers.providers.len(), 1);
    let provider = &providers.providers["prov one/slash+"];
    assert_eq!(provider.vehicle_type, "HTTP");
    assert_eq!(provider.proxies.len(), 1);
    assert_eq!(provider.proxies[0].effective_delay_ms(5000), Some(123));
    let provider_debug = format!("{provider:?}");
    assert!(!provider_debug.contains("fake-node-password-extra"));
    assert!(!provider_debug.contains("fake-subscription-token"));

    let special_provider = "prov / + % 香港 🚀";
    transport
        .update_proxy_provider(special_provider)
        .await
        .unwrap();
    transport
        .proxy_provider_healthcheck(special_provider)
        .await
        .unwrap();
    assert!(transport.update_proxy_provider(".").await.is_err());

    let rules: core_api::RulesResponse = Transport::rules(&transport).await.unwrap();
    assert_eq!(rules.rules.len(), 2);
    assert_eq!(rules.rules[0].index, Some(0));
    assert_eq!(rules.rules[0].size, Some(-1));
    assert_eq!(rules.rules[1].proxy, "Group");
    let stats = rules.rules[0].stats().unwrap();
    assert_eq!(stats.hit_count, 7);
    assert_eq!(stats.miss_count, 2);

    let _: core_api::ConnectionsResponse = Transport::connections(&transport).await.unwrap();
    Transport::close_all_connections(&transport).await.unwrap();
    Transport::proxy_providers(&transport).await.unwrap();
    Transport::update_proxy_provider(&transport, "prov")
        .await
        .unwrap();
    Transport::proxy_provider_healthcheck(&transport, "prov")
        .await
        .unwrap();

    {
        let reqs = server.requests.lock().unwrap();
        assert!(
            reqs.iter()
                .all(|r| r.auth.as_deref() == Some(&format!("Bearer {FAKE_SECRET}")))
        );
        let close_one = reqs
            .iter()
            .find(|r| r.method == "DELETE" && r.target.starts_with("/connections/"))
            .unwrap();
        assert!(!close_one.target.contains(' '));
        let raw_id = close_one.target.strip_prefix("/connections/").unwrap();
        assert_eq!(
            percent_decode_str(raw_id).decode_utf8().unwrap(),
            "id /+中文🚀%"
        );

        let special_update = reqs
            .iter()
            .find(|r| {
                r.method == "PUT"
                    && r.target.starts_with("/providers/proxies/")
                    && !r.target.ends_with("healthcheck")
                    && r.target != "/providers/proxies/prov"
            })
            .unwrap();
        assert_eq!(special_update.body.len(), 0);
        let raw_name = special_update
            .target
            .strip_prefix("/providers/proxies/")
            .unwrap();
        assert_eq!(
            percent_decode_str(raw_name).decode_utf8().unwrap(),
            special_provider
        );
    }

    let null_server = spawn_mock(|_| {
        MockResponse::json(
            200,
            r#"{"downloadTotal":0,"uploadTotal":0,"connections":null}"#,
        )
    })
    .await;
    let null_transport = LocalTransport::with_base_url(null_server.url.clone(), "s").unwrap();
    assert!(
        null_transport
            .connections()
            .await
            .unwrap()
            .connections
            .is_empty()
    );
}

#[tokio::test]
async fn non_2xx_and_decode_errors_are_bounded_and_redacted_in_display_and_debug() {
    let node_password = "fake-node-password-never-leak";
    let server = spawn_mock(move |rec| {
        if rec.target == "/connections" && rec.method == "GET" {
            MockResponse::json(
                200,
                format!("{{\"connections\":[{{\"id\":\"x\",\"upload\":\"{node_password}\"}}]}}"),
            )
        } else if rec.target == "/providers/proxies" {
            MockResponse::json(
                502,
                format!(
                    "{{\"message\":\"upstream rejected secret={FAKE_SECRET} password={node_password} url=https://user:pw@example.invalid/private/path?token=querytok {}\"}}",
                    "x".repeat(5000)
                ),
            )
        } else {
            MockResponse::json(401, r#"{"message":"unauthorized","downloadTotal":1}"#)
        }
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();

    let decode_err = transport.connections().await.unwrap_err();
    assert!(matches!(
        decode_err.kind,
        ApiErrorKind::InvalidResponse { .. }
    ));
    for rendered in [decode_err.to_string(), format!("{decode_err:?}")] {
        assert!(!rendered.contains(node_password));
        assert!(!rendered.contains(FAKE_SECRET));
    }

    let http_err = transport.proxy_providers().await.unwrap_err();
    assert_eq!(http_err.status(), Some(502));
    assert_eq!(http_err.core_generation, Some(transport.core_generation()));
    for rendered in [http_err.to_string(), format!("{http_err:?}")] {
        assert!(rendered.chars().count() < 360);
        for leaked in [
            FAKE_SECRET,
            node_password,
            "user:pw",
            "/private/path",
            "querytok",
        ] {
            assert!(!rendered.contains(leaked), "{leaked} leaked in {rendered}");
        }
    }

    let other_server = spawn_mock(|_| {
        MockResponse::json(
            401,
            r#"{"message":"bad auth","connections":{"connections":[]},"providers":{"providers":{}}}"#,
        )
    })
    .await;
    let other = LocalTransport::with_base_url(other_server.url.clone(), FAKE_SECRET).unwrap();
    assert_eq!(
        other.close_all_connections().await.unwrap_err().status(),
        Some(401)
    );
    assert_eq!(
        other.close_connection("abc").await.unwrap_err().status(),
        Some(401)
    );
}

#[tokio::test]
async fn responses_over_5_mib_are_rejected() {
    let big = "a".repeat(5 * 1024 * 1024 + 64);
    let server =
        spawn_mock(move |_| MockResponse::json(200, format!("{{\"rules\":[],\"pad\":\"{big}\"}}")))
            .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let err = transport.rules().await.unwrap_err();
    assert!(matches!(
        err.kind,
        ApiErrorKind::ResponseTooLarge { limit } if limit == 5 * 1024 * 1024
    ));
}

#[tokio::test]
async fn rest_errors_redact_complete_quoted_secrets_with_whitespace() {
    let server = spawn_mock(|rec| {
        if rec.target == "/providers/proxies" {
            let message =
                "prefix password=\"restsecretalpha restsecretbeta\" token='singlealpha singlebeta' suffix"
                    .to_string();
            MockResponse::json(502, serde_json::json!({ "message": message }).to_string())
        } else {
            MockResponse::json(
                500,
                format!(
                    "failure Authorization: \"Bearer plainbearerone plainbearertwo\" password=\"linealpha\nlinebeta\" {FAKE_SECRET}"
                ),
            )
        }
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();

    let provider_err = transport.proxy_providers().await.unwrap_err();
    assert_eq!(provider_err.status(), Some(502));
    for rendered in [provider_err.to_string(), format!("{provider_err:?}")] {
        for leaked in [
            "restsecretalpha restsecretbeta",
            "restsecretalpha",
            "restsecretbeta",
            "singlealpha singlebeta",
            "singlealpha",
            "singlebeta",
            FAKE_SECRET,
        ] {
            assert!(!rendered.contains(leaked), "{leaked} leaked in {rendered}");
        }
        assert!(rendered.contains("suffix"));
    }

    let rules_err = transport.rules().await.unwrap_err();
    assert_eq!(rules_err.status(), Some(500));
    for rendered in [rules_err.to_string(), format!("{rules_err:?}")] {
        for leaked in [
            "plainbearerone plainbearertwo",
            "plainbearerone",
            "plainbearertwo",
            "linealpha",
            "linebeta",
            FAKE_SECRET,
        ] {
            assert!(!rendered.contains(leaked), "{leaked} leaked in {rendered}");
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
async fn rest_errors_redact_all_share_link_schemes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let fixtures = share_link_fixtures();
    let server_fixtures = fixtures.clone();
    let counter = Arc::new(AtomicUsize::new(0));
    let server_counter = Arc::clone(&counter);
    let server = spawn_mock(move |_| {
        let i = server_counter.fetch_add(1, Ordering::SeqCst);
        let message = if i < server_fixtures.len() {
            format!(
                "request failed for {} [local={FAKE_SECRET}]",
                server_fixtures[i].0
            )
        } else {
            let all = server_fixtures
                .iter()
                .map(|(link, _)| *link)
                .collect::<Vec<_>>()
                .join(" ");
            format!("many links {all} {FAKE_SECRET}")
        };
        MockResponse::json(502, serde_json::json!({ "message": message }).to_string())
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();

    for (index, (link, forbidden)) in fixtures.iter().enumerate() {
        let err = transport.proxy_providers().await.unwrap_err();
        assert_eq!(err.status(), Some(502));
        for rendered in [err.to_string(), format!("{err:?}")] {
            assert!(rendered.chars().count() < 360);
            assert!(!rendered.contains(link), "{link} leaked in {rendered}");
            for secret in *forbidden {
                assert!(!rendered.contains(secret), "{secret} leaked in {rendered}");
            }
            assert!(!rendered.contains(FAKE_SECRET));
        }
        assert_eq!(counter.load(Ordering::SeqCst), index + 1);
    }

    let combined_err = transport.proxy_providers().await.unwrap_err();
    assert_eq!(combined_err.status(), Some(502));
    for rendered in [combined_err.to_string(), format!("{combined_err:?}")] {
        assert!(rendered.chars().count() < 360);
        assert!(!rendered.contains(FAKE_SECRET));
        for (_, forbidden) in &fixtures {
            for secret in *forbidden {
                assert!(!rendered.contains(secret), "{secret} leaked in {rendered}");
            }
        }
    }
}

#[tokio::test]
async fn rest_errors_redact_complete_links_containing_known_secret() {
    let server = spawn_mock(|_| {
        let link = format!(
            "trojan://node-prefix-{FAKE_SECRET}-nodepasswordtail@example.com:443?peer=example.com"
        );
        MockResponse::json(
            502,
            serde_json::json!({ "message": format!("dial failed via {link} permanent failure") })
                .to_string(),
        )
    })
    .await;
    let transport = LocalTransport::with_base_url(server.url.clone(), FAKE_SECRET).unwrap();
    let err = transport.proxy_providers().await.unwrap_err();
    assert_eq!(err.status(), Some(502));
    for rendered in [err.to_string(), format!("{err:?}")] {
        for leaked in [
            FAKE_SECRET,
            "nodepasswordtail",
            "nodepassword",
            "node-prefix-",
            "<redacted>-",
        ] {
            assert!(!rendered.contains(leaked), "{leaked} leaked in {rendered}");
        }
        assert!(rendered.contains("trojan://example.com:443/<redacted>"));
        assert!(rendered.contains("permanent failure"));
    }
}
