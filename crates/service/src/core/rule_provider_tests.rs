use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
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
        "gpui-proxy-rule-provider-test-pipe",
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

fn rule_cmd(
    core_gen: Uuid,
    method: CoreMethod,
    path: &str,
    query: &str,
    body: Option<Value>,
) -> CoreRequestCommand {
    CoreRequestCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        core_generation: core_gen,
        method,
        path: path.to_string(),
        query: query.to_string(),
        body,
    }
}

type RecordedRequests = Arc<std::sync::Mutex<Vec<(String, String, Option<String>)>>>;

struct MockCore {
    requests: RecordedRequests,
    accepts: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockCore {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_http_request(stream: &mut TcpStream) -> (String, String, Option<String>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return (String::new(), String::new(), None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return (String::new(), String::new(), None);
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
    (method, target, auth)
}

async fn spawn_mock_core(secret_hex: &str) -> (u16, MockCore) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests: RecordedRequests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let accepts = Arc::new(AtomicUsize::new(0));
    let req_rec = Arc::clone(&requests);
    let acc_rec = Arc::clone(&accepts);
    let secret_for_server = secret_hex.to_string();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            acc_rec.fetch_add(1, Ordering::SeqCst);
            let reqs = Arc::clone(&req_rec);
            let secret = secret_for_server.clone();
            tokio::spawn(async move {
                let (method, target, auth) = read_http_request(&mut stream).await;
                if method.is_empty() {
                    return;
                }
                reqs.lock()
                    .unwrap()
                    .push((method.clone(), target.clone(), auth));
                let (status, content_type, body) = if method == "GET"
                    && target == "/providers/rules"
                {
                    let body = serde_json::json!({
                        "providers": {
                            "dom-rule": {
                                "name": "dom-rule", "type": "Rule", "behavior": "Domain",
                                "format": "Yaml", "vehicleType": "HTTP", "ruleCount": 17,
                                "updatedAt": "2026-12-27T08:00:00Z", "secretEcho": secret
                            }
                        }
                    })
                    .to_string();
                    (200, "application/json", body)
                } else if method == "PUT" && target == "/providers/rules/fail-rule" {
                    (
                        503,
                        "text/plain",
                        format!("provider update failed secret={secret} password=superSecretPw99"),
                    )
                } else {
                    (204, "application/json", String::new())
                };
                let head = format!(
                    "HTTP/1.1 {status} Status\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (
        port,
        MockCore {
            requests,
            accepts,
            task,
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_dispatch_forwards_rule_list_and_refresh_with_bearer_and_scrubs_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_hex = "cd".repeat(32);
    let (port, mock) = spawn_mock_core(&secret_hex).await;
    let core_gen = Uuid::new_v4();
    let handle = build_handle(tmp.path(), port, &secret_hex, core_gen);

    let list_req = rule_cmd(core_gen, CoreMethod::Get, "/providers/rules", "", None);
    assert_eq!(
        list_req.validate().unwrap().route,
        service_ipc::CoreRoute::RuleProviders
    );
    let list_res = handle.core_request(&list_req).await.unwrap();
    assert_eq!(list_res.status, 200);
    let body = list_res.body.unwrap();
    assert_eq!(body["providers"]["dom-rule"]["ruleCount"], Value::from(17));
    let rendered = body.to_string();
    assert!(
        !rendered.contains(&secret_hex),
        "service secret leaked: {rendered}"
    );
    assert!(rendered.contains("<redacted>"));

    let special_name = "规则 / + % set";
    let special_path = core_api::rest::rule_provider_path(special_name).unwrap();
    let put_req = rule_cmd(core_gen, CoreMethod::Put, &special_path, "", None);
    assert_eq!(
        put_req.validate().unwrap().route,
        service_ipc::CoreRoute::UpdateRuleProvider {
            name: special_name.to_string()
        }
    );
    let put_res = handle.core_request(&put_req).await.unwrap();
    assert_eq!(put_res.status, 204);
    assert!(put_res.body.is_none());

    let fail_path = core_api::rest::rule_provider_path("fail-rule").unwrap();
    let fail_res = handle
        .core_request(&rule_cmd(core_gen, CoreMethod::Put, &fail_path, "", None))
        .await
        .unwrap();
    assert_eq!(fail_res.status, 503);
    let fail_text = fail_res.body.unwrap().to_string();
    assert!(
        !fail_text.contains(&secret_hex),
        "secret leaked in error: {fail_text}"
    );
    assert!(
        !fail_text.contains("superSecretPw99"),
        "password leaked: {fail_text}"
    );

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let done = {
                let reqs = mock.requests.lock().unwrap();
                reqs.len() >= 3
            };
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let reqs = mock.requests.lock().unwrap();
    assert_eq!(reqs[0].0, "GET");
    assert_eq!(reqs[0].1, "/providers/rules");
    assert_eq!(reqs[1].0, "PUT");
    assert_eq!(reqs[1].1, special_path);
    assert!(!reqs[1].1.contains('?'));
    assert_eq!(reqs[2].0, "PUT");
    assert_eq!(reqs[2].1, "/providers/rules/fail-rule");
    for (_, _, auth) in reqs.iter() {
        assert_eq!(
            auth.as_deref(),
            Some(format!("Bearer {secret_hex}").as_str())
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_dispatch_denies_rule_method_traversal_and_healthcheck_routes_before_http() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_hex = "ab".repeat(32);
    let (port, mock) = spawn_mock_core(&secret_hex).await;
    let core_gen = Uuid::new_v4();
    let handle = build_handle(tmp.path(), port, &secret_hex, core_gen);

    let denied_cases: Vec<(CoreMethod, &str, &str, Option<Value>, ServiceErrorCode)> = vec![
        (
            CoreMethod::Put,
            "/providers/rules",
            "",
            None,
            ServiceErrorCode::MethodDenied,
        ),
        (
            CoreMethod::Post,
            "/providers/rules",
            "",
            None,
            ServiceErrorCode::MethodDenied,
        ),
        (
            CoreMethod::Get,
            "/providers/rules/r1",
            "",
            None,
            ServiceErrorCode::MethodDenied,
        ),
        (
            CoreMethod::Delete,
            "/providers/rules/r1",
            "",
            None,
            ServiceErrorCode::MethodDenied,
        ),
        (
            CoreMethod::Get,
            "/providers/rules/r1/healthcheck",
            "",
            None,
            ServiceErrorCode::RouteDenied,
        ),
        (
            CoreMethod::Put,
            "/providers/rules/r1/healthcheck",
            "",
            None,
            ServiceErrorCode::RouteDenied,
        ),
        (
            CoreMethod::Get,
            "/providers/rules",
            "?q=1",
            None,
            ServiceErrorCode::InvalidQuery,
        ),
        (
            CoreMethod::Put,
            "/providers/rules/r1",
            "",
            Some(serde_json::json!({"x": 1})),
            ServiceErrorCode::InvalidBody,
        ),
        (
            CoreMethod::Put,
            "/providers/rules/%2e%2e",
            "",
            None,
            ServiceErrorCode::InvalidPath,
        ),
        (
            CoreMethod::Put,
            "/providers/rules/..%2f..",
            "",
            None,
            ServiceErrorCode::InvalidPath,
        ),
        (
            CoreMethod::Get,
            "//providers/rules",
            "",
            None,
            ServiceErrorCode::InvalidPath,
        ),
    ];

    for (method, path, query, body, expected) in denied_cases {
        let err = handle
            .core_request(&rule_cmd(core_gen, method, path, query, body))
            .await
            .unwrap_err();
        assert_eq!(err.code, expected, "{method:?} {path}: {err}");
    }

    let gen_err = handle
        .core_request(&rule_cmd(
            Uuid::new_v4(),
            CoreMethod::Get,
            "/providers/rules",
            "",
            None,
        ))
        .await
        .unwrap_err();
    assert_eq!(gen_err.code, ServiceErrorCode::CoreGenerationMismatch);

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        0,
        "denied rule routes must never open TCP connections to mihomo"
    );
    assert!(mock.requests.lock().unwrap().is_empty());
}
