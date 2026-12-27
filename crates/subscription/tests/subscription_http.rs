// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use core_manager::AppPaths;
use flate2::Compression;
use flate2::write::GzEncoder;
use subscription::{
    DownloadError, DownloadOptions, ParseError, ProfileKind, ProfileService, ProfileStore,
    RemoteFetchRequest, SourceFormat, SubscriptionDownloader, SubscriptionError, UserInfo,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const SAMPLE_YAML: &str = "proxies:\n  - name: NodeA\n    type: ss\n    server: node-a.example.com\n    port: 8388\n    cipher: aes-256-gcm\n    password: supersecret-node-password\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [NodeA]\nrules:\n  - MATCH,Proxy\n";

const SAMPLE_YAML_2: &str = "proxies:\n  - name: NodeB\n    type: trojan\n    server: node-b.example.com\n    port: 443\n    password: second-password\nrules:\n  - MATCH,NodeB\n";

struct MockResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay_before_response: Duration,
    stall_before_body: Duration,
    trickle: Option<(usize, Duration)>,
    omit_content_length: bool,
}

impl MockResponse {
    fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
            delay_before_response: Duration::ZERO,
            stall_before_body: Duration::ZERO,
            trickle: None,
            omit_content_length: false,
        }
    }

    fn header(mut self, key: &str, value: impl Into<String>) -> Self {
        self.headers.push((key.to_string(), value.into()));
        self
    }

    fn delay(mut self, d: Duration) -> Self {
        self.delay_before_response = d;
        self
    }

    fn stall_body(mut self, d: Duration) -> Self {
        self.stall_before_body = d;
        self
    }

    fn trickle(mut self, chunk_size: usize, interval: Duration) -> Self {
        self.trickle = Some((chunk_size, interval));
        self
    }

    fn omit_content_length(mut self) -> Self {
        self.omit_content_length = true;
        self
    }
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    target: String,
    headers: HashMap<String, String>,
}

struct MockServer {
    base_url: String,
    port: u16,
    records: Arc<Mutex<Vec<RecordedRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_server<F>(handler: F) -> MockServer
where
    F: Fn(&str) -> MockResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let records: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let records_for_task = records.clone();

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let records = records_for_task.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 65536 {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let mut lines = text.split("\r\n");
                let request_line = lines.next().unwrap_or("");
                let target = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                records.lock().unwrap().push(RecordedRequest {
                    target: target.clone(),
                    headers,
                });

                let resp = handler(&target);
                if !resp.delay_before_response.is_zero() {
                    tokio::time::sleep(resp.delay_before_response).await;
                }
                let reason = match resp.status {
                    200 => "OK",
                    301 => "Moved Permanently",
                    302 => "Found",
                    304 => "Not Modified",
                    307 => "Temporary Redirect",
                    403 => "Forbidden",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    502 => "Bad Gateway",
                    _ => "Status",
                };
                let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, reason);
                let has_cl = resp
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
                for (k, v) in &resp.headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                if !has_cl && !resp.omit_content_length {
                    head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
                }
                head.push_str("Connection: close\r\n\r\n");

                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                if !resp.stall_before_body.is_zero() {
                    tokio::time::sleep(resp.stall_before_body).await;
                    return;
                }
                if let Some((chunk_size, interval)) = resp.trickle {
                    for chunk in resp.body.chunks(chunk_size.max(1)) {
                        if stream.write_all(chunk).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        tokio::time::sleep(interval).await;
                    }
                    return;
                }
                let _ = stream.write_all(&resp.body).await;
                let _ = stream.flush().await;
            });
        }
    });

    MockServer {
        base_url: format!("http://127.0.0.1:{}", addr.port()),
        port: addr.port(),
        records,
        task,
    }
}

fn revision_file_count(root: &Path, profile_id: &str) -> usize {
    let dir = root.join("profiles").join(profile_id).join("revisions");
    match fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "yaml"))
            .count(),
        Err(_) => 0,
    }
}

fn assert_no_temp_files(root: &Path) {
    fn walk(dir: &Path) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path);
                } else if path.extension().is_some_and(|ext| ext == "tmp") {
                    panic!("temporary file left behind: {path:?}");
                }
            }
        }
    }
    walk(root);
}

fn local_opts() -> DownloadOptions {
    DownloadOptions {
        allow_private_addresses: true,
        ..DownloadOptions::default()
    }
}

async fn compress_for_test(encoding: &str, data: &[u8]) -> Vec<u8> {
    use async_compression::tokio::write::{BrotliEncoder, GzipEncoder, ZstdEncoder};

    match encoding {
        "gzip" => {
            let mut enc = GzipEncoder::new(Vec::new());
            enc.write_all(data).await.unwrap();
            enc.shutdown().await.unwrap();
            enc.into_inner()
        }
        "br" => {
            let mut enc = BrotliEncoder::new(Vec::new());
            enc.write_all(data).await.unwrap();
            enc.shutdown().await.unwrap();
            enc.into_inner()
        }
        "zstd" => {
            let mut enc = ZstdEncoder::new(Vec::new());
            enc.write_all(data).await.unwrap();
            enc.shutdown().await.unwrap();
            enc.into_inner()
        }
        _ => unreachable!("unsupported test encoding {encoding}"),
    }
}

fn default_service(root: &Path) -> ProfileService {
    let downloader = SubscriptionDownloader::new(local_opts()).unwrap();
    ProfileService::new(ProfileStore::new(root), downloader)
}

#[tokio::test]
async fn downloads_with_mihomo_ua_persists_metadata_and_defers_active_until_commit() {
    let userinfo = "upload=1048576; download=20971520; total=0; expire=0";
    let title_b64 = base64::engine::general_purpose::STANDARD.encode("测试订阅标题".as_bytes());
    let server = start_server(move |_| {
        MockResponse::new(200, SAMPLE_YAML.as_bytes())
            .header("Subscription-UserInfo", userinfo)
            .header("Profile-Update-Interval", "12")
            .header("Profile-Title", format!("base64:{title_b64}"))
            .header(
                "Content-Disposition",
                "attachment; filename*=UTF-8''fallback.yaml",
            )
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let service = default_service(dir.path());
    let secret_token = "SECRET_TOKEN_SHOULD_NEVER_BE_PERSISTED_98765";
    let url = format!("{}/sub?token={secret_token}", server.base_url);

    let outcome = service
        .refresh_remote(
            &RemoteFetchRequest {
                profile_id: None,
                name_hint: "example.com",
                url: &url,
            },
            None,
        )
        .await
        .unwrap();

    assert_eq!(outcome.format, SourceFormat::MihomoYaml);
    assert_eq!(outcome.imported_count, 1);
    assert_eq!(outcome.skipped_count(), 0);
    assert_eq!(outcome.active_revision, None);
    assert_eq!(outcome.metadata.title.as_deref(), Some("测试订阅标题"));
    assert_eq!(
        outcome.metadata.userinfo.unwrap(),
        UserInfo {
            upload: 1048576,
            download: 20971520,
            total: 0,
            expire: 0
        }
    );

    {
        let records = server.records.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].headers.get("user-agent").map(String::as_str),
            Some("mihomo")
        );
    }

    let profile = service
        .store()
        .find_profile(&outcome.profile_id)
        .unwrap()
        .unwrap();
    assert_eq!(profile.name, "测试订阅标题");
    assert_eq!(profile.active_revision, None);
    assert_eq!(profile.interval_hours, Some(12));
    assert_eq!(profile.userinfo.unwrap().total, 0);
    assert!(profile.userinfo.unwrap().is_total_unknown());
    assert_eq!(profile.userinfo.unwrap().expire_unix_timestamp(), None);
    assert_eq!(profile.url.as_deref(), Some(url.as_str()));

    let on_disk = fs::read_to_string(dir.path().join("profiles.json")).unwrap();
    let on_disk_json: serde_json::Value = serde_json::from_str(&on_disk).unwrap();
    assert_eq!(
        on_disk_json["profiles"][0]["url"].as_str(),
        Some(url.as_str()),
        "remote URL must persist in private profiles.json for durable refresh"
    );
    let profile_debug = format!("{profile:?}");
    let outcome_debug = format!("{outcome:?}");
    assert!(!profile_debug.contains(secret_token) && !profile_debug.contains(&url));
    assert!(!outcome_debug.contains(secret_token) && !outcome_debug.contains(&url));

    assert_eq!(revision_file_count(dir.path(), &outcome.profile_id), 1);
    let revision_text = fs::read_to_string(&outcome.revision_path).unwrap();
    assert!(revision_text.contains("NodeA"));
    assert!(!revision_text.contains(secret_token));

    service
        .commit_active_revision(&outcome.profile_id, &outcome.source_revision, true)
        .unwrap();
    let (active_id, active_yaml) = service
        .store()
        .active_source_yaml(&outcome.profile_id)
        .unwrap()
        .unwrap();
    assert_eq!(active_id, outcome.source_revision);
    assert_eq!(active_yaml, revision_text);
    assert_eq!(
        service
            .store()
            .load_profiles()
            .unwrap()
            .active_profile_id
            .as_deref(),
        Some(outcome.profile_id.as_str())
    );
    assert_no_temp_files(dir.path());
}

#[tokio::test]
async fn provider_only_yaml_over_http() {
    let provider_yaml = "proxy-providers:\n  sub:\n    type: http\n    url: https://provider.example/p\n    interval: 86400\n    path: ./providers/sub.yaml\n";
    let server = start_server(move |_| MockResponse::new(200, provider_yaml.as_bytes())).await;
    let dir = tempfile::tempdir().unwrap();
    let service = default_service(dir.path());
    let url = format!("{}/provider-only", server.base_url);
    let outcome = service
        .refresh_remote(
            &RemoteFetchRequest {
                profile_id: None,
                name_hint: "providers",
                url: &url,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome.format, SourceFormat::MihomoYaml);
    assert_eq!(outcome.imported_count, 0);
    service
        .commit_active_revision(&outcome.profile_id, &outcome.source_revision, true)
        .unwrap();
    let (_, yaml) = service
        .store()
        .active_source_yaml(&outcome.profile_id)
        .unwrap()
        .unwrap();
    assert!(yaml.contains("proxy-providers"));
}

#[tokio::test]
async fn base64_share_links_partial_and_all_unsupported() {
    let links = [
        "ss://YWVzLTI1Ni1nY206cDE=@h1.example.com:8388#Good",
        "garbage line without scheme",
        "hysteria2://supersecretpw@hy.example.com:443#Hy",
    ]
    .join("\n");
    let b64 = base64::engine::general_purpose::STANDARD.encode(links.as_bytes());
    let only_bad_b64 = base64::engine::general_purpose::STANDARD
        .encode("hy2://supersecretpw@h1:443#1\ntuic://u:supersecretpw@h2:443#2\n".as_bytes());
    let b64_clone = b64.clone();
    let server = start_server(move |target| {
        if target.contains("all-bad") {
            MockResponse::new(200, only_bad_b64.as_bytes())
        } else {
            MockResponse::new(200, b64_clone.as_bytes())
        }
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let service = default_service(dir.path());
    let url = format!("{}/base64", server.base_url);
    let outcome = service
        .refresh_remote(
            &RemoteFetchRequest {
                profile_id: None,
                name_hint: "b64",
                url: &url,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome.format, SourceFormat::ShareLinks);
    assert_eq!(outcome.imported_count, 1);
    assert_eq!(outcome.skipped_count(), 2);
    let saved = fs::read_to_string(&outcome.revision_path).unwrap();
    assert!(saved.contains("Proxy"));
    assert!(saved.contains("MATCH,Proxy"));
    assert!(!saved.contains("supersecretpw"));

    let bad_url = format!("{}/all-bad", server.base_url);
    let err = service
        .refresh_remote(
            &RemoteFetchRequest {
                profile_id: Some(&outcome.profile_id),
                name_hint: "b64",
                url: &bad_url,
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SubscriptionError::Parse(ParseError::NoUsableNodes {
            skipped_count: 2,
            ..
        })
    ));
    assert_eq!(revision_file_count(dir.path(), &outcome.profile_id), 1);
    assert_no_temp_files(dir.path());
}

#[tokio::test]
async fn failure_preservation_across_http_empty_malformed_size_timeout_and_redirect() {
    let slow_yaml = SAMPLE_YAML.to_string();
    let oversized_body = vec![b'x'; 2 * 1024 * 1024];
    let b64_bad = base64::engine::general_purpose::STANDARD
        .encode("hysteria2://pw@h1:443#1\nssr://abc#2\n".as_bytes());
    let server = start_server(move |target| match target {
        "/good" => MockResponse::new(200, SAMPLE_YAML.as_bytes()),
        "/good2" => MockResponse::new(200, SAMPLE_YAML_2.as_bytes()),
        "/empty" => MockResponse::new(200, Vec::new()),
        "/whitespace" => MockResponse::new(200, b"   \r\n \t ".to_vec()),
        "/err500" => MockResponse::new(500, b"server exploded with secret-token-xyz".to_vec()),
        "/err403" => MockResponse::new(403, b"forbidden".to_vec()),
        "/malformed" => MockResponse::new(200, b"{{{ definitely not yaml [ or base64 !!!".to_vec()),
        "/all-bad" => MockResponse::new(200, b64_bad.as_bytes()),
        "/oversized" => MockResponse::new(200, oversized_body.clone()),
        "/slow" => {
            MockResponse::new(200, slow_yaml.clone().into_bytes()).delay(Duration::from_secs(2))
        }
        "/loop" => MockResponse::new(302, Vec::new()).header("Location", "/loop"),
        _ => MockResponse::new(404, Vec::new()),
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let store_root = dir.path().to_path_buf();
    let store = ProfileStore::new(&store_root);

    let fast_opts = DownloadOptions {
        total_timeout: Duration::from_millis(200),
        max_redirects: 2,
        max_body_bytes: 1024 * 1024,
        ..local_opts()
    };
    let constrained_downloader = SubscriptionDownloader::new(fast_opts).unwrap();
    let service = ProfileService::new(store.clone(), constrained_downloader);

    let good_url = format!("{}/good", server.base_url);
    let first = service
        .refresh_remote(
            &RemoteFetchRequest {
                profile_id: None,
                name_hint: "main",
                url: &good_url,
            },
            None,
        )
        .await
        .unwrap();
    service
        .commit_active_revision(&first.profile_id, &first.source_revision, true)
        .unwrap();

    let rev1_bytes = fs::read(&first.revision_path).unwrap();
    let active_profile_id_before = store.load_profiles().unwrap().active_profile_id;

    let empty_url = format!("{}/empty", server.base_url);
    let ws_url = format!("{}/whitespace", server.base_url);
    let err500_url = format!("{}/err500", server.base_url);
    let err403_url = format!("{}/err403", server.base_url);
    let malformed_url = format!("{}/malformed", server.base_url);
    let all_bad_url = format!("{}/all-bad", server.base_url);
    let oversized_url = format!("{}/oversized", server.base_url);
    let slow_url = format!("{}/slow", server.base_url);
    let loop_url = format!("{}/loop", server.base_url);

    for (label, url, expect_timeout, expect_size, empty_ok) in [
        ("http500", err500_url, false, false, false),
        ("http403", err403_url, false, false, false),
        ("empty200", empty_url, false, false, true),
        ("whitespace200", ws_url, false, false, true),
        ("malformed", malformed_url, false, false, false),
        ("all-bad", all_bad_url, false, false, false),
        ("oversized", oversized_url, false, true, false),
        ("timeout", slow_url, true, false, false),
        ("redirect-loop", loop_url, false, false, false),
    ] {
        let outcome_err = service
            .refresh_remote(
                &RemoteFetchRequest {
                    profile_id: Some(&first.profile_id),
                    name_hint: "main",
                    url: &url,
                },
                None,
            )
            .await
            .unwrap_err();

        if empty_ok {
            assert!(
                outcome_err.is_empty_response(),
                "{label} produced unexpected error: {outcome_err}"
            );
            assert!(matches!(
                outcome_err,
                SubscriptionError::Parse(ParseError::EmptyResponse)
            ));
        } else if expect_timeout {
            assert!(matches!(
                outcome_err,
                SubscriptionError::Download(DownloadError::Timeout { .. })
            ));
        } else if expect_size {
            assert!(matches!(
                outcome_err,
                SubscriptionError::Download(DownloadError::BodyTooLarge { limit, .. }) if limit == 1024 * 1024
            ));
        } else if label == "redirect-loop" {
            assert!(matches!(
                outcome_err,
                SubscriptionError::Download(DownloadError::TooManyRedirects { limit: 2 })
            ));
        } else if label == "http500" || label == "http403" {
            let expected = if label == "http500" { 500 } else { 403 };
            assert!(matches!(
                outcome_err,
                SubscriptionError::Download(DownloadError::HttpStatus { status }) if status == expected
            ));
        } else {
            assert!(
                matches!(outcome_err, SubscriptionError::Parse(_)),
                "{label}: {outcome_err}"
            );
        }

        let err_text = outcome_err.to_string();
        assert!(
            !err_text.contains("/err") && !err_text.contains("127.0.0.1"),
            "{err_text}"
        );

        let profile = store.find_profile(&first.profile_id).unwrap().unwrap();
        assert_eq!(
            profile.active_revision.as_deref(),
            Some(first.source_revision.as_str()),
            "active changed after {label}"
        );
        let (active_id, active_yaml) = store
            .active_source_yaml(&first.profile_id)
            .unwrap()
            .unwrap();
        assert_eq!(active_id, first.source_revision);
        assert_eq!(
            active_yaml.as_bytes(),
            rev1_bytes,
            "revision bytes changed after {label}"
        );
        assert_eq!(fs::read(&first.revision_path).unwrap(), rev1_bytes);
        assert_eq!(
            store.load_profiles().unwrap().active_profile_id,
            active_profile_id_before
        );
        assert_no_temp_files(&store_root);
    }

    assert_eq!(revision_file_count(&store_root, &first.profile_id), 1);

    let good2_url = format!("{}/good2", server.base_url);
    let second = service
        .refresh_remote(
            &RemoteFetchRequest {
                profile_id: Some(&first.profile_id),
                name_hint: "main",
                url: &good2_url,
            },
            None,
        )
        .await
        .unwrap();
    let still_rev1 = store
        .find_profile(&first.profile_id)
        .unwrap()
        .unwrap()
        .active_revision
        .unwrap();
    assert_eq!(still_rev1, first.source_revision);
    assert_eq!(revision_file_count(&store_root, &first.profile_id), 2);

    service
        .commit_active_revision(&first.profile_id, &second.source_revision, false)
        .unwrap();
    assert_eq!(
        store
            .find_profile(&first.profile_id)
            .unwrap()
            .unwrap()
            .active_revision
            .as_deref(),
        Some(second.source_revision.as_str())
    );
}

#[tokio::test]
async fn explicit_redirect_status_url_scheme_errors() {
    let server = start_server(|target| match target {
        "/step0" => MockResponse::new(302, Vec::new()).header("Location", "/step1"),
        "/step1" => MockResponse::new(307, Vec::new()).header("Location", "/final"),
        "/final" => MockResponse::new(200, SAMPLE_YAML.as_bytes()),
        "/missing-loc" => MockResponse::new(302, Vec::new()),
        "/to-file" => {
            MockResponse::new(302, Vec::new()).header("Location", "file:///C:/Windows/win.ini")
        }
        _ => MockResponse::new(404, Vec::new()),
    })
    .await;

    let opts = DownloadOptions {
        max_redirects: 5,
        ..local_opts()
    };
    let dl = SubscriptionDownloader::new(opts).unwrap();

    let ok = dl
        .download(&format!("{}/step0", server.base_url))
        .await
        .unwrap();
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body().len(), SAMPLE_YAML.len());
    {
        let records = server.records.lock().unwrap();
        let targets: Vec<&str> = records.iter().map(|r| r.target.as_str()).collect();
        assert_eq!(targets, vec!["/step0", "/step1", "/final"]);
    }

    let missing = dl
        .download(&format!("{}/missing-loc", server.base_url))
        .await
        .unwrap_err();
    assert!(matches!(missing, DownloadError::Redirect { .. }));

    let to_file = dl
        .download(&format!("{}/to-file", server.base_url))
        .await
        .unwrap_err();
    assert!(matches!(to_file, DownloadError::Redirect { .. }));

    let ftp = dl.download("ftp://127.0.0.1/file").await.unwrap_err();
    assert!(matches!(ftp, DownloadError::UnsupportedScheme { scheme } if scheme == "ftp"));
    let file_scheme = dl.download("file:///C:/secret").await.unwrap_err();
    assert!(matches!(
        file_scheme,
        DownloadError::UnsupportedScheme { .. }
    ));
    let bad_url = dl.download("not a url at all").await.unwrap_err();
    assert!(matches!(bad_url, DownloadError::InvalidUrl));
}

#[tokio::test]
async fn encoded_contract_and_plain_and_default_5mib_size_limits() {
    let uncompressed = vec![b'a'; 4 * 1024 * 1024];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&uncompressed).unwrap();
    let gz_body = encoder.finish().unwrap();
    assert!(
        gz_body.len() < 16 * 1024,
        "gzip test payload should compress small: {}",
        gz_body.len()
    );

    let five_mib_plus_one = vec![b'b'; 5 * 1024 * 1024 + 1];
    let server = start_server(move |target| match target {
        "/gzip" => MockResponse::new(200, gz_body.clone())
            .header("Content-Encoding", "gzip")
            .header(
                "Subscription-UserInfo",
                "upload=11; download=22; total=33; expire=0",
            ),
        "/identity" => {
            MockResponse::new(200, SAMPLE_YAML.as_bytes()).header("Content-Encoding", "identity")
        }
        "/plain-large" => MockResponse::new(200, vec![b'z'; 2 * 1024 * 1024]),
        _ => MockResponse::new(200, five_mib_plus_one.clone()),
    })
    .await;

    let small_limit_dl = SubscriptionDownloader::new(DownloadOptions {
        max_body_bytes: 1024 * 1024,
        ..local_opts()
    })
    .unwrap();

    let gz_err = small_limit_dl
        .download(&format!("{}/gzip", server.base_url))
        .await
        .unwrap_err();
    assert!(
        matches!(
            gz_err,
            DownloadError::BodyTooLarge { limit, actual }
                if limit == 1024 * 1024 && actual > 1024 * 1024 && actual <= 1024 * 1024 + 16 * 1024
        ),
        "decoded gzip body over limit must abort at decompressed size cap, got {gz_err:?}"
    );

    let identity_ok = small_limit_dl
        .download(&format!("{}/identity", server.base_url))
        .await
        .unwrap();
    assert_eq!(identity_ok.body(), SAMPLE_YAML.as_bytes());

    let plain_err = small_limit_dl
        .download(&format!("{}/plain-large", server.base_url))
        .await
        .unwrap_err();
    assert!(matches!(
        plain_err,
        DownloadError::BodyTooLarge { limit, .. } if limit == 1024 * 1024
    ));

    let default_dl = SubscriptionDownloader::new(local_opts()).unwrap();
    let gz_ok = default_dl
        .download(&format!("{}/gzip", server.base_url))
        .await
        .expect("4 MiB gzip body within default 5 MiB limit must succeed");
    assert_eq!(gz_ok.body(), &uncompressed[..]);
    let gz_userinfo = gz_ok
        .metadata
        .userinfo
        .expect("raw response headers stay observable");
    assert_eq!(gz_userinfo.upload, 11);
    assert_eq!(gz_userinfo.total, 33);

    let default_err = default_dl
        .download(&format!("{}/five-mib", server.base_url))
        .await
        .unwrap_err();
    assert!(matches!(
        default_err,
        DownloadError::BodyTooLarge { limit, .. } if limit == 5 * 1024 * 1024
    ));

    let records = server.records.lock().unwrap();
    assert!(records.iter().all(|r| {
        r.headers
            .get("accept-encoding")
            .is_some_and(|v| v.contains("gzip") && v.contains("br") && v.contains("zstd"))
    }));
}

#[tokio::test]
async fn timeout_trickle_and_cancellation_and_proxy_fallback() {
    let trickle_body = SAMPLE_YAML.as_bytes().to_vec();
    let proxy_server = start_server(|target| {
        assert!(
            target.starts_with("http://"),
            "expected absolute-form proxy request, got {target}"
        );
        MockResponse::new(200, SAMPLE_YAML.as_bytes())
    })
    .await;
    let slow_server = start_server(move |target| match target {
        "/hang" => {
            MockResponse::new(200, trickle_body.clone()).trickle(8, Duration::from_millis(60))
        }
        "/delayed" => MockResponse::new(200, SAMPLE_YAML.as_bytes()).delay(Duration::from_secs(3)),
        _ => MockResponse::new(502, b"bad gateway".to_vec()),
    })
    .await;

    let dl = SubscriptionDownloader::new(DownloadOptions {
        total_timeout: Duration::from_millis(250),
        connect_timeout: Duration::from_millis(200),
        ..local_opts()
    })
    .unwrap();

    let t0 = Instant::now();
    let err = dl
        .download(&format!("{}/hang", slow_server.base_url))
        .await
        .unwrap_err();
    assert!(
        err.is_timeout(),
        "expected timeout for trickle body, got {err}"
    );
    assert!(t0.elapsed() < Duration::from_secs(2));

    let cancel = CancellationToken::new();
    let cancel_for_task = cancel.clone();
    let dl_for_task = SubscriptionDownloader::new(local_opts()).unwrap();
    let url = format!("{}/delayed", slow_server.base_url);
    let handle = tokio::spawn(async move {
        dl_for_task
            .download_with_cancel(&url, Some(&cancel_for_task))
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("cancelled download did not finish promptly")
        .unwrap()
        .unwrap_err();
    assert!(matches!(result, DownloadError::Cancelled));

    let fallback_dl = SubscriptionDownloader::via_local_proxy(
        DownloadOptions {
            total_timeout: Duration::from_secs(5),
            ..local_opts()
        },
        proxy_server.port,
    )
    .unwrap();
    let proxy_cancel = CancellationToken::new();
    let via_fallback = dl
        .download_with_fallback(
            &format!("{}/proxy-me", slow_server.base_url),
            Some(&fallback_dl),
            Some(&proxy_cancel),
        )
        .await
        .unwrap();
    assert_eq!(via_fallback.status, 200);
    assert!(!proxy_server.records.lock().unwrap().is_empty());

    proxy_cancel.cancel();
    let cancelled_fallback = dl
        .download_with_fallback(
            &format!("{}/proxy-me", slow_server.base_url),
            Some(&fallback_dl),
            Some(&proxy_cancel),
        )
        .await
        .unwrap_err();
    assert!(matches!(cancelled_fallback, DownloadError::Cancelled));
}

#[tokio::test]
async fn import_local_links_and_env_home_validation() {
    match std::env::var_os("GPUI_PROXY_HOME").filter(|v| !v.is_empty()) {
        None => {
            let err = ProfileStore::from_env().unwrap_err();
            assert!(matches!(err, core_manager::StoreError::MissingHomeEnv));
        }
        Some(expected_root) => {
            let store = ProfileStore::from_env().unwrap();
            assert_eq!(store.paths().root(), AppPaths::new(expected_root).root());
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let service = default_service(dir.path());
    let text = "vless://uuid-1@v.example.com:443?type=tcp&security=none#V1\ntrojan://pw@t.example.com:443#T1\n";
    let outcome = service.import_local_links("手动节点", text).unwrap();
    assert_eq!(outcome.format, SourceFormat::ShareLinks);
    assert_eq!(outcome.imported_count, 2);
    let profile = service
        .store()
        .find_profile(&outcome.profile_id)
        .unwrap()
        .unwrap();
    assert_eq!(profile.kind, ProfileKind::Local);
    assert!(profile.url.is_none());
    assert_eq!(profile.name, "手动节点");
}

#[tokio::test]
#[ignore = "live network test: requires GPUI_PROXY_TEST_SUBSCRIPTION_URL and isolated GPUI_PROXY_HOME"]
async fn live_subscription_test() {
    let Ok(url) = std::env::var("GPUI_PROXY_TEST_SUBSCRIPTION_URL") else {
        eprintln!("live test skipped: GPUI_PROXY_TEST_SUBSCRIPTION_URL is not set");
        return;
    };
    if url.trim().is_empty() {
        eprintln!("live test skipped: GPUI_PROXY_TEST_SUBSCRIPTION_URL is empty");
        return;
    }

    let env_home = std::env::var_os("GPUI_PROXY_HOME").map(PathBuf::from);
    let temp_fallback;
    let home_path: PathBuf = match env_home {
        Some(p) => p,
        None => {
            temp_fallback = tempfile::tempdir().expect("create isolated temp GPUI_PROXY_HOME");
            temp_fallback.path().to_path_buf()
        }
    };
    let store = ProfileStore::new(&home_path);
    let downloader =
        SubscriptionDownloader::new(DownloadOptions::default()).expect("build downloader");
    let service = ProfileService::new(store, downloader);

    let result = service
        .refresh_remote(
            &RemoteFetchRequest {
                profile_id: None,
                name_hint: "live-subscription",
                url: &url,
            },
            None,
        )
        .await;

    match result {
        Ok(outcome) => {
            assert!(outcome.imported_count > 0 || outcome.format == SourceFormat::MihomoYaml);
            println!(
                "live subscription parsed and persisted normalized source revision: format={:?}, imported={}, skipped={}",
                outcome.format,
                outcome.imported_count,
                outcome.skipped_count()
            );
        }
        Err(err) => {
            let msg = err.to_string();
            assert!(!msg.contains(&url), "error leaked subscription URL");
            if err.is_empty_response() {
                assert!(matches!(
                    err,
                    SubscriptionError::Parse(ParseError::EmptyResponse)
                ));
                println!(
                    "live subscription returned an empty success body -> explicit invalid-subscription error (matches known server behavior)"
                );
            } else {
                panic!("live subscription fetch failed with sanitized error: {msg}");
            }
        }
    }
}

#[tokio::test]
async fn refresh_by_profile_survives_store_reopen_without_caller_holding_url() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let counter = Arc::new(AtomicUsize::new(0));
    let counter_for_server = counter.clone();
    let server = start_server(move |_| {
        let n = counter_for_server.fetch_add(1, Ordering::SeqCst) + 1;
        let interval = match n {
            1 => "12",
            2 => "24",
            _ => "48",
        };
        let body = if n == 2 {
            SAMPLE_YAML_2.as_bytes()
        } else {
            SAMPLE_YAML.as_bytes()
        };
        MockResponse::new(200, body).header("profile-update-interval", interval)
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().to_path_buf();

    let profile_id: String;
    let rev1: String;
    {
        let store1 = ProfileStore::new(&home);
        let dl1 = SubscriptionDownloader::new(local_opts()).unwrap();
        let service1 = ProfileService::new(store1, dl1);
        let url = format!("{}/sub?token=restart-secret-token", server.base_url);
        {
            let outcome = service1
                .refresh_remote(
                    &RemoteFetchRequest {
                        profile_id: None,
                        name_hint: "remote",
                        url: &url,
                    },
                    None,
                )
                .await
                .unwrap();
            profile_id = outcome.profile_id.clone();
            rev1 = outcome.source_revision.clone();
            service1
                .commit_active_revision(&profile_id, &rev1, true)
                .unwrap();

            let req = RemoteFetchRequest {
                profile_id: Some(&profile_id),
                name_hint: "remote",
                url: &url,
            };
            let req_debug = format!("{req:?}");
            assert!(!req_debug.contains("restart-secret-token"));
        }

        let p1 = service1.store().find_profile(&profile_id).unwrap().unwrap();
        assert_eq!(p1.interval_hours, Some(12));
        assert_eq!(p1.header_interval_hours, Some(12));
        assert_eq!(p1.interval_override_hours, None);
        assert_eq!(p1.url.as_deref(), Some(url.as_str()));
        drop(url);
    }

    let store2 = ProfileStore::new(&home);
    let dl2 = SubscriptionDownloader::new(local_opts()).unwrap();
    let service2 = ProfileService::new(store2.clone(), dl2);

    let second = service2.refresh_profile(&profile_id, None).await.unwrap();
    assert_ne!(second.source_revision, rev1);
    assert_eq!(second.imported_count, 1);
    assert_eq!(second.active_revision.as_deref(), Some(rev1.as_str()));

    let after_second = store2.find_profile(&profile_id).unwrap().unwrap();
    assert_eq!(after_second.interval_hours, Some(24));
    assert_eq!(after_second.header_interval_hours, Some(24));
    assert_eq!(after_second.interval_override_hours, None);
    assert_eq!(
        store2.active_source_yaml(&profile_id).unwrap().unwrap().0,
        rev1
    );

    service2
        .commit_active_revision(&profile_id, &second.source_revision, false)
        .unwrap();
    let (_, active_yaml) = store2.active_source_yaml(&profile_id).unwrap().unwrap();
    assert!(active_yaml.contains("NodeB"));

    service2
        .store()
        .set_user_interval(&profile_id, Some(72))
        .unwrap();
    service2.refresh_profile(&profile_id, None).await.unwrap();
    let after_override = store2.find_profile(&profile_id).unwrap().unwrap();
    assert_eq!(after_override.interval_override_hours, Some(72));
    assert_eq!(after_override.interval_hours, Some(72));
    assert_eq!(after_override.header_interval_hours, Some(48));

    service2
        .store()
        .set_user_interval(&profile_id, None)
        .unwrap();
    let after_clear = store2.find_profile(&profile_id).unwrap().unwrap();
    assert_eq!(after_clear.interval_hours, Some(48));

    assert_eq!(counter.load(Ordering::SeqCst), 3);
    {
        let records = server.records.lock().unwrap();
        assert!(
            records
                .iter()
                .all(|r| r.target.contains("token=restart-secret-token"))
        );
    }

    let missing_err = service2
        .refresh_profile("00000000-0000-0000-0000-000000000000", None)
        .await
        .unwrap_err();
    assert!(matches!(
        missing_err,
        SubscriptionError::Store(core_manager::StoreError::ProfileNotFound { .. })
    ));
    assert!(!missing_err.to_string().contains("restart-secret-token"));

    let local = service2
        .import_local_links("local", "trojan://pw@local.example.com:443#Local")
        .unwrap();
    let local_err = service2
        .refresh_profile(&local.profile_id, None)
        .await
        .unwrap_err();
    assert!(matches!(
        local_err,
        SubscriptionError::Store(core_manager::StoreError::RemoteUrlMissing { .. })
    ));
}

#[tokio::test]
async fn policy_redirect_and_download_limits_never_trigger_fallback_proxy() {
    let origin_proxy = start_server(|target| {
        if target.ends_with("/to-loopback") {
            MockResponse::new(302, Vec::new()).header("Location", "http://127.0.0.1:9/internal")
        } else if target.ends_with("/to-localhost") {
            MockResponse::new(302, Vec::new()).header("Location", "http://localhost:9/internal")
        } else if target.ends_with("/to-metadata") {
            MockResponse::new(302, Vec::new())
                .header("Location", "http://169.254.169.254/latest/meta-data")
        } else if target.ends_with("/bad-scheme") {
            MockResponse::new(302, Vec::new()).header("Location", "file:///C:/Windows/win.ini")
        } else if target.ends_with("/missing-loc") {
            MockResponse::new(302, Vec::new())
        } else if target.ends_with("/loop") {
            MockResponse::new(302, Vec::new()).header("Location", "http://origin.invalid/loop")
        } else if target.ends_with("/too-big") {
            MockResponse::new(200, Vec::new()).header("Content-Length", "999999")
        } else {
            MockResponse::new(200, SAMPLE_YAML.as_bytes())
        }
    })
    .await;

    let proxy_sink = start_server(|_| MockResponse::new(200, SAMPLE_YAML.as_bytes())).await;

    let opts = DownloadOptions {
        allow_private_addresses: false,
        max_redirects: 2,
        max_body_bytes: 64 * 1024,
        total_timeout: Duration::from_secs(5),
        ..DownloadOptions::default()
    };
    let direct = SubscriptionDownloader::via_local_proxy(opts.clone(), origin_proxy.port).unwrap();
    let fallback = SubscriptionDownloader::via_local_proxy(opts, proxy_sink.port).unwrap();

    for path in [
        "/to-loopback",
        "/to-localhost",
        "/to-metadata",
        "/bad-scheme",
        "/missing-loc",
        "/loop",
        "/too-big",
    ] {
        let url = format!("http://origin.invalid{path}");
        let err = direct
            .download_with_fallback(&url, Some(&fallback), None)
            .await
            .expect_err("expected direct download failure");
        match path {
            "/to-loopback" | "/to-localhost" | "/to-metadata" => {
                assert!(
                    matches!(err, DownloadError::BlockedAddress),
                    "{path}: {err:?}"
                );
            }
            "/bad-scheme" | "/missing-loc" => {
                assert!(
                    matches!(err, DownloadError::Redirect { .. }),
                    "{path}: {err:?}"
                );
            }
            "/loop" => {
                assert!(
                    matches!(err, DownloadError::TooManyRedirects { limit: 2 }),
                    "{path}: {err:?}"
                );
            }
            "/too-big" => {
                assert!(
                    matches!(err, DownloadError::BodyTooLarge { .. }),
                    "{path}: {err:?}"
                );
            }
            _ => unreachable!(),
        }
        assert!(!err.to_string().contains("origin.invalid"));
        assert!(!err.to_string().contains("127.0.0.1"));
    }

    let literal_err = direct
        .download_with_fallback("http://127.0.0.1:9/direct-blocked", Some(&fallback), None)
        .await
        .unwrap_err();
    assert!(matches!(literal_err, DownloadError::BlockedAddress));

    assert!(
        proxy_sink.records.lock().unwrap().is_empty(),
        "policy redirect or size/redirect error reached fallback proxy: {:?}",
        proxy_sink.records.lock().unwrap()
    );
    let origin_targets: Vec<String> = origin_proxy
        .records
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.target.clone())
        .collect();
    assert!(
        origin_targets
            .iter()
            .all(|t| t.starts_with("http://origin.invalid/")),
        "blocked redirect target was still requested via origin proxy: {origin_targets:?}"
    );
}

#[tokio::test]
async fn real_gzip_br_zstd_declared_oversize_stalled_body_fail_fast_and_zero_fallback() {
    const MAX_BODY: u64 = 1024 * 1024;
    const DECLARED_CL: u64 = 3 * 1024 * 1024;

    let origin = start_server(|target| {
        let enc = match target {
            "/gzip" => "gzip",
            "/br" => "br",
            _ => "zstd",
        };
        MockResponse::new(200, Vec::new())
            .header("Content-Encoding", enc)
            .header("Content-Length", DECLARED_CL.to_string())
            .stall_body(Duration::from_secs(4))
    })
    .await;
    let proxy_sink = start_server(|_| MockResponse::new(200, SAMPLE_YAML.as_bytes())).await;

    let opts = DownloadOptions {
        max_body_bytes: MAX_BODY,
        total_timeout: Duration::from_secs(8),
        connect_timeout: Duration::from_secs(2),
        ..local_opts()
    };
    let direct = SubscriptionDownloader::new(opts.clone()).unwrap();
    let fallback = SubscriptionDownloader::via_local_proxy(opts, proxy_sink.port).unwrap();

    for path in ["/gzip", "/br", "/zstd"] {
        let url = format!("{}{path}", origin.base_url);
        let start = Instant::now();
        let err = direct
            .download_with_fallback(&url, Some(&fallback), None)
            .await
            .unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            matches!(
                err,
                DownloadError::BodyTooLarge { limit, actual }
                    if limit == 2 * MAX_BODY && actual == DECLARED_CL
            ),
            "{path} expected immediate BodyTooLarge, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "{path} waited on stalled body ({elapsed:?})"
        );
    }

    assert!(
        proxy_sink.records.lock().unwrap().is_empty(),
        "oversize compressed preflight failure must not reach via_local_proxy fallback"
    );
    assert_eq!(
        origin.records.lock().unwrap().len(),
        3,
        "expected exactly one request per encoding and zero retries"
    );
}

#[tokio::test]
async fn valid_gzip_br_and_zstd_subscriptions_decode_and_import() {
    let sample = SAMPLE_YAML.as_bytes();
    let gz_body = compress_for_test("gzip", sample).await;
    let br_body = compress_for_test("br", sample).await;
    let zstd_body = compress_for_test("zstd", sample).await;
    assert!(gz_body.len() < sample.len());
    assert!(br_body.len() < sample.len());
    assert!(zstd_body.len() < sample.len());

    let server = start_server(move |target| match target {
        "/gzip" => MockResponse::new(200, gz_body.clone()).header("Content-Encoding", "gzip"),
        "/GZIP-MIXED-CASE" => {
            MockResponse::new(200, gz_body.clone()).header("Content-Encoding", "GZIP")
        }
        "/br" => MockResponse::new(200, br_body.clone()).header("Content-Encoding", "br"),
        "/zstd" => MockResponse::new(200, zstd_body.clone()).header("Content-Encoding", "zstd"),
        "/redirect-gzip" => MockResponse::new(302, Vec::new()).header("Location", "/gzip"),
        _ => MockResponse::new(404, Vec::new()),
    })
    .await;

    let dl = SubscriptionDownloader::new(local_opts()).unwrap();
    for path in [
        "/gzip",
        "/GZIP-MIXED-CASE",
        "/br",
        "/zstd",
        "/redirect-gzip",
    ] {
        let url = format!("{}{path}", server.base_url);
        let downloaded = dl
            .download(&url)
            .await
            .unwrap_or_else(|e| panic!("{path} compressed download failed: {e:?}"));
        assert_eq!(downloaded.status, 200);
        assert_eq!(downloaded.body(), sample, "{path} body mismatch");
    }

    let dir = tempfile::tempdir().unwrap();
    let service = ProfileService::new(ProfileStore::new(dir.path()), dl);
    for path in ["/gzip", "/br", "/zstd"] {
        let outcome = service
            .refresh_remote(
                &RemoteFetchRequest {
                    profile_id: None,
                    name_hint: "compressed",
                    url: &format!("{}{path}", server.base_url),
                },
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{path} refresh_remote failed: {e:?}"));
        assert_eq!(outcome.format, SourceFormat::MihomoYaml);
        assert_eq!(outcome.imported_count, 1, "{path} should import one node");
        assert_eq!(outcome.skipped_count(), 0);
    }

    let records = server.records.lock().unwrap();
    assert!(records.len() >= 5);
    assert!(records.iter().all(|r| {
        r.headers
            .get("accept-encoding")
            .is_some_and(|v| v.contains("gzip") && v.contains("br") && v.contains("zstd"))
    }));
}

#[tokio::test]
async fn concatenated_gzip_members_and_zstd_frames_decode_fully_and_import() {
    let sample = SAMPLE_YAML.as_bytes();
    let marker = b"[NodeA]";
    let marker_pos = sample
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("sample contains proxy reference")
        + 5;
    let (part1, part2) = sample.split_at(marker_pos);
    assert!(part1.ends_with(b"[Node"));

    let gz1 = compress_for_test("gzip", part1).await;
    let gz2 = compress_for_test("gzip", part2).await;
    let z1 = compress_for_test("zstd", part1).await;
    let z2 = compress_for_test("zstd", part2).await;
    let mut gz_concat = gz1.clone();
    gz_concat.extend_from_slice(&gz2);
    let mut zstd_concat = z1.clone();
    zstd_concat.extend_from_slice(&z2);

    let server = start_server(move |target| {
        let (enc, body): (&str, Vec<u8>) = match target {
            "/gzip-concat" => ("gzip", gz_concat.clone()),
            "/zstd-concat" => ("zstd", zstd_concat.clone()),
            "/gzip-first-only" => ("gzip", gz1.clone()),
            _ => ("zstd", z1.clone()),
        };
        MockResponse::new(200, body)
            .header("Content-Encoding", enc)
            .header("Profile-Title", "concat-sub")
            .header(
                "Subscription-UserInfo",
                "upload=7; download=8; total=9; expire=0",
            )
    })
    .await;

    let dl = SubscriptionDownloader::new(local_opts()).unwrap();
    for path in ["/gzip-concat", "/zstd-concat"] {
        let downloaded = dl
            .download(&format!("{}{path}", server.base_url))
            .await
            .unwrap_or_else(|e| panic!("{path} concatenated download failed: {e:?}"));
        assert_eq!(
            downloaded.body(),
            sample,
            "{path} must decode both members/frames byte-for-byte"
        );
        assert_eq!(downloaded.metadata.title.as_deref(), Some("concat-sub"));
        assert_eq!(downloaded.metadata.userinfo.unwrap().total, 9);
    }

    let dir = tempfile::tempdir().unwrap();
    let service = ProfileService::new(ProfileStore::new(dir.path()), dl);
    for path in ["/gzip-concat", "/zstd-concat"] {
        let outcome = service
            .refresh_remote(
                &RemoteFetchRequest {
                    profile_id: None,
                    name_hint: "concat",
                    url: &format!("{}{path}", server.base_url),
                },
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{path} concatenated import failed: {e:?}"));
        assert_eq!(outcome.format, SourceFormat::MihomoYaml);
        assert_eq!(outcome.imported_count, 1, "{path} must import full NodeA");
        assert_eq!(outcome.skipped_count(), 0);
        assert_eq!(outcome.metadata.title.as_deref(), Some("concat-sub"));
        assert_eq!(outcome.metadata.userinfo.unwrap().total, 9);
        let yaml = fs::read_to_string(&outcome.revision_path).unwrap();
        assert!(yaml.contains("NodeA") && yaml.contains("MATCH,Proxy"));
        assert!(
            service
                .store()
                .find_profile(&outcome.profile_id)
                .unwrap()
                .unwrap()
                .active_revision
                .is_none()
        );
    }

    let single_dir = tempfile::tempdir().unwrap();
    let single_service = ProfileService::new(
        ProfileStore::new(single_dir.path()),
        SubscriptionDownloader::new(local_opts()).unwrap(),
    );
    let direct_dl = SubscriptionDownloader::new(local_opts()).unwrap();
    for path in ["/gzip-first-only", "/zstd-first-only"] {
        let first_only = direct_dl
            .download(&format!("{}{path}", server.base_url))
            .await
            .unwrap();
        assert_eq!(first_only.body(), part1);
        let err = single_service
            .refresh_remote(
                &RemoteFetchRequest {
                    profile_id: None,
                    name_hint: "first-only",
                    url: &format!("{}{path}", server.base_url),
                },
                None,
            )
            .await
            .expect_err("first member alone is an incomplete subscription and must fail import");
        assert!(
            matches!(err, SubscriptionError::Parse(_)),
            "{path} expected parse failure for incomplete first member, got {err:?}"
        );
        assert!(
            single_service
                .store()
                .load_profiles()
                .unwrap()
                .profiles
                .iter()
                .all(|p| p.active_revision.is_none())
        );
    }

    assert!(server.records.lock().unwrap().len() >= 8);
}

#[tokio::test]
async fn zstd_http_window_over_8mib_rejected_immediately_with_zero_fallback() {
    const WINDOW_8_MIB: u64 = 8 * 1024 * 1024;
    let header_16mib: [u8; 6] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, (24 - 10) << 3];
    let header_128mib: [u8; 6] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, (27 - 10) << 3];

    let valid_frame = compress_for_test("zstd", SAMPLE_YAML.as_bytes()).await;
    let mut trailing_oversize_window = valid_frame;
    trailing_oversize_window.extend_from_slice(&header_128mib);
    trailing_oversize_window.extend_from_slice(&[0u8; 64]);

    let mut body_16mib = header_16mib.to_vec();
    body_16mib.extend_from_slice(&[0u8; 64]);
    let mut body_128mib = header_128mib.to_vec();
    body_128mib.extend_from_slice(&[0u8; 64]);

    let origin = start_server(move |target| match target {
        "/window-16mib" => MockResponse::new(200, body_16mib.clone())
            .header("Content-Encoding", "zstd")
            .trickle(6, Duration::from_secs(4)),
        "/window-128mib" => MockResponse::new(200, body_128mib.clone())
            .header("Content-Encoding", "zstd")
            .trickle(6, Duration::from_secs(4)),
        _ => MockResponse::new(200, trailing_oversize_window.clone())
            .header("Content-Encoding", "zstd"),
    })
    .await;
    let proxy_sink = start_server(|_| MockResponse::new(200, SAMPLE_YAML.as_bytes())).await;

    let opts = DownloadOptions {
        max_body_bytes: 1024 * 1024,
        total_timeout: Duration::from_secs(8),
        connect_timeout: Duration::from_secs(2),
        ..local_opts()
    };
    let direct = SubscriptionDownloader::new(opts.clone()).unwrap();
    let fallback = SubscriptionDownloader::via_local_proxy(opts, proxy_sink.port).unwrap();

    for path in [
        "/window-16mib",
        "/window-128mib",
        "/oversize-window-second-frame",
    ] {
        let start = Instant::now();
        let err = direct
            .download_with_fallback(&format!("{}{path}", origin.base_url), Some(&fallback), None)
            .await
            .expect_err("over-8-MiB zstd HTTP window must be rejected");
        let elapsed = start.elapsed();
        assert!(
            matches!(
                err,
                DownloadError::BodyTooLarge { limit, .. } if limit == WINDOW_8_MIB
            ),
            "{path} expected nonretryable BodyTooLarge for window limit, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "{path} must fail on frame header without waiting on stalled body ({elapsed:?})"
        );
    }

    assert!(
        proxy_sink.records.lock().unwrap().is_empty(),
        "over-8-MiB zstd window rejection must never reach via_local_proxy fallback"
    );
    assert_eq!(
        origin.records.lock().unwrap().len(),
        3,
        "window-limit rejection must not retry origin"
    );
}

#[tokio::test]
async fn compressed_stalled_body_hits_total_timeout() {
    let gz_body = compress_for_test("gzip", SAMPLE_YAML.as_bytes()).await;
    let server = start_server(move |_| {
        MockResponse::new(200, gz_body.clone())
            .header("Content-Encoding", "gzip")
            .stall_body(Duration::from_secs(4))
    })
    .await;

    let dl = SubscriptionDownloader::new(DownloadOptions {
        total_timeout: Duration::from_millis(300),
        ..local_opts()
    })
    .unwrap();
    let start = Instant::now();
    let err = dl
        .download(&format!("{}/gzip", server.base_url))
        .await
        .unwrap_err();
    assert!(
        err.is_timeout(),
        "expected total timeout on stalled body, got {err:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn decompression_bombs_and_raw_stream_caps_abort_immediately_with_zero_fallback() {
    const MAX_BODY: u64 = 16 * 1024;
    let raw_cap = 2 * MAX_BODY;
    let bomb_input = vec![b'a'; 2 * 1024 * 1024];
    let gz_bomb = compress_for_test("gzip", &bomb_input).await;
    let br_bomb = compress_for_test("br", &bomb_input).await;
    let zstd_bomb = compress_for_test("zstd", &bomb_input).await;
    assert!(gz_bomb.len() < raw_cap as usize);

    let extra_field: Vec<u8> = (0..15_000).flat_map(|_| *b"XiAA").collect();
    let tiny_gz = compress_for_test("gzip", b"ok").await;
    let mut header_bloated_gz = Vec::new();
    header_bloated_gz.extend_from_slice(&[0x1f, 0x8b, 8, 0x04, 0, 0, 0, 0, 0, 255]);
    header_bloated_gz.extend_from_slice(&(60_000u16).to_le_bytes());
    header_bloated_gz.extend_from_slice(&extra_field);
    header_bloated_gz.extend_from_slice(&tiny_gz[10..]);
    assert!(header_bloated_gz.len() as u64 > raw_cap);

    let identity_big = vec![b'z'; (raw_cap + 8192) as usize];

    let origin = start_server(move |target| match target {
        "/gzip-bomb" => MockResponse::new(200, gz_bomb.clone()).header("Content-Encoding", "gzip"),
        "/br-bomb" => MockResponse::new(200, br_bomb.clone()).header("Content-Encoding", "br"),
        "/zstd-bomb" => {
            MockResponse::new(200, zstd_bomb.clone()).header("Content-Encoding", "zstd")
        }
        "/raw-over-2x" => MockResponse::new(200, header_bloated_gz.clone())
            .header("Content-Encoding", "gzip")
            .omit_content_length(),
        "/identity-over" => MockResponse::new(200, identity_big.clone())
            .header("Content-Encoding", "identity")
            .omit_content_length(),
        _ => MockResponse::new(404, Vec::new()),
    })
    .await;
    let proxy_sink = start_server(|_| MockResponse::new(200, SAMPLE_YAML.as_bytes())).await;

    let opts = DownloadOptions {
        max_body_bytes: MAX_BODY,
        total_timeout: Duration::from_secs(5),
        ..local_opts()
    };
    let direct = SubscriptionDownloader::new(opts.clone()).unwrap();
    let fallback = SubscriptionDownloader::via_local_proxy(opts, proxy_sink.port).unwrap();

    for path in ["/gzip-bomb", "/br-bomb", "/zstd-bomb"] {
        let err = direct
            .download_with_fallback(&format!("{}{path}", origin.base_url), Some(&fallback), None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                DownloadError::BodyTooLarge { limit, actual }
                    if limit == MAX_BODY && actual > MAX_BODY && actual <= MAX_BODY + 16 * 1024
            ),
            "{path} expected decoded bomb cap, got {err:?}"
        );
    }

    for (path, expected_limit) in [("/raw-over-2x", raw_cap), ("/identity-over", MAX_BODY)] {
        let start = Instant::now();
        let err = direct
            .download_with_fallback(&format!("{}{path}", origin.base_url), Some(&fallback), None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                DownloadError::BodyTooLarge { limit, actual }
                    if limit == expected_limit && actual > expected_limit
            ),
            "{path} expected raw streaming cap {expected_limit}, got {err:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    assert!(
        proxy_sink.records.lock().unwrap().is_empty(),
        "bomb / size cap failures must never reach fallback proxy"
    );
    assert_eq!(origin.records.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn unsupported_encodings_are_dedicated_nonretryable_and_never_reach_fallback() {
    let origin = start_server(|target| {
        let enc = match target {
            "/deflate" => "deflate",
            "/x-gzip" => "x-gzip",
            "/compress" => "compress",
            _ => "gzip, br",
        };
        MockResponse::new(200, SAMPLE_YAML.as_bytes())
            .header("Content-Encoding", enc)
            .stall_body(Duration::from_secs(3))
    })
    .await;
    let proxy_sink = start_server(|_| MockResponse::new(200, SAMPLE_YAML.as_bytes())).await;

    let opts = DownloadOptions {
        max_body_bytes: 1024 * 1024,
        total_timeout: Duration::from_secs(6),
        ..local_opts()
    };
    let direct = SubscriptionDownloader::new(opts.clone()).unwrap();
    let fallback = SubscriptionDownloader::via_local_proxy(opts, proxy_sink.port).unwrap();

    for (path, expected_label) in [
        ("/deflate", "deflate"),
        ("/x-gzip", "x-gzip"),
        ("/compress", "compress"),
        ("/stacked", "gzip"),
    ] {
        let start = Instant::now();
        let err = direct
            .download_with_fallback(&format!("{}{path}", origin.base_url), Some(&fallback), None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, DownloadError::UnsupportedEncoding { ref encoding } if encoding.contains(expected_label)),
            "{path} expected UnsupportedEncoding, got {err:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{path} must reject unsupported encoding before waiting on body"
        );
    }

    assert!(
        proxy_sink.records.lock().unwrap().is_empty(),
        "unsupported encoding must never trigger proxy fallback"
    );
    assert_eq!(
        origin.records.lock().unwrap().len(),
        4,
        "unsupported encoding must not retry origin or fallback"
    );
}

#[test]
fn extended_ipv6_ranges_blocked_by_public_helper() {
    use subscription::download::is_blocked_ipv6;
    for s in [
        "64:ff9b::1",
        "64:ff9b:1::abcd",
        "2002:7f00:1::",
        "2001::1",
        "fec0::1234",
        "100::abcd",
    ] {
        let ip: std::net::Ipv6Addr = s.parse().unwrap();
        assert!(is_blocked_ipv6(ip), "expected {s} blocked");
    }
    for s in [
        "2001:4860:4860::8888",
        "2606:4700:4700::1111",
        "64:ff9b:2::1",
    ] {
        let ip: std::net::Ipv6Addr = s.parse().unwrap();
        assert!(!is_blocked_ipv6(ip), "expected {s} allowed");
    }
}
