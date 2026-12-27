// Test-only integration crate: fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use subscription::{
    DownloadError, DownloadOptions, ProfileEditPatch, ProfileService, ProfileStore,
    SubscriptionDownloader, SubscriptionError, SubscriptionUpdatePolicy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const BODY_YAML: &str = "proxies:\n  - {name: A, type: direct}\nrules:\n  - MATCH,DIRECT\n";

#[derive(Clone, Debug)]
struct RecordedReq {
    first_line: String,
    user_agent: Option<String>,
}

struct TestServer {
    pub port: u16,
    pub requests: Arc<Mutex<Vec<RecordedReq>>>,
    pub status: Arc<Mutex<u16>>,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(initial_status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests: Arc<Mutex<Vec<RecordedReq>>> = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(Mutex::new(initial_status));
        let req_c = requests.clone();
        let status_c = status.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let req_c = req_c.clone();
                let status_c = status_c.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut read_total = 0usize;
                    while read_total < buf.len() {
                        let Ok(n) = tokio::time::timeout(
                            Duration::from_secs(2),
                            stream.read(&mut buf[read_total..]),
                        )
                        .await
                        .unwrap_or(Ok(0)) else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        read_total += n;
                        if buf[..read_total].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&buf[..read_total]).into_owned();
                    let first_line = text.lines().next().unwrap_or("").to_string();
                    let user_agent = text.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("user-agent")
                            .then(|| v.trim().to_string())
                    });
                    req_c.lock().unwrap().push(RecordedReq {
                        first_line,
                        user_agent,
                    });
                    let status = *status_c.lock().unwrap();
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let body = if status == 200 { BODY_YAML } else { "denied" };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        Self {
            port,
            requests,
            status,
            task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn hits(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn last_ua(&self) -> Option<String> {
        self.requests
            .lock()
            .unwrap()
            .last()
            .and_then(|r| r.user_agent.clone())
    }

    fn count_containing(&self, needle: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.first_line.contains(needle))
            .count()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn downloader() -> SubscriptionDownloader {
    SubscriptionDownloader::new(DownloadOptions {
        allow_private_addresses: true,
        connect_timeout: Duration::from_millis(500),
        total_timeout: Duration::from_secs(2),
        ..DownloadOptions::default()
    })
    .unwrap()
}

#[tokio::test]
async fn download_policy_direct_proxy_and_auto_honor_ua_and_transport() {
    let direct_target = TestServer::start(200).await;
    let proxy_server = TestServer::start(200).await;
    let store_dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(store_dir.path());

    let direct_dl = downloader();
    let make_proxy_dl = || {
        SubscriptionDownloader::via_local_proxy(
            DownloadOptions {
                allow_private_addresses: true,
                connect_timeout: Duration::from_millis(500),
                total_timeout: Duration::from_secs(2),
                ..DownloadOptions::default()
            },
            proxy_server.port,
        )
        .unwrap()
    };

    let service =
        ProfileService::new(store, direct_dl).with_proxy_fallback_downloader(make_proxy_dl());

    use subscription::RemoteFetchRequest;
    let url = direct_target.url("/sub?token=SecretQuery123");
    let req = RemoteFetchRequest {
        profile_id: None,
        name_hint: "policy",
        url: &url,
    };

    service
        .download_remote_with_policy(
            &req,
            Some("CustomUA/Direct"),
            SubscriptionUpdatePolicy::Direct,
            None,
        )
        .await
        .unwrap();
    assert_eq!(direct_target.hits(), 1);
    assert_eq!(direct_target.last_ua().as_deref(), Some("CustomUA/Direct"));
    assert_eq!(proxy_server.hits(), 0);

    *direct_target.status.lock().unwrap() = 503;
    let err = service
        .download_remote_with_policy(
            &req,
            Some("CustomUA/StrictDirect"),
            SubscriptionUpdatePolicy::Direct,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SubscriptionError::Download(DownloadError::HttpStatus { status: 503 })
    ));
    assert_eq!(
        proxy_server.hits(),
        0,
        "strict Direct policy must not fall back to proxy"
    );
    assert!(!format!("{err:?}").contains("SecretQuery123"));

    service
        .download_remote_with_policy(
            &req,
            Some("CustomUA/ViaProxy"),
            SubscriptionUpdatePolicy::Proxy,
            None,
        )
        .await
        .unwrap();
    assert_eq!(proxy_server.hits(), 1);
    assert_eq!(proxy_server.last_ua().as_deref(), Some("CustomUA/ViaProxy"));
    assert!(
        proxy_server.count_containing("/sub") == 1,
        "proxy should receive forwarded request line"
    );

    *direct_target.status.lock().unwrap() = 200;
    service
        .download_remote_with_policy(&req, None, SubscriptionUpdatePolicy::Auto, None)
        .await
        .unwrap();
    assert_eq!(direct_target.hits(), 3);
    assert_eq!(direct_target.last_ua().as_deref(), Some("mihomo"));
    assert_eq!(
        proxy_server.hits(),
        1,
        "Auto policy with healthy direct target must not hit proxy"
    );

    *direct_target.status.lock().unwrap() = 500;
    service
        .download_remote_with_policy(&req, None, SubscriptionUpdatePolicy::Auto, None)
        .await
        .unwrap();
    assert_eq!(
        proxy_server.hits(),
        2,
        "Auto policy falls back to proxy on 5xx"
    );

    let no_proxy_service = ProfileService::new(ProfileStore::new(store_dir.path()), downloader());
    let proxy_unavail_err = no_proxy_service
        .download_remote_with_policy(&req, None, SubscriptionUpdatePolicy::Proxy, None)
        .await
        .unwrap_err();
    assert!(matches!(
        proxy_unavail_err,
        SubscriptionError::Download(DownloadError::ProxyUnavailable)
    ));
}

#[tokio::test]
async fn edit_profile_then_explicit_refresh_uses_new_url_ua_and_policy_without_implicit_fetch() {
    let server_a = TestServer::start(200).await;
    let server_b = TestServer::start(200).await;
    let store_dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(store_dir.path());
    let service = ProfileService::new(store.clone(), downloader());

    let initial = service
        .refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "Initial",
                url: &server_a.url("/first?token=FirstSecretToken"),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(server_a.hits(), 1);

    let edited = service
        .edit_profile(
            &initial.profile_id,
            &ProfileEditPatch {
                name: Some("EditedRemote".to_string()),
                url: Some(server_b.url("/second?token=SecondSecretToken")),
                user_agent: Some("EditedUA/2.0".to_string()),
                update_policy: Some(SubscriptionUpdatePolicy::Direct),
            },
        )
        .unwrap();
    assert_eq!(edited.id, initial.profile_id);
    assert_eq!(server_a.hits(), 1, "edit must not fetch old URL");
    assert_eq!(server_b.hits(), 0, "edit must not fetch new URL implicitly");

    let reloaded = store.find_profile(&initial.profile_id).unwrap().unwrap();
    assert_eq!(reloaded.name, "EditedRemote");
    assert_eq!(reloaded.user_agent.as_deref(), Some("EditedUA/2.0"));

    let refreshed = service
        .refresh_profile(&initial.profile_id, None)
        .await
        .unwrap();
    assert_eq!(refreshed.profile_id, initial.profile_id);
    assert_ne!(refreshed.source_revision, initial.source_revision);
    assert_eq!(server_b.hits(), 1);
    assert_eq!(server_b.last_ua().as_deref(), Some("EditedUA/2.0"));
    assert_eq!(server_a.hits(), 1);

    let before_url = store
        .find_profile(&initial.profile_id)
        .unwrap()
        .unwrap()
        .url;
    let bad = service.edit_profile(
        &initial.profile_id,
        &ProfileEditPatch {
            url: Some(format!("file:///{}", store_dir.path().display())),
            ..ProfileEditPatch::default()
        },
    );
    assert!(matches!(bad, Err(SubscriptionError::InvalidProfileEdit(_))));
    assert_eq!(
        store
            .find_profile(&initial.profile_id)
            .unwrap()
            .unwrap()
            .url,
        before_url
    );
}
