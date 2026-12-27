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

struct GatedRoutes {
    port: u16,
    hits: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    task: tokio::task::JoinHandle<()>,
}

impl GatedRoutes {
    fn url(&self, path_and_query: &str) -> String {
        format!("http://127.0.0.1:{}{path_and_query}", self.port)
    }

    fn path_hits(&self, key: &str) -> usize {
        self.hits.lock().unwrap().get(key).copied().unwrap_or(0)
    }

    async fn wait_for_hits(&self, key: &str, expected: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.path_hits(key) < expected {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for route hits >= {expected}"));
    }
}

impl Drop for GatedRoutes {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type GatedRouteMap =
    Arc<Mutex<std::collections::HashMap<String, (String, tokio::sync::watch::Receiver<bool>)>>>;

async fn start_routed_server(
    specs: Vec<(&str, String, bool)>,
) -> (
    GatedRoutes,
    std::collections::HashMap<String, tokio::sync::watch::Sender<bool>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits: Arc<Mutex<std::collections::HashMap<String, usize>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let mut routes_map = std::collections::HashMap::new();
    let mut senders = std::collections::HashMap::new();
    for (key, body, open) in specs {
        let (tx, rx) = tokio::sync::watch::channel(open);
        routes_map.insert(key.to_string(), (body, rx));
        senders.insert(key.to_string(), tx);
    }
    let routes: GatedRouteMap = Arc::new(Mutex::new(routes_map));
    let hits_c = hits.clone();
    let routes_c = routes.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits_c = hits_c.clone();
            let routes_c = routes_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut total = 0usize;
                while total < buf.len() {
                    let n = match tokio::time::timeout(
                        Duration::from_secs(3),
                        stream.read(&mut buf[total..]),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => break,
                    };
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf[..total]).into_owned();
                let target = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let key = target.split('?').next().unwrap_or("/").to_string();
                *hits_c.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
                let found = routes_c.lock().unwrap().get(&key).cloned();
                if let Some((body, mut gate)) = found {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(10), gate.wait_for(|open| *open))
                            .await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\nConnection: close\r\nprofile-title: ServerHeaderTitle\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });
    (GatedRoutes { port, hits, task }, senders)
}

fn body_marker(marker: &str) -> String {
    format!(
        "proxies:\n  - {{name: {marker}, type: direct}}\nproxy-groups:\n  - {{name: Proxy, type: select, proxies: [{marker}]}}\nrules:\n  - MATCH,Proxy\n"
    )
}

fn revision_file_count(root: &std::path::Path, profile_id: &str) -> usize {
    let store = ProfileStore::new(root);
    let Ok(dir) = store.paths().revisions_dir(profile_id) else {
        return 0;
    };
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("yaml"))
        .count()
}

#[tokio::test]
async fn store_refresh_token_guard_blocks_out_of_order_and_metadata_changes() {
    use subscription::{NormalizedSubscription, SubscriptionMetadata};
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let norm: NormalizedSubscription = subscription::parse_subscription(
        body_marker("M1").as_bytes(),
        &subscription::ParseLimits::default(),
    )
    .unwrap();
    let norm_b: NormalizedSubscription = subscription::parse_subscription(
        body_marker("M2").as_bytes(),
        &subscription::ParseLimits::default(),
    )
    .unwrap();
    let pid = uuid::Uuid::new_v4().to_string();
    let url_a = "https://example.invalid/a?token=TokenAsecret99";
    let stored = store
        .save_source_revision(
            &pid,
            "Initial",
            subscription::ProfileKind::Remote,
            Some(url_a),
            &norm,
            &SubscriptionMetadata::default(),
        )
        .unwrap();
    store
        .commit_active_revision(&pid, &stored.source_revision, true)
        .unwrap();
    let e0 = store.find_profile(&pid).unwrap().unwrap();
    let t0 = subscription::ProfileRefreshToken {
        metadata_revision: e0.metadata_revision,
        url: url_a.to_string(),
    };
    assert!(!format!("{t0:?}").contains("TokenAsecret99"));

    store
        .save_refreshed_source_revision(
            &pid,
            "Initial",
            url_a,
            &norm_b,
            &SubscriptionMetadata::default(),
            &t0,
        )
        .unwrap();
    let after_first = store.find_profile(&pid).unwrap().unwrap();
    assert!(after_first.metadata_revision > e0.metadata_revision);
    let rev_count = revision_file_count(dir.path(), &pid);

    let stale_err = store
        .save_refreshed_source_revision(
            &pid,
            "Initial",
            url_a,
            &norm_b,
            &SubscriptionMetadata::default(),
            &t0,
        )
        .unwrap_err();
    assert!(matches!(stale_err, SubscriptionError::StaleRefresh));
    assert!(!format!("{stale_err:?}").contains("TokenAsecret99"));
    assert_eq!(revision_file_count(dir.path(), &pid), rev_count);

    let token_after_edit = {
        let cur = store.find_profile(&pid).unwrap().unwrap();
        subscription::ProfileRefreshToken {
            metadata_revision: cur.metadata_revision,
            url: cur.url.unwrap(),
        }
    };
    store
        .edit_profile(
            &pid,
            &ProfileEditPatch {
                url: Some("https://example.invalid/b?token=TokenBsecret88".to_string()),
                name: Some("EditedName".to_string()),
                ..ProfileEditPatch::default()
            },
        )
        .unwrap();
    let err = store
        .save_refreshed_source_revision(
            &pid,
            "Initial",
            url_a,
            &norm,
            &SubscriptionMetadata::default(),
            &token_after_edit,
        )
        .unwrap_err();
    assert!(matches!(err, SubscriptionError::StaleRefresh));
    let cur = store.find_profile(&pid).unwrap().unwrap();
    assert_eq!(cur.name, "EditedName");
    assert!(cur.metadata_revision > token_after_edit.metadata_revision);
    assert!(cur.url.as_deref().unwrap().contains("/b"));
    assert_eq!(cur.active_revision, after_first.active_revision);

    let cur_now = store.find_profile(&pid).unwrap().unwrap();
    let t_iv = subscription::ProfileRefreshToken {
        metadata_revision: cur_now.metadata_revision,
        url: cur_now.url.clone().unwrap(),
    };
    store.set_user_interval(&pid, Some(12)).unwrap();
    assert!(matches!(
        store.save_refreshed_source_revision(
            &pid,
            "Initial",
            &cur_now.url.clone().unwrap(),
            &norm,
            &SubscriptionMetadata::default(),
            &t_iv
        ),
        Err(SubscriptionError::StaleRefresh)
    ));

    let cur_now2 = store.find_profile(&pid).unwrap().unwrap();
    let t_au = subscription::ProfileRefreshToken {
        metadata_revision: cur_now2.metadata_revision,
        url: cur_now2.url.clone().unwrap(),
    };
    store.set_auto_update(&pid, false).unwrap();
    assert!(matches!(
        store.save_refreshed_source_revision(
            &pid,
            "Initial",
            &cur_now2.url.clone().unwrap(),
            &norm,
            &SubscriptionMetadata::default(),
            &t_au
        ),
        Err(SubscriptionError::StaleRefresh)
    ));
}

#[tokio::test]
async fn direct_profile_service_refresh_profile_discards_stale_on_edit_or_delete() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let (server, gates) = start_routed_server(vec![
        ("/sub-a", body_marker("FromRouteA"), true),
        ("/sub-b", body_marker("FromRouteB"), true),
    ])
    .await;
    let service = Arc::new(ProfileService::new(store.clone(), downloader()));

    let initial = service
        .refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "Initial",
                url: &server.url("/sub-a?token=UrlATokenSecret11"),
            },
            None,
        )
        .await
        .unwrap();
    let pid = initial.profile_id.clone();
    store
        .commit_active_revision(&pid, &initial.source_revision, true)
        .unwrap();
    let active_before = store.load_profiles().unwrap().active_profile_id;
    assert_eq!(active_before.as_deref(), Some(pid.as_str()));

    let _ = gates.get("/sub-a").unwrap().send(false);
    let base_a1 = server.path_hits("/sub-a");
    let s2 = service.clone();
    let pid2 = pid.clone();
    let task = tokio::spawn(async move { s2.refresh_profile(&pid2, None).await });
    server.wait_for_hits("/sub-a", base_a1 + 1).await;

    service
        .edit_profile(
            &pid,
            &ProfileEditPatch {
                url: Some(server.url("/sub-b?token=UrlBTokenSecret22")),
                name: Some("EditedNameB".to_string()),
                user_agent: Some("EditedUA/7".to_string()),
                update_policy: Some(SubscriptionUpdatePolicy::Direct),
            },
        )
        .unwrap();
    let entry_after_edit = store.find_profile(&pid).unwrap().unwrap();
    let revs_after_edit = revision_file_count(dir.path(), &pid);

    let _ = gates.get("/sub-a").unwrap().send(true);
    let res = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("refresh task completes")
        .unwrap();
    assert!(
        matches!(res, Err(SubscriptionError::StaleRefresh)),
        "got {res:?}"
    );

    let after = store.find_profile(&pid).unwrap().unwrap();
    assert_eq!(after.metadata_revision, entry_after_edit.metadata_revision);
    assert_eq!(after.url, entry_after_edit.url);
    assert_eq!(after.name, "EditedNameB");
    assert_eq!(after.user_agent.as_deref(), Some("EditedUA/7"));
    assert_eq!(after.active_revision, entry_after_edit.active_revision);
    assert_eq!(
        store.load_profiles().unwrap().active_profile_id,
        active_before
    );
    assert_eq!(revision_file_count(dir.path(), &pid), revs_after_edit);

    // Inactive profile interleaving: URL edit must survive and profile must not become active.
    let second = service
        .refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "InactiveInit",
                url: &server.url("/sub-a?token=InactiveUrlAToken"),
            },
            None,
        )
        .await
        .unwrap();
    let pid_inactive = second.profile_id.clone();
    assert_eq!(
        store.load_profiles().unwrap().active_profile_id,
        active_before
    );
    let _ = gates.get("/sub-a").unwrap().send(false);
    let base_a_in = server.path_hits("/sub-a");
    let s_in = service.clone();
    let pid_in_c = pid_inactive.clone();
    let in_task = tokio::spawn(async move { s_in.refresh_profile(&pid_in_c, None).await });
    server.wait_for_hits("/sub-a", base_a_in + 1).await;
    service
        .edit_profile(
            &pid_inactive,
            &ProfileEditPatch {
                url: Some(server.url("/sub-b?token=InactiveUrlBToken")),
                name: Some("InactiveEdited".to_string()),
                ..ProfileEditPatch::default()
            },
        )
        .unwrap();
    let in_after_edit = store.find_profile(&pid_inactive).unwrap().unwrap();
    let in_revs = revision_file_count(dir.path(), &pid_inactive);
    let _ = gates.get("/sub-a").unwrap().send(true);
    let in_res = tokio::time::timeout(Duration::from_secs(5), in_task)
        .await
        .expect("inactive refresh task completes")
        .unwrap();
    assert!(matches!(in_res, Err(SubscriptionError::StaleRefresh)));
    let in_after = store.find_profile(&pid_inactive).unwrap().unwrap();
    assert_eq!(in_after.metadata_revision, in_after_edit.metadata_revision);
    assert_eq!(in_after.url, in_after_edit.url);
    assert_eq!(in_after.name, "InactiveEdited");
    assert!(in_after.active_revision.is_none());
    assert_eq!(revision_file_count(dir.path(), &pid_inactive), in_revs);
    assert_eq!(
        store.load_profiles().unwrap().active_profile_id,
        active_before
    );

    // Deletion interleaving for a fresh active profile.
    let del_init = service
        .refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "DeleteTarget",
                url: &server.url("/sub-a?token=DelTargetInitToken"),
            },
            None,
        )
        .await
        .unwrap();
    let del_pid = del_init.profile_id.clone();
    store
        .commit_active_revision(&del_pid, &del_init.source_revision, true)
        .unwrap();
    let _ = gates.get("/sub-a").unwrap().send(false);
    let base_a_del = server.path_hits("/sub-a");
    let s3 = service.clone();
    let del_pid_c = del_pid.clone();
    let del_task = tokio::spawn(async move { s3.refresh_profile(&del_pid_c, None).await });
    server.wait_for_hits("/sub-a", base_a_del + 1).await;
    store.delete_profile(&del_pid).unwrap();
    let _ = gates.get("/sub-a").unwrap().send(true);
    let del_res = tokio::time::timeout(Duration::from_secs(5), del_task)
        .await
        .expect("delete-interleaved refresh completes")
        .unwrap();
    assert!(
        matches!(
            del_res,
            Err(SubscriptionError::Store(
                core_manager::StoreError::ProfileNotFound { .. }
            ))
        ),
        "expected ProfileNotFound after delete, got {del_res:?}"
    );
    assert!(store.find_profile(&del_pid).unwrap().is_none());
    assert_ne!(
        store.load_profiles().unwrap().active_profile_id.as_deref(),
        Some(del_pid.as_str())
    );
}

#[tokio::test]
async fn generic_refresh_remote_existing_profile_rejects_stale_after_edit() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let (server, gates) = start_routed_server(vec![
        ("/ga", body_marker("GenA"), true),
        ("/gb", body_marker("GenB"), true),
        ("/gc", body_marker("GenC"), false),
    ])
    .await;
    let service = Arc::new(ProfileService::new(store.clone(), downloader()));

    // Active profile with same-URL generic refresh racing an edit to URL B.
    let init_a = service
        .refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "InitA",
                url: &server.url("/ga?token=GenInitTokenA"),
            },
            None,
        )
        .await
        .unwrap();
    let pid_a = init_a.profile_id.clone();
    store
        .commit_active_revision(&pid_a, &init_a.source_revision, true)
        .unwrap();
    let url_b = server.url("/gb?token=GenEditedTokenB");
    let url_a_same = server.url("/ga?token=GenRefreshUrlA");

    let _ = gates.get("/ga").unwrap().send(false);
    let base_ga = server.path_hits("/ga");
    let s1 = service.clone();
    let pid_a_c = pid_a.clone();
    let t1 = tokio::spawn(async move {
        s1.refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: Some(&pid_a_c),
                name_hint: "RefreshNameA",
                url: &url_a_same,
            },
            None,
        )
        .await
    });
    server.wait_for_hits("/ga", base_ga + 1).await;
    service
        .edit_profile(
            &pid_a,
            &ProfileEditPatch {
                url: Some(url_b.clone()),
                name: Some("EditedNameB".to_string()),
                ..ProfileEditPatch::default()
            },
        )
        .unwrap();
    let mr_after_edit = store
        .find_profile(&pid_a)
        .unwrap()
        .unwrap()
        .metadata_revision;
    let revs_after_edit = revision_file_count(dir.path(), &pid_a);
    let _ = gates.get("/ga").unwrap().send(true);
    let r1 = tokio::time::timeout(Duration::from_secs(5), t1)
        .await
        .expect("generic refresh task 1 resolves")
        .unwrap();
    assert!(
        matches!(r1, Err(SubscriptionError::StaleRefresh)),
        "got {r1:?}"
    );
    let after_a = store.find_profile(&pid_a).unwrap().unwrap();
    assert_eq!(after_a.url.as_deref(), Some(url_b.as_str()));
    assert_eq!(after_a.name, "EditedNameB");
    assert_eq!(after_a.metadata_revision, mr_after_edit);
    assert_eq!(
        after_a.active_revision,
        Some(init_a.source_revision.clone())
    );
    assert_eq!(revision_file_count(dir.path(), &pid_a), revs_after_edit);

    // Inactive profile with cross-URL generic refresh (request.url = /gc != stored URL /gb)
    // racing an edit; pre-fetch token tracks stored entry.url, not the new target URL.
    let init_b = service
        .refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "InitB",
                url: &url_b,
            },
            None,
        )
        .await
        .unwrap();
    let pid_b = init_b.profile_id.clone();
    let active_id_before = store.load_profiles().unwrap().active_profile_id;
    let _ = gates.get("/gc").unwrap().send(false);
    let base_gc = server.path_hits("/gc");
    let s2 = service.clone();
    let pid_b_c = pid_b.clone();
    let url_c = server.url("/gc?token=GenTargetCToken");
    let t2 = tokio::spawn(async move {
        s2.refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: Some(&pid_b_c),
                name_hint: "CrossRefresh",
                url: &url_c,
            },
            None,
        )
        .await
    });
    server.wait_for_hits("/gc", base_gc + 1).await;
    service
        .edit_profile(
            &pid_b,
            &ProfileEditPatch {
                name: Some("EditedDuringCross".to_string()),
                ..ProfileEditPatch::default()
            },
        )
        .unwrap();
    let mr_b_edit = store
        .find_profile(&pid_b)
        .unwrap()
        .unwrap()
        .metadata_revision;
    let revs_b_edit = revision_file_count(dir.path(), &pid_b);
    let _ = gates.get("/gc").unwrap().send(true);
    let r2 = tokio::time::timeout(Duration::from_secs(5), t2)
        .await
        .expect("cross-URL generic refresh resolves")
        .unwrap();
    assert!(matches!(r2, Err(SubscriptionError::StaleRefresh)));
    let after_b = store.find_profile(&pid_b).unwrap().unwrap();
    assert_eq!(after_b.name, "EditedDuringCross");
    assert_eq!(after_b.url.as_deref(), Some(url_b.as_str()));
    assert_eq!(after_b.metadata_revision, mr_b_edit);
    assert!(after_b.active_revision.is_none());
    assert_eq!(revision_file_count(dir.path(), &pid_b), revs_b_edit);
    assert_eq!(
        store.load_profiles().unwrap().active_profile_id,
        active_id_before
    );

    // Control check: cross-URL refresh_remote WITHOUT an intervening edit still succeeds and
    // updates entry.url to request.url (token captures pre-fetch stored entry.url).
    let r3 = service
        .refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: Some(&pid_b),
                name_hint: "CrossRefreshNoEdit",
                url: &server.url("/gc?token=GenTargetCNoEditToken"),
            },
            None,
        )
        .await
        .unwrap();
    let after_ok = store.find_profile(&pid_b).unwrap().unwrap();
    assert_eq!(
        after_ok.url.as_deref(),
        Some(server.url("/gc?token=GenTargetCNoEditToken").as_str())
    );
    assert_ne!(r3.source_revision, init_b.source_revision);
}

#[tokio::test]
async fn overlapping_generic_refresh_remote_only_one_token_winner_persists() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let (server, gates) = start_routed_server(vec![
        ("/ov-seed", body_marker("Seed"), true),
        ("/ov1", body_marker("OverlapOne"), false),
        ("/ov2", body_marker("OverlapTwo"), false),
    ])
    .await;
    let service = Arc::new(ProfileService::new(store.clone(), downloader()));

    let init = service
        .refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "Seed",
                url: &server.url("/ov-seed?token=SeedToken"),
            },
            None,
        )
        .await
        .unwrap();
    let pid = init.profile_id.clone();
    store
        .commit_active_revision(&pid, &init.source_revision, true)
        .unwrap();
    let revs_initial = revision_file_count(dir.path(), &pid);
    let active_before = store.load_profiles().unwrap().active_profile_id;

    let url1 = server.url("/ov1?token=OverlapOneSecret");
    let url2 = server.url("/ov2?token=OverlapTwoSecret");
    let s1 = service.clone();
    let p1 = pid.clone();
    let t1 = tokio::spawn(async move {
        s1.refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: Some(&p1),
                name_hint: "One",
                url: &url1,
            },
            None,
        )
        .await
    });
    let s2 = service.clone();
    let p2 = pid.clone();
    let url2_for_task = url2.clone();
    let t2 = tokio::spawn(async move {
        s2.refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: Some(&p2),
                name_hint: "Two",
                url: &url2_for_task,
            },
            None,
        )
        .await
    });
    server.wait_for_hits("/ov1", 1).await;
    server.wait_for_hits("/ov2", 1).await;

    // R2 completes first and commits at token T0, advancing the token.
    let _ = gates.get("/ov2").unwrap().send(true);
    let r2 = tokio::time::timeout(Duration::from_secs(5), t2)
        .await
        .expect("R2 resolves")
        .unwrap()
        .expect("R2 commits");
    let after_r2 = store.find_profile(&pid).unwrap().unwrap();
    assert_eq!(after_r2.url.as_deref(), Some(url2.as_str()));

    // R1 (captured same T0 before either completed) must now be rejected as stale.
    let _ = gates.get("/ov1").unwrap().send(true);
    let r1 = tokio::time::timeout(Duration::from_secs(5), t1)
        .await
        .expect("R1 resolves")
        .unwrap();
    assert!(
        matches!(r1, Err(SubscriptionError::StaleRefresh)),
        "got {r1:?}"
    );

    let after_r1 = store.find_profile(&pid).unwrap().unwrap();
    assert_eq!(after_r1.url.as_deref(), Some(url2.as_str()));
    assert_eq!(after_r1.metadata_revision, after_r2.metadata_revision);
    assert_eq!(after_r1.active_revision, after_r2.active_revision);
    assert_eq!(
        after_r1.active_revision.as_deref(),
        Some(init.source_revision.as_str())
    );
    assert_eq!(
        store.load_profiles().unwrap().active_profile_id,
        active_before
    );
    assert_eq!(revision_file_count(dir.path(), &pid), revs_initial + 1);
    assert!(r2.source_revision != init.source_revision);
}

#[tokio::test]
async fn public_tokenless_persist_downloaded_rejects_existing_profile_without_writes() {
    use core_manager::atomic_write::backup_path;

    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let (server, _gates) = start_routed_server(vec![
        ("/tk-seed", body_marker("TokenSeed"), true),
        ("/tk-dl", body_marker("DownloadedBody"), true),
    ])
    .await;
    let service = ProfileService::new(store.clone(), downloader());
    let seed = service
        .refresh_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "Seed",
                url: &server.url("/tk-seed?token=SeedToken"),
            },
            None,
        )
        .await
        .unwrap();
    let pid = seed.profile_id.clone();
    let entry_before = store.find_profile(&pid).unwrap().unwrap();

    let downloaded = service
        .download_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "dl",
                url: &server.url("/tk-dl?token=DownloadTokenlessSecret"),
            },
            None,
        )
        .await
        .unwrap();

    let downloaded2 = service
        .download_remote(
            &subscription::RemoteFetchRequest {
                profile_id: None,
                name_hint: "dl2",
                url: &server.url("/tk-dl?token=DownloadTokenlessSecret2"),
            },
            None,
        )
        .await
        .unwrap();

    let json_path = store.paths().profiles_json();
    let bak_path = backup_path(&json_path);
    let json_before = std::fs::read(&json_path).unwrap();
    let bak_before = std::fs::read(&bak_path).ok();
    let revs_before = revision_file_count(dir.path(), &pid);

    let req_existing = subscription::RemoteFetchRequest {
        profile_id: Some(&pid),
        name_hint: "AttemptOverwrite",
        url: &server.url("/tk-dl?token=ExistingUrlTokenSecret"),
    };
    let err = service
        .persist_downloaded(&req_existing, downloaded)
        .unwrap_err();
    assert!(
        matches!(err, SubscriptionError::MissingRefreshToken),
        "got {err:?}"
    );
    assert!(!err.to_string().contains("ExistingUrlTokenSecret"));
    assert!(!format!("{err:?}").contains("ExistingUrlTokenSecret"));
    assert!(
        !format!("{err:?}").contains("AttemptOverwrite")
            || !err.to_string().contains("ExistingUrlTokenSecret")
    );

    let err2 = service
        .persist_downloaded_with_token(&req_existing, downloaded2, None)
        .unwrap_err();
    assert!(matches!(err2, SubscriptionError::MissingRefreshToken));
    assert_eq!(std::fs::read(&json_path).unwrap(), json_before);
    assert_eq!(std::fs::read(&bak_path).ok(), bak_before);
    assert_eq!(revision_file_count(dir.path(), &pid), revs_before);
    let entry_after = store.find_profile(&pid).unwrap().unwrap();
    assert_eq!(entry_after, entry_before);
    assert_eq!(entry_after.url, entry_before.url);
    assert_eq!(
        entry_after.metadata_revision,
        entry_before.metadata_revision
    );
}
