// Test-only integration crate: fixture helpers outside #[test] use unwrap.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use core_manager::geo::{GEO_FILE_NAMES, sha256_hex};
use serde_json::json;
use subscription::geo_update::{
    GeoSourceEndpoints, GeoUpdateError, download_verified_geo_bundle, parse_branch_commit_json,
    parse_verified_release_manifest, validate_immutable_prod_raw_url,
};
use subscription::{DownloadOptions, SubscriptionUpdatePolicy, default_geo_download_options};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
struct MockReply {
    status: u16,
    location: Option<String>,
    content_type: String,
    body: Vec<u8>,
    declared_len: Option<usize>,
}

impl MockReply {
    fn ok_json(value: &serde_json::Value) -> Self {
        Self {
            status: 200,
            location: None,
            content_type: "application/json".to_owned(),
            body: serde_json::to_vec(value).unwrap(),
            declared_len: None,
        }
    }

    fn ok_bytes(body: &[u8]) -> Self {
        Self {
            status: 200,
            location: None,
            content_type: "application/octet-stream".to_owned(),
            body: body.to_vec(),
            declared_len: None,
        }
    }

    fn redirect(location: &str) -> Self {
        Self {
            status: 302,
            location: Some(location.to_owned()),
            content_type: "text/plain".to_owned(),
            body: Vec::new(),
            declared_len: None,
        }
    }
}

#[derive(Default)]
struct MockState {
    routes: HashMap<String, MockReply>,
    hits: Vec<String>,
}

struct MockServer {
    base_url: String,
    port: u16,
    state: Arc<Mutex<MockState>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockServer {
    fn url(&self) -> String {
        self.base_url.clone()
    }

    fn set(&self, path: &str, reply: MockReply) {
        self.state
            .lock()
            .unwrap()
            .routes
            .insert(path.to_owned(), reply);
    }

    fn hits(&self) -> Vec<String> {
        self.state.lock().unwrap().hits.clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn extract_request_path(target: &str) -> String {
    if let Ok(u) = url::Url::parse(target)
        && matches!(u.scheme(), "http" | "https")
        && u.host_str().is_some()
    {
        let mut out = u.path().to_owned();
        if let Some(q) = u.query() {
            out.push('?');
            out.push_str(q);
        }
        return out;
    }
    target.to_owned()
}

async fn spawn_mock_server() -> MockServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");
    let state = Arc::new(Mutex::new(MockState::default()));
    let state_task = state.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state_conn = state_task.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(1024);
                let mut tmp = [0u8; 2048];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    if buf.len() > 16 * 1024 {
                        return;
                    }
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let _ = head_end;
                let first_line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                let mut parts = first_line.split_whitespace();
                let _method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("").to_owned();
                let path = extract_request_path(&target);
                let reply = {
                    let mut st = state_conn.lock().unwrap();
                    st.hits.push(target.clone());
                    st.routes.get(&path).cloned()
                };
                let reply = reply.unwrap_or(MockReply {
                    status: 404,
                    location: None,
                    content_type: "text/plain".to_owned(),
                    body: b"not found".to_vec(),
                    declared_len: None,
                });
                let reason = match reply.status {
                    200 => "OK",
                    302 => "Found",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    502 => "Bad Gateway",
                    _ => "Status",
                };
                let mut head = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: {}\r\n",
                    reply.status, reason, reply.content_type
                );
                if let Some(loc) = &reply.location {
                    head.push_str(&format!("Location: {loc}\r\n"));
                }
                let declared = reply.declared_len.unwrap_or(reply.body.len());
                head.push_str(&format!(
                    "Content-Length: {declared}\r\nConnection: close\r\n\r\n"
                ));
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&reply.body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    MockServer {
        base_url,
        port,
        state,
        task,
    }
}

fn make_geo_bytes(name: &str, seed: u8) -> Vec<u8> {
    let len = 12 * 1024usize;
    let mut out = Vec::with_capacity(len);
    let mut state = u32::from(seed).wrapping_add(123);
    for _ in 0..len {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        out.push((state >> 24) as u8);
    }
    if name == "geosite.dat" {
        out[0] = 0x0A;
        out[1] = 0x20;
        out[2] = 0x08;
        out[3] = 0x01;
    } else {
        let marker = b"\xab\xcd\xefMaxMind.com";
        let at = len - 256;
        out[at..at + marker.len()].copy_from_slice(marker);
    }
    out
}

struct Fixture {
    commit: String,
    files: Vec<(String, Vec<u8>)>,
    assets: Vec<serde_json::Value>,
}

fn make_fixture(commit_hex_char: char, seed: u8) -> Fixture {
    let commit = commit_hex_char.to_string().repeat(40);
    let files: Vec<(String, Vec<u8>)> = GEO_FILE_NAMES
        .iter()
        .map(|n| ((*n).to_owned(), make_geo_bytes(n, seed)))
        .collect();
    let assets = files
        .iter()
        .enumerate()
        .map(|(i, (name, bytes))| {
            json!({
                "id": 1000 + i,
                "name": name,
                "size": bytes.len(),
                "digest": format!("sha256:{}", sha256_hex(bytes)),
                "state": "uploaded",
                "browser_download_url": format!("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/{name}"),
            })
        })
        .collect();
    Fixture {
        commit,
        files,
        assets,
    }
}

fn install_standard_routes(server: &MockServer, fx: &Fixture) {
    server.set(
        "/branches/release",
        MockReply::ok_json(&json!({
            "name": "release",
            "commit": { "sha": fx.commit }
        })),
    );
    let mut prerelease = fx.assets.clone();
    for a in &mut prerelease {
        a["id"] = json!(9001);
    }
    let releases = json!([
        {
            "id": 900,
            "tag_name": "draft-tag",
            "draft": true,
            "prerelease": false,
            "assets": fx.assets,
        },
        {
            "id": 800,
            "tag_name": "pre-tag",
            "draft": false,
            "prerelease": true,
            "assets": prerelease,
        },
        {
            "id": 700,
            "tag_name": "latest",
            "draft": false,
            "prerelease": false,
            "assets": fx.assets,
        }
    ]);
    server.set("/releases?per_page=10", MockReply::ok_json(&releases));
    for (name, bytes) in &fx.files {
        server.set(
            &format!("/{}/{}", fx.commit, name),
            MockReply::ok_bytes(bytes),
        );
    }
}

fn fast_options() -> DownloadOptions {
    DownloadOptions {
        connect_timeout: std::time::Duration::from_millis(800),
        total_timeout: std::time::Duration::from_secs(4),
        ..default_geo_download_options()
    }
}

fn closed_local_port() -> u16 {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    assert!(p >= 1024);
    p
}

#[tokio::test]
async fn direct_download_binds_commit_asset_digests_and_skips_mutable_urls() {
    let server = spawn_mock_server().await;
    let fx = make_fixture('a', 7);
    install_standard_routes(&server, &fx);
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url()).unwrap();

    let bundle = download_verified_geo_bundle(
        &ep,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        None,
    )
    .await
    .expect("valid direct bundle download");

    assert!(!bundle.via_proxy);
    assert_eq!(bundle.provenance.commit_sha, fx.commit);
    assert_eq!(bundle.provenance.release_id, Some(700));
    assert_eq!(bundle.provenance.asset_ids, vec![1000, 1001, 1002]);
    bundle.provenance.validate().unwrap();

    let hits = server.hits();
    for (name, _) in &fx.files {
        assert!(hits.contains(&format!("/{}/{}", fx.commit, name)));
    }
    assert!(hits.iter().all(|h| !h.contains(".sha256sum")));
    assert!(hits.iter().all(|h| !h.contains("releases/download")));
    assert!(hits.iter().all(|h| !h.contains("tag_name=draft")));
}

#[tokio::test]
async fn rejects_bad_digest_wrong_size_hash_and_invalid_format_even_with_matching_hash() {
    // Missing digest in all non-draft releases.
    let server = spawn_mock_server().await;
    let fx = make_fixture('b', 11);
    install_standard_routes(&server, &fx);
    let mut bad_assets = fx.assets.clone();
    bad_assets[0]["digest"] = json!(null);
    server.set(
        "/releases?per_page=10",
        MockReply::ok_json(&json!([{ "id": 700, "tag_name": "latest", "draft": false, "prerelease": false, "assets": bad_assets }])),
    );
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url()).unwrap();
    let err = download_verified_geo_bundle(
        &ep,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GeoUpdateError::NoVerifiedRelease), "{err}");

    // md5 digest algorithm must be rejected too.
    let mut md5_assets = fx.assets.clone();
    md5_assets[1]["digest"] = json!(format!("md5:{}", "0".repeat(32)));
    let md5_manifest = serde_json::to_vec(&json!([{ "id": 1, "tag_name": "v", "draft": false, "prerelease": false, "assets": md5_assets }])).unwrap();
    assert!(parse_verified_release_manifest(&md5_manifest, &fx.commit).is_err());

    // Size mismatch (actual body shorter than expected asset size, Content-Length consistent).
    let server2 = spawn_mock_server().await;
    install_standard_routes(&server2, &fx);
    let mut short_reply = MockReply::ok_bytes(&fx.files[0].1[..fx.files[0].1.len() - 64]);
    short_reply.declared_len = Some(fx.files[0].1.len() - 64);
    server2.set(&format!("/{}/geoip.metadb", fx.commit), short_reply);
    let ep2 = GeoSourceEndpoints::for_loopback_test(&server2.url()).unwrap();
    let err = download_verified_geo_bundle(
        &ep2,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GeoUpdateError::SizeMismatch { .. }), "{err}");

    // Corrupted bytes with wrong sha -> HashMismatch.
    let server3 = spawn_mock_server().await;
    install_standard_routes(&server3, &fx);
    let mut tampered = fx.files[1].1.clone();
    tampered[200] ^= 0xFF;
    server3.set(
        &format!("/{}/geosite.dat", fx.commit),
        MockReply::ok_bytes(&tampered),
    );
    let ep3 = GeoSourceEndpoints::for_loopback_test(&server3.url()).unwrap();
    let err = download_verified_geo_bundle(
        &ep3,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GeoUpdateError::HashMismatch { .. }), "{err}");

    // Corrupted format with upstream digest updated to match corrupt bytes -> FormatInvalid.
    let mut corrupt = make_geo_bytes("geoip.metadb", 99);
    let marker_at = corrupt.len() - 256;
    for b in &mut corrupt[marker_at..marker_at + 14] {
        *b = 0;
    }
    let bad_fx = Fixture {
        commit: fx.commit.clone(),
        files: vec![
            ("geoip.metadb".to_owned(), corrupt.clone()),
            fx.files[1].clone(),
            fx.files[2].clone(),
        ],
        assets: {
            let mut a = fx.assets.clone();
            a[0] = json!({
                "id": 5555,
                "name": "geoip.metadb",
                "size": corrupt.len(),
                "digest": format!("sha256:{}", sha256_hex(&corrupt)),
            });
            a
        },
    };
    let server4 = spawn_mock_server().await;
    install_standard_routes(&server4, &bad_fx);
    let ep4 = GeoSourceEndpoints::for_loopback_test(&server4.url()).unwrap();
    let err = download_verified_geo_bundle(
        &ep4,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GeoUpdateError::FormatInvalid { .. }), "{err}");
}

#[test]
fn immutable_url_and_loopback_endpoint_guards() {
    let good = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/4f81db400b04d08fc61fe1c525f1cc432fc00fb7/geoip.metadb";
    validate_immutable_prod_raw_url(good).unwrap();
    for bad in [
        "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/latest/geoip.metadb",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/4f81db400b04d08fc61fe1c525f1cc432fc00fb7/geoip.metadb.sha256sum",
        "https://user:pass@raw.githubusercontent.com/MetaCubeX/meta-rules-dat/4f81db400b04d08fc61fe1c525f1cc432fc00fb7/geoip.metadb",
        "http://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/4f81db400b04d08fc61fe1c525f1cc432fc00fb7/geoip.metadb",
        "https://evil.example.com/MetaCubeX/meta-rules-dat/4f81db400b04d08fc61fe1c525f1cc432fc00fb7/geoip.metadb",
    ] {
        assert!(
            validate_immutable_prod_raw_url(bad).is_err(),
            "accepted {bad}"
        );
    }
    for bad_base in [
        "http://localhost:8080",
        "http://10.0.0.5:8080",
        "http://0.0.0.0:8080",
        "https://127.0.0.1:8080",
        "http://user:pw@127.0.0.1:8080",
    ] {
        assert!(
            GeoSourceEndpoints::for_loopback_test(bad_base).is_err(),
            "accepted {bad_base}"
        );
    }

    let bad_branch =
        serde_json::to_vec(&json!({"name":"other","commit":{"sha":"a".repeat(40)}})).unwrap();
    assert!(parse_branch_commit_json(&bad_branch, "release").is_err());
    let bad_sha =
        serde_json::to_vec(&json!({"name":"release","commit":{"sha":"z".repeat(40)}})).unwrap();
    assert!(parse_branch_commit_json(&bad_sha, "release").is_err());
}

#[tokio::test]
async fn redirect_to_mutable_path_or_foreign_origin_is_blocked() {
    let origin = spawn_mock_server().await;
    let other = spawn_mock_server().await;
    let fx = make_fixture('c', 21);
    install_standard_routes(&origin, &fx);
    origin.set(
        &format!("/{}/geoip.metadb", fx.commit),
        MockReply::redirect(&format!("/latest/{}", "geoip.metadb")),
    );
    let ep = GeoSourceEndpoints::for_loopback_test(&origin.url()).unwrap();
    let err = download_verified_geo_bundle(
        &ep,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, GeoUpdateError::MutableSourceRejected),
        "{err}"
    );
    assert!(other.hits().is_empty());

    let origin2 = spawn_mock_server().await;
    install_standard_routes(&origin2, &fx);
    origin2.set(
        &format!("/{}/geoip.metadb", fx.commit),
        MockReply::redirect(&format!("{}/{}/geoip.metadb", other.url(), fx.commit)),
    );
    let ep2 = GeoSourceEndpoints::for_loopback_test(&origin2.url()).unwrap();
    let err = download_verified_geo_bundle(
        &ep2,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("网络")
            || matches!(
                err,
                GeoUpdateError::Network(_) | GeoUpdateError::MutableSourceRejected
            ),
        "{err}"
    );
    assert!(
        other.hits().is_empty(),
        "foreign origin was hit via redirect"
    );
}

#[tokio::test]
async fn proxy_policy_never_silently_falls_back_to_direct_and_auto_can_use_proxy() {
    let origin = spawn_mock_server().await;
    let fx = make_fixture('d', 33);
    install_standard_routes(&origin, &fx);
    let ep = GeoSourceEndpoints::for_loopback_test(&origin.url()).unwrap();

    // Strict Proxy with a dead local proxy port must fail without hitting origin directly.
    let dead_port = closed_local_port();
    let err = download_verified_geo_bundle(
        &ep,
        fast_options(),
        SubscriptionUpdatePolicy::Proxy,
        Some(dead_port),
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GeoUpdateError::Network(_)), "{err}");
    assert!(
        origin.hits().is_empty(),
        "strict proxy silently hit direct origin: {:?}",
        origin.hits()
    );

    // Strict Proxy without port fails closed.
    let err = download_verified_geo_bundle(
        &ep,
        fast_options(),
        SubscriptionUpdatePolicy::Proxy,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        GeoUpdateError::ProxyUnavailable | GeoUpdateError::InvalidProxyPort
    ));
    assert!(origin.hits().is_empty());

    // Working mock proxy serves absolute-URI requests for strict Proxy and Auto fallback.
    let proxy = spawn_mock_server().await;
    install_standard_routes(&proxy, &fx);
    let proxied = download_verified_geo_bundle(
        &ep,
        fast_options(),
        SubscriptionUpdatePolicy::Proxy,
        Some(proxy.port),
        None,
        None,
    )
    .await
    .expect("proxy bundle download");
    assert!(proxied.via_proxy);
    assert!(
        origin.hits().is_empty(),
        "proxy mode bypassed proxy to origin"
    );
    assert!(proxy.hits().iter().any(|h| h.starts_with("http://")));

    // Auto fallback: direct origin closed -> proxy succeeds.
    let dead_origin_port = closed_local_port();
    let dead_ep =
        GeoSourceEndpoints::for_loopback_test(&format!("http://127.0.0.1:{dead_origin_port}"))
            .unwrap();
    let auto_bundle = download_verified_geo_bundle(
        &dead_ep,
        fast_options(),
        SubscriptionUpdatePolicy::Auto,
        Some(proxy.port),
        None,
        None,
    )
    .await
    .expect("Auto should fall back to working proxy on direct transport failure");
    assert!(auto_bundle.via_proxy);

    // Strict Proxy receives corrupt payload from proxy while direct origin is healthy:
    // must return HashMismatch without trying healthy direct origin.
    let origin_hits_before = origin.hits().len();
    let mut corrupt = fx.files[2].1.clone();
    corrupt[300] ^= 0x55;
    proxy.set(
        &format!("/{}/country.mmdb", fx.commit),
        MockReply::ok_bytes(&corrupt),
    );
    let err = download_verified_geo_bundle(
        &ep,
        fast_options(),
        SubscriptionUpdatePolicy::Proxy,
        Some(proxy.port),
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GeoUpdateError::HashMismatch { .. }), "{err}");
    assert_eq!(
        origin.hits().len(),
        origin_hits_before,
        "strict proxy fell back to direct on hash mismatch"
    );
}

#[tokio::test]
async fn redirect_loop_and_oversized_api_and_cancellation_are_bounded() {
    let server = spawn_mock_server().await;
    let fx = make_fixture('e', 55);
    install_standard_routes(&server, &fx);
    server.set(
        "/branches/release",
        MockReply::redirect("/branches/release"),
    );
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url()).unwrap();
    let err = download_verified_geo_bundle(
        &ep,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("redirect")
            || matches!(err, GeoUpdateError::MutableSourceRejected),
        "{err}"
    );
    assert!(
        server.hits().len() <= 5,
        "too many redirect requests: {}",
        server.hits().len()
    );

    let server2 = spawn_mock_server().await;
    install_standard_routes(&server2, &fx);
    server2.set(
        "/releases?per_page=10",
        MockReply::ok_bytes(&vec![b'x'; 3 * 1024 * 1024]),
    );
    let ep2 = GeoSourceEndpoints::for_loopback_test(&server2.url()).unwrap();
    let err = download_verified_geo_bundle(
        &ep2,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GeoUpdateError::Network(_)), "{err}");

    let token = CancellationToken::new();
    token.cancel();
    let err = download_verified_geo_bundle(
        &ep2,
        fast_options(),
        SubscriptionUpdatePolicy::Direct,
        None,
        None,
        Some(&token),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GeoUpdateError::Cancelled));
}
