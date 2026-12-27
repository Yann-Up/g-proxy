use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use core_api::CancellationToken;
use core_manager::CoreStatus;
use core_manager::geo::{
    BundleRollbackOutcome, CoreRecoveryOutcome, GEO_FILE_NAMES, GeoBundleFailure,
    GeoBundleSnapshot, GeoFailureStage, GeoLocalApplyRequest, GeoLocalBundleReport, NoopGeoHooks,
    commit_geo_bundle, on_disk_matches_bundle, read_verified_provenance, restore_geo_bundle,
    sha256_hex, snapshot_rollback_status, write_provenance_sidecar,
};
use core_manager::supervisor::{CandidateInput, DelayOutcome, SelectionOutcome};
use service_ipc::{ApplyGeoUpdateCommand, ApplyGeoUpdateResult, ServiceErrorCode, ServiceStatus};
use subscription::{GeoSourceEndpoints, SubscriptionUpdatePolicy};
use uuid::Uuid;

use super::harness::*;
use crate::actor::{ActorQuery, CoreResourceStatus, GeoUpdateEvent, GeoUpdateStage};
use crate::backend::{
    BoxFut, CandidateBackendError, CoreBackend, ServiceClient, ServiceFut, ServiceUnitFut,
};
use crate::{AppError, AppErrorKind};

#[derive(Clone, Default)]
struct GeoReply {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

struct GeoMockHttp {
    base_url: String,
    routes: Arc<std::sync::Mutex<HashMap<String, GeoReply>>>,
    delay_ms: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for GeoMockHttp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_geo_mock() -> GeoMockHttp {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");
    let routes: Arc<std::sync::Mutex<HashMap<String, GeoReply>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let hits = Arc::new(std::sync::Mutex::new(Vec::new()));
    let delay_ms = Arc::new(AtomicU64::new(0));
    let routes_t = routes.clone();
    let hits_t = hits.clone();
    let delay_t = delay_ms.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let r = routes_t.clone();
            let h = hits_t.clone();
            let d = delay_t.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                        break;
                    }
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf);
                let target = head
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_owned();
                let path = if let Ok(u) = url::Url::parse(&target) {
                    let mut p = u.path().to_owned();
                    if let Some(q) = u.query() {
                        p.push('?');
                        p.push_str(q);
                    }
                    p
                } else {
                    target
                };
                h.lock().unwrap().push(path.clone());
                let delay = d.load(Ordering::SeqCst);
                if delay > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                let reply = r.lock().unwrap().get(&path).cloned().unwrap_or(GeoReply {
                    status: 404,
                    location: None,
                    body: Vec::new(),
                });
                let reason = if reply.status == 200 {
                    "OK"
                } else if reply.status == 302 {
                    "Found"
                } else {
                    "Error"
                };
                let mut hdr = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reply.status,
                    reason,
                    reply.body.len()
                );
                if let Some(loc) = &reply.location {
                    hdr.push_str(&format!("Location: {loc}\r\n"));
                }
                hdr.push_str("\r\n");
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&reply.body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    GeoMockHttp {
        base_url,
        routes,
        delay_ms,
        task,
    }
}

fn make_geo_bytes(name: &str, seed: u8) -> Vec<u8> {
    let len = 12 * 1024usize;
    let mut out = Vec::with_capacity(len);
    let mut state = u32::from(seed).wrapping_add(3);
    for _ in 0..len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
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

fn install_geo_routes(
    server: &GeoMockHttp,
    seed: u8,
    commit_ch: char,
) -> (String, Vec<(String, Vec<u8>)>) {
    let commit = commit_ch.to_string().repeat(40);
    let files: Vec<(String, Vec<u8>)> = GEO_FILE_NAMES
        .iter()
        .map(|n| ((*n).to_owned(), make_geo_bytes(n, seed)))
        .collect();
    server.routes.lock().unwrap().insert(
        "/branches/release".to_owned(),
        GeoReply {
            status: 200,
            location: None,
            body: serde_json::to_vec(
                &serde_json::json!({"name":"release","commit":{"sha":commit}}),
            )
            .unwrap(),
        },
    );
    let assets: Vec<serde_json::Value> = files
        .iter()
        .enumerate()
        .map(|(i, (n, b))| {
            serde_json::json!({
                "id": 5000 + i,
                "name": n,
                "size": b.len(),
                "digest": format!("sha256:{}", sha256_hex(b)),
            })
        })
        .collect();
    server.routes.lock().unwrap().insert(
        "/releases?per_page=10".to_owned(),
        GeoReply {
            status: 200,
            location: None,
            body: serde_json::to_vec(&serde_json::json!([{
                "id": 1234,
                "tag_name": "latest",
                "draft": false,
                "prerelease": false,
                "assets": assets,
            }]))
            .unwrap(),
        },
    );
    for (name, bytes) in &files {
        server.routes.lock().unwrap().insert(
            format!("/{commit}/{name}"),
            GeoReply {
                status: 200,
                location: None,
                body: bytes.clone(),
            },
        );
    }
    (commit, files)
}

#[derive(Clone)]
struct MockLocalGeoBackend {
    inner: MockCore,
    paths: core_manager::AppPaths,
    apply_bundle_calls: std::sync::Arc<AtomicUsize>,
    separate_stop_calls: std::sync::Arc<AtomicUsize>,
    separate_restart_calls: std::sync::Arc<AtomicUsize>,
    fail_next_reload: std::sync::Arc<std::sync::atomic::AtomicBool>,
    force_failure: std::sync::Arc<std::sync::Mutex<Option<GeoBundleFailure>>>,
}

impl MockLocalGeoBackend {
    fn new(env: &TestEnv) -> Self {
        Self {
            inner: env.core.clone(),
            paths: env.paths.clone(),
            apply_bundle_calls: std::sync::Arc::new(AtomicUsize::new(0)),
            separate_stop_calls: std::sync::Arc::new(AtomicUsize::new(0)),
            separate_restart_calls: std::sync::Arc::new(AtomicUsize::new(0)),
            fail_next_reload: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            force_failure: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }
}

impl CoreBackend for MockLocalGeoBackend {
    fn status(&self) -> CoreStatus {
        self.inner.status()
    }
    fn events(&self) -> async_channel::Receiver<core_manager::supervisor::CoreRuntimeEvent> {
        self.inner.events()
    }
    fn start<'a>(
        &'a self,
        i: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        self.inner.start(i)
    }
    fn apply<'a>(
        &'a self,
        i: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        self.inner.apply(i)
    }
    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, core_manager::SupervisorError>> {
        self.separate_restart_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.restart()
    }
    fn apply_geo_bundle<'a>(
        &'a self,
        req: GeoLocalApplyRequest,
        _cancel: CancellationToken,
    ) -> BoxFut<'a, Result<GeoLocalBundleReport, GeoBundleFailure>> {
        Box::pin(async move {
            self.apply_bundle_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(f) = self.force_failure.lock().unwrap().clone() {
                return Err(f);
            }
            let cur = self.inner.status();
            let cur_gen = match &cur.state {
                core_manager::supervisor::CoreState::Running { core_generation } => {
                    Some(core_generation.clone())
                }
                core_manager::supervisor::CoreState::Stopped => None,
                _ => None,
            };
            if cur_gen != req.expected_core_generation {
                return Err(GeoBundleFailure {
                    stage: GeoFailureStage::Precondition,
                    rollback: BundleRollbackOutcome::Untouched,
                    recovery: CoreRecoveryOutcome::NotAttempted,
                });
            }
            let dir = self.paths.core_data_dir();
            let commit_sha = req.provenance.commit_sha.clone();
            let short = commit_sha[..12].to_owned();
            if on_disk_matches_bundle(&dir, &req.provenance) {
                if read_verified_provenance(&dir).as_ref() != Some(&req.provenance) {
                    let _ = write_provenance_sidecar(&dir, &req.provenance, &NoopGeoHooks);
                }
                return Ok(GeoLocalBundleReport {
                    commit_sha,
                    updated: false,
                    core_reloaded: false,
                    core_running: cur_gen.is_some(),
                    already_current: true,
                    core_generation: cur_gen,
                    message: format!(
                        "当前 Geo 数据已是最新版本（commit {short}），文件与内核均未改动"
                    ),
                });
            }
            let snapshot = GeoBundleSnapshot::capture(&dir).map_err(|_| GeoBundleFailure {
                stage: GeoFailureStage::Commit,
                rollback: BundleRollbackOutcome::Untouched,
                recovery: CoreRecoveryOutcome::NotAttempted,
            })?;
            if let Err(cf) = commit_geo_bundle(&dir, &req.files, &req.provenance, &NoopGeoHooks) {
                return Err(GeoBundleFailure {
                    stage: GeoFailureStage::Commit,
                    rollback: cf.rollback,
                    recovery: CoreRecoveryOutcome::NotAttempted,
                });
            }
            if req.expected_core_generation.is_none() {
                self.inner.force_stopped();
                return Ok(GeoLocalBundleReport {
                    commit_sha,
                    updated: true,
                    core_reloaded: false,
                    core_running: false,
                    already_current: false,
                    core_generation: None,
                    message: format!("Geo 数据已更新至 {short}（内核当前未运行，下次启动时生效）"),
                });
            }
            if self.fail_next_reload.swap(false, Ordering::SeqCst) {
                self.inner.force_stopped();
                let _ = restore_geo_bundle(&dir, &snapshot, &NoopGeoHooks);
                let rb = snapshot_rollback_status(&dir, &snapshot);
                let recovery_ok = self.inner.restart().await.is_ok();
                let recovery = if recovery_ok {
                    CoreRecoveryOutcome::RestartVerified
                } else {
                    CoreRecoveryOutcome::RestartFailed
                };
                return Err(GeoBundleFailure {
                    stage: GeoFailureStage::Reload,
                    rollback: rb,
                    recovery,
                });
            }
            let after = self.inner.restart().await.map_err(|_| GeoBundleFailure {
                stage: GeoFailureStage::Reload,
                rollback: BundleRollbackOutcome::RestoreFailed {
                    remaining_mismatches: 1,
                },
                recovery: CoreRecoveryOutcome::RestartFailed,
            })?;
            let after_gen = match after.state {
                core_manager::supervisor::CoreState::Running { core_generation } => {
                    Some(core_generation)
                }
                _ => None,
            };
            Ok(GeoLocalBundleReport {
                commit_sha,
                updated: true,
                core_reloaded: after_gen.is_some(),
                core_running: after_gen.is_some(),
                already_current: false,
                core_generation: after_gen,
                message: format!("Geo 数据已更新至 {short}，内核已重启并重载新 Geo 数据"),
            })
        })
    }
    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, core_manager::SupervisorError>> {
        self.inner.recover()
    }
    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, core_manager::SupervisorError>> {
        self.separate_stop_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.stop()
    }
    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, core_manager::SupervisorError>> {
        self.inner.shutdown()
    }
    fn switch_node<'a>(
        &'a self,
        g: &'a str,
        n: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, core_manager::SupervisorError>> {
        self.inner.switch_node(g, n)
    }
    fn delay_test<'a>(
        &'a self,
        n: &'a str,
        u: &'a str,
        t: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, core_manager::SupervisorError>> {
        self.inner.delay_test(n, u, t)
    }
    fn group_delay_test<'a>(
        &'a self,
        g: &'a str,
        u: &'a str,
        t: u32,
    ) -> BoxFut<'a, Result<std::collections::BTreeMap<String, u32>, core_manager::SupervisorError>>
    {
        self.inner.group_delay_test(g, u, t)
    }
    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<core_api::ProxiesResponse, AppError>> {
        self.inner.proxies()
    }
}

fn local_opts_with_core(
    env: &TestEnv,
    ep: GeoSourceEndpoints,
    core: MockLocalGeoBackend,
) -> crate::actor::AppActorOptions {
    let opts = crate::actor::AppActorOptions {
        paths: Some(env.paths.clone()),
        geo_source_endpoints: Some(ep),
        command_capacity: 64,
        event_capacity: 64,
        ..crate::actor::AppActorOptions::default()
    };
    opts.with_sysproxy_backend(env.proxy.clone())
        .with_core_factory_for_test(move |_paths, _settings, _opts| {
            Ok(Box::new(core.clone()) as Box<dyn CoreBackend>)
        })
}

fn local_opts(env: &TestEnv, ep: GeoSourceEndpoints) -> crate::actor::AppActorOptions {
    local_opts_with_core(env, ep, MockLocalGeoBackend::new(env))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_actor_download_commit_reload_and_noop_and_corrupt_preservation() {
    let server = spawn_geo_mock().await;
    let (commit, files) = install_geo_routes(&server, 11, 'a');
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap();
    let env = make_env(
        gpui_proxy_platform::sysproxy::ProxySnapshot::default(),
        true,
    );
    let backend = MockLocalGeoBackend::new(&env);
    let backend_for_assert = backend.clone();
    let opts = local_opts_with_core(&env, ep, backend);
    let handle = spawn_geo_actor(opts).await;
    let dir = env.paths.core_data_dir();

    let report = handle
        .update_geo_data(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap();
    assert!(
        report.updated && report.core_reloaded && report.core_running && !report.already_current
    );
    for (name, bytes) in &files {
        assert_eq!(std::fs::read(dir.join(name)).unwrap(), *bytes);
    }
    assert_eq!(read_verified_provenance(&dir).unwrap().commit_sha, commit);
    let st: CoreResourceStatus = handle.inspect_core_resources().await.unwrap();
    assert_eq!(st.geo_commit_sha.as_deref(), Some(commit.as_str()));

    assert_eq!(
        backend_for_assert.apply_bundle_calls.load(Ordering::SeqCst),
        1
    );
    assert_eq!(
        backend_for_assert
            .separate_stop_calls
            .load(Ordering::SeqCst),
        0,
        "AppActor must not run separate stop outside backend"
    );
    assert_eq!(
        backend_for_assert
            .separate_restart_calls
            .load(Ordering::SeqCst),
        0,
        "AppActor must not run separate restart outside backend"
    );
    let gen_after_first = env.core.status().state;

    let noop = handle
        .update_geo_data(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap();
    assert!(noop.already_current && !noop.updated && !noop.core_reloaded);
    assert_eq!(
        backend_for_assert.apply_bundle_calls.load(Ordering::SeqCst),
        2
    );
    assert_eq!(
        env.core.status().state,
        gen_after_first,
        "no-op must not restart core"
    );

    // Corrupt download (sha mismatch) must leave bundle and core generation untouched and never reach backend apply.
    let mut bad = files[0].1.clone();
    bad[42] ^= 0xFF;
    server.routes.lock().unwrap().insert(
        format!("/{commit}/geoip.metadb"),
        GeoReply {
            status: 200,
            location: None,
            body: bad,
        },
    );
    let commit2 = "b".repeat(40);
    server.routes.lock().unwrap().insert(
        "/branches/release".to_owned(),
        GeoReply {
            status: 200,
            location: None,
            body: serde_json::to_vec(
                &serde_json::json!({"name":"release","commit":{"sha":commit2}}),
            )
            .unwrap(),
        },
    );
    let err = handle
        .update_geo_data(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert!(matches!(err.kind, AppErrorKind::ProfileDownload), "{err}");
    for (name, bytes) in &files {
        assert_eq!(std::fs::read(dir.join(name)).unwrap(), *bytes);
    }
    assert_eq!(
        env.core.status().state,
        gen_after_first,
        "corrupt download changed core state"
    );
    assert_eq!(
        backend_for_assert.apply_bundle_calls.load(Ordering::SeqCst),
        2
    );
    handle.shutdown().await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_actor_reload_failure_surfaces_backend_structured_rollback_without_extra_restart() {
    let server = spawn_geo_mock().await;
    let (_commit2, _files2) = install_geo_routes(&server, 33, 'd');
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap();
    let env = make_env(
        gpui_proxy_platform::sysproxy::ProxySnapshot::default(),
        true,
    );
    let v1 = make_test_geo_bundle(20);
    let p1 = make_test_geo_prov(&v1, 'c');
    commit_geo_bundle(&env.paths.core_data_dir(), &v1, &p1, &NoopGeoHooks).unwrap();

    let backend = MockLocalGeoBackend::new(&env);
    backend.fail_next_reload.store(true, Ordering::SeqCst);
    let backend_for_assert = backend.clone();
    let opts = local_opts_with_core(&env, ep, backend);
    let handle = spawn_geo_actor(opts).await;

    let err = handle
        .update_geo_data(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert!(
        err.message.contains("已恢复原 Geo 文件（逐字节校验通过）"),
        "unexpected msg: {}",
        err.message
    );
    assert_eq!(
        backend_for_assert.apply_bundle_calls.load(Ordering::SeqCst),
        1
    );
    assert_eq!(
        backend_for_assert
            .separate_stop_calls
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        backend_for_assert
            .separate_restart_calls
            .load(Ordering::SeqCst),
        0,
        "AppActor must never retry restart outside backend"
    );
    for (name, bytes) in &v1 {
        assert_eq!(
            std::fs::read(env.paths.core_data_dir().join(name)).unwrap(),
            *bytes
        );
    }
    assert_eq!(
        read_verified_provenance(&env.paths.core_data_dir()).unwrap(),
        p1
    );
    handle.shutdown().await.ok();
}

fn make_test_geo_bundle(seed: u8) -> [(String, Vec<u8>); 3] {
    let mut v: Vec<(String, Vec<u8>)> = Vec::new();
    for name in GEO_FILE_NAMES {
        let mut b = vec![seed; 12 * 1024];
        if name == "geosite.dat" {
            b[0] = 0x0A;
            b[1] = 0x20;
        } else {
            let m = b"\xab\xcd\xefMaxMind.com";
            let n = b.len() - 256;
            b[n..n + m.len()].copy_from_slice(m);
        }
        v.push((name.to_owned(), b));
    }
    v.try_into().unwrap()
}

fn make_test_geo_prov(
    bundle: &[(String, Vec<u8>); 3],
    ch: char,
) -> core_manager::geo::GeoProvenance {
    core_manager::geo::GeoProvenance {
        schema_version: 1,
        commit_sha: ch.to_string().repeat(40),
        source_label: "github-meta-rules-dat".to_owned(),
        release_id: Some(700),
        asset_ids: vec![1000, 1001, 1002],
        applied_at_unix: 1_800_000_000,
        files: bundle
            .iter()
            .map(|(n, b)| core_manager::geo::GeoFileDigest::from_bytes(n, b))
            .collect(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_actor_core_generation_and_host_switch_stale_abort_commit() {
    let server = spawn_geo_mock().await;
    install_geo_routes(&server, 50, 'e');
    server.delay_ms.store(500, Ordering::SeqCst);
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap();
    let env = make_env(
        gpui_proxy_platform::sysproxy::ProxySnapshot::default(),
        true,
    );
    let handle = spawn_geo_actor(local_opts(&env, ep)).await;
    let dir = env.paths.core_data_dir();
    assert!(!dir.join("geoip.metadb").exists());

    let core_for_change = env.core.clone();
    let change_gen = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        core_for_change.set_running_gen(Uuid::new_v4());
    });
    let err = handle
        .update_geo_data(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert!(err.message.contains("代次已变化"), "{err}");
    change_gen.await.unwrap();
    assert!(
        !dir.join("geoip.metadb").exists(),
        "stale generation update committed files"
    );

    // Host switch during slow download must cancel and never commit local bundle.
    let handle2 = spawn_geo_actor(local_opts(&env, server_ep(&server))).await;
    let h2_clone = handle2.clone();
    let task = tokio::spawn(async move {
        h2_clone
            .update_geo_data(SubscriptionUpdatePolicy::Direct)
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle2
        .inner
        .query_tx
        .send(ActorQuery::TestProviderSetHost(
            crate::HostKind::Service,
            tx,
        ))
        .await
        .unwrap();
    rx.await.unwrap();
    let res = task.await.unwrap();
    assert!(
        res.is_err(),
        "host switch should invalidate in-flight local update"
    );
    assert!(!dir.join("geosite.dat").exists());
    handle2.shutdown().await.ok();
}

fn server_ep(server: &GeoMockHttp) -> GeoSourceEndpoints {
    GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap()
}

trait ServerUrlExt {
    fn url_str(&self) -> String;
}
impl ServerUrlExt for GeoMockHttp {
    fn url_str(&self) -> String {
        self.base_url.clone()
    }
}

struct RecordingServiceClient {
    core_gen_id: Uuid,
    seen_cmds: std::sync::Mutex<Vec<ApplyGeoUpdateCommand>>,
    fail_apply: bool,
}

impl ServiceClient for RecordingServiceClient {
    fn status(&self) -> ServiceFut<'_, ServiceStatus> {
        let core_gen_id = self.core_gen_id;
        Box::pin(async move {
            Ok(ServiceStatus {
                state: service_ipc::ServiceCoreState::Running,
                core_generation: Some(core_gen_id),
                ..ServiceStatus::default()
            })
        })
    }
    fn operation_status(&self, _id: Uuid) -> ServiceFut<'_, service_ipc::OperationStatusReport> {
        Box::pin(async { Err(service_api_err(ServiceErrorCode::Internal, "unused")) })
    }
    fn start_core(
        &self,
        _c: service_ipc::StartCoreCommand,
    ) -> ServiceFut<'_, service_ipc::StartCoreResult> {
        Box::pin(async { Err(service_api_err(ServiceErrorCode::Internal, "unused")) })
    }
    fn apply_config(
        &self,
        _c: service_ipc::ApplyConfigCommand,
    ) -> ServiceFut<'_, service_ipc::ApplyConfigResult> {
        Box::pin(async { Err(service_api_err(ServiceErrorCode::Internal, "unused")) })
    }
    fn stop_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async { Err(service_api_err(ServiceErrorCode::Internal, "unused")) })
    }
    fn restart_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async { Err(service_api_err(ServiceErrorCode::Internal, "unused")) })
    }
    fn apply_geo_update(&self, cmd: ApplyGeoUpdateCommand) -> ServiceFut<'_, ApplyGeoUpdateResult> {
        cmd.validate().unwrap();
        let dir = std::path::PathBuf::from(&cmd.staging_dir);
        for f in &cmd.files {
            let b = std::fs::read(dir.join(&f.name)).expect("staged file present during IPC");
            assert_eq!(b.len() as u64, f.size);
            assert_eq!(sha256_hex(&b), f.sha256);
        }
        self.seen_cmds.lock().unwrap().push(cmd.clone());
        let fail = self.fail_apply;
        Box::pin(async move {
            if fail {
                return Err(service_api_err(
                    ServiceErrorCode::InvalidRequest,
                    "mock service rejected geo apply",
                ));
            }
            Ok(ApplyGeoUpdateResult {
                commit_sha: cmd.commit_sha,
                updated: true,
                reloaded: true,
                core_running: true,
                core_generation: Some(Uuid::new_v4()),
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_actor_stages_verified_files_calls_ipc_and_cleans_staging() {
    let server = spawn_geo_mock().await;
    let (commit, _files) = install_geo_routes(&server, 60, 'f');
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap();
    let env = make_env(
        gpui_proxy_platform::sysproxy::ProxySnapshot::default(),
        true,
    );
    let client = std::sync::Arc::new(RecordingServiceClient {
        core_gen_id: Uuid::new_v4(),
        seen_cmds: std::sync::Mutex::new(Vec::new()),
        fail_apply: false,
    });
    let mut opts = local_opts(&env, ep);
    opts.service_client = Some(client.clone());
    let handle = spawn_geo_actor(opts).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle
        .inner
        .query_tx
        .send(ActorQuery::TestProviderSetHost(
            crate::HostKind::Service,
            tx,
        ))
        .await
        .unwrap();
    rx.await.unwrap();

    let ticket = handle
        .start_geo_update(SubscriptionUpdatePolicy::Auto)
        .await
        .unwrap();
    let events_rx = ticket.events_rx;
    let mut report = None;
    let mut final_p = None;
    while let Ok(ev) = events_rx.recv().await {
        match ev {
            GeoUpdateEvent::Progress(p) if p.stage == GeoUpdateStage::Succeeded => {
                final_p = Some(p)
            }
            GeoUpdateEvent::Done(r) => {
                report = Some(r.unwrap());
                break;
            }
            _ => {}
        }
    }
    let report = report.expect("done event");
    let final_p = final_p.expect("succeeded progress before done");
    assert!(report.updated && report.core_reloaded && report.core_running);
    assert_eq!(report.commit_sha, commit);
    let staged_leaf = {
        let seen = client.seen_cmds.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].expected_core_generation, Some(client.core_gen_id));
        seen[0].staging_dir.clone()
    };
    assert!(
        !std::path::Path::new(&staged_leaf).exists(),
        "staging dir must be cleaned after IPC"
    );
    assert_eq!(final_p.percent, 100);
    assert!(!final_p.message.contains("http"));
    handle.shutdown().await.ok();

    // Failure from service is surfaced as error (never applied), staging cleaned, progress Failed.
    let client_fail = std::sync::Arc::new(RecordingServiceClient {
        core_gen_id: Uuid::new_v4(),
        seen_cmds: std::sync::Mutex::new(Vec::new()),
        fail_apply: true,
    });
    let mut opts_fail = local_opts(&env, server_ep(&server));
    opts_fail.service_client = Some(client_fail.clone());
    let handle_fail = spawn_geo_actor(opts_fail).await;
    let (tx2, rx2) = tokio::sync::oneshot::channel();
    handle_fail
        .inner
        .query_tx
        .send(ActorQuery::TestProviderSetHost(
            crate::HostKind::Service,
            tx2,
        ))
        .await
        .unwrap();
    rx2.await.unwrap();
    let ticket_fail = handle_fail
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap();
    let err = handle_fail
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert_eq!(
        err.kind,
        AppErrorKind::QueueFull,
        "single-flight must reject concurrent geo update"
    );
    let mut saw_failed = false;
    while let Some(ev) = ticket_fail.next_event().await {
        match ev {
            GeoUpdateEvent::Progress(p) if p.stage == GeoUpdateStage::Failed => saw_failed = true,
            GeoUpdateEvent::Done(r) => {
                assert!(r.is_err());
                break;
            }
            _ => {}
        }
    }
    assert!(saw_failed, "failed terminal progress event expected");
    let fail_staged = client_fail
        .seen_cmds
        .lock()
        .unwrap()
        .last()
        .map(|c| c.staging_dir.clone());
    assert!(fail_staged.is_some());
    assert!(!std::path::Path::new(&fail_staged.unwrap()).exists());
    handle_fail.shutdown().await.ok();
}

async fn spawn_geo_actor(opts: crate::actor::AppActorOptions) -> crate::AppActorHandle {
    crate::AppActor::spawn(&rt().handle(), opts).expect("spawn AppActor on shared runtime")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_actor_surfaces_rollback_and_recovery_failures_distinctly() {
    let server = spawn_geo_mock().await;
    install_geo_routes(&server, 80, '7');
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap();
    let env = make_env(
        gpui_proxy_platform::sysproxy::ProxySnapshot::default(),
        true,
    );
    let backend = MockLocalGeoBackend::new(&env);
    backend
        .force_failure
        .lock()
        .unwrap()
        .replace(GeoBundleFailure {
            stage: GeoFailureStage::Reload,
            rollback: BundleRollbackOutcome::RestoreFailed {
                remaining_mismatches: 2,
            },
            recovery: CoreRecoveryOutcome::RestartFailed,
        });
    let opts = local_opts_with_core(&env, ep, backend);
    let handle = spawn_geo_actor(opts).await;
    let err = handle
        .update_geo_data(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert!(err.message.contains("回滚未完成"), "{}", err.message);
    assert!(err.message.contains("内核恢复重启失败"), "{}", err.message);
    assert!(
        !err.message.contains("已恢复原"),
        "must never claim restored on failed rollback: {}",
        err.message
    );
    assert!(
        !dir_has_bundle(&env.paths.core_data_dir()),
        "no new bundle committed when backend failed"
    );
    handle.shutdown().await.ok();
}

fn dir_has_bundle(dir: &std::path::Path) -> bool {
    GEO_FILE_NAMES.iter().any(|n| dir.join(n).exists())
}

async fn send_test_fault(
    handle: &crate::AppActorHandle,
    fault: crate::actor::GeoAdmissionTestFault,
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle
        .inner
        .query_tx
        .send(ActorQuery::TestGeoAdmissionFault(fault, tx))
        .await
        .unwrap();
    rx.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_admission_rejections_leave_no_stuck_single_flight_and_retry_succeeds() {
    let server = spawn_geo_mock().await;
    install_geo_routes(&server, 90, 'a');
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap();
    let env = make_env(
        gpui_proxy_platform::sysproxy::ProxySnapshot::default(),
        true,
    );
    let handle = spawn_geo_actor(local_opts(&env, ep)).await;

    // 1) Local apply_outcome_unknown early rejection (happens AFTER single-flight checks).
    send_test_fault(
        &handle,
        crate::actor::GeoAdmissionTestFault::UnknownSettings,
    )
    .await;
    let err = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SettingsInvalid, "{err}");
    assert_ne!(err.kind, AppErrorKind::QueueFull);
    send_test_fault(
        &handle,
        crate::actor::GeoAdmissionTestFault::ClearUnknownSettings,
    )
    .await;

    let t1 = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .expect("retry after unknown-settings rejection must be admitted");
    let r1 = t1.wait().await.expect("retry job completes");
    assert!(r1.updated || r1.already_current);
    // State cleared after retry too: immediate follow-up admitted (not QueueFull).
    let follow = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .expect("in_flight cleared after retry");
    follow.wait().await.unwrap();

    // 2) Local missing backend early rejection.
    send_test_fault(&handle, crate::actor::GeoAdmissionTestFault::MissingBackend).await;
    let err2 = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert_eq!(err2.kind, AppErrorKind::CoreNotFound, "{err2}");
    assert_ne!(err2.kind, AppErrorKind::QueueFull);
    let restored: std::sync::Arc<dyn CoreBackend> =
        std::sync::Arc::new(MockLocalGeoBackend::new(&env));
    send_test_fault(
        &handle,
        crate::actor::GeoAdmissionTestFault::RestoreBackend(restored),
    )
    .await;

    let t2 = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .expect("retry after missing-backend rejection admitted");
    t2.wait()
        .await
        .expect("retry after missing-backend completes");
    let follow2 = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .expect("in_flight cleared after retry 2");
    follow2.wait().await.unwrap();

    // 3) Local non-idle core state (Starting) early rejection.
    {
        let mut shared = env.core.shared.lock().unwrap();
        shared.status.state = core_manager::supervisor::CoreState::Starting {
            core_generation: Uuid::new_v4().to_string(),
        };
    }
    let err3 = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert_eq!(err3.kind, AppErrorKind::CoreLifecycle, "{err3}");
    assert_ne!(err3.kind, AppErrorKind::QueueFull);
    env.core.set_running_gen(Uuid::new_v4());

    let t3 = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .expect("retry after non-idle rejection admitted");
    t3.wait().await.expect("retry after non-idle completes");
    let follow3 = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .expect("in_flight cleared after retry 3");
    follow3.wait().await.unwrap();

    handle.shutdown().await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_second_admission_during_real_in_flight_job_is_still_queue_full() {
    let server = spawn_geo_mock().await;
    install_geo_routes(&server, 91, 'b');
    server.delay_ms.store(500, Ordering::SeqCst);
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap();
    let env = make_env(
        gpui_proxy_platform::sysproxy::ProxySnapshot::default(),
        true,
    );
    let handle = spawn_geo_actor(local_opts(&env, ep)).await;

    let first = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .expect("first admitted");
    let dup = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert_eq!(
        dup.kind,
        AppErrorKind::QueueFull,
        "real in-flight job must keep single-flight rejection: {dup}"
    );
    first.wait().await.expect("first job completes");

    server.delay_ms.store(0, Ordering::SeqCst);
    let after = handle
        .start_geo_update(SubscriptionUpdatePolicy::Direct)
        .await
        .expect("after completion single-flight released");
    after.wait().await.unwrap();
    handle.shutdown().await.ok();
}
