use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use core_manager::CoreStatus;
use core_manager::geo::{GEO_FILE_NAMES, read_verified_provenance, sha256_hex};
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

fn local_opts(env: &TestEnv, ep: GeoSourceEndpoints) -> crate::actor::AppActorOptions {
    let core = env.core.clone();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_actor_download_commit_reload_and_noop_and_corrupt_preservation() {
    let server = spawn_geo_mock().await;
    let (commit, files) = install_geo_routes(&server, 11, 'a');
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap();
    let env = make_env(
        gpui_proxy_platform::sysproxy::ProxySnapshot::default(),
        true,
    );
    let opts = local_opts(&env, ep);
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

    let stop_after_first = env.core.shared.lock().unwrap().stop_calls;
    assert_eq!(
        stop_after_first, 1,
        "core must be quiesced once during first apply"
    );
    let gen_after_first = env.core.status().state;

    let noop = handle
        .update_geo_data(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap();
    assert!(noop.already_current && !noop.updated && !noop.core_reloaded);
    assert_eq!(env.core.shared.lock().unwrap().stop_calls, stop_after_first);
    assert_eq!(
        env.core.status().state,
        gen_after_first,
        "no-op must not restart core"
    );

    // Corrupt download (sha mismatch) must leave bundle and core generation untouched.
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
    // Force commit change so source check would consider it a different version if it could.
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
        "corrupt download restarted core"
    );
    handle.shutdown().await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_actor_reload_failure_rolls_back_files_and_recovers_core() {
    let server = spawn_geo_mock().await;
    let (_commit1, files1) = install_geo_routes(&server, 20, 'c');
    let ep = GeoSourceEndpoints::for_loopback_test(&server.url_str()).unwrap();
    let env = make_env(
        gpui_proxy_platform::sysproxy::ProxySnapshot::default(),
        true,
    );
    let core1 = env.core.clone();
    let mut base_opts = local_opts(&env, ep.clone());
    base_opts = base_opts.with_core_factory_for_test(move |_p, _s, _o| {
        Ok(Box::new(core1.clone()) as Box<dyn CoreBackend>)
    });
    let handle1 = spawn_geo_actor(base_opts).await;
    handle1
        .update_geo_data(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap();
    handle1.shutdown().await.ok();

    // Second update to v2 with a mock core failing the first restart only.
    let (commit2, files2) = install_geo_routes(&server, 33, 'd');
    let inner = MockCore::new(Uuid::new_v4());
    let wrapper = FlakyRestartCore {
        inner: inner.clone(),
        fail_restarts: std::sync::Arc::new(AtomicUsize::new(1)),
        restart_calls: std::sync::Arc::new(AtomicUsize::new(0)),
    };
    let paths = env.paths.clone();
    let proxy = env.proxy.clone();
    let wrapper_in_factory = wrapper.clone();
    let opts2 = crate::actor::AppActorOptions {
        paths: Some(paths),
        geo_source_endpoints: Some(ep),
        ..crate::actor::AppActorOptions::default()
    }
    .with_sysproxy_backend(proxy)
    .with_core_factory_for_test(move |_p, _s, _o| {
        Ok(Box::new(wrapper_in_factory.clone()) as Box<dyn CoreBackend>)
    });
    let handle2 = spawn_geo_actor(opts2).await;
    let err = handle2
        .update_geo_data(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap_err();
    assert!(
        err.message.contains("已回滚"),
        "unexpected error: {}",
        err.message
    );
    assert_eq!(wrapper.restart_calls.load(Ordering::SeqCst), 2);
    for (name, bytes) in &files1 {
        assert_eq!(
            std::fs::read(env.paths.core_data_dir().join(name)).unwrap(),
            *bytes
        );
    }
    assert_ne!(commit2, "c".repeat(40));
    let prov = read_verified_provenance(&env.paths.core_data_dir()).unwrap();
    assert_eq!(prov.commit_sha, "c".repeat(40));
    assert_eq!(files2.len(), 3);
    handle2.shutdown().await.ok();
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

#[derive(Clone)]
struct FlakyRestartCore {
    inner: MockCore,
    fail_restarts: std::sync::Arc<AtomicUsize>,
    restart_calls: std::sync::Arc<AtomicUsize>,
}

impl CoreBackend for FlakyRestartCore {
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
        let n = self.restart_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if self.fail_restarts.load(Ordering::SeqCst) > 0 {
                self.fail_restarts.fetch_sub(1, Ordering::SeqCst);
                self.inner.force_stopped();
                return Err(core_manager::SupervisorError::StartupFailed {
                    attempts: 1,
                    detail: "injected reload failure".to_owned(),
                });
            }
            let _ = n;
            self.inner.restart().await
        })
    }
    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, core_manager::SupervisorError>> {
        self.inner.recover()
    }
    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, core_manager::SupervisorError>> {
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
