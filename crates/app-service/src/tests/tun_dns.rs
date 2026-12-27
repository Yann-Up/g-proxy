use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_api::{ApiError, ApiErrorKind, ProxiesResponse};
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreState, CoreStatus, DelayOutcome, SelectionOutcome,
};
use core_manager::{ConfigError, SupervisorError};
use service_ipc::{
    ApplyConfigCommand, ApplyConfigResult, OperationStatusReport, ServiceStatus, StartCoreCommand,
    StartCoreResult,
};
use tokio::time::timeout;
use uuid::Uuid;

use super::harness::{make_env, original_proxy_snapshot};
use crate::backend::{
    BoxFut, CandidateBackendError, CandidateCommitState, CoreBackend, ServiceClient,
    ServiceCoreBackend, ServiceFut, ServiceUnitFut,
};
use crate::{
    AppActor, AppActorHandle, AppError, AppErrorKind, AppPaths, SettingsPatch, SettingsSnapshot,
};
use core_manager::settings::{AppSettings, CoreSettingsSnapshot, SettingsStore};

struct TestCoreShared {
    status: CoreStatus,
    core_gen: Uuid,
    apply_calls: Vec<CandidateInput>,
    start_calls: usize,
    reject_apply: bool,
    flush_calls: usize,
    flush_delay_ms: u64,
    flush_fail_message: Option<String>,
    bump_gen_during_flush: bool,
}

#[derive(Clone)]
struct TestCore {
    shared: Arc<Mutex<TestCoreShared>>,
    events_rx: async_channel::Receiver<CoreRuntimeEvent>,
}

impl TestCore {
    fn new() -> Self {
        let (tx, rx) = async_channel::bounded(32);
        drop(tx);
        let core_gen = Uuid::new_v4();
        Self {
            shared: Arc::new(Mutex::new(TestCoreShared {
                status: CoreStatus {
                    state: CoreState::Stopped,
                    ..CoreStatus::default()
                },
                core_gen,
                apply_calls: Vec::new(),
                start_calls: 0,
                reject_apply: false,
                flush_calls: 0,
                flush_delay_ms: 0,
                flush_fail_message: None,
                bump_gen_during_flush: false,
            })),
            events_rx: rx,
        }
    }

    fn running_status(shared: &TestCoreShared, settings: &CoreSettingsSnapshot) -> CoreStatus {
        CoreStatus {
            state: CoreState::Running {
                core_generation: shared.core_gen.to_string(),
            },
            desired_running: true,
            last_core_generation: None,
            active_config_generation: Some(format!("cfg-{}", shared.apply_calls.len() + 1)),
            pid: Some(4321),
            mixed_port: Some(settings.mixed_port),
            controller_port: Some(settings.controller_port),
            version: Some("test-mihomo".to_string()),
            last_error: None,
        }
    }
}

impl CoreBackend for TestCore {
    fn status(&self) -> CoreStatus {
        self.shared.lock().unwrap().status.clone()
    }

    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.events_rx.clone()
    }

    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            let mut s = self.shared.lock().unwrap();
            s.start_calls += 1;
            s.apply_calls.push(input.clone());
            s.status = Self::running_status(&s, &input.settings);
            Ok(s.status.clone())
        })
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            let mut s = self.shared.lock().unwrap();
            s.apply_calls.push(input.clone());
            if s.reject_apply {
                return Err(CandidateBackendError {
                    source: SupervisorError::Config(ConfigError::InvalidSettings("mock rejected")),
                    commit: CandidateCommitState::Rejected,
                });
            }
            s.status = Self::running_status(&s, &input.settings);
            Ok(s.status.clone())
        })
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move { Ok(self.status()) })
    }

    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move { Ok(self.status()) })
    }

    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let mut s = self.shared.lock().unwrap();
            s.status.state = CoreState::Stopped;
            s.status.pid = None;
            Ok(s.status.clone())
        })
    }

    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        self.stop()
    }

    fn switch_node<'a>(
        &'a self,
        _group: &'a str,
        _node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>> {
        Box::pin(async move { Err(SupervisorError::NotRunning) })
    }

    fn delay_test<'a>(
        &'a self,
        _name: &'a str,
        _test_url: &'a str,
        _timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        Box::pin(async move { Err(SupervisorError::NotRunning) })
    }

    fn group_delay_test<'a>(
        &'a self,
        _group: &'a str,
        _test_url: &'a str,
        _timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        Box::pin(async move { Err(SupervisorError::NotRunning) })
    }

    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, AppError>> {
        Box::pin(async move { Err(AppError::new(AppErrorKind::CoreQueryFailed, "no proxies")) })
    }

    fn flush_fake_ip_cache<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let (delay, fail, bump, gen_after) = {
                let mut s = self.shared.lock().unwrap();
                s.flush_calls += 1;
                (
                    s.flush_delay_ms,
                    s.flush_fail_message.clone(),
                    s.bump_gen_during_flush,
                    s.core_gen,
                )
            };
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if bump {
                let mut s = self.shared.lock().unwrap();
                s.core_gen = Uuid::new_v4();
                s.status.state = CoreState::Running {
                    core_generation: s.core_gen.to_string(),
                };
            }
            if let Some(msg) = fail {
                return Err(AppError::new(AppErrorKind::CoreQueryFailed, msg));
            }
            let _ = gen_after;
            Ok(())
        })
    }
}

struct TestActor {
    _env: super::harness::TestEnv,
    handle: AppActorHandle,
    core: TestCore,
    paths: AppPaths,
    fail_save_flag: Arc<AtomicBool>,
}

async fn spawn_test_actor(initial_enhanced_mode: &str) -> TestActor {
    let env = make_env(original_proxy_snapshot(), false);
    let paths = env.paths.clone();
    let mut opts = super::harness::actor_options(&env);
    let core = TestCore::new();
    let core_for_factory = core.clone();
    opts.core_factory = Some(Arc::new(move |_paths, _settings, _opts| {
        Ok(Box::new(core_for_factory.clone()) as Box<dyn CoreBackend>)
    }));
    let fail_save_flag = opts.fail_next_settings_save.clone();
    {
        let mut s = core.shared.lock().unwrap();
        let mut initial_status = s.status.clone();
        initial_status.mixed_port = Some(7890);
        initial_status.controller_port = Some(19090);
        s.status = initial_status;
    }
    let settings_store = SettingsStore::from_paths(paths.clone());
    let mut disk = settings_store.load().unwrap();
    disk.dns_enhanced_mode = initial_enhanced_mode.to_string();
    settings_store.save(&disk).unwrap();

    let handle =
        AppActor::spawn_with_tokio_handle(tokio::runtime::Handle::current(), opts).unwrap();
    TestActor {
        _env: env,
        handle,
        core,
        paths,
        fail_save_flag,
    }
}

impl TestActor {
    async fn start_core_and_set(&self, mode: &str) -> SettingsSnapshot {
        self.handle.start_core().await.unwrap();
        self.handle
            .update_settings(SettingsPatch {
                dns_enhanced_mode: Some(mode.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
    }

    async fn finish(self) {
        let _ = self.handle.shutdown().await;
    }
}

fn disk_settings(paths: &AppPaths) -> AppSettings {
    SettingsStore::from_paths(paths.clone()).load().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_dns_patch_validates_and_preserves_old_settings_on_rejected_candidate() {
    let ta = spawn_test_actor("fake-ip").await;
    let snap = ta.start_core_and_set("fake-ip").await;
    assert_eq!(snap.dns_enhanced_mode, "fake-ip");

    let before_disk = std::fs::read(ta.paths.settings_json()).unwrap();
    let before_snap = disk_settings(&ta.paths);
    let apply_before = ta.core.shared.lock().unwrap().apply_calls.len();

    let invalid_patches = [
        SettingsPatch {
            dns_enhanced_mode: Some("redir_host".into()),
            ..Default::default()
        },
        SettingsPatch {
            custom_fake_ip_filter: Some(vec!["*.com".into()]),
            ..Default::default()
        },
        SettingsPatch {
            custom_fake_ip_filter: Some(vec!["example.com:53".into()]),
            ..Default::default()
        },
        SettingsPatch {
            upstream_dns: Some(vec!["https://user:pass@dns.example/dns-query".into()]),
            ..Default::default()
        },
        SettingsPatch {
            upstream_dns: Some(vec!["https://dns.example/dns-query#proxy".into()]),
            ..Default::default()
        },
    ];
    for patch in invalid_patches {
        let err = ta.handle.update_settings(patch).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
        assert!(!err.message.contains("pass") || !err.message.contains("user:pass"));
        assert_eq!(
            std::fs::read(ta.paths.settings_json()).unwrap(),
            before_disk
        );
    }
    assert_eq!(
        ta.core.shared.lock().unwrap().apply_calls.len(),
        apply_before
    );

    // Valid candidate rejected by core must preserve old settings and old active config.
    ta.core.shared.lock().unwrap().reject_apply = true;
    let err = ta
        .handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(true),
            dns_ipv6: Some(true),
            dns_enhanced_mode: Some("redir-host".into()),
            custom_fake_ip_filter: Some(vec!["keep.extra.example".into()]),
            upstream_dns: Some(vec!["tls://223.5.5.5".into()]),
            test_url: Some("https://example.com/should-not-persist".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(err.message.contains("mock rejected") || err.kind == AppErrorKind::CoreConfigRejected);
    assert_eq!(
        std::fs::read(ta.paths.settings_json()).unwrap(),
        before_disk
    );
    let after_disk = disk_settings(&ta.paths);
    assert_eq!(
        after_disk.core_settings_snapshot(),
        before_snap.core_settings_snapshot()
    );
    assert_ne!(
        after_disk.test_url,
        "https://example.com/should-not-persist"
    );
    assert!(!ta.handle.snapshot().settings.tun_strict_route);
    assert_eq!(ta.handle.snapshot().settings.dns_enhanced_mode, "fake-ip");
    assert!(!ta.handle.snapshot().settings.tun_enabled);

    ta.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_dns_patch_commits_persists_and_post_commit_failure_keeps_core_consistent() {
    let ta = spawn_test_actor("fake-ip").await;
    ta.start_core_and_set("fake-ip").await;

    let committed = ta
        .handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(true),
            dns_ipv6: Some(true),
            dns_enhanced_mode: Some("redir-host".into()),
            custom_fake_ip_filter: Some(vec![
                "custom.one.example".into(),
                "custom.two.example".into(),
            ]),
            upstream_dns: Some(vec!["https://doh.pub/dns-query".into(), "223.5.5.5".into()]),
            auto_update_subscriptions: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(committed.tun_strict_route && committed.dns_ipv6);
    assert_eq!(committed.dns_enhanced_mode, "redir-host");
    assert_eq!(committed.custom_fake_ip_filter.len(), 2);
    assert_eq!(committed.upstream_dns.len(), 2);
    assert!(!committed.auto_update_subscriptions);
    let persisted = disk_settings(&ta.paths);
    assert_eq!(
        persisted.custom_fake_ip_filter,
        committed.custom_fake_ip_filter
    );
    assert_eq!(persisted.upstream_dns, committed.upstream_dns);
    assert!(persisted.tun_strict_route && persisted.dns_ipv6);

    // Candidate is forwarded to backend with the exact new snapshot fields.
    {
        let s = ta.core.shared.lock().unwrap();
        let last = s.apply_calls.last().unwrap();
        assert!(last.settings.tun_strict_route && last.settings.dns_ipv6);
        assert_eq!(last.settings.dns_enhanced_mode, "redir-host");
        assert_eq!(last.settings.custom_fake_ip_filter.len(), 2);
    }

    // Inject a single settings-save failure after candidate commit (M65 post-commit failure).
    // update_settings_inner retries reconcile so settings and committed core stay consistent,
    // while returning the post-commit failure truthfully.
    ta.fail_save_flag.store(true, Ordering::SeqCst);
    let err = ta
        .handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(false),
            custom_fake_ip_filter: Some(vec!["after.fail.example".into()]),
            ..Default::default()
        })
        .await
        .unwrap_err();
    let _ = err;
    let after = disk_settings(&ta.paths);
    assert!(
        !after.tun_strict_route,
        "settings must match committed core snapshot"
    );
    assert_eq!(
        after.custom_fake_ip_filter,
        vec!["after.fail.example".to_string()]
    );
    let live_inputs = ta.core.shared.lock().unwrap().apply_calls.clone();
    assert_eq!(
        live_inputs.last().unwrap().settings.custom_fake_ip_filter,
        after.custom_fake_ip_filter
    );
    assert_eq!(
        live_inputs.last().unwrap().settings.tun_strict_route,
        after.tun_strict_route
    );

    // Stopped core saves validated settings for next start without running candidate.
    ta.handle.stop_core().await.unwrap();
    let apply_count_before = ta.core.shared.lock().unwrap().apply_calls.len();
    let stopped_snap = ta
        .handle
        .update_settings(SettingsPatch {
            dns_enhanced_mode: Some("fake-ip".into()),
            dns_ipv6: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(stopped_snap.dns_enhanced_mode, "fake-ip");
    assert_eq!(
        ta.core.shared.lock().unwrap().apply_calls.len(),
        apply_count_before
    );

    ta.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fakeip_flush_actor_states_generation_and_redaction() {
    let ta = spawn_test_actor("fake-ip").await;
    // Stopped core -> CoreNotRunning and zero flush calls.
    let err = ta.handle.flush_fake_ip_cache().await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::CoreNotRunning);
    assert_eq!(ta.core.shared.lock().unwrap().flush_calls, 0);

    ta.handle.start_core().await.unwrap();
    // Redir-host mode rejects before calling backend.
    ta.handle
        .update_settings(SettingsPatch {
            dns_enhanced_mode: Some("redir-host".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let err = ta.handle.flush_fake_ip_cache().await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
    assert_eq!(ta.core.shared.lock().unwrap().flush_calls, 0);

    ta.handle
        .update_settings(SettingsPatch {
            dns_enhanced_mode: Some("fake-ip".into()),
            ..Default::default()
        })
        .await
        .unwrap();

    // Success path with observable in-flight snapshot and typed result.
    ta.core.shared.lock().unwrap().flush_delay_ms = 150;
    let mut rx = ta.handle.subscribe_snapshots();
    let handle_c = ta.handle.clone();
    let task = tokio::spawn(async move { handle_c.flush_fake_ip_cache().await });
    let saw_in_flight = timeout(Duration::from_secs(2), async {
        loop {
            if rx.changed().await.is_err() {
                return false;
            }
            if rx.borrow().fake_ip_flush.in_flight {
                break;
            }
        }
        true
    })
    .await
    .unwrap_or(false);
    assert!(saw_in_flight, "in-flight snapshot must be published");
    let result = task.await.unwrap().unwrap();
    let gen_now = {
        let s = ta.core.shared.lock().unwrap();
        assert_eq!(s.flush_calls, 1);
        s.core_gen.to_string()
    };
    assert_eq!(result.core_generation, gen_now);
    let snap_after = ta.handle.snapshot();
    assert!(!snap_after.fake_ip_flush.in_flight);
    assert_eq!(
        snap_after.fake_ip_flush.last_core_generation.as_deref(),
        Some(gen_now.as_str())
    );
    assert!(snap_after.fake_ip_flush.last_completed_at_unix.is_some());
    assert!(snap_after.fake_ip_flush.last_error.is_none());

    // Generation changes mid-flush -> stale rejection, never reported as success.
    {
        let mut s = ta.core.shared.lock().unwrap();
        s.bump_gen_during_flush = true;
        s.flush_delay_ms = 40;
    }
    let stale_err = ta.handle.flush_fake_ip_cache().await.unwrap_err();
    assert_eq!(stale_err.kind, AppErrorKind::CoreLifecycle);
    assert!(stale_err.message.contains("变更"));
    assert!(
        ta.handle
            .snapshot()
            .fake_ip_flush
            .last_core_generation
            .is_none()
    );

    // Backend error containing secret is redacted in last_error.
    {
        let mut s = ta.core.shared.lock().unwrap();
        s.bump_gen_during_flush = false;
        s.flush_delay_ms = 0;
        let secret = SettingsStore::from_paths(ta.paths.clone())
            .load()
            .unwrap()
            .controller_secret;
        s.flush_fail_message = Some(format!("upstream failed with secret={secret}"));
    }
    let fail_err = ta.handle.flush_fake_ip_cache().await.unwrap_err();
    assert_eq!(fail_err.kind, AppErrorKind::CoreQueryFailed);
    let last_err = ta.handle.snapshot().fake_ip_flush.last_error.unwrap();
    assert!(!last_err.contains(&fail_secret(&ta)));
    assert!(last_err.contains("<redacted>"));

    ta.finish().await;
}

fn fail_secret(ta: &TestActor) -> String {
    SettingsStore::from_paths(ta.paths.clone())
        .load()
        .unwrap()
        .controller_secret
}

#[test]
fn service_and_local_core_snapshot_conversions_preserve_tun_dns_fields() {
    let cm = CoreSettingsSnapshot {
        tun_strict_route: true,
        dns_ipv6: true,
        dns_enhanced_mode: "redir-host".into(),
        custom_fake_ip_filter: vec!["a.example.com".into()],
        upstream_dns: vec!["tls://1.1.1.1".into()],
        ..Default::default()
    };
    let ipc = crate::host_switch::to_service_core_snapshot(&cm);
    assert_eq!(ipc.custom_fake_ip_filter, cm.custom_fake_ip_filter);
    let back = crate::actor::from_service_core_snapshot(&ipc);
    assert_eq!(back, cm);
}

struct FlushServiceClient {
    outcome: Arc<Mutex<Option<Result<(), ApiError>>>>,
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl ServiceClient for FlushServiceClient {
    fn status(&self) -> ServiceFut<'_, ServiceStatus> {
        Box::pin(async { Ok(ServiceStatus::default()) })
    }

    fn operation_status(&self, _operation_id: Uuid) -> ServiceFut<'_, OperationStatusReport> {
        Box::pin(async { Err(ApiError::new(ApiErrorKind::Timeout)) })
    }

    fn start_core(&self, _cmd: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
        Box::pin(async { Err(ApiError::new(ApiErrorKind::Timeout)) })
    }

    fn apply_config(&self, _cmd: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
        Box::pin(async { Err(ApiError::new(ApiErrorKind::Timeout)) })
    }

    fn stop_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async { Ok(()) })
    }

    fn restart_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async { Ok(()) })
    }

    fn flush_fake_ip_cache(&self) -> ServiceUnitFut<'_> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let out = self.outcome.lock().unwrap().take();
        Box::pin(async move { out.unwrap_or(Ok(())) })
    }
}

#[tokio::test]
async fn service_backend_fakeip_flush_reports_success_unsupported_and_errors_honestly() {
    let cases: Vec<(Result<(), ApiError>, Option<AppErrorKind>, &str)> = vec![
        (Ok(()), None, ""),
        (
            Err(ApiError::new(ApiErrorKind::Service {
                code: service_ipc::ServiceErrorCode::RouteDenied,
                message: "route denied".into(),
            })),
            Some(AppErrorKind::CoreQueryFailed),
            "不支持",
        ),
        (
            Err(ApiError::new(ApiErrorKind::HttpStatus {
                status: 501,
                message: Some("not implemented".into()),
            })),
            Some(AppErrorKind::CoreQueryFailed),
            "不支持",
        ),
        (
            Err(ApiError::new(ApiErrorKind::Service {
                code: service_ipc::ServiceErrorCode::CoreNotRunning,
                message: "core not running".into(),
            })),
            Some(AppErrorKind::CoreNotRunning),
            "未运行",
        ),
        (
            Err(ApiError::new(ApiErrorKind::Service {
                code: service_ipc::ServiceErrorCode::CoreGenerationMismatch,
                message: "generation mismatch".into(),
            })),
            Some(AppErrorKind::CoreLifecycle),
            "代次",
        ),
    ];
    for (api_res, want_kind, want_substr) in cases {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let client = Arc::new(FlushServiceClient {
            outcome: Arc::new(Mutex::new(Some(api_res))),
            calls: calls.clone(),
        });
        let st = ServiceStatus::default();
        let backend = ServiceCoreBackend::new(client, st, "mixed".to_string(), true);
        let res = backend.flush_fake_ip_cache().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        match (want_kind, res) {
            (None, Ok(())) => {}
            (Some(k), Err(e)) => {
                assert_eq!(e.kind, k);
                assert!(
                    e.message.contains(want_substr),
                    "unexpected msg {}",
                    e.message
                );
            }
            other => panic!("unexpected flush result: {other:?}"),
        }
    }
}
