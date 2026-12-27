use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use core_api::{
    ProviderSubscriptionInfo, ProxyInfo, ProxyProviderInfo, ProxyProvidersResponse,
    RuleProviderInfo, RuleProvidersResponse,
};
use core_manager::SupervisorError;
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreStatus, DelayOutcome, SelectionOutcome,
};
use gpui_proxy_platform::sysproxy::ProxySnapshot;
use uuid::Uuid;

use crate::backend::{BoxFut, CandidateBackendError};
use crate::tests::harness::{MockCore, actor_options, make_env, rt};
use crate::{AppActor, AppError, AppErrorKind, ProviderActionStatus, ProviderOperation};

use super::*;

struct OpGate {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

struct PState {
    proxy_resp: ProxyProvidersResponse,
    rule_resp: RuleProvidersResponse,
    fail_proxy_list: Option<AppError>,
    fail_rule_list: Option<AppError>,
    fail_put_proxy: HashMap<String, AppError>,
    fail_put_rule: HashMap<String, AppError>,
    fail_hc_proxy: HashMap<String, AppError>,
    provider_calls: Vec<String>,
    op_delay_ms: u64,
    active_ops: usize,
    max_active_ops: usize,
    gate_names: BTreeSet<String>,
}

struct OpGuard {
    state: Arc<StdMutex<PState>>,
}

impl Drop for OpGuard {
    fn drop(&mut self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.active_ops = g.active_ops.saturating_sub(1);
    }
}

struct ProviderMockCore {
    inner: MockCore,
    state: Arc<StdMutex<PState>>,
    gate: Arc<OpGate>,
    event_rx: async_channel::Receiver<CoreRuntimeEvent>,
    _event_tx: async_channel::Sender<CoreRuntimeEvent>,
}

impl Clone for ProviderMockCore {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            state: self.state.clone(),
            gate: self.gate.clone(),
            event_rx: self.event_rx.clone(),
            _event_tx: self._event_tx.clone(),
        }
    }
}

impl ProviderMockCore {
    fn new(inner: MockCore) -> Self {
        let (event_tx, event_rx) = async_channel::bounded(64);
        Self {
            inner,
            state: Arc::new(StdMutex::new(PState {
                proxy_resp: ProxyProvidersResponse::default(),
                rule_resp: RuleProvidersResponse::default(),
                fail_proxy_list: None,
                fail_rule_list: None,
                fail_put_proxy: HashMap::new(),
                fail_put_rule: HashMap::new(),
                fail_hc_proxy: HashMap::new(),
                provider_calls: Vec::new(),
                op_delay_ms: 0,
                active_ops: 0,
                max_active_ops: 0,
                gate_names: BTreeSet::new(),
            })),
            gate: Arc::new(OpGate {
                started: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            }),
            event_rx,
            _event_tx: event_tx,
        }
    }

    async fn enter_op(&self, name: &str, log: String) -> OpGuard {
        let (delay_ms, gate_to_wait) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.provider_calls.push(log);
            s.active_ops += 1;
            s.max_active_ops = s.max_active_ops.max(s.active_ops);
            let gated = s.gate_names.contains(name);
            (s.op_delay_ms, gated.then(|| self.gate.clone()))
        };
        if let Some(gate) = gate_to_wait {
            gate.started.notify_one();
            gate.release.notified().await;
        } else if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        OpGuard {
            state: self.state.clone(),
        }
    }
}

impl CoreBackend for ProviderMockCore {
    fn status(&self) -> CoreStatus {
        self.inner.status()
    }

    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.event_rx.clone()
    }

    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        self.inner.start(input)
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        self.inner.apply(input)
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        self.inner.restart()
    }

    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        self.inner.recover()
    }

    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        self.inner.stop()
    }

    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        self.inner.shutdown()
    }

    fn switch_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>> {
        self.inner.switch_node(group, node)
    }

    fn delay_test<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        self.inner.delay_test(name, test_url, timeout_ms)
    }

    fn group_delay_test<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<std::collections::BTreeMap<String, u32>, SupervisorError>> {
        self.inner.group_delay_test(group, test_url, timeout_ms)
    }

    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<core_api::ProxiesResponse, AppError>> {
        self.inner.proxies()
    }

    fn proxy_providers<'a>(&'a self) -> BoxFut<'a, Result<ProxyProvidersResponse, AppError>> {
        Box::pin(async move {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.provider_calls.push("get_proxy".to_string());
            if let Some(err) = &s.fail_proxy_list {
                return Err(err.clone());
            }
            Ok(s.proxy_resp.clone())
        })
    }

    fn rule_providers<'a>(&'a self) -> BoxFut<'a, Result<RuleProvidersResponse, AppError>> {
        Box::pin(async move {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.provider_calls.push("get_rule".to_string());
            if let Some(err) = &s.fail_rule_list {
                return Err(err.clone());
            }
            Ok(s.rule_resp.clone())
        })
    }

    fn update_proxy_provider<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let _guard = self.enter_op(name, format!("put_proxy:{name}")).await;
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(err) = s.fail_put_proxy.get(name) {
                return Err(err.clone());
            }
            if let Some(info) = s.proxy_resp.providers.get_mut(name) {
                info.updated_at = "2026-12-27T12:34:56Z".to_string();
            }
            Ok(())
        })
    }

    fn update_rule_provider<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let _guard = self.enter_op(name, format!("put_rule:{name}")).await;
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(err) = s.fail_put_rule.get(name) {
                return Err(err.clone());
            }
            if let Some(info) = s.rule_resp.providers.get_mut(name) {
                info.updated_at = "2026-12-27T13:00:00Z".to_string();
                info.rule_count = info.rule_count.saturating_add(1);
            }
            Ok(())
        })
    }

    fn proxy_provider_healthcheck<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let _guard = self.enter_op(name, format!("hc_proxy:{name}")).await;
            let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(err) = s.fail_hc_proxy.get(name) {
                return Err(err.clone());
            }
            Ok(())
        })
    }
}

fn proxy_info(
    name: &str,
    vehicle: &str,
    updated: &str,
    usage: Option<ProviderSubscriptionInfo>,
    nodes: usize,
) -> ProxyProviderInfo {
    ProxyProviderInfo {
        name: name.to_string(),
        provider_type: "Proxy".to_string(),
        vehicle_type: vehicle.to_string(),
        updated_at: updated.to_string(),
        subscription_info: usage,
        proxies: (0..nodes)
            .map(|i| ProxyInfo {
                name: format!("node-{i}"),
                proxy_type: "ss".to_string(),
                ..ProxyInfo::default()
            })
            .collect(),
        ..ProxyProviderInfo::default()
    }
}

fn rule_info(name: &str, count: u64, updated: &str) -> RuleProviderInfo {
    RuleProviderInfo {
        name: name.to_string(),
        provider_type: "Rule".to_string(),
        behavior: "Domain".to_string(),
        format: "Yaml".to_string(),
        vehicle_type: "HTTP".to_string(),
        rule_count: count,
        updated_at: updated.to_string(),
        ..RuleProviderInfo::default()
    }
}

async fn spawn_provider_actor(
    proxy_resp: ProxyProvidersResponse,
    rule_resp: RuleProvidersResponse,
) -> (tempfile::TempDir, crate::AppActorHandle, ProviderMockCore) {
    let env = make_env(ProxySnapshot::default(), true);
    let mock = ProviderMockCore::new(env.core.clone());
    {
        let mut s = mock.state.lock().unwrap();
        s.proxy_resp = proxy_resp;
        s.rule_resp = rule_resp;
    }
    let mut opts = actor_options(&env);
    opts.service_installed_override = Some(false);
    let mock_for_factory = mock.clone();
    opts = opts.with_core_factory_for_test(move |_paths, _settings, _opts| {
        Ok(Box::new(mock_for_factory.clone()) as Box<dyn CoreBackend>)
    });
    let handle = AppActor::spawn(&rt().handle(), opts).unwrap();
    assert!(handle.snapshot().core.is_running());
    (env._temp, handle, mock)
}

async fn shutdown_handle(handle: &crate::AppActorHandle) {
    let _ = tokio::time::timeout(Duration::from_secs(5), handle.shutdown()).await;
}

fn calls_of(mock: &ProviderMockCore, prefix: &str) -> Vec<String> {
    mock.state
        .lock()
        .unwrap()
        .provider_calls
        .iter()
        .filter(|c| c.starts_with(prefix))
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_snapshot_maps_counts_usage_expiry_and_never_refreshes_implicitly() {
    let mut p1 = BTreeMap::new();
    p1.insert(
        "http-full".to_string(),
        proxy_info(
            "http-full",
            "HTTP",
            "2026-12-27T08:00:00Z",
            Some(ProviderSubscriptionInfo {
                upload: Some(1024),
                download: Some(2048),
                total: Some(10_000),
                expire: Some(1_893_456_000),
            }),
            7,
        ),
    );
    p1.insert(
        "http-partial-zero-expire".to_string(),
        proxy_info(
            "http-partial-zero-expire",
            "HTTP",
            "0001-01-01T00:00:00Z",
            Some(ProviderSubscriptionInfo {
                upload: Some(0),
                download: None,
                total: None,
                expire: Some(0),
            }),
            2,
        ),
    );
    p1.insert(
        "inline".to_string(),
        proxy_info("inline", "Inline", "not-a-date", None, 1),
    );
    let proxy_resp = ProxyProvidersResponse {
        providers: p1.into_iter().collect(),
    };
    let mut rmap = BTreeMap::new();
    rmap.insert(
        "rules/dom".to_string(),
        rule_info("rules/dom", 321, "2026-12-27T07:00:00+08:00"),
    );
    let rule_resp = RuleProvidersResponse { providers: rmap };

    let (_tmp, handle, mock) = spawn_provider_actor(proxy_resp, rule_resp).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        mock.state.lock().unwrap().provider_calls.is_empty(),
        "startup must not implicitly fetch or refresh providers"
    );

    let snap = handle.fetch_providers().await.unwrap();
    assert_eq!(snap.proxy_total_count, 3);
    assert_eq!(snap.rule_total_count, 1);
    assert_eq!(snap.proxy_providers.len(), 3);
    let full = snap.find_proxy("http-full").unwrap();
    assert_eq!(full.node_count, 7);
    let usage = full.usage.unwrap();
    assert_eq!(usage.used_bytes(), Some(3072));
    assert_eq!(usage.expire_unix, Some(1_893_456_000));
    assert_eq!(
        full.updated_unix,
        Some(rfc3339_unix_seconds("2026-12-27T08:00:00Z").unwrap())
    );

    let partial = snap.find_proxy("http-partial-zero-expire").unwrap();
    let pusage = partial.usage.unwrap();
    assert_eq!(pusage.used_bytes(), Some(0));
    assert_eq!(pusage.download, None);
    assert_eq!(pusage.total, None);
    assert_eq!(pusage.expire_unix, None);
    assert_eq!(partial.updated_unix, None);
    assert!(snap.find_proxy("inline").unwrap().usage.is_none());

    let rule = snap.find_rule("rules/dom").unwrap();
    assert_eq!(rule.rule_count, 321);
    assert_eq!(rule.behavior, "Domain");
    assert!(rule.refresh_supported);
    assert!(!rule.healthcheck_supported);
    assert_eq!(
        rule.updated_unix,
        rfc3339_unix_seconds("2026-12-26T23:00:00Z"),
        "RFC3339 timezone offset must convert to exact unix seconds"
    );
    assert_eq!(
        rfc3339_unix_seconds("2024-01-01T00:00:00Z"),
        Some(1_704_067_200)
    );

    assert!(calls_of(&mock, "put_").is_empty());
    assert!(calls_of(&mock, "hc_").is_empty());
    assert!(!handle.snapshot().busy.fetching_providers);
    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_refresh_re_reads_updated_fields_and_failures_and_duplicates_are_bounded() {
    let mut p1 = BTreeMap::new();
    p1.insert(
        "prov A".to_string(),
        proxy_info("prov A", "HTTP", "2026-12-27T08:00:00Z", None, 3),
    );
    p1.insert(
        "bad".to_string(),
        proxy_info("bad", "HTTP", "2026-12-27T08:00:00Z", None, 1),
    );
    let (_tmp, handle, mock) = spawn_provider_actor(
        ProxyProvidersResponse { providers: p1 },
        RuleProvidersResponse::default(),
    )
    .await;

    let report = handle.refresh_proxy_provider("prov A").await.unwrap();
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].name, "prov A");
    assert_eq!(report.items[0].status, ProviderActionStatus::Succeeded);
    assert_eq!(report.operation, ProviderOperation::Refresh);
    assert!(report.all_succeeded());
    assert_eq!(
        report.core_generation,
        handle.snapshot().core.core_generation.unwrap()
    );
    assert!(report.op_seq > 0);

    let entry = handle
        .snapshot()
        .providers
        .find_proxy("prov A")
        .unwrap()
        .clone();
    assert_eq!(
        entry.updated_unix,
        rfc3339_unix_seconds("2026-12-27T12:34:56Z")
    );

    let hc = handle.healthcheck_proxy_provider("prov A").await.unwrap();
    assert_eq!(hc.operation, ProviderOperation::HealthCheck);
    assert_eq!(hc.items[0].name, "prov A");
    assert_eq!(hc.items[0].status, ProviderActionStatus::Succeeded);

    {
        let mut s = mock.state.lock().unwrap();
        s.fail_put_proxy.insert(
            "bad".to_string(),
            AppError::new(
                AppErrorKind::ProviderOperationFailed,
                "upstream password=topSecretPw failed",
            ),
        );
    }
    let err = handle.refresh_proxy_provider("bad").await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::ProviderOperationFailed);
    assert!(
        !err.message.contains("topSecretPw"),
        "leaked: {}",
        err.message
    );
    assert!(handle.snapshot().busy.refreshing_proxy_providers.is_empty());
    assert!(
        handle
            .snapshot()
            .busy
            .healthcheck_proxy_providers
            .is_empty()
    );

    let err_invalid = handle.refresh_proxy_provider("..").await.unwrap_err();
    assert_eq!(err_invalid.kind, AppErrorKind::SettingsInvalid);

    {
        let mut s = mock.state.lock().unwrap();
        s.gate_names.insert("prov A".to_string());
        s.provider_calls.clear();
    }
    let h2 = handle.clone();
    let first = tokio::spawn(async move { h2.refresh_proxy_provider("prov A").await });
    tokio::time::timeout(Duration::from_secs(2), mock.gate.started.notified())
        .await
        .expect("slow refresh must start");
    assert!(
        handle
            .snapshot()
            .busy
            .refreshing_proxy_providers
            .contains("prov A")
    );

    tokio::time::timeout(Duration::from_secs(2), handle.set_window_visible(true))
        .await
        .expect("actor loop must stay responsive during provider network task")
        .unwrap();

    let dup = handle
        .submit(AppCommand::RefreshProxyProvider {
            name: "prov A".to_string(),
        })
        .await
        .await
        .result;
    let dup_err = dup.unwrap_err();
    assert_eq!(dup_err.kind, AppErrorKind::QueueFull);

    mock.gate.release.notify_one();
    first.await.unwrap().unwrap();
    let puts = calls_of(&mock, "put_proxy:prov A");
    assert_eq!(
        puts.len(),
        1,
        "duplicate must not spawn another PUT: {puts:?}"
    );
    assert!(handle.snapshot().busy.refreshing_proxy_providers.is_empty());
    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_refresh_uses_rule_api_and_rule_healthcheck_reports_explicit_unsupported() {
    let mut rmap = BTreeMap::new();
    rmap.insert(
        "r1".to_string(),
        rule_info("r1", 10, "2026-12-27T07:00:00Z"),
    );
    rmap.insert(
        "r2 / 规则".to_string(),
        rule_info("r2 / 规则", 20, "2026-12-27T07:00:00Z"),
    );
    let (_tmp, handle, mock) = spawn_provider_actor(
        ProxyProvidersResponse::default(),
        RuleProvidersResponse { providers: rmap },
    )
    .await;

    let one = handle.refresh_rule_provider("r2 / 规则").await.unwrap();
    assert_eq!(one.items[0].name, "r2 / 规则");
    assert_eq!(one.items[0].status, ProviderActionStatus::Succeeded);
    assert_eq!(
        calls_of(&mock, "put_rule:"),
        vec!["put_rule:r2 / 规则".to_string()]
    );
    assert!(calls_of(&mock, "put_proxy:").is_empty());
    let snap_rule = handle
        .snapshot()
        .providers
        .find_rule("r2 / 规则")
        .unwrap()
        .clone();
    assert_eq!(snap_rule.rule_count, 21);
    assert_eq!(
        snap_rule.updated_unix,
        rfc3339_unix_seconds("2026-12-27T13:00:00Z")
    );

    let all = handle.refresh_all_rule_providers().await.unwrap();
    assert_eq!(all.succeeded_count, 2);
    assert_eq!(all.failed_count, 0);
    assert_eq!(all.unsupported_count, 0);
    assert_eq!(calls_of(&mock, "put_rule:").len(), 3);

    let before_hc = mock.state.lock().unwrap().provider_calls.len();
    let err = handle.healthcheck_rule_provider("r1").await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::ProviderCapabilityUnsupported);
    assert!(err.message.contains("不支持健康检查"), "{}", err.message);
    assert_eq!(
        mock.state.lock().unwrap().provider_calls.len(),
        before_hc,
        "rule healthcheck must not issue fake API calls"
    );
    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_operations_bound_inner_concurrency_and_report_truthful_partial_results() {
    let mut p1 = BTreeMap::new();
    for i in 0..10 {
        let name = format!("p{i:02}");
        p1.insert(
            name.clone(),
            proxy_info(&name, "HTTP", "2026-12-27T08:00:00Z", None, 1),
        );
    }
    let (_tmp, handle, mock) = spawn_provider_actor(
        ProxyProvidersResponse { providers: p1 },
        RuleProvidersResponse::default(),
    )
    .await;
    {
        let mut s = mock.state.lock().unwrap();
        s.op_delay_ms = 40;
        s.fail_put_proxy.insert(
            "p03".to_string(),
            AppError::new(
                AppErrorKind::ProviderOperationFailed,
                "HTTP 503 upstream unavailable",
            ),
        );
        s.fail_hc_proxy.insert(
            "p07".to_string(),
            AppError::new(AppErrorKind::ProviderOperationFailed, "healthcheck failed"),
        );
    }

    let batch = handle.refresh_all_proxy_providers().await.unwrap();
    assert_eq!(batch.items.len(), 10);
    assert_eq!(batch.succeeded_count, 9);
    assert_eq!(batch.failed_count, 1);
    assert_eq!(batch.unsupported_count, 0);
    assert!(!batch.all_succeeded());
    let failed: Vec<_> = batch
        .items
        .iter()
        .filter(|i| i.status == ProviderActionStatus::Failed)
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].name, "p03");
    let max_active = mock.state.lock().unwrap().max_active_ops;
    assert!(max_active > 1, "batch should run concurrently");
    assert!(
        max_active <= PROVIDER_BATCH_CONCURRENCY,
        "batch concurrency {max_active} exceeded cap {PROVIDER_BATCH_CONCURRENCY}"
    );
    assert_eq!(calls_of(&mock, "put_proxy:").len(), 10);

    let hc = handle.healthcheck_all_proxy_providers().await.unwrap();
    assert_eq!(hc.operation, ProviderOperation::HealthCheck);
    assert_eq!(hc.succeeded_count, 9);
    assert_eq!(hc.failed_count, 1);
    assert_eq!(
        hc.items
            .iter()
            .find(|i| i.status == ProviderActionStatus::Failed)
            .unwrap()
            .name,
        "p07"
    );
    assert_eq!(calls_of(&mock, "hc_proxy:").len(), 10);
    assert!(!handle.snapshot().busy.refresh_all_proxy_providers);
    assert!(!handle.snapshot().busy.healthcheck_all_proxy_providers);
    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_generation_completion_is_rejected_without_mutating_snapshot() {
    let mut p1 = BTreeMap::new();
    p1.insert(
        "slow".to_string(),
        proxy_info("slow", "HTTP", "2026-12-27T08:00:00Z", None, 2),
    );
    let (_tmp, handle, mock) = spawn_provider_actor(
        ProxyProvidersResponse { providers: p1 },
        RuleProvidersResponse::default(),
    )
    .await;
    let initial = handle.fetch_providers().await.unwrap();
    let old_updated = initial.find_proxy("slow").unwrap().updated_unix;
    let old_gen = initial.core_generation.clone().unwrap();

    {
        let mut s = mock.state.lock().unwrap();
        s.gate_names.insert("slow".to_string());
    }
    let h2 = handle.clone();
    let task = tokio::spawn(async move { h2.refresh_proxy_provider("slow").await });
    tokio::time::timeout(Duration::from_secs(2), mock.gate.started.notified())
        .await
        .unwrap();

    mock.inner.set_running_gen(Uuid::new_v4());
    mock.gate.release.notify_one();

    let err = task.await.unwrap().unwrap_err();
    assert_eq!(err.kind, AppErrorKind::ProviderStaleGeneration, "{err:?}");
    let after = handle.snapshot();
    assert_eq!(
        after.providers.core_generation.as_deref(),
        Some(old_gen.as_str())
    );
    assert_eq!(
        after.providers.find_proxy("slow").unwrap().updated_unix,
        old_updated,
        "stale refresh must not write refreshed snapshot fields"
    );
    assert!(after.busy.refreshing_proxy_providers.is_empty());

    mock.state.lock().unwrap().gate_names.clear();
    handle.stop_core().await.unwrap();
    assert!(handle.snapshot().providers.proxy_providers.is_empty());
    assert!(handle.snapshot().providers.core_generation.is_none());
    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_capability_denial_on_rule_providers_is_truthful_and_keeps_proxy_list() {
    let mut p1 = BTreeMap::new();
    p1.insert(
        "px".to_string(),
        proxy_info("px", "HTTP", "2026-12-27T08:00:00Z", None, 4),
    );
    let (_tmp, handle, mock) = spawn_provider_actor(
        ProxyProvidersResponse { providers: p1 },
        RuleProvidersResponse::default(),
    )
    .await;
    {
        let mut s = mock.state.lock().unwrap();
        s.fail_rule_list = Some(AppError::new(
            AppErrorKind::ProviderCapabilityUnsupported,
            "规则集合查询被当前服务接口策略拒绝（不支持该能力）",
        ));
        s.fail_put_rule.insert(
            "any".to_string(),
            AppError::new(
                AppErrorKind::ProviderCapabilityUnsupported,
                "规则集合刷新不被服务接口支持",
            ),
        );
    }

    let snap = handle.fetch_providers().await.unwrap();
    assert_eq!(snap.proxy_providers.len(), 1);
    assert_eq!(snap.proxy_providers[0].node_count, 4);
    assert!(snap.rule_providers.is_empty());
    assert!(
        snap.rule_last_error
            .as_deref()
            .is_some_and(|m| m.contains("不支持"))
    );

    let err = handle.refresh_rule_provider("any").await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::ProviderCapabilityUnsupported);
    let batch_err = handle.refresh_all_rule_providers().await.unwrap_err();
    assert_eq!(batch_err.kind, AppErrorKind::ProviderCapabilityUnsupported);
    shutdown_handle(&handle).await;
}

#[tokio::test]
async fn rfc3339_parser_rejects_invalid_and_zero_dates() {
    assert_eq!(
        rfc3339_unix_seconds("2024-02-29T00:00:00Z"),
        Some(1_709_164_800)
    );
    assert_eq!(rfc3339_unix_seconds("2023-02-29T00:00:00Z"), None);
    assert_eq!(rfc3339_unix_seconds("2024-13-01T00:00:00Z"), None);
    assert_eq!(rfc3339_unix_seconds("2024-01-01T24:00:00Z"), None);
    assert_eq!(rfc3339_unix_seconds("0001-01-01T00:00:00Z"), None);
    assert_eq!(rfc3339_unix_seconds(""), None);
    assert_eq!(
        rfc3339_unix_seconds("2026-12-27T08:00:00.123456+08:00"),
        rfc3339_unix_seconds("2026-12-27T00:00:00Z")
    );
}

fn two_provider_fixture() -> ProxyProvidersResponse {
    let mut map = BTreeMap::new();
    for name in ["slow", "other"] {
        map.insert(
            name.to_string(),
            proxy_info(name, "HTTP", "2026-12-27T08:00:00Z", None, 2),
        );
    }
    ProxyProvidersResponse { providers: map }
}

fn refresh_cmd(name: &str) -> AppCommand {
    AppCommand::RefreshProxyProvider {
        name: name.to_string(),
    }
}

fn assert_stale_completion(
    completion: Result<crate::CommandCompletion, tokio::sync::oneshot::error::RecvError>,
) {
    let err = completion
        .expect("completion sender delivered")
        .result
        .expect_err("expected stale provider error");
    assert_eq!(
        err.kind,
        AppErrorKind::ProviderStaleGeneration,
        "unexpected error: {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_generation_reconciliation_preserves_queued_provider_work_and_executes_it() {
    let (_tmp, handle, mock) =
        spawn_provider_actor(two_provider_fixture(), RuleProvidersResponse::default()).await;
    mock.state
        .lock()
        .unwrap()
        .gate_names
        .insert("slow".to_string());

    let mut rx_active = handle.test_enqueue_provider(refresh_cmd("slow")).await;
    tokio::time::timeout(Duration::from_secs(2), mock.gate.started.notified())
        .await
        .expect("slow gated refresh started");
    assert!(matches!(
        rx_active.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));

    let mut rx_queued = handle.test_enqueue_provider(refresh_cmd("other")).await;
    for _ in 0..3 {
        let (contexts, pending) = handle.test_reconcile_providers().await;
        assert_eq!(
            (contexts, pending),
            (2, 1),
            "same-generation reconciliation must keep both active and queued work"
        );
        assert!(matches!(
            rx_queued.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(calls_of(&mock, "put_proxy:other").len(), 0);
    }

    let dup_err = handle
        .submit(refresh_cmd("other"))
        .await
        .await
        .result
        .unwrap_err();
    assert_eq!(dup_err.kind, AppErrorKind::QueueFull);
    let (contexts, pending) = handle.test_reconcile_providers().await;
    assert_eq!(
        (contexts, pending),
        (2, 1),
        "duplicate rejection must clean its own context entry without touching live ones"
    );

    mock.gate.release.notify_one();
    let active_out = tokio::time::timeout(Duration::from_secs(5), &mut rx_active)
        .await
        .expect("active completion")
        .expect("active channel")
        .result
        .expect("active refresh succeeds");
    let crate::CommandOutcome::ProviderActionCompleted(active_report) = active_out else {
        panic!("expected provider action outcome");
    };
    assert_eq!(active_report.items[0].name, "slow");
    assert_eq!(
        active_report.items[0].status,
        ProviderActionStatus::Succeeded
    );

    let queued_completion = tokio::time::timeout(Duration::from_secs(5), &mut rx_queued)
        .await
        .expect("queued provider command must later execute after active slot frees")
        .expect("queued channel")
        .result
        .expect("queued refresh succeeds");
    let crate::CommandOutcome::ProviderActionCompleted(queued_report) = queued_completion else {
        panic!("expected provider action outcome");
    };
    assert_eq!(queued_report.items[0].name, "other");
    assert_eq!(
        queued_report.items[0].status,
        ProviderActionStatus::Succeeded
    );
    assert_eq!(calls_of(&mock, "put_proxy:slow").len(), 1);
    assert_eq!(calls_of(&mock, "put_proxy:other").len(), 1);
    assert!(handle.snapshot().busy.refreshing_proxy_providers.is_empty());
    let (contexts, pending) = handle.test_reconcile_providers().await;
    assert_eq!((contexts, pending), (0, 0));

    handle.test_set_provider_host(HostKind::Service).await;
    mock.state
        .lock()
        .unwrap()
        .gate_names
        .insert("slow".to_string());
    let mut rx_a2 = handle.test_enqueue_provider(refresh_cmd("slow")).await;
    tokio::time::timeout(Duration::from_secs(2), mock.gate.started.notified())
        .await
        .expect("service-host slow refresh started");
    let mut rx_q2 = handle.test_enqueue_provider(refresh_cmd("other")).await;
    for _ in 0..2 {
        let (contexts, pending) = handle.test_reconcile_providers().await;
        assert_eq!((contexts, pending), (2, 1));
    }
    mock.gate.release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), &mut rx_a2)
        .await
        .unwrap()
        .unwrap()
        .result
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), &mut rx_q2)
        .await
        .unwrap()
        .unwrap()
        .result
        .unwrap();
    handle.test_set_provider_host(HostKind::Local).await;
    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_generation_transition_cancels_stale_active_and_queued_without_mutation() {
    let (_tmp, handle, mock) =
        spawn_provider_actor(two_provider_fixture(), RuleProvidersResponse::default()).await;
    let before = handle.fetch_providers().await.unwrap();
    assert_eq!(before.proxy_providers.len(), 2);
    mock.state
        .lock()
        .unwrap()
        .gate_names
        .insert("slow".to_string());

    let mut rx_active = handle.test_enqueue_provider(refresh_cmd("slow")).await;
    tokio::time::timeout(Duration::from_secs(2), mock.gate.started.notified())
        .await
        .unwrap();
    let mut rx_queued = handle.test_enqueue_provider(refresh_cmd("other")).await;
    assert_eq!(handle.test_reconcile_providers().await, (2, 1));

    let new_gen_uuid = Uuid::new_v4();
    mock.inner.set_running_gen(new_gen_uuid);

    let (contexts, pending) = handle.test_reconcile_providers().await;
    assert_eq!(
        (contexts, pending),
        (0, 0),
        "generation transition must cancel and remove stale active and queued entries"
    );
    assert_stale_completion(
        tokio::time::timeout(Duration::from_secs(2), &mut rx_active)
            .await
            .expect("active stale completion delivered"),
    );
    assert_stale_completion(
        tokio::time::timeout(Duration::from_secs(2), &mut rx_queued)
            .await
            .expect("queued stale completion delivered"),
    );

    let snap = handle.snapshot();
    assert!(snap.busy.refreshing_proxy_providers.is_empty());
    assert!(!snap.busy.refresh_all_proxy_providers);
    assert_eq!(calls_of(&mock, "put_proxy:other").len(), 0);
    assert!(
        snap.providers.core_generation.is_none() && snap.providers.find_proxy("slow").is_none(),
        "old-generation snapshot must be cleared and never written by stale task"
    );

    mock.state.lock().unwrap().gate_names.clear();
    mock.gate.release.notify_waiters();
    let fresh = handle
        .fetch_providers()
        .await
        .expect("fetch on new generation succeeds");
    assert_eq!(
        fresh.core_generation.as_deref(),
        Some(new_gen_uuid.to_string().as_str())
    );
    let refreshed_other = handle.refresh_proxy_provider("other").await.unwrap();
    assert_eq!(
        refreshed_other.core_generation,
        new_gen_uuid.to_string(),
        "fresh operation on new generation succeeds after stale cleanup"
    );
    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_transition_and_host_switch_paths_cancel_stale_queue_and_recover_cleanly() {
    let (_tmp, handle, mock) =
        spawn_provider_actor(two_provider_fixture(), RuleProvidersResponse::default()).await;
    mock.state
        .lock()
        .unwrap()
        .gate_names
        .insert("slow".to_string());

    let mut rx_a1 = handle.test_enqueue_provider(refresh_cmd("slow")).await;
    tokio::time::timeout(Duration::from_secs(2), mock.gate.started.notified())
        .await
        .unwrap();
    let mut rx_q1 = handle.test_enqueue_provider(refresh_cmd("other")).await;
    assert_eq!(handle.test_reconcile_providers().await, (2, 1));

    handle.test_set_provider_host(HostKind::Service).await;
    assert_stale_completion(
        tokio::time::timeout(Duration::from_secs(2), &mut rx_a1)
            .await
            .unwrap(),
    );
    assert_stale_completion(
        tokio::time::timeout(Duration::from_secs(2), &mut rx_q1)
            .await
            .unwrap(),
    );
    assert_eq!(handle.test_reconcile_providers().await, (0, 0));
    assert!(handle.snapshot().busy.refreshing_proxy_providers.is_empty());

    handle.test_set_provider_host(HostKind::Local).await;
    let mut rx_a2 = handle.test_enqueue_provider(refresh_cmd("slow")).await;
    tokio::time::timeout(Duration::from_secs(2), mock.gate.started.notified())
        .await
        .unwrap();
    let mut rx_q2 = handle.test_enqueue_provider(refresh_cmd("other")).await;
    assert_eq!(handle.test_reconcile_providers().await, (2, 1));

    let record = HostSwitchRecord {
        operation_id: Uuid::new_v4().to_string(),
        from_host: HostKind::Local,
        to_host: HostKind::Service,
        phase: HostSwitchPhase::Prepared,
        prev_system_proxy_enabled: false,
    };
    handle.test_set_provider_host_switch(Some(record)).await;

    assert_stale_completion(
        tokio::time::timeout(Duration::from_secs(2), &mut rx_a2)
            .await
            .unwrap(),
    );
    assert_stale_completion(
        tokio::time::timeout(Duration::from_secs(2), &mut rx_q2)
            .await
            .unwrap(),
    );
    assert_eq!(handle.test_reconcile_providers().await, (0, 0));
    assert!(handle.snapshot().busy.refreshing_proxy_providers.is_empty());
    assert_eq!(calls_of(&mock, "put_proxy:other").len(), 0);

    let switch_err = handle.refresh_proxy_provider("other").await.unwrap_err();
    assert_eq!(switch_err.kind, AppErrorKind::HostSwitchInProgress);
    assert_eq!(calls_of(&mock, "put_proxy:other").len(), 0);
    assert_eq!(handle.test_reconcile_providers().await.0, 0);

    handle.test_set_provider_host_switch(None).await;
    mock.state.lock().unwrap().gate_names.clear();
    mock.gate.release.notify_waiters();
    let recovered = handle.refresh_proxy_provider("other").await.unwrap();
    assert_eq!(recovered.items[0].name, "other");
    assert_eq!(recovered.items[0].status, ProviderActionStatus::Succeeded);
    assert_eq!(calls_of(&mock, "put_proxy:other").len(), 1);
    assert_eq!(handle.test_reconcile_providers().await, (0, 0));
    shutdown_handle(&handle).await;
}
