use crate::AppActor;
use crate::AppActorHandle;
use crate::AppActorOptions;
use crate::AppError;
use crate::AppErrorKind;
use crate::HostSwitchRecord;
use crate::backend::BoxFut;
use crate::backend::CoreBackend;
use crate::backend::ServiceClient;
use crate::backend::ServiceFut;
use crate::backend::ServiceUnitFut;
use crate::backend::*;
use crate::*;
use core_api::ApiError;
use core_api::ApiErrorKind;
use core_api::ConnectionsResponse;
use core_api::LocalTransport;
use core_api::ProxiesResponse;
use core_api::ProxyHistory;
use core_api::ProxyInfo;
use core_api::RulesResponse;
use core_manager::AppPaths;
use core_manager::SupervisorError;
use core_manager::settings::AppSettings;
use core_manager::settings::CoreSettingsSnapshot;
use core_manager::settings::SettingsStore;
use core_manager::subscription::ParseLimits;
use core_manager::supervisor::CandidateInput;
use core_manager::supervisor::CoreRuntimeEvent;
use core_manager::supervisor::CoreRuntimeEventKind;
use core_manager::supervisor::CoreState;
use core_manager::supervisor::CoreStatus;
use core_manager::supervisor::DelayOutcome;
use core_manager::supervisor::SelectionOutcome;
use core_manager::supervisor::SupervisorOptions;
use core_manager::transaction::CommittedMetadata as LocalCommitted;
use core_manager::transaction::RuntimeStore;
use gpui_proxy_platform::autolaunch::AutoLaunchBackend;
use gpui_proxy_platform::autolaunch::RegistryValueKind;
use gpui_proxy_platform::autolaunch::RunValueEntry;
use gpui_proxy_platform::deeplink::DeepLinkBackend;
use gpui_proxy_platform::deeplink::DeepLinkValue;
use gpui_proxy_platform::sysproxy::ProxyBackend;
use gpui_proxy_platform::sysproxy::ProxyField;
use gpui_proxy_platform::sysproxy::ProxySnapshot;
use gpui_proxy_platform::sysproxy::RegistryValue;
use serde_json::Value;
use serde_json::json;
use service_ipc::ApplyConfigCommand;
use service_ipc::ApplyConfigResult;
use service_ipc::CommittedMetadata;
use service_ipc::OperationState;
use service_ipc::OperationStatusReport;
use service_ipc::ServiceCoreState;
use service_ipc::ServiceError;
use service_ipc::ServiceErrorCode;
use service_ipc::ServiceResult;
use service_ipc::ServiceStatus;
use service_ipc::StartCoreCommand;
use service_ipc::StartCoreResult;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;
use subscription::normalize::parse_subscription;
use subscription::profile::ProfileKind;
use subscription::profile::ProfileStore;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use uuid::Uuid;

pub fn spawn_http_loop<F, Fut>(listener: TcpListener, handler: F) -> tokio::task::JoinHandle<()>
where
    F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(handler(stream));
        }
    })
}

pub const TOKEN_URL_SECRET: &str = "tokenSecret123456";

pub fn proxies_yaml(marker: &str) -> String {
    "proxies:\n  - {name: NodeA, type: direct}\n  - {name: NodeB, type: direct}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [NodeB, NodeA, DIRECT]\nrules:\n  - MATCH,Proxy\n"
        .replace("NodeA", &format!("{marker}A"))
}

pub type CandidateRecord = (String, Option<String>, Option<String>, u64, u16, u16);

pub fn make_proxy_info(name: &str, ptype: &str, now: Option<&str>, all: Vec<&str>) -> ProxyInfo {
    ProxyInfo {
        name: name.to_string(),
        proxy_type: ptype.to_string(),
        now: now.map(str::to_string),
        all: all.into_iter().map(str::to_string).collect(),
        history: Vec::new(),
        extra: Default::default(),
    }
}

pub fn sample_proxies(selected: &str) -> ProxiesResponse {
    let mut map = BTreeMap::new();
    map.insert(
        "Proxy".to_string(),
        make_proxy_info(
            "Proxy",
            "Selector",
            Some(selected),
            vec!["NodeB", "NodeA", "DIRECT"],
        ),
    );
    map.insert(
        "Other".to_string(),
        make_proxy_info("Other", "Selector", Some("NodeA"), vec!["NodeA", "NodeB"]),
    );
    for (name, delay) in [("NodeA", 80u64), ("NodeB", 120u64)] {
        let mut info = make_proxy_info(name, "Direct", None, vec![]);
        info.history.push(ProxyHistory {
            time: "now".to_string(),
            delay,
        });
        map.insert(name.to_string(), info);
    }
    map.insert(
        "DIRECT".to_string(),
        make_proxy_info("DIRECT", "Direct", None, vec![]),
    );
    ProxiesResponse { proxies: map }
}

#[derive(Clone)]
pub struct MemoryProxyHandle {
    pub state: Arc<Mutex<MemoryProxyState>>,
}

pub struct MemoryProxyState {
    pub snapshot: ProxySnapshot,
    pub writes: Vec<ProxyField>,
    pub fail_refresh: bool,
}

impl MemoryProxyHandle {
    pub fn new(initial: ProxySnapshot) -> Self {
        Self {
            state: Arc::new(Mutex::new(MemoryProxyState {
                snapshot: initial,
                writes: Vec::new(),
                fail_refresh: false,
            })),
        }
    }

    pub fn snapshot(&self) -> ProxySnapshot {
        self.state.lock().unwrap().snapshot.clone()
    }

    pub fn set_snapshot(&self, snap: ProxySnapshot) {
        self.state.lock().unwrap().snapshot = snap;
    }

    pub fn writes(&self) -> Vec<ProxyField> {
        self.state.lock().unwrap().writes.clone()
    }
}

impl ProxyBackend for MemoryProxyHandle {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.snapshot())
    }

    fn write_value(
        &mut self,
        key: ProxyField,
        value: &Option<RegistryValue>,
    ) -> anyhow::Result<()> {
        let mut guard = self.state.lock().unwrap();
        guard.snapshot.set(key, value.clone());
        guard.writes.push(key);
        Ok(())
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        if self.state.lock().unwrap().fail_refresh {
            anyhow::bail!("injected refresh failure");
        }
        Ok(())
    }
}

pub struct MockCoreShared {
    pub status: CoreStatus,
    pub proxies: ProxiesResponse,
    pub event_tx: async_channel::Sender<CoreRuntimeEvent>,
    pub event_rx: async_channel::Receiver<CoreRuntimeEvent>,
    pub in_flight: usize,
    pub max_in_flight: usize,
    pub switch_calls: Vec<(String, String)>,
    pub candidate_modes: Vec<CandidateRecord>,
    pub candidate_inputs: Vec<CandidateInput>,
    pub apply_queue: VecDeque<Result<(), SupervisorError>>,
    pub apply_commit_fault: Option<crate::backend::CandidateCommitState>,
    pub switch_queue: VecDeque<SupervisorError>,
    pub apply_delay_ms: u64,
    pub restart_delay_ms: u64,
    pub switch_delay_ms: u64,
    pub delay_test_delay_ms: u64,
    pub group_delay_delay_ms: u64,
    pub delay_test_error: Option<SupervisorError>,
    pub group_delay_fail: bool,
    pub fail_proxies: Option<String>,
    pub bump_actual_mixed_by: u16,
    pub stop_calls: usize,
    pub shutdown_calls: usize,
    pub op_gate: Option<Arc<MockOpGate>>,
    pub stop_gate: Option<Arc<MockOpGate>>,
    pub fail_shutdowns: bool,
    pub closed: bool,
    pub close_on_shutdown: bool,
    pub stop_error_detail: Option<String>,
}

pub struct MockOpGate {
    pub started: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

impl MockOpGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }

    pub async fn wait_started(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.started.notified())
            .await
            .expect("gated mock operation started");
    }

    pub fn release(&self) {
        self.release.notify_one();
    }
}

#[derive(Clone)]
pub struct MockCore {
    pub shared: Arc<Mutex<MockCoreShared>>,
}

pub struct InFlightGuard {
    pub shared: Arc<Mutex<MockCoreShared>>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut g = self.shared.lock().unwrap();
        g.in_flight = g.in_flight.saturating_sub(1);
    }
}

impl MockCore {
    pub fn new(initial_gen: Uuid) -> Self {
        let (event_tx, event_rx) = async_channel::bounded(256);
        Self {
            shared: Arc::new(Mutex::new(MockCoreShared {
                status: CoreStatus {
                    state: CoreState::Stopped,
                    ..CoreStatus::default()
                },
                proxies: sample_proxies("NodeA"),
                event_tx,
                event_rx,
                in_flight: 0,
                max_in_flight: 0,
                switch_calls: Vec::new(),
                candidate_modes: Vec::new(),
                candidate_inputs: Vec::new(),
                apply_queue: VecDeque::new(),
                apply_commit_fault: None,
                switch_queue: VecDeque::new(),
                apply_delay_ms: 0,
                restart_delay_ms: 0,
                switch_delay_ms: 0,
                delay_test_delay_ms: 0,
                group_delay_delay_ms: 0,
                delay_test_error: None,
                group_delay_fail: false,
                fail_proxies: None,
                bump_actual_mixed_by: 0,
                stop_calls: 0,
                shutdown_calls: 0,
                op_gate: None,
                stop_gate: None,
                fail_shutdowns: false,
                closed: false,
                close_on_shutdown: false,
                stop_error_detail: None,
            })),
        }
        .with_running_gen(initial_gen)
    }

    pub fn with_running_gen(self, gen_uuid: Uuid) -> Self {
        {
            let mut g = self.shared.lock().unwrap();
            let gen_str = gen_uuid.to_string();
            g.status.state = CoreState::Running {
                core_generation: gen_str,
            };
            g.status.desired_running = true;
            g.status.mixed_port = Some(7890);
            g.status.controller_port = Some(19090);
            g.status.version = Some("mock-1.0".to_string());
            g.status.pid = Some(4242);
        }
        self
    }

    pub fn force_stopped(&self) {
        self.shared.lock().unwrap().status.state = CoreState::Stopped;
    }

    pub fn set_running_gen(&self, gen_uuid: Uuid) {
        let mut g = self.shared.lock().unwrap();
        g.status.state = CoreState::Running {
            core_generation: gen_uuid.to_string(),
        };
        g.status.desired_running = true;
    }

    pub fn is_closed(&self) -> bool {
        self.shared.lock().unwrap().closed
    }

    pub fn gen_string(g: &MockCoreShared) -> String {
        match &g.status.state {
            CoreState::Running { core_generation } | CoreState::Starting { core_generation } => {
                core_generation.clone()
            }
            _ => Uuid::nil().to_string(),
        }
    }

    pub fn enter(&self) -> InFlightGuard {
        let mut g = self.shared.lock().unwrap();
        g.in_flight += 1;
        g.max_in_flight = g.max_in_flight.max(g.in_flight);
        drop(g);
        InFlightGuard {
            shared: self.shared.clone(),
        }
    }
}

impl CoreBackend for MockCore {
    fn status(&self) -> CoreStatus {
        self.shared.lock().unwrap().status.clone()
    }

    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.shared.lock().unwrap().event_rx.clone()
    }

    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move { self.run_candidate(input, true).await.map_err(Into::into) })
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            match self.run_candidate(input, false).await {
                Ok(status) => Ok(status),
                Err(source) => {
                    let commit = self
                        .shared
                        .lock()
                        .unwrap()
                        .apply_commit_fault
                        .take()
                        .unwrap_or(crate::backend::CandidateCommitState::Rejected);
                    Err(crate::backend::CandidateBackendError { source, commit })
                }
            }
        })
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let _guard = self.enter();
            let restart_delay_ms = self.shared.lock().unwrap().restart_delay_ms;
            if restart_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(restart_delay_ms)).await;
            }
            let new_gen = Uuid::new_v4();
            let mut g = self.shared.lock().unwrap();
            g.status.state = CoreState::Running {
                core_generation: new_gen.to_string(),
            };
            Ok(g.status.clone())
        })
    }

    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.run_candidate_recover())
    }

    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let stop_gate = self.shared.lock().unwrap().stop_gate.take();
            if let Some(gate) = stop_gate {
                gate.started.notify_one();
                gate.release.notified().await;
            }
            let _guard = self.enter();
            let mut g = self.shared.lock().unwrap();
            if g.closed {
                return Err(SupervisorError::ChannelClosed);
            }
            g.stop_calls += 1;
            if let Some(detail) = &g.stop_error_detail {
                return Err(SupervisorError::Unhealthy {
                    detail: detail.clone(),
                });
            }
            g.status.state = CoreState::Stopped;
            g.status.desired_running = false;
            g.status.pid = None;
            let tx = g.event_tx.clone();
            let cg = g.status.last_core_generation.clone().unwrap_or_default();
            drop(g);
            if let Ok(uuid) = Uuid::parse_str(&cg) {
                let _ = tx.try_send(CoreRuntimeEvent {
                    core_generation: uuid,
                    kind: CoreRuntimeEventKind::Stopped,
                });
            }
            Ok(self.status())
        })
    }

    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let mut g = self.shared.lock().unwrap();
            g.shutdown_calls += 1;
            if g.closed {
                return Err(SupervisorError::ChannelClosed);
            }
            if g.fail_shutdowns {
                return Err(SupervisorError::CleanupFailed {
                    detail: "injected supervisor shutdown failure".to_string(),
                });
            }
            g.status.state = CoreState::Stopped;
            g.status.desired_running = false;
            g.status.pid = None;
            if g.close_on_shutdown {
                g.closed = true;
            }
            Ok(g.status.clone())
        })
    }

    fn switch_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>> {
        Box::pin(async move {
            let _guard = self.enter();
            let (delay_ms, start_gen_str, gate) = {
                let mut g = self.shared.lock().unwrap();
                g.switch_calls.push((group.to_string(), node.to_string()));
                (
                    g.switch_delay_ms,
                    MockCore::gen_string(&g),
                    g.op_gate.take(),
                )
            };
            if let Some(gate) = gate {
                gate.started.notify_one();
                gate.release.notified().await;
            }
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let mut g = self.shared.lock().unwrap();
            if let Some(err) = g.switch_queue.pop_front() {
                return Err(err);
            }
            if let Some(info) = g.proxies.proxies.get_mut(group) {
                info.now = Some(node.to_string());
            }
            let gen_uuid = Uuid::parse_str(&start_gen_str).unwrap_or_else(|_| Uuid::new_v4());
            Ok(SelectionOutcome {
                core_generation: gen_uuid,
                proxies: g.proxies.clone(),
            })
        })
    }

    fn delay_test<'a>(
        &'a self,
        _name: &'a str,
        _test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        Box::pin(async move {
            let _guard = self.enter();
            let delay_ms = self.shared.lock().unwrap().delay_test_delay_ms;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let g = self.shared.lock().unwrap();
            if let Some(err) = &g.delay_test_error {
                return Err(clone_sup_error(err));
            }
            let gen_uuid =
                Uuid::parse_str(&MockCore::gen_string(&g)).unwrap_or_else(|_| Uuid::nil());
            let usable = timeout_ms >= 100;
            Ok(DelayOutcome {
                core_generation: gen_uuid,
                delay_ms: if usable { 123 } else { 0 },
                usable,
            })
        })
    }

    fn group_delay_test<'a>(
        &'a self,
        _group: &'a str,
        _test_url: &'a str,
        _timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        Box::pin(async move {
            let _guard = self.enter();
            let (delay_ms, gate) = {
                let mut g = self.shared.lock().unwrap();
                (g.group_delay_delay_ms, g.op_gate.take())
            };
            if let Some(gate) = gate {
                gate.started.notify_one();
                gate.release.notified().await;
            }
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let g = self.shared.lock().unwrap();
            if g.group_delay_fail {
                return Err(SupervisorError::Api(ApiError::new(
                    ApiErrorKind::HttpStatus {
                        status: 504,
                        message: Some("gateway timeout".into()),
                    },
                )));
            }
            Ok(BTreeMap::from([
                ("NodeA".to_string(), 55),
                ("NodeB".to_string(), 0),
            ]))
        })
    }

    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, crate::AppError>> {
        Box::pin(async move {
            let g = self.shared.lock().unwrap();
            if let Some(msg) = &g.fail_proxies {
                return Err(crate::AppError::new(
                    crate::AppErrorKind::CoreLifecycle,
                    msg,
                ));
            }
            Ok(g.proxies.clone())
        })
    }
}

impl MockCore {
    pub async fn run_candidate(
        &self,
        input: CandidateInput,
        is_start: bool,
    ) -> Result<CoreStatus, SupervisorError> {
        let _guard = self.enter();
        let delay = self.shared.lock().unwrap().apply_delay_ms;
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let mut g = self.shared.lock().unwrap();
        if g.closed {
            return Err(SupervisorError::ChannelClosed);
        }
        g.candidate_modes.push((
            input.settings.mode.clone(),
            input.profile_id.clone(),
            input.source_revision.clone(),
            input.op_seq,
            input.settings.mixed_port,
            input.settings.controller_port,
        ));
        g.candidate_inputs.push(input.clone());
        if let Some(err) = g.apply_queue.pop_front().and_then(|r| r.err()) {
            return Err(err);
        }
        let gen_str = if is_start || !matches!(g.status.state, CoreState::Running { .. }) {
            Uuid::new_v4().to_string()
        } else {
            MockCore::gen_string(&g)
        };
        let mixed = input
            .settings
            .mixed_port
            .saturating_add(g.bump_actual_mixed_by);
        g.status.state = CoreState::Running {
            core_generation: gen_str.clone(),
        };
        g.status.desired_running = true;
        g.status.mixed_port = Some(mixed);
        g.status.controller_port = Some(input.settings.controller_port);
        g.status.active_config_generation = Some(Uuid::new_v4().to_string());
        g.status.version = Some("mock-1.0".to_string());
        g.status.pid = Some(4242);
        g.status.last_error = None;
        let gen_uuid = Uuid::parse_str(&gen_str).unwrap();
        let _ = g.event_tx.try_send(CoreRuntimeEvent {
            core_generation: gen_uuid,
            kind: CoreRuntimeEventKind::ConfigCommitted {
                config_generation: Uuid::new_v4().to_string(),
            },
        });
        Ok(g.status.clone())
    }

    pub async fn run_candidate_recover(&self) -> Result<CoreStatus, SupervisorError> {
        let _guard = self.enter();
        let mut g = self.shared.lock().unwrap();
        g.status.state = CoreState::Running {
            core_generation: Uuid::new_v4().to_string(),
        };
        g.status.desired_running = true;
        g.status.last_error = None;
        Ok(g.status.clone())
    }
}

pub fn clone_sup_error(err: &SupervisorError) -> SupervisorError {
    match err {
        SupervisorError::NotRunning => SupervisorError::NotRunning,
        SupervisorError::AlreadyRunning => SupervisorError::AlreadyRunning,
        SupervisorError::Unhealthy { detail } => SupervisorError::Unhealthy {
            detail: detail.clone(),
        },
        SupervisorError::StartupFailed { attempts, detail } => SupervisorError::StartupFailed {
            attempts: *attempts,
            detail: detail.clone(),
        },
        SupervisorError::Api(e) => SupervisorError::Api(ApiError::new(match &e.kind {
            ApiErrorKind::HttpStatus { status, message } => ApiErrorKind::HttpStatus {
                status: *status,
                message: message.clone(),
            },
            ApiErrorKind::Timeout => ApiErrorKind::Timeout,
            ApiErrorKind::Transport { detail } => ApiErrorKind::Transport {
                detail: detail.clone(),
            },
            ApiErrorKind::InvalidResponse { detail } => ApiErrorKind::InvalidResponse {
                detail: detail.clone(),
            },
            ApiErrorKind::ResponseTooLarge { limit } => {
                ApiErrorKind::ResponseTooLarge { limit: *limit }
            }
            _ => ApiErrorKind::Timeout,
        })),
        _ => SupervisorError::ChannelClosed,
    }
}

pub struct TestEnv {
    pub _temp: tempfile::TempDir,
    pub paths: AppPaths,
    pub core: MockCore,
    pub proxy: MemoryProxyHandle,
}

pub fn test_tempdir() -> tempfile::TempDir {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root above crates/app-service");
    let root = workspace_root.join("target").join("app-service-test-tmp");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::Builder::new().tempdir_in(root).unwrap()
}

pub fn make_env(initial: ProxySnapshot, core_running: bool) -> TestEnv {
    let temp = test_tempdir();
    let paths = AppPaths::new(temp.path().join("home"));
    let settings = AppSettings::default();
    SettingsStore::from_paths(paths.clone())
        .save(&settings)
        .unwrap();
    let core = if core_running {
        MockCore::new(Uuid::new_v4())
    } else {
        let c = MockCore::new(Uuid::new_v4());
        c.force_stopped();
        c
    };
    TestEnv {
        _temp: temp,
        paths,
        core,
        proxy: MemoryProxyHandle::new(initial),
    }
}

pub fn actor_options(env: &TestEnv) -> AppActorOptions {
    let core = env.core.clone();
    let mut opts = AppActorOptions {
        paths: Some(env.paths.clone()),
        command_capacity: 64,
        event_capacity: 64,
        ..AppActorOptions::default()
    };
    opts.download_options.allow_private_addresses = true;
    opts.with_sysproxy_backend(env.proxy.clone())
        .with_core_factory_for_test(move |_paths, _settings, _opts| {
            Ok(Box::new(core.clone()) as Box<dyn crate::backend::CoreBackend>)
        })
}

impl AppActorOptions {
    pub fn with_core_factory_for_test<F>(mut self, factory: F) -> Self
    where
        F: Fn(
                &AppPaths,
                AppSettings,
                &SupervisorOptions,
            ) -> Result<Box<dyn crate::backend::CoreBackend>, crate::AppError>
            + Send
            + Sync
            + 'static,
    {
        self.core_factory = Some(Arc::new(factory));
        self
    }
}

pub fn original_proxy_snapshot() -> ProxySnapshot {
    ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: None,
        proxy_override: Some(RegistryValue::RegSz("orig-bypass.local".to_string())),
    }
}

pub async fn wait_until(mut predicate: impl FnMut() -> bool, timeout_ms: u64) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        if predicate() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    predicate()
}

pub struct LocalSubServer {
    pub url: String,
    pub response: Arc<Mutex<(u16, String)>>,
    pub hits: Arc<AtomicUsize>,
    pub task: tokio::task::JoinHandle<()>,
}

impl LocalSubServer {
    pub async fn start(initial_status: u16, initial_body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let response = Arc::new(Mutex::new((initial_status, initial_body)));
        let hits = Arc::new(AtomicUsize::new(0));
        let resp_clone = response.clone();
        let hits_clone = hits.clone();
        let task = spawn_http_loop(listener, move |mut stream| {
            let resp_data = resp_clone.lock().unwrap().clone();
            let hits_c = hits_clone.clone();
            async move {
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 2048];
                let _ =
                    tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await;
                let (status, body) = resp_data;
                let reason = if status == 200 { "OK" } else { "Error" };
                let header = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\nConnection: close\r\nprofile-title: TestProfile\r\nsubscription-userinfo: upload=100; download=200; total=1000; expire=1700000000\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}/sub?token={TOKEN_URL_SECRET}"),
            response,
            hits,
            task,
        }
    }

    pub fn set_response(&self, status: u16, body: String) {
        *self.response.lock().unwrap() = (status, body);
    }

    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for LocalSubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn rt() -> &'static AppRuntime {
    Box::leak(Box::new(AppRuntime::new(2).unwrap()))
}

pub fn settings_secret(env: &TestEnv) -> String {
    SettingsStore::from_paths(env.paths.clone())
        .load()
        .unwrap()
        .controller_secret
}

pub trait EnvProfileExt {
    fn core_profile_file(&self) -> subscription::ProfilesFile;
}

impl LocalSubServer {
    pub fn url_port(&self) -> u16 {
        url::Url::parse(&self.url).unwrap().port().unwrap()
    }
}

impl EnvProfileExt for TestEnv {
    fn core_profile_file(&self) -> subscription::ProfilesFile {
        subscription::ProfileStore::new(self.paths.root().to_path_buf())
            .load_profiles()
            .unwrap()
    }
}

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub enum WsControl {
    Text(String),
    CloseNow,
}

pub struct WsConnRecord {
    pub uri: String,
    pub tx: mpsc::UnboundedSender<WsControl>,
}

#[derive(Default)]
pub struct WsServerShared {
    pub accepted: usize,
    pub closed: usize,
    pub handshakes: Vec<String>,
    pub conns: Vec<WsConnRecord>,
}

pub struct WsTestServer {
    pub(crate) port: u16,
    pub shared: Arc<Mutex<WsServerShared>>,
    pub task: tokio::task::JoinHandle<()>,
}

impl WsTestServer {
    pub async fn spawn(secret: &str, reject_auth: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Mutex::new(WsServerShared::default()));
        let state = Arc::clone(&shared);
        let expected_secret = secret.to_string();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state);
                let secret_clone = expected_secret.clone();
                tokio::spawn(async move {
                    handle_ws_client(stream, secret_clone, reject_auth, st).await;
                });
            }
        });
        Self { port, shared, task }
    }

    pub fn conns_for(&self, path_prefix: &str) -> Vec<mpsc::UnboundedSender<WsControl>> {
        self.shared
            .lock()
            .unwrap()
            .conns
            .iter()
            .filter(|c| c.uri.starts_with(path_prefix))
            .map(|c| c.tx.clone())
            .collect()
    }

    pub fn accepted_count(&self) -> usize {
        self.shared.lock().unwrap().accepted
    }

    pub fn closed_count(&self) -> usize {
        self.shared.lock().unwrap().closed
    }
}

impl Drop for WsTestServer {
    fn drop(&mut self) {
        self.task.abort();
        let conns: Vec<_> = self
            .shared
            .lock()
            .unwrap()
            .conns
            .iter()
            .map(|c| c.tx.clone())
            .collect();
        for tx in conns {
            let _ = tx.send(WsControl::CloseNow);
        }
    }
}

pub async fn handle_ws_client(
    stream: TcpStream,
    expected_secret: String,
    reject_auth: bool,
    shared: Arc<Mutex<WsServerShared>>,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), reader.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if buf.len() > 16 * 1024 {
                    return;
                }
            }
            _ => return,
        }
    }
    let req_text = String::from_utf8_lossy(&buf).to_string();
    let mut lines = req_text.lines();
    let first_line = lines.next().unwrap_or("").to_string();
    let uri = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let mut key = String::new();
    let mut auth = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("sec-websocket-key") {
                key = value.trim().to_string();
            } else if name.eq_ignore_ascii_case("authorization") {
                auth = value.trim().to_string();
            }
        }
    }
    if reject_auth || auth != format!("Bearer {expected_secret}") {
        let _ = writer
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = writer.shutdown().await;
        return;
    }
    let accept = base64_encode(&sha1_digest(
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    ));
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if writer.write_all(resp.as_bytes()).await.is_err() {
        return;
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<WsControl>();
    {
        let mut g = shared.lock().unwrap();
        g.accepted += 1;
        g.handshakes.push(uri.clone());
        g.conns.push(WsConnRecord { uri, tx });
    }

    let mut read_buf = [0u8; 1024];
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Some(WsControl::Text(text)) => {
                        let payload = text.as_bytes();
                        let mut frame = Vec::with_capacity(payload.len() + 10);
                        frame.push(0x81);
                        if payload.len() < 126 {
                            frame.push(payload.len() as u8);
                        } else if payload.len() <= u16::MAX as usize {
                            frame.push(126);
                            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                        } else {
                            frame.push(127);
                            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
                        }
                        frame.extend_from_slice(payload);
                        if writer.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                    Some(WsControl::CloseNow) | None => break,
                }
            }
            read = reader.read(&mut read_buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
    let _ = writer.shutdown().await;
    shared.lock().unwrap().closed += 1;
}

pub async fn ws_send(tx: &mpsc::UnboundedSender<WsControl>, text: String) {
    tx.send(WsControl::Text(text)).unwrap();
}

pub async fn wait_for<F: Fn() -> bool>(desc: &str, timeout: Duration, pred: F) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {desc}");
}

pub async fn assert_condition_never<F: Fn() -> bool>(desc: &str, window: Duration, pred: F) {
    let deadline = tokio::time::Instant::now() + window;
    while tokio::time::Instant::now() < deadline {
        assert!(!pred(), "condition became true during window: {desc}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!pred(), "condition became true at window end: {desc}");
}

#[derive(Clone)]
pub struct MemSysproxy {
    pub current: Arc<Mutex<ProxySnapshot>>,
}

impl ProxyBackend for MemSysproxy {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.current.lock().unwrap().clone())
    }

    fn write_value(
        &mut self,
        key: ProxyField,
        value: &Option<RegistryValue>,
    ) -> anyhow::Result<()> {
        self.current.lock().unwrap().set(key, value.clone());
        Ok(())
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct MockAutoLaunch {
    pub inner: Arc<Mutex<MockAutoLaunchState>>,
}

#[derive(Default)]
pub struct MockAutoLaunchState {
    pub entries: HashMap<String, RunValueEntry>,
    pub fail_writes: bool,
    pub writes: usize,
}

impl AutoLaunchRestoreBackend for MockAutoLaunch {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected auto-launch restore failure");
        }
        g.entries.insert(value_name.to_string(), entry.clone());
        Ok(())
    }
}

impl AutoLaunchBackend for MockAutoLaunch {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        Ok(self.inner.lock().unwrap().entries.get(value_name).cloned())
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected auto-launch write failure");
        }
        g.writes += 1;
        g.entries.insert(
            value_name.to_string(),
            RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: data.to_string(),
            },
        );
        Ok(())
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected auto-launch delete failure");
        }
        g.writes += 1;
        g.entries.remove(value_name);
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct MockDeepLink {
    pub inner: Arc<Mutex<MockDeepLinkState>>,
}

#[derive(Default)]
pub struct MockDeepLinkState {
    pub values: HashMap<(String, String), DeepLinkValue>,
    pub fail_writes: bool,
}

impl DeepLinkBackend for MockDeepLink {
    fn read_value(
        &mut self,
        subkey: &str,
        value_name: &str,
    ) -> anyhow::Result<Option<DeepLinkValue>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .values
            .get(&(subkey.to_string(), value_name.to_string()))
            .cloned())
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected deep-link write failure");
        }
        g.values.insert(
            (subkey.to_string(), value_name.to_string()),
            DeepLinkValue {
                kind: RegistryValueKind::Sz,
                data: data.to_string(),
            },
        );
        Ok(())
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected deep-link delete failure");
        }
        g.values
            .remove(&(subkey.to_string(), value_name.to_string()));
        Ok(())
    }

    fn delete_key_if_empty(&mut self, _subkey: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

pub struct RealtimeCoreShared {
    pub status: CoreStatus,
    pub event_tx: async_channel::Sender<CoreRuntimeEvent>,
    pub event_rx: async_channel::Receiver<CoreRuntimeEvent>,
    pub connections: ConnectionsResponse,
    pub rules: RulesResponse,
    pub conn_calls: usize,
    pub conn_gate: Option<Arc<ConnGate>>,
    pub close_gate: Option<Arc<ConnGate>>,
    pub rule_calls: usize,
    pub delay_calls: usize,
    pub closed_ids: Vec<String>,
    pub close_all_calls: usize,
    pub conn_delay_ms: u64,
    pub close_delay_ms: u64,
    pub fail_connections: Option<String>,
    pub fail_rules: Option<String>,
    pub fail_close: bool,
    pub apply_fail: bool,
    pub ws_port: Option<u16>,
}

pub struct ConnGate {
    pub started: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

impl ConnGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }

    pub async fn wait_started(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.started.notified())
            .await
            .expect("connection poll started");
    }

    pub fn release(&self) {
        self.release.notify_one();
    }
}

#[derive(Clone)]
pub struct RealtimeCoreMock {
    pub shared: Arc<Mutex<RealtimeCoreShared>>,
}

impl RealtimeCoreMock {
    pub fn new(gen_id: Uuid, running: bool) -> Self {
        let (event_tx, event_rx) = async_channel::bounded(256);
        let mut status = CoreStatus {
            mixed_port: Some(7890),
            controller_port: Some(19090),
            version: Some("mock-realtime".to_string()),
            pid: Some(1234),
            ..CoreStatus::default()
        };
        if running {
            status.state = CoreState::Running {
                core_generation: gen_id.to_string(),
            };
            status.desired_running = true;
        }
        Self {
            shared: Arc::new(Mutex::new(RealtimeCoreShared {
                status,
                event_tx,
                event_rx,
                connections: ConnectionsResponse {
                    download_total: 100,
                    upload_total: 50,
                    connections: vec![sample_conn("c1")],
                    extra: Default::default(),
                },
                rules: sample_rules(5),
                conn_calls: 0,
                conn_gate: None,
                close_gate: None,
                rule_calls: 0,
                delay_calls: 0,
                closed_ids: Vec::new(),
                close_all_calls: 0,
                conn_delay_ms: 0,
                close_delay_ms: 0,
                fail_connections: None,
                fail_rules: None,
                fail_close: false,
                apply_fail: false,
                ws_port: None,
            })),
        }
    }

    pub fn gen_uuid(&self) -> Uuid {
        match &self.shared.lock().unwrap().status.state {
            CoreState::Running { core_generation } => Uuid::parse_str(core_generation).unwrap(),
            _ => Uuid::nil(),
        }
    }

    pub fn set_running(&self, gen_id: Uuid, emit_event: bool) {
        let (tx, old_gen) = {
            let mut g = self.shared.lock().unwrap();
            let old = match &g.status.state {
                CoreState::Running { core_generation } => Uuid::parse_str(core_generation).ok(),
                _ => None,
            };
            g.status.state = CoreState::Running {
                core_generation: gen_id.to_string(),
            };
            g.status.last_core_generation = Some(gen_id.to_string());
            g.status.desired_running = true;
            (g.event_tx.clone(), old)
        };
        if emit_event {
            if let Some(old) = old_gen.filter(|o| *o != gen_id) {
                let _ = tx.try_send(CoreRuntimeEvent {
                    core_generation: old,
                    kind: CoreRuntimeEventKind::Stopped,
                });
            }
            let _ = tx.try_send(CoreRuntimeEvent {
                core_generation: gen_id,
                kind: CoreRuntimeEventKind::StateChanged(CoreState::Running {
                    core_generation: gen_id.to_string(),
                }),
            });
        }
    }

    pub fn set_stopped(&self) {
        let (tx, old_gen) = {
            let mut g = self.shared.lock().unwrap();
            let old = match &g.status.state {
                CoreState::Running { core_generation } => {
                    Uuid::parse_str(core_generation).unwrap_or_else(|_| Uuid::nil())
                }
                _ => Uuid::nil(),
            };
            g.status.state = CoreState::Stopped;
            g.status.desired_running = false;
            g.status.pid = None;
            (g.event_tx.clone(), old)
        };
        if !old_gen.is_nil() {
            let _ = tx.try_send(CoreRuntimeEvent {
                core_generation: old_gen,
                kind: CoreRuntimeEventKind::Stopped,
            });
        }
    }

    pub fn connections_response_with_count(count: usize) -> ConnectionsResponse {
        let items = (0..count)
            .map(|i| sample_conn(&format!("conn-{i:04}")))
            .collect();
        ConnectionsResponse {
            download_total: 10_000,
            upload_total: 5_000,
            connections: items,
            extra: Default::default(),
        }
    }
}

pub fn sample_conn(id: &str) -> core_api::ConnectionInfo {
    serde_json::from_value(json!({
        "id": id,
        "metadata": {
            "network": "tcp",
            "type": "HTTP",
            "sourceIP": "127.0.0.1",
            "destinationIP": "127.0.0.1",
            "destinationPort": "8080",
            "host": format!("{id}.example.test"),
            "process": "browser.exe"
        },
        "upload": 123,
        "download": 456,
        "start": "2026-12-24T00:00:00Z",
        "chains": ["NodeA", "Proxy"],
        "rule": "Match",
        "rulePayload": ""
    }))
    .unwrap()
}

pub fn sample_rules(count: usize) -> RulesResponse {
    let rules = (0..count)
        .map(|i| core_api::RuleInfo {
            rule_type: "DomainSuffix".to_string(),
            payload: format!("domain-{i}.example"),
            proxy: "Proxy".to_string(),
            index: Some(i as u64),
            size: None,
            extra: Default::default(),
        })
        .collect();
    RulesResponse { rules }
}

impl CoreBackend for RealtimeCoreMock {
    fn status(&self) -> CoreStatus {
        self.shared.lock().unwrap().status.clone()
    }

    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.shared.lock().unwrap().event_rx.clone()
    }

    fn start<'a>(
        &'a self,
        _input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            self.set_running(Uuid::new_v4(), true);
            Ok(self.status())
        })
    }

    fn apply<'a>(
        &'a self,
        _input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            if self.shared.lock().unwrap().apply_fail {
                return Err(SupervisorError::Cancelled.into());
            }
            Ok(self.status())
        })
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            self.set_running(Uuid::new_v4(), true);
            Ok(self.status())
        })
    }

    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move { Ok(self.status()) })
    }

    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            self.set_stopped();
            Ok(self.status())
        })
    }

    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let mut g = self.shared.lock().unwrap();
            g.status.state = CoreState::Stopped;
            g.status.desired_running = false;
            Ok(g.status.clone())
        })
    }

    fn switch_node<'a>(
        &'a self,
        _group: &'a str,
        _node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>> {
        Box::pin(async { Err(SupervisorError::Cancelled) })
    }

    fn delay_test<'a>(
        &'a self,
        _name: &'a str,
        _test_url: &'a str,
        _timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        self.shared.lock().unwrap().delay_calls += 1;
        Box::pin(async { Err(SupervisorError::Cancelled) })
    }

    fn group_delay_test<'a>(
        &'a self,
        _group: &'a str,
        _url: &'a str,
        _timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        self.shared.lock().unwrap().delay_calls += 1;
        Box::pin(async { Err(SupervisorError::Cancelled) })
    }

    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, AppError>> {
        Box::pin(async {
            Ok(ProxiesResponse {
                proxies: BTreeMap::new(),
            })
        })
    }

    fn connections<'a>(&'a self) -> BoxFut<'a, Result<ConnectionsResponse, AppError>> {
        Box::pin(async move {
            let (delay_ms, gate, fail, snapshot) = {
                let mut g = self.shared.lock().unwrap();
                g.conn_calls += 1;
                (
                    g.conn_delay_ms,
                    g.conn_gate.take(),
                    g.fail_connections.clone(),
                    g.connections.clone(),
                )
            };
            if let Some(gate) = gate {
                gate.started.notify_one();
                gate.release.notified().await;
            } else if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            if let Some(msg) = fail {
                return Err(AppError::new(AppErrorKind::CoreQueryFailed, msg));
            }
            Ok(snapshot)
        })
    }

    fn rules<'a>(&'a self) -> BoxFut<'a, Result<RulesResponse, AppError>> {
        Box::pin(async move {
            let (fail, snapshot) = {
                let mut g = self.shared.lock().unwrap();
                g.rule_calls += 1;
                (g.fail_rules.clone(), g.rules.clone())
            };
            if let Some(msg) = fail {
                return Err(AppError::new(AppErrorKind::CoreQueryFailed, msg));
            }
            Ok(snapshot)
        })
    }

    fn close_connection<'a>(&'a self, id: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        let id_owned = id.to_string();
        Box::pin(async move {
            let (delay, gate) = {
                let mut g = self.shared.lock().unwrap();
                g.closed_ids.push(id_owned);
                (g.close_delay_ms, g.close_gate.take())
            };
            if let Some(gate) = gate {
                gate.started.notify_one();
                gate.release.notified().await;
            } else if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if self.shared.lock().unwrap().fail_close {
                return Err(AppError::new(
                    AppErrorKind::ConnectionCloseFailed,
                    "injected close failure",
                ));
            }
            Ok(())
        })
    }

    fn close_all_connections<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let (delay, fail, gate) = {
                let mut g = self.shared.lock().unwrap();
                g.close_all_calls += 1;
                (g.close_delay_ms, g.fail_close, g.close_gate.take())
            };
            if let Some(gate) = gate {
                gate.started.notify_one();
                gate.release.notified().await;
            } else if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if fail {
                return Err(AppError::new(
                    AppErrorKind::ConnectionCloseFailed,
                    "injected close-all failure",
                ));
            }
            Ok(())
        })
    }

    fn realtime_transport(&self) -> Result<LocalTransport, AppError> {
        let g = self.shared.lock().unwrap();
        let port = g.ws_port.ok_or_else(|| {
            AppError::new(AppErrorKind::CoreNotRunning, "no realtime port configured")
        })?;
        let CoreState::Running { core_generation } = &g.status.state else {
            return Err(AppError::new(AppErrorKind::CoreNotRunning, "core stopped"));
        };
        let gen_uuid = Uuid::parse_str(core_generation).unwrap();
        LocalTransport::new(port, REALTIME_TEST_SECRET)
            .map(|t| t.with_core_generation(gen_uuid))
            .map_err(|e| AppError::from_api(AppErrorKind::CoreLifecycle, &e, REALTIME_TEST_SECRET))
    }
}

pub struct SubHttpState {
    pub hits: usize,
    pub in_flight: usize,
    pub max_in_flight: usize,
    pub delay_ms: u64,
    pub fail_status: Option<u16>,
    pub response_gate_tx: Option<tokio::sync::watch::Sender<bool>>,
    pub response_gate_rx: Option<tokio::sync::watch::Receiver<bool>>,
}

pub struct SubHttpServer {
    pub port: u16,
    pub state: Arc<Mutex<SubHttpState>>,
    pub task: tokio::task::JoinHandle<()>,
}

impl SubHttpServer {
    pub async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(SubHttpState {
            hits: 0,
            in_flight: 0,
            max_in_flight: 0,
            delay_ms: 0,
            fail_status: None,
            response_gate_tx: None,
            response_gate_rx: None,
        }));
        let st = Arc::clone(&state);
        let task = spawn_http_loop(listener, move |mut stream| {
            let s = Arc::clone(&st);
            async move {
                let mut buf = [0u8; 4096];
                let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(0);
                if n == 0 {
                    return;
                }
                let (hit_idx, delay_ms, fail_status, mut gate_rx) = {
                    let mut g = s.lock().unwrap();
                    g.hits += 1;
                    g.in_flight += 1;
                    g.max_in_flight = g.max_in_flight.max(g.in_flight);
                    (
                        g.hits,
                        g.delay_ms,
                        g.fail_status,
                        g.response_gate_rx.clone(),
                    )
                };
                struct Guard(Arc<Mutex<SubHttpState>>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        let mut g = self.0.lock().unwrap();
                        g.in_flight = g.in_flight.saturating_sub(1);
                    }
                }
                let _guard = Guard(Arc::clone(&s));

                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                if let Some(rx) = &mut gate_rx {
                    while !*rx.borrow_and_update() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
                let (status, body) = match fail_status {
                    Some(code) => (code, "upstream subscription failure".to_string()),
                    None => (
                        200,
                        format!(
                            "proxies:\n  - {{name: AutoNode{hit_idx}, type: direct}}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [AutoNode{hit_idx}, DIRECT]\nrules:\n  - MATCH,Proxy\n"
                        ),
                    ),
                };
                let reason = if status == 200 { "OK" } else { "Error" };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: text/yaml\r\nprofile-update-interval: 12\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        Self { port, state, task }
    }

    pub fn url(&self, token: &str) -> String {
        format!("http://127.0.0.1:{}/sub?token={}", self.port, token)
    }

    pub fn hits(&self) -> usize {
        self.state.lock().unwrap().hits
    }

    pub fn max_in_flight(&self) -> usize {
        self.state.lock().unwrap().max_in_flight
    }

    pub fn set_delay(&self, ms: u64) {
        self.state.lock().unwrap().delay_ms = ms;
    }

    pub fn hold_responses(&self) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let mut g = self.state.lock().unwrap();
        g.response_gate_tx = Some(tx);
        g.response_gate_rx = Some(rx);
    }

    pub fn release_responses(&self) {
        let mut g = self.state.lock().unwrap();
        if let Some(tx) = g.response_gate_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for SubHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct RealtimeTestEnv {
    pub _temp: tempfile::TempDir,
    pub paths: AppPaths,
    pub core: RealtimeCoreMock,
    pub sysproxy: MemSysproxy,
    pub auto_launch: MockAutoLaunch,
    pub deep_link: MockDeepLink,
    pub factory_paths: Arc<Mutex<Vec<PathBuf>>>,
    pub fail_settings_save: Arc<AtomicBool>,
}

pub fn run_rt<F, Fut>(f: F)
where
    F: FnOnce(RuntimeHandle) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let rt = AppRuntime::new(4).unwrap();
    let rt_handle = rt.handle();
    let inner_handle = rt_handle.clone();
    rt_handle.tokio_handle().block_on(async move {
        tokio::time::timeout(Duration::from_secs(30), f(inner_handle))
            .await
            .expect("realtime mock test timed out after 30s");
    });
}

pub const REALTIME_TEST_SECRET: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

impl RealtimeTestEnv {
    pub fn new(core_running: bool) -> Self {
        let temp = test_tempdir();
        let paths = AppPaths::new(temp.path().join("home"));
        let settings = AppSettings {
            controller_secret: REALTIME_TEST_SECRET.to_string(),
            ..Default::default()
        };
        SettingsStore::from_paths(paths.clone())
            .save(&settings)
            .unwrap();
        std::fs::create_dir_all(paths.root().join("core-bin")).unwrap();
        let dummy_core = paths.root().join("core-bin").join("mihomo.exe");
        std::fs::write(&dummy_core, b"MZ-placeholder").unwrap();

        let gen_id = Uuid::new_v4();
        let core = RealtimeCoreMock::new(gen_id, core_running);
        let sysproxy = MemSysproxy {
            current: Arc::new(Mutex::new(ProxySnapshot {
                proxy_enable: Some(RegistryValue::Dword(0)),
                proxy_server: None,
                proxy_override: None,
            })),
        };
        Self {
            _temp: temp,
            paths,
            core,
            sysproxy,
            auto_launch: MockAutoLaunch::default(),
            deep_link: MockDeepLink::default(),
            factory_paths: Arc::new(Mutex::new(Vec::new())),
            fail_settings_save: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn options(&self) -> AppActorOptions {
        let core = self.core.clone();
        let paths_record = Arc::clone(&self.factory_paths);
        let mut opts = AppActorOptions::default()
            .with_paths(self.paths.clone())
            .with_core_path(self.paths.root().join("core-bin").join("mihomo.exe"))
            .with_sysproxy_backend(self.sysproxy.clone())
            .with_exact_auto_launch_backend(self.auto_launch.clone())
            .with_deep_link_backend(self.deep_link.clone())
            .with_platform_exe_path(r"C:\Program Files\gpui proxy\gpui-proxy.exe");
        opts.connection_poll_interval = Duration::from_millis(40);
        opts.log_flush_interval = Duration::from_millis(40);
        opts.auto_refresh_initial_delay = Duration::from_secs(30);
        opts.fail_next_settings_save = self.fail_settings_save.clone();
        opts.download_options.allow_private_addresses = true;
        opts.core_factory = Some(Arc::new(move |_paths, _settings, sup_opts| {
            paths_record
                .lock()
                .unwrap()
                .push(sup_opts.core_path.clone());
            Ok(Box::new(core.clone()) as Box<dyn CoreBackend>)
        }));
        opts
    }

    pub async fn spawn_with(
        &self,
        rt: &RuntimeHandle,
        mutate: impl FnOnce(&mut AppActorOptions),
    ) -> AppActorHandle {
        let mut opts = self.options();
        mutate(&mut opts);
        AppActor::spawn(rt, opts).unwrap()
    }

    pub fn profiles_file(&self) -> subscription::profile::ProfilesFile {
        subscription::profile::ProfileStore::new(self.paths.root())
            .load_profiles()
            .unwrap()
    }
}

pub fn backdate_last_updated(paths: &AppPaths, profile_id: &str, unix_secs: i64) {
    let path = paths.profiles_json();
    let raw = std::fs::read(&path).unwrap();
    let mut value: Value = serde_json::from_slice(&raw).unwrap();
    for p in value["profiles"].as_array_mut().unwrap() {
        if p["id"].as_str() == Some(profile_id) {
            p["last_updated_at"] = json!(unix_secs);
        }
    }
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    core_manager::atomic_write::atomic_write_bytes(&path, &bytes).unwrap();
}

pub async fn inject_unresolved_switch_for_test(paths: &AppPaths, handle: &crate::AppActorHandle) {
    let record = crate::HostSwitchRecord {
        operation_id: Uuid::new_v4().to_string(),
        from_host: crate::HostKind::Local,
        to_host: crate::HostKind::Service,
        phase: crate::HostSwitchPhase::Prepared,
        prev_system_proxy_enabled: false,
    };
    let state_path = paths.root().join("ui-state.json");
    let mut map: serde_json::Map<String, Value> =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap_or_default();
    map.insert(
        "host_switch".to_string(),
        serde_json::to_value(&record).unwrap(),
    );
    core_manager::atomic_write::atomic_write_bytes(
        &state_path,
        &serde_json::to_vec_pretty(&Value::Object(map)).unwrap(),
    )
    .unwrap();
    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::HostSwitchInProgress);
    assert!(handle.snapshot().host_switch.is_some());
}

pub struct StalledHandshakeServer {
    pub port: u16,
    pub accepted: Arc<std::sync::atomic::AtomicUsize>,
    pub request_read: Arc<tokio::sync::Notify>,
    pub task: tokio::task::JoinHandle<()>,
}

impl StalledHandshakeServer {
    pub async fn spawn() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request_read = Arc::new(tokio::sync::Notify::new());
        let accepted_inner = accepted.clone();
        let notify_inner = request_read.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                accepted_inner.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let notify_conn = notify_inner.clone();
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buf = [0u8; 1024];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await
                        && n > 0
                    {
                        notify_conn.notify_one();
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                });
            }
        });
        Self {
            port,
            accepted,
            request_read,
            task,
        }
    }
}

pub struct World {
    pub local_running: bool,
    pub service_running: bool,
    pub double_core: bool,
    pub proxy: ProxySnapshot,
    pub proxy_writes: usize,
    pub fail_proxy_writes_remaining: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum StopFailureKind {
    Crashed,
    Stopping,
    Restarting,
    StalePidNotRunning,
}

pub struct LocalSim {
    pub status: CoreStatus,
    pub start_calls: usize,
    pub stop_calls: usize,
    pub restart_calls: usize,
    pub apply_calls: usize,
    pub fail_starts: usize,
    pub fail_restarts: usize,
    pub fail_stops: u64,
    pub stop_failure_state: StopFailureKind,
    pub proxy_fail_on_failed_start: Option<u64>,
    pub start_delay_ms: u64,
    pub start_gate: Option<Arc<MockOpGate>>,
    pub last_inputs: Vec<CandidateInput>,
}

pub struct LocalMocks {
    pub world: Arc<Mutex<World>>,
    pub local: Arc<Mutex<LocalSim>>,
    pub paths: AppPaths,
    pub events_rx: async_channel::Receiver<CoreRuntimeEvent>,
    pub _events_tx: async_channel::Sender<CoreRuntimeEvent>,
    pub next_pid: Arc<Mutex<u32>>,
}

impl LocalMocks {
    pub fn factory(&self) -> crate::actor::CoreFactory {
        let me = Self {
            world: self.world.clone(),
            local: self.local.clone(),
            paths: self.paths.clone(),
            events_rx: self.events_rx.clone(),
            _events_tx: self._events_tx.clone(),
            next_pid: self.next_pid.clone(),
        };
        Arc::new(move |_, _, _| {
            Ok(Box::new(MockLocalBackend {
                shared: LocalMocks {
                    world: me.world.clone(),
                    local: me.local.clone(),
                    paths: me.paths.clone(),
                    events_rx: me.events_rx.clone(),
                    _events_tx: me._events_tx.clone(),
                    next_pid: me.next_pid.clone(),
                },
            }) as Box<dyn CoreBackend>)
        })
    }
}

pub struct MockLocalBackend {
    pub shared: LocalMocks,
}

pub fn service_api_err(code: ServiceErrorCode, msg: &str) -> ApiError {
    ApiError::new(ApiErrorKind::Service {
        code,
        message: msg.to_string(),
    })
}

pub fn local_running_status(
    pid: u32,
    cfg_gen: Option<String>,
    settings: &CoreSettingsSnapshot,
) -> CoreStatus {
    CoreStatus {
        state: CoreState::Running {
            core_generation: Uuid::new_v4().to_string(),
        },
        desired_running: true,
        last_core_generation: None,
        active_config_generation: cfg_gen,
        pid: Some(pid),
        mixed_port: Some(settings.mixed_port),
        controller_port: Some(settings.controller_port),
        version: Some("mock-mihomo".to_string()),
        last_error: None,
    }
}

pub fn simulate_local_stop_failure(l: &mut LocalSim, world: &Arc<Mutex<World>>) -> SupervisorError {
    l.fail_stops = l.fail_stops.saturating_sub(1);
    let core_gen_str = match &l.status.state {
        CoreState::Running { core_generation }
        | CoreState::Starting { core_generation }
        | CoreState::Restarting {
            core_generation, ..
        }
        | CoreState::Stopping { core_generation } => core_generation.clone(),
        _ => l
            .status
            .last_core_generation
            .clone()
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
    };
    let pid = l.status.pid.unwrap_or(66_000);
    let err = match l.stop_failure_state {
        StopFailureKind::Crashed => {
            l.status.state = CoreState::Crashed {
                last_core_generation: Some(core_gen_str),
            };
            SupervisorError::CleanupFailed {
                detail: format!("injected local stop timeout with live pid {pid}"),
            }
        }
        StopFailureKind::Stopping => {
            l.status.state = CoreState::Stopping {
                core_generation: core_gen_str,
            };
            SupervisorError::CleanupFailed {
                detail: format!("injected local stop timeout with live pid {pid}"),
            }
        }
        StopFailureKind::Restarting => {
            l.status.state = CoreState::Restarting {
                core_generation: core_gen_str,
                attempt: 1,
            };
            SupervisorError::CleanupFailed {
                detail: format!("injected local stop timeout with live pid {pid}"),
            }
        }
        StopFailureKind::StalePidNotRunning => {
            l.status.state = CoreState::Stopped;
            SupervisorError::NotRunning
        }
    };
    l.status.pid = Some(pid);
    l.status.desired_running = false;
    world.lock().unwrap().local_running = true;
    err
}

pub fn write_mock_committed(
    paths: &AppPaths,
    input: &CandidateInput,
    actual_mixed: u16,
    actual_ctrl: u16,
) -> String {
    let store = RuntimeStore::from_paths(paths.clone());
    let (cfg_gen, _, sha) = store
        .prepare_generation_files("mock: true\n", b"proxies: []\n")
        .unwrap();
    store
        .update_state(|state| {
            state.active_config_generation = Some(cfg_gen.clone());
            state.active_config_sha256 = Some(sha.clone());
            state.committed_metadata = Some(LocalCommitted {
                operation_id: Uuid::new_v4().to_string(),
                op_seq: input.op_seq.max(1),
                profile_id: input.profile_id.clone(),
                source_revision: input.source_revision.clone(),
                settings_revision: input.settings_revision,
                core_settings_snapshot: input.settings.clone(),
                actual_mixed_port: actual_mixed,
                actual_controller_port: actual_ctrl,
                merge_hash: None,
            });
            state.pending = None;
            Ok(())
        })
        .unwrap();
    cfg_gen
}

impl CoreBackend for MockLocalBackend {
    fn status(&self) -> CoreStatus {
        self.shared.local.lock().unwrap().status.clone()
    }

    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.shared.events_rx.clone()
    }

    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            {
                let mut l = self.shared.local.lock().unwrap();
                l.start_calls += 1;
                l.last_inputs.push(input.clone());
            }
            let delay_ms = {
                let l = self.shared.local.lock().unwrap();
                l.start_delay_ms
            };
            let pid = {
                let mut next = self.shared.next_pid.lock().unwrap();
                *next += 1;
                *next
            };
            if delay_ms > 0 {
                let (core_gen, mixed, ctrl) = {
                    let mut l = self.shared.local.lock().unwrap();
                    l.status.state = CoreState::Starting {
                        core_generation: Uuid::new_v4().to_string(),
                    };
                    l.status.pid = Some(pid);
                    (
                        Uuid::new_v4(),
                        input.settings.mixed_port,
                        input.settings.controller_port,
                    )
                };
                let _ = core_gen;
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let _ = (mixed, ctrl);
            }
            let start_gate = self.shared.local.lock().unwrap().start_gate.take();
            if let Some(gate) = start_gate {
                gate.started.notify_one();
                gate.release.notified().await;
            }
            {
                let mut w = self.shared.world.lock().unwrap();
                if w.service_running {
                    w.double_core = true;
                    return Err(SupervisorError::AlreadyRunning.into());
                }
                w.local_running = true;
            }
            let mut l = self.shared.local.lock().unwrap();
            if l.fail_starts > 0 {
                l.fail_starts -= 1;
                if let Some(faults) = l.proxy_fail_on_failed_start.take() {
                    self.shared
                        .world
                        .lock()
                        .unwrap()
                        .fail_proxy_writes_remaining = faults;
                }
                l.status.state = CoreState::Stopped;
                l.status.pid = None;
                l.status.desired_running = false;
                self.shared.world.lock().unwrap().local_running = false;
                return Err(
                    SupervisorError::Config(core_manager::ConfigError::InvalidSettings(
                        "mock local start rejected",
                    ))
                    .into(),
                );
            }
            let settings = input.settings.clone();
            settings.validate().map_err(|_| {
                CandidateBackendError::rejected(SupervisorError::Config(
                    core_manager::ConfigError::InvalidSettings("bad ports"),
                ))
            })?;
            let config_gen = Uuid::new_v4().to_string();
            let mut st = local_running_status(pid, Some(config_gen.clone()), &settings);
            st.controller_port = Some(settings.controller_port);
            write_mock_committed(
                &self.shared.paths,
                &input,
                settings.mixed_port,
                settings.controller_port,
            );
            l.status = st.clone();
            Ok(st)
        })
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            let pid = {
                let mut l = self.shared.local.lock().unwrap();
                l.apply_calls += 1;
                l.last_inputs.push(input.clone());
                l.status.pid.unwrap_or(7777)
            };
            {
                let mut w = self.shared.world.lock().unwrap();
                if !w.local_running {
                    w.local_running = true;
                }
            }
            let config_gen = Uuid::new_v4().to_string();
            let st = local_running_status(pid, Some(config_gen), &input.settings);
            write_mock_committed(
                &self.shared.paths,
                &input,
                input.settings.mixed_port,
                input.settings.controller_port,
            );
            self.shared.local.lock().unwrap().status = st.clone();
            Ok(st)
        })
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let mut l = self.shared.local.lock().unwrap();
            l.restart_calls += 1;
            if l.fail_stops > 0 {
                return Err(simulate_local_stop_failure(&mut l, &self.shared.world));
            }
            if l.fail_restarts > 0 {
                l.fail_restarts -= 1;
                l.status.state = CoreState::Stopped;
                l.status.pid = None;
                l.status.desired_running = false;
                self.shared.world.lock().unwrap().local_running = false;
                return Err(SupervisorError::StartupFailed {
                    attempts: 1,
                    detail: "injected local active restore failure".to_string(),
                });
            }
            let state = RuntimeStore::from_paths(self.shared.paths.clone())
                .load_state()
                .map_err(SupervisorError::Runtime)?;
            let Some(meta) = state.committed_metadata else {
                return Err(SupervisorError::NotRunning);
            };
            {
                let mut w = self.shared.world.lock().unwrap();
                if w.service_running {
                    w.double_core = true;
                    return Err(SupervisorError::AlreadyRunning);
                }
                w.local_running = true;
            }
            let pid = l.status.pid.unwrap_or(8888);
            let mut settings = meta.core_settings_snapshot.clone();
            settings.mixed_port = meta.actual_mixed_port;
            settings.controller_port = meta.actual_controller_port;
            let mut st =
                local_running_status(pid, state.active_config_generation.clone(), &settings);
            st.mixed_port = Some(meta.actual_mixed_port);
            st.controller_port = Some(meta.actual_controller_port);
            l.status = st.clone();
            Ok(st)
        })
    }

    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        self.restart()
    }

    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let mut l = self.shared.local.lock().unwrap();
            l.stop_calls += 1;
            if l.fail_stops > 0 {
                return Err(simulate_local_stop_failure(&mut l, &self.shared.world));
            }
            l.status.state = CoreState::Stopped;
            l.status.pid = None;
            l.status.desired_running = false;
            self.shared.world.lock().unwrap().local_running = false;
            Ok(l.status.clone())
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
        Box::pin(async { Err(SupervisorError::NotRunning) })
    }

    fn delay_test<'a>(
        &'a self,
        _name: &'a str,
        _url: &'a str,
        _timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        Box::pin(async { Err(SupervisorError::NotRunning) })
    }

    fn group_delay_test<'a>(
        &'a self,
        _group: &'a str,
        _url: &'a str,
        _timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        Box::pin(async { Err(SupervisorError::NotRunning) })
    }

    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, AppError>> {
        Box::pin(async { Err(AppError::new(AppErrorKind::CoreNotRunning, "mock proxies")) })
    }

    fn connections<'a>(&'a self) -> BoxFut<'a, Result<ConnectionsResponse, AppError>> {
        Box::pin(async { Ok(ConnectionsResponse::default()) })
    }

    fn rules<'a>(&'a self) -> BoxFut<'a, Result<RulesResponse, AppError>> {
        Box::pin(async { Ok(RulesResponse::default()) })
    }
}

#[derive(Clone, Debug)]
pub struct JournalSim {
    pub op_seq: u64,
    pub state: OperationState,
    pub result: Option<Value>,
    pub error: Option<ServiceError>,
    pub auto_complete_polls: Option<u32>,
    pub start_cmd: Option<StartCoreCommand>,
}

pub struct ServiceSim {
    pub status: ServiceStatus,
    pub journal: HashMap<Uuid, JournalSim>,
    pub highest_seq: u64,
    pub start_count: usize,
    pub stop_count: usize,
    pub restart_count: usize,
    pub apply_count: usize,
    pub close_count: usize,
    pub start_commands: Vec<StartCoreCommand>,
    pub fail_starts: usize,
    pub leave_running_on_failed_start: bool,
    pub fail_stops: usize,
    pub status_failures: usize,
    pub status_failures_after_apply: usize,
    pub status_failures_after_start: usize,
    pub apply_timeout_after_commit: bool,
    pub apply_timeout_before_commit: bool,
    pub apply_error_code: Option<ServiceErrorCode>,
    pub start_timeout_once: bool,
    pub unreachable: bool,
    pub disconnect_on_failed_start: bool,
    pub start_delay_ms: u64,
}

#[derive(Clone)]
pub struct MockServiceClient {
    pub sim: Arc<Mutex<ServiceSim>>,
    pub lifecycle: Arc<tokio::sync::Mutex<()>>,
    pub world: Arc<Mutex<World>>,
    pub next_pid: Arc<Mutex<u32>>,
}

impl MockServiceClient {
    pub fn seed_running(&self, cmd: &StartCoreCommand) -> StartCoreResult {
        let mut s = self.sim.lock().unwrap();
        self.mark_service_running_locked(&mut s, cmd, false)
    }

    pub fn mark_service_running_locked(
        &self,
        s: &mut ServiceSim,
        cmd: &StartCoreCommand,
        already: bool,
    ) -> StartCoreResult {
        let pid = {
            let mut next = self.next_pid.lock().unwrap();
            *next += 1;
            *next
        };
        let core_gen = Uuid::new_v4();
        let cfg_gen = Uuid::new_v4();
        s.status.state = ServiceCoreState::Running;
        s.status.desired_running = true;
        s.status.core_generation = Some(core_gen);
        s.status.active_config_generation = Some(cfg_gen);
        s.status.pid = Some(pid);
        s.status.actual_mixed_port = Some(cmd.core_settings_snapshot.mixed_port);
        s.status.actual_controller_port = Some(cmd.core_settings_snapshot.controller_port);
        s.status.committed = Some(CommittedMetadata {
            operation_id: cmd.operation_id,
            op_seq: cmd.op_seq,
            profile_id: cmd.profile_id.clone(),
            source_revision: cmd.source_revision.clone(),
            settings_revision: cmd.settings_revision,
            core_settings_snapshot: cmd.core_settings_snapshot.clone(),
            actual_mixed_port: cmd.core_settings_snapshot.mixed_port,
            actual_controller_port: cmd.core_settings_snapshot.controller_port,
            merge_hash: None,
        });
        self.world.lock().unwrap().service_running = true;
        StartCoreResult {
            core_generation: core_gen,
            config_generation: cfg_gen,
            already_running: already,
        }
    }

    pub fn report_for(s: &ServiceSim, id: Uuid) -> OperationStatusReport {
        match s.journal.get(&id) {
            Some(entry) => OperationStatusReport {
                operation_id: id,
                op_seq: Some(entry.op_seq),
                state: entry.state,
                result: entry.result.clone(),
                error: entry.error.clone(),
                highest_received_op_seq: s.highest_seq,
                last_completed_op_seq: s.highest_seq,
            },
            None => OperationStatusReport {
                operation_id: id,
                op_seq: None,
                state: OperationState::NotFound,
                result: None,
                error: None,
                highest_received_op_seq: s.highest_seq,
                last_completed_op_seq: s.highest_seq,
            },
        }
    }
}

impl ServiceClient for MockServiceClient {
    fn status(&self) -> ServiceFut<'_, ServiceStatus> {
        Box::pin(async move {
            let mut s = self.sim.lock().unwrap();
            if s.unreachable {
                return Err(service_api_err(
                    ServiceErrorCode::Timeout,
                    "mock pipe disconnected",
                ));
            }
            if s.status_failures > 0 {
                s.status_failures -= 1;
                return Err(service_api_err(
                    ServiceErrorCode::Timeout,
                    "transient status failure",
                ));
            }
            Ok(s.status.clone())
        })
    }

    fn operation_status(&self, id: Uuid) -> ServiceFut<'_, OperationStatusReport> {
        Box::pin(async move {
            let mut s = self.sim.lock().unwrap();
            if s.unreachable {
                return Err(service_api_err(
                    ServiceErrorCode::Timeout,
                    "mock pipe disconnected",
                ));
            }
            let mut complete_cmd = None;
            if let Some(entry) = s.journal.get_mut(&id)
                && entry.state == OperationState::InProgress
                && let Some(remaining) = entry.auto_complete_polls.as_mut()
            {
                if *remaining == 0 {
                    complete_cmd = entry.start_cmd.clone();
                } else {
                    *remaining -= 1;
                }
            }
            if let Some(cmd) = complete_cmd {
                let res = self.mark_service_running_locked(&mut s, &cmd, false);
                if let Some(entry) = s.journal.get_mut(&id) {
                    entry.state = OperationState::Committed;
                    entry.result = serde_json::to_value(ServiceResult::StartCore(res)).ok();
                    entry.error = None;
                    entry.auto_complete_polls = None;
                }
            }
            Ok(MockServiceClient::report_for(&s, id))
        })
    }

    fn start_core(&self, cmd: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
        Box::pin(async move {
            let _guard = self.lifecycle.lock().await;
            {
                let mut s = self.sim.lock().unwrap();
                if s.unreachable {
                    return Err(service_api_err(
                        ServiceErrorCode::Timeout,
                        "pipe unreachable",
                    ));
                }
                if s.start_timeout_once {
                    s.start_timeout_once = false;
                    return Err(service_api_err(
                        ServiceErrorCode::Timeout,
                        "simulated start timeout",
                    ));
                }
                if let Some(existing) = s.journal.get(&cmd.operation_id).cloned() {
                    if let Some(prev) = &existing.start_cmd
                        && (prev.semantic_yaml != cmd.semantic_yaml
                            || prev.core_settings_snapshot != cmd.core_settings_snapshot)
                    {
                        return Err(service_api_err(
                            ServiceErrorCode::IdempotencyConflict,
                            "same operation id with different payload",
                        ));
                    }
                    return match existing.state {
                        OperationState::Committed | OperationState::Completed => {
                            serde_json::from_value::<ServiceResult>(
                                existing.result.clone().unwrap_or(Value::Null),
                            )
                            .ok()
                            .and_then(|r| match r {
                                ServiceResult::StartCore(res) => Some(Ok(res)),
                                _ => None,
                            })
                            .unwrap_or_else(|| {
                                Err(service_api_err(ServiceErrorCode::Internal, "bad replay"))
                            })
                        }
                        OperationState::Failed | OperationState::Rejected => Err(service_api_err(
                            ServiceErrorCode::Internal,
                            "previous failed",
                        )),
                        _ => Err(service_api_err(ServiceErrorCode::Internal, "in progress")),
                    };
                }
                if cmd.op_seq != 0 && cmd.op_seq <= s.highest_seq {
                    return Err(service_api_err(
                        ServiceErrorCode::StaleOperation,
                        "operation sequence below high-water",
                    ));
                }
                s.highest_seq = s.highest_seq.max(cmd.op_seq);
                s.journal.insert(
                    cmd.operation_id,
                    JournalSim {
                        op_seq: cmd.op_seq,
                        state: OperationState::InProgress,
                        result: None,
                        error: None,
                        auto_complete_polls: None,
                        start_cmd: Some(cmd.clone()),
                    },
                );
                s.start_count += 1;
                s.start_commands.push(cmd.clone());
                s.status.state = ServiceCoreState::Starting;
                s.status.desired_running = true;
                s.status.pending = None;
            }

            if self.start_delay_ms_delay(&cmd).0 > 0 {
                tokio::time::sleep(Duration::from_millis(self.start_delay_ms_delay(&cmd).0 / 2))
                    .await;
            }
            {
                let mut s = self.sim.lock().unwrap();
                s.status.pid = Some({
                    let mut next = self.next_pid.lock().unwrap();
                    *next += 1;
                    *next
                });
            }
            tokio::time::sleep(Duration::from_millis(
                self.start_delay_ms_delay(&cmd).0.max(1),
            ))
            .await;

            let mut s = self.sim.lock().unwrap();
            if s.fail_starts > 0 {
                s.fail_starts -= 1;
                let leave_running = s.leave_running_on_failed_start;
                if leave_running {
                    s.status.state = ServiceCoreState::Running;
                    s.status.desired_running = true;
                    s.status.core_generation = Some(Uuid::new_v4());
                    s.status.actual_mixed_port = Some(cmd.core_settings_snapshot.mixed_port);
                    s.status.actual_controller_port =
                        Some(cmd.core_settings_snapshot.controller_port);
                    self.world.lock().unwrap().service_running = true;
                } else {
                    s.status.state = ServiceCoreState::Crashed;
                    s.status.desired_running = false;
                    s.status.pid = None;
                    s.status.core_generation = None;
                    self.world.lock().unwrap().service_running = false;
                }
                let serr =
                    ServiceError::new(ServiceErrorCode::Internal, "injected service start failure");
                if let Some(entry) = s.journal.get_mut(&cmd.operation_id) {
                    entry.state = OperationState::Failed;
                    entry.error = Some(serr.clone());
                }
                s.status.last_error = Some("injected service start failure".to_string());
                if s.disconnect_on_failed_start {
                    s.unreachable = true;
                }
                return Err(service_api_err(ServiceErrorCode::Internal, &serr.message));
            }
            if self.world.lock().unwrap().local_running {
                self.world.lock().unwrap().double_core = true;
            }
            let res = self.mark_service_running_locked(&mut s, &cmd, false);
            if s.status_failures_after_start > 0 {
                s.status_failures = s.status_failures_after_start;
                s.status_failures_after_start = 0;
            }
            if let Some(entry) = s.journal.get_mut(&cmd.operation_id) {
                entry.state = OperationState::Committed;
                entry.result = serde_json::to_value(ServiceResult::StartCore(res.clone())).ok();
            }
            Ok(res)
        })
    }

    fn apply_config(&self, cmd: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
        Box::pin(async move {
            let mut s = self.sim.lock().unwrap();
            if let Some(code) = s.apply_error_code.take() {
                return Err(service_api_err(code, "injected explicit apply rejection"));
            }
            if s.apply_timeout_before_commit {
                s.apply_timeout_before_commit = false;
                return Err(service_api_err(
                    ServiceErrorCode::Timeout,
                    "simulated apply timeout before commit",
                ));
            }
            if s.status.core_generation != Some(cmd.expected_core_generation) {
                return Err(service_api_err(
                    ServiceErrorCode::CoreGenerationMismatch,
                    "generation mismatch",
                ));
            }
            let cfg = Uuid::new_v4();
            s.apply_count += 1;
            s.status.active_config_generation = Some(cfg);
            s.status.actual_mixed_port = Some(cmd.core_settings_snapshot.mixed_port);
            s.status.actual_controller_port = Some(cmd.core_settings_snapshot.controller_port);
            let snap = cmd.core_settings_snapshot.clone();
            s.status.committed = Some(CommittedMetadata {
                operation_id: cmd.operation_id,
                op_seq: cmd.op_seq,
                profile_id: cmd.profile_id,
                source_revision: cmd.source_revision,
                settings_revision: cmd.settings_revision,
                core_settings_snapshot: snap,
                actual_mixed_port: cmd.core_settings_snapshot.mixed_port,
                actual_controller_port: cmd.core_settings_snapshot.controller_port,
                merge_hash: None,
            });
            if s.status_failures_after_apply > 0 {
                s.status_failures = s.status_failures_after_apply;
                s.status_failures_after_apply = 0;
            }
            if s.apply_timeout_after_commit {
                s.apply_timeout_after_commit = false;
                return Err(service_api_err(
                    ServiceErrorCode::Timeout,
                    "simulated apply timeout after commit",
                ));
            }
            Ok(ApplyConfigResult {
                core_generation: cmd.expected_core_generation,
                config_generation: cfg,
            })
        })
    }

    fn stop_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move {
            let _guard = self.lifecycle.lock().await;
            let mut s = self.sim.lock().unwrap();
            s.stop_count += 1;
            if s.fail_stops > 0 {
                s.fail_stops -= 1;
                return Err(service_api_err(
                    ServiceErrorCode::Internal,
                    "injected service stop failure",
                ));
            }
            s.status.state = ServiceCoreState::Stopped;
            s.status.desired_running = false;
            s.status.pid = None;
            s.status.core_generation = None;
            s.status.pending = None;
            self.world.lock().unwrap().service_running = false;
            Ok(())
        })
    }

    fn restart_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move {
            let _guard = self.lifecycle.lock().await;
            let mut s = self.sim.lock().unwrap();
            s.restart_count += 1;
            let Some(meta) = s.status.committed.clone() else {
                return Err(service_api_err(
                    ServiceErrorCode::CoreNotRunning,
                    "no active config",
                ));
            };
            let pid = {
                let mut next = self.next_pid.lock().unwrap();
                *next += 1;
                *next
            };
            let core_gen = Uuid::new_v4();
            s.status.state = ServiceCoreState::Running;
            s.status.desired_running = true;
            s.status.pid = Some(pid);
            s.status.core_generation = Some(core_gen);
            s.status.active_config_generation =
                s.status.active_config_generation.or(Some(Uuid::new_v4()));
            s.status.actual_mixed_port = Some(meta.actual_mixed_port);
            s.status.actual_controller_port = Some(meta.actual_controller_port);
            self.world.lock().unwrap().service_running = true;
            Ok(())
        })
    }

    fn close<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.sim.lock().unwrap().close_count += 1;
        })
    }

    fn proxies(&self) -> ServiceFut<'_, ProxiesResponse> {
        Box::pin(async { Ok(ProxiesResponse::default()) })
    }
}

impl MockServiceClient {
    pub fn start_delay_ms_delay(&self, _cmd: &StartCoreCommand) -> (u64,) {
        (self.sim.lock().unwrap().start_delay_ms,)
    }
}

pub struct InMemorySysproxy {
    pub world: Arc<Mutex<World>>,
}

impl ProxyBackend for InMemorySysproxy {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.world.lock().unwrap().proxy.clone())
    }

    fn write_value(
        &mut self,
        key: ProxyField,
        value: &Option<RegistryValue>,
    ) -> anyhow::Result<()> {
        let mut w = self.world.lock().unwrap();
        if w.fail_proxy_writes_remaining > 0 {
            w.fail_proxy_writes_remaining -= 1;
            return Err(anyhow::anyhow!("injected sysproxy registry write failure"));
        }
        w.proxy.set(key, value.clone());
        w.proxy_writes += 1;
        Ok(())
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub type FixtureTuple = (
    tempfile::TempDir,
    AppPaths,
    Arc<Mutex<World>>,
    LocalMocks,
    MockServiceClient,
    Arc<Mutex<ServiceSim>>,
);

pub fn fixture_env() -> FixtureTuple {
    let tmp = test_tempdir();
    let paths = AppPaths::new(tmp.path().join("ui-home"));
    std::fs::create_dir_all(paths.root()).unwrap();
    SettingsStore::from_paths(paths.clone())
        .save(&AppSettings::default())
        .unwrap();
    let world = Arc::new(Mutex::new(World {
        local_running: false,
        service_running: false,
        double_core: false,
        proxy: ProxySnapshot::default(),
        proxy_writes: 0,
        fail_proxy_writes_remaining: 0,
    }));
    let (tx, rx) = async_channel::bounded(128);
    let local_mocks = LocalMocks {
        world: world.clone(),
        local: Arc::new(Mutex::new(LocalSim {
            status: CoreStatus::default(),
            start_calls: 0,
            stop_calls: 0,
            restart_calls: 0,
            apply_calls: 0,
            fail_starts: 0,
            fail_restarts: 0,
            fail_stops: 0,
            stop_failure_state: StopFailureKind::Crashed,
            proxy_fail_on_failed_start: None,
            start_delay_ms: 30,
            start_gate: None,
            last_inputs: Vec::new(),
        })),
        paths: paths.clone(),
        events_rx: rx,
        _events_tx: tx,
        next_pid: Arc::new(Mutex::new(10_000)),
    };
    let sim = Arc::new(Mutex::new(ServiceSim {
        status: ServiceStatus::default(),
        journal: HashMap::new(),
        highest_seq: 0,
        start_count: 0,
        stop_count: 0,
        restart_count: 0,
        apply_count: 0,
        close_count: 0,
        start_commands: Vec::new(),
        fail_starts: 0,
        leave_running_on_failed_start: false,
        fail_stops: 0,
        status_failures: 0,
        status_failures_after_apply: 0,
        status_failures_after_start: 0,
        apply_timeout_after_commit: false,
        apply_timeout_before_commit: false,
        apply_error_code: None,
        start_timeout_once: false,
        unreachable: false,
        disconnect_on_failed_start: false,
        start_delay_ms: 60,
    }));
    let next_pid = local_mocks.next_pid.clone();
    let service = MockServiceClient {
        sim: sim.clone(),
        lifecycle: Arc::new(tokio::sync::Mutex::new(())),
        world: world.clone(),
        next_pid,
    };
    (tmp, paths, world, local_mocks, service, sim)
}

pub fn seed_profile(paths: &AppPaths) -> (String, String) {
    let store = ProfileStore::new(paths.root().to_path_buf());
    let pid = "profile-host-main".to_string();
    store
        .ensure_profile(Some(&pid), "Host Main", ProfileKind::Local)
        .unwrap();
    let source_yaml = r#"proxies:
  - name: NodeA
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-256-gcm
    password: unit-test-only
proxy-groups:
  - name: SourceSelect
    type: select
    proxies: [NodeA, DIRECT]
rules:
  - MATCH,SourceSelect
"#;
    let normalized = parse_subscription(source_yaml.as_bytes(), &ParseLimits::default()).unwrap();
    let stored = store
        .save_source_revision(
            &pid,
            "Host Main",
            ProfileKind::Local,
            None,
            &normalized,
            &Default::default(),
        )
        .unwrap();
    store
        .commit_active_revision(&pid, &stored.source_revision, true)
        .unwrap();
    let merge_path = paths.merge_yaml(&pid).unwrap();
    std::fs::create_dir_all(merge_path.parent().unwrap()).unwrap();
    std::fs::write(
        merge_path,
        "proxy-groups:\n  - name: MergeOnlyGroup\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,MergeOnlyGroup\n",
    )
    .unwrap();
    (pid, stored.source_revision)
}

pub fn base_options(
    paths: &AppPaths,
    local: &LocalMocks,
    service: &MockServiceClient,
    world: &Arc<Mutex<World>>,
) -> AppActorOptions {
    let (mixed, ctrl) = distinct_ports();
    let settings = core_manager::settings::AppSettings {
        mixed_port: mixed,
        controller_port: ctrl,
        ..Default::default()
    };
    SettingsStore::from_paths(paths.clone())
        .save(&settings)
        .unwrap();

    let mut opts = AppActorOptions::default()
        .with_paths(paths.clone())
        .with_core_path(fake_core_path())
        .with_sysproxy_backend(InMemorySysproxy {
            world: world.clone(),
        });
    opts.core_factory = Some(local.factory());
    opts.service_client = Some(Arc::new(service.clone()));
    opts.service_installed_override = Some(true);
    opts.host_switch_timeout = Duration::from_secs(2);
    opts.host_switch_reconcile_timeout = Duration::from_millis(500);
    opts.host_switch_poll_interval = Duration::from_millis(10);
    opts.service_status_timeout = Duration::from_millis(250);
    opts.service_poll_interval = Duration::from_secs(30);
    opts.auto_refresh_initial_delay = Duration::from_secs(60);
    opts
}

pub fn distinct_ports() -> (u16, u16) {
    let a = free_port();
    let mut b = free_port();
    while b == a {
        b = free_port();
    }
    (a, b)
}

pub fn fake_core_path() -> PathBuf {
    std::env::current_exe().unwrap()
}

pub fn ui_state_json(paths: &AppPaths) -> Value {
    let bytes = std::fs::read(paths.root().join("ui-state.json")).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

pub fn set_tun_setting_file(paths: &AppPaths, key: &str, value: Value) {
    let store = SettingsStore::from_paths(paths.clone());
    let mut settings = match std::fs::read(paths.settings_json()) {
        Ok(bytes) => serde_json::from_slice::<AppSettings>(&bytes).unwrap(),
        Err(_) => AppSettings::default(),
    };
    match key {
        "tun_enabled" => settings.tun_enabled = value.as_bool().unwrap(),
        "service_keep_running_on_ui_exit" => {
            settings.service_keep_running_on_ui_exit = value.as_bool().unwrap();
        }
        _ => {
            settings.extra.insert(key.to_string(), value);
        }
    };
    store.save(&settings).unwrap();
}

pub fn local_committed_snapshot(paths: &AppPaths) -> LocalCoreSnapshotWrap {
    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    LocalCoreSnapshotWrap {
        active_generation: state
            .active_config_generation
            .expect("seeded active generation"),
    }
}

pub struct LocalCoreSnapshotWrap {
    pub active_generation: String,
}

pub async fn spawn_opts(opts: AppActorOptions) -> AppActorHandle {
    AppActor::spawn_with_tokio_handle(tokio::runtime::Handle::current(), opts)
        .expect("spawn AppActor")
}

pub fn seed_crashed_local_active(paths: &AppPaths) -> (String, String) {
    let (pid, rev) = seed_profile(paths);
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let snap = settings.core_settings_snapshot();
    let store = ProfileStore::new(paths.root().to_path_buf());
    let entry = store.find_profile(&pid).unwrap().unwrap();
    let source = store
        .read_source_revision(&pid, entry.active_revision.as_deref().unwrap())
        .unwrap();
    let merge = std::fs::read_to_string(paths.merge_yaml(&pid).unwrap()).unwrap();
    let input = CandidateInput {
        source_yaml: Some(source),
        merge_yaml: Some(merge),
        global_merge_yaml: None,
        settings: snap.clone(),
        profile_id: Some(pid.clone()),
        source_revision: Some(rev.clone()),
        settings_revision: 1,
        op_seq: 1,
    };
    write_mock_committed(paths, &input, settings.mixed_port, settings.controller_port);
    (pid, rev)
}

pub fn write_host_switch_file(paths: &AppPaths, record: &HostSwitchRecord) {
    let value = json!({
        "version": 1,
        "last_exit_clean": false,
        "next_op_seq": 50,
        "host_switch": record,
    });
    core_manager::atomic_write::atomic_write_bytes(
        &paths.root().join("ui-state.json"),
        &serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
}

pub fn service_start_cmd_fixture(paths: &AppPaths, op_id: Uuid, op_seq: u64) -> StartCoreCommand {
    let s = SettingsStore::from_paths(paths.clone()).load().unwrap();
    StartCoreCommand {
        operation_id: op_id,
        op_seq,
        semantic_yaml: "proxies: []\nrules:\n  - MATCH,DIRECT\n".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
            mixed_port: s.mixed_port,
            controller_port: s.controller_port,
            allow_lan: s.allow_lan,
            mode: s.mode,
            log_level: s.log_level,
            ..Default::default()
        },
    }
}

pub fn attach_host_switch_preserving_ui_state(paths: &AppPaths, record: &HostSwitchRecord) {
    let path = paths.root().join("ui-state.json");
    let mut map: serde_json::Map<String, Value> =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    map.insert(
        "host_switch".to_string(),
        serde_json::to_value(record).unwrap(),
    );
    core_manager::atomic_write::atomic_write_bytes(
        &path,
        &serde_json::to_vec_pretty(&Value::Object(map)).unwrap(),
    )
    .unwrap();
}

pub struct StubServiceClient {
    pub status: ServiceStatus,
    pub start_err: Option<ApiError>,
    pub apply_err: Option<ApiError>,
    pub apply_calls: Arc<Mutex<usize>>,
}

impl ServiceClient for StubServiceClient {
    fn status(&self) -> ServiceFut<'_, ServiceStatus> {
        Box::pin(async move { Ok(self.status.clone()) })
    }

    fn operation_status(&self, operation_id: Uuid) -> ServiceFut<'_, OperationStatusReport> {
        Box::pin(async move {
            Ok(OperationStatusReport {
                operation_id,
                op_seq: None,
                state: OperationState::NotFound,
                result: None,
                error: None,
                highest_received_op_seq: 0,
                last_completed_op_seq: 0,
            })
        })
    }

    fn start_core(&self, _cmd: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
        Box::pin(async move {
            match &self.start_err {
                Some(err) => Err(err.clone()),
                None => Err(service_api_err(
                    ServiceErrorCode::Internal,
                    "unexpected start",
                )),
            }
        })
    }

    fn apply_config(&self, _cmd: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
        Box::pin(async move {
            *self.apply_calls.lock().unwrap() += 1;
            match &self.apply_err {
                Some(err) => Err(err.clone()),
                None => Err(service_api_err(
                    ServiceErrorCode::Internal,
                    "unexpected apply",
                )),
            }
        })
    }

    fn stop_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move { Ok(()) })
    }

    fn restart_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move { Ok(()) })
    }

    fn select_proxy<'a>(&'a self, _group: &'a str, _node: &'a str) -> ServiceUnitFut<'a> {
        Box::pin(async move { Ok(()) })
    }

    fn node_delay<'a>(
        &'a self,
        _name: &'a str,
        _test_url: &'a str,
        _timeout_ms: u32,
    ) -> ServiceFut<'a, u32> {
        Box::pin(async move { Ok(20) })
    }
}

pub async fn assert_condition_holds_for<F: Fn() -> bool>(desc: &str, window: Duration, pred: F) {
    let deadline = tokio::time::Instant::now() + window;
    while tokio::time::Instant::now() < deadline {
        assert!(pred(), "condition violated during window: {desc}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(pred(), "condition violated at window end: {desc}");
}

pub fn make_remote_due_profile(paths: &AppPaths, pid: &str) {
    let path = paths.profiles_json();
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for p in value["profiles"].as_array_mut().unwrap() {
        if p["id"] == json!(pid) {
            p["kind"] = json!("remote");
            p["url"] = json!("http://127.0.0.1:9/never-auto-refresh");
            p["auto_update"] = json!(true);
            p["last_updated_at"] = json!(1i64);
        }
    }
    core_manager::atomic_write::atomic_write_bytes(
        &path,
        &serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
}
