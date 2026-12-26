use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use core_api::{ApiError, ApiErrorKind, ProxiesResponse, ProxyHistory, ProxyInfo};
use core_manager::settings::SettingsStore;
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreRuntimeEventKind, CoreState, CoreStatus, DelayOutcome,
    SelectionOutcome, SupervisorOptions,
};
use core_manager::{AppPaths, AppSettings, SupervisorError};
use gpui_proxy_platform::sysproxy::{
    ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue, SysproxyManager,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::backend::{BoxFut, CoreBackend};
use crate::*;

const TOKEN_URL_SECRET: &str = "tokenSecret123456";

fn proxies_yaml(marker: &str) -> String {
    "proxies:\n  - {name: NodeA, type: direct}\n  - {name: NodeB, type: direct}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [NodeB, NodeA, DIRECT]\nrules:\n  - MATCH,Proxy\n"
        .replace("NodeA", &format!("{marker}A"))
}

type CandidateRecord = (String, Option<String>, Option<String>, u64, u16, u16);

fn make_proxy_info(name: &str, ptype: &str, now: Option<&str>, all: Vec<&str>) -> ProxyInfo {
    ProxyInfo {
        name: name.to_string(),
        proxy_type: ptype.to_string(),
        now: now.map(str::to_string),
        all: all.into_iter().map(str::to_string).collect(),
        history: Vec::new(),
        extra: Default::default(),
    }
}

fn sample_proxies(selected: &str) -> ProxiesResponse {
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
struct MemoryProxyHandle {
    state: Arc<Mutex<MemoryProxyState>>,
}

struct MemoryProxyState {
    snapshot: ProxySnapshot,
    writes: Vec<ProxyKey>,
    fail_refresh: bool,
}

impl MemoryProxyHandle {
    fn new(initial: ProxySnapshot) -> Self {
        Self {
            state: Arc::new(Mutex::new(MemoryProxyState {
                snapshot: initial,
                writes: Vec::new(),
                fail_refresh: false,
            })),
        }
    }

    fn snapshot(&self) -> ProxySnapshot {
        self.state.lock().unwrap().snapshot.clone()
    }

    fn set_snapshot(&self, snap: ProxySnapshot) {
        self.state.lock().unwrap().snapshot = snap;
    }

    fn writes(&self) -> Vec<ProxyKey> {
        self.state.lock().unwrap().writes.clone()
    }
}

impl ProxyBackend for MemoryProxyHandle {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.snapshot())
    }

    fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> anyhow::Result<()> {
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

struct MockCoreShared {
    status: CoreStatus,
    proxies: ProxiesResponse,
    event_tx: async_channel::Sender<CoreRuntimeEvent>,
    event_rx: async_channel::Receiver<CoreRuntimeEvent>,
    in_flight: usize,
    max_in_flight: usize,
    switch_calls: Vec<(String, String)>,
    candidate_modes: Vec<CandidateRecord>,
    apply_queue: VecDeque<Result<(), SupervisorError>>,
    switch_queue: VecDeque<SupervisorError>,
    apply_delay_ms: u64,
    restart_delay_ms: u64,
    switch_delay_ms: u64,
    delay_test_delay_ms: u64,
    group_delay_delay_ms: u64,
    delay_test_error: Option<SupervisorError>,
    group_delay_fail: bool,
    fail_proxies: Option<String>,
    bump_actual_mixed_by: u16,
    stop_calls: usize,
    shutdown_calls: usize,
    op_gate: Option<Arc<MockOpGate>>,
    stop_gate: Option<Arc<MockOpGate>>,
    fail_shutdowns: bool,
    closed: bool,
    close_on_shutdown: bool,
    stop_error_detail: Option<String>,
}

struct MockOpGate {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl MockOpGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }

    async fn wait_started(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.started.notified())
            .await
            .expect("gated mock operation started");
    }

    fn release(&self) {
        self.release.notify_one();
    }
}

#[derive(Clone)]
struct MockCore {
    shared: Arc<Mutex<MockCoreShared>>,
}

struct InFlightGuard {
    shared: Arc<Mutex<MockCoreShared>>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut g = self.shared.lock().unwrap();
        g.in_flight = g.in_flight.saturating_sub(1);
    }
}

impl MockCore {
    fn new(initial_gen: Uuid) -> Self {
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
                apply_queue: VecDeque::new(),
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

    fn with_running_gen(self, gen_uuid: Uuid) -> Self {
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

    fn force_stopped(&self) {
        self.shared.lock().unwrap().status.state = CoreState::Stopped;
    }

    fn set_running_gen(&self, gen_uuid: Uuid) {
        let mut g = self.shared.lock().unwrap();
        g.status.state = CoreState::Running {
            core_generation: gen_uuid.to_string(),
        };
        g.status.desired_running = true;
    }

    fn is_closed(&self) -> bool {
        self.shared.lock().unwrap().closed
    }

    fn gen_string(g: &MockCoreShared) -> String {
        match &g.status.state {
            CoreState::Running { core_generation } | CoreState::Starting { core_generation } => {
                core_generation.clone()
            }
            _ => Uuid::nil().to_string(),
        }
    }

    fn enter(&self) -> InFlightGuard {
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
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.run_candidate(input, true))
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.run_candidate(input, false))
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
    async fn run_candidate(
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

    async fn run_candidate_recover(&self) -> Result<CoreStatus, SupervisorError> {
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

fn clone_sup_error(err: &SupervisorError) -> SupervisorError {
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

struct TestEnv {
    _temp: tempfile::TempDir,
    paths: AppPaths,
    core: MockCore,
    proxy: MemoryProxyHandle,
}

fn make_env(initial: ProxySnapshot, core_running: bool) -> TestEnv {
    let temp = tempfile::tempdir().unwrap();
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

fn actor_options(env: &TestEnv) -> AppActorOptions {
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
    fn with_core_factory_for_test<F>(mut self, factory: F) -> Self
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

fn original_proxy_snapshot() -> ProxySnapshot {
    ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: None,
        proxy_override: Some(RegistryValue::RegSz("orig-bypass.local".to_string())),
    }
}

async fn wait_until(mut predicate: impl FnMut() -> bool, timeout_ms: u64) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        if predicate() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    predicate()
}

use std::sync::atomic::{AtomicUsize, Ordering};

struct LocalSubServer {
    url: String,
    response: Arc<Mutex<(u16, String)>>,
    hits: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl LocalSubServer {
    async fn start(initial_status: u16, initial_body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let response = Arc::new(Mutex::new((initial_status, initial_body)));
        let hits = Arc::new(AtomicUsize::new(0));
        let resp_clone = response.clone();
        let hits_clone = hits.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let resp_data = resp_clone.lock().unwrap().clone();
                let hits_c = hits_clone.clone();
                tokio::spawn(async move {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    let mut buf = vec![0u8; 2048];
                    let _ = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf))
                        .await;
                    let (status, body) = resp_data;
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let header = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\nConnection: close\r\nprofile-title: TestProfile\r\nsubscription-userinfo: upload=100; download=200; total=1000; expire=1700000000\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}/sub?token={TOKEN_URL_SECRET}"),
            response,
            hits,
            task,
        }
    }

    fn set_response(&self, status: u16, body: String) {
        *self.response.lock().unwrap() = (status, body);
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for LocalSubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn rt() -> &'static AppRuntime {
    Box::leak(Box::new(AppRuntime::new(2).unwrap()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commands_serialize_monotonic_op_seq_and_no_dropped_completions() {
    let env = make_env(original_proxy_snapshot(), true);
    let mut opts = actor_options(&env);
    opts.command_capacity = 4;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let mut tasks = Vec::new();
    for i in 0..40 {
        let h = handle.clone();
        let name = format!("Node{}", if i % 2 == 0 { "A" } else { "B" });
        tasks.push(tokio::spawn(async move {
            let sub = h
                .submit(AppCommand::TestNodeDelay {
                    name: name.clone(),
                    test_url: None,
                    timeout_ms: Some(1000),
                })
                .await;
            let op_id = sub.operation_id.clone();
            let completion = sub.await;
            assert_eq!(completion.operation_id, op_id);
            (i, completion.op_seq, completion.result.is_ok())
        }));
    }
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap());
    }
    assert!(results.iter().all(|(_, _, ok)| *ok));
    let mut seqs: Vec<u64> = results.iter().map(|r| r.1).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=40).collect::<Vec<u64>>());
    {
        let g = env.core.shared.lock().unwrap();
        assert_eq!(g.max_in_flight, 1, "mutations must not overlap");
    }
    let high_water = handle.snapshot().core.last_error;
    assert!(high_water.is_none());

    handle.shutdown().await.unwrap();
    let mut opts2 = actor_options(&env);
    opts2.command_capacity = 8;
    let handle2 = AppActor::spawn(&runtime.handle(), opts2).unwrap();
    handle2.start_core().await.unwrap();
    let seq_after = handle2
        .execute(AppCommand::TestNodeDelay {
            name: "NodeA".into(),
            test_url: None,
            timeout_ms: Some(1000),
        })
        .await;
    assert!(seq_after.is_ok());
    let sub = handle2.try_submit(AppCommand::TestNodeDelay {
        name: "NodeA".into(),
        test_url: None,
        timeout_ms: Some(1000),
    });
    let comp = sub.await;
    assert!(
        comp.op_seq >= 42,
        "op_seq must not reuse after restart: {}",
        comp.op_seq
    );
    let ui_state: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert!(ui_state["next_op_seq"].as_u64().unwrap() > comp.op_seq);
    handle2.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_selection_coalesces_and_superseded_completions_are_explicit() {
    let env = make_env(original_proxy_snapshot(), true);
    env.core.shared.lock().unwrap().switch_delay_ms = 200;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let first = handle.try_submit(AppCommand::SelectNode {
        group: "Proxy".into(),
        node: "NodeA".into(),
    });
    let first_op = first.operation_id.clone();
    let first_seq = first.selection_seq.unwrap();
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight == 1, 2000).await);

    let s2 = handle.try_submit(AppCommand::SelectNode {
        group: "Proxy".into(),
        node: "DIRECT".into(),
    });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let s3 = handle.try_submit(AppCommand::SelectNode {
        group: "Proxy".into(),
        node: "NodeB".into(),
    });
    let s_other = handle.try_submit(AppCommand::SelectNode {
        group: "Other".into(),
        node: "NodeB".into(),
    });

    let s2_op = s2.operation_id.clone();
    let s3_op = s3.operation_id.clone();
    let s2_seq = s2.selection_seq.unwrap();
    let s3_seq = s3.selection_seq.unwrap();
    assert!(first_seq < s2_seq && s2_seq < s3_seq);

    let c1 = first.await;
    let c2 = s2.await;
    let c3 = s3.await;
    let co = s_other.await;

    assert_eq!(c1.operation_id, first_op);
    assert!(
        matches!(
            c2.result,
            Ok(CommandOutcome::Coalesced { ref superseded_by_operation_id })
                if superseded_by_operation_id == &s3_op
        ),
        "unexpected s2 outcome: {:?}",
        c2.result
    );
    assert!(matches!(
        c3.result,
        Ok(CommandOutcome::NodeSelected(SelectionResult { ref node, .. })) if node == "NodeB"
    ));
    assert!(matches!(
        co.result,
        Ok(CommandOutcome::NodeSelected(SelectionResult { ref node, .. })) if node == "NodeB"
    ));
    assert!(!s2_op.is_empty());

    let switches = env.core.shared.lock().unwrap().switch_calls.clone();
    assert_eq!(
        switches,
        vec![
            ("Proxy".to_string(), "NodeA".to_string()),
            ("Proxy".to_string(), "NodeB".to_string()),
            ("Other".to_string(), "NodeB".to_string()),
        ]
    );
    let snapshot = handle.snapshot();
    let group = snapshot.proxies.find_group("Proxy").unwrap();
    assert_eq!(group.selection_seq, s3_seq);
    assert!(!snapshot.busy.selecting_groups.contains("Proxy"));
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_selection_and_old_generation_events_ignored() {
    let env = make_env(original_proxy_snapshot(), true);
    let gen1 = Uuid::new_v4();
    let gen2 = Uuid::new_v4();
    env.core.set_running_gen(gen1);
    let gate = MockOpGate::new();
    env.core.shared.lock().unwrap().op_gate = Some(gate.clone());

    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let initial = handle.snapshot();
    assert_eq!(
        initial.proxies.core_generation.as_deref(),
        Some(gen1.to_string().as_str())
    );

    let handle_for_selection = handle.clone();
    let selection_task =
        tokio::spawn(async move { handle_for_selection.select_node("Proxy", "NodeB").await });
    gate.wait_started().await;
    env.core.set_running_gen(gen2);
    gate.release();
    let selection = tokio::time::timeout(Duration::from_secs(5), selection_task)
        .await
        .expect("selection completed")
        .unwrap();
    let selection = selection.unwrap();
    assert_eq!(selection.core_generation, gen1.to_string());

    env.core.shared.lock().unwrap().proxies = sample_proxies("NodeA");
    let snap_after = handle.snapshot();
    assert_eq!(
        snap_after
            .proxies
            .find_group("Proxy")
            .and_then(|g| g.selected.as_deref()),
        Some("NodeA")
    );

    let sentinel = || CoreRuntimeEvent {
        core_generation: gen2,
        kind: CoreRuntimeEventKind::StateChanged(CoreState::Running {
            core_generation: gen2.to_string(),
        }),
    };
    let rev_before = handle.snapshot().revision;
    let stale_crashed = CoreRuntimeEvent {
        core_generation: gen1,
        kind: CoreRuntimeEventKind::Crashed {
            error: "stale crash https://example.invalid/sub?token=StaleToken999".to_string(),
        },
    };
    env.core
        .shared
        .lock()
        .unwrap()
        .event_tx
        .try_send(stale_crashed)
        .unwrap();
    env.core
        .shared
        .lock()
        .unwrap()
        .event_tx
        .try_send(sentinel())
        .unwrap();
    assert!(wait_until(|| handle.snapshot().revision >= rev_before + 2, 2000).await);

    let snap = handle.snapshot();
    assert_eq!(snap.core.state, CoreLifecycleState::Running);
    assert_eq!(
        snap.core.core_generation.as_deref(),
        Some(gen2.to_string().as_str())
    );
    assert!(
        snap.last_notification
            .as_ref()
            .is_none_or(|n| !n.message.contains("stale crash"))
    );

    let rev_before_exit = handle.snapshot().revision;
    env.core
        .shared
        .lock()
        .unwrap()
        .event_tx
        .try_send(CoreRuntimeEvent {
            core_generation: gen1,
            kind: CoreRuntimeEventKind::Exited { code: Some(1) },
        })
        .unwrap();
    env.core
        .shared
        .lock()
        .unwrap()
        .event_tx
        .try_send(sentinel())
        .unwrap();
    assert!(wait_until(|| handle.snapshot().revision >= rev_before_exit + 2, 2000).await);
    assert_eq!(handle.snapshot().core.state, CoreLifecycleState::Running);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selection_failure_redacts_urls_tokens_and_secrets() {
    let env = make_env(original_proxy_snapshot(), true);
    let secret = SettingsStore::from_paths(env.paths.clone())
        .load()
        .unwrap()
        .controller_secret;
    let api_msg = format!(
        "select failed for https://airport.example.com/private/sub?token=SuperSecretToken777 Authorization: Bearer BearerToken999 password=hunter2 pwd=mypass99 secret={secret}"
    );
    env.core
        .shared
        .lock()
        .unwrap()
        .switch_queue
        .push_back(SupervisorError::Api(ApiError::new(
            ApiErrorKind::HttpStatus {
                status: 400,
                message: Some(api_msg),
            },
        )));
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let err = handle.select_node("Proxy", "NodeB").await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SelectionFailed);
    for leaked in [
        "SuperSecretToken777",
        "BearerToken999",
        "hunter2",
        "mypass99",
        &secret,
        "/private/sub",
        "token=",
    ] {
        assert!(
            !err.to_string().contains(leaked),
            "Display leaked {leaked}: {}",
            err
        );
        assert!(
            !format!("{err:?}").contains(leaked),
            "Debug leaked {leaked}"
        );
        let snap_dbg = format!("{:?}", handle.snapshot());
        assert!(!snap_dbg.contains(leaked), "snapshot Debug leaked {leaked}");
    }
    handle.shutdown().await.unwrap();
}

#[test]
fn command_and_error_debug_redact_urls_and_share_links() {
    let cmd = AppCommand::AddSubscription {
        url: "https://alice:password99@example.invalid/path-token?token=QuerySecret123".to_string(),
        name: Some("My sub".into()),
        activate: true,
    };
    let dbg = format!("{cmd:?}");
    for secret in [
        "alice",
        "password99",
        "path-token",
        "QuerySecret123",
        "example.invalid",
    ] {
        assert!(
            !dbg.contains(secret),
            "command Debug leaked {secret}: {dbg}"
        );
    }

    let import_cmd = AppCommand::ImportLocalLinks {
        name: "links".into(),
        text: "ss://YWVzLTI1Ni1nY206c3VwZXJzZWNyZXRwYXNzd29yZA==@example.com:8388#node".into(),
        activate: true,
    };
    let import_dbg = format!("{import_cmd:?}");
    assert!(!import_dbg.contains("YWVz") && !import_dbg.contains("c3VwZXI"));

    let err = AppError::with_secrets(
        AppErrorKind::ProfileParse,
        "parse failed at ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@h:1 and vmess://eyJhZGQiOiJ4In0",
        &[],
    );
    assert!(
        !err.message.contains("YWVz")
            && !err.message.contains("cGFzc3dvcmQ")
            && !err.message.contains("eyJh")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mode_and_settings_use_candidate_commit_and_preserve_lkg_on_failure() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let profile = handle
        .import_local_links(
            "LocalSub",
            "proxies:\n  - {name: NodeA, type: direct}\n  - {name: NodeB, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [NodeA, NodeB]}\nrules:\n  - MATCH,Proxy\n",
            true,
        )
        .await
        .unwrap();
    assert!(profile.applied && profile.is_active_profile);
    assert_eq!(
        profile.active_revision.as_deref(),
        Some(profile.source_revision.as_str())
    );

    handle.set_mode(ProxyMode::Global).await.unwrap();
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);
    let stored = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    assert_eq!(stored.mode, "global");
    assert_eq!(stored.controller_secret, settings_secret(&env));

    let active_before = handle.snapshot().core.active_config_generation.clone();
    env.core
        .shared
        .lock()
        .unwrap()
        .apply_queue
        .push_back(Err(SupervisorError::Config(
            core_manager::ConfigError::InvalidSettings("rejected candidate"),
        )));
    let err = handle.set_mode(ProxyMode::Direct).await.unwrap_err();
    assert!(err.message.len() <= 601);
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);
    assert_eq!(
        SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .mode,
        "global"
    );
    assert_eq!(
        handle.snapshot().core.active_config_generation,
        active_before
    );
    assert_eq!(
        handle.snapshot().profiles.active_profile_id.as_deref(),
        Some(profile.profile_id.as_str())
    );

    let invalid_cases = [
        SettingsPatch {
            mixed_port: Some(80),
            ..Default::default()
        },
        SettingsPatch {
            mixed_port: Some(19090),
            ..Default::default()
        },
        SettingsPatch {
            log_level: Some("verbose".into()),
            ..Default::default()
        },
        SettingsPatch {
            test_timeout_ms: Some(5),
            ..Default::default()
        },
        SettingsPatch {
            test_url: Some("ftp://example.invalid/x".into()),
            ..Default::default()
        },
    ];
    for patch in invalid_cases {
        let err = handle.update_settings(patch).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
    }

    env.core.shared.lock().unwrap().bump_actual_mixed_by = 10;
    handle.set_system_proxy(true).await.unwrap();
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        SystemProxyOwnership::Applied
    );

    handle
        .update_settings(SettingsPatch {
            mixed_port: Some(17888),
            allow_lan: Some(true),
            auto_update_subscriptions: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    let snap = handle.snapshot();
    assert_eq!(
        snap.settings.mixed_port, 17898,
        "committed actual port must be reconciled"
    );
    assert_eq!(snap.settings.actual_mixed_port, Some(17898));
    assert!(snap.settings.allow_lan);
    assert!(!snap.settings.auto_update_subscriptions);
    assert_eq!(snap.system_proxy.server.as_deref(), Some("127.0.0.1:17898"));

    let secret = settings_secret(&env);
    let debug_all = format!("{snap:?}");
    assert!(
        !debug_all.contains(&secret),
        "controller secret leaked in snapshot Debug"
    );
    assert_eq!(
        SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .controller_secret,
        secret
    );
    handle.shutdown().await.unwrap();
}

fn settings_secret(env: &TestEnv) -> String {
    SettingsStore::from_paths(env.paths.clone())
        .load()
        .unwrap()
        .controller_secret
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscription_lifecycle_and_failed_add_refresh_preserve_active() {
    let env = make_env(original_proxy_snapshot(), true);
    let server = LocalSubServer::start(200, proxies_yaml("Old")).await;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    server.set_response(403, "forbidden".into());
    let fail_url = format!(
        "http://127.0.0.1:{}/denied?token={TOKEN_URL_SECRET}",
        server.url_port()
    );
    let err = handle
        .add_subscription(&fail_url, None, true)
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::ProfileDownload);
    for leaked in [TOKEN_URL_SECRET, "/denied", "token="] {
        assert!(!err.to_string().contains(leaked));
        assert!(!format!("{err:?}").contains(leaked));
        assert!(!format!("{:?}", handle.snapshot().last_notification).contains(leaked));
    }
    assert!(
        handle.snapshot().profiles.profiles.is_empty(),
        "HTTP 403 must not persist a profile"
    );

    server.set_response(200, proxies_yaml("First"));
    env.core
        .shared
        .lock()
        .unwrap()
        .apply_queue
        .push_back(Err(SupervisorError::Api(ApiError::new(
            ApiErrorKind::HttpStatus {
                status: 400,
                message: Some("candidate rejected".into()),
            },
        ))));
    let err = handle
        .add_subscription(&server.url, Some("Airport A".into()), true)
        .await
        .unwrap_err();
    assert!(!err.to_string().contains(TOKEN_URL_SECRET));
    let profiles_after_fail = env.core_profile_file();
    assert_eq!(profiles_after_fail.profiles.len(), 1);
    assert_eq!(profiles_after_fail.profiles[0].active_revision, None);
    assert_eq!(
        profiles_after_fail.active_profile_id, None,
        "uncommitted profile must not become active"
    );
    let first_id = profiles_after_fail.profiles[0].id.clone();

    server.set_response(200, proxies_yaml("Second"));
    let refreshed_while_uncommitted = handle.refresh_subscription(&first_id).await.unwrap();
    assert!(!refreshed_while_uncommitted.is_active_profile);
    assert!(!refreshed_while_uncommitted.applied);
    assert_eq!(refreshed_while_uncommitted.active_revision, None);

    let activated = handle.activate_subscription(&first_id).await.unwrap();
    assert!(activated.is_active_profile && activated.applied);
    let rev_after_activate = activated.active_revision.clone().unwrap();
    assert!(handle.snapshot().core.is_running());

    server.set_response(200, proxies_yaml("Third"));
    let refreshed_active = handle.refresh_subscription(&first_id).await.unwrap();
    assert!(refreshed_active.applied && refreshed_active.is_active_profile);
    let active_rev_after_refresh = refreshed_active.active_revision.clone().unwrap();
    assert_ne!(active_rev_after_refresh, rev_after_activate);
    let info = refreshed_active.userinfo.expect("userinfo header parsed");
    assert_eq!(info.used_bytes(), 300);
    assert!(!info.is_total_unknown());
    assert_eq!(info.expire_unix_timestamp(), Some(1700000000));
    assert_eq!(refreshed_active.skipped_count, 0);

    server.set_response(200, proxies_yaml("Fourth"));
    let second = handle
        .add_subscription(&server.url, Some("Airport B".into()), true)
        .await
        .unwrap();
    assert!(second.is_active_profile);
    assert_eq!(
        handle.snapshot().profiles.active_profile_id.as_deref(),
        Some(second.profile_id.as_str())
    );

    server.set_response(200, proxies_yaml("Fifth"));
    let inactive_refresh = handle.refresh_subscription(&first_id).await.unwrap();
    assert!(!inactive_refresh.applied);
    assert_eq!(
        inactive_refresh.active_revision.as_deref(),
        Some(active_rev_after_refresh.as_str())
    );
    assert_eq!(
        handle.snapshot().profiles.active_profile_id.as_deref(),
        Some(second.profile_id.as_str())
    );

    handle.delete_subscription(&first_id).await.unwrap();
    let after_del_first = handle.snapshot().profiles;
    assert_eq!(after_del_first.profiles.len(), 1);
    assert_eq!(
        after_del_first.active_profile_id.as_deref(),
        Some(second.profile_id.as_str())
    );
    assert!(!env.paths.profile_dir(&first_id).unwrap().exists());

    handle
        .delete_subscription(&second.profile_id)
        .await
        .unwrap();
    let after_del_all = handle.snapshot().profiles;
    assert!(after_del_all.profiles.is_empty());
    assert_eq!(after_del_all.active_profile_id, None);
    let last_cand = env
        .core
        .shared
        .lock()
        .unwrap()
        .candidate_modes
        .last()
        .cloned()
        .unwrap();
    assert_eq!(
        last_cand.1, None,
        "deleting active profile must switch candidate to no-profile bootstrap"
    );

    assert!(server.hits() >= 6);
    handle.shutdown().await.unwrap();
}

trait EnvProfileExt {
    fn core_profile_file(&self) -> core_manager::ProfilesFile;
}

impl LocalSubServer {
    fn url_port(&self) -> u16 {
        url::Url::parse(&self.url).unwrap().port().unwrap()
    }
}

impl EnvProfileExt for TestEnv {
    fn core_profile_file(&self) -> core_manager::ProfilesFile {
        core_manager::ProfileStore::new(self.paths.root().to_path_buf())
            .load_profiles()
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn system_proxy_compare_restore_and_external_modification_protection() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    handle.set_system_proxy(true).await.unwrap();
    let applied = env.proxy.snapshot();
    assert_eq!(applied.proxy_enable, Some(RegistryValue::Dword(1)));
    let mixed_port = handle.snapshot().core.mixed_port.unwrap();
    assert_eq!(
        applied.proxy_server,
        Some(RegistryValue::RegSz(format!("127.0.0.1:{mixed_port}")))
    );
    assert!(handle.snapshot().settings.system_proxy_enabled);

    let mut external = applied.clone();
    external.proxy_server = Some(RegistryValue::RegSz("10.9.8.7:3128".to_string()));
    env.proxy.set_snapshot(external.clone());

    let writes_before = env.proxy.writes().len();
    let err_off = handle.set_system_proxy(false).await.unwrap_err();
    assert_eq!(err_off.kind, AppErrorKind::SystemProxyExternalModified);
    assert_eq!(
        env.proxy.writes().len(),
        writes_before,
        "refused restore must not write any registry key"
    );
    assert_eq!(
        env.proxy.snapshot(),
        external,
        "external modification must not be overwritten"
    );
    let err_on = handle.set_system_proxy(true).await.unwrap_err();
    assert_eq!(err_on.kind, AppErrorKind::SystemProxyExternalModified);
    assert_eq!(env.proxy.snapshot(), external);

    env.proxy.set_snapshot(applied.clone());
    let crash_gen =
        Uuid::parse_str(&handle.snapshot().core.core_generation.clone().unwrap()).unwrap();
    {
        let mut g = env.core.shared.lock().unwrap();
        g.status.state = CoreState::Crashed {
            last_core_generation: Some(crash_gen.to_string()),
        };
        g.status.last_error = Some("core crashed".into());
        g.event_tx
            .try_send(CoreRuntimeEvent {
                core_generation: crash_gen,
                kind: CoreRuntimeEventKind::Crashed {
                    error: "core crashed".into(),
                },
            })
            .unwrap();
    }
    assert!(
        wait_until(
            || handle.snapshot().system_proxy.ownership == SystemProxyOwnership::Unowned,
            2000
        )
        .await,
        "proxy ownership did not become Unowned: core={:?}, sysproxy={:?}, settings_proxy={}, proxy_now={:?}, last_notif={:?}",
        handle.snapshot().core.state,
        handle.snapshot().system_proxy,
        handle.snapshot().settings.system_proxy_enabled,
        env.proxy.snapshot(),
        handle.snapshot().last_notification
    );
    assert_eq!(
        env.proxy.snapshot(),
        original_proxy_snapshot(),
        "owned sysproxy restored after crash"
    );
    assert!(!handle.snapshot().settings.system_proxy_enabled);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_recovery_restores_only_owned_proxy_and_reports_external_changes() {
    let original = original_proxy_snapshot();
    let env = make_env(original.clone(), true);

    let mut backend = env.proxy.clone();
    let manager = SysproxyManager::under_home(env.paths.root());
    let applied_target = ProxySnapshot::for_local_proxy(17890, "bypass.local").unwrap();
    manager.apply(&mut backend, applied_target).unwrap();
    let mut settings = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    settings.system_proxy_enabled = true;
    SettingsStore::from_paths(env.paths.clone())
        .save(&settings)
        .unwrap();
    let ui_state_file = env.paths.root().join("ui-state.json");
    let mut ui_map: serde_json::Map<String, Value> =
        serde_json::from_slice(&std::fs::read(&ui_state_file).unwrap()).unwrap();
    ui_map.insert("last_exit_clean".to_string(), Value::Bool(false));
    let mut ui_bytes = serde_json::to_vec_pretty(&Value::Object(ui_map)).unwrap();
    ui_bytes.push(b'\n');
    std::fs::write(&ui_state_file, ui_bytes).unwrap();
    drop(backend);

    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let report = handle.recover_startup().await.unwrap();
    assert_eq!(report.sysproxy, SysproxyRecoveryStatus::BackupRestored);
    assert!(report.unclean_exit_detected);
    assert_eq!(
        env.proxy.snapshot(),
        original,
        "startup recovery must restore owned stale proxy to backup"
    );
    assert!(!handle.snapshot().settings.system_proxy_enabled);
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        SystemProxyOwnership::Unowned
    );
    handle.shutdown().await.unwrap();

    // Simulate crash where another program changed system proxy after our write.
    let mut backend2 = env.proxy.clone();
    let target2 = ProxySnapshot::for_local_proxy(17890, "bypass.local").unwrap();
    manager.apply(&mut backend2, target2.clone()).unwrap();
    let mut changed_externally = target2.clone();
    changed_externally.proxy_server = Some(RegistryValue::RegSz("192.0.2.55:8080".into()));
    env.proxy.set_snapshot(changed_externally.clone());
    let mut s2 = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    s2.system_proxy_enabled = true;
    SettingsStore::from_paths(env.paths.clone())
        .save(&s2)
        .unwrap();

    let handle2 = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let report2 = handle2.recover_startup().await.unwrap();
    assert_eq!(
        report2.sysproxy,
        SysproxyRecoveryStatus::ExternalModification
    );
    assert_eq!(
        env.proxy.snapshot(),
        changed_externally,
        "external value must be preserved"
    );
    assert_eq!(
        handle2.snapshot().system_proxy.ownership,
        SystemProxyOwnership::ExternalModification
    );
    handle2.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_auto_start_launches_stopped_local_core_after_recovery() {
    let env = make_env(original_proxy_snapshot(), false);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.auto_start_core_after_recovery = true;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let report = handle.recover_startup().await.unwrap();

    assert!(report.core_running);
    assert!(matches!(report.core, CoreRecoveryStatus::NotNeeded));
    assert_eq!(handle.snapshot().core.state, CoreLifecycleState::Running);
    let candidates = env.core.shared.lock().unwrap().candidate_modes.clone();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].1, None);
    assert_eq!(candidates[0].2, None);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_auto_start_does_not_duplicate_running_core() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.auto_start_core_after_recovery = true;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let report = handle.recover_startup().await.unwrap();

    assert!(report.core_running);
    assert!(env.core.shared.lock().unwrap().candidate_modes.is_empty());
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_auto_start_failure_is_reported_and_manual_start_retries() {
    let env = make_env(original_proxy_snapshot(), false);
    env.core
        .shared
        .lock()
        .unwrap()
        .apply_queue
        .push_back(Err(SupervisorError::StartupFailed {
            attempts: 1,
            detail: "injected automatic start failure".to_string(),
        }));
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.auto_start_core_after_recovery = true;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let report = handle.recover_startup().await.unwrap();

    assert!(!report.core_running);
    let CoreRecoveryStatus::Failed(err) = report.core else {
        panic!("automatic start failure must be reported");
    };
    assert_eq!(err.kind, AppErrorKind::CoreLifecycle);
    assert!(err.message.contains("injected automatic start failure"));
    assert_ne!(handle.snapshot().core.state, CoreLifecycleState::Running);

    let status = handle.start_core().await.expect("manual start retries");
    assert!(status.is_running());
    assert_eq!(env.core.shared.lock().unwrap().candidate_modes.len(), 2);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_completes_all_commands_and_restores_owned_sysproxy() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.command_capacity = 16;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    handle.set_system_proxy(true).await.unwrap();

    env.core.shared.lock().unwrap().delay_test_delay_ms = 30;
    let mut submissions = Vec::new();
    for _ in 0..12 {
        submissions.push(
            handle
                .submit(AppCommand::TestNodeDelay {
                    name: "NodeA".into(),
                    test_url: None,
                    timeout_ms: Some(1000),
                })
                .await,
        );
    }

    let h_shutdown = handle.clone();
    let shutdown_task = tokio::spawn(async move { h_shutdown.shutdown().await.unwrap() });
    let report = tokio::time::timeout(Duration::from_secs(10), shutdown_task)
        .await
        .unwrap()
        .unwrap();

    for sub in submissions {
        let completion = tokio::time::timeout(Duration::from_secs(3), sub)
            .await
            .unwrap();
        let valid = match &completion.result {
            Ok(CommandOutcome::NodeDelayTested(_)) => true,
            Err(e) if e.kind == AppErrorKind::ShuttingDown => true,
            _ => false,
        };
        assert!(
            valid,
            "unexpected completion during shutdown: {completion:?}"
        );
    }

    assert!(report.clean_exit, "shutdown must be clean: {report:?}");
    assert!(report.core_stopped && report.sysproxy_restored);
    assert_eq!(env.proxy.snapshot(), original_proxy_snapshot());
    {
        let g = env.core.shared.lock().unwrap();
        assert_eq!(g.shutdown_calls, 1);
        assert_eq!(g.status.state, CoreState::Stopped);
    }
    assert!(
        !SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .system_proxy_enabled
    );
    let ui_state: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_state["last_exit_clean"], Value::Bool(true));
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);

    let after = handle
        .execute(AppCommand::SetMode {
            mode: ProxyMode::Global,
        })
        .await;
    assert_eq!(after.unwrap_err().kind, AppErrorKind::ShuttingDown);
    let report_again = handle.shutdown().await.unwrap();
    assert_eq!(report_again, report);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_preserves_external_proxy_and_reports_unclean() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    handle.set_system_proxy(true).await.unwrap();
    let mut external = env.proxy.snapshot();
    external.proxy_server = Some(RegistryValue::RegSz("10.1.2.3:7891".into()));
    env.proxy.set_snapshot(external.clone());

    let report = handle.shutdown().await.unwrap();
    assert!(!report.clean_exit);
    assert!(report.core_stopped);
    assert!(!report.sysproxy_restored);
    assert!(!report.errors.is_empty());
    assert_eq!(env.proxy.snapshot(), external);
    let ui_state: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_state["last_exit_clean"], Value::Bool(false));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_last_handle_still_stops_core_and_restores_sysproxy() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    handle.set_system_proxy(true).await.unwrap();
    drop(handle);

    let cleaned = wait_until(
        || {
            let shutdowns = env.core.shared.lock().unwrap().shutdown_calls;
            shutdowns >= 1 && env.proxy.snapshot() == original_proxy_snapshot()
        },
        4000,
    )
    .await;
    assert!(
        cleaned,
        "dropping last handle must clean up core and owned system proxy"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_bounded_event_channel_never_blocks_or_drops_completions() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.event_capacity = 1;
    opts.command_capacity = 8;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    let mut watch_rx = handle.subscribe_snapshots();
    let initial_rev = watch_rx.borrow_and_update().revision;

    let _unread_events = handle.events();
    for i in 0..25 {
        let mode = if i % 2 == 0 {
            ProxyMode::Global
        } else {
            ProxyMode::Direct
        };
        tokio::time::timeout(Duration::from_secs(10), handle.set_mode(mode))
            .await
            .expect("command must not hang when push channel is full")
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(3), watch_rx.changed())
        .await
        .unwrap()
        .unwrap();
    let snap_from_watch = watch_rx.borrow_and_update().clone();
    assert_eq!(snap_from_watch.revision, handle.snapshot().revision);
    assert!(snap_from_watch.revision > initial_rev);
    assert!(
        handle.snapshot().busy.dropped_events > 0,
        "full push channel increments coalesced drop counter"
    );
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_core_binary_still_starts_actor_and_profiles_can_be_staged() {
    let env = make_env(original_proxy_snapshot(), false);
    let missing = env.paths.root().join("missing-mihomo.exe");
    let mut opts = AppActorOptions {
        paths: Some(env.paths.clone()),
        core_path: Some(missing),
        ..AppActorOptions::default()
    }
    .with_sysproxy_backend(env.proxy.clone());
    opts.core_factory = None;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.core.state, CoreLifecycleState::Stopped);
    assert!(
        snap.core
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("not found") || e.contains("not found at"))
    );

    let err = handle.start_core().await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::CoreNotFound);

    let staged = handle
        .import_local_links(
            "OfflineNodes",
            "proxies:\n  - {name: N1, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1]}\nrules:\n  - MATCH,Proxy\n",
            false,
        )
        .await
        .unwrap();
    assert!(!staged.applied && !staged.is_active_profile);
    assert_eq!(handle.snapshot().profiles.profiles.len(), 1);

    let report = handle.shutdown().await.unwrap();
    assert!(report.clean_exit);
}

#[test]
fn merged_proxy_group_order_is_stable_with_extras_sorted() {
    let mut response = ProxiesResponse::default();
    response.proxies.insert(
        "Zebra".into(),
        make_proxy_info("Zebra", "Selector", Some("B"), vec!["B"]),
    );
    response.proxies.insert(
        "Auto".into(),
        make_proxy_info("Auto", "URLTest", Some("A"), vec!["A"]),
    );
    response.proxies.insert(
        "Proxy".into(),
        make_proxy_info("Proxy", "Selector", Some("A"), vec!["B", "A"]),
    );
    response
        .proxies
        .insert("A".into(), make_proxy_info("A", "Direct", None, vec![]));
    response
        .proxies
        .insert("B".into(), make_proxy_info("B", "Direct", None, vec![]));
    response
        .proxies
        .get_mut("A")
        .unwrap()
        .history
        .push(ProxyHistory {
            time: "t".into(),
            delay: 0,
        });
    response
        .proxies
        .get_mut("B")
        .unwrap()
        .history
        .push(ProxyHistory {
            time: "t".into(),
            delay: 6500,
        });

    let snap = crate::actor::build_proxies_snapshot(
        response,
        "gen-1".to_string(),
        &["Proxy".to_string(), "Auto".to_string()],
        &HashMap::from([("Proxy".to_string(), 7)]),
        &Default::default(),
        5000,
    );
    let names: Vec<&str> = snap.groups.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, vec!["Proxy", "Auto", "Zebra"]);
    assert_eq!(snap.groups[0].selection_seq, 7);
    assert_eq!(snap.groups[0].nodes[0].name, "B");
    assert_eq!(
        snap.groups[0].nodes[0].delay_ms, None,
        "delay >= timeout displays as timeout per §7"
    );
    assert!(snap.groups[0].nodes[0].tested);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn toggle_system_proxy_serializes_and_updates_both_flags() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    assert!(!handle.snapshot().settings.system_proxy_enabled);

    let first = handle.toggle_system_proxy().await.unwrap();
    assert!(first);
    assert!(handle.snapshot().settings.system_proxy_enabled);
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        SystemProxyOwnership::Applied
    );

    let second = handle.toggle_system_proxy().await.unwrap();
    assert!(!second);
    assert!(!handle.snapshot().settings.system_proxy_enabled);
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        SystemProxyOwnership::Unowned
    );
    assert_eq!(env.proxy.snapshot(), original_proxy_snapshot());
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_active_profile_while_stopped_clears_committed_refs_and_survives_restart() {
    use core_manager::transaction::{CommittedMetadata, RuntimeStore};

    let env = make_env(original_proxy_snapshot(), true);
    let settings = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let profile = handle
        .import_local_links(
            "DeleteWhileStopped",
            "proxies:\n  - {name: N1, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1]}\nrules:\n  - MATCH,Proxy\n",
            true,
        )
        .await
        .unwrap();
    assert!(handle.snapshot().core.is_running());

    // Simulate the committed runtime metadata left by a real supervisor commit for this profile.
    RuntimeStore::from_paths(env.paths.clone())
        .update_state(|state| {
            state.active_config_generation = Some(Uuid::new_v4().to_string());
            state.committed_metadata = Some(CommittedMetadata {
                operation_id: Uuid::new_v4().to_string(),
                op_seq: 1,
                profile_id: Some(profile.profile_id.clone()),
                source_revision: profile.active_revision.clone(),
                settings_revision: 1,
                core_settings_snapshot: settings.core_settings_snapshot(),
                actual_mixed_port: settings.mixed_port,
                actual_controller_port: settings.controller_port,
                merge_hash: None,
            });
            Ok(())
        })
        .unwrap();

    handle.stop_core().await.unwrap();
    assert!(!handle.snapshot().core.is_running());
    handle
        .delete_subscription(&profile.profile_id)
        .await
        .unwrap();

    assert!(handle.snapshot().profiles.profiles.is_empty());
    assert_eq!(handle.snapshot().profiles.active_profile_id, None);
    assert!(!env.paths.profile_dir(&profile.profile_id).unwrap().exists());
    let state = RuntimeStore::from_paths(env.paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.committed_metadata.unwrap().profile_id, None);
    assert!(core_manager::transaction::reconcile_committed_metadata(&env.paths).is_ok());
    assert_eq!(
        core_manager::ProfileStore::new(env.paths.root().to_path_buf())
            .load_profiles()
            .unwrap()
            .active_profile_id,
        None
    );

    handle.shutdown().await.unwrap();

    // Fresh actor on the same AppPaths; startup reconciliation must succeed and StartCore uses DIRECT.
    assert!(core_manager::transaction::reconcile_committed_metadata(&env.paths).is_ok());
    let restarted_core = MockCore::new(Uuid::new_v4());
    restarted_core.force_stopped();
    let core_for_factory = restarted_core.clone();
    let mut opts2 = AppActorOptions {
        paths: Some(env.paths.clone()),
        ..AppActorOptions::default()
    }
    .with_sysproxy_backend(env.proxy.clone());
    opts2.core_factory = Some(Arc::new(move |_p, _s, _o| {
        Ok(Box::new(core_for_factory.clone()) as Box<dyn crate::backend::CoreBackend>)
    }));
    let handle2 = AppActor::spawn(&runtime.handle(), opts2).unwrap();
    let started = handle2.start_core().await.unwrap();
    assert_eq!(started.state, CoreLifecycleState::Running);
    let last_cand = restarted_core
        .shared
        .lock()
        .unwrap()
        .candidate_modes
        .last()
        .cloned()
        .unwrap();
    assert_eq!(last_cand.1, None, "profile_id must be None (bootstrap)");
    assert_eq!(
        last_cand.2, None,
        "source_revision must be None (bootstrap)"
    );
    handle2.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typed_set_mode_and_select_node_follow_winner_outcome_without_fake_success() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    // 1. Typed set_mode with failing winner: both calls must return Err, never fake Ok or ActorClosed.
    env.core.shared.lock().unwrap().restart_delay_ms = 600;
    let blocker = handle.submit(AppCommand::RestartCore).await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight == 1, 2000).await);
    env.core
        .shared
        .lock()
        .unwrap()
        .apply_queue
        .push_back(Err(SupervisorError::Config(
            core_manager::ConfigError::InvalidSettings("winner mode rejected"),
        )));
    let h1 = handle.clone();
    let t1 = tokio::spawn(async move { h1.set_mode(ProxyMode::Global).await });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let h2 = handle.clone();
    let t2 = tokio::spawn(async move { h2.set_mode(ProxyMode::Direct).await });
    let r1 = t1.await.unwrap();
    let r2 = t2.await.unwrap();
    let e1 = r1.unwrap_err();
    let e2 = r2.unwrap_err();
    assert_ne!(e1.kind, AppErrorKind::ActorClosed);
    assert_ne!(e2.kind, AppErrorKind::ActorClosed);
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Rule);
    assert_eq!(
        SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .mode,
        "rule"
    );
    assert!(blocker.await.result.is_ok());
    env.core.shared.lock().unwrap().restart_delay_ms = 600;

    // 2. Typed set_mode with succeeding winner: both resolve Ok once winner commits Direct.
    let blocker2 = handle.submit(AppCommand::RestartCore).await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight >= 1, 2000).await);
    let h3 = handle.clone();
    let t3 = tokio::spawn(async move { h3.set_mode(ProxyMode::Global).await });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let h4 = handle.clone();
    let t4 = tokio::spawn(async move { h4.set_mode(ProxyMode::Direct).await });
    assert!(t3.await.unwrap().is_ok());
    assert!(t4.await.unwrap().is_ok());
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Direct);
    assert!(blocker2.await.result.is_ok());

    // 3. Typed select_node with failing winner: both return Err, never ActorClosed or fake success.
    let blocker3 = handle.submit(AppCommand::RestartCore).await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight >= 1, 2000).await);
    env.core
        .shared
        .lock()
        .unwrap()
        .switch_queue
        .push_back(SupervisorError::Api(ApiError::new(
            ApiErrorKind::HttpStatus {
                status: 400,
                message: Some("winner node rejected".into()),
            },
        )));
    let hn1 = handle.clone();
    let tn1 = tokio::spawn(async move { hn1.select_node("Proxy", "DIRECT").await });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let hn2 = handle.clone();
    let tn2 = tokio::spawn(async move { hn2.select_node("Proxy", "NodeB").await });
    let sr1 = tn1.await.unwrap().unwrap_err();
    let sr2 = tn2.await.unwrap().unwrap_err();
    assert_eq!(sr1.kind, AppErrorKind::SelectionFailed);
    assert_eq!(sr2.kind, AppErrorKind::SelectionFailed);
    assert!(blocker3.await.result.is_ok());

    // 4. Typed select_node with succeeding winner: superseded call gets winner's SelectionResult.
    let blocker4 = handle.submit(AppCommand::RestartCore).await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight >= 1, 2000).await);
    let hn3 = handle.clone();
    let tn3 = tokio::spawn(async move { hn3.select_node("Proxy", "DIRECT").await });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let hn4 = handle.clone();
    let tn4 = tokio::spawn(async move { hn4.select_node("Proxy", "NodeB").await });
    let sel1 = tn3.await.unwrap().unwrap();
    let sel2 = tn4.await.unwrap().unwrap();
    assert_eq!(
        sel1.node, "NodeB",
        "superseded call follows winner's applied target"
    );
    assert_eq!(sel2.node, "NodeB");
    assert_eq!(sel1.selection_seq, sel2.selection_seq);
    assert!(blocker4.await.result.is_ok());
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_shutdown_is_retryable_and_force_shutdown_is_terminal() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    handle.set_system_proxy(true).await.unwrap();
    let applied = env.proxy.snapshot();

    let mut external = applied.clone();
    external.proxy_server = Some(RegistryValue::RegSz("10.9.8.7:3128".into()));
    env.proxy.set_snapshot(external.clone());

    let r1 = handle.shutdown().await.unwrap();
    assert!(!r1.clean_exit && !r1.sysproxy_restored);
    assert!(!r1.errors.is_empty());
    assert!(r1.core_stopped);
    assert_eq!(
        handle.snapshot().phase,
        ActorPhase::Ready,
        "actor must stay alive after failed shutdown"
    );
    assert_eq!(
        env.core.shared.lock().unwrap().shutdown_calls,
        0,
        "core supervisor must not be prematurely joined on a retryable shutdown"
    );
    assert_eq!(env.proxy.snapshot(), external);
    let ui_after_fail: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after_fail["last_exit_clean"], Value::Bool(false));

    // Actor remains usable and accepts commands after a failed shutdown.
    handle.set_mode(ProxyMode::Global).await.unwrap();
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);

    // External condition resolved (registry restored to app-applied values) -> retry succeeds.
    env.proxy.set_snapshot(applied);
    let r2 = handle.shutdown().await.unwrap();
    assert!(
        r2.clean_exit,
        "retry after fixing cause must succeed: {r2:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 1);
    assert_eq!(env.proxy.snapshot(), original_proxy_snapshot());
    let ui_after_clean: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after_clean["last_exit_clean"], Value::Bool(true));
    assert_eq!(handle.shutdown().await.unwrap(), r2);
    let after = handle.set_mode(ProxyMode::Rule).await.unwrap_err();
    assert_eq!(after.kind, AppErrorKind::ShuttingDown);

    // Scenario B: explicit force quit terminates and caches even when external edit blocks restore.
    let env2 = make_env(original_proxy_snapshot(), true);
    let h2 = AppActor::spawn(&runtime.handle(), actor_options(&env2)).unwrap();
    h2.set_system_proxy(true).await.unwrap();
    let mut ext2 = env2.proxy.snapshot();
    ext2.proxy_server = Some(RegistryValue::RegSz("10.7.7.7:9000".into()));
    env2.proxy.set_snapshot(ext2.clone());
    let fr = h2.force_shutdown().await.unwrap();
    assert!(!fr.clean_exit && !fr.sysproxy_restored);
    assert_eq!(
        env2.proxy.snapshot(),
        ext2,
        "force shutdown must still preserve external proxy values"
    );
    assert_eq!(h2.snapshot().phase, ActorPhase::Stopped);
    assert_eq!(h2.force_shutdown().await.unwrap(), fr);
    assert_eq!(h2.shutdown().await.unwrap(), fr);
    let err_after = h2.start_core().await.unwrap_err();
    assert_eq!(err_after.kind, AppErrorKind::ShuttingDown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_delay_distinguishes_probe_timeouts_from_system_api_errors() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let initial_delay = handle
        .snapshot()
        .proxies
        .find_node("NodeA")
        .and_then(|n| n.delay_ms);
    assert_eq!(initial_delay, Some(80));

    let system_errors = [
        ApiErrorKind::Transport {
            detail: "connection reset by peer".into(),
        },
        ApiErrorKind::HttpStatus {
            status: 401,
            message: Some("unauthorized".into()),
        },
        ApiErrorKind::InvalidResponse {
            detail: "unexpected html body".into(),
        },
        ApiErrorKind::HttpStatus {
            status: 500,
            message: Some("internal server error".into()),
        },
    ];
    for kind in system_errors {
        env.core.shared.lock().unwrap().delay_test_error =
            Some(SupervisorError::Api(ApiError::new(kind)));
        let err = handle
            .test_node_delay("NodeA", None, Some(5000))
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            AppErrorKind::DelayTestFailed,
            "system error must propagate: {err:?}"
        );
        assert!(!handle.snapshot().busy.testing_nodes.contains("NodeA"));
        assert_eq!(
            handle
                .snapshot()
                .proxies
                .find_node("NodeA")
                .and_then(|n| n.delay_ms),
            initial_delay,
            "system error must not overwrite node delay with fake timeout"
        );
        let notif = handle.snapshot().last_notification.unwrap();
        assert_eq!(notif.level, NotificationLevel::Error);
        assert_eq!(notif.error_kind, Some(AppErrorKind::DelayTestFailed));
    }

    for kind in [
        ApiErrorKind::HttpStatus {
            status: 504,
            message: Some("timeout".into()),
        },
        ApiErrorKind::HttpStatus {
            status: 408,
            message: Some("timeout".into()),
        },
        ApiErrorKind::Timeout,
    ] {
        env.core.shared.lock().unwrap().delay_test_error =
            Some(SupervisorError::Api(ApiError::new(kind)));
        let res = handle
            .test_node_delay("NodeA", None, Some(5000))
            .await
            .unwrap();
        assert!(!res.usable && res.delay_ms.is_none());
        assert_eq!(
            res.core_generation,
            handle.snapshot().core.core_generation.unwrap()
        );
        assert_eq!(
            handle
                .snapshot()
                .proxies
                .find_node("NodeA")
                .unwrap()
                .delay_ms,
            None
        );
        assert!(handle.snapshot().proxies.find_node("NodeA").unwrap().tested);
    }
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_group_delay_never_relabels_delays_with_new_generation() {
    let env = make_env(original_proxy_snapshot(), true);
    let gen1 = Uuid::new_v4();
    let gen2 = Uuid::new_v4();
    env.core.set_running_gen(gen1);
    let gate = MockOpGate::new();
    env.core.shared.lock().unwrap().op_gate = Some(gate.clone());
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let before_delay = handle
        .snapshot()
        .proxies
        .find_node("NodeA")
        .unwrap()
        .delay_ms;

    let handle_for_delay = handle.clone();
    let delay_task = tokio::spawn(async move {
        handle_for_delay
            .test_group_delay("Proxy", None, Some(3000))
            .await
    });
    gate.wait_started().await;
    env.core.set_running_gen(gen2);
    gate.release();
    let res = tokio::time::timeout(Duration::from_secs(5), delay_task)
        .await
        .expect("group delay completed")
        .unwrap()
        .unwrap();
    assert_eq!(
        res.core_generation,
        gen1.to_string(),
        "stale group delays must be labeled with the request generation, not gen_after"
    );
    assert_ne!(res.core_generation, gen2.to_string());
    assert_eq!(
        handle
            .snapshot()
            .proxies
            .find_node("NodeA")
            .unwrap()
            .delay_ms,
        before_delay,
        "stale group delays must not overwrite snapshot for new generation"
    );

    env.core.shared.lock().unwrap().group_delay_delay_ms = 0;
    let fresh = handle
        .test_group_delay("Proxy", None, Some(3000))
        .await
        .unwrap();
    assert_eq!(fresh.core_generation, gen2.to_string());
    assert_eq!(
        handle
            .snapshot()
            .proxies
            .find_node("NodeA")
            .unwrap()
            .delay_ms,
        Some(55)
    );
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_backlog_is_capped_and_excess_stays_bounded_in_channel() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.command_capacity = 4;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    env.core.shared.lock().unwrap().delay_test_delay_ms = 400;
    let first = handle
        .submit(AppCommand::TestNodeDelay {
            name: "NodeA".into(),
            test_url: None,
            timeout_ms: Some(1000),
        })
        .await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight == 1, 2000).await);

    let mut accepted = Vec::new();
    let mut queue_full_count = 0usize;
    for _ in 0..100 {
        let sub = handle.try_submit(AppCommand::TestNodeDelay {
            name: "NodeA".into(),
            test_url: None,
            timeout_ms: Some(1000),
        });
        accepted.push(sub);
    }
    let mut completed_ok = 0usize;
    for sub in accepted {
        let completion = tokio::time::timeout(Duration::from_secs(10), sub)
            .await
            .unwrap();
        match completion.result {
            Ok(CommandOutcome::NodeDelayTested(_)) => completed_ok += 1,
            Err(err) if err.kind == AppErrorKind::QueueFull => queue_full_count += 1,
            other => panic!("unexpected completion in backlog test: {other:?}"),
        }
    }
    let first_res = tokio::time::timeout(Duration::from_secs(10), first)
        .await
        .unwrap();
    assert!(first_res.result.is_ok());
    assert!(
        queue_full_count >= 20,
        "excess submissions must be rejected with bounded QueueFull instead of unbounded pending growth (queue_full={queue_full_count}, ok={completed_ok})"
    );
    assert_eq!(env.core.shared.lock().unwrap().max_in_flight, 1);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_exit_false_when_last_exit_clean_write_fails_and_retry_succeeds() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let fault = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut opts = actor_options(&env);
    opts.fail_last_exit_clean_write = fault.clone();
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    handle.set_system_proxy(true).await.unwrap();

    fault.store(true, std::sync::atomic::Ordering::SeqCst);
    let r1 = handle.shutdown().await.unwrap();
    assert!(
        !r1.clean_exit,
        "clean_exit must be recomputed after last_exit_clean write failure"
    );
    assert!(
        r1.errors
            .iter()
            .any(|e| e.kind == AppErrorKind::StorageFailed)
    );
    assert!(r1.core_stopped && r1.sysproxy_restored);
    assert_eq!(
        handle.snapshot().phase,
        ActorPhase::Ready,
        "failed persistence leaves actor retryable"
    );
    let main_json: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(main_json["last_exit_clean"], Value::Bool(false));

    let r2 = handle.shutdown().await.unwrap();
    assert!(
        r2.clean_exit,
        "retry after removing persistence fault must be clean: {r2:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);
    let main_after: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(main_after["last_exit_clean"], Value::Bool(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn select_node_rejects_stale_selection_seq_without_switching_mihomo() {
    let env = make_env(original_proxy_snapshot(), true);
    env.core.set_running_gen(Uuid::new_v4());
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let s_high = handle.try_submit_selection_seq("Proxy", "NodeB", 20);
    let c_high = tokio::time::timeout(Duration::from_secs(5), s_high)
        .await
        .expect("high selection completes");
    assert!(
        c_high.result.is_ok(),
        "unexpected result: {:?}",
        c_high.result
    );

    let s_low = handle.try_submit_selection_seq("Proxy", "NodeA", 10);
    let c_low = tokio::time::timeout(Duration::from_secs(5), s_low)
        .await
        .expect("stale selection completes");
    let err = c_low.result.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SelectionFailed);

    {
        let g = env.core.shared.lock().unwrap();
        assert_eq!(
            g.switch_calls,
            vec![("Proxy".to_string(), "NodeB".to_string())],
            "stale selection_seq must never reach mihomo switch_node"
        );
        let info = g.proxies.proxies.get("Proxy").unwrap();
        assert_eq!(info.now.as_deref(), Some("NodeB"));
    }
    let snap = handle.snapshot();
    let group = snap.proxies.find_group("Proxy").unwrap();
    assert_eq!(group.selected.as_deref(), Some("NodeB"));
    assert_eq!(group.selection_seq, 20);
    assert!(!snap.busy.selecting_groups.contains("Proxy"));

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profiles_atomic_write_preserves_valid_bak_and_never_writes_corrupt_backup() {
    use core_manager::atomic_write::{atomic_write_bytes, backup_path};
    use core_manager::profile::{ProfileStore, ProfilesFile};

    let env = make_env(original_proxy_snapshot(), true);
    let server = LocalSubServer::start(200, proxies_yaml("First")).await;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let added = handle
        .add_subscription(&server.url, Some("Main".into()), true)
        .await
        .unwrap();
    let url2 = format!("http://127.0.0.1:{}/second", server.url_port());
    let added2 = handle
        .add_subscription(&url2, Some("Second".into()), false)
        .await
        .unwrap();

    handle
        .delete_subscription(&added2.profile_id)
        .await
        .unwrap();
    let main_path = env.paths.profiles_json();
    let bak_path = backup_path(&main_path);
    let main_after_del: ProfilesFile =
        serde_json::from_slice(&std::fs::read(&main_path).unwrap()).unwrap();
    let bak_after_del: ProfilesFile =
        serde_json::from_slice(&std::fs::read(&bak_path).unwrap()).unwrap();
    assert_eq!(main_after_del.profiles.len(), 1);
    assert_eq!(bak_after_del.profiles.len(), 2);

    let mut valid_prev = serde_json::to_vec_pretty(&main_after_del).unwrap();
    valid_prev.push(b'\n');
    atomic_write_bytes(&bak_path, &valid_prev).unwrap();
    std::fs::write(&main_path, b"{ torn main json without close").unwrap();

    handle
        .set_subscription_auto_update(&added.profile_id, false)
        .await
        .unwrap();

    let bak_bytes = std::fs::read(&bak_path).unwrap();
    assert_ne!(bak_bytes, b"{ torn main json without close");
    let _: ProfilesFile = serde_json::from_slice(&bak_bytes).unwrap();
    let main_now: ProfilesFile =
        serde_json::from_slice(&std::fs::read(&main_path).unwrap()).unwrap();
    assert!(!main_now.profiles[0].auto_update);
    assert_eq!(
        ProfileStore::new(env.paths.root())
            .load_profiles()
            .unwrap()
            .profiles
            .len(),
        1
    );

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_rejected_unsequenced_commands_return_op_seq_zero_without_bumping_watermark() {
    let env = make_env(original_proxy_snapshot(), true);
    let stop_gate = MockOpGate::new();
    env.core.shared.lock().unwrap().stop_gate = Some(stop_gate.clone());
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let sh_sub = handle.try_submit(AppCommand::Shutdown);
    stop_gate.wait_started().await;

    let mut rejected_subs = Vec::new();
    for i in 0..8u32 {
        rejected_subs.push(handle.try_submit(AppCommand::SelectNode {
            group: format!("RejectGroup{i}"),
            node: "NodeA".to_string(),
        }));
    }
    stop_gate.release();

    let sh_comp = tokio::time::timeout(Duration::from_secs(5), sh_sub)
        .await
        .expect("shutdown completion");
    let sh_seq = sh_comp.op_seq;
    assert!(sh_seq >= 1, "shutdown itself is sequenced: {sh_comp:?}");
    assert!(
        matches!(&sh_comp.result, Ok(CommandOutcome::Shutdown(r)) if r.clean_exit),
        "shutdown must be clean: {:?}",
        sh_comp.result
    );

    for sub in rejected_subs {
        let comp = tokio::time::timeout(Duration::from_secs(5), sub)
            .await
            .expect("rejected completion");
        assert_eq!(comp.op_seq, 0, "unsequenced rejection must carry op_seq=0");
        assert!(
            matches!(&comp.result, Err(e) if e.kind == AppErrorKind::ShuttingDown),
            "rejected command must fail ShuttingDown: {comp:?}"
        );
    }

    let ui_state: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_state["last_exit_clean"], Value::Bool(true));
    assert_eq!(
        ui_state["next_op_seq"],
        serde_json::json!(sh_seq + 1),
        "shutdown rejection must not overwrite or increment allocated next_op_seq"
    );

    let post = handle
        .submit(AppCommand::SetMode {
            mode: ProxyMode::Rule,
        })
        .await
        .await;
    assert_eq!(post.op_seq, 0);
    assert!(matches!(post.result, Err(e) if e.kind == AppErrorKind::ShuttingDown));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn last_exit_clean_true_not_persisted_before_supervisor_join_succeeds() {
    let env = make_env(original_proxy_snapshot(), true);
    env.core.shared.lock().unwrap().fail_shutdowns = true;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let r1 = handle.shutdown().await.unwrap();
    assert!(
        !r1.clean_exit,
        "supervisor join failure must make shutdown unclean: {r1:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
    let ui_after_fail: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after_fail["last_exit_clean"], Value::Bool(false));
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 1);

    env.core.shared.lock().unwrap().fail_shutdowns = false;
    let r2 = handle.shutdown().await.unwrap();
    assert!(
        r2.clean_exit,
        "retry after fixing supervisor must be clean: {r2:?}"
    );
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 2);
    let ui_after_clean: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after_clean["last_exit_clean"], Value::Bool(true));
}

#[tokio::test]
async fn select_node_coalesce_direct_queue_out_of_order_tie_missing_and_routing() {
    use tokio::sync::oneshot;

    async fn completions(
        receivers: Vec<oneshot::Receiver<CommandCompletion>>,
    ) -> Vec<CommandCompletion> {
        let mut out = Vec::new();
        for rx in receivers {
            out.push(
                tokio::time::timeout(Duration::from_secs(2), rx)
                    .await
                    .expect("completion delivered without hang")
                    .expect("completion sender completed"),
            );
        }
        out
    }

    fn assert_node_selected(c: &CommandCompletion, node: &str, seq: u64) {
        match &c.result {
            Ok(CommandOutcome::NodeSelected(r)) => {
                assert_eq!(r.node, node);
                assert_eq!(r.selection_seq, seq);
            }
            other => panic!("expected NodeSelected({node},{seq}), got {other:?}"),
        }
    }

    fn assert_coalesced_by(c: &CommandCompletion, winner_op_id: &str) {
        match &c.result {
            Ok(CommandOutcome::Coalesced {
                superseded_by_operation_id,
            }) => assert_eq!(superseded_by_operation_id, winner_op_id),
            other => panic!("expected Coalesced by {winner_op_id}, got {other:?}"),
        }
    }

    // Direct [SelectNode(seq=2), SelectNode(seq=1)] descending queue must keep seq2 and route completions.
    let (retained, rxs) = crate::actor::coalesce_select_queue_for_test(vec![
        ("seq2-node".to_string(), Some(2), false),
        ("seq1-node".to_string(), Some(1), false),
    ]);
    assert_eq!(retained, vec![("seq2-node".to_string(), Some(2))]);
    let cs = completions(rxs).await;
    assert_eq!(cs[0].operation_id, "op-0");
    assert_eq!(cs[0].op_seq, 1);
    assert_node_selected(&cs[0], "seq2-node", 2);
    assert_eq!(cs[1].operation_id, "op-1");
    assert_eq!(cs[1].op_seq, 2);
    assert_coalesced_by(&cs[1], "op-0");

    // Equal selection_seq ties prefer the later queue entry.
    let (retained, rxs) = crate::actor::coalesce_select_queue_for_test(vec![
        ("tie-first".to_string(), Some(5), false),
        ("tie-later".to_string(), Some(5), false),
    ]);
    assert_eq!(retained, vec![("tie-later".to_string(), Some(5))]);
    let cs = completions(rxs).await;
    assert_coalesced_by(&cs[0], "op-1");
    assert_node_selected(&cs[1], "tie-later", 5);

    // Missing selection_seq ties prefer the later queue entry.
    let (retained, rxs) = crate::actor::coalesce_select_queue_for_test(vec![
        ("none-first".to_string(), None, false),
        ("none-later".to_string(), None, false),
    ]);
    assert_eq!(retained, vec![("none-later".to_string(), None)]);
    let cs = completions(rxs).await;
    assert_coalesced_by(&cs[0], "op-1");
    assert_node_selected(&cs[1], "none-later", 0);

    // Known sequence still beats a later missing sequence.
    let (retained, _) = crate::actor::coalesce_select_queue_for_test(vec![
        ("known-seq".to_string(), Some(4), false),
        ("missing-later".to_string(), None, false),
    ]);
    assert_eq!(retained, vec![("known-seq".to_string(), Some(4))]);

    // follow_winner=true routes winner outcome to the follower's own completion channel.
    let (retained, rxs) = crate::actor::coalesce_select_queue_for_test(vec![
        ("seq2-node".to_string(), Some(2), true),
        ("seq1-node".to_string(), Some(1), true),
    ]);
    assert_eq!(retained, vec![("seq2-node".to_string(), Some(2))]);
    let cs = completions(rxs).await;
    assert_eq!(cs[0].operation_id, "op-0");
    assert_node_selected(&cs[0], "seq2-node", 2);
    assert_eq!(cs[1].operation_id, "op-1");
    assert_eq!(cs[1].op_seq, 2);
    assert_node_selected(&cs[1], "seq2-node", 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_closed_backend_cleared_before_shutdown_retry() {
    let env = make_env(original_proxy_snapshot(), true);
    env.core.shared.lock().unwrap().close_on_shutdown = true;
    let runtime = rt();
    let opts = actor_options(&env);
    opts.fail_last_exit_clean_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let r1 = handle.shutdown().await.unwrap();
    assert!(
        !r1.clean_exit && r1.core_stopped && r1.sysproxy_restored,
        "only last_exit_clean persistence should fail: {r1:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
    assert!(env.core.is_closed());
    assert_eq!(env.core.shared.lock().unwrap().stop_calls, 1);
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 1);

    let r2 = handle.shutdown().await.unwrap();
    assert!(
        r2.clean_exit,
        "retry must persist last_exit_clean without touching closed backend: {r2:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);
    assert_eq!(
        env.core.shared.lock().unwrap().stop_calls,
        1,
        "retry Shutdown must not stop a closed SupervisorCoreBackend"
    );
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 1);
    let ui_after: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after["last_exit_clean"], Value::Bool(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_closed_backend_lazy_rebuilt_on_start_core_after_failed_shutdown() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let env = make_env(original_proxy_snapshot(), true);
    let first = env.core.clone();
    first.shared.lock().unwrap().close_on_shutdown = true;
    let second = MockCore::new(Uuid::new_v4());
    second.force_stopped();
    let built = Arc::new(AtomicUsize::new(0));

    let mut opts = actor_options(&env);
    opts.fail_last_exit_clean_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let first_factory = first.clone();
    let second_factory = second.clone();
    let built_factory = built.clone();
    opts = opts.with_core_factory_for_test(move |_paths, _settings, _opts| {
        let call = built_factory.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(if call == 0 {
            first_factory.clone()
        } else {
            second_factory.clone()
        }))
    });

    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    assert_eq!(built.load(Ordering::SeqCst), 1);

    let r1 = handle.shutdown().await.unwrap();
    assert!(!r1.clean_exit);
    assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
    assert!(first.is_closed());

    let started = handle.start_core().await.unwrap();
    assert!(
        matches!(started.state, CoreLifecycleState::Running),
        "StartCore after supervisor shutdown must run a fresh backend: {started:?}"
    );
    assert_eq!(
        built.load(Ordering::SeqCst),
        2,
        "closed local backend references must not be reused"
    );
    assert!(
        first.shared.lock().unwrap().candidate_modes.is_empty(),
        "closed backend must never receive candidate apply/start"
    );
    assert_eq!(second.shared.lock().unwrap().candidate_modes.len(), 1);

    let r2 = handle.shutdown().await.unwrap();
    assert!(r2.clean_exit, "clean shutdown of rebuilt backend: {r2:?}");
}

mod log_capture {
    use std::fmt;
    use std::sync::{OnceLock, PoisonError};
    use tracing::field::{Field, Visit};
    use tracing::level_filters::LevelFilter;
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Level, Metadata, Subscriber};

    use super::*;

    struct CaptureSubscriber {
        lines: Arc<Mutex<Vec<String>>>,
    }

    struct FieldVisitor(Vec<String>);

    impl Visit for FieldVisitor {
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.push(format!("{}={value}", field.name()));
        }

        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            self.0.push(format!("{}={value:?}", field.name()));
        }
    }

    impl Subscriber for CaptureSubscriber {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            *metadata.level() <= Level::WARN
        }

        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            if *event.metadata().level() > Level::WARN {
                return;
            }
            let mut visitor = FieldVisitor(Vec::new());
            event.record(&mut visitor);
            self.lines
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(visitor.0.join(" "));
        }

        fn enter(&self, _span: &Id) {}

        fn exit(&self, _span: &Id) {}

        fn max_level_hint(&self) -> Option<LevelFilter> {
            Some(LevelFilter::WARN)
        }
    }

    fn captured_lines() -> &'static Arc<Mutex<Vec<String>>> {
        static CELL: OnceLock<Arc<Mutex<Vec<String>>>> = OnceLock::new();
        CELL.get_or_init(|| {
            let lines = Arc::new(Mutex::new(Vec::new()));
            tracing::subscriber::set_global_default(CaptureSubscriber {
                lines: Arc::clone(&lines),
            })
            .expect("install global tracing capture for app-service tests");
            lines
        })
    }

    fn assert_redacted_marker_lines(marker: &str, forbidden: &[&str]) -> Vec<String> {
        let lines: Vec<String> = captured_lines()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|line| line.contains(marker))
            .cloned()
            .collect();
        assert!(
            !lines.is_empty(),
            "expected production warning containing {marker} to be captured"
        );
        for line in &lines {
            for item in forbidden {
                assert!(!line.contains(item), "log leaked {item}: {line}");
            }
        }
        lines
    }

    struct FailingStatusClient {
        detail: String,
    }

    impl ServiceClient for FailingStatusClient {
        fn status(&self) -> ServiceFut<'_, service_ipc::ServiceStatus> {
            Box::pin(async move {
                Err(ApiError::new(ApiErrorKind::Transport {
                    detail: self.detail.clone(),
                }))
            })
        }

        fn operation_status(
            &self,
            _operation_id: Uuid,
        ) -> ServiceFut<'_, service_ipc::OperationStatusReport> {
            Box::pin(async move { Err(ApiError::new(ApiErrorKind::Timeout)) })
        }

        fn start_core(
            &self,
            _cmd: service_ipc::StartCoreCommand,
        ) -> ServiceFut<'_, service_ipc::StartCoreResult> {
            Box::pin(async move { Err(ApiError::new(ApiErrorKind::Timeout)) })
        }

        fn apply_config(
            &self,
            _cmd: service_ipc::ApplyConfigCommand,
        ) -> ServiceFut<'_, service_ipc::ApplyConfigResult> {
            Box::pin(async move { Err(ApiError::new(ApiErrorKind::Timeout)) })
        }

        fn stop_core(&self) -> ServiceUnitFut<'_> {
            Box::pin(async move { Ok(()) })
        }

        fn restart_core(&self) -> ServiceUnitFut<'_> {
            Box::pin(async move { Ok(()) })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn supervisor_store_and_service_errors_do_not_leak_secret_or_credentialed_url() {
        const MARKER_SUPERVISOR: &str = "markerSupervisorLogAlpha";
        const MARKER_API: &str = "markerServiceApiLogBeta";
        let secret = "0123456789abcdef".repeat(4);
        let url_pw = "UrlPasswordSecret987";
        let query_secret = "QueryTokenSecret654";
        let credentialed_url = format!(
            "http://proxyuser:{url_pw}@proxy.example.test:8080/sub/path?token={query_secret}"
        );
        captured_lines();

        let runtime = rt();
        let env = make_env(original_proxy_snapshot(), true);
        let store = SettingsStore::from_paths(env.paths.clone());
        let mut settings = store.load().unwrap();
        settings.controller_secret = secret.clone();
        store.save(&settings).unwrap();
        env.core.shared.lock().unwrap().stop_error_detail = Some(format!(
            "{MARKER_SUPERVISOR} controller={secret} proxy={credentialed_url} password={secret}"
        ));
        let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
        let report = handle.shutdown().await.unwrap();
        assert!(!report.clean_exit);
        assert!(
            report.errors.iter().all(|e| !e.message.contains(&secret)
                && !e.message.contains(url_pw)
                && !e.message.contains(query_secret)),
            "report errors must also be redacted: {report:?}"
        );
        assert_redacted_marker_lines(
            MARKER_SUPERVISOR,
            &[&secret, url_pw, query_secret, "proxyuser:"],
        );
        env.core.shared.lock().unwrap().stop_error_detail = None;
        let clean = handle.shutdown().await.unwrap();
        assert!(clean.clean_exit);

        let detail =
            format!("{MARKER_API} proxy={credentialed_url} password={secret} token={query_secret}");
        let service_backend = crate::backend::ServiceCoreBackend::new(
            Arc::new(FailingStatusClient { detail }),
            service_ipc::ServiceStatus::default(),
            "mixed".to_string(),
            false,
        );
        let make_input = || CandidateInput {
            source_yaml: Some(proxies_yaml("LogNode")),
            merge_yaml: None,
            settings: AppSettings::default().core_settings_snapshot(),
            profile_id: None,
            source_revision: None,
            settings_revision: 1,
            op_seq: 1,
        };
        let _start_res = service_backend.start(make_input()).await;
        let _apply_res = service_backend.apply(make_input()).await;
        assert_redacted_marker_lines(MARKER_API, &[&secret, url_pw, query_secret, "proxyuser:"]);

        let store_err = core_manager::StoreError::Io {
            operation: "open",
            path: std::path::PathBuf::from(credentialed_url),
            source: std::io::Error::other(format!("io failed password={secret}")),
        };
        let converted = AppError::from_store(&store_err, &secret);
        assert!(!converted.message.contains(&secret));
        assert!(!converted.message.contains(url_pw));
        assert!(!converted.message.contains(query_secret));
        assert!(!format!("{converted:?}").contains(&secret));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn background_delay_keeps_actor_responsive_and_force_shutdown_preempts() {
    let env = make_env(original_proxy_snapshot(), true);
    let gen1 = Uuid::new_v4();
    env.core.set_running_gen(gen1);
    let gate = MockOpGate::new();
    env.core.shared.lock().unwrap().op_gate = Some(gate.clone());
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let h_delay = handle.clone();
    let delay_task =
        tokio::spawn(async move { h_delay.test_group_delay("Proxy", None, Some(3000)).await });
    gate.wait_started().await;

    let h_node = handle.clone();
    let queued_probe =
        tokio::spawn(async move { h_node.test_node_delay("NodeB", None, Some(3000)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let settings = tokio::time::timeout(
        Duration::from_secs(2),
        handle.update_settings(SettingsPatch {
            close_to_tray: Some(false),
            test_timeout_ms: Some(2345),
            ..SettingsPatch::default()
        }),
    )
    .await
    .expect("update_settings must not block behind an in-flight delay probe")
    .expect("update_settings succeeds while delay probe is in flight");
    assert!(!settings.close_to_tray);
    assert_eq!(settings.test_timeout_ms, 2345);

    let report = tokio::time::timeout(Duration::from_secs(3), handle.force_shutdown())
        .await
        .expect("ForceShutdown preempts background delay probes immediately")
        .expect("force shutdown report");
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);
    assert!(report.clean_exit || !report.errors.is_empty());

    let delay_err = tokio::time::timeout(Duration::from_secs(2), delay_task)
        .await
        .expect("in-flight delay task resolved")
        .unwrap()
        .expect_err("cancelled in-flight delay returns error");
    assert_eq!(delay_err.kind, AppErrorKind::ShuttingDown);
    let queued_err = tokio::time::timeout(Duration::from_secs(2), queued_probe)
        .await
        .expect("queued delay task resolved")
        .unwrap()
        .expect_err("queued delay returns error on force shutdown");
    assert_eq!(queued_err.kind, AppErrorKind::ShuttingDown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_subscription_download_cancels_promptly_on_force_shutdown_and_redacts_url() {
    let env = make_env(original_proxy_snapshot(), true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (req_tx, req_rx) = tokio::sync::oneshot::channel::<()>();
    let accept_task = tokio::spawn(async move {
        let mut req_tx = Some(req_tx);
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let tx_once = req_tx.take();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                    .await
                    .unwrap_or(0);
                if n > 0
                    && let Some(tx) = tx_once
                {
                    let _ = tx.send(());
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let secret_query = "token=superSecretQueryValue";
    let url = format!("http://{addr}/subscribe?{secret_query}");
    let h_sub = handle.clone();
    let sub_task = tokio::spawn(async move { h_sub.add_subscription(&url, None, false).await });
    tokio::time::timeout(Duration::from_secs(3), req_rx)
        .await
        .expect("server received HTTP request before shutdown")
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), handle.force_shutdown())
        .await
        .expect("ForceShutdown preempts manual subscription download")
        .unwrap();

    let sub_err = tokio::time::timeout(Duration::from_secs(2), sub_task)
        .await
        .expect("download completion delivered")
        .unwrap()
        .expect_err("stalled download must not succeed after force shutdown");
    assert_eq!(sub_err.kind, AppErrorKind::ShuttingDown);
    assert!(!sub_err.message.contains("superSecretQueryValue"));
    assert!(!sub_err.message.contains("token="));
    accept_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typed_settings_commands_return_their_own_snapshot_without_shared_slot_race() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let mut joins = Vec::new();
    for i in 0..16u32 {
        let h = handle.clone();
        let expected_timeout = 1500 + i;
        joins.push(tokio::spawn(async move {
            let settings = h
                .update_settings(SettingsPatch {
                    test_timeout_ms: Some(expected_timeout),
                    ..SettingsPatch::default()
                })
                .await
                .expect("concurrent update_settings succeeds");
            (expected_timeout, settings.test_timeout_ms)
        }));
    }
    for join in joins {
        let (expected, actual) = join.await.unwrap();
        assert_eq!(
            actual, expected,
            "typed update_settings must return the snapshot produced by its own command, not a later concurrent write"
        );
    }

    let err = handle
        .update_settings(SettingsPatch {
            test_timeout_ms: Some(10),
            ..SettingsPatch::default()
        })
        .await
        .expect_err("invalid timeout must fail");
    assert_eq!(err.kind, AppErrorKind::SettingsInvalid);

    handle.stop_core().await.unwrap();
    let core_file = env.paths.root().join("custom-mihomo.exe");
    std::fs::write(&core_file, b"MZ-test").unwrap();
    let path_settings = handle
        .set_custom_core_path(Some(core_file.clone()))
        .await
        .expect("set_custom_core_path succeeds while core stopped or running check");
    assert_eq!(
        path_settings.custom_core_path.as_deref(),
        Some(core_file.as_path())
    );

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_shutdown_and_mutations_blocked_when_ui_state_unreadable_or_corrupt() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let state_path = env.paths.root().join("ui-state.json");
    let bak_path = core_manager::atomic_write::backup_path(&state_path);
    std::fs::write(&state_path, b"{ corrupt ui state without closing brace").unwrap();
    std::fs::write(&bak_path, b"also corrupt backup bytes").unwrap();

    let shutdown_res = tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown attempt finishes promptly without clean exit");
    match shutdown_res {
        Err(err) => assert_eq!(
            err.kind,
            AppErrorKind::StorageFailed,
            "propagated storage error"
        ),
        Ok(report) => {
            assert!(
                !report.clean_exit,
                "ordinary shutdown must fail closed when ui-state cannot be read: {report:?}"
            );
            assert!(
                !report.errors.is_empty(),
                "reload/write errors reported: {report:?}"
            );
        }
    }
    assert_eq!(
        handle.snapshot().phase,
        ActorPhase::Ready,
        "actor must remain alive in Ready after blocked ordinary shutdown"
    );
    assert_eq!(
        std::fs::read(&state_path).unwrap(),
        b"{ corrupt ui state without closing brace",
        "corrupt ui-state file must be preserved, not overwritten with stale cache"
    );

    let add_err = handle
        .add_subscription("http://127.0.0.1:9/should-not-download", None, false)
        .await
        .expect_err("mutations blocked under fail-closed corrupt ui-state");
    assert!(
        matches!(
            add_err.kind,
            AppErrorKind::StorageFailed | AppErrorKind::HostSwitchInProgress
        ),
        "unexpected error kind for blocked mutation: {add_err:?}"
    );

    std::fs::write(
        &state_path,
        serde_json::json!({"version": 1, "last_exit_clean": false})
            .to_string()
            .into_bytes(),
    )
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), handle.force_shutdown()).await;
}
