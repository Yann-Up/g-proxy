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
    switch_delay_ms: u64,
    delay_test_delay_ms: u64,
    delay_test_error: Option<SupervisorError>,
    group_delay_fail: bool,
    fail_proxies: Option<String>,
    bump_actual_mixed_by: u16,
    stop_calls: usize,
    shutdown_calls: usize,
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
                switch_delay_ms: 0,
                delay_test_delay_ms: 0,
                delay_test_error: None,
                group_delay_fail: false,
                fail_proxies: None,
                bump_actual_mixed_by: 0,
                stop_calls: 0,
                shutdown_calls: 0,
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
            let _guard = self.enter();
            let mut g = self.shared.lock().unwrap();
            g.stop_calls += 1;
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
            g.status.state = CoreState::Stopped;
            g.status.desired_running = false;
            g.status.pid = None;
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
            let (delay_ms, start_gen_str) = {
                let mut g = self.shared.lock().unwrap();
                g.switch_calls.push((group.to_string(), node.to_string()));
                (g.switch_delay_ms, MockCore::gen_string(&g))
            };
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
    AppActorOptions {
        paths: Some(env.paths.clone()),
        command_capacity: 64,
        event_capacity: 64,
        ..AppActorOptions::default()
    }
    .with_sysproxy_backend(env.proxy.clone())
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
    tokio::time::sleep(Duration::from_millis(20)).await;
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
    env.core.shared.lock().unwrap().switch_delay_ms = 200;

    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let initial = handle.snapshot();
    assert_eq!(
        initial.proxies.core_generation.as_deref(),
        Some(gen1.to_string().as_str())
    );

    let core_for_switch = env.core.clone();
    let flip = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        core_for_switch.set_running_gen(gen2);
    });
    let selection = handle.select_node("Proxy", "NodeB").await;
    flip.await.unwrap();
    assert!(selection.is_ok());

    env.core.shared.lock().unwrap().proxies = sample_proxies("NodeA");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let snap_after = handle.snapshot();
    assert_eq!(
        snap_after
            .proxies
            .find_group("Proxy")
            .and_then(|g| g.selected.as_deref()),
        Some("NodeA")
    );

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
    tokio::time::sleep(Duration::from_millis(100)).await;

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
    tokio::time::sleep(Duration::from_millis(80)).await;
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
        .await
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
