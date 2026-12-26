use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_api::{ApiError, ApiErrorKind, ConnectionsResponse, ProxiesResponse, RulesResponse};
use core_manager::settings::{CoreSettingsSnapshot, SettingsStore};
use core_manager::subscription::ParseLimits;
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreState, CoreStatus, DelayOutcome, SelectionOutcome,
};
use core_manager::transaction::{CommittedMetadata as LocalCommitted, RuntimeStore};
use core_manager::{AppPaths, SupervisorError};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};
use serde_json::{Value, json};
use service_ipc::{
    ApplyConfigCommand, ApplyConfigResult, CommittedMetadata, OperationState,
    OperationStatusReport, ServiceCoreState, ServiceError, ServiceErrorCode, ServiceResult,
    ServiceStatus, StartCoreCommand, StartCoreResult,
};
use subscription::normalize::parse_subscription;
use subscription::profile::{ProfileKind, ProfileStore};
use uuid::Uuid;

use crate::backend::{BoxFut, CoreBackend, ServiceClient, ServiceFut, ServiceUnitFut};
use crate::host_switch::tun_enabled_setting;
use crate::{
    AppActor, AppActorHandle, AppActorOptions, AppError, AppErrorKind, HostKind, HostSwitchPhase,
    HostSwitchRecord, SettingsPatch,
};

struct World {
    local_running: bool,
    service_running: bool,
    double_core: bool,
    proxy: ProxySnapshot,
    proxy_writes: usize,
    fail_proxy_writes_remaining: u64,
}

#[derive(Clone, Copy, Debug)]
enum StopFailureKind {
    Crashed,
    Stopping,
    Restarting,
    StalePidNotRunning,
}

struct LocalSim {
    status: CoreStatus,
    start_calls: usize,
    stop_calls: usize,
    restart_calls: usize,
    apply_calls: usize,
    fail_starts: usize,
    fail_restarts: usize,
    fail_stops: u64,
    stop_failure_state: StopFailureKind,
    proxy_fail_on_failed_start: Option<u64>,
    start_delay_ms: u64,
    last_inputs: Vec<CandidateInput>,
}

struct LocalMocks {
    world: Arc<Mutex<World>>,
    local: Arc<Mutex<LocalSim>>,
    paths: AppPaths,
    events_rx: async_channel::Receiver<CoreRuntimeEvent>,
    _events_tx: async_channel::Sender<CoreRuntimeEvent>,
    next_pid: Arc<Mutex<u32>>,
}

impl LocalMocks {
    fn factory(&self) -> crate::actor::CoreFactory {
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

struct MockLocalBackend {
    shared: LocalMocks,
}

fn service_api_err(code: ServiceErrorCode, msg: &str) -> ApiError {
    ApiError::new(ApiErrorKind::Service {
        code,
        message: msg.to_string(),
    })
}

fn local_running_status(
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

fn simulate_local_stop_failure(l: &mut LocalSim, world: &Arc<Mutex<World>>) -> SupervisorError {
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

fn write_mock_committed(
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
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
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
            {
                let mut w = self.shared.world.lock().unwrap();
                if w.service_running {
                    w.double_core = true;
                    return Err(SupervisorError::AlreadyRunning);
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
                return Err(SupervisorError::Config(
                    core_manager::ConfigError::InvalidSettings("mock local start rejected"),
                ));
            }
            let settings = input.settings.clone();
            settings.validate().map_err(|_| {
                SupervisorError::Config(core_manager::ConfigError::InvalidSettings("bad ports"))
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
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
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
struct JournalSim {
    op_seq: u64,
    state: OperationState,
    result: Option<Value>,
    error: Option<ServiceError>,
    auto_complete_polls: Option<u32>,
    start_cmd: Option<StartCoreCommand>,
}

struct ServiceSim {
    status: ServiceStatus,
    journal: HashMap<Uuid, JournalSim>,
    highest_seq: u64,
    start_count: usize,
    stop_count: usize,
    restart_count: usize,
    apply_count: usize,
    close_count: usize,
    start_commands: Vec<StartCoreCommand>,
    fail_starts: usize,
    leave_running_on_failed_start: bool,
    fail_stops: usize,
    status_failures: usize,
    unreachable: bool,
    disconnect_on_failed_start: bool,
    start_delay_ms: u64,
}

#[derive(Clone)]
struct MockServiceClient {
    sim: Arc<Mutex<ServiceSim>>,
    lifecycle: Arc<tokio::sync::Mutex<()>>,
    world: Arc<Mutex<World>>,
    next_pid: Arc<Mutex<u32>>,
}

impl MockServiceClient {
    fn seed_running(&self, cmd: &StartCoreCommand) -> StartCoreResult {
        let mut s = self.sim.lock().unwrap();
        self.mark_service_running_locked(&mut s, cmd, false)
    }

    fn mark_service_running_locked(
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

    fn report_for(s: &ServiceSim, id: Uuid) -> OperationStatusReport {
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
    fn start_delay_ms_delay(&self, _cmd: &StartCoreCommand) -> (u64,) {
        (self.sim.lock().unwrap().start_delay_ms,)
    }
}

struct InMemorySysproxy {
    world: Arc<Mutex<World>>,
}

impl ProxyBackend for InMemorySysproxy {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.world.lock().unwrap().proxy.clone())
    }

    fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> anyhow::Result<()> {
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

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

type FixtureTuple = (
    tempfile::TempDir,
    AppPaths,
    Arc<Mutex<World>>,
    LocalMocks,
    MockServiceClient,
    Arc<Mutex<ServiceSim>>,
);

fn fixture_env() -> FixtureTuple {
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("ui-home"));
    std::fs::create_dir_all(paths.root()).unwrap();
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

fn seed_profile(paths: &AppPaths) -> (String, String) {
    let store = ProfileStore::new(paths.root().to_path_buf());
    let pid = "profile-p3-main".to_string();
    store
        .ensure_profile(Some(&pid), "P3 Main", ProfileKind::Local)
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
            "P3 Main",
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

fn base_options(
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

fn distinct_ports() -> (u16, u16) {
    let a = free_port();
    let mut b = free_port();
    while b == a {
        b = free_port();
    }
    (a, b)
}

fn fake_core_path() -> PathBuf {
    std::env::current_exe().unwrap()
}

fn ui_state_json(paths: &AppPaths) -> Value {
    let bytes = std::fs::read(paths.root().join("ui-state.json")).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn set_tun_setting_file(paths: &AppPaths, key: &str, value: Value) {
    let store = SettingsStore::from_paths(paths.clone());
    let mut settings = store.load().unwrap();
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

fn local_committed_snapshot(paths: &AppPaths) -> LocalCoreSnapshotWrap {
    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    LocalCoreSnapshotWrap {
        active_generation: state
            .active_config_generation
            .expect("seeded active generation"),
    }
}

struct LocalCoreSnapshotWrap {
    active_generation: String,
}

async fn spawn_opts(opts: AppActorOptions) -> AppActorHandle {
    AppActor::spawn_with_tokio_handle(tokio::runtime::Handle::current(), opts)
        .expect("spawn AppActor")
}

#[test]
fn forward_candidate_forces_tun_template_and_ordinary_non_tun() {
    let input = CandidateInput {
        source_yaml: Some(
            r#"tun:
  stack: system
  mtu: 9000
dns:
  enable: false
  custom-field: source-value
proxies: []
rules:
  - MATCH,DIRECT
"#
            .to_string(),
        ),
        merge_yaml: Some(
            r#"dns:
  custom-field: merge-value
  nameserver:
    - 1.1.1.1
"#
            .to_string(),
        ),
        settings: CoreSettingsSnapshot {
            mixed_port: 17891,
            controller_port: 19191,
            allow_lan: false,
            mode: "global".to_string(),
            log_level: "debug".to_string(),
        },
        profile_id: Some("p1".to_string()),
        source_revision: Some("r1".to_string()),
        settings_revision: 3,
        op_seq: 9,
    };
    let service_yaml = crate::host_switch::generate_forward_semantic_candidate(
        &input,
        HostKind::Service,
        "gvisor",
    )
    .unwrap();
    let parsed =
        core_manager::merge::parse_yaml_mapping(&service_yaml, "test", &ParseLimits::default())
            .unwrap();
    assert_eq!(
        parsed
            .get("tun")
            .unwrap()
            .get("enable")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        parsed
            .get("tun")
            .unwrap()
            .get("stack")
            .and_then(|v| v.as_str()),
        Some("gvisor")
    );
    assert_eq!(
        parsed
            .get("tun")
            .unwrap()
            .get("mtu")
            .and_then(|v| v.as_u64()),
        Some(9000)
    );
    assert_eq!(
        parsed
            .get("dns")
            .unwrap()
            .get("enable")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        parsed
            .get("dns")
            .unwrap()
            .get("custom-field")
            .and_then(|v| v.as_str()),
        Some("merge-value")
    );
    assert!(
        parsed
            .get("dns")
            .unwrap()
            .get("nameserver")
            .and_then(|v| v.as_sequence())
            .is_some_and(|s| s.first().and_then(|v| v.as_str()) == Some("1.1.1.1"))
    );
    assert!(
        parsed
            .get("tun")
            .unwrap()
            .get("dns-hijack")
            .and_then(|v| v.as_sequence())
            .is_some_and(|s| !s.is_empty())
    );

    let local_yaml =
        crate::host_switch::generate_forward_semantic_candidate(&input, HostKind::Local, "gvisor")
            .unwrap();
    let local_parsed =
        core_manager::merge::parse_yaml_mapping(&local_yaml, "test", &ParseLimits::default())
            .unwrap();
    assert_eq!(
        local_parsed
            .get("tun")
            .unwrap()
            .get("enable")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        local_parsed.get("mode").and_then(|v| v.as_str()),
        Some("global")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_to_tun_and_back_persists_exact_phases_and_mutex() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (_pid, _rev) = seed_profile(&paths);
    let phases = Arc::new(Mutex::new(Vec::new()));
    let mut opts = base_options(&paths, &local, &service, &world);
    let phase_log = phases.clone();
    opts.host_switch_phase_observer = Some(Arc::new(move |phase| {
        phase_log.lock().unwrap().push(phase);
    }));
    let handle = spawn_opts(opts).await;

    let local_initial = handle.start_core().await.unwrap();
    assert_eq!(local_initial.state, crate::CoreLifecycleState::Running);
    handle.set_system_proxy(true).await.unwrap();
    assert!(handle.snapshot().settings.system_proxy_enabled);
    let requested_mixed = handle.snapshot().settings.mixed_port;
    let merge_path = paths.merge_yaml("profile-p3-main").unwrap();
    std::fs::write(
        &merge_path,
        "prepend-proxy-groups:\n  - name: FreshMergeGroup\n    type: select\n    proxies: [DIRECT]\n",
    )
    .unwrap();

    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(
        *phases.lock().unwrap(),
        vec![
            HostSwitchPhase::Prepared,
            HostSwitchPhase::OldStopped,
            HostSwitchPhase::TargetStarted,
            HostSwitchPhase::Committed,
        ]
    );
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(!snap.tun.switching);
    assert!(snap.host_switch.is_none());
    assert_eq!(
        snap.system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(!snap.settings.system_proxy_enabled);
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert_eq!(ui_state_json(&paths)["tun_enabled"], Value::Null);
    assert!(sim.lock().unwrap().status.committed.is_some());
    {
        let s = sim.lock().unwrap();
        assert_eq!(s.start_count, 1);
        let cmd = &s.start_commands[0];
        assert_eq!(cmd.profile_id.as_deref(), Some("profile-p3-main"));
        assert_eq!(cmd.source_revision, Some(_rev.clone()));
        let parsed = core_manager::merge::parse_yaml_mapping(
            &cmd.semantic_yaml,
            "test",
            &ParseLimits::default(),
        )
        .unwrap();
        assert_eq!(
            parsed
                .get("tun")
                .unwrap()
                .get("enable")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(s.start_commands[0].op_seq > 0);
        assert!(
            s.start_commands[0]
                .semantic_yaml
                .contains("FreshMergeGroup")
        );
        assert!(s.start_commands[0].semantic_yaml.contains("NodeA"));
        assert!(!s.start_commands[0].semantic_yaml.contains("MergeOnlyGroup"));
    }

    // Repeating TUN-on is idempotent: no new start_core and no port/generation churn.
    let service_gen = snap.core.core_generation.clone();
    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(sim.lock().unwrap().start_count, 1);
    assert_eq!(handle.snapshot().core.core_generation, service_gen);

    // Hard sysproxy mutex on explicit set and toggle paths.
    let proxy_writes_before = world.lock().unwrap().proxy_writes;
    let err = handle.set_system_proxy(true).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::TunSystemProxyConflict);
    let err = handle
        .execute(crate::AppCommand::SetSystemProxy { enabled: true })
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::TunSystemProxyConflict);
    let err = handle
        .execute(crate::AppCommand::ToggleSystemProxy)
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::TunSystemProxyConflict);
    assert_eq!(world.lock().unwrap().proxy_writes, proxy_writes_before);

    handle.set_tun_enabled(false).await.unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Local);
    assert!(!snap.tun.enabled && !snap.tun.active);
    assert!(snap.core.is_running());
    assert!(!snap.settings.system_proxy_enabled);
    assert!(snap.host_switch.is_none());
    assert_eq!(snap.settings.mixed_port, requested_mixed);
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Stopped);
    assert!(!sim.lock().unwrap().status.desired_running);
    assert!(!world.lock().unwrap().double_core);

    handle.set_system_proxy(true).await.unwrap();
    assert!(handle.snapshot().system_proxy.enabled);
    handle.set_system_proxy(false).await.unwrap();
    let report = handle.shutdown().await.unwrap();
    assert!(report.clean_exit);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_to_local_stop_failure_keeps_service_host_and_blocks_sysproxy() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    handle.set_tun_enabled(true).await.unwrap();
    let local_starts_before = local.local.lock().unwrap().start_calls;

    sim.lock().unwrap().fail_stops = 30;
    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::HostSwitchFailed);
    sim.lock().unwrap().fail_stops = 0;

    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(snap.host_switch.is_none());
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert!(!snap.system_proxy.enabled);
    assert!(snap.recoverable_error.is_some());
    assert_eq!(local.local.lock().unwrap().start_calls, local_starts_before);
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Running);
    assert!(sim.lock().unwrap().status.desired_running);

    let err = handle.set_system_proxy(true).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::TunSystemProxyConflict);

    handle.set_tun_enabled(false).await.unwrap();
    assert_eq!(handle.snapshot().active_host, HostKind::Local);
    assert!(handle.snapshot().recoverable_error.is_none());
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_to_local_failed_candidate_restores_previous_active_and_direct_bootstrap() {
    // Existing local active is restored.
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    seed_profile(&paths);
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    handle.start_core().await.unwrap();
    let original_active = local_committed_snapshot(&paths).active_generation;
    handle.set_tun_enabled(true).await.unwrap();

    local.local.lock().unwrap().fail_starts = 1;
    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert!(matches!(
        err.kind,
        AppErrorKind::HostSwitchFailed | AppErrorKind::CoreConfigRejected
    ));
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Local);
    assert!(snap.core.is_running());
    assert_eq!(
        local_committed_snapshot(&paths).active_generation,
        original_active
    );
    assert!(!snap.tun.enabled && !snap.tun.active);
    assert!(!snap.settings.system_proxy_enabled);
    assert!(snap.host_switch.is_none());
    assert!(snap.recoverable_error.is_some());
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;

    // No previous local active falls back to DIRECT-only bootstrap after service stopped.
    let (_tmp2, paths2, world2, local2, service2, sim2) = fixture_env();
    seed_profile(&paths2);
    let opts2 = base_options(&paths2, &local2, &service2, &world2);
    let handle2 = spawn_opts(opts2).await;
    handle2.set_tun_enabled(true).await.unwrap();
    assert!(
        RuntimeStore::from_paths(paths2.clone())
            .load_state()
            .unwrap()
            .active_config_generation
            .is_none()
    );

    local2.local.lock().unwrap().fail_starts = 1;
    let err = handle2.set_tun_enabled(false).await.unwrap_err();
    assert!(matches!(
        err.kind,
        AppErrorKind::HostSwitchFailed | AppErrorKind::CoreConfigRejected
    ));
    let snap2 = handle2.snapshot();
    assert_eq!(snap2.active_host, HostKind::Local);
    assert!(snap2.core.is_running());
    assert!(snap2.host_switch.is_none());
    assert!(!snap2.settings.system_proxy_enabled);
    let last_local_input = local2
        .local
        .lock()
        .unwrap()
        .last_inputs
        .last()
        .cloned()
        .unwrap();
    assert!(
        last_local_input.source_yaml.is_none(),
        "bootstrap must be DIRECT-only"
    );
    assert_eq!(sim2.lock().unwrap().status.state, ServiceCoreState::Stopped);
    assert!(!world2.lock().unwrap().double_core);
    let _ = handle2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_compensation_keeps_host_switch_then_retry_recovers_forward() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(350);
    let handle = spawn_opts(opts).await;
    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();

    let local_starts = local.local.lock().unwrap().start_calls;
    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 1;
        s.leave_running_on_failed_start = true;
        s.fail_stops = 100;
    }
    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert!(err.message.contains("compensation"));
    assert_eq!(
        local.local.lock().unwrap().start_calls,
        local_starts,
        "local restore must not run while service instance exit is unconfirmed"
    );
    let local_starts_after_fail = local.local.lock().unwrap().start_calls;
    let snap = handle.snapshot();
    assert!(snap.host_switch.is_some());
    assert!(snap.tun.switching && !snap.tun.enabled);
    assert!(
        snap.recoverable_error
            .as_ref()
            .is_some_and(|e| e.recoverable)
    );
    assert_ne!(
        snap.system_proxy.ownership,
        crate::SystemProxyOwnership::Applied
    );
    assert!(ui_state_json(&paths)["host_switch"].is_object());
    assert!(handle.set_system_proxy(true).await.is_err());
    assert!(handle.start_core().await.is_err());
    assert_eq!(
        local.local.lock().unwrap().start_calls,
        local_starts_after_fail
    );
    assert!(!world.lock().unwrap().double_core);

    // External service state becomes stoppable and target can start on retry.
    {
        let mut s = sim.lock().unwrap();
        s.fail_stops = 0;
        s.fail_starts = 0;
        s.leave_running_on_failed_start = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
        world.lock().unwrap().service_running = false;
    }
    handle.retry_host_switch().await.unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(snap.host_switch.is_none());
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert!(snap.recoverable_error.is_none());
    assert_eq!(sim.lock().unwrap().start_count, 2);
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

fn seed_crashed_local_active(paths: &AppPaths) -> (String, String) {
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
        settings: snap.clone(),
        profile_id: Some(pid.clone()),
        source_revision: Some(rev.clone()),
        settings_revision: 1,
        op_seq: 1,
    };
    write_mock_committed(paths, &input, settings.mixed_port, settings.controller_port);
    (pid, rev)
}

fn write_host_switch_file(paths: &AppPaths, record: &HostSwitchRecord) {
    let value = json!({
        "version": 1,
        "last_exit_clean": false,
        "next_op_seq": 50,
        "host_switch": record,
    });
    std::fs::write(
        paths.root().join("ui-state.json"),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_at_prepared_oldstopped_and_uncommitted_targetstarted_roll_back_to_local() {
    for phase in [
        HostSwitchPhase::Prepared,
        HostSwitchPhase::OldStopped,
        HostSwitchPhase::TargetStarted,
    ] {
        for prev_proxy in [false, true] {
            let (_tmp, paths, world, local, service, sim) = fixture_env();
            seed_crashed_local_active(&paths);
            // Simulate sysproxy closed after Prepared or still off; registry starts unowned.
            set_tun_setting_file(&paths, "tun_enabled", json!(false));
            let mut settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
            settings.system_proxy_enabled = prev_proxy;
            SettingsStore::from_paths(paths.clone())
                .save(&settings)
                .unwrap();

            let op_id = Uuid::new_v4();
            let record = HostSwitchRecord {
                operation_id: op_id.to_string(),
                from_host: HostKind::Local,
                to_host: HostKind::Service,
                phase,
                prev_system_proxy_enabled: prev_proxy,
            };
            write_host_switch_file(&paths, &record);

            let opts = base_options(&paths, &local, &service, &world);
            let handle = spawn_opts(opts).await;
            let report = handle.recover_startup().await.unwrap();
            assert!(!matches!(
                report.sysproxy,
                crate::SysproxyRecoveryStatus::SkippedHostSwitchUnresolved
            ));
            let snap = handle.snapshot();
            assert!(
                snap.host_switch.is_none(),
                "phase {phase:?} switch left pending"
            );
            assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
            assert_eq!(snap.active_host, HostKind::Local);
            assert!(snap.core.is_running(), "local active should be restored");
            assert!(!snap.tun.enabled && !snap.tun.active);
            assert_eq!(snap.settings.system_proxy_enabled, prev_proxy);
            assert_eq!(sim.lock().unwrap().start_count, 0);
            assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Stopped);
            assert!(!world.lock().unwrap().double_core);
            let _ = handle.shutdown().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_in_progress_target_waits_for_commit_and_committed_phase_is_idempotent() {
    // InProgress target operation completes during bounded startup wait -> complete target switch.
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_crashed_local_active(&paths);
    let op_id = Uuid::new_v4();
    let snapshot = SettingsStore::from_paths(paths.clone())
        .load()
        .unwrap()
        .core_settings_snapshot();
    let cmd = StartCoreCommand {
        operation_id: op_id,
        op_seq: 7,
        semantic_yaml: "proxies: []\nrules:\n  - MATCH,DIRECT\n".to_string(),
        profile_id: Some("profile-p3-main".to_string()),
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
            mixed_port: snapshot.mixed_port,
            controller_port: snapshot.controller_port,
            allow_lan: snapshot.allow_lan,
            mode: snapshot.mode,
            log_level: snapshot.log_level,
        },
    };
    {
        let mut s = sim.lock().unwrap();
        s.highest_seq = 7;
        s.journal.insert(
            op_id,
            JournalSim {
                op_seq: 7,
                state: OperationState::InProgress,
                result: None,
                error: None,
                auto_complete_polls: Some(2),
                start_cmd: Some(cmd),
            },
        );
    }
    let record = HostSwitchRecord {
        operation_id: op_id.to_string(),
        from_host: HostKind::Local,
        to_host: HostKind::Service,
        phase: HostSwitchPhase::TargetStarted,
        prev_system_proxy_enabled: true,
    };
    write_host_switch_file(&paths, &record);
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(snap.host_switch.is_none());
    assert!(!snap.settings.system_proxy_enabled);
    assert_eq!(
        sim.lock().unwrap().start_count,
        0,
        "reconcile must not issue a duplicate start_core"
    );
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    let _ = tokio::time::timeout(Duration::from_secs(5), handle.shutdown()).await;

    // Persisted Committed phase completes settings/transport/clear using operation_status/status.
    let (_tmp2, paths2, world2, local2, service2, sim2) = fixture_env();
    seed_crashed_local_active(&paths2);
    let cmd2_id = Uuid::new_v4();
    let snapshot2 = SettingsStore::from_paths(paths2.clone())
        .load()
        .unwrap()
        .core_settings_snapshot();
    let cmd2 = StartCoreCommand {
        operation_id: cmd2_id,
        op_seq: 12,
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: Some("profile-p3-main".to_string()),
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
            mixed_port: snapshot2.mixed_port,
            controller_port: snapshot2.controller_port,
            allow_lan: snapshot2.allow_lan,
            mode: snapshot2.mode,
            log_level: snapshot2.log_level,
        },
    };
    let result2 = service2.seed_running(&cmd2);
    {
        let mut s = sim2.lock().unwrap();
        s.highest_seq = 12;
        s.journal.insert(
            cmd2_id,
            JournalSim {
                op_seq: 12,
                state: OperationState::Committed,
                result: serde_json::to_value(ServiceResult::StartCore(result2)).ok(),
                error: None,
                auto_complete_polls: None,
                start_cmd: Some(cmd2),
            },
        );
        s.start_count = 0;
    }
    write_host_switch_file(
        &paths2,
        &HostSwitchRecord {
            operation_id: cmd2_id.to_string(),
            from_host: HostKind::Local,
            to_host: HostKind::Service,
            phase: HostSwitchPhase::Committed,
            prev_system_proxy_enabled: false,
        },
    );
    let handle2 = spawn_opts(base_options(&paths2, &local2, &service2, &world2)).await;
    assert_eq!(handle2.snapshot().active_host, HostKind::Service);
    assert!(handle2.snapshot().tun.active);
    assert!(handle2.snapshot().host_switch.is_none());
    assert_eq!(sim2.lock().unwrap().start_count, 0);
    let _ = handle2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_with_installed_service_queries_status_even_when_tun_flag_false() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let cmd = StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 3,
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
            mixed_port: settings.mixed_port,
            controller_port: settings.controller_port,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
        },
    };
    service.seed_running(&cmd);
    {
        let mut s = sim.lock().unwrap();
        s.start_count = 0;
        // Simulate a desired_running=true recovery pending state even with state not Running.
        s.status.desired_running = true;
    }
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    let snap = handle.snapshot();
    assert!(snap.service.connected && snap.service.desired_running);
    assert_eq!(snap.active_host, HostKind::Service);
    assert_eq!(local.local.lock().unwrap().start_calls, 0);

    // desired_running=true pending restore rejects sysproxy even if core state reports Stopped.
    {
        let mut s = sim.lock().unwrap();
        s.status.state = ServiceCoreState::Stopped;
        s.status.pid = None;
        s.status.core_generation = None;
        s.status.desired_running = true;
        world.lock().unwrap().service_running = false;
    }
    assert_eq!(
        handle.set_system_proxy(true).await.unwrap_err().kind,
        AppErrorKind::TunSystemProxyConflict
    );
    assert_eq!(sim.lock().unwrap().start_count, 0);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_service_during_host_switch_retains_record_and_never_spawns_local_or_sysproxy()
{
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_crashed_local_active(&paths);
    let record = HostSwitchRecord {
        operation_id: Uuid::new_v4().to_string(),
        from_host: HostKind::Local,
        to_host: HostKind::Service,
        phase: HostSwitchPhase::OldStopped,
        prev_system_proxy_enabled: true,
    };
    write_host_switch_file(&paths, &record);
    sim.lock().unwrap().unreachable = true;
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    let snap = handle.snapshot();
    assert!(snap.host_switch.is_some());
    assert!(!snap.service.install_required);
    assert!(snap.service.reconnecting);
    assert!(snap.recoverable_error.is_some());
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    assert_eq!(local.local.lock().unwrap().restart_calls, 0);

    assert!(handle.set_system_proxy(true).await.is_err());
    assert!(handle.start_core().await.is_err());
    let report = handle.recover_startup().await.unwrap();
    assert_eq!(
        report.sysproxy,
        crate::SysproxyRecoveryStatus::SkippedHostSwitchUnresolved
    );
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    assert!(!world.lock().unwrap().double_core);

    // UI reconnect after pipe recovers reconciles the retained switch.
    sim.lock().unwrap().unreachable = false;
    handle.reconnect_service().await.unwrap();
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(handle.snapshot().active_host, HostKind::Local);
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_restart_reconnect_does_not_duplicate_core_or_ports_and_ui_restart_adopts_service()
{
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    handle.set_tun_enabled(true).await.unwrap();
    let port_before = handle.snapshot().settings.mixed_port;
    let pid_before = handle.snapshot().service.pid;
    assert_eq!(sim.lock().unwrap().start_count, 1);

    // Simulate SCM/service restart: service restores its own active LKG under a new PID/core generation.
    let old_pid = pid_before.unwrap();
    {
        let mut s = sim.lock().unwrap();
        let meta = s.status.committed.clone().unwrap();
        s.status.pid = Some(old_pid + 50_000);
        s.status.core_generation = Some(Uuid::new_v4());
        s.status.actual_mixed_port = Some(meta.actual_mixed_port);
        s.status.desired_running = true;
        s.status.state = ServiceCoreState::Running;
    }
    sim.lock().unwrap().status_failures = 1;
    handle.reconnect_service().await.unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.service.connected && snap.tun.active);
    assert_ne!(snap.service.pid, pid_before);
    assert_eq!(snap.settings.mixed_port, port_before);
    assert_eq!(sim.lock().unwrap().start_count, 1);
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    assert!(!world.lock().unwrap().double_core);

    // Clean UI exit with keep_running leaves service running and records last_exit_clean=true.
    let report = handle.shutdown().await.unwrap();
    assert!(report.clean_exit);
    assert!(
        !report.core_stopped,
        "service core intentionally kept running"
    );
    assert_eq!(ui_state_json(&paths)["last_exit_clean"], json!(true));
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Running);

    // Fresh AppActor (UI restart) reconnects and adopts the running service without starting a core.
    let handle2 = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    assert_eq!(handle2.snapshot().active_host, HostKind::Service);
    assert!(handle2.snapshot().core.is_running());
    assert_eq!(sim.lock().unwrap().start_count, 1);
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    let _ = handle2.recover_startup().await;
    assert!(!handle2.snapshot().settings.system_proxy_enabled);

    // Change keep_running=false -> clean exit explicitly stops service and confirms TUN off.
    set_tun_setting_file(&paths, "service_keep_running_on_ui_exit", json!(false));
    let report2 = handle2.shutdown().await.unwrap();
    assert!(report2.clean_exit && report2.core_stopped);
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Stopped);
    assert!(!sim.lock().unwrap().status.desired_running);
    assert_eq!(ui_state_json(&paths)["last_exit_clean"], json!(true));
    assert!(!world.lock().unwrap().double_core);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_local_active_restore_enters_safe_stopped_and_clears_via_explicit_action() {
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    seed_profile(&paths);
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    handle.start_core().await.unwrap();
    handle.set_tun_enabled(true).await.unwrap();

    {
        let mut l = local.local.lock().unwrap();
        l.fail_starts = 1;
        l.fail_restarts = 1;
    }
    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert!(matches!(
        err.kind,
        AppErrorKind::HostSwitchFailed | AppErrorKind::CoreConfigRejected
    ));
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Local);
    assert_eq!(snap.core.state, crate::CoreLifecycleState::Stopped);
    assert!(!snap.tun.enabled && !snap.tun.active);
    assert!(!snap.settings.system_proxy_enabled);
    assert!(snap.host_switch.is_none());
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert!(snap.recoverable_error.is_some());
    assert!(!world.lock().unwrap().double_core);

    handle.clear_recoverable_error().await.unwrap();
    assert!(handle.snapshot().recoverable_error.is_none());
    assert!(handle.snapshot().tun.last_error.is_none());
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uninstalled_service_reports_install_requirement_and_never_starts_switch() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("ui-home"));
    std::fs::create_dir_all(paths.root()).unwrap();
    let (_tmp, _p2, world, local, service, _sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.service_installed_override = Some(false);
    opts.service_client = None;
    let handle = spawn_opts(opts).await;
    assert!(handle.snapshot().service.install_required);
    assert_eq!(
        handle.snapshot().service.install_requirement,
        crate::ServiceInstallRequirement::NotInstalled
    );
    assert_eq!(
        handle.set_tun_enabled(true).await.unwrap_err().kind,
        AppErrorKind::ServiceNotInstalled
    );
    assert!(!handle.snapshot().tun.enabled);
    assert!(handle.snapshot().host_switch.is_none());
    assert!(ui_state_json(&paths)["host_switch"].is_null());
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn next_op_seq_high_water_advances_and_never_reuses_across_restart() {
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    let first = handle
        .submit(crate::AppCommand::RefreshServiceStatus)
        .await
        .await;
    assert!(first.result.is_ok());
    let seq1 = first.op_seq;
    let next_persisted = ui_state_json(&paths)["next_op_seq"].as_u64().unwrap();
    assert!(next_persisted > seq1);
    let _ = handle.shutdown().await;

    let handle2 = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    let second = handle2
        .submit(crate::AppCommand::RefreshServiceStatus)
        .await
        .await;
    assert!(second.op_seq >= next_persisted && second.op_seq > seq1);
    let _ = handle2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_to_local_persisted_phases_reconcile_with_service_and_local_status() {
    // Prepared with healthy service still running -> keep ServiceTransport, tun_enabled=true, sysproxy off.
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    seed_crashed_local_active(&paths);
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let cmd = StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 4,
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
            mixed_port: settings.mixed_port,
            controller_port: settings.controller_port,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
        },
    };
    service.seed_running(&cmd);
    set_tun_setting_file(&paths, "tun_enabled", json!(true));
    write_host_switch_file(
        &paths,
        &HostSwitchRecord {
            operation_id: Uuid::new_v4().to_string(),
            from_host: HostKind::Service,
            to_host: HostKind::Local,
            phase: HostSwitchPhase::Prepared,
            prev_system_proxy_enabled: false,
        },
    );
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    assert_eq!(handle.snapshot().active_host, HostKind::Service);
    assert!(handle.snapshot().tun.enabled && handle.snapshot().tun.active);
    assert!(handle.snapshot().host_switch.is_none());
    assert!(!handle.snapshot().settings.system_proxy_enabled);
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    let _ = handle.shutdown().await;

    // OldStopped / TargetStarted / Committed all avoid starting both hosts and end ordinary with sysproxy off.
    for phase in [
        HostSwitchPhase::OldStopped,
        HostSwitchPhase::TargetStarted,
        HostSwitchPhase::Committed,
    ] {
        let (_tmp, paths, world, local, service, sim) = fixture_env();
        seed_crashed_local_active(&paths);
        sim.lock().unwrap().status.state = ServiceCoreState::Stopped;
        sim.lock().unwrap().status.desired_running = false;
        set_tun_setting_file(&paths, "tun_enabled", json!(true));
        write_host_switch_file(
            &paths,
            &HostSwitchRecord {
                operation_id: Uuid::new_v4().to_string(),
                from_host: HostKind::Service,
                to_host: HostKind::Local,
                phase,
                prev_system_proxy_enabled: true,
            },
        );
        let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
        let snap = handle.snapshot();
        assert_eq!(snap.active_host, HostKind::Local, "phase {phase:?}");
        assert!(snap.core.is_running(), "phase {phase:?}");
        assert!(!snap.tun.enabled && !snap.tun.active, "phase {phase:?}");
        assert!(!snap.settings.system_proxy_enabled, "phase {phase:?}");
        assert!(snap.host_switch.is_none(), "phase {phase:?}");
        assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Stopped);
        assert!(!world.lock().unwrap().double_core);
        let _ = handle.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_target_operation_recovers_to_previous_local_without_reissuing_start() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_crashed_local_active(&paths);
    let op_id = Uuid::new_v4();
    {
        let mut s = sim.lock().unwrap();
        s.highest_seq = 99;
        s.journal.insert(
            op_id,
            JournalSim {
                op_seq: 99,
                state: OperationState::Interrupted,
                result: None,
                error: Some(ServiceError::new(ServiceErrorCode::Internal, "interrupted")),
                auto_complete_polls: None,
                start_cmd: None,
            },
        );
    }
    write_host_switch_file(
        &paths,
        &HostSwitchRecord {
            operation_id: op_id.to_string(),
            from_host: HostKind::Local,
            to_host: HostKind::Service,
            phase: HostSwitchPhase::OldStopped,
            prev_system_proxy_enabled: false,
        },
    );
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    assert_eq!(handle.snapshot().active_host, HostKind::Local);
    assert!(handle.snapshot().core.is_running());
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(sim.lock().unwrap().start_count, 0);
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

fn service_start_cmd_fixture(paths: &AppPaths, op_id: Uuid, op_seq: u64) -> StartCoreCommand {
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
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poll_timer_local_stop_failure_with_live_pid_never_adopts_service_or_leaves_proxy_on() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.service_poll_interval = Duration::from_millis(30);
    opts.host_switch_timeout = Duration::from_millis(120);
    let handle = spawn_opts(opts).await;

    let local_initial = handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Applied
    );
    let local_pid = local_initial.pid.unwrap();

    // Service core starts/recovers externally while local core is live; local stop cannot kill local.
    let cmd = service_start_cmd_fixture(&paths, Uuid::new_v4(), 11);
    service.seed_running(&cmd);
    {
        let mut l = local.local.lock().unwrap();
        l.fail_stops = u64::MAX;
        l.stop_failure_state = StopFailureKind::Crashed;
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let snap = loop {
        let snap = handle.snapshot();
        let ready = snap.active_host == HostKind::Local
            && snap.core.state == crate::CoreLifecycleState::Crashed
            && snap.core.pid == Some(local_pid)
            && snap.service.state == crate::CoreLifecycleState::Running
            && snap.service.connected
            && !snap.tun.active
            && snap
                .recoverable_error
                .as_ref()
                .is_some_and(|e| e.recoverable && e.message.contains("unconfirmed"))
            && snap.system_proxy.ownership == crate::SystemProxyOwnership::Unowned
            && local.local.lock().unwrap().stop_calls > 1;
        if ready || tokio::time::Instant::now() >= deadline {
            break snap;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        snap.active_host,
        HostKind::Local,
        "must not claim service adoption"
    );
    assert_eq!(snap.core.state, crate::CoreLifecycleState::Crashed);
    assert_eq!(
        snap.core.pid,
        Some(local_pid),
        "live local PID must stay visible"
    );
    assert_eq!(snap.service.state, crate::CoreLifecycleState::Running);
    assert!(
        snap.service.connected,
        "service status may be observed without adopting"
    );
    assert!(!snap.tun.active);
    assert!(
        snap.recoverable_error
            .as_ref()
            .is_some_and(|e| e.recoverable)
    );
    assert!(
        snap.recoverable_error
            .as_ref()
            .unwrap()
            .message
            .contains("unconfirmed")
    );
    assert_eq!(
        snap.system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned,
        "owned proxy must be taken off when adoption is refused"
    );
    assert_ne!(
        world.lock().unwrap().proxy.proxy_enable,
        Some(RegistryValue::Dword(1))
    );
    assert!(local.local.lock().unwrap().stop_calls > 1);
    assert_eq!(
        sim.lock().unwrap().start_count,
        0,
        "UI must not start another service core"
    );
    assert!(handle.start_core().await.is_err());
    assert!(handle.set_system_proxy(true).await.is_err());
    assert!(!world.lock().unwrap().double_core || local.local.lock().unwrap().status.pid.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deterministic_adoption_proxy_disable_failure_keeps_unresolved_and_recovers_on_retry() {
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.service_poll_interval = Duration::from_secs(30);
    opts.host_switch_timeout = Duration::from_millis(200);
    let handle = spawn_opts(opts).await;
    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();

    world.lock().unwrap().fail_proxy_writes_remaining = u64::MAX;
    let cmd = service_start_cmd_fixture(&paths, Uuid::new_v4(), 12);
    service.seed_running(&cmd);

    let err = handle.refresh_service_status().await.unwrap_err();
    assert!(matches!(
        err.kind,
        AppErrorKind::SystemProxyFailed | AppErrorKind::SystemProxyRecoveryRequired
    ));
    let snap = handle.snapshot();
    assert_eq!(
        snap.active_host,
        HostKind::Local,
        "proxy failure forbids adoption claim"
    );
    assert!(!snap.tun.active);
    assert!(snap.recoverable_error.is_some());
    assert!(
        SettingsStore::from_paths(paths.clone())
            .load()
            .unwrap()
            .system_proxy_enabled,
        "failed proxy restore must not persist system_proxy_enabled=false"
    );
    assert_eq!(
        world.lock().unwrap().proxy.proxy_enable,
        Some(RegistryValue::Dword(1))
    );
    // Unresolved ownership blocks local start attempts too.
    assert!(handle.start_core().await.is_err());

    world.lock().unwrap().fail_proxy_writes_remaining = 0;
    handle.refresh_service_status().await.unwrap();
    let recovered = handle.snapshot();
    assert_eq!(recovered.active_host, HostKind::Service);
    assert_eq!(
        recovered.system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(!recovered.settings.system_proxy_enabled);
    assert!(recovered.recoverable_error.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safe_stopped_fails_closed_for_crashed_and_transitional_live_pid_states() {
    for kind in [
        StopFailureKind::Crashed,
        StopFailureKind::Stopping,
        StopFailureKind::Restarting,
    ] {
        let (_tmp, paths, world, local, service, _sim) = fixture_env();
        let mut opts = base_options(&paths, &local, &service, &world);
        opts.host_switch_timeout = Duration::from_millis(150);
        let handle = spawn_opts(opts).await;
        handle.start_core().await.unwrap();
        handle.set_tun_enabled(true).await.unwrap();
        assert!(handle.snapshot().tun.enabled);

        {
            let mut l = local.local.lock().unwrap();
            l.fail_starts = 1;
            l.fail_restarts = 1;
            l.fail_stops = u64::MAX;
            l.stop_failure_state = kind;
        }
        let err = handle.set_tun_enabled(false).await.unwrap_err();
        assert!(err.message.contains("compensation"));
        let snap = handle.snapshot();
        assert!(
            snap.host_switch.is_some(),
            "{kind:?} must retain in-memory host_switch"
        );
        assert_eq!(
            ui_state_json(&paths)["host_switch"]["phase"],
            json!("TargetStarted")
        );
        assert!(
            snap.tun.enabled,
            "{kind:?} must not persist tun_enabled=false"
        );
        assert!(snap.recoverable_error.is_some());
        assert!(
            snap.recoverable_error
                .as_ref()
                .unwrap()
                .message
                .contains("retaining host_switch"),
            "{kind:?}: {:?}",
            snap.recoverable_error
        );
        let on_disk = SettingsStore::from_paths(paths.clone()).load().unwrap();
        assert!(tun_enabled_setting(&on_disk));
        assert!(!on_disk.system_proxy_enabled);
        let live_pid = local.local.lock().unwrap().status.pid;
        assert!(live_pid.is_some());

        // Retry while the stop timeout persists must also keep the transaction.
        assert!(handle.retry_host_switch().await.is_err());
        assert!(handle.snapshot().host_switch.is_some());
        assert_eq!(
            ui_state_json(&paths)["host_switch"]["phase"],
            json!("TargetStarted")
        );
        assert!(tun_enabled_setting(
            &SettingsStore::from_paths(paths.clone()).load().unwrap()
        ));

        // Once the stop fault clears, retry reconciles and clears cleanly with proxy off.
        local.local.lock().unwrap().fail_stops = 0;
        handle.retry_host_switch().await.unwrap();
        assert!(handle.snapshot().host_switch.is_none());
        assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
        assert!(!handle.snapshot().tun.enabled);
        assert_eq!(
            handle.snapshot().system_proxy.ownership,
            crate::SystemProxyOwnership::Unowned
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safe_stopped_proxy_restore_failure_retains_host_switch_and_prior_flags() {
    use gpui_proxy_platform::sysproxy::SysproxyManager;

    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(400);
    let handle = spawn_opts(opts).await;
    handle.start_core().await.unwrap();
    handle.set_tun_enabled(true).await.unwrap();
    assert!(handle.snapshot().tun.enabled);

    // App-owned proxy is present in registry/store while settings flag is still false.
    let mixed = SettingsStore::from_paths(paths.clone())
        .load()
        .unwrap()
        .mixed_port;
    let target =
        ProxySnapshot::for_local_proxy(mixed, core_manager::settings::DEFAULT_SYSTEM_PROXY_BYPASS)
            .unwrap();
    SysproxyManager::under_home(paths.root())
        .apply(
            &mut InMemorySysproxy {
                world: world.clone(),
            },
            target,
        )
        .unwrap();
    assert_eq!(
        world.lock().unwrap().proxy.proxy_enable,
        Some(RegistryValue::Dword(1))
    );

    {
        let mut l = local.local.lock().unwrap();
        l.fail_starts = 1;
        l.fail_restarts = 1;
        l.proxy_fail_on_failed_start = Some(u64::MAX);
    }
    assert!(handle.set_tun_enabled(false).await.is_err());
    let snap = handle.snapshot();
    assert!(snap.host_switch.is_some());
    assert_eq!(
        ui_state_json(&paths)["host_switch"]["phase"],
        json!("TargetStarted")
    );
    assert!(snap.tun.enabled);
    assert!(snap.recoverable_error.is_some());
    assert_eq!(
        snap.recoverable_error.as_ref().unwrap().kind,
        AppErrorKind::SystemProxyFailed
    );
    let on_disk = SettingsStore::from_paths(paths.clone()).load().unwrap();
    assert!(
        tun_enabled_setting(&on_disk),
        "tun_enabled must not be rewritten"
    );
    assert!(
        !on_disk.system_proxy_enabled,
        "prior system_proxy flag kept"
    );
    let ui = ui_state_json(&paths);
    assert!(
        ui["sysproxy_applied"].is_object() || ui["sysproxy_write_in_progress"].is_object(),
        "proxy recovery state must remain durable for retry: {ui}"
    );

    // Clearing the registry fault allows retry/reconciliation to finish safely.
    world.lock().unwrap().fail_proxy_writes_remaining = 0;
    handle.retry_host_switch().await.unwrap();
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(!handle.snapshot().settings.system_proxy_enabled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn internal_sysproxy_sync_live_checks_running_service_despite_stopped_cache() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();
    assert_eq!(
        handle.snapshot().service.state,
        crate::CoreLifecycleState::Stopped
    );

    let cmd = service_start_cmd_fixture(&paths, Uuid::new_v4(), 21);
    service.seed_running(&cmd);
    assert_eq!(
        handle.snapshot().service.state,
        crate::CoreLifecycleState::Stopped,
        "cache is intentionally stale before internal sync"
    );

    handle
        .update_settings(SettingsPatch {
            system_proxy_bypass: Some("localhost".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();

    let snap = handle.snapshot();
    assert_eq!(
        snap.system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert_ne!(
        world.lock().unwrap().proxy.proxy_enable,
        Some(RegistryValue::Dword(1))
    );
    assert!(world.lock().unwrap().proxy.proxy_server.is_none());
    assert!(
        !SettingsStore::from_paths(paths.clone())
            .load()
            .unwrap()
            .system_proxy_enabled
    );
    assert!(snap.recoverable_error.is_some());
    assert_eq!(
        snap.recoverable_error.as_ref().unwrap().kind,
        AppErrorKind::TunSystemProxyConflict
    );
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Running);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn internal_sysproxy_sync_live_checks_desired_running_and_allows_stopped_service() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();

    // Live service has desired_running=true pending recovery while cached status is Stopped.
    {
        let mut s = sim.lock().unwrap();
        s.status.state = ServiceCoreState::Stopped;
        s.status.pid = None;
        s.status.desired_running = true;
    }
    handle.set_mode(crate::ProxyMode::Global).await.unwrap();
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(world.lock().unwrap().proxy.proxy_server.is_none());
    assert!(
        !SettingsStore::from_paths(paths.clone())
            .load()
            .unwrap()
            .system_proxy_enabled
    );
    assert_eq!(
        handle.snapshot().recoverable_error.as_ref().map(|e| e.kind),
        Some(AppErrorKind::TunSystemProxyConflict)
    );

    // Positive control: live service confirmed Stopped/desired=false allows ordinary sync again.
    {
        let mut s = sim.lock().unwrap();
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
    }
    handle.set_system_proxy(true).await.unwrap();
    handle
        .update_settings(SettingsPatch {
            system_proxy_bypass: Some("127.0.0.1".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Applied
    );
    assert!(handle.snapshot().settings.system_proxy_enabled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bootstrap_compensation_proxy_failure_does_not_persist_false_mode_flags() {
    use gpui_proxy_platform::sysproxy::SysproxyManager;

    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_secs(1);
    let handle = spawn_opts(opts).await;
    // Switch to TUN without any prior local committed active so fallback uses DIRECT bootstrap.
    handle.set_tun_enabled(true).await.unwrap();

    let mixed = SettingsStore::from_paths(paths.clone())
        .load()
        .unwrap()
        .mixed_port;
    let target =
        ProxySnapshot::for_local_proxy(mixed, core_manager::settings::DEFAULT_SYSTEM_PROXY_BYPASS)
            .unwrap();
    SysproxyManager::under_home(paths.root())
        .apply(
            &mut InMemorySysproxy {
                world: world.clone(),
            },
            target,
        )
        .unwrap();

    local.local.lock().unwrap().fail_starts = 1;
    local.local.lock().unwrap().proxy_fail_on_failed_start = Some(u64::MAX);
    assert!(handle.set_tun_enabled(false).await.is_err());

    assert!(handle.snapshot().host_switch.is_some());
    assert!(ui_state_json(&paths)["host_switch"].is_object());
    let disk = SettingsStore::from_paths(paths.clone()).load().unwrap();
    assert!(tun_enabled_setting(&disk));
    assert!(handle.snapshot().tun.enabled);
    assert_eq!(
        handle.snapshot().recoverable_error.as_ref().map(|e| e.kind),
        Some(AppErrorKind::SystemProxyFailed)
    );

    world.lock().unwrap().fail_proxy_writes_remaining = 0;
    handle.retry_host_switch().await.unwrap();
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(!handle.snapshot().tun.enabled);
}

fn attach_host_switch_preserving_ui_state(paths: &AppPaths, record: &HostSwitchRecord) {
    let path = paths.root().join("ui-state.json");
    let mut map: serde_json::Map<String, Value> =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    map.insert(
        "host_switch".to_string(),
        serde_json::to_value(record).unwrap(),
    );
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&Value::Object(map)).unwrap(),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unresolved_switch_shutdown_live_pid_and_notrunning_stale_pid_retain_flags_and_switch_until_retry()
 {
    for kind in [
        StopFailureKind::Crashed,
        StopFailureKind::StalePidNotRunning,
    ] {
        let (_tmp, paths, world, local, service, _sim) = fixture_env();
        let mut opts = base_options(&paths, &local, &service, &world);
        opts.host_switch_timeout = Duration::from_millis(150);
        opts.service_poll_interval = Duration::from_secs(30);
        let handle = spawn_opts(opts).await;

        let local_initial = handle.start_core().await.unwrap();
        let local_pid = local_initial.pid.unwrap();
        handle.set_system_proxy(true).await.unwrap();
        set_tun_setting_file(&paths, "tun_enabled", json!(true));

        {
            let mut l = local.local.lock().unwrap();
            l.fail_stops = u64::MAX;
            l.stop_failure_state = kind;
        }
        let record = HostSwitchRecord {
            operation_id: Uuid::new_v4().to_string(),
            from_host: HostKind::Local,
            to_host: HostKind::Service,
            phase: HostSwitchPhase::Prepared,
            prev_system_proxy_enabled: true,
        };
        attach_host_switch_preserving_ui_state(&paths, &record);

        let report1 = handle.shutdown().await.unwrap();
        assert!(!report1.clean_exit, "{kind:?}: {report1:?}");
        assert!(!report1.core_stopped, "{kind:?}: {report1:?}");
        assert!(!report1.sysproxy_restored, "{kind:?}: {report1:?}");
        assert!(!report1.errors.is_empty());

        let disk = SettingsStore::from_paths(paths.clone()).load().unwrap();
        assert!(
            disk.system_proxy_enabled,
            "{kind:?}: must not persist system_proxy_enabled=false before confirmed local exit"
        );
        assert!(
            tun_enabled_setting(&disk),
            "{kind:?}: must not persist tun_enabled=false"
        );
        let ui1 = ui_state_json(&paths);
        assert!(
            ui1["host_switch"].is_object(),
            "{kind:?}: host_switch retained"
        );
        assert_eq!(ui1["last_exit_clean"], json!(false));

        let snap1 = handle.snapshot();
        assert!(snap1.host_switch.is_some());
        assert!(snap1.tun.enabled);
        assert!(snap1.settings.system_proxy_enabled);
        assert_eq!(snap1.core.pid, Some(local_pid));
        assert!(snap1.recoverable_error.is_some());
        assert!(local.local.lock().unwrap().status.pid.is_some());
        assert_eq!(
            world.lock().unwrap().proxy.proxy_enable,
            Some(RegistryValue::Dword(1))
        );

        // A second shutdown attempt while the fault persists remains non-clean and idempotent.
        let report_again = handle.shutdown().await.unwrap();
        assert!(!report_again.clean_exit && !report_again.core_stopped);
        assert!(tun_enabled_setting(
            &SettingsStore::from_paths(paths.clone()).load().unwrap()
        ));
        assert!(ui_state_json(&paths)["host_switch"].is_object());

        // Fault clears -> retry confirms exit, coordinates service/proxy, writes false flags and clears.
        local.local.lock().unwrap().fail_stops = 0;
        let report2 = handle.shutdown().await.unwrap();
        assert!(report2.clean_exit, "{kind:?}: {report2:?}");
        assert!(report2.core_stopped && report2.sysproxy_restored && report2.errors.is_empty());
        assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
        assert_eq!(ui_state_json(&paths)["last_exit_clean"], json!(true));
        let disk2 = SettingsStore::from_paths(paths.clone()).load().unwrap();
        assert!(!disk2.system_proxy_enabled && !tun_enabled_setting(&disk2));
        assert_eq!(world.lock().unwrap().proxy.proxy_enable, None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_unreachable_when_enabling_tun_clears_host_switch_and_stays_commandable() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(250);
    opts.service_status_timeout = Duration::from_millis(100);
    let handle = spawn_opts(opts).await;

    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();
    sim.lock().unwrap().unreachable = true;

    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert_ne!(err.kind, AppErrorKind::HostSwitchInProgress);
    let snap = handle.snapshot();
    assert!(
        snap.host_switch.is_none(),
        "unreachable service compensation must clear in-memory host_switch"
    );
    assert!(!snap.tun.switching);
    assert_eq!(
        ui_state_json(&paths)["host_switch"],
        Value::Null,
        "unreachable service compensation must clear persisted host_switch"
    );
    assert!(snap.recoverable_error.is_some());
    assert!(
        local.local.lock().unwrap().status.pid.is_some(),
        "local core was never stopped and should remain running"
    );
    assert!(!world.lock().unwrap().double_core);

    let err_again = handle.set_tun_enabled(true).await.unwrap_err();
    assert_ne!(
        err_again.kind,
        AppErrorKind::HostSwitchInProgress,
        "actor must remain commandable after compensation"
    );
    assert!(
        handle.stop_core().await.is_ok(),
        "non-host-switch commands must pass mutex guard"
    );

    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
    }
    handle.reconnect_service().await.unwrap();
    handle.set_tun_enabled(true).await.unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(snap.host_switch.is_none());
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_and_local_target_start_failures_propagate_real_errors() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;

    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 1;
        s.leave_running_on_failed_start = false;
        s.start_delay_ms = 50;
    }
    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert!(
        err.message.contains("injected service start failure"),
        "must propagate real service start_core error, got: {}",
        err.message
    );
    assert!(
        !err.message.contains("without a confirmed running process"),
        "must not mask real error with stale status snapshot error: {}",
        err.message
    );
    assert!(handle.snapshot().host_switch.is_none());

    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 0;
        s.start_delay_ms = 0;
    }
    handle.set_tun_enabled(true).await.unwrap();
    local.local.lock().unwrap().fail_starts = 1;
    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert_eq!(
        err.kind,
        AppErrorKind::CoreConfigRejected,
        "real local start SupervisorError::Config must propagate, got {err:?}"
    );
    assert!(
        !err.message.contains("without a confirmed process"),
        "must not mask local start error with stale pid check: {}",
        err.message
    );
    assert!(handle.snapshot().host_switch.is_none());
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_startup_does_not_build_local_replaying_supervisor_before_host_known() {
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let (_pid, _rev) = seed_profile(&paths);

    let stale_local_snap = CoreSettingsSnapshot {
        mixed_port: 14567,
        controller_port: 14568,
        allow_lan: false,
        mode: "global".to_string(),
        log_level: "info".to_string(),
    };
    let stale_input = CandidateInput {
        source_yaml: None,
        merge_yaml: None,
        settings: stale_local_snap.clone(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        op_seq: 1,
    };
    write_mock_committed(
        &paths,
        &stale_input,
        stale_local_snap.mixed_port,
        stale_local_snap.controller_port,
    );

    let service_snap = service_ipc::CoreSettingsSnapshot {
        mixed_port: 14591,
        controller_port: 14592,
        allow_lan: false,
        mode: "rule".to_string(),
        log_level: "info".to_string(),
    };
    let mut service_cmd = service_start_cmd_fixture(&paths, Uuid::new_v4(), 7);
    service_cmd.core_settings_snapshot = service_snap;
    service.seed_running(&service_cmd);

    let seen_policies = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = seen_policies.clone();
    let inner_factory = local.factory();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.core_factory = Some(Arc::new(move |p, s, sup_opts| {
        seen_clone.lock().unwrap().push((
            sup_opts.metadata_host,
            sup_opts.reconcile_local_metadata_on_init,
            sup_opts.core_path.clone(),
        ));
        inner_factory(p, s, sup_opts)
    }));

    let handle = spawn_opts(opts).await;
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.active);
    {
        let policies = seen_policies.lock().unwrap();
        assert!(
            policies.is_empty() || policies.iter().all(|(_, on_init, _)| !*on_init),
            "no Local metadata-replaying local supervisor may be built before Service host confirmed: {policies:?}"
        );
    }
    let disk_settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    assert_ne!(
        disk_settings.mixed_port, stale_local_snap.mixed_port,
        "Service startup must not overwrite settings.json with stale Local committed metadata"
    );
    assert_eq!(snap.profiles.profiles.len(), 1);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_core_backend_forwards_input_op_seq_and_fresh_generation() {
    let (_tmp, paths, _world, _local, service, sim) = fixture_env();
    let (pid, rev) = seed_profile(&paths);
    let source_yaml = ProfileStore::new(paths.root().to_path_buf())
        .read_source_revision(&pid, &rev)
        .unwrap();
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let input = CandidateInput {
        source_yaml: Some(source_yaml),
        merge_yaml: None,
        settings: settings.core_settings_snapshot(),
        profile_id: Some(pid),
        source_revision: Some(rev),
        settings_revision: 1,
        op_seq: 50_001,
    };

    {
        let mut s = sim.lock().unwrap();
        s.highest_seq = 50_000;
    }
    let initial = sim.lock().unwrap().status.clone();
    let backend = crate::backend::ServiceCoreBackend::new(
        Arc::new(service.clone()),
        initial,
        "mixed".to_string(),
        true,
    );

    let started = CoreBackend::start(&backend, input.clone()).await;
    assert!(
        started.is_ok(),
        "start must succeed with forwarded op_seq above watermark: {started:?}"
    );
    assert_eq!(
        sim.lock().unwrap().start_commands.last().unwrap().op_seq,
        50_001,
        "ServiceCoreBackend must forward input.op_seq into start_core"
    );

    let applied = CoreBackend::apply(&backend, input.clone()).await;
    assert!(
        applied.is_ok(),
        "apply must use fresh core_generation and forwarded op_seq: {applied:?}"
    );
    {
        let s = sim.lock().unwrap();
        assert_eq!(s.apply_count, 1);
        assert_eq!(s.status.committed.as_ref().unwrap().op_seq, 50_001);
    }

    {
        let mut s = sim.lock().unwrap();
        s.status.core_generation = None;
        s.status.state = ServiceCoreState::Stopped;
        s.status.pid = None;
    }
    let err = CoreBackend::apply(&backend, input).await.unwrap_err();
    assert!(
        matches!(err, SupervisorError::NotRunning),
        "missing service generation must return NotRunning, never Uuid::nil: {err:?}"
    );
    assert_eq!(sim.lock().unwrap().apply_count, 1);
}

struct StubServiceClient {
    status: ServiceStatus,
    start_err: Option<ApiError>,
    apply_err: Option<ApiError>,
    apply_calls: Arc<Mutex<usize>>,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_core_backend_maps_semantic_failures_and_missing_gen_without_nil_or_random() {
    let (_tmp, paths, _world, _local, _service, _sim) = fixture_env();
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let base_input = CandidateInput {
        source_yaml: Some("proxies: []\nrules:\n  - MATCH,DIRECT\n".to_string()),
        merge_yaml: None,
        settings: settings.core_settings_snapshot(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        op_seq: 77,
    };

    let rejecting_client = Arc::new(StubServiceClient {
        status: ServiceStatus {
            state: ServiceCoreState::Stopped,
            ..ServiceStatus::default()
        },
        start_err: Some(service_api_err(
            ServiceErrorCode::InvalidRequest,
            "semantic yaml rejected by service",
        )),
        apply_err: Some(service_api_err(
            ServiceErrorCode::InvalidRequest,
            "apply semantic yaml rejected",
        )),
        apply_calls: Arc::new(Mutex::new(0)),
    });
    let backend = crate::backend::ServiceCoreBackend::new(
        rejecting_client.clone(),
        rejecting_client.status.clone(),
        "mixed".to_string(),
        true,
    );
    let start_err = CoreBackend::start(&backend, base_input.clone())
        .await
        .unwrap_err();
    assert_eq!(
        AppError::from_supervisor(&start_err, "").kind,
        AppErrorKind::CoreConfigRejected,
        "start InvalidRequest must map to CoreConfigRejected: {start_err:?}"
    );

    let apply_gen = Uuid::new_v4();
    let apply_client = Arc::new(StubServiceClient {
        status: ServiceStatus {
            state: ServiceCoreState::Running,
            core_generation: Some(apply_gen),
            ..ServiceStatus::default()
        },
        start_err: None,
        apply_err: Some(service_api_err(
            ServiceErrorCode::InvalidRequest,
            "apply semantic yaml rejected",
        )),
        apply_calls: Arc::new(Mutex::new(0)),
    });
    let apply_client_calls = apply_client.apply_calls.clone();
    let apply_backend = crate::backend::ServiceCoreBackend::new(
        apply_client.clone(),
        apply_client.status.clone(),
        "mixed".to_string(),
        true,
    );
    let rejected_apply = CoreBackend::apply(&apply_backend, base_input.clone())
        .await
        .unwrap_err();
    assert_eq!(*apply_client_calls.lock().unwrap(), 1);
    assert_eq!(
        AppError::from_supervisor(&rejected_apply, "").kind,
        AppErrorKind::CoreConfigRejected,
        "apply InvalidRequest must map to CoreConfigRejected: {rejected_apply:?}"
    );

    let no_gen_client = Arc::new(StubServiceClient {
        status: ServiceStatus::default(),
        start_err: None,
        apply_err: None,
        apply_calls: Arc::new(Mutex::new(0)),
    });
    let apply_calls = no_gen_client.apply_calls.clone();
    let no_gen_backend = crate::backend::ServiceCoreBackend::new(
        no_gen_client,
        ServiceStatus::default(),
        "mixed".to_string(),
        true,
    );
    let apply_err = CoreBackend::apply(&no_gen_backend, base_input.clone())
        .await
        .unwrap_err();
    assert!(matches!(apply_err, SupervisorError::NotRunning));
    assert_eq!(*apply_calls.lock().unwrap(), 0);

    let sel_err = CoreBackend::switch_node(&no_gen_backend, "Proxy", "A")
        .await
        .unwrap_err();
    assert!(matches!(sel_err, SupervisorError::NotRunning));
    let delay_err = CoreBackend::delay_test(&no_gen_backend, "A", "http://example.invalid", 1000)
        .await
        .unwrap_err();
    assert!(matches!(delay_err, SupervisorError::NotRunning));

    let invalid_yaml_input = CandidateInput {
        source_yaml: Some("proxies: [unclosed".to_string()),
        ..base_input.clone()
    };
    let sem_err = CoreBackend::start(&backend, invalid_yaml_input)
        .await
        .unwrap_err();
    assert!(
        matches!(sem_err, SupervisorError::Config(_)),
        "semantic yaml build failure must be Config error: {sem_err:?}"
    );
    assert_eq!(
        AppError::from_supervisor(&sem_err, "").kind,
        AppErrorKind::CoreConfigRejected
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervisor_core_backend_transport_errors_core_not_running_without_core() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("home"));
    std::fs::create_dir_all(paths.root()).unwrap();
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let opts = core_manager::supervisor::SupervisorOptions::new(fake_core_path(), settings);
    let backend = crate::backend::SupervisorCoreBackend::new(&paths, opts).unwrap();
    let err = backend.realtime_transport().unwrap_err();
    assert_eq!(err.kind, AppErrorKind::CoreNotRunning);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_disable_with_unconfirmed_ownership_requires_trusted_service_stop() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (pid, _rev) = seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(300);
    opts.service_status_timeout = Duration::from_millis(100);
    opts.service_poll_interval = Duration::from_secs(30);
    opts.download_options.allow_private_addresses = true;
    let handle = spawn_opts(opts).await;

    handle.start_core().await.unwrap();
    make_remote_due_profile(&paths, &pid);
    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 1;
        s.leave_running_on_failed_start = false;
        s.disconnect_on_failed_start = true;
    }
    handle.set_tun_enabled(true).await.unwrap_err();
    assert_eq!(handle.snapshot().active_host, HostKind::Local);
    assert!(
        handle.snapshot().recoverable_error.is_some(),
        "failed switch with unconfirmed ownership records recoverable_error"
    );

    // While service is still unreachable, set_tun_enabled(false) must not fake no-op success
    // or clear recoverable_error.
    let stop_before = sim.lock().unwrap().stop_count;
    let err1 = handle.set_tun_enabled(false).await.unwrap_err();
    assert_ne!(err1.kind, AppErrorKind::ShuttingDown);
    assert!(handle.snapshot().recoverable_error.is_some());
    assert!(
        sim.lock().unwrap().stop_count > stop_before,
        "unconfirmed disable must attempt trusted service stop rather than no-op fast path"
    );

    // Reachable status but running service that refuses to stop: still cannot clear error.
    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Running;
        s.status.desired_running = true;
        s.status.pid = Some(4242);
        s.status.core_generation = Some(Uuid::new_v4());
        s.fail_stops = 50;
    }
    let err2 = handle.set_tun_enabled(false).await.unwrap_err();
    assert_ne!(err2.kind, AppErrorKind::ShuttingDown);
    assert!(handle.snapshot().recoverable_error.is_some());
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Running);

    // Once service genuinely stops, disable reconciles trusted stop and only then clears error.
    {
        let mut s = sim.lock().unwrap();
        s.fail_stops = 0;
    }
    handle.set_tun_enabled(false).await.unwrap();
    assert!(handle.snapshot().recoverable_error.is_none());
    {
        let s = sim.lock().unwrap();
        assert_eq!(s.status.state, ServiceCoreState::Stopped);
        assert!(!s.status.desired_running);
        assert!(s.status.pid.is_none());
    }
    assert_eq!(local.local.lock().unwrap().status.state, CoreState::Stopped);
    let _ = handle.shutdown().await;
}

async fn assert_condition_holds_for<F: Fn() -> bool>(desc: &str, window: Duration, pred: F) {
    let deadline = tokio::time::Instant::now() + window;
    while tokio::time::Instant::now() < deadline {
        assert!(pred(), "condition violated during window: {desc}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(pred(), "condition violated at window end: {desc}");
}

fn make_remote_due_profile(paths: &AppPaths, pid: &str) {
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
    std::fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_to_service_unreachable_comp_keeps_ownership_unconfirmed_for_refresh() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (pid, _rev) = seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(250);
    opts.service_status_timeout = Duration::from_millis(100);
    opts.service_poll_interval = Duration::from_millis(40);
    opts.auto_refresh_initial_delay = Duration::from_millis(40);
    opts.auto_refresh_tick_interval = Duration::from_millis(40);
    opts.download_options.allow_private_addresses = true;
    let handle = spawn_opts(opts).await;

    handle.start_core().await.unwrap();
    make_remote_due_profile(&paths, &pid);
    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 1;
        s.leave_running_on_failed_start = false;
        s.disconnect_on_failed_start = true;
    }

    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert_ne!(err.kind, AppErrorKind::HostSwitchInProgress);
    let snap = handle.snapshot();
    assert!(snap.host_switch.is_none());
    assert_eq!(snap.active_host, HostKind::Local);
    assert_eq!(local.local.lock().unwrap().status.state, CoreState::Stopped);
    assert!(local.local.lock().unwrap().status.pid.is_none());

    let start_calls = local.local.lock().unwrap().start_calls;
    let refresh_err = handle.refresh_subscription(&pid).await.unwrap_err();
    assert_eq!(refresh_err.kind, AppErrorKind::HostSwitchInProgress);
    assert_eq!(local.local.lock().unwrap().start_calls, start_calls);
    assert_condition_holds_for(
        "neither manual nor auto refresh may start local core while ownership unconfirmed",
        Duration::from_millis(300),
        || {
            let snap = handle.snapshot();
            local.local.lock().unwrap().start_calls == start_calls
                && local.local.lock().unwrap().status.pid.is_none()
                && snap.auto_update.running_profile_id.is_none()
                && snap.auto_update.completed_refreshes == 0
                && snap.auto_update.failed_refreshes == 0
        },
    )
    .await;

    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
    }
    handle.refresh_service_status().await.unwrap();
    assert!(
        handle.start_core().await.is_ok(),
        "live service status confirmation should clear ownership-unconfirmed guard"
    );
    handle.stop_core().await.unwrap();
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_to_local_unreachable_comp_keeps_ownership_unconfirmed_for_refresh() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (pid, _rev) = seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(250);
    opts.service_status_timeout = Duration::from_millis(100);
    opts.service_poll_interval = Duration::from_millis(40);
    opts.auto_refresh_initial_delay = Duration::from_millis(40);
    opts.auto_refresh_tick_interval = Duration::from_millis(40);
    opts.download_options.allow_private_addresses = true;
    let handle = spawn_opts(opts).await;

    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(handle.snapshot().active_host, HostKind::Service);
    make_remote_due_profile(&paths, &pid);
    sim.lock().unwrap().unreachable = true;

    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert_ne!(err.kind, AppErrorKind::HostSwitchInProgress);
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(local.local.lock().unwrap().status.state, CoreState::Stopped);
    assert!(local.local.lock().unwrap().status.pid.is_none());

    let start_calls = local.local.lock().unwrap().start_calls;
    let refresh_err = handle.refresh_subscription(&pid).await.unwrap_err();
    assert_eq!(refresh_err.kind, AppErrorKind::HostSwitchInProgress);
    assert_eq!(local.local.lock().unwrap().start_calls, start_calls);
    assert_condition_holds_for(
        "service-to-local rollback with unreachable service must block refresh local starts",
        Duration::from_millis(300),
        || {
            let snap = handle.snapshot();
            local.local.lock().unwrap().start_calls == start_calls
                && local.local.lock().unwrap().status.pid.is_none()
                && snap.auto_update.running_profile_id.is_none()
                && snap.auto_update.completed_refreshes == 0
                && snap.auto_update.failed_refreshes == 0
        },
    )
    .await;

    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
    }
    handle.refresh_service_status().await.unwrap();
    let after_recover_err = handle.refresh_subscription(&pid).await.unwrap_err();
    assert_ne!(
        after_recover_err.kind,
        AppErrorKind::HostSwitchInProgress,
        "live service confirmation must clear ownership-unconfirmed refresh guard: {after_recover_err:?}"
    );
    assert_eq!(local.local.lock().unwrap().status.pid, None);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_switch_clear_write_failure_never_relocks_commands_and_retries_clear() {
    use std::sync::atomic::Ordering;

    for fault_count in [1usize, 50usize] {
        let (_tmp, paths, world, local, service, sim) = fixture_env();
        seed_profile(&paths);
        let mut opts = base_options(&paths, &local, &service, &world);
        opts.host_switch_timeout = Duration::from_millis(200);
        opts.service_status_timeout = Duration::from_millis(80);
        opts.fail_host_switch_clears
            .store(fault_count, Ordering::SeqCst);
        let clear_fault = opts.fail_host_switch_clears.clone();
        let handle = spawn_opts(opts).await;

        handle.start_core().await.unwrap();
        sim.lock().unwrap().unreachable = true;

        assert!(handle.set_tun_enabled(true).await.is_err());
        assert!(handle.snapshot().host_switch.is_none());
        assert!(
            ui_state_json(&paths)["host_switch"].is_object(),
            "fault_count={fault_count}: injected clear fault should leave stale disk record before retry"
        );

        if fault_count > 1 {
            handle.stop_core().await.expect(
                "ordinary StopCore must not be locked by stale disk record whose clear is failing",
            );
            assert!(ui_state_json(&paths)["host_switch"].is_object());
        }

        clear_fault.store(0, Ordering::SeqCst);

        handle.stop_core().await.unwrap();
        assert_eq!(
            ui_state_json(&paths)["host_switch"],
            Value::Null,
            "fault_count={fault_count}: persisted stale record must be cleared once disk writes recover"
        );
        assert!(!world.lock().unwrap().double_core);
        let _ = handle.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_clear_disk_record_is_still_reconciled_after_restart() {
    use std::sync::atomic::Ordering;

    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(200);
    opts.service_status_timeout = Duration::from_millis(80);
    opts.fail_host_switch_clears.store(1000, Ordering::SeqCst);
    let handle1 = spawn_opts(opts).await;
    handle1.start_core().await.unwrap();
    sim.lock().unwrap().unreachable = true;

    assert!(handle1.set_tun_enabled(true).await.is_err());
    assert!(handle1.snapshot().host_switch.is_none());
    assert!(ui_state_json(&paths)["host_switch"].is_object());

    // Fresh actor process state has no in-memory cleared marker: must reconcile persisted record.
    let mut opts2 = base_options(&paths, &local, &service, &world);
    opts2.host_switch_timeout = Duration::from_millis(200);
    opts2.service_status_timeout = Duration::from_millis(80);
    let handle2 = spawn_opts(opts2).await;
    assert!(
        handle2.snapshot().host_switch.is_some(),
        "restart must not ignore a persisted host_switch record just because previous process compensated it"
    );

    let _ = handle1.force_shutdown().await;
    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
    }
    let _ = handle2.recover_startup().await;
    assert!(
        handle2.snapshot().host_switch.is_none(),
        "restart reconciliation should resolve persisted record once service reachable"
    );
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    let _ = handle2.force_shutdown().await;
}
