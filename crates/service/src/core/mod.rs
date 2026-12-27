mod actor;
#[cfg(test)]
mod fakeip_tests;
mod http_proxy;
mod launch;
mod recovery;
#[cfg(test)]
mod rule_provider_tests;
#[cfg(test)]
mod tests;

use crate::candidate::{CandidateCompileInput, compile_service_candidate};
use crate::config::HostOptions;
use crate::convert::{
    to_cm_snapshot, to_ipc_committed, to_ipc_last_operation, to_ipc_pending, to_ipc_snapshot,
};
use crate::core::actor::run_actor;
use crate::error::HostError;
#[cfg(any(test, debug_assertions, feature = "test-faults"))]
use crate::faults::ServiceFaultHooks;
use crate::secret::ServiceSecret;
use crate::state::ServiceStateStore;
use core_api::LocalTransport;
use core_manager::atomic_write::atomic_write_bytes;
use core_manager::job::JobObject;
use core_manager::logs::LogBuffer;
use core_manager::ports::{next_free_port, select_port_pair};
use core_manager::transaction::{
    OperationStatus as CmOperationStatus, PendingOperation as CmPending, RuntimeState, RuntimeStore,
};
use serde_json::Value;
use service_ipc::{
    ApplyConfigCommand, ApplyConfigResult, CoreMethod, CoreRequestCommand, CoreResponseResult,
    CoreSettingsSnapshot, GetLogTailCommand, LogTailResult, MAX_NORMAL_FRAME_BYTES,
    ServiceCoreState, ServiceError, ServiceErrorCode, ServiceStatus, StartCoreCommand,
    StartCoreResult,
};
use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::process::Child;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, timeout};
use uuid::Uuid;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const CORE_RESPONSE_ENVELOPE_RESERVE: usize = 4 * 1024;
const MAX_CORE_HTTP_BODY_BYTES: usize =
    service_ipc::MAX_RESPONSE_FRAME_BYTES - CORE_RESPONSE_ENVELOPE_RESERVE;
const NON_JSON_PREVIEW_MAX_BYTES: usize = 16 * 1024;
const COMMAND_REPLY_TIMEOUT: Duration = Duration::from_secs(120);

struct RunningInstance {
    child: Child,
    job: JobObject,
    core_generation: Uuid,
    config_generation: String,
    pid: u32,
    mixed_port: u16,
    controller_port: u16,
    version: String,
    log_task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
pub(crate) struct RunningEndpoint {
    pub core_generation: Uuid,
    pub controller_port: u16,
    pub mixed_port: u16,
    pub pid: u32,
}

struct LogSlot {
    core_generation: Option<Uuid>,
    buffer: Option<LogBuffer>,
}

#[derive(Clone)]
pub(crate) struct CoreHandle {
    cmd_tx: mpsc::Sender<CoreCmd>,
    status_tx: watch::Sender<ServiceStatus>,
    endpoint: Arc<RwLock<Option<RunningEndpoint>>>,
    logs: Arc<Mutex<LogSlot>>,
    secret: Arc<ServiceSecret>,
    options: Arc<HostOptions>,
    state_store: Arc<ServiceStateStore>,
}

struct SemanticLaunchSpec {
    semantic_yaml: String,
    profile_id: Option<String>,
    source_revision: Option<String>,
    settings_revision: u64,
    snapshot: CoreSettingsSnapshot,
    operation_id: String,
    op_seq: u64,
}

struct CoreActor {
    options: Arc<HostOptions>,
    secret: Arc<ServiceSecret>,
    runtime_store: RuntimeStore,
    state_store: Arc<ServiceStateStore>,
    status_tx: watch::Sender<ServiceStatus>,
    endpoint: Arc<RwLock<Option<RunningEndpoint>>>,
    logs: Arc<Mutex<LogSlot>>,
    cmd_rx: mpsc::Receiver<CoreCmd>,
    running: Option<RunningInstance>,
    desired_running: bool,
    stopping: bool,
    restart_times: VecDeque<Instant>,
    restart_at: Option<Instant>,
    restart_attempt: u32,
    last_core_generation: Option<Uuid>,
}

enum CoreCmd {
    Start {
        cmd: StartCoreCommand,
        reply: oneshot::Sender<Result<StartCoreResult, ServiceError>>,
    },
    Apply {
        cmd: ApplyConfigCommand,
        reply: oneshot::Sender<Result<ApplyConfigResult, ServiceError>>,
    },
    Stop {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Restart {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    RestoreActive {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    ShutdownForScm {
        reply: oneshot::Sender<Result<(), HostError>>,
    },
}

enum LoopEvent {
    Cmd(Option<Box<CoreCmd>>),
    ChildExit(std::io::Result<std::process::ExitStatus>),
    BackoffElapsed,
}

impl CoreHandle {
    pub fn spawn(
        options: Arc<HostOptions>,
        secret: Arc<ServiceSecret>,
        runtime_store: RuntimeStore,
        state_store: Arc<ServiceStateStore>,
    ) -> Result<(Self, tokio::task::JoinHandle<()>), HostError> {
        let initial_state = state_store.persisted();
        let runtime_state = runtime_store.load_state().map_err(|e| {
            tracing::error!(error = %e, "runtime/state.json failed validation in core spawn");
            HostError::State(format!("load runtime state.json failed: {e}"))
        })?;
        let status = ServiceStatus {
            state: ServiceCoreState::Stopped,
            desired_running: initial_state.desired_running,
            active_config_generation: runtime_state
                .active_config_generation
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok()),
            active_config_sha256: runtime_state.active_config_sha256.clone(),
            committed: runtime_state
                .committed_metadata
                .as_ref()
                .and_then(to_ipc_committed),
            pending: runtime_state.pending.as_ref().and_then(to_ipc_pending),
            last_operation: runtime_state
                .last_operation
                .as_ref()
                .and_then(|l| to_ipc_last_operation(l, secret.as_str())),
            highest_received_op_seq: state_store.journal_snapshot().highest_received_op_seq,
            last_completed_op_seq: state_store.journal_snapshot().last_completed_op_seq,
            ..ServiceStatus::default()
        };
        let (status_tx, _) = watch::channel(status);
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let endpoint = Arc::new(RwLock::new(None));
        let logs = Arc::new(Mutex::new(LogSlot {
            core_generation: None,
            buffer: None,
        }));

        let handle = Self {
            cmd_tx,
            status_tx: status_tx.clone(),
            endpoint: endpoint.clone(),
            logs: logs.clone(),
            secret: secret.clone(),
            options: options.clone(),
            state_store: state_store.clone(),
        };

        let actor = CoreActor {
            options,
            secret,
            runtime_store,
            state_store,
            status_tx,
            endpoint,
            logs,
            cmd_rx,
            running: None,
            desired_running: initial_state.desired_running,
            stopping: false,
            restart_times: VecDeque::new(),
            restart_at: None,
            restart_attempt: 0,
            last_core_generation: None,
        };
        let task = tokio::spawn(run_actor(actor));
        Ok((handle, task))
    }

    pub fn status(&self) -> ServiceStatus {
        self.status_tx.borrow().clone()
    }

    pub fn watch_status(&self) -> watch::Receiver<ServiceStatus> {
        self.status_tx.subscribe()
    }

    pub fn refresh_journal_watermarks(&self, highest: u64, completed: u64) {
        let mut st = self.status_tx.borrow().clone();
        st.highest_received_op_seq = highest;
        st.last_completed_op_seq = completed;
        self.status_tx.send_replace(st);
    }

    async fn call<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<T>) -> CoreCmd,
    ) -> Result<T, ServiceError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(build(tx)).await.map_err(|_| {
            ServiceError::new(ServiceErrorCode::ServiceStopping, "core actor stopped")
        })?;
        timeout(COMMAND_REPLY_TIMEOUT, rx)
            .await
            .map_err(|_| {
                ServiceError::new(ServiceErrorCode::Timeout, "core actor response timed out")
            })?
            .map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::ServiceStopping,
                    "core actor closed response",
                )
            })
    }

    pub async fn start_core(&self, cmd: StartCoreCommand) -> Result<StartCoreResult, ServiceError> {
        self.call(|reply| CoreCmd::Start { cmd, reply }).await?
    }

    pub async fn apply_config(
        &self,
        cmd: ApplyConfigCommand,
    ) -> Result<ApplyConfigResult, ServiceError> {
        self.call(|reply| CoreCmd::Apply { cmd, reply }).await?
    }

    pub async fn stop_core(&self) -> Result<(), ServiceError> {
        self.call(|reply| CoreCmd::Stop { reply }).await?
    }

    pub async fn restart_core(&self) -> Result<(), ServiceError> {
        self.call(|reply| CoreCmd::Restart { reply }).await?
    }

    pub async fn restore_active(&self) -> Result<(), ServiceError> {
        self.call(|reply| CoreCmd::RestoreActive { reply }).await?
    }

    pub async fn shutdown_for_scm(&self) -> Result<(), HostError> {
        self.call(|reply| CoreCmd::ShutdownForScm { reply })
            .await
            .map_err(|e| HostError::Core(e.to_string()))?
    }

    pub fn local_transport(&self, expected_gen: Uuid) -> Result<LocalTransport, ServiceError> {
        let ep = self
            .endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match ep {
            Some(ep) if ep.core_generation == expected_gen => {
                let url = url::Url::parse(&format!("http://127.0.0.1:{}", ep.controller_port))
                    .map_err(|_| {
                        ServiceError::new(
                            ServiceErrorCode::Internal,
                            "invalid local controller URL",
                        )
                    })?;
                LocalTransport::with_request_timeout(
                    url,
                    self.secret.as_str(),
                    self.options.request_timeout,
                )
                .map(|t| t.with_core_generation(expected_gen))
                .map_err(|_| {
                    ServiceError::new(
                        ServiceErrorCode::Internal,
                        "failed to build local transport",
                    )
                })
            }
            _ => Err(self.core_gen_error("core_generation is not running")),
        }
    }

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    pub fn options_fault_hooks(&self) -> Arc<ServiceFaultHooks> {
        self.options.fault_hooks.clone()
    }

    pub fn log_secret_for_redaction(&self) -> String {
        self.secret.as_str().to_string()
    }

    pub fn mark_boot_restore_failed(&self, msg: &str) {
        let clean = self.redact_msg(msg);
        if let Err(e) = self.state_store.update_persisted(|s| {
            s.desired_running = false;
        }) {
            self.publish_persistence_warning(format!("persist desired_running=false failed: {e}"));
        }
        let mut st = self.status_tx.borrow().clone();
        st.state = ServiceCoreState::Crashed;
        st.desired_running = false;
        st.pid = None;
        st.core_generation = None;
        st.actual_mixed_port = None;
        st.actual_controller_port = None;
        st.last_error = Some(clean);
        self.status_tx.send_replace(st);
    }

    pub fn publish_persistence_warning(&self, msg: String) {
        let clean = self.redact_msg(&msg);
        let mut st = self.status_tx.borrow().clone();
        st.last_error = Some(clean);
        self.status_tx.send_replace(st);
    }

    fn redact_msg(&self, raw: &str) -> String {
        service_ipc::redact::redact_log_line(raw, &[self.secret.as_str()])
            .chars()
            .take(500)
            .collect()
    }

    fn core_gen_error(&self, msg: &str) -> ServiceError {
        ServiceError::new(ServiceErrorCode::CoreGenerationMismatch, msg).with_status(self.status())
    }
}

impl fmt::Debug for RunningInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningInstance")
            .field("core_generation", &self.core_generation)
            .field("config_generation", &self.config_generation)
            .field("pid", &self.pid)
            .field("mixed_port", &self.mixed_port)
            .field("controller_port", &self.controller_port)
            .finish()
    }
}

impl fmt::Debug for RunningEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningEndpoint")
            .field("core_generation", &self.core_generation)
            .field("controller_port", &self.controller_port)
            .field("mixed_port", &self.mixed_port)
            .field("pid", &self.pid)
            .finish()
    }
}

impl fmt::Debug for CoreHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreHandle")
            .field("status", &self.status())
            .finish()
    }
}
