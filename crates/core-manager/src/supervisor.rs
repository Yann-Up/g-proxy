use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
#[cfg(any(test, debug_assertions, feature = "test-faults"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use core_api::{LocalTransport, ProxiesResponse};
use serde_norway::Value;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{ConfigError, StoreError, SupervisorError};
use crate::job::JobObject;
use crate::logs::{
    DEFAULT_CORE_LOG_BACKUPS, DEFAULT_CORE_LOG_MAX_BYTES, LogBuffer, spawn_log_drain,
};
use crate::merge::{generate_semantic_candidate, inject_host_runtime};
use crate::paths::{AppPaths, canonical_or_absolute};
use crate::ports::{MAX_PORT_ATTEMPTS_LIMIT, next_free_port_with_retry, select_port_pair_async};
use crate::profile::ProfileStore;
use crate::service::ProfileService;
use crate::settings::{AppSettings, CoreSettingsSnapshot, SettingsStore};
use crate::subscription::ParseLimits;
use crate::transaction::{
    CommittedMetadataHost, OperationStatus, PendingOperation, RuntimeStore,
    reconcile_committed_metadata,
};

const COMMAND_CHANNEL_CAPACITY: usize = 64;
const EVENT_CHANNEL_CAPACITY: usize = 256;
const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_READINESS_INTERVAL: Duration = Duration::from_millis(250);
const PROBE_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_RESTART_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreState {
    Stopped,
    Starting {
        core_generation: String,
    },
    Running {
        core_generation: String,
    },
    Restarting {
        core_generation: String,
        attempt: u32,
    },
    Stopping {
        core_generation: String,
    },
    Crashed {
        last_core_generation: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreStatus {
    pub state: CoreState,
    pub desired_running: bool,
    pub last_core_generation: Option<String>,
    pub active_config_generation: Option<String>,
    pub pid: Option<u32>,
    pub mixed_port: Option<u16>,
    pub controller_port: Option<u16>,
    pub version: Option<String>,
    pub last_error: Option<String>,
}

impl Default for CoreStatus {
    fn default() -> Self {
        Self {
            state: CoreState::Stopped,
            desired_running: false,
            last_core_generation: None,
            active_config_generation: None,
            pid: None,
            mixed_port: None,
            controller_port: None,
            version: None,
            last_error: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreRuntimeEventKind {
    StateChanged(CoreState),
    Started { version: String },
    Stopped,
    Exited { code: Option<i32> },
    Restarting { attempt: u32 },
    ConfigCommitted { config_generation: String },
    ConfigRejected { error: String },
    ConfigRolledBack { error: String },
    Crashed { error: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreRuntimeEvent {
    pub core_generation: Uuid,
    pub kind: CoreRuntimeEventKind,
}

impl CoreRuntimeEvent {
    pub fn is_for_generation(&self, generation: Uuid) -> bool {
        self.core_generation == generation
    }
}

enum CounterKind {
    StopWaitTimeouts,
    JobAssignmentFailures,
    StateCommitFailures,
    PruneFailures,
    MetadataWriteFailures,
}

#[cfg(any(test, debug_assertions, feature = "test-faults"))]
fn fault_counter_hit(options: &SupervisorOptions, kind: CounterKind) -> bool {
    let counter = match kind {
        CounterKind::StopWaitTimeouts => &options.fault_hooks.next_stop_wait_timeouts,
        CounterKind::JobAssignmentFailures => &options.fault_hooks.next_job_assignment_failures,
        CounterKind::StateCommitFailures => &options.fault_hooks.next_state_commit_failures,
        CounterKind::PruneFailures => &options.fault_hooks.next_prune_failures,
        CounterKind::MetadataWriteFailures => &options.fault_hooks.next_metadata_write_failures,
    };
    counter
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
}

#[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
fn fault_counter_hit(_options: &SupervisorOptions, _kind: CounterKind) -> bool {
    false
}

#[cfg(any(test, debug_assertions, feature = "test-faults"))]
fn note_spawn_attempt(options: &SupervisorOptions) {
    options
        .fault_hooks
        .spawn_attempts
        .fetch_add(1, Ordering::SeqCst);
}

#[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
fn note_spawn_attempt(_options: &SupervisorOptions) {}

#[cfg(test)]
type CandidatePrepCallback = Arc<dyn Fn() + Send + Sync>;

#[cfg(test)]
#[derive(Default, Clone)]
pub struct CandidatePrepProbe(pub Arc<std::sync::Mutex<Option<CandidatePrepCallback>>>);

#[cfg(test)]
impl std::fmt::Debug for CandidatePrepProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CandidatePrepProbe").finish()
    }
}

#[cfg(test)]
fn invoke_candidate_prep_probe(probe: &CandidatePrepProbe) {
    let f = probe.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(f) = f {
        f();
    }
}

#[cfg(any(test, debug_assertions, feature = "test-faults"))]
#[derive(Debug, Default)]
pub struct SupervisorFaultHooks {
    pub next_stop_wait_timeouts: AtomicUsize,
    pub next_metadata_write_failures: AtomicUsize,
    pub next_job_assignment_failures: AtomicUsize,
    pub next_prune_failures: AtomicUsize,
    pub spawn_attempts: AtomicUsize,
    pub next_state_commit_failures: AtomicUsize,
    #[cfg(test)]
    pub candidate_prep_probe: CandidatePrepProbe,
}

#[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
#[derive(Debug)]
pub struct SupervisorFaultHooks;

#[derive(Clone)]
pub struct SupervisorOptions {
    pub core_path: PathBuf,
    pub settings: AppSettings,
    pub max_port_attempts: usize,
    pub startup_timeout: Duration,
    pub readiness_interval: Duration,
    pub verify_timeout: Duration,
    pub stop_timeout: Duration,
    pub auto_restart: bool,
    pub restart_backoffs: Vec<Duration>,
    pub max_restarts_per_minute: usize,
    pub log_max_file_bytes: u64,
    pub log_max_backups: usize,
    pub hot_reload: bool,
    pub metadata_host: CommittedMetadataHost,
    pub reconcile_local_metadata_on_init: bool,
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    pub fault_hooks: Arc<SupervisorFaultHooks>,
}

impl fmt::Debug for SupervisorOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisorOptions")
            .field("core_path", &self.core_path)
            .field("settings", &self.settings)
            .field("max_port_attempts", &self.max_port_attempts)
            .field("startup_timeout", &self.startup_timeout)
            .field("readiness_interval", &self.readiness_interval)
            .field("verify_timeout", &self.verify_timeout)
            .field("stop_timeout", &self.stop_timeout)
            .field("auto_restart", &self.auto_restart)
            .field("max_restarts_per_minute", &self.max_restarts_per_minute)
            .field("hot_reload", &self.hot_reload)
            .finish()
    }
}

impl SupervisorOptions {
    pub fn new(core_path: impl Into<PathBuf>, settings: AppSettings) -> Self {
        Self {
            core_path: core_path.into(),
            settings,
            max_port_attempts: 20,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            readiness_interval: DEFAULT_READINESS_INTERVAL,
            verify_timeout: DEFAULT_VERIFY_TIMEOUT,
            stop_timeout: DEFAULT_STOP_TIMEOUT,
            auto_restart: true,
            restart_backoffs: vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(10),
            ],
            max_restarts_per_minute: 5,
            log_max_file_bytes: DEFAULT_CORE_LOG_MAX_BYTES,
            log_max_backups: DEFAULT_CORE_LOG_BACKUPS,
            hot_reload: true,
            metadata_host: CommittedMetadataHost::Local,
            reconcile_local_metadata_on_init: true,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_hooks: Arc::new(SupervisorFaultHooks::default()),
        }
    }

    pub fn with_metadata_host(mut self, host: CommittedMetadataHost) -> Self {
        self.metadata_host = host;
        self
    }

    pub fn with_reconcile_local_metadata_on_init(mut self, enabled: bool) -> Self {
        self.reconcile_local_metadata_on_init = enabled;
        self
    }

    pub fn with_auto_restart(mut self, enabled: bool) -> Self {
        self.auto_restart = enabled;
        self
    }

    pub fn with_max_port_attempts(mut self, max: usize) -> Self {
        self.max_port_attempts = max.clamp(1, MAX_PORT_ATTEMPTS_LIMIT);
        self
    }

    pub fn with_hot_reload(mut self, enabled: bool) -> Self {
        self.hot_reload = enabled;
        self
    }

    pub fn with_timeouts(
        mut self,
        startup: Duration,
        readiness_interval: Duration,
        verify: Duration,
    ) -> Self {
        self.startup_timeout = startup;
        self.readiness_interval = readiness_interval;
        self.verify_timeout = verify;
        self
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CandidateInput {
    pub source_yaml: Option<String>,
    pub merge_yaml: Option<String>,
    pub settings: CoreSettingsSnapshot,
    pub profile_id: Option<String>,
    pub source_revision: Option<String>,
    pub settings_revision: u64,
    pub op_seq: u64,
}

impl fmt::Debug for CandidateInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CandidateInput")
            .field("source_bytes", &self.source_yaml.as_ref().map(String::len))
            .field("merge_bytes", &self.merge_yaml.as_ref().map(String::len))
            .field("settings", &self.settings)
            .field("profile_id", &self.profile_id)
            .field("source_revision", &self.source_revision)
            .field("settings_revision", &self.settings_revision)
            .field("op_seq", &self.op_seq)
            .finish()
    }
}

impl CandidateInput {
    pub fn bootstrap(settings: CoreSettingsSnapshot) -> Self {
        Self {
            source_yaml: None,
            merge_yaml: None,
            settings,
            profile_id: None,
            source_revision: None,
            settings_revision: 0,
            op_seq: 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SelectionOutcome {
    pub core_generation: Uuid,
    pub proxies: ProxiesResponse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelayOutcome {
    pub core_generation: Uuid,
    pub delay_ms: u32,
    pub usable: bool,
}

enum ActorCommand {
    Start {
        input: CandidateInput,
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    Apply {
        input: CandidateInput,
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    ApplyOrStart {
        input: CandidateInput,
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    Restart {
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    Recover {
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    Stop {
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    SwitchNode {
        group: String,
        node: String,
        reply: oneshot::Sender<Result<SelectionOutcome, SupervisorError>>,
    },
    DelayTest {
        name: String,
        test_url: String,
        timeout_ms: u32,
        reply: oneshot::Sender<Result<DelayOutcome, SupervisorError>>,
    },
    GroupDelayTest {
        group: String,
        test_url: String,
        timeout_ms: u32,
        reply: oneshot::Sender<Result<BTreeMap<String, u32>, SupervisorError>>,
    },
}

#[derive(Clone, Default)]
struct LifecycleTokens {
    user: Arc<Mutex<Option<CancellationToken>>>,
    auto_restart: Arc<Mutex<Option<CancellationToken>>>,
    signal: Arc<Mutex<CancellationToken>>,
}

impl LifecycleTokens {
    fn next_user_token(&self) -> CancellationToken {
        let token = CancellationToken::new();
        {
            let mut slot = self.user.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = slot.take() {
                prev.cancel();
            }
            *slot = Some(token.clone());
        }
        self.rotate_signal();
        self.cancel_auto_restart();
        token
    }

    fn register_auto_restart(&self) -> CancellationToken {
        let token = CancellationToken::new();
        let mut slot = self.auto_restart.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = slot.take() {
            prev.cancel();
        }
        *slot = Some(token.clone());
        token
    }

    fn cancel_inflight(&self) {
        if let Some(token) = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            token.cancel();
        }
        self.cancel_auto_restart();
        self.rotate_signal();
    }

    fn rotate_signal(&self) {
        let mut slot = self.signal.lock().unwrap_or_else(|e| e.into_inner());
        slot.cancel();
        *slot = CancellationToken::new();
    }

    fn cancel_auto_restart(&self) {
        if let Some(token) = self
            .auto_restart
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            token.cancel();
        }
    }

    fn delay_child_token(&self) -> CancellationToken {
        self.signal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[derive(Clone)]
pub struct CoreSupervisor {
    paths: AppPaths,
    runtime_store: RuntimeStore,
    cmd_tx: mpsc::Sender<ActorCommand>,
    status: Arc<RwLock<CoreStatus>>,
    events: async_channel::Receiver<CoreRuntimeEvent>,
    tokens: LifecycleTokens,
    logs_slot: Arc<Mutex<Option<LogBuffer>>>,
    settings_slot: Arc<RwLock<CoreSettingsSnapshot>>,
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    fault_hooks: Arc<SupervisorFaultHooks>,
    actor_task: Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl fmt::Debug for CoreSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreSupervisor")
            .field("status", &self.status())
            .finish()
    }
}

impl CoreSupervisor {
    pub fn new(paths: AppPaths, mut options: SupervisorOptions) -> Result<Self, SupervisorError> {
        if !options.core_path.is_absolute() {
            return Err(SupervisorError::CorePathNotAbsolute {
                path: options.core_path.clone(),
            });
        }
        if !options.core_path.exists() {
            return Err(SupervisorError::CoreNotFound {
                path: options.core_path.clone(),
            });
        }
        options.core_path = canonical_or_absolute(&options.core_path).map_err(|e| {
            SupervisorError::io("resolve core executable path", &options.core_path, e)
        })?;
        options
            .settings
            .core_settings_snapshot()
            .validate()
            .map_err(ConfigError::InvalidSettings)?;
        if options.metadata_host == CommittedMetadataHost::Local
            && options.reconcile_local_metadata_on_init
        {
            reconcile_committed_metadata(&paths)?;
        }

        let runtime_store = RuntimeStore::from_paths(paths.clone());
        let state = runtime_store.load_state()?;
        let initial_snapshot = options.settings.core_settings_snapshot();
        let status = Arc::new(RwLock::new(CoreStatus {
            active_config_generation: state.active_config_generation,
            ..CoreStatus::default()
        }));
        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
        let (event_tx, event_rx) = async_channel::bounded(EVENT_CHANNEL_CAPACITY);
        let tokens = LifecycleTokens::default();
        let logs_slot = Arc::new(Mutex::new(None));
        let settings_slot = Arc::new(RwLock::new(initial_snapshot.clone()));

        #[cfg(any(test, debug_assertions, feature = "test-faults"))]
        let fault_hooks = options.fault_hooks.clone();
        let runtime_store_clone_for_handle = runtime_store.clone();
        let inner = SupervisorInner {
            paths: paths.clone(),
            local_secret: options.settings.controller_secret.clone(),
            options,
            runtime_store,
            settings_store: SettingsStore::from_paths(paths.clone()),
            status: status.clone(),
            event_tx,
            cmd_rx,
            running: None,
            failed_cleanup: Vec::new(),
            restart_times: VecDeque::new(),
            restart_at: None,
            restart_attempt: 0,
            restart_cancel: None,
            restart_origin_gen: Uuid::nil(),
            desired_running: false,
            logs_slot: logs_slot.clone(),
            settings_slot: settings_slot.clone(),
            tokens: tokens.clone(),
        };

        let task = tokio::spawn(run_actor(inner));
        Ok(Self {
            paths,
            runtime_store: runtime_store_clone_for_handle,
            cmd_tx,
            status,
            events: event_rx,
            tokens,
            logs_slot,
            settings_slot,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_hooks,
            actor_task: Arc::new(tokio::sync::Mutex::new(Some(task))),
        })
    }

    pub fn status(&self) -> CoreStatus {
        self.status
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.events.clone()
    }

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    pub fn fault_hooks(&self) -> Arc<SupervisorFaultHooks> {
        self.fault_hooks.clone()
    }

    /// Returns a RuntimeStore handle sharing this supervisor's protected-generation set.
    pub fn runtime_store_handle(&self) -> RuntimeStore {
        self.runtime_store.clone()
    }

    /// Cancels the currently running lifecycle operation token (used by UI cancellation and tests).
    pub fn cancel_inflight_operation(&self) {
        self.tokens.cancel_inflight();
    }

    pub fn logs_tail(&self, max_lines: usize) -> Vec<String> {
        self.logs_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|b| b.tail(max_lines))
            .unwrap_or_default()
    }

    pub fn logs_summary(&self, max_lines: usize) -> String {
        self.logs_tail(max_lines).join("\n")
    }

    fn next_token(&self) -> CancellationToken {
        self.tokens.next_user_token()
    }

    pub async fn start(&self, input: CandidateInput) -> Result<CoreStatus, SupervisorError> {
        let cancel = self.next_token();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Start {
                input,
                cancel,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    pub async fn apply(&self, input: CandidateInput) -> Result<CoreStatus, SupervisorError> {
        let cancel = self.next_token();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Apply {
                input,
                cancel,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    pub async fn apply_or_start(
        &self,
        input: CandidateInput,
    ) -> Result<CoreStatus, SupervisorError> {
        let cancel = self.next_token();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::ApplyOrStart {
                input,
                cancel,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    pub async fn restart(&self) -> Result<CoreStatus, SupervisorError> {
        let cancel = self.next_token();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Restart {
                cancel,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    pub async fn recover(&self) -> Result<CoreStatus, SupervisorError> {
        let cancel = self.next_token();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Recover {
                cancel,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    pub async fn stop(&self) -> Result<CoreStatus, SupervisorError> {
        self.tokens.cancel_inflight();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Stop { reply: reply_tx })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    pub async fn shutdown(&self) -> Result<CoreStatus, SupervisorError> {
        self.tokens.cancel_inflight();
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(ActorCommand::Shutdown { reply: reply_tx })
            .await;
        let res = reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?;
        if let Some(task) = self.actor_task.lock().await.take() {
            let _ = timeout(Duration::from_secs(5), task).await;
        }
        res
    }

    pub async fn switch_node(
        &self,
        group: &str,
        node: &str,
    ) -> Result<SelectionOutcome, SupervisorError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::SwitchNode {
                group: group.to_string(),
                node: node.to_string(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    pub async fn delay_test(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<DelayOutcome, SupervisorError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::DelayTest {
                name: name.to_string(),
                test_url: test_url.to_string(),
                timeout_ms,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    pub async fn group_delay_test(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<BTreeMap<String, u32>, SupervisorError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::GroupDelayTest {
                group: group.to_string(),
                test_url: test_url.to_string(),
                timeout_ms,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    /// Uses existing `ProfileService`/`ProfileStore` APIs and commits `active_revision` only after
    /// the core candidate has been applied, verified, and committed in `runtime/state.json`.
    pub async fn apply_profile_revision(
        &self,
        profile_service: &ProfileService,
        profile_id: &str,
        source_revision: &str,
    ) -> Result<CoreStatus, SupervisorError> {
        let store = profile_service.store().clone();
        let source_yaml = store.read_source_revision(profile_id, source_revision)?;
        let merge_path = self.paths.merge_yaml(profile_id)?;
        let merge_yaml = match std::fs::read_to_string(&merge_path) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(StoreError::io("read merge.yaml", &merge_path, e).into()),
        };
        let settings = self
            .settings_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let input = CandidateInput {
            source_yaml: Some(source_yaml),
            merge_yaml,
            settings,
            profile_id: Some(profile_id.to_string()),
            source_revision: Some(source_revision.to_string()),
            settings_revision: 0,
            op_seq: 1,
        };
        self.apply_or_start(input).await
    }

    pub async fn start_profile_revision(
        &self,
        profile_service: &ProfileService,
        profile_id: &str,
        source_revision: &str,
    ) -> Result<CoreStatus, SupervisorError> {
        self.apply_profile_revision(profile_service, profile_id, source_revision)
            .await
    }
}

struct RunningInstance {
    core_generation: Uuid,
    pid: u32,
    child: Child,
    job: JobObject,
    client: LocalTransport,
    mixed_port: u16,
    controller_port: u16,
    config_generation: String,
    version: String,
    logs: LogBuffer,
    log_task: tokio::task::JoinHandle<()>,
}

struct PostCommitMeta<'a> {
    snapshot: &'a CoreSettingsSnapshot,
    actual_mixed: u16,
    actual_ctrl: u16,
    profile_id: Option<&'a str>,
    source_revision: Option<&'a str>,
    prune_warning: Option<String>,
}

struct HotFailureCtx<'a> {
    before_fp: &'a Option<String>,
    client: &'a LocalTransport,
    core_gen: Uuid,
    operation_id: &'a str,
    config_gen: &'a str,
    cancelled: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApplyFailureKind {
    Non2xx,
    Transport,
    Verify,
}

enum HotApplyOutcome {
    Verified,
    Non2xxRejected(core_api::ApiError),
    TransportOrTimeout(String),
    VerifyFailed(String),
    Cancelled,
}

#[derive(Clone, Copy)]
struct SpawnSpec<'a> {
    final_path: &'a Path,
    mixed_port: u16,
    ctrl_port: u16,
    expected: &'a CoreSettingsSnapshot,
    config_generation: &'a str,
    core_gen: Uuid,
    cancel: &'a CancellationToken,
}

struct AttemptError {
    retryable_port: bool,
    cancelled: bool,
    cleanup_failed: bool,
    error: SupervisorError,
}

impl AttemptError {
    fn fatal(error: SupervisorError) -> Self {
        Self {
            retryable_port: false,
            cancelled: false,
            cleanup_failed: false,
            error,
        }
    }
}

struct SupervisorInner {
    paths: AppPaths,
    local_secret: String,
    options: SupervisorOptions,
    runtime_store: RuntimeStore,
    settings_store: SettingsStore,
    status: Arc<RwLock<CoreStatus>>,
    event_tx: async_channel::Sender<CoreRuntimeEvent>,
    cmd_rx: mpsc::Receiver<ActorCommand>,
    running: Option<RunningInstance>,
    failed_cleanup: Vec<RunningInstance>,
    restart_times: VecDeque<Instant>,
    restart_at: Option<Instant>,
    restart_attempt: u32,
    restart_cancel: Option<CancellationToken>,
    restart_origin_gen: Uuid,
    desired_running: bool,
    logs_slot: Arc<Mutex<Option<LogBuffer>>>,
    settings_slot: Arc<RwLock<CoreSettingsSnapshot>>,
    tokens: LifecycleTokens,
}

fn ensure_status_running_generation(
    status: &Arc<RwLock<CoreStatus>>,
    expected: Uuid,
) -> Result<(), SupervisorError> {
    let guard = status.read().unwrap_or_else(|e| e.into_inner());
    let expected_str = expected.to_string();
    match &guard.state {
        CoreState::Running { core_generation } if core_generation == &expected_str => Ok(()),
        _ => Err(SupervisorError::Unhealthy {
            detail: "core_generation changed during control request".to_string(),
        }),
    }
}

enum LoopEvent {
    Command(Option<ActorCommand>),
    ChildExit(std::io::Result<std::process::ExitStatus>),
    BackoffElapsed,
    RestartCancelled,
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

async fn token_cancelled_opt(token: Option<CancellationToken>) {
    match token {
        Some(tok) => tok.cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

fn persist_committed_settings_blocking(
    settings_store: &SettingsStore,
    options: &SupervisorOptions,
    snapshot: &CoreSettingsSnapshot,
    actual_mixed: u16,
    actual_ctrl: u16,
) -> Result<CoreSettingsSnapshot, SupervisorError> {
    if fault_counter_hit(options, CounterKind::MetadataWriteFailures) {
        return Err(SupervisorError::Unhealthy {
            detail: "injected metadata write failure (test fault hook)".to_string(),
        });
    }
    let mut settings = settings_store
        .load()
        .map_err(|e| SupervisorError::Runtime(e.into()))?;
    let mut applied = snapshot.clone();
    applied.mixed_port = actual_mixed;
    applied.controller_port = actual_ctrl;
    settings.apply_core_settings_snapshot(&applied);
    settings_store
        .save(&settings)
        .map_err(|e| SupervisorError::Runtime(e.into()))?;
    Ok(applied)
}

fn reconcile_profile_entry_blocking(
    root: &Path,
    profile_id: Option<&str>,
    source_revision: Option<&str>,
) -> Result<(), SupervisorError> {
    let store = ProfileStore::new(root.to_path_buf());
    store
        .reconcile_active_profile(profile_id, source_revision)
        .map_err(|e| SupervisorError::Runtime(e.into()))?;
    Ok(())
}

async fn run_supervisor_blocking<F, T>(op: F) -> Result<T, SupervisorError>
where
    F: FnOnce() -> Result<T, SupervisorError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(op).await.map_err(|err| {
        tracing::warn!(error = %err, "supervisor candidate blocking task failed");
        SupervisorError::ChannelClosed
    })?
}

async fn load_runtime_state_off(
    runtime_store: RuntimeStore,
) -> Result<crate::transaction::RuntimeState, SupervisorError> {
    run_supervisor_blocking(move || Ok(runtime_store.load_state()?)).await
}

async fn finish_without_commit_off(
    runtime_store: RuntimeStore,
    operation_id: String,
    config_generation: Option<String>,
    status: OperationStatus,
    error: Option<String>,
) -> Result<crate::transaction::RuntimeState, SupervisorError> {
    run_supervisor_blocking(move || {
        Ok(runtime_store.finish_without_commit(
            &operation_id,
            config_generation.as_deref(),
            status,
            error,
        )?)
    })
    .await
}

async fn set_recovery_error_off(
    runtime_store: RuntimeStore,
    config_generation: String,
    error: String,
) {
    let _ = run_supervisor_blocking(move || -> Result<(), SupervisorError> {
        let _ = runtime_store.set_recovery_error(&config_generation, &error);
        Ok(())
    })
    .await;
}

async fn ensure_pending_recovery_error_off(runtime_store: RuntimeStore, error: String) {
    let _ = run_supervisor_blocking(move || -> Result<(), SupervisorError> {
        let _ = runtime_store.ensure_pending_recovery_error(&error);
        Ok(())
    })
    .await;
}

async fn run_actor(mut inner: SupervisorInner) {
    loop {
        let event = {
            let at = inner.restart_at;
            let restart_cancel = inner.restart_cancel.clone();
            match inner.running.as_mut() {
                Some(inst) => {
                    let cmd_rx = &mut inner.cmd_rx;
                    let child = &mut inst.child;
                    tokio::select! {
                        biased;
                        cmd = cmd_rx.recv() => LoopEvent::Command(cmd),
                        res = child.wait() => LoopEvent::ChildExit(res),
                        _ = sleep_until_opt(at) => LoopEvent::BackoffElapsed,
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        cmd = inner.cmd_rx.recv() => LoopEvent::Command(cmd),
                        _ = token_cancelled_opt(restart_cancel), if at.is_some() => LoopEvent::RestartCancelled,
                        _ = sleep_until_opt(at) => LoopEvent::BackoffElapsed,
                    }
                }
            }
        };
        match event {
            LoopEvent::Command(None) => {
                inner.restart_at = None;
                inner.restart_cancel = None;
                inner.desired_running = false;
                let _ = inner.stop_running_internal().await;
                break;
            }
            LoopEvent::Command(Some(cmd)) => {
                if inner.handle_command(cmd).await {
                    break;
                }
            }
            LoopEvent::ChildExit(res) => {
                inner.handle_unexpected_exit(res).await;
            }
            LoopEvent::BackoffElapsed => {
                inner.handle_backoff_elapsed().await;
            }
            LoopEvent::RestartCancelled => {
                inner.handle_auto_restart_cancelled().await;
            }
        }
    }
    if let Some(mut inst) = inner.running.take() {
        let _ = kill_and_wait(&mut inst, inner.options.stop_timeout).await;
        inner
            .runtime_store
            .unprotect_generation(&inst.config_generation);
    }
    for mut inst in std::mem::take(&mut inner.failed_cleanup) {
        let _ = kill_and_wait(&mut inst, inner.options.stop_timeout).await;
        inner
            .runtime_store
            .unprotect_generation(&inst.config_generation);
    }
}

impl SupervisorInner {
    fn read_status(&self) -> CoreStatus {
        self.status
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn update_status<F>(&self, f: F) -> CoreStatus
    where
        F: FnOnce(&mut CoreStatus),
    {
        let mut guard = self.status.write().unwrap_or_else(|e| e.into_inner());
        f(&mut guard);
        guard.clone()
    }

    fn emit(&self, generation: Uuid, kind: CoreRuntimeEventKind) {
        let _ = self.event_tx.try_send(CoreRuntimeEvent {
            core_generation: generation,
            kind,
        });
    }

    fn max_attempts(&self) -> usize {
        self.options
            .max_port_attempts
            .clamp(1, MAX_PORT_ATTEMPTS_LIMIT)
    }

    fn clear_restart_schedule(&mut self) {
        self.restart_at = None;
        self.restart_attempt = 0;
        self.restart_cancel = None;
        self.tokens.cancel_auto_restart();
    }

    async fn handle_command(&mut self, cmd: ActorCommand) -> bool {
        match cmd {
            ActorCommand::Start {
                input,
                cancel,
                reply,
            } => {
                self.clear_restart_schedule();
                let result = if self.running.is_some() {
                    Err(SupervisorError::AlreadyRunning)
                } else {
                    self.desired_running = true;
                    // Candidate apply replaces pending via begin_applying; never pre-clear LKG pending.
                    self.run_candidate(input, cancel).await
                };
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::Apply {
                input,
                cancel,
                reply,
            } => {
                self.clear_restart_schedule();
                self.desired_running = true;
                let result = self.run_candidate(input, cancel).await;
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::ApplyOrStart {
                input,
                cancel,
                reply,
            } => {
                self.clear_restart_schedule();
                self.desired_running = true;
                let result = self.run_candidate(input, cancel).await;
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::Restart { cancel, reply } => {
                self.clear_restart_schedule();
                self.desired_running = true;
                let result = match self.restart_or_bootstrap(cancel).await {
                    Ok(_) => {
                        // Verified LKG Running: clear stale failed-recovery pending only now.
                        // Preserve post-commit maintenance warnings on last_error and leave Err paths alone.
                        self.finalize_successful_restart_pending().await;
                        Ok(self.read_status())
                    }
                    Err(err) => Err(err),
                };
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::Recover { cancel, reply } => {
                self.clear_restart_schedule();
                self.desired_running = true;
                // Preserve pending recovery_error throughout manual recovery until verified success.
                let result = self.restart_or_bootstrap(cancel).await;
                let result = self.finalize_manual_recovery(result).await;
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::Stop { reply } => {
                self.clear_restart_schedule();
                self.desired_running = false;
                self.restart_times.clear();
                let stop_res = self.stop_running_internal().await;
                let result = match stop_res {
                    Ok(()) => Ok(self.apply_explicit_stop_status().await),
                    Err(e) => Err(e),
                };
                let _ = reply.send(result);
                false
            }
            ActorCommand::Shutdown { reply } => {
                self.clear_restart_schedule();
                self.desired_running = false;
                self.restart_times.clear();
                let stop_res = self.stop_running_internal().await;
                let status = if stop_res.is_ok() {
                    self.apply_explicit_stop_status().await
                } else {
                    self.update_status(|s| {
                        s.desired_running = false;
                        s.pid = None;
                    })
                };
                let result = stop_res.map(|_| status);
                let _ = reply.send(result);
                true
            }
            ActorCommand::SwitchNode { group, node, reply } => {
                let result = self.do_switch_node(&group, &node).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::DelayTest {
                name,
                test_url,
                timeout_ms,
                reply,
            } => {
                self.spawn_delay_test(name, test_url, timeout_ms, reply);
                false
            }
            ActorCommand::GroupDelayTest {
                group,
                test_url,
                timeout_ms,
                reply,
            } => {
                self.spawn_group_delay_test(group, test_url, timeout_ms, reply);
                false
            }
        }
    }

    async fn settle_lifecycle_result(
        &mut self,
        result: Result<CoreStatus, SupervisorError>,
    ) -> Result<CoreStatus, SupervisorError> {
        let state = self.read_status().state;
        let in_progress = matches!(
            state,
            CoreState::Starting { .. } | CoreState::Restarting { .. }
        );
        if result.is_err() && (in_progress || matches!(result, Err(SupervisorError::Cancelled))) {
            self.restore_status_after_cancel().await;
        }
        result
    }

    async fn restore_status_after_cancel(&mut self) {
        let state = load_runtime_state_off(self.runtime_store.clone())
            .await
            .ok();
        let pending_error = state
            .as_ref()
            .and_then(|s| s.pending.as_ref())
            .and_then(|p| p.recovery_error.as_ref())
            .is_some();
        if pending_error || !self.failed_cleanup.is_empty() {
            self.desired_running = false;
            let live_pid = self.running.as_ref().map(|i| i.pid);
            self.update_status(|s| {
                s.state = CoreState::Crashed {
                    last_core_generation: s.last_core_generation.clone(),
                };
                s.desired_running = false;
                s.pid = live_pid.or(s.pid);
            });
            return;
        }
        if let Some(inst) = self.running.as_ref() {
            let core_gen = inst.core_generation.to_string();
            let pid = inst.pid;
            let mixed = inst.mixed_port;
            let ctrl = inst.controller_port;
            let active_gen = state.and_then(|s| s.active_config_generation);
            self.update_status(|s| {
                s.state = CoreState::Running {
                    core_generation: core_gen,
                };
                s.desired_running = true;
                s.pid = Some(pid);
                s.mixed_port = Some(mixed);
                s.controller_port = Some(ctrl);
                if active_gen.is_some() {
                    s.active_config_generation = active_gen;
                }
            });
            return;
        }
        self.desired_running = false;
        let active_gen = state.and_then(|s| s.active_config_generation);
        self.update_status(|s| {
            s.state = CoreState::Stopped;
            s.desired_running = false;
            s.pid = None;
            s.active_config_generation = active_gen;
            s.last_error = None;
        });
    }

    fn delay_cancel_token(&self) -> CancellationToken {
        self.tokens.delay_child_token()
    }

    fn spawn_delay_test(
        &self,
        name: String,
        test_url: String,
        timeout_ms: u32,
        reply: oneshot::Sender<Result<DelayOutcome, SupervisorError>>,
    ) {
        if !matches!(self.read_status().state, CoreState::Running { .. }) {
            let _ = reply.send(Err(SupervisorError::NotRunning));
            return;
        }
        let Some(inst) = self.running.as_ref() else {
            let _ = reply.send(Err(SupervisorError::NotRunning));
            return;
        };
        let client = inst.client.clone();
        let expected_gen = inst.core_generation;
        let status = self.status.clone();
        let cancel = self.delay_cancel_token();
        tokio::spawn(async move {
            let fetched = tokio::select! {
                _ = cancel.cancelled() => Err(SupervisorError::Cancelled),
                res = client.node_delay(&name, &test_url, timeout_ms) => {
                    res.map_err(SupervisorError::Api)
                }
            };
            let result = match fetched {
                Ok(delay_ms) => {
                    ensure_status_running_generation(&status, expected_gen).map(|()| DelayOutcome {
                        core_generation: expected_gen,
                        delay_ms,
                        usable: delay_ms != 0 && delay_ms < timeout_ms,
                    })
                }
                Err(err) => Err(err),
            };
            let _ = reply.send(result);
        });
    }

    fn spawn_group_delay_test(
        &self,
        group: String,
        test_url: String,
        timeout_ms: u32,
        reply: oneshot::Sender<Result<BTreeMap<String, u32>, SupervisorError>>,
    ) {
        if !matches!(self.read_status().state, CoreState::Running { .. }) {
            let _ = reply.send(Err(SupervisorError::NotRunning));
            return;
        }
        let Some(inst) = self.running.as_ref() else {
            let _ = reply.send(Err(SupervisorError::NotRunning));
            return;
        };
        let client = inst.client.clone();
        let expected_gen = inst.core_generation;
        let status = self.status.clone();
        let cancel = self.delay_cancel_token();
        tokio::spawn(async move {
            let fetched = tokio::select! {
                _ = cancel.cancelled() => Err(SupervisorError::Cancelled),
                res = client.group_delay(&group, &test_url, timeout_ms) => {
                    res.map_err(SupervisorError::Api)
                }
            };
            let result = match fetched {
                Ok(map) => ensure_status_running_generation(&status, expected_gen).map(|()| map),
                Err(err) => Err(err),
            };
            let _ = reply.send(result);
        });
    }

    async fn finalize_successful_restart_pending(&mut self) {
        let runtime_store = self.runtime_store.clone();
        let cleared = run_supervisor_blocking(move || -> Result<_, SupervisorError> {
            Ok(runtime_store.clear_pending_after_verified_recovery()?)
        })
        .await;
        if let Ok(state) = cleared {
            let active_gen = state.active_config_generation;
            self.update_status(|s| {
                s.active_config_generation = active_gen;
                s.desired_running = true;
            });
        } else {
            self.update_status(|s| {
                s.desired_running = true;
            });
        }
    }

    async fn finalize_manual_recovery(
        &mut self,
        result: Result<CoreStatus, SupervisorError>,
    ) -> Result<CoreStatus, SupervisorError> {
        match result {
            Ok(_) => {
                let runtime_store = self.runtime_store.clone();
                let cleared = run_supervisor_blocking(move || -> Result<_, SupervisorError> {
                    Ok(runtime_store.clear_pending_after_verified_recovery()?)
                })
                .await;
                if let Ok(state) = cleared {
                    let active_gen = state.active_config_generation;
                    self.update_status(|s| {
                        s.active_config_generation = active_gen;
                        s.desired_running = true;
                    });
                } else {
                    self.update_status(|s| {
                        s.desired_running = true;
                    });
                }
                Ok(self.read_status())
            }
            Err(err) => {
                if !matches!(err, SupervisorError::Cancelled) {
                    let running_restored =
                        matches!(self.read_status().state, CoreState::Running { .. })
                            && self.running.is_some();
                    if !running_restored {
                        // Genuine failed recovery: keep/recreate pending recovery_error and Crashed.
                        let clean = redact_for_error(&err.to_string(), &self.local_secret);
                        ensure_pending_recovery_error_off(
                            self.runtime_store.clone(),
                            clean.clone(),
                        )
                        .await;
                        let last_core = self.read_status().last_core_generation;
                        self.update_status(|s| {
                            s.state = CoreState::Crashed {
                                last_core_generation: last_core.clone(),
                            };
                            s.desired_running = false;
                            s.last_error = Some(clean.clone());
                        });
                    }
                }
                Err(err)
            }
        }
    }

    async fn do_switch_node(
        &self,
        group: &str,
        node: &str,
    ) -> Result<SelectionOutcome, SupervisorError> {
        let inst = self.running.as_ref().ok_or(SupervisorError::NotRunning)?;
        if !matches!(self.read_status().state, CoreState::Running { .. }) {
            return Err(SupervisorError::NotRunning);
        }
        let expected_gen = inst.core_generation;
        inst.client.select_proxy(group, node).await?;
        self.ensure_running_generation(expected_gen).await?;
        let proxies = inst.client.proxies().await?;
        self.ensure_running_generation(expected_gen).await?;
        Ok(SelectionOutcome {
            core_generation: expected_gen,
            proxies,
        })
    }

    async fn ensure_running_generation(&self, expected: Uuid) -> Result<(), SupervisorError> {
        match self.running.as_ref() {
            Some(inst) if inst.core_generation == expected => Ok(()),
            _ => Err(SupervisorError::Unhealthy {
                detail: "core_generation changed during control request".to_string(),
            }),
        }
    }

    fn check_child_alive(&mut self, expected: Uuid) -> Result<(), SupervisorError> {
        match self.running.as_mut() {
            Some(inst) if inst.core_generation == expected => match inst.child.try_wait() {
                Ok(None) => Ok(()),
                Ok(Some(status)) => Err(SupervisorError::Unhealthy {
                    detail: format!("core exited with status {status}"),
                }),
                Err(e) => Err(SupervisorError::Unhealthy {
                    detail: format!("core try_wait failed: {e}"),
                }),
            },
            _ => Err(SupervisorError::Unhealthy {
                detail: "core_generation is no longer current".to_string(),
            }),
        }
    }

    async fn kill_and_wait_checked(
        &self,
        inst: &mut RunningInstance,
    ) -> Result<(), SupervisorError> {
        // Already-exited children only need reaping; simulated stop timeouts must not block that.
        if matches!(inst.child.try_wait(), Ok(Some(_))) {
            return kill_and_wait(inst, self.options.stop_timeout).await;
        }
        if fault_counter_hit(&self.options, CounterKind::StopWaitTimeouts) {
            return Err(SupervisorError::CleanupFailed {
                detail: "injected stop wait timeout (test fault hook)".to_string(),
            });
        }
        kill_and_wait(inst, self.options.stop_timeout).await
    }

    fn drop_waited_instance(&self, inst: RunningInstance) {
        self.runtime_store
            .unprotect_generation(&inst.config_generation);
        drop(inst);
    }

    async fn drain_failed_cleanup(&mut self) -> Result<(), SupervisorError> {
        let pending = std::mem::take(&mut self.failed_cleanup);
        for mut inst in pending {
            if self.kill_and_wait_checked(&mut inst).await.is_ok() {
                self.drop_waited_instance(inst);
            } else {
                self.failed_cleanup.push(inst);
            }
        }
        if self.failed_cleanup.is_empty() {
            Ok(())
        } else {
            Err(SupervisorError::CleanupFailed {
                detail: format!(
                    "{} old core process(es) are not yet waited; refusing replacement spawn",
                    self.failed_cleanup.len()
                ),
            })
        }
    }

    async fn apply_explicit_stop_status(&self) -> CoreStatus {
        let pending_recovery_error = load_runtime_state_off(self.runtime_store.clone())
            .await
            .ok()
            .and_then(|st| st.pending)
            .and_then(|p| p.recovery_error)
            .is_some();
        if pending_recovery_error || !self.failed_cleanup.is_empty() {
            // Core processes were stopped, but an unrecovered failure must remain visible.
            return self.update_status(|s| {
                s.state = CoreState::Crashed {
                    last_core_generation: s.last_core_generation.clone(),
                };
                s.desired_running = false;
                s.pid = None;
                if s.last_error.is_none() {
                    s.last_error = Some(
                        "core stopped; unrecovered pending recovery_error retained".to_string(),
                    );
                }
            });
        }
        self.update_status(|s| {
            s.state = CoreState::Stopped;
            s.desired_running = false;
            s.pid = None;
            s.last_error = None;
        })
    }

    async fn stop_running_internal(&mut self) -> Result<(), SupervisorError> {
        if let Some(mut inst) = self.running.take() {
            let old_gen = inst.core_generation;
            let old_str = old_gen.to_string();
            let old_pid = inst.pid;
            self.update_status(|s| {
                s.state = CoreState::Stopping {
                    core_generation: old_str.clone(),
                };
                s.last_core_generation = Some(old_str.clone());
                s.pid = Some(old_pid);
            });
            self.emit(
                old_gen,
                CoreRuntimeEventKind::StateChanged(self.read_status().state.clone()),
            );
            match self.kill_and_wait_checked(&mut inst).await {
                Ok(()) => {
                    self.drop_waited_instance(inst);
                    self.emit(old_gen, CoreRuntimeEventKind::Stopped);
                }
                Err(e) => {
                    self.failed_cleanup.push(inst);
                    self.desired_running = false;
                    self.update_status(|s| {
                        s.state = CoreState::Crashed {
                            last_core_generation: Some(old_str.clone()),
                        };
                        s.desired_running = false;
                        s.pid = Some(old_pid);
                    });
                    let _ = self.drain_failed_cleanup().await;
                    return Err(e);
                }
            }
        }
        self.drain_failed_cleanup().await
    }

    async fn run_candidate(
        &mut self,
        input: CandidateInput,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        input
            .settings
            .validate()
            .map_err(ConfigError::InvalidSettings)?;
        let state = load_runtime_state_off(self.runtime_store.clone()).await?;
        let previous_active = state.active_config_generation.clone();
        let prev_meta = state.committed_metadata.clone();
        let operation_id = Uuid::new_v4().to_string();

        let can_hot = self.options.hot_reload
            && self.running.is_some()
            && previous_active.is_some()
            && prev_meta
                .as_ref()
                .map(|m| m.actual_controller_port)
                .unwrap_or(0)
                == input.settings.controller_port
            && input.settings.controller_port
                == self
                    .running
                    .as_ref()
                    .map(|r| r.controller_port)
                    .unwrap_or(0);

        if can_hot {
            return self
                .run_hot_candidate(input, previous_active, prev_meta, operation_id, cancel)
                .await;
        }
        self.run_spawn_candidate(input, previous_active, operation_id, cancel)
            .await
    }

    async fn run_hot_candidate(
        &mut self,
        input: CandidateInput,
        previous_active: Option<String>,
        _prev_meta: Option<crate::transaction::CommittedMetadata>,
        operation_id: String,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        let (running_mixed, ctrl_port, client, core_gen) = self
            .running
            .as_ref()
            .map(|r| {
                (
                    r.mixed_port,
                    r.controller_port,
                    r.client.clone(),
                    r.core_generation,
                )
            })
            .ok_or(SupervisorError::NotRunning)?;
        let mixed_port = if input.settings.mixed_port == running_mixed {
            running_mixed
        } else {
            let mut excluded = HashSet::new();
            excluded.insert(running_mixed);
            next_free_port_with_retry(input.settings.mixed_port.max(1024), ctrl_port, &excluded)
                .await
                .map_err(|e| SupervisorError::NoAvailablePort {
                    detail: e.to_string(),
                })?
        };
        let mut attempt_settings = input.settings.clone();
        attempt_settings.mixed_port = mixed_port;
        attempt_settings.controller_port = ctrl_port;
        let source_yaml = input.source_yaml.clone();
        let merge_yaml = input.merge_yaml.clone();
        let runtime_store = self.runtime_store.clone();
        let local_secret = self.local_secret.clone();
        let pending_op_id = operation_id.clone();
        let prev_active_for_task = previous_active.clone();
        let profile_id_for_task = input.profile_id.clone();
        let source_rev_for_task = input.source_revision.clone();
        let settings_rev_for_task = input.settings_revision;
        let op_seq_for_task = input.op_seq;
        let settings_snap_for_pending = input.settings.clone();
        #[cfg(test)]
        let probe_hook = self.options.fault_hooks.candidate_prep_probe.clone();
        let (config_gen, final_path) =
            run_supervisor_blocking(move || -> Result<(String, PathBuf), SupervisorError> {
                let (semantic, _notices, merge_hash) = generate_semantic_candidate(
                    source_yaml.as_deref(),
                    merge_yaml.as_deref(),
                    &attempt_settings,
                    &ParseLimits::default(),
                )?;
                let final_bytes = inject_host_runtime(&semantic, ctrl_port, &local_secret)?;
                let (config_gen, final_path, sha) =
                    runtime_store.prepare_generation_files(&semantic, &final_bytes)?;
                let pending = PendingOperation {
                    operation_id: pending_op_id,
                    op_seq: op_seq_for_task,
                    config_generation: config_gen.clone(),
                    previous_active: prev_active_for_task,
                    config_sha256: sha,
                    profile_id: profile_id_for_task,
                    source_revision: source_rev_for_task,
                    settings_revision: settings_rev_for_task,
                    core_settings_snapshot: settings_snap_for_pending,
                    actual_mixed_port: mixed_port,
                    actual_controller_port: ctrl_port,
                    merge_hash,
                    recovery_error: None,
                };
                runtime_store.begin_applying(pending)?;
                #[cfg(test)]
                invoke_candidate_prep_probe(&probe_hook);
                Ok((config_gen, final_path))
            })
            .await?;

        let before_fp = self.runtime_fingerprint(&client).await;

        let apply_outcome = tokio::select! {
            _ = cancel.cancelled() => HotApplyOutcome::Cancelled,
            out = async {
                match timeout(
                    self.options.verify_timeout.max(Duration::from_secs(5)),
                    client.reload_configs(&final_path, true),
                )
                .await
                {
                    Ok(Ok(())) => match self
                        .verify_runtime(
                            &client,
                            core_gen,
                            mixed_port,
                            &input.settings,
                            self.options.verify_timeout,
                            &cancel,
                        )
                        .await
                    {
                        Ok(()) => HotApplyOutcome::Verified,
                        Err(_) if cancel.is_cancelled() => HotApplyOutcome::Cancelled,
                        Err(e) => HotApplyOutcome::VerifyFailed(e.to_string()),
                    },
                    Ok(Err(api_err)) => {
                        if cancel.is_cancelled() {
                            HotApplyOutcome::Cancelled
                        } else if api_err.status().is_some() {
                            HotApplyOutcome::Non2xxRejected(api_err)
                        } else {
                            HotApplyOutcome::TransportOrTimeout(api_err.to_string())
                        }
                    }
                    Err(_) => {
                        if cancel.is_cancelled() {
                            HotApplyOutcome::Cancelled
                        } else {
                            HotApplyOutcome::TransportOrTimeout("PUT /configs timed out".to_string())
                        }
                    }
                }
            } => out,
        };

        match apply_outcome {
            HotApplyOutcome::Verified => {
                if cancel.is_cancelled() || self.check_child_alive(core_gen).is_err() {
                    return self
                        .finish_failed_hot_apply(
                            ApplyFailureKind::Verify,
                            "core became unavailable before commit".to_string(),
                            &HotFailureCtx {
                                before_fp: &before_fp,
                                client: &client,
                                core_gen,
                                operation_id: &operation_id,
                                config_gen: &config_gen,
                                cancelled: false,
                            },
                        )
                        .await;
                }
                let committed = match self.commit_candidate_active(&config_gen).await {
                    Ok(c) => c,
                    Err(e) => {
                        return self
                            .finish_failed_hot_apply(
                                ApplyFailureKind::Verify,
                                format!("state commit failed: {e}"),
                                &HotFailureCtx {
                                    before_fp: &before_fp,
                                    client: &client,
                                    core_gen,
                                    operation_id: &operation_id,
                                    config_gen: &config_gen,
                                    cancelled: false,
                                },
                            )
                            .await;
                    }
                };
                let prune_warning = committed.maintenance_warning.clone();
                self.apply_committed_hot_runtime(&config_gen, mixed_port, ctrl_port, core_gen);
                self.emit(
                    core_gen,
                    CoreRuntimeEventKind::ConfigCommitted {
                        config_generation: config_gen,
                    },
                );
                self.apply_post_commit_metadata(PostCommitMeta {
                    snapshot: &input.settings,
                    actual_mixed: mixed_port,
                    actual_ctrl: ctrl_port,
                    profile_id: input.profile_id.as_deref(),
                    source_revision: input.source_revision.as_deref(),
                    prune_warning,
                })
                .await;
                Ok(self.read_status())
            }
            HotApplyOutcome::Cancelled => {
                self.finish_failed_hot_apply(
                    ApplyFailureKind::Verify,
                    "apply cancelled by caller".to_string(),
                    &HotFailureCtx {
                        before_fp: &before_fp,
                        client: &client,
                        core_gen,
                        operation_id: &operation_id,
                        config_gen: &config_gen,
                        cancelled: true,
                    },
                )
                .await
            }
            outcome => {
                let mapped = match outcome {
                    HotApplyOutcome::Non2xxRejected(e) => {
                        Some((ApplyFailureKind::Non2xx, e.to_string()))
                    }
                    HotApplyOutcome::TransportOrTimeout(s) => {
                        Some((ApplyFailureKind::Transport, s))
                    }
                    HotApplyOutcome::VerifyFailed(s) => Some((ApplyFailureKind::Verify, s)),
                    HotApplyOutcome::Verified | HotApplyOutcome::Cancelled => None,
                };
                let Some((kind, detail)) = mapped else {
                    return Err(SupervisorError::Unhealthy {
                        detail: "unexpected hot apply outcome".to_string(),
                    });
                };
                self.finish_failed_hot_apply(
                    kind,
                    detail,
                    &HotFailureCtx {
                        before_fp: &before_fp,
                        client: &client,
                        core_gen,
                        operation_id: &operation_id,
                        config_gen: &config_gen,
                        cancelled: false,
                    },
                )
                .await
            }
        }
    }

    fn apply_committed_hot_runtime(
        &mut self,
        config_gen: &str,
        mixed_port: u16,
        ctrl_port: u16,
        core_gen: Uuid,
    ) {
        let previous_cfg = if let Some(inst) = self.running.as_mut() {
            let old = std::mem::replace(&mut inst.config_generation, config_gen.to_string());
            inst.mixed_port = mixed_port;
            inst.controller_port = ctrl_port;
            Some(old)
        } else {
            None
        };
        if let Some(old_id) = previous_cfg
            && old_id != config_gen
        {
            self.runtime_store.protect_generation(config_gen);
            self.runtime_store.unprotect_generation(&old_id);
        }
        self.update_status(|s| {
            s.state = CoreState::Running {
                core_generation: core_gen.to_string(),
            };
            s.active_config_generation = Some(config_gen.to_string());
            s.mixed_port = Some(mixed_port);
            s.controller_port = Some(ctrl_port);
            s.last_error = None;
        });
    }

    async fn finish_failed_hot_apply(
        &mut self,
        kind: ApplyFailureKind,
        detail: String,
        ctx: &HotFailureCtx<'_>,
    ) -> Result<CoreStatus, SupervisorError> {
        let HotFailureCtx {
            before_fp: _,
            client,
            core_gen,
            operation_id,
            config_gen,
            cancelled,
        } = *ctx;
        let clean_detail = redact_for_error(&detail, &self.local_secret);

        // Direct Reject is only valid for a non-2xx apply that provably left runtime unchanged.
        let unchanged_non2xx = if kind == ApplyFailureKind::Non2xx
            && !cancelled
            && ctx.before_fp.is_some()
            && self.check_child_alive(core_gen).is_ok()
        {
            matches!(self.runtime_fingerprint(client).await, Some(after) if Some(&after) == ctx.before_fp.as_ref())
        } else {
            false
        };

        if unchanged_non2xx {
            let state = finish_without_commit_off(
                self.runtime_store.clone(),
                operation_id.to_string(),
                Some(config_gen.to_string()),
                OperationStatus::Rejected,
                Some(clean_detail.clone()),
            )
            .await?;
            self.update_status(|s| {
                s.active_config_generation = state.active_config_generation;
                s.last_error = Some(clean_detail.clone());
            });
            self.emit(
                core_gen,
                CoreRuntimeEventKind::ConfigRejected {
                    error: clean_detail.clone(),
                },
            );
            return Err(SupervisorError::Unhealthy {
                detail: format!("candidate rejected; last-known-good preserved: {clean_detail}"),
            });
        }

        // Partial effect, transport ambiguity, or post-204 verify failure: must restore previous active.
        let rb_cancel = CancellationToken::new();
        match self.rollback_previous_runtime(core_gen, &rb_cancel).await {
            Ok(current_core_gen) => {
                let state = finish_without_commit_off(
                    self.runtime_store.clone(),
                    operation_id.to_string(),
                    Some(config_gen.to_string()),
                    OperationStatus::RolledBack,
                    Some(clean_detail.clone()),
                )
                .await?;
                let running_fields = self.running.as_ref().map(|r| {
                    (
                        r.pid,
                        r.mixed_port,
                        r.controller_port,
                        r.core_generation.to_string(),
                    )
                });
                self.update_status(|s| {
                    s.state = CoreState::Running {
                        core_generation: running_fields
                            .as_ref()
                            .map(|f| f.3.clone())
                            .unwrap_or_else(|| current_core_gen.to_string()),
                    };
                    s.active_config_generation = state.active_config_generation.clone();
                    if let Some((pid, mixed, ctrl, _)) = &running_fields {
                        s.pid = Some(*pid);
                        s.mixed_port = Some(*mixed);
                        s.controller_port = Some(*ctrl);
                    }
                    s.last_error = Some(clean_detail.clone());
                });
                self.emit(
                    current_core_gen,
                    CoreRuntimeEventKind::ConfigRolledBack {
                        error: clean_detail.clone(),
                    },
                );
                if cancelled {
                    Err(SupervisorError::Cancelled)
                } else {
                    Err(SupervisorError::Unhealthy {
                        detail: format!(
                            "candidate failed and was rolled back to last-known-good: {clean_detail}"
                        ),
                    })
                }
            }
            Err(rb_err) => {
                let msg = format!("{clean_detail}; rollback failed: {rb_err}");
                set_recovery_error_off(
                    self.runtime_store.clone(),
                    config_gen.to_string(),
                    msg.to_string(),
                )
                .await;
                self.mark_crashed(core_gen, &msg);
                Err(SupervisorError::Crashed { detail: msg })
            }
        }
    }

    async fn runtime_fingerprint(&self, client: &LocalTransport) -> Option<String> {
        let cfg = timeout(Duration::from_secs(3), client.configs())
            .await
            .ok()?
            .ok()?;
        let mut proxies = timeout(Duration::from_secs(3), client.proxies())
            .await
            .ok()?
            .ok()?;
        for p in proxies.proxies.values_mut() {
            p.history.clear();
        }
        let rules = timeout(Duration::from_secs(3), client.rules())
            .await
            .ok()?
            .ok()?;
        serde_json::to_string(&(&cfg, &proxies, &rules)).ok()
    }

    async fn rollback_previous_runtime(
        &mut self,
        expected_core_gen: Uuid,
        cancel: &CancellationToken,
    ) -> Result<Uuid, SupervisorError> {
        let runtime_store_for_rollback = self.runtime_store.clone();
        let (prev_active, prev_meta, prev_path) = run_supervisor_blocking(
            move || -> Result<(String, crate::transaction::CommittedMetadata, PathBuf), SupervisorError> {
                let prev_state = runtime_store_for_rollback.load_state()?;
                let prev_active = prev_state
                    .active_config_generation
                    .clone()
                    .ok_or(SupervisorError::NotRunning)?;
                let prev_sha = prev_state.active_config_sha256.clone().unwrap_or_default();
                let prev_meta = prev_state
                    .committed_metadata
                    .clone()
                    .ok_or(SupervisorError::Runtime(
                        crate::error::RuntimeError::PendingMismatch,
                    ))?;
                let prev_path = runtime_store_for_rollback.verify_generation(&prev_active, &prev_sha)?;
                Ok((prev_active, prev_meta, prev_path))
            },
        )
        .await?;
        let prev_mixed = prev_meta.actual_mixed_port;
        let prev_ctrl = prev_meta.actual_controller_port;

        let can_reload_in_place = self.check_child_alive(expected_core_gen).is_ok()
            && self
                .running
                .as_ref()
                .map(|r| r.core_generation == expected_core_gen && r.controller_port == prev_ctrl)
                .unwrap_or(false);
        if can_reload_in_place && let Some(running) = self.running.as_ref() {
            let client = running.client.clone();
            if matches!(
                timeout(
                    self.options.verify_timeout.max(Duration::from_secs(5)),
                    client.reload_configs(&prev_path, true),
                )
                .await,
                Ok(Ok(()))
            ) && self
                .verify_runtime(
                    &client,
                    expected_core_gen,
                    prev_mixed,
                    &prev_meta.core_settings_snapshot,
                    self.options.verify_timeout.max(Duration::from_secs(5)),
                    cancel,
                )
                .await
                .is_ok()
            {
                if let Some(inst) = self.running.as_mut() {
                    inst.config_generation = prev_active.clone();
                    inst.mixed_port = prev_mixed;
                }
                self.update_status(|s| {
                    s.active_config_generation = Some(prev_active.clone());
                    s.mixed_port = Some(prev_mixed);
                    s.controller_port = Some(prev_ctrl);
                });
                return Ok(expected_core_gen);
            }
        }

        // Controller changed, process died, or rollback reload failed: kill + wait then restart previous active.
        self.stop_running_internal().await?;
        let st = self.restart_committed_active(cancel.clone()).await?;
        Ok(st
            .last_core_generation
            .and_then(|g| g.parse::<Uuid>().ok())
            .unwrap_or(expected_core_gen))
    }

    async fn run_spawn_candidate(
        &mut self,
        input: CandidateInput,
        previous_active: Option<String>,
        operation_id: String,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        let mut failed_ports = HashSet::new();
        let max_attempts = self.max_attempts();
        let mut last_error: Option<String> = None;
        let mut last_core_gen = Uuid::new_v4();

        for attempt in 0..max_attempts {
            if cancel.is_cancelled() {
                let _ = finish_without_commit_off(
                    self.runtime_store.clone(),
                    operation_id.clone(),
                    None,
                    OperationStatus::Failed,
                    None,
                )
                .await;
                self.restore_status_after_cancel().await;
                return Err(SupervisorError::Cancelled);
            }
            let (mixed_port, ctrl_port) = match select_port_pair_async(
                input.settings.mixed_port,
                input.settings.controller_port,
                failed_ports.clone(),
            )
            .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    let msg = format!("port selection failed: {e}");
                    if let Ok(st) = load_runtime_state_off(self.runtime_store.clone()).await
                        && let Some(p) = st.pending
                    {
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            p.config_generation.to_string(),
                            msg.to_string(),
                        )
                        .await;
                    }
                    self.desired_running = false;
                    self.mark_crashed(last_core_gen, &msg);
                    return Err(SupervisorError::NoAvailablePort { detail: msg });
                }
            };
            let mut attempt_settings = input.settings.clone();
            attempt_settings.mixed_port = mixed_port;
            attempt_settings.controller_port = ctrl_port;
            let source_yaml = input.source_yaml.clone();
            let merge_yaml = input.merge_yaml.clone();
            let runtime_store = self.runtime_store.clone();
            let local_secret = self.local_secret.clone();
            let pending_op_id = operation_id.clone();
            let prev_active_for_task = previous_active.clone();
            let profile_id_for_task = input.profile_id.clone();
            let source_rev_for_task = input.source_revision.clone();
            let settings_rev_for_task = input.settings_revision;
            let op_seq_for_task = input.op_seq;
            let settings_snap_for_pending = input.settings.clone();
            #[cfg(test)]
            let probe_hook = self.options.fault_hooks.candidate_prep_probe.clone();
            let (config_gen, final_path) =
                run_supervisor_blocking(move || -> Result<(String, PathBuf), SupervisorError> {
                    let (semantic, _notices, merge_hash) = generate_semantic_candidate(
                        source_yaml.as_deref(),
                        merge_yaml.as_deref(),
                        &attempt_settings,
                        &ParseLimits::default(),
                    )?;
                    let final_bytes = inject_host_runtime(&semantic, ctrl_port, &local_secret)?;
                    let (config_gen, final_path, sha) =
                        runtime_store.prepare_generation_files(&semantic, &final_bytes)?;
                    let pending = PendingOperation {
                        operation_id: pending_op_id,
                        op_seq: op_seq_for_task,
                        config_generation: config_gen.clone(),
                        previous_active: prev_active_for_task,
                        config_sha256: sha,
                        profile_id: profile_id_for_task,
                        source_revision: source_rev_for_task,
                        settings_revision: settings_rev_for_task,
                        core_settings_snapshot: settings_snap_for_pending,
                        actual_mixed_port: mixed_port,
                        actual_controller_port: ctrl_port,
                        merge_hash,
                        recovery_error: None,
                    };
                    runtime_store.begin_applying(pending)?;
                    #[cfg(test)]
                    invoke_candidate_prep_probe(&probe_hook);
                    Ok((config_gen, final_path))
                })
                .await?;

            if let Err(e) = self.stop_running_internal().await {
                let msg = e.to_string();
                set_recovery_error_off(
                    self.runtime_store.clone(),
                    config_gen.to_string(),
                    msg.to_string(),
                )
                .await;
                return Err(e);
            }

            let core_gen = Uuid::new_v4();
            last_core_gen = core_gen;
            self.update_status(|s| {
                s.state = CoreState::Starting {
                    core_generation: core_gen.to_string(),
                };
                s.desired_running = true;
                s.last_core_generation = Some(core_gen.to_string());
            });
            self.emit(
                core_gen,
                CoreRuntimeEventKind::StateChanged(self.read_status().state.clone()),
            );

            match self
                .spawn_and_ready(&SpawnSpec {
                    final_path: &final_path,
                    mixed_port,
                    ctrl_port,
                    expected: &input.settings,
                    config_generation: &config_gen,
                    core_gen,
                    cancel: &cancel,
                })
                .await
            {
                Ok(inst) => {
                    if cancel.is_cancelled() {
                        let mut inst = inst;
                        if self.kill_and_wait_checked(&mut inst).await.is_ok() {
                            self.drop_waited_instance(inst);
                            let _ = finish_without_commit_off(
                                self.runtime_store.clone(),
                                operation_id.clone(),
                                Some(config_gen.clone()),
                                OperationStatus::Failed,
                                Some("start cancelled after spawn".to_string()),
                            )
                            .await;
                            self.restore_status_after_cancel().await;
                            return Err(SupervisorError::Cancelled);
                        }
                        self.failed_cleanup.push(inst);
                        let msg =
                            "start cancelled but candidate child wait was unconfirmed".to_string();
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            config_gen.to_string(),
                            msg.to_string(),
                        )
                        .await;
                        self.desired_running = false;
                        self.mark_crashed(core_gen, &msg);
                        return Err(SupervisorError::Crashed { detail: msg });
                    }
                    let committed = match self.commit_candidate_active(&config_gen).await {
                        Ok(c) => c,
                        Err(e) => {
                            return self.handle_pre_commit_failure(&config_gen, inst, e).await;
                        }
                    };
                    let prune_warning = committed.maintenance_warning.clone();
                    let mixed_port = inst.mixed_port;
                    let ctrl_port = inst.controller_port;
                    // Point of no return: install verified running instance before metadata writes.
                    self.install_running_instance(inst, &committed, true);
                    self.emit(
                        core_gen,
                        CoreRuntimeEventKind::ConfigCommitted {
                            config_generation: config_gen.clone(),
                        },
                    );
                    self.apply_post_commit_metadata(PostCommitMeta {
                        snapshot: &input.settings,
                        actual_mixed: mixed_port,
                        actual_ctrl: ctrl_port,
                        profile_id: input.profile_id.as_deref(),
                        source_revision: input.source_revision.as_deref(),
                        prune_warning,
                    })
                    .await;
                    return Ok(self.read_status());
                }
                Err(err) => {
                    last_error = Some(err.error.to_string());
                    // Check cleanup failure BEFORE cancellation: never clear pending or hide Crashed.
                    if err.cleanup_failed || !self.failed_cleanup.is_empty() {
                        let msg = format!(
                            "candidate cleanup incomplete; refusing replacement spawn and retaining pending: {}",
                            err.error
                        );
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            config_gen.to_string(),
                            msg.to_string(),
                        )
                        .await;
                        self.desired_running = false;
                        self.mark_crashed(core_gen, &msg);
                        return Err(SupervisorError::Crashed { detail: msg });
                    }
                    if err.cancelled || cancel.is_cancelled() {
                        let _ = finish_without_commit_off(
                            self.runtime_store.clone(),
                            operation_id.clone(),
                            Some(config_gen.clone()),
                            OperationStatus::Failed,
                            None,
                        )
                        .await;
                        self.restore_status_after_cancel().await;
                        return Err(SupervisorError::Cancelled);
                    }
                    if err.retryable_port && attempt + 1 < max_attempts {
                        failed_ports.insert(mixed_port);
                        failed_ports.insert(ctrl_port);
                        let d = self
                            .options
                            .readiness_interval
                            .min(Duration::from_millis(500));
                        tokio::select! {
                            _ = sleep(d) => {}
                            _ = cancel.cancelled() => {
                                let _ = finish_without_commit_off(
                                    self.runtime_store.clone(),
                                    operation_id.clone(),
                                    Some(config_gen.clone()),
                                    OperationStatus::Failed,
                                    None,
                                )
                                .await;
                                self.restore_status_after_cancel().await;
                                return Err(SupervisorError::Cancelled);
                            }
                        }
                        continue;
                    }

                    // Non-port-retryable failure or attempts exhausted.
                    if previous_active.is_some() {
                        match self.restart_committed_active(cancel.clone()).await {
                            Ok(_) => {
                                finish_without_commit_off(
                                    self.runtime_store.clone(),
                                    operation_id.clone(),
                                    Some(config_gen.clone()),
                                    OperationStatus::RolledBack,
                                    last_error.clone(),
                                )
                                .await?;
                                return Err(SupervisorError::StartupFailed {
                                    attempts: attempt + 1,
                                    detail: format!(
                                        "candidate failed; restored previous active: {}",
                                        last_error.clone().unwrap_or_default()
                                    ),
                                });
                            }
                            Err(restore_err) => {
                                let msg = format!(
                                    "{}; restore of previous active failed: {}",
                                    last_error.clone().unwrap_or_default(),
                                    restore_err
                                );
                                set_recovery_error_off(
                                    self.runtime_store.clone(),
                                    config_gen.to_string(),
                                    msg.to_string(),
                                )
                                .await;
                                self.mark_crashed(core_gen, &msg);
                                return Err(SupervisorError::Crashed { detail: msg });
                            }
                        }
                    } else {
                        let msg = last_error
                            .clone()
                            .unwrap_or_else(|| "bootstrap failed".to_string());
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            config_gen.to_string(),
                            msg.to_string(),
                        )
                        .await;
                        self.mark_crashed(core_gen, &msg);
                        return Err(SupervisorError::Crashed { detail: msg });
                    }
                }
            }
        }

        let detail = last_error.unwrap_or_else(|| "no candidate attempts ran".to_string());
        self.mark_crashed(last_core_gen, &detail);
        Err(SupervisorError::Crashed { detail })
    }

    async fn verify_runtime(
        &mut self,
        client: &LocalTransport,
        core_gen: Uuid,
        expected_mixed_port: u16,
        settings: &CoreSettingsSnapshot,
        verify_timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<(), SupervisorError> {
        let deadline = Instant::now() + verify_timeout;
        loop {
            if cancel.is_cancelled() {
                return Err(SupervisorError::Cancelled);
            }
            if let Some(running) = self.running.as_ref()
                && running.core_generation == core_gen
            {
                self.check_child_alive(core_gen)?;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SupervisorError::Unhealthy {
                    detail: "configuration verify timed out".to_string(),
                });
            }
            let probe_budget = PROBE_REQUEST_TIMEOUT.min(remaining);
            let version_ok = matches!(timeout(probe_budget, client.version()).await, Ok(Ok(_)));
            if version_ok && let Ok(Ok(configs)) = timeout(probe_budget, client.configs()).await {
                let ports_match = configs.mixed_port == expected_mixed_port;
                let mode_match = configs.mode.eq_ignore_ascii_case(&settings.mode);
                let lan_match = configs.allow_lan == settings.allow_lan;
                if ports_match && mode_match && lan_match && !configs.tun.enable {
                    return Ok(());
                }
            }
            let step = self
                .options
                .readiness_interval
                .min(deadline.saturating_duration_since(Instant::now()));
            if !step.is_zero() {
                tokio::select! {
                    _ = sleep(step) => {}
                    _ = cancel.cancelled() => return Err(SupervisorError::Cancelled),
                }
            }
        }
    }

    async fn restart_or_bootstrap(
        &mut self,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        let has_active = load_runtime_state_off(self.runtime_store.clone())
            .await?
            .active_config_generation
            .is_some();
        if has_active {
            self.restart_committed_active(cancel).await
        } else {
            let settings = self.settings_snapshot_fallback();
            self.run_candidate(CandidateInput::bootstrap(settings), cancel)
                .await
        }
    }

    async fn restart_committed_active(
        &mut self,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        self.restart_committed_active_policy(cancel, true).await
    }

    async fn restart_committed_active_policy(
        &mut self,
        cancel: CancellationToken,
        mark_failure: bool,
    ) -> Result<CoreStatus, SupervisorError> {
        if let Err(e) = self.stop_running_internal().await {
            self.desired_running = false;
            self.update_status(|s| {
                s.state = CoreState::Crashed {
                    last_core_generation: self
                        .failed_cleanup
                        .last()
                        .map(|i| i.core_generation.to_string())
                        .or_else(|| s.last_core_generation.clone()),
                };
                s.desired_running = false;
            });
            return Err(e);
        }
        let runtime_store_for_restart = self.runtime_store.clone();
        let (active_gen, active_path, committed_bytes, meta) = run_supervisor_blocking(
            move || -> Result<(String, PathBuf, Vec<u8>, Option<crate::transaction::CommittedMetadata>), SupervisorError> {
                let state = runtime_store_for_restart.load_state()?;
                let active_gen = state
                    .active_config_generation
                    .clone()
                    .ok_or(SupervisorError::NotRunning)?;
                let sha = state.active_config_sha256.clone().unwrap_or_default();
                let active_path = runtime_store_for_restart.verify_generation(&active_gen, &sha)?;
                let committed_bytes = runtime_store_for_restart.read_generation(&active_gen)?;
                let meta = state.committed_metadata.clone();
                Ok((active_gen, active_path, committed_bytes, meta))
            },
        )
        .await?;
        let requested_mixed = meta
            .as_ref()
            .map(|m| m.actual_mixed_port)
            .unwrap_or_else(|| self.settings_snapshot_fallback().mixed_port);
        let requested_ctrl = meta
            .as_ref()
            .map(|m| m.actual_controller_port)
            .unwrap_or_else(|| self.settings_snapshot_fallback().controller_port);
        let expected_snapshot = meta
            .as_ref()
            .map(|m| m.core_settings_snapshot.clone())
            .unwrap_or_else(|| self.settings_snapshot_fallback());

        let mut failed_ports = HashSet::new();
        let max_attempts = self.max_attempts();
        let mut last_detail = String::from("committed active start failed");
        let mut last_core_gen = Uuid::new_v4();
        let mut last_gen_for_recovery = active_gen.clone();
        let mut pending_op: Option<(String, String)> = None;

        for attempt in 0..max_attempts {
            if cancel.is_cancelled() {
                return Err(self.cancel_restart_cleanup(&mut pending_op).await);
            }
            let (mixed_port, ctrl_port) =
                match select_port_pair_async(requested_mixed, requested_ctrl, failed_ports.clone())
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        last_detail = format!("port selection failed: {e}");
                        break;
                    }
                };
            let ports_unchanged = mixed_port == requested_mixed && ctrl_port == requested_ctrl;

            let (gen_for_spawn, final_path, is_new_config) = if ports_unchanged {
                (active_gen.clone(), active_path.clone(), false)
            } else {
                let runtime_store_for_port = self.runtime_store.clone();
                let committed_for_port = committed_bytes.clone();
                let secret_for_port = self.local_secret.clone();
                let meta_for_port = meta.clone();
                let active_for_port = active_gen.clone();
                let expected_for_port = expected_snapshot.clone();
                let (port_op_id, new_gen, path) = run_supervisor_blocking(
                    move || -> Result<(String, String, PathBuf), SupervisorError> {
                        let (semantic, final_bytes) = final_bytes_with_ports(
                            &committed_for_port,
                            mixed_port,
                            ctrl_port,
                            &secret_for_port,
                        )?;
                        let (new_gen, path, new_sha) = runtime_store_for_port
                            .prepare_generation_files(&semantic, &final_bytes)?;
                        // Port-only recovery preserves all prior committed identity metadata.
                        let port_op_id = Uuid::new_v4().to_string();
                        let pending = PendingOperation {
                            operation_id: port_op_id.clone(),
                            op_seq: meta_for_port.as_ref().map(|m| m.op_seq).unwrap_or(1),
                            config_generation: new_gen.clone(),
                            previous_active: Some(active_for_port),
                            config_sha256: new_sha,
                            profile_id: meta_for_port.as_ref().and_then(|m| m.profile_id.clone()),
                            source_revision: meta_for_port
                                .as_ref()
                                .and_then(|m| m.source_revision.clone()),
                            settings_revision: meta_for_port
                                .as_ref()
                                .map(|m| m.settings_revision)
                                .unwrap_or(0),
                            core_settings_snapshot: meta_for_port
                                .as_ref()
                                .map(|m| m.core_settings_snapshot.clone())
                                .unwrap_or(expected_for_port),
                            actual_mixed_port: mixed_port,
                            actual_controller_port: ctrl_port,
                            merge_hash: meta_for_port.as_ref().and_then(|m| m.merge_hash.clone()),
                            recovery_error: None,
                        };
                        runtime_store_for_port.begin_applying(pending)?;
                        Ok((port_op_id, new_gen, path))
                    },
                )
                .await?;
                pending_op = Some((port_op_id, new_gen.clone()));
                (new_gen, path, true)
            };

            let core_gen = Uuid::new_v4();
            last_core_gen = core_gen;
            last_gen_for_recovery = gen_for_spawn.clone();
            self.update_status(|s| {
                s.state = CoreState::Starting {
                    core_generation: core_gen.to_string(),
                };
                s.desired_running = true;
                s.last_core_generation = Some(core_gen.to_string());
            });
            self.emit(
                core_gen,
                CoreRuntimeEventKind::StateChanged(self.read_status().state.clone()),
            );

            if !self.failed_cleanup.is_empty()
                && let Err(e) = self.drain_failed_cleanup().await
            {
                set_recovery_error_off(
                    self.runtime_store.clone(),
                    gen_for_spawn.clone(),
                    e.to_string(),
                )
                .await;
                return Err(SupervisorError::StartupFailed {
                    attempts: attempt + 1,
                    detail: e.to_string(),
                });
            }
            match self
                .spawn_and_ready(&SpawnSpec {
                    final_path: &final_path,
                    mixed_port,
                    ctrl_port,
                    expected: &expected_snapshot,
                    config_generation: &gen_for_spawn,
                    core_gen,
                    cancel: &cancel,
                })
                .await
            {
                Ok(mut inst) => {
                    if cancel.is_cancelled() {
                        let clean = self.cleanup_failed_spawn(inst).await;
                        if !clean || !self.failed_cleanup.is_empty() {
                            let msg =
                                "cancelled restart candidate cleanup was unconfirmed".to_string();
                            set_recovery_error_off(
                                self.runtime_store.clone(),
                                gen_for_spawn.to_string(),
                                msg.to_string(),
                            )
                            .await;
                            self.desired_running = false;
                            self.mark_crashed(core_gen, &msg);
                            return Err(SupervisorError::Crashed { detail: msg });
                        }
                        return Err(self.cancel_restart_cleanup(&mut pending_op).await);
                    }
                    inst.mixed_port = mixed_port;
                    inst.controller_port = ctrl_port;
                    if is_new_config {
                        let committed = match self.commit_candidate_active(&gen_for_spawn).await {
                            Ok(c) => c,
                            Err(e) => {
                                return self
                                    .handle_pre_commit_failure(&gen_for_spawn, inst, e)
                                    .await;
                            }
                        };
                        let prune_warning = committed.maintenance_warning.clone();
                        self.install_running_instance(inst, &committed, true);
                        self.apply_post_commit_metadata(PostCommitMeta {
                            snapshot: &expected_snapshot,
                            actual_mixed: mixed_port,
                            actual_ctrl: ctrl_port,
                            profile_id: meta.as_ref().and_then(|m| m.profile_id.as_deref()),
                            source_revision: meta
                                .as_ref()
                                .and_then(|m| m.source_revision.as_deref()),
                            prune_warning,
                        })
                        .await;
                    } else {
                        let committed = load_runtime_state_off(self.runtime_store.clone()).await?;
                        self.install_running_instance(inst, &committed, true);
                        self.apply_post_commit_metadata(PostCommitMeta {
                            snapshot: &expected_snapshot,
                            actual_mixed: mixed_port,
                            actual_ctrl: ctrl_port,
                            profile_id: meta.as_ref().and_then(|m| m.profile_id.as_deref()),
                            source_revision: meta
                                .as_ref()
                                .and_then(|m| m.source_revision.as_deref()),
                            prune_warning: None,
                        })
                        .await;
                    }
                    return Ok(self.read_status());
                }
                Err(err) => {
                    last_detail = err.error.to_string();
                    if err.cleanup_failed || !self.failed_cleanup.is_empty() {
                        last_detail = format!(
                            "failed candidate cleanup incomplete; refusing replacement spawn: {}",
                            err.error
                        );
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            gen_for_spawn.to_string(),
                            last_detail.to_string(),
                        )
                        .await;
                        break;
                    }
                    if err.cancelled || cancel.is_cancelled() {
                        return Err(self.cancel_restart_cleanup(&mut pending_op).await);
                    }
                    if err.retryable_port && attempt + 1 < max_attempts {
                        failed_ports.insert(mixed_port);
                        failed_ports.insert(ctrl_port);
                        tokio::select! {
                            _ = sleep(self.options.readiness_interval.min(Duration::from_millis(500))) => {}
                            _ = cancel.cancelled() => {
                                return Err(self.cancel_restart_cleanup(&mut pending_op).await);
                            }
                        }
                        continue;
                    }
                    break;
                }
            }
        }
        if mark_failure {
            set_recovery_error_off(
                self.runtime_store.clone(),
                last_gen_for_recovery.to_string(),
                last_detail.to_string(),
            )
            .await;
            self.mark_crashed(last_core_gen, &last_detail);
        }
        Err(SupervisorError::StartupFailed {
            attempts: max_attempts,
            detail: last_detail,
        })
    }

    fn settings_snapshot_fallback(&self) -> CoreSettingsSnapshot {
        self.settings_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    async fn spawn_and_ready(
        &mut self,
        spec: &SpawnSpec<'_>,
    ) -> Result<RunningInstance, AttemptError> {
        let SpawnSpec {
            final_path,
            mixed_port,
            ctrl_port,
            expected,
            config_generation,
            core_gen,
            cancel,
        } = *spec;
        let core_data_dir = canonical_or_absolute(&self.paths.core_data_dir()).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "resolve core data dir",
                self.paths.core_data_dir(),
                e,
            ))
        })?;
        std::fs::create_dir_all(&core_data_dir).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "create core data dir",
                &core_data_dir,
                e,
            ))
        })?;
        let core_data_dir = canonical_or_absolute(&core_data_dir).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "resolve core data dir",
                &core_data_dir,
                e,
            ))
        })?;

        let job = JobObject::create_kill_on_close()
            .map_err(|e| AttemptError::fatal(SupervisorError::job("create_kill_on_close", e)))?;

        copy_geo_bundle_files(self.options.core_path.clone(), core_data_dir.clone()).await;

        let client = LocalTransport::new(ctrl_port, self.local_secret.clone())
            .map_err(|e| AttemptError::fatal(SupervisorError::Api(e)))?
            .with_core_generation(core_gen);

        let config_path = canonical_or_absolute(final_path).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "resolve runtime config path",
                final_path,
                e,
            ))
        })?;
        let safe_paths = canonical_or_absolute(&self.paths.generations_dir()).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "resolve SAFE_PATHS dir",
                self.paths.generations_dir(),
                e,
            ))
        })?;

        let mut cmd = Command::new(&self.options.core_path);
        cmd.arg("-d")
            .arg(&core_data_dir)
            .arg("-f")
            .arg(&config_path)
            .env("SAFE_PATHS", &safe_paths)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false);
        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "spawn mihomo",
                &self.options.core_path,
                e,
            ))
        })?;
        let pid = child.id().unwrap_or(0);
        note_spawn_attempt(&self.options);

        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            let _ = child.start_kill();
            let _ = timeout(self.options.stop_timeout, child.wait()).await;
            return Err(AttemptError::fatal(SupervisorError::StartupFailed {
                attempts: 1,
                detail: "mihomo stdio pipes were not piped after spawn".to_string(),
            }));
        };
        let log_tasks = spawn_log_drain(
            stdout,
            stderr,
            self.paths.logs_dir(),
            vec![self.local_secret.clone()],
            self.options.log_max_file_bytes,
            self.options.log_max_backups,
        );

        // Own Child + Job together in RunningInstance immediately after spawn, BEFORE Job assignment.
        self.runtime_store.protect_generation(config_generation);
        let inst = RunningInstance {
            core_generation: core_gen,
            pid,
            child,
            job,
            client,
            mixed_port,
            controller_port: ctrl_port,
            config_generation: config_generation.to_string(),
            version: String::new(),
            logs: log_tasks.buffer,
            log_task: log_tasks.task,
        };

        #[cfg(windows)]
        let assign_result: std::io::Result<()> = (|| {
            if fault_counter_hit(&self.options, CounterKind::JobAssignmentFailures) {
                return Err(std::io::Error::other(
                    "injected job assignment failure (test hook)",
                ));
            }
            let raw = inst
                .child
                .raw_handle()
                .ok_or_else(|| std::io::Error::other("child raw process handle missing"))?;
            inst.job.assign_process(raw as usize)
        })();
        #[cfg(not(windows))]
        let assign_result: std::io::Result<()> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "job assignment unsupported",
        ));

        if let Err(e) = assign_result {
            let job_err = SupervisorError::job("assign_process", e);
            let clean = self.cleanup_failed_spawn(inst).await;
            if clean {
                return Err(AttemptError {
                    retryable_port: false,
                    cancelled: false,
                    cleanup_failed: false,
                    error: job_err,
                });
            }
            // Un-waited child + Job retained in failed_cleanup; block any replacement spawn.
            return Err(AttemptError {
                retryable_port: false,
                cancelled: false,
                cleanup_failed: true,
                error: SupervisorError::Crashed {
                    detail: format!(
                        "job assignment failed and child wait unconfirmed; retained for cleanup: {job_err}"
                    ),
                },
            });
        }

        let mut inst = inst;
        let deadline = Instant::now() + self.options.startup_timeout;
        loop {
            if cancel.is_cancelled() {
                let clean = self.cleanup_failed_spawn(inst).await;
                let _ = clean;
                return Err(AttemptError {
                    retryable_port: false,
                    cancelled: true,
                    cleanup_failed: !clean,
                    error: SupervisorError::Cancelled,
                });
            }
            match inst.child.try_wait() {
                Ok(Some(exit)) => {
                    let _ = inst.child.wait().await;
                    let _ = timeout(Duration::from_millis(400), &mut inst.log_task).await;
                    let summary = inst.logs.summary(30);
                    let retryable = looks_like_port_conflict(&summary);
                    let detail = format!(
                        "mihomo exited during startup with {exit}: {}",
                        if summary.is_empty() {
                            "<no logs>"
                        } else {
                            &summary
                        }
                    );
                    self.runtime_store
                        .unprotect_generation(&inst.config_generation);
                    drop(inst);
                    return Err(AttemptError {
                        retryable_port: retryable,
                        cancelled: false,
                        cleanup_failed: false,
                        error: SupervisorError::StartupFailed {
                            attempts: 1,
                            detail,
                        },
                    });
                }
                Ok(None) => {}
                Err(e) => {
                    let clean = self.cleanup_failed_spawn(inst).await;
                    let _ = clean;
                    return Err(AttemptError {
                        retryable_port: false,
                        cancelled: false,
                        cleanup_failed: !clean,
                        error: SupervisorError::io(
                            "try_wait child",
                            self.options.core_path.clone(),
                            e,
                        ),
                    });
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let summary = inst.logs.summary(30);
                // Only confirmed bind/listen conflict logs trigger port retry; silent readiness
                // timeouts fail fast instead of burning 20 startup-timeout rounds.
                let retryable = looks_like_port_conflict(&summary);
                let clean = self.cleanup_failed_spawn(inst).await;
                return Err(AttemptError {
                    retryable_port: retryable && clean,
                    cancelled: false,
                    cleanup_failed: !clean,
                    error: SupervisorError::StartupFailed {
                        attempts: 1,
                        detail: format!(
                            "readiness timed out: {}",
                            if summary.is_empty() {
                                "<no logs>"
                            } else {
                                &summary
                            }
                        ),
                    },
                });
            }
            let probe_budget = PROBE_REQUEST_TIMEOUT.min(remaining);
            if let Ok(Ok(vinfo)) = timeout(probe_budget, inst.client.version()).await
                && let Ok(Ok(configs)) = timeout(probe_budget, inst.client.configs()).await
            {
                let matches = configs.mixed_port == mixed_port
                    && configs.mode.eq_ignore_ascii_case(&expected.mode)
                    && configs.allow_lan == expected.allow_lan
                    && !configs.tun.enable;
                if matches && inst.child.try_wait().ok().flatten().is_none() {
                    let proxies_ok = matches!(
                        timeout(probe_budget, inst.client.proxies()).await,
                        Ok(Ok(_))
                    );
                    if proxies_ok {
                        inst.version = vinfo.version;
                        return Ok(inst);
                    }
                }
            }

            let step = self
                .options
                .readiness_interval
                .min(deadline.saturating_duration_since(Instant::now()));
            if !step.is_zero() {
                tokio::select! {
                    _ = sleep(step) => {}
                    _ = cancel.cancelled() => {}
                }
            }
        }
    }

    fn install_running_instance(
        &mut self,
        inst: RunningInstance,
        committed: &crate::transaction::RuntimeState,
        desired_running: bool,
    ) -> CoreStatus {
        let core_gen_str = inst.core_generation.to_string();
        let pid = inst.pid;
        let mixed = inst.mixed_port;
        let ctrl = inst.controller_port;
        let version = inst.version.clone();
        let log_buf = inst.logs.clone();
        let core_uuid = inst.core_generation;
        *self.logs_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(log_buf);
        self.running = Some(inst);
        let status = self.update_status(|s| {
            s.state = CoreState::Running {
                core_generation: core_gen_str.clone(),
            };
            s.desired_running = desired_running;
            s.last_core_generation = Some(core_gen_str.clone());
            s.active_config_generation = committed.active_config_generation.clone();
            s.pid = Some(pid);
            s.mixed_port = Some(mixed);
            s.controller_port = Some(ctrl);
            s.version = Some(version.clone());
            s.last_error = None;
        });
        self.emit(
            core_uuid,
            CoreRuntimeEventKind::StateChanged(status.state.clone()),
        );
        self.emit(core_uuid, CoreRuntimeEventKind::Started { version });
        status
    }

    async fn commit_candidate_active(
        &mut self,
        config_generation: &str,
    ) -> Result<crate::transaction::RuntimeState, crate::error::RuntimeError> {
        let options = self.options.clone();
        let paths = self.paths.clone();
        let paths_for_err = paths.clone();
        let runtime_store = self.runtime_store.clone();
        let config_gen = config_generation.to_string();
        tokio::task::spawn_blocking(move || -> Result<_, crate::error::RuntimeError> {
            if fault_counter_hit(&options, CounterKind::StateCommitFailures) {
                return Err(crate::error::RuntimeError::Store(
                    crate::error::StoreError::io(
                        "write runtime state.json (injected pre-atomic-commit failure)",
                        paths.runtime_state_json(),
                        std::io::Error::other("injected pre-atomic-commit failure (test hook)"),
                    ),
                ));
            }
            let inject_prune = fault_counter_hit(&options, CounterKind::PruneFailures);
            runtime_store.commit_active_with_fault(&config_gen, inject_prune)
        })
        .await
        .map_err(|err| {
            crate::error::RuntimeError::Store(crate::error::StoreError::io(
                "join candidate commit task",
                paths_for_err.runtime_state_json(),
                std::io::Error::other(err.to_string()),
            ))
        })?
    }

    async fn handle_pre_commit_failure(
        &mut self,
        candidate_gen: &str,
        inst: RunningInstance,
        original_err: crate::error::RuntimeError,
    ) -> Result<CoreStatus, SupervisorError> {
        let candidate_core_gen = inst.core_generation;
        let clean_detail = redact_for_error(&original_err.to_string(), &self.local_secret);
        let clean = self.cleanup_failed_spawn(inst).await;
        if !clean || !self.failed_cleanup.is_empty() {
            // Unconfirmed candidate wait: never spawn replacement LKG over an un-waited child.
            let msg = format!(
                "pre-commit state write failed ({clean_detail}) and candidate cleanup was unconfirmed; retained Child+Job without starting replacement"
            );
            set_recovery_error_off(
                self.runtime_store.clone(),
                candidate_gen.to_string(),
                msg.to_string(),
            )
            .await;
            self.desired_running = false;
            self.mark_crashed(candidate_core_gen, &msg);
            return Err(SupervisorError::Crashed { detail: msg });
        }

        // Candidate confirmed waited and unprotected. Check committed active LKG on disk.
        let prev_active = load_runtime_state_off(self.runtime_store.clone())
            .await?
            .active_config_generation;
        if prev_active.is_none() {
            let msg = format!("pre-commit state write failed: {clean_detail}");
            set_recovery_error_off(
                self.runtime_store.clone(),
                candidate_gen.to_string(),
                msg.to_string(),
            )
            .await;
            self.desired_running = false;
            self.mark_crashed(candidate_core_gen, &msg);
            return Err(SupervisorError::Crashed { detail: msg });
        }

        match Box::pin(self.restart_committed_active(CancellationToken::new())).await {
            Ok(_) => {
                let note = format!(
                    "pre-commit state write failed ({clean_detail}); previous active restored"
                );
                let runtime_store_for_finish = self.runtime_store.clone();
                let cand_gen_for_finish = candidate_gen.to_string();
                let note_for_finish = note.clone();
                let state_after = run_supervisor_blocking(move || -> Result<_, SupervisorError> {
                    let candidate_op_id = runtime_store_for_finish
                        .load_state()
                        .ok()
                        .and_then(|st| st.pending)
                        .filter(|p| p.config_generation == cand_gen_for_finish)
                        .map(|p| p.operation_id)
                        .unwrap_or_else(|| Uuid::new_v4().to_string());
                    Ok(runtime_store_for_finish.finish_without_commit(
                        &candidate_op_id,
                        Some(&cand_gen_for_finish),
                        OperationStatus::RolledBack,
                        Some(note_for_finish),
                    )?)
                })
                .await?;
                self.update_status(|s| {
                    s.active_config_generation = state_after.active_config_generation.clone();
                    s.last_error = Some(note.clone());
                });
                Err(SupervisorError::Runtime(original_err))
            }
            Err(restore_err) => {
                let msg = format!(
                    "pre-commit state write failed ({clean_detail}) and previous-active restore failed: {restore_err}"
                );
                set_recovery_error_off(
                    self.runtime_store.clone(),
                    candidate_gen.to_string(),
                    msg.to_string(),
                )
                .await;
                self.desired_running = false;
                self.mark_crashed(candidate_core_gen, &msg);
                Err(SupervisorError::Crashed { detail: msg })
            }
        }
    }

    async fn cancel_restart_cleanup(
        &mut self,
        pending_op: &mut Option<(String, String)>,
    ) -> SupervisorError {
        if let Some((op_id, cfg_gen)) = pending_op.take() {
            let _ = finish_without_commit_off(
                self.runtime_store.clone(),
                op_id,
                Some(cfg_gen),
                OperationStatus::Failed,
                Some("restart cancelled".to_string()),
            )
            .await;
        }
        self.restore_status_after_cancel().await;
        SupervisorError::Cancelled
    }

    async fn cleanup_failed_spawn(&mut self, mut inst: RunningInstance) -> bool {
        if self.kill_and_wait_checked(&mut inst).await.is_ok() {
            self.drop_waited_instance(inst);
            true
        } else {
            self.failed_cleanup.push(inst);
            false
        }
    }

    async fn apply_post_commit_metadata(&mut self, meta: PostCommitMeta<'_>) {
        if self.options.metadata_host == CommittedMetadataHost::Service {
            if let Some(pw) = meta
                .prune_warning
                .as_ref()
                .map(|w| redact_for_error(w, &self.local_secret))
            {
                self.update_status(|s| {
                    s.last_error = Some(format!(
                        "configuration committed; maintenance warning: {pw}"
                    ));
                });
            }
            return;
        }
        let settings_store = self.settings_store.clone();
        let options = self.options.clone();
        let root = self.paths.root().to_path_buf();
        let paths_for_meta_err = self.paths.clone();
        let snapshot = meta.snapshot.clone();
        let actual_mixed = meta.actual_mixed;
        let actual_ctrl = meta.actual_ctrl;
        let profile_id = meta.profile_id.map(str::to_string);
        let source_revision = meta.source_revision.map(str::to_string);

        let (settings_res, profile_res) = tokio::task::spawn_blocking(
            move || -> (Result<CoreSettingsSnapshot, SupervisorError>, Result<(), SupervisorError>) {
                let first: Result<CoreSettingsSnapshot, SupervisorError> =
                    persist_committed_settings_blocking(
                        &settings_store,
                        &options,
                        &snapshot,
                        actual_mixed,
                        actual_ctrl,
                    );
                let second = reconcile_profile_entry_blocking(
                    &root,
                    profile_id.as_deref(),
                    source_revision.as_deref(),
                );
                (first, second)
            },
        )
        .await
        .unwrap_or_else(|err| {
            (
                Err(SupervisorError::Runtime(
                    crate::error::RuntimeError::Store(crate::error::StoreError::io(
                        "join post-commit metadata task",
                        paths_for_meta_err.runtime_state_json(),
                        std::io::Error::other(err.to_string()),
                    )),
                )),
                Ok(()),
            )
        });

        if let Ok(applied) = &settings_res {
            *self
                .settings_slot
                .write()
                .unwrap_or_else(|e| e.into_inner()) = applied.clone();
        }
        let first_err = settings_res.err().map(|e| e.to_string());
        let first_err = if profile_res.is_err() && first_err.is_none() {
            profile_res.err().map(|e| e.to_string())
        } else {
            first_err
        };
        let prune_clean = meta
            .prune_warning
            .as_ref()
            .map(|w| redact_for_error(w, &self.local_secret));
        let note = match (first_err, prune_clean) {
            (Some(err), Some(pw)) => {
                let clean = redact_for_error(&err, &self.local_secret);
                format!(
                    "configuration committed; metadata reconcile pending: {clean}; maintenance warning: {pw}"
                )
            }
            (Some(err), None) => {
                let clean = redact_for_error(&err, &self.local_secret);
                format!("configuration committed; metadata reconcile pending: {clean}")
            }
            (None, Some(pw)) => {
                format!("configuration committed; maintenance warning: {pw}")
            }
            (None, None) => return,
        };
        tracing::warn!(warning = %note, "post-commit warning surfaced");
        self.update_status(|s| {
            s.last_error = Some(note);
        });
    }

    fn mark_crashed(&mut self, core_gen: Uuid, detail: &str) {
        let clean = redact_for_error(detail, &self.local_secret);
        let core_str = core_gen.to_string();
        self.restart_at = None;
        self.restart_attempt = 0;
        self.restart_cancel = None;
        self.desired_running = false;
        self.update_status(|s| {
            s.state = CoreState::Crashed {
                last_core_generation: Some(core_str.clone()),
            };
            s.desired_running = false;
            s.pid = self.failed_cleanup.last().map(|i| i.pid);
            s.last_error = Some(clean.clone());
        });
        self.emit(core_gen, CoreRuntimeEventKind::Crashed { error: clean });
    }

    async fn handle_unexpected_exit(
        &mut self,
        exit_res: std::io::Result<std::process::ExitStatus>,
    ) {
        let Some(mut inst) = self.running.take() else {
            return;
        };
        let old_gen = inst.core_generation;
        let old_str = old_gen.to_string();
        let code = exit_res.ok().and_then(|s| s.code());
        let _ = timeout(Duration::from_millis(400), &mut inst.log_task).await;
        let log_tail = inst.logs.summary(30);
        // Child has been waited on; unprotect its generation and close Job after wait.
        self.drop_waited_instance(inst);

        self.emit(old_gen, CoreRuntimeEventKind::Exited { code });
        self.update_status(|s| {
            s.last_core_generation = Some(old_str.clone());
            s.pid = None;
            s.version = None;
        });

        self.restart_at = None;
        self.restart_cancel = None;
        if !self.desired_running || !self.options.auto_restart {
            self.desired_running = false;
            let detail = format!("core exited (code {code:?}): {log_tail}");
            self.mark_crashed(old_gen, &detail);
            return;
        }

        self.restart_origin_gen = old_gen;
        self.restart_attempt = 0;
        self.schedule_crash_backoff(old_gen, &log_tail);
    }

    fn schedule_crash_backoff(&mut self, origin_gen: Uuid, log_tail: &str) {
        let now = Instant::now();
        self.restart_times
            .retain(|t| now.saturating_duration_since(*t) < MAX_RESTART_WINDOW);
        if self.restart_times.len() >= self.options.max_restarts_per_minute {
            let msg = format!(
                "restart circuit breaker tripped after {} restarts in 60s; last exit: {}",
                self.restart_times.len(),
                log_tail.chars().take(300).collect::<String>()
            );
            self.mark_crashed(origin_gen, &msg);
            return;
        }
        self.restart_times.push_back(now);

        let backoffs = &self.options.restart_backoffs;
        let delay = if backoffs.is_empty() {
            Duration::from_secs(1)
        } else {
            backoffs[(self.restart_attempt as usize).min(backoffs.len() - 1)]
        };
        self.restart_attempt = self.restart_attempt.saturating_add(1);
        let attempt = self.restart_attempt;
        let origin_str = origin_gen.to_string();

        self.update_status(|s| {
            s.state = CoreState::Restarting {
                core_generation: origin_str,
                attempt,
            };
            s.desired_running = true;
        });
        self.emit(origin_gen, CoreRuntimeEventKind::Restarting { attempt });

        let cancel = self.tokens.register_auto_restart();
        self.restart_cancel = Some(cancel);
        self.restart_at = Some(Instant::now() + delay);
    }

    async fn handle_auto_restart_cancelled(&mut self) {
        if self.restart_at.is_none() {
            return;
        }
        self.restart_at = None;
        self.restart_attempt = 0;
        self.restart_cancel = None;
        self.desired_running = false;
        self.restore_status_after_cancel().await;
    }

    async fn handle_backoff_elapsed(&mut self) {
        self.restart_at = None;
        let Some(token) = self.restart_cancel.take() else {
            return;
        };
        if token.is_cancelled() || !self.desired_running {
            self.restart_attempt = 0;
            self.desired_running = false;
            self.restore_status_after_cancel().await;
            return;
        }

        let origin_gen = self.restart_origin_gen;
        match self
            .restart_committed_active_policy(token.clone(), false)
            .await
        {
            Ok(_) => {
                self.restart_attempt = 0;
            }
            Err(SupervisorError::Cancelled) => {
                self.restart_attempt = 0;
                self.desired_running = false;
                self.restore_status_after_cancel().await;
            }
            Err(err) => {
                if token.is_cancelled() || !self.desired_running {
                    self.restart_attempt = 0;
                    self.desired_running = false;
                    self.restore_status_after_cancel().await;
                    return;
                }
                if matches!(self.read_status().state, CoreState::Crashed { .. }) {
                    self.restart_at = None;
                    self.restart_cancel = None;
                    return;
                }
                let max_backoff_attempts =
                    u32::try_from(self.options.restart_backoffs.len().max(1)).unwrap_or(u32::MAX);
                if self.restart_attempt < max_backoff_attempts {
                    let tail = err.to_string();
                    self.schedule_crash_backoff(origin_gen, &tail);
                } else {
                    ensure_pending_recovery_error_off(self.runtime_store.clone(), err.to_string())
                        .await;
                    self.mark_crashed(origin_gen, &err.to_string());
                }
            }
        }
    }
}

async fn copy_geo_bundle_files(core_path: PathBuf, core_data_dir: PathBuf) {
    let _ = tokio::task::spawn_blocking(move || {
        let Some(bundle_dir) = core_path.parent() else {
            return;
        };
        for geo_file in ["geoip.metadb", "geosite.dat", "country.mmdb"] {
            let src = bundle_dir.join(geo_file);
            let dst = core_data_dir.join(geo_file);
            if !dst.exists() && src.is_file() {
                let tmp =
                    core_data_dir.join(format!(".{geo_file}.{}.tmp", Uuid::new_v4().simple()));
                if std::fs::copy(&src, &tmp).is_ok() {
                    let _ = std::fs::rename(&tmp, &dst);
                }
                let _ = std::fs::remove_file(&tmp);
            }
        }
    })
    .await;
}

fn final_bytes_with_ports(
    committed_bytes: &[u8],
    mixed_port: u16,
    ctrl_port: u16,
    secret: &str,
) -> Result<(String, Vec<u8>), ConfigError> {
    let mut value: Value = serde_norway::from_slice(committed_bytes).map_err(|err| {
        crate::error::ParseError::InvalidYaml {
            line: err.location().map(|l| l.line()),
            column: err.location().map(|l| l.column()),
        }
    })?;
    let map = value.as_mapping_mut().ok_or(ConfigError::NotMapping {
        layer: "committed config",
    })?;
    map.insert(
        Value::String("mixed-port".into()),
        Value::Number(mixed_port.into()),
    );
    let mut semantic_map = map.clone();
    semantic_map.remove(Value::String("secret".into()));
    semantic_map.remove(Value::String("external-controller".into()));
    let semantic = serde_norway::to_string(&Value::Mapping(semantic_map)).map_err(|err| {
        crate::error::ParseError::InvalidYaml {
            line: err.location().map(|l| l.line()),
            column: err.location().map(|l| l.column()),
        }
    })?;
    let final_bytes = inject_host_runtime(&semantic, ctrl_port, secret)?;
    Ok((semantic, final_bytes))
}

async fn kill_and_wait(
    inst: &mut RunningInstance,
    stop_timeout: Duration,
) -> Result<(), SupervisorError> {
    if let Ok(Some(_)) = inst.child.try_wait() {
        let _ = inst.child.wait().await;
        let _ = timeout(Duration::from_millis(300), &mut inst.log_task).await;
        return Ok(());
    }
    let _ = inst.child.start_kill();
    match timeout(stop_timeout, inst.child.wait()).await {
        Ok(Ok(_)) => {
            let _ = timeout(Duration::from_millis(300), &mut inst.log_task).await;
            Ok(())
        }
        Ok(Err(e)) => Err(SupervisorError::CleanupFailed {
            detail: format!("child wait failed: {e}"),
        }),
        Err(_) => Err(SupervisorError::CleanupFailed {
            detail: format!("child did not exit within {stop_timeout:?} after kill"),
        }),
    }
}

fn looks_like_port_conflict(logs: &str) -> bool {
    let lower = logs.to_ascii_lowercase();
    const MARKERS: [&str; 9] = [
        "address already in use",
        "only one usage of each socket",
        "bind:",
        "bind address",
        "failed to listen",
        "listen failed",
        "can't bind",
        "cannot assign requested address",
        "bind failed",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

pub(crate) fn redact_for_error(text: &str, secret: &str) -> String {
    let secrets = if secret.is_empty() {
        vec![]
    } else {
        vec![secret]
    };
    crate::logs::redact_line(text, &secrets)
}

#[cfg(test)]
mod token_order_tests {
    use super::*;

    #[test]
    fn user_enqueued_before_auto_restart_keeps_user_token_alive() {
        let tokens = LifecycleTokens::default();
        let user = tokens.next_user_token();
        let auto = tokens.register_auto_restart();
        assert!(
            !user.is_cancelled(),
            "register_auto_restart must never cancel an already-issued user token"
        );
        assert!(!auto.is_cancelled());
        tokens.cancel_inflight();
        assert!(user.is_cancelled());
        assert!(auto.is_cancelled());
    }

    #[test]
    fn auto_restart_before_user_command_gets_cancelled_but_not_new_user_token() {
        let tokens = LifecycleTokens::default();
        let auto = tokens.register_auto_restart();
        let user = tokens.next_user_token();
        assert!(
            auto.is_cancelled(),
            "new user command supersedes auto-restart"
        );
        assert!(
            !user.is_cancelled(),
            "fresh user token must start uncancelled"
        );
        tokens.cancel_inflight();
        assert!(user.is_cancelled());
    }
}

#[cfg(all(test, windows))]
mod reliability_tests {
    use super::*;
    use crate::download::{DownloadOptions, SubscriptionDownloader};
    use crate::paths::AppPaths;
    use crate::profile::ProfileStore;
    use crate::service::ProfileService;
    use crate::settings::AppSettings;
    use crate::subscription::ParseLimits;
    use crate::transaction::RuntimeStore;
    use std::sync::OnceLock;

    fn fake_core_binary() -> PathBuf {
        let exe_name = format!("fake-mihomo{}", std::env::consts::EXE_SUFFIX);
        let find_in_ancestors = || {
            std::env::current_exe().ok().and_then(|exe| {
                exe.ancestors()
                    .map(|dir| dir.join(&exe_name))
                    .find(|candidate| candidate.is_file())
            })
        };
        if let Some(pb) = find_in_ancestors() {
            return pb;
        }
        if let Some(p) = option_env!("CARGO_BIN_EXE_fake-mihomo") {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return pb;
            }
        }
        static BUILD: OnceLock<()> = OnceLock::new();
        BUILD.get_or_init(|| {
            let _ = std::process::Command::new(env!("CARGO"))
                .args(["build", "--bin", "fake-mihomo", "--locked", "--quiet"])
                .status();
        });
        find_in_ancestors().unwrap_or_else(|| PathBuf::from(&exe_name))
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind(("127.0.0.1", 0))
            .and_then(|l| l.local_addr().map(|a| a.port()))
            .unwrap_or(17890)
    }

    fn settings_free() -> AppSettings {
        let mixed = free_port();
        let ctrl = loop {
            let c = free_port();
            if c != mixed && c >= 1024 && mixed >= 1024 {
                break c;
            }
        };
        AppSettings {
            mixed_port: mixed,
            controller_port: ctrl,
            ..AppSettings::default()
        }
    }

    fn base_yaml() -> String {
        "mode: rule\nallow-lan: false\nproxies:\n  - {name: A, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [A]}\nrules:\n  - MATCH,Proxy\n".to_string()
    }

    fn candidate(s: &AppSettings) -> CandidateInput {
        CandidateInput {
            source_yaml: Some(base_yaml()),
            merge_yaml: None,
            settings: s.core_settings_snapshot(),
            profile_id: None,
            source_revision: None,
            settings_revision: 0,
            op_seq: 1,
        }
    }

    fn make_options(bin: &Path, s: &AppSettings) -> SupervisorOptions {
        SupervisorOptions::new(bin, s.clone()).with_timeouts(
            Duration::from_secs(4),
            Duration::from_millis(50),
            Duration::from_secs(4),
        )
    }

    fn behavior_path(paths: &AppPaths) -> PathBuf {
        paths.core_data_dir().join("fake-behavior.json")
    }

    fn write_behavior(paths: &AppPaths, json: &str) {
        std::fs::create_dir_all(paths.core_data_dir()).unwrap();
        std::fs::write(behavior_path(paths), json).unwrap();
    }

    fn spawn_log_count(paths: &AppPaths) -> usize {
        std::fs::read_to_string(paths.core_data_dir().join("fake-spawns.log"))
            .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }

    fn terminate_pid(pid: u32) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        // SAFETY: OpenProcess returns an owned handle or null (checked); TerminateProcess and CloseHandle
        // use that handle only within this scope and close it exactly once on non-null paths.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !h.is_null() {
                TerminateProcess(h, 1);
                CloseHandle(h);
            }
        }
    }

    async fn wait_until<F: FnMut() -> bool>(dur: Duration, mut cond: F) -> bool {
        let deadline = Instant::now() + dur;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            sleep(Duration::from_millis(20)).await;
        }
        cond()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auto_restart_reaches_later_backoff_rounds_instead_of_first_exit_crash() {
        let bin = fake_core_binary();
        assert!(bin.exists(), "fake binary missing: {bin:?}");
        let home = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(home.path());
        let s = settings_free();
        let mut opts = make_options(&bin, &s).with_auto_restart(true);
        opts.max_port_attempts = 1;
        opts.restart_backoffs = vec![
            Duration::from_millis(80),
            Duration::from_millis(400),
            Duration::from_millis(400),
        ];
        opts.max_restarts_per_minute = 20;
        let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

        let st0 = sup.start(candidate(&s)).await.unwrap();
        let pid0 = st0.pid.unwrap();
        let gen0 = st0.last_core_generation.clone().unwrap();
        let spawns_before = spawn_log_count(&paths);

        write_behavior(&paths, r#"{"mode":"normal","fail_start":true}"#);
        terminate_pid(pid0);

        let saw_round_2 = wait_until(Duration::from_secs(8), || {
            matches!(
                sup.status().state,
                CoreState::Restarting { attempt, .. } if attempt >= 2
            )
        })
        .await;
        assert!(
            saw_round_2,
            "first failed restart must not mark Crashed before retry round 2: {:?}",
            sup.status()
        );

        write_behavior(&paths, r#"{"mode":"normal","fail_start":false}"#);
        let recovered = wait_until(Duration::from_secs(12), || {
            let st = sup.status();
            matches!(st.state, CoreState::Running { .. })
                && st.pid.is_some()
                && st.pid != Some(pid0)
                && st.last_core_generation.as_deref() != Some(gen0.as_str())
        })
        .await;
        assert!(
            recovered,
            "expected recovery in retry round 2+: {:?}",
            sup.status()
        );
        assert!(spawn_log_count(&paths) >= spawns_before + 2);
        sup.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn apply_profile_revision_uses_atomic_apply_or_start_from_stopped_and_running() {
        let bin = fake_core_binary();
        let home = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(home.path());
        let s = settings_free();
        let opts = make_options(&bin, &s).with_auto_restart(false);
        let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

        let store = ProfileStore::new(paths.root());
        let norm = crate::subscription::parse_subscription(
            b"proxies:\n  - {name: N1, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1]}\nrules:\n  - MATCH,Proxy\n",
            &ParseLimits::default(),
        )
        .unwrap();
        let stored = store
            .save_source_revision(
                "11111111-2222-3333-4444-555555555555",
                "P",
                crate::profile::ProfileKind::Local,
                None,
                &norm,
                &crate::metadata::SubscriptionMetadata::default(),
            )
            .unwrap();
        let downloader = SubscriptionDownloader::new(DownloadOptions::default())
            .expect("downloader options default");
        let service = ProfileService::new(store.clone(), downloader);

        let st1 = sup
            .apply_profile_revision(&service, &stored.profile_id, &stored.source_revision)
            .await
            .unwrap();
        assert!(matches!(st1.state, CoreState::Running { .. }));
        let pid1 = st1.pid;

        let st2 = sup
            .apply_profile_revision(&service, &stored.profile_id, &stored.source_revision)
            .await
            .unwrap();
        assert!(matches!(st2.state, CoreState::Running { .. }));
        assert_eq!(st2.pid, pid1, "same port apply keeps running process");

        let stored_profiles = store.load_profiles().unwrap();
        assert_eq!(
            stored_profiles.active_profile_id.as_deref(),
            Some(stored.profile_id.as_str())
        );
        let rt = RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap();
        assert!(rt.active_config_generation.is_some());
        assert!(rt.pending.is_none());
        sup.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn geo_bundle_copy_uses_unique_tmp_names_and_cleans_residue() {
        let home = tempfile::tempdir().unwrap();
        let bundle_dir = home.path().join("bundle");
        let core_data_dir = home.path().join("core");
        std::fs::create_dir_all(&bundle_dir).unwrap();
        std::fs::create_dir_all(&core_data_dir).unwrap();
        let core_path = bundle_dir.join("mihomo.exe");
        std::fs::write(&core_path, b"bin").unwrap();
        std::fs::write(bundle_dir.join("geoip.metadb"), b"geo-bytes").unwrap();

        tokio::join!(
            copy_geo_bundle_files(core_path.clone(), core_data_dir.clone()),
            copy_geo_bundle_files(core_path, core_data_dir.clone())
        );
        assert_eq!(
            std::fs::read(core_data_dir.join("geoip.metadb")).unwrap(),
            b"geo-bytes"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&core_data_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "geo tmp residue: {leftovers:?}");
    }

    fn large_local_yaml_input(s: &AppSettings, op_seq: u64, tag: &str) -> CandidateInput {
        let mut yaml = String::with_capacity(800_000);
        yaml.push_str("proxies:\n");
        for i in 0..12_000 {
            yaml.push_str(&format!("  - {{name: local-node-{i}, type: direct}}\n"));
        }
        yaml.push_str("proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n");
        for i in 0..12_000 {
            yaml.push_str(&format!("      - local-node-{i}\n"));
        }
        yaml.push_str("rules:\n");
        for i in 0..4_000 {
            yaml.push_str(&format!("  - DOMAIN-SUFFIX,example-{i}.com,Proxy\n"));
        }
        yaml.push_str("  - MATCH,Proxy\n");
        let merge = format!(
            "rules:\n  - DOMAIN-SUFFIX,unique-{tag}-{op_seq}.example,Proxy\n  - MATCH,Proxy\n"
        );
        CandidateInput {
            source_yaml: Some(yaml),
            merge_yaml: Some(merge),
            settings: s.core_settings_snapshot(),
            profile_id: None,
            source_revision: None,
            settings_revision: op_seq,
            op_seq,
        }
    }

    fn fake_puts(paths: &AppPaths) -> u64 {
        std::fs::read_to_string(paths.core_data_dir().join("fake-stats.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("puts").and_then(|p| p.as_u64()))
            .unwrap_or(0)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn local_spawn_and_hot_apply_offload_merge_and_candidate_files_off_worker() {
        let bin = fake_core_binary();
        assert!(bin.exists(), "fake core binary missing");
        let home = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(home.path());
        let s = settings_free();
        let mut opts = make_options(&bin, &s)
            .with_auto_restart(false)
            .with_timeouts(
                Duration::from_secs(20),
                Duration::from_millis(50),
                Duration::from_secs(20),
            );
        opts.hot_reload = true;
        opts.max_port_attempts = 3;
        write_behavior(&paths, r#"{"mode":"normal"}"#);

        let probe = CandidatePrepProbe::default();
        Arc::get_mut(&mut opts.fault_hooks)
            .unwrap()
            .candidate_prep_probe = probe.clone();
        let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ticks_inner = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                sleep(Duration::from_millis(1)).await;
                ticks_inner.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let spawn_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let spawn_delta = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let calls = spawn_calls.clone();
            let out = spawn_delta.clone();
            let t = ticks.clone();
            *probe.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(move || {
                let baseline = t.load(std::sync::atomic::Ordering::SeqCst);
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                while std::time::Instant::now() < deadline {
                    let delta = t
                        .load(std::sync::atomic::Ordering::SeqCst)
                        .saturating_sub(baseline);
                    if delta >= 3 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                let final_delta = t
                    .load(std::sync::atomic::Ordering::SeqCst)
                    .saturating_sub(baseline);
                out.store(final_delta, std::sync::atomic::Ordering::SeqCst);
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }));
        }
        let st1 = tokio::time::timeout(
            Duration::from_secs(30),
            sup.start(large_local_yaml_input(&s, 1, "spawn")),
        )
        .await
        .expect("local spawn candidate finished within timeout")
        .expect("local spawn candidate succeeded");
        assert!(st1.pid.is_some());
        assert_eq!(
            spawn_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "spawn candidate merge/prepare/begin_applying ran exactly once"
        );
        let spawn_tick_delta = spawn_delta.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            spawn_tick_delta >= 3,
            "ticker must advance >=3 within local spawn candidate closure; delta={spawn_tick_delta}"
        );

        let active_gen_1 = RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .active_config_generation
            .clone()
            .expect("spawn committed active generation");
        let pid_1 = st1.pid.unwrap();
        let puts_before = fake_puts(&paths);

        let hot_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hot_delta = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let calls = hot_calls.clone();
            let out = hot_delta.clone();
            let t = ticks.clone();
            *probe.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(move || {
                let baseline = t.load(std::sync::atomic::Ordering::SeqCst);
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                while std::time::Instant::now() < deadline {
                    let delta = t
                        .load(std::sync::atomic::Ordering::SeqCst)
                        .saturating_sub(baseline);
                    if delta >= 3 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                let final_delta = t
                    .load(std::sync::atomic::Ordering::SeqCst)
                    .saturating_sub(baseline);
                out.store(final_delta, std::sync::atomic::Ordering::SeqCst);
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }));
        }
        let st2 = tokio::time::timeout(
            Duration::from_secs(30),
            sup.apply(large_local_yaml_input(&s, 2, "hot")),
        )
        .await
        .expect("local hot apply finished within timeout")
        .expect("local hot apply succeeded");
        assert_eq!(st2.pid, Some(pid_1), "hot reload kept same core process");
        assert!(
            matches!(st2.state, CoreState::Running { .. }),
            "status running after hot apply"
        );
        assert_eq!(
            hot_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "hot candidate merge/prepare/begin_applying ran exactly once"
        );
        let hot_tick_delta = hot_delta.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            hot_tick_delta >= 3,
            "ticker must advance >=3 within local hot apply candidate closure; delta={hot_tick_delta}"
        );
        assert_eq!(
            fake_puts(&paths),
            puts_before + 1,
            "exactly one PUT /configs reload executed"
        );
        let active_gen_2 = RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .active_config_generation
            .clone()
            .expect("hot committed active generation");
        assert_ne!(
            active_gen_1, active_gen_2,
            "hot apply committed new config generation"
        );

        let bad_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let calls = bad_calls.clone();
            *probe.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(move || {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }));
        }
        let mut bad_input = large_local_yaml_input(&s, 3, "bad");
        bad_input.source_yaml = Some("tun: [unclosed\n".to_string());
        let bad_err = sup.apply(bad_input).await.unwrap_err();
        assert!(
            matches!(bad_err, SupervisorError::Config(_)),
            "local merge error mapping preserved: {bad_err:?}"
        );
        assert_eq!(bad_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let after_bad = RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap();
        assert_eq!(
            after_bad.active_config_generation.as_deref(),
            Some(active_gen_2.as_str()),
            "failed candidate generation did not replace committed LKG"
        );
        assert_eq!(
            sup.status().pid,
            Some(pid_1),
            "failed merge left running LKG untouched"
        );

        ticker.abort();
        sup.shutdown().await.unwrap();
    }
}
