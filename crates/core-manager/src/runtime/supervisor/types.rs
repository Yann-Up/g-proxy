use crate::logs::DEFAULT_CORE_LOG_BACKUPS;
use crate::logs::DEFAULT_CORE_LOG_MAX_BYTES;
use crate::ports::MAX_PORT_ATTEMPTS_LIMIT;
use crate::supervisor::DEFAULT_READINESS_INTERVAL;
use crate::supervisor::DEFAULT_STARTUP_TIMEOUT;
use crate::supervisor::DEFAULT_STOP_TIMEOUT;
use crate::supervisor::DEFAULT_VERIFY_TIMEOUT;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(any(test, debug_assertions, feature = "test-faults"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use core_api::ProxiesResponse;
use uuid::Uuid;

use crate::error::StoreError;
use crate::settings::{AppSettings, CoreSettingsSnapshot};
use crate::transaction::CommittedMetadataHost;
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

pub(super) enum CounterKind {
    StopWaitTimeouts,
    JobAssignmentFailures,
    StateCommitFailures,
    PruneFailures,
    MetadataWriteFailures,
}

#[cfg(any(test, debug_assertions, feature = "test-faults"))]
pub(super) fn fault_counter_hit(options: &SupervisorOptions, kind: CounterKind) -> bool {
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
pub(super) fn fault_counter_hit(_options: &SupervisorOptions, _kind: CounterKind) -> bool {
    false
}

#[cfg(any(test, debug_assertions, feature = "test-faults"))]
pub(super) fn note_spawn_attempt(options: &SupervisorOptions) {
    options
        .fault_hooks
        .spawn_attempts
        .fetch_add(1, Ordering::SeqCst);
}

#[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
pub(super) fn note_spawn_attempt(_options: &SupervisorOptions) {}

#[cfg(test)]
pub(super) type CandidatePrepCallback = Arc<dyn Fn() + Send + Sync>;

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
pub(super) fn invoke_candidate_prep_probe(probe: &CandidatePrepProbe) {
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

pub type ProfileReconcileHook =
    Arc<dyn Fn(Option<&str>, Option<&str>) -> Result<bool, StoreError> + Send + Sync>;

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
    pub reconcile_profile: Option<ProfileReconcileHook>,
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
            reconcile_profile: None,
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
    pub global_merge_yaml: Option<String>,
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
            .field(
                "global_merge_bytes",
                &self.global_merge_yaml.as_ref().map(String::len),
            )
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
            global_merge_yaml: None,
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
