mod actor;
mod commit;
mod geo_apply;
mod hot_apply;
mod spawn;
mod support;
mod types;

#[cfg(all(test, windows, feature = "test-support"))]
mod geo_apply_tests;
#[cfg(all(test, windows, feature = "test-support"))]
mod reliability_tests;
#[cfg(test)]
mod token_order_tests;

use crate::error::{ConfigError, SupervisorError};
use crate::job::JobObject;
use crate::logs::LogBuffer;
use crate::merge::inject_host_runtime;
use crate::paths::{AppPaths, canonical_or_absolute};
use crate::ports::{MAX_PORT_ATTEMPTS_LIMIT, next_free_port_with_retry, select_port_pair_async};
use crate::settings::{CoreSettingsSnapshot, SettingsStore};
use crate::subscription::ParseLimits;
use crate::supervisor::actor::run_actor;
use crate::transaction::{
    CommittedMetadataHost, OperationStatus, PendingOperation, RuntimeStore,
    reconcile_committed_metadata,
};
use core_api::LocalTransport;
use serde_norway::Value;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::process::Child;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[cfg(test)]
use types::invoke_candidate_prep_probe;
use types::{fault_counter_hit, note_spawn_attempt};

pub use types::{
    CandidateInput, CoreRuntimeEvent, CoreRuntimeEventKind, CoreState, CoreStatus, DelayOutcome,
    ProfileReconcileHook, SelectionOutcome, SupervisorFaultHooks, SupervisorOptions,
};

pub use crate::geo::{GeoLocalApplyRequest, GeoLocalBundleReport};

use actor::{ActorCommand, LifecycleTokens};

const COMMAND_CHANNEL_CAPACITY: usize = 64;
const EVENT_CHANNEL_CAPACITY: usize = 256;
const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_READINESS_INTERVAL: Duration = Duration::from_millis(250);
const PROBE_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RESTART_WINDOW: Duration = Duration::from_secs(60);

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

pub(crate) fn redact_for_error(text: &str, secret: &str) -> String {
    let secrets = if secret.is_empty() {
        vec![]
    } else {
        vec![secret]
    };
    crate::logs::redact_line(text, &secrets)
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
            let profile_hook = options.reconcile_profile.clone();
            reconcile_committed_metadata(&paths, move |profile_id, source_revision| {
                match &profile_hook {
                    Some(hook) => hook(profile_id, source_revision),
                    None => Ok(false),
                }
            })?;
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

    pub(super) fn next_token(&self) -> CancellationToken {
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
        self.delay_test_with_expected(name, test_url, timeout_ms, None)
            .await
    }

    pub async fn delay_test_with_expected(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
        expected_status: Option<&str>,
    ) -> Result<DelayOutcome, SupervisorError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::DelayTest {
                name: name.to_string(),
                test_url: test_url.to_string(),
                timeout_ms,
                expected_status: expected_status.map(str::to_string),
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
        self.group_delay_test_with_expected(group, test_url, timeout_ms, None)
            .await
    }

    pub async fn group_delay_test_with_expected(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
        expected_status: Option<&str>,
    ) -> Result<BTreeMap<String, u32>, SupervisorError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::GroupDelayTest {
                group: group.to_string(),
                test_url: test_url.to_string(),
                timeout_ms,
                expected_status: expected_status.map(str::to_string),
                reply: reply_tx,
            })
            .await
            .map_err(|_| SupervisorError::ChannelClosed)?;
        reply_rx.await.map_err(|_| SupervisorError::ChannelClosed)?
    }

    pub async fn apply_profile_source(
        &self,
        profile_id: &str,
        source_revision: &str,
        source_yaml: String,
    ) -> Result<CoreStatus, SupervisorError> {
        let merge_yaml = crate::merge::read_merge_file(
            &self.paths,
            &crate::merge::MergeTarget::Profile {
                profile_id: profile_id.to_string(),
            },
        )?;
        let global_merge_yaml =
            crate::merge::read_merge_file(&self.paths, &crate::merge::MergeTarget::Global)?;
        let settings = self
            .settings_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let input = CandidateInput {
            source_yaml: Some(source_yaml),
            global_merge_yaml,
            merge_yaml,
            settings,
            profile_id: Some(profile_id.to_string()),
            source_revision: Some(source_revision.to_string()),
            settings_revision: 0,
            op_seq: 1,
        };
        self.apply_or_start(input).await
    }
}

impl SupervisorInner {
    pub(super) fn schedule_crash_backoff(&mut self, origin_gen: Uuid, log_tail: &str) {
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
}
