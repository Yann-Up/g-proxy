use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::future::{Future, pending};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_api::{
    ApiError, ApiErrorKind, CancellationToken, LogLevel, ProxiesResponse, ServiceTransport,
    ServiceTransportOptions, StreamOptions,
};
use core_manager::atomic_write::{atomic_write_bytes_with_backup, backup_path};
use core_manager::download::{DownloadOptions, SubscriptionDownloader};
use core_manager::merge::extract_group_names;
use core_manager::profile::{ProfileKind, ProfileStore};
use core_manager::service::{ProfileFetchOutcome, ProfileService, RemoteFetchRequest};
use core_manager::settings::{AppSettings, CoreSettingsSnapshot, SettingsStore};
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreRuntimeEventKind, CoreState, CoreStatus,
    SupervisorOptions,
};
use core_manager::transaction::{
    CommittedMetadataHost, RuntimeStore, reconcile_committed_metadata_for_host,
};
use core_manager::{AppPaths, StoreError, SupervisorError};
use gpui_proxy_platform::autolaunch::{
    AutoLaunchBackend, AutoLaunchManager, DEFAULT_AUTOLAUNCH_VALUE_NAME, RunValueEntry,
};
use gpui_proxy_platform::deeplink::{
    CLASH_SCHEME, DeepLinkBackend, DeepLinkRegistrar, parse_clash_deep_link,
    validate_subscription_url,
};
use gpui_proxy_platform::privilege::PrivilegedServiceManager;
use gpui_proxy_platform::sysproxy::{
    ApplyOutcome, ProxyBackend, ProxySnapshot, RecoveryOutcome, RestoreOutcome, SysproxyManager,
    SysproxyOwnership,
};
use serde_json::{Map, Value, json};
use service_ipc::{OperationState, ServiceCoreState, ServiceStatus, StartCoreCommand};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant as TokioInstant, sleep_until};
use uuid::Uuid;

use crate::RuntimeHandle;
use crate::backend::{
    AutoLaunchRestoreBackend, CoreBackend, DynProxyBackend, PlainAutoLaunchRestore, ServiceClient,
    ServiceCoreBackend, SharedAutoLaunchBackend, SharedDeepLinkBackend, SupervisorCoreBackend,
    core_status_from_service, service_client_from_transport, status_core_generation,
};
use crate::command::{AppCommand, ProxyMode, SettingsPatch};
use crate::error::{AppError, AppErrorKind};
use crate::event::{
    AppEvent, AppNotification, CommandCompletion, CommandOutcome, ConnectionCloseResult,
    CoreRecoveryStatus, GroupDelayResult, NodeDelayResult, NotificationLevel, RecoveryReport,
    SelectionResult, ShutdownReport, SkippedNodeSummary, Submission, SubscriptionResult,
    SysproxyRecoveryStatus,
};
use crate::host_switch::{
    HostKind, HostSwitchPhase, HostSwitchRecord, generate_forward_semantic_candidate,
    parse_host_switch, set_tun_enabled_setting, to_service_core_snapshot, tun_enabled_setting,
    tun_stack_setting, validate_tun_stack,
};
use crate::redact::{redact_text, url_display, url_host_hint};
use crate::snapshot::{
    ActorPhase, AppSnapshot, AutoLaunchSnapshot, AutoUpdateSnapshot, BusyOperation, BusySnapshot,
    ConnectionEntry, ConnectionsSnapshot, CoreLifecycleState, CoreStatusSnapshot,
    DEFAULT_AUTO_INTERVAL_HOURS, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_RULES, DeepLinkImportPrompt,
    DeepLinkRegistrationStatus, DeepLinkSnapshot, LogSnapshot, MemorySnapshot, ProfileSummary,
    ProfilesSnapshot, ProxiesSnapshot, ProxyGroupSnapshot, ProxyNodeSnapshot,
    RecoverableErrorSnapshot, RuleEntry, RulesSnapshot, ServiceConnectionState,
    ServiceInstallRequirement, ServiceSnapshot, SettingsSnapshot, StreamKind, StreamStateSummary,
    StreamsSnapshot, SystemProxyOwnership, SystemProxySnapshot, TrafficSnapshot,
    VisibilitySnapshot,
};
use crate::streams::{StreamNotice, StreamsRuntime};

#[path = "actor_host.rs"]
mod host_ops;

const DEFAULT_COMMAND_CAPACITY: usize = 64;
const DEFAULT_EVENT_CAPACITY: usize = 256;
const INIT_TIMEOUT_SECS: u64 = 30;
const MAX_BUFFERED_CORE_EVENTS: usize = 256;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_AUTO_REFRESH_TICK: Duration = Duration::from_secs(30);
const DEFAULT_AUTO_REFRESH_INITIAL_DELAY: Duration = Duration::from_secs(10);
const DEFAULT_LOG_FLUSH_INTERVAL: Duration = Duration::from_millis(150);

pub(crate) type CoreFactory = Arc<
    dyn Fn(&AppPaths, AppSettings, &SupervisorOptions) -> Result<Box<dyn CoreBackend>, AppError>
        + Send
        + Sync,
>;

pub struct AppActorOptions {
    pub paths: Option<AppPaths>,
    pub core_path: Option<PathBuf>,
    pub supervisor_options: Option<SupervisorOptions>,
    pub download_options: DownloadOptions,
    pub command_capacity: usize,
    pub event_capacity: usize,
    pub auto_recover_on_start: bool,
    pub auto_start_core_after_recovery: bool,
    pub max_connections_snapshot: usize,
    pub max_rules_snapshot: usize,
    pub connection_poll_interval: Duration,
    pub log_flush_interval: Duration,
    pub auto_refresh_tick_interval: Duration,
    pub auto_refresh_initial_delay: Duration,
    pub stream_options: StreamOptions,
    pub platform_exe_path: Option<PathBuf>,
    pub service_transport_options: Option<ServiceTransportOptions>,
    pub service_installed_override: Option<bool>,
    pub host_switch_timeout: Duration,
    pub host_switch_reconcile_timeout: Duration,
    pub host_switch_poll_interval: Duration,
    pub service_poll_interval: Duration,
    pub service_status_timeout: Duration,
    pub(crate) service_client: Option<Arc<dyn ServiceClient>>,
    pub(crate) core_factory: Option<CoreFactory>,
    #[cfg(test)]
    pub(crate) host_switch_phase_observer: Option<Arc<dyn Fn(HostSwitchPhase) + Send + Sync>>,
    pub(crate) sysproxy_backend: Option<Box<dyn ProxyBackend + Send>>,
    pub(crate) auto_launch_backend: Option<Box<dyn AutoLaunchRestoreBackend + Send>>,
    pub(crate) deep_link_backend: Option<Box<dyn DeepLinkBackend + Send>>,
    pub(crate) service_manager: Option<Arc<dyn PrivilegedServiceManager>>,
    #[cfg(test)]
    pub(crate) fail_next_settings_save: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    pub(crate) fail_last_exit_clean_write: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    pub(crate) fail_host_switch_clears: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Default for AppActorOptions {
    fn default() -> Self {
        Self {
            paths: None,
            core_path: None,
            supervisor_options: None,
            download_options: DownloadOptions::default(),
            command_capacity: DEFAULT_COMMAND_CAPACITY,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            auto_recover_on_start: false,
            auto_start_core_after_recovery: false,
            max_connections_snapshot: DEFAULT_MAX_CONNECTIONS,
            max_rules_snapshot: DEFAULT_MAX_RULES,
            connection_poll_interval: DEFAULT_POLL_INTERVAL,
            log_flush_interval: DEFAULT_LOG_FLUSH_INTERVAL,
            auto_refresh_tick_interval: DEFAULT_AUTO_REFRESH_TICK,
            auto_refresh_initial_delay: DEFAULT_AUTO_REFRESH_INITIAL_DELAY,
            stream_options: StreamOptions::default(),
            platform_exe_path: None,
            service_transport_options: None,
            service_installed_override: None,
            host_switch_timeout: Duration::from_secs(30),
            host_switch_reconcile_timeout: Duration::from_secs(5),
            host_switch_poll_interval: Duration::from_millis(50),
            service_poll_interval: Duration::from_secs(1),
            service_status_timeout: Duration::from_secs(3),
            service_client: None,
            core_factory: None,
            #[cfg(test)]
            host_switch_phase_observer: None,
            sysproxy_backend: None,
            auto_launch_backend: None,
            deep_link_backend: None,
            service_manager: None,
            #[cfg(test)]
            fail_next_settings_save: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(test)]
            fail_last_exit_clean_write: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                false,
            )),
            #[cfg(test)]
            fail_host_switch_clears: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}

impl fmt::Debug for AppActorOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppActorOptions")
            .field("paths", &self.paths)
            .field("core_path", &self.core_path)
            .field("command_capacity", &self.command_capacity)
            .field("event_capacity", &self.event_capacity)
            .field("auto_recover_on_start", &self.auto_recover_on_start)
            .field(
                "auto_start_core_after_recovery",
                &self.auto_start_core_after_recovery,
            )
            .field(
                "has_sysproxy_backend_override",
                &self.sysproxy_backend.is_some(),
            )
            .finish()
    }
}

impl AppActorOptions {
    pub fn with_paths(mut self, paths: AppPaths) -> Self {
        self.paths = Some(paths);
        self
    }

    pub fn with_core_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.core_path = Some(path.into());
        self
    }

    pub fn with_sysproxy_backend<B: ProxyBackend + Send + 'static>(mut self, backend: B) -> Self {
        self.sysproxy_backend = Some(Box::new(backend));
        self
    }

    pub fn with_auto_launch_backend<B: AutoLaunchBackend + Send + 'static>(
        mut self,
        backend: B,
    ) -> Self {
        self.auto_launch_backend = Some(Box::new(PlainAutoLaunchRestore(Box::new(backend))));
        self
    }

    pub fn with_exact_auto_launch_backend<B: AutoLaunchRestoreBackend + Send + 'static>(
        mut self,
        backend: B,
    ) -> Self {
        self.auto_launch_backend = Some(Box::new(backend));
        self
    }

    pub fn with_deep_link_backend<B: DeepLinkBackend + Send + 'static>(
        mut self,
        backend: B,
    ) -> Self {
        self.deep_link_backend = Some(Box::new(backend));
        self
    }

    pub fn with_service_manager(mut self, manager: Arc<dyn PrivilegedServiceManager>) -> Self {
        self.service_manager = Some(manager);
        self
    }

    pub fn with_platform_exe_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.platform_exe_path = Some(path.into());
        self
    }

    pub fn with_stream_options(mut self, options: StreamOptions) -> Self {
        self.stream_options = options;
        self
    }

    pub fn with_service_client(mut self, client: Arc<dyn ServiceClient>) -> Self {
        self.service_client = Some(client);
        self.service_installed_override.get_or_insert(true);
        self
    }

    pub fn with_service_transport_options(mut self, options: ServiceTransportOptions) -> Self {
        self.service_transport_options = Some(options);
        self
    }

    pub fn with_service_pipe_name(mut self, pipe_name: impl Into<String>) -> Self {
        let mut options = self.service_transport_options.unwrap_or_default();
        options.pipe_name = pipe_name.into();
        self.service_transport_options = Some(options);
        self
    }

    pub fn with_service_installed(mut self, installed: bool) -> Self {
        self.service_installed_override = Some(installed);
        self
    }

    pub fn with_host_switch_timeouts(
        mut self,
        switch_timeout: Duration,
        reconcile_timeout: Duration,
    ) -> Self {
        self.host_switch_timeout = switch_timeout.max(Duration::from_millis(100));
        self.host_switch_reconcile_timeout = reconcile_timeout.max(Duration::from_millis(50));
        self
    }
}

pub struct AppActor;

impl AppActor {
    pub fn spawn(
        runtime: &RuntimeHandle,
        options: AppActorOptions,
    ) -> Result<AppActorHandle, AppError> {
        Self::spawn_with_tokio_handle(runtime.tokio_handle().clone(), options)
    }

    pub fn spawn_with_tokio_handle(
        tokio_handle: tokio::runtime::Handle,
        options: AppActorOptions,
    ) -> Result<AppActorHandle, AppError> {
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel(1);
        launch_actor(tokio_handle, options, move |result| {
            let _ = init_tx.send(result);
        });
        init_rx
            .recv_timeout(Duration::from_secs(INIT_TIMEOUT_SECS))
            .unwrap_or_else(|_| {
                Err(AppError::new(
                    AppErrorKind::StartupFailed,
                    "timed out while initializing AppActor",
                ))
            })
    }

    pub async fn spawn_async(
        runtime: &RuntimeHandle,
        options: AppActorOptions,
    ) -> Result<AppActorHandle, AppError> {
        let (init_tx, init_rx) = tokio::sync::oneshot::channel();
        launch_actor(runtime.tokio_handle().clone(), options, move |result| {
            let _ = init_tx.send(result);
        });
        init_rx.await.unwrap_or_else(|_| {
            Err(AppError::new(
                AppErrorKind::StartupFailed,
                "AppActor initialization task dropped",
            ))
        })
    }
}

fn launch_actor(
    tokio_handle: tokio::runtime::Handle,
    options: AppActorOptions,
    on_init: impl FnOnce(Result<AppActorHandle, AppError>) + Send + 'static,
) {
    let command_capacity = options.command_capacity.max(1);
    let event_capacity = options.event_capacity.max(1);
    let (cmd_tx, cmd_rx) = async_channel::bounded::<Envelope>(command_capacity);
    let (query_tx, query_rx) = async_channel::bounded::<ActorQuery>(command_capacity);
    let (event_tx, event_rx) = async_channel::bounded::<AppEvent>(event_capacity);
    let (snapshot_tx, snapshot_rx) = watch::channel(initial_placeholder_snapshot());
    let (streams_rt, stream_bus) = StreamsRuntime::new(options.log_flush_interval);

    let handle = AppActorHandle {
        inner: Arc::new(HandleInner {
            cmd_tx,
            query_tx,
            event_rx,
            snap_rx: snapshot_rx,
            traffic_rx: stream_bus.traffic,
            memory_rx: stream_bus.memory,
            logs_rx: stream_bus.logs,
            selection_counters: Mutex::new(HashMap::new()),
            shut_down: AtomicBool::new(false),
            shutdown_lock: tokio::sync::Mutex::new(()),
            shutdown_report: Mutex::new(None),
        }),
    };

    tokio_handle.spawn(async move {
        match ActorState::init(
            options,
            event_tx,
            snapshot_tx,
            streams_rt,
            stream_bus.notices,
        )
        .await
        {
            Ok(mut state) => {
                let auto_recover = state.options.auto_recover_on_start;
                if let Err(err) = state.finalize_startup().await {
                    on_init(Err(err));
                    return;
                }
                on_init(Ok(handle));
                if auto_recover && let Err(err) = state.recover_startup_impl().await {
                    tracing::warn!(error = %err, "automatic startup recovery failed");
                }
                state.run_loop(cmd_rx, query_rx).await;
            }
            Err(err) => on_init(Err(err)),
        }
    });
}

fn initial_placeholder_snapshot() -> AppSnapshot {
    AppSnapshot {
        revision: 0,
        phase: ActorPhase::Starting,
        unclean_exit_detected: false,
        active_host: crate::host_switch::HostKind::Local,
        tun: crate::snapshot::TunSnapshot::default(),
        service: crate::snapshot::ServiceSnapshot::default(),
        host_switch: None,
        recoverable_error: None,
        core: CoreStatusSnapshot::default_stopped(),
        profiles: ProfilesSnapshot::default(),
        proxies: ProxiesSnapshot::default(),
        settings: SettingsSnapshot {
            mixed_port: 7890,
            controller_port: 19090,
            actual_mixed_port: None,
            actual_controller_port: None,
            allow_lan: false,
            mode: ProxyMode::Rule,
            log_level: "info".to_string(),
            system_proxy_enabled: false,
            system_proxy_bypass: DEFAULT_BYPASS_FOR_OPTIONS.to_string(),
            disable_system_proxy_on_core_failure: true,
            test_url: "http://www.gstatic.com/generate_204".to_string(),
            test_timeout_ms: 5000,
            auto_update_subscriptions: true,
            close_to_tray: true,
            auto_launch: false,
            custom_core_path: None,
            tun_enabled: false,
            tun_stack: "mixed".to_string(),
        },
        system_proxy: SystemProxySnapshot {
            enabled: false,
            ownership: SystemProxyOwnership::Unowned,
            server: None,
        },
        busy: BusySnapshot::default(),
        last_notification: None,
        connections: ConnectionsSnapshot::default(),
        rules: RulesSnapshot::default(),
        visibility: VisibilitySnapshot::default(),
        streams: StreamsSnapshot::default(),
        auto_update: AutoUpdateSnapshot {
            enabled: true,
            ..AutoUpdateSnapshot::default()
        },
        auto_launch: AutoLaunchSnapshot::default(),
        deep_link: DeepLinkSnapshot::default(),
    }
}

const DEFAULT_BYPASS_FOR_OPTIONS: &str = "<local>;localhost;127.*;10.*;172.16.*;192.168.*;*.local";

enum ActorQuery {
    RefreshAutoLaunch(oneshot::Sender<Result<AutoLaunchSnapshot, AppError>>),
    InspectCoreResources(oneshot::Sender<Result<CoreResourceStatus, AppError>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoResourceState {
    pub name: String,
    pub present: bool,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreResourceStatus {
    pub resolved_core: PathBuf,
    pub core_exists: bool,
    pub source_label: String,
    pub core_bytes: u64,
    pub geodata: Vec<GeoResourceState>,
}

struct HandleInner {
    cmd_tx: async_channel::Sender<Envelope>,
    query_tx: async_channel::Sender<ActorQuery>,
    event_rx: async_channel::Receiver<AppEvent>,
    snap_rx: watch::Receiver<AppSnapshot>,
    traffic_rx: watch::Receiver<TrafficSnapshot>,
    memory_rx: watch::Receiver<MemorySnapshot>,
    logs_rx: watch::Receiver<LogSnapshot>,
    selection_counters: Mutex<HashMap<String, u64>>,
    shut_down: AtomicBool,
    shutdown_lock: tokio::sync::Mutex<()>,
    shutdown_report: Mutex<Option<ShutdownReport>>,
}

impl HandleInner {
    fn next_selection_seq(&self, group: &str) -> u64 {
        let mut map = self
            .selection_counters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = map.entry(group.to_string()).or_insert(0);
        *entry += 1;
        *entry
    }
}

/// Cloneable, thread-safe handle to the single background [`AppActor`]. All methods are safe to
/// call from GPUI listeners/`cx.spawn` (UI framework types are never used here).
#[derive(Clone)]
pub struct AppActorHandle {
    inner: Arc<HandleInner>,
}

impl fmt::Debug for AppActorHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppActorHandle")
            .field("closed", &self.inner.cmd_tx.is_closed())
            .finish()
    }
}

impl AppActorHandle {
    /// Latest snapshot synchronously from a `watch` slot (never blocks the actor).
    pub fn snapshot(&self) -> AppSnapshot {
        self.inner.snap_rx.borrow().clone()
    }

    /// Re-reads auto-launch status through the actor's configured backend, updates the published
    /// snapshot and returns the fresh status.
    pub async fn refresh_auto_launch_status(&self) -> Result<AutoLaunchSnapshot, AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(ActorQuery::RefreshAutoLaunch(reply_tx))
            .await
            .map_err(|_| {
                AppError::new(AppErrorKind::ActorClosed, "actor query channel is closed")
            })?;
        reply_rx
            .await
            .map_err(|_| AppError::new(AppErrorKind::ActorClosed, "actor dropped query response"))?
    }

    /// Inspects the resolved core binary and Geo data resources using the actor's current
    /// custom/explicit core path settings.
    pub async fn inspect_core_resources(&self) -> Result<CoreResourceStatus, AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(ActorQuery::InspectCoreResources(reply_tx))
            .await
            .map_err(|_| {
                AppError::new(AppErrorKind::ActorClosed, "actor query channel is closed")
            })?;
        reply_rx
            .await
            .map_err(|_| AppError::new(AppErrorKind::ActorClosed, "actor dropped query response"))?
    }

    #[cfg(test)]
    pub(crate) fn queued_command_count(&self) -> usize {
        self.inner.cmd_tx.len()
    }

    #[cfg(test)]
    pub(crate) fn try_submit_selection_seq(
        &self,
        group: &str,
        node: &str,
        selection_seq: u64,
    ) -> Submission {
        let operation_id = Uuid::new_v4().to_string();
        let (reply_tx, receiver) = oneshot::channel();
        let env = Envelope {
            command: AppCommand::SelectNode {
                group: group.to_string(),
                node: node.to_string(),
            },
            operation_id: operation_id.clone(),
            selection_seq: Some(selection_seq),
            reply: reply_tx,
            op_seq: None,
            follow_winner: false,
            followers: Vec::new(),
        };
        match self.inner.cmd_tx.try_send(env) {
            Ok(()) => Submission {
                operation_id,
                selection_seq: Some(selection_seq),
                receiver,
            },
            Err(_) => Submission::completed(operation_id, Err(AppError::queue_full())),
        }
    }

    /// Latest-only snapshot stream. In `cx.spawn`, await `changed().await` then call
    /// `borrow_and_update()` to read and mark the value seen so the loop never busy-spins.
    pub fn subscribe_snapshots(&self) -> watch::Receiver<AppSnapshot> {
        self.inner.snap_rx.clone()
    }

    /// Bounded best-effort stream of notifications and core status changes. Receivers share one
    /// consumer queue (subscribe once in UI). A full channel never blocks or stops the actor, and
    /// never drops command completions (those arrive on each `Submission`'s `oneshot`). The latest
    /// notification is also stored in `AppSnapshot::last_notification`.
    pub fn events(&self) -> async_channel::Receiver<AppEvent> {
        self.inner.event_rx.clone()
    }

    pub fn subscribe_traffic(&self) -> watch::Receiver<TrafficSnapshot> {
        self.inner.traffic_rx.clone()
    }

    pub fn traffic_snapshot(&self) -> TrafficSnapshot {
        self.inner.traffic_rx.borrow().clone()
    }

    pub fn subscribe_memory(&self) -> watch::Receiver<MemorySnapshot> {
        self.inner.memory_rx.clone()
    }

    pub fn memory_snapshot(&self) -> MemorySnapshot {
        self.inner.memory_rx.borrow().clone()
    }

    pub fn subscribe_logs(&self) -> watch::Receiver<LogSnapshot> {
        self.inner.logs_rx.clone()
    }

    pub fn logs_snapshot(&self) -> LogSnapshot {
        self.inner.logs_rx.borrow().clone()
    }

    /// Synchronous non-blocking submission for optimistic node clicks. Returns `Submission`
    /// immediately with `selection_seq: Some(_)` so UI can update its local selection and track
    /// staleness; a full queue yields a completed `Submission` with `AppErrorKind::QueueFull`.
    /// Coalesced raw submissions return `CommandOutcome::Coalesced`; use typed `select_node`
    /// to follow the winning selection's outcome instead.
    pub fn submit_select_node(
        &self,
        group: impl Into<String>,
        node: impl Into<String>,
    ) -> Submission {
        self.try_submit(AppCommand::SelectNode {
            group: group.into(),
            node: node.into(),
        })
    }

    pub async fn submit(&self, command: AppCommand) -> Submission {
        self.submit_with(command, false).await
    }

    async fn submit_with(&self, command: AppCommand, follow_winner: bool) -> Submission {
        let operation_id = Uuid::new_v4().to_string();
        let selection_seq = match &command {
            AppCommand::SelectNode { group, .. } => Some(self.inner.next_selection_seq(group)),
            _ => None,
        };
        if self.inner.shut_down.load(Ordering::SeqCst) {
            return Submission::completed(operation_id, Err(AppError::shutting_down()));
        }
        let (reply_tx, receiver) = oneshot::channel();
        let env = Envelope {
            command,
            operation_id: operation_id.clone(),
            selection_seq,
            reply: reply_tx,
            op_seq: None,
            follow_winner,
            followers: Vec::new(),
        };
        match self.inner.cmd_tx.send(env).await {
            Ok(()) => Submission {
                operation_id,
                selection_seq,
                receiver,
            },
            Err(_) => Submission::completed(operation_id, Err(AppError::shutting_down())),
        }
    }

    pub fn try_submit(&self, command: AppCommand) -> Submission {
        self.try_submit_with(command, false)
    }

    fn try_submit_with(&self, command: AppCommand, follow_winner: bool) -> Submission {
        let operation_id = Uuid::new_v4().to_string();
        let selection_seq = match &command {
            AppCommand::SelectNode { group, .. } => Some(self.inner.next_selection_seq(group)),
            _ => None,
        };
        if self.inner.shut_down.load(Ordering::SeqCst) {
            return Submission::completed(operation_id, Err(AppError::shutting_down()));
        }
        let (reply_tx, receiver) = oneshot::channel();
        let env = Envelope {
            command,
            operation_id: operation_id.clone(),
            selection_seq,
            reply: reply_tx,
            op_seq: None,
            follow_winner,
            followers: Vec::new(),
        };
        match self.inner.cmd_tx.try_send(env) {
            Ok(()) => Submission {
                operation_id,
                selection_seq,
                receiver,
            },
            Err(async_channel::TrySendError::Full(_)) => {
                Submission::completed(operation_id, Err(AppError::queue_full()))
            }
            Err(async_channel::TrySendError::Closed(_)) => {
                Submission::completed(operation_id, Err(AppError::shutting_down()))
            }
        }
    }

    /// Raw command submission returning the explicit `CommandOutcome` (a superseded coalesced
    /// submission returns `Ok(CommandOutcome::Coalesced { .. })`). Typed helpers such as
    /// [`Self::set_mode`] and [`Self::select_node`] instead follow the winning operation's outcome.
    pub async fn execute(&self, command: AppCommand) -> Result<CommandOutcome, AppError> {
        let submission = self.submit(command).await;
        submission.await.result
    }

    async fn execute_for_typed(&self, command: AppCommand) -> Result<CommandOutcome, AppError> {
        let submission = self.submit_with(command, true).await;
        submission.await.result
    }

    async fn execute_typed<T, F>(&self, command: AppCommand, extract: F) -> Result<T, AppError>
    where
        F: FnOnce(CommandOutcome) -> Option<T>,
    {
        let outcome = self.execute_for_typed(command).await?;
        extract(outcome).ok_or_else(|| {
            AppError::new(
                AppErrorKind::ActorClosed,
                "actor returned an unexpected outcome variant for command",
            )
        })
    }

    /// Explicit startup recovery: resolves interrupted system-proxy write intents / restores only
    /// provably app-owned `sysproxy_applied` backups (never overwrites external registry values),
    /// reconciles committed metadata, recovers an interrupted `runtime/state.json` pending
    /// transaction (starts/rolls forward the core only when `pending` exists), and sets
    /// `last_exit_clean=false` in `ui-state.json`. External modifications and recovery errors are
    /// reported in the returned `RecoveryReport` and notifications, not hidden.
    pub async fn recover_startup(&self) -> Result<RecoveryReport, AppError> {
        self.execute_typed(AppCommand::RecoverStartup, |out| match out {
            CommandOutcome::StartupRecovered(report) => Some(report),
            _ => None,
        })
        .await
    }

    pub async fn add_subscription(
        &self,
        url: impl Into<String>,
        name: Option<String>,
        activate: bool,
    ) -> Result<SubscriptionResult, AppError> {
        self.execute_typed(
            AppCommand::AddSubscription {
                url: url.into(),
                name,
                activate,
            },
            |out| match out {
                CommandOutcome::SubscriptionAdded(result) => Some(result),
                _ => None,
            },
        )
        .await
    }

    pub async fn import_local_links(
        &self,
        name: impl Into<String>,
        text: impl Into<String>,
        activate: bool,
    ) -> Result<SubscriptionResult, AppError> {
        self.execute_typed(
            AppCommand::ImportLocalLinks {
                name: name.into(),
                text: text.into(),
                activate,
            },
            |out| match out {
                CommandOutcome::LocalLinksImported(result) => Some(result),
                _ => None,
            },
        )
        .await
    }

    pub async fn refresh_subscription(
        &self,
        profile_id: &str,
    ) -> Result<SubscriptionResult, AppError> {
        self.execute_typed(
            AppCommand::RefreshSubscription {
                profile_id: profile_id.to_string(),
            },
            |out| match out {
                CommandOutcome::SubscriptionRefreshed(result) => Some(result),
                _ => None,
            },
        )
        .await
    }

    pub async fn activate_subscription(
        &self,
        profile_id: &str,
    ) -> Result<SubscriptionResult, AppError> {
        self.execute_typed(
            AppCommand::ActivateSubscription {
                profile_id: profile_id.to_string(),
            },
            |out| match out {
                CommandOutcome::SubscriptionActivated(result) => Some(result),
                _ => None,
            },
        )
        .await
    }

    pub async fn delete_subscription(&self, profile_id: &str) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::DeleteSubscription {
            profile_id: profile_id.to_string(),
        })
        .await
        .map(|_| ())
    }

    pub async fn start_core(&self) -> Result<CoreStatusSnapshot, AppError> {
        self.execute_typed(AppCommand::StartCore, |out| match out {
            CommandOutcome::CoreStatus(status) => Some(status),
            _ => None,
        })
        .await
    }

    pub async fn stop_core(&self) -> Result<CoreStatusSnapshot, AppError> {
        self.execute_typed(AppCommand::StopCore, |out| match out {
            CommandOutcome::CoreStatus(status) => Some(status),
            _ => None,
        })
        .await
    }

    pub async fn restart_core(&self) -> Result<CoreStatusSnapshot, AppError> {
        self.execute_typed(AppCommand::RestartCore, |out| match out {
            CommandOutcome::CoreStatus(status) => Some(status),
            _ => None,
        })
        .await
    }

    pub async fn recover_core(&self) -> Result<CoreStatusSnapshot, AppError> {
        self.execute_typed(AppCommand::RecoverCore, |out| match out {
            CommandOutcome::CoreStatus(status) => Some(status),
            _ => None,
        })
        .await
    }

    /// Selects `node` in `group` through the serialized core queue. If superseded by a newer
    /// queued selection on the same group before starting, resolves with the winning selection's
    /// `SelectionResult` (and `Ok` only when that winner succeeded) instead of an error.
    pub async fn select_node(&self, group: &str, node: &str) -> Result<SelectionResult, AppError> {
        self.execute_typed(
            AppCommand::SelectNode {
                group: group.to_string(),
                node: node.to_string(),
            },
            |out| match out {
                CommandOutcome::NodeSelected(result) => Some(result),
                _ => None,
            },
        )
        .await
    }

    pub async fn test_node_delay(
        &self,
        name: &str,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
    ) -> Result<NodeDelayResult, AppError> {
        self.execute_typed(
            AppCommand::TestNodeDelay {
                name: name.to_string(),
                test_url,
                timeout_ms,
            },
            |out| match out {
                CommandOutcome::NodeDelayTested(result) => Some(result),
                _ => None,
            },
        )
        .await
    }

    pub async fn test_group_delay(
        &self,
        group: &str,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
    ) -> Result<GroupDelayResult, AppError> {
        self.execute_typed(
            AppCommand::TestGroupDelay {
                group: group.to_string(),
                test_url,
                timeout_ms,
            },
            |out| match out {
                CommandOutcome::GroupDelayTested(result) => Some(result),
                _ => None,
            },
        )
        .await
    }

    /// Persists `mode` via a candidate commit. If a queued `SetMode` is superseded by a newer mode
    /// request before starting, this resolves with the winning request's outcome: `Ok(())` only
    /// after the winner commits, or `Err` if the winner fails (never fake success).
    pub async fn set_mode(&self, mode: ProxyMode) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::SetMode { mode })
            .await
            .map(|_| ())
    }

    pub async fn update_settings(
        &self,
        patch: SettingsPatch,
    ) -> Result<SettingsSnapshot, AppError> {
        self.execute_for_typed(AppCommand::UpdateSettings { patch })
            .await?;
        Ok(self.snapshot().settings)
    }

    pub async fn set_system_proxy(&self, enabled: bool) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::SetSystemProxy { enabled })
            .await
            .map(|_| ())
    }

    pub async fn toggle_system_proxy(&self) -> Result<bool, AppError> {
        self.execute_typed(AppCommand::ToggleSystemProxy, |out| match out {
            CommandOutcome::SystemProxyChanged { enabled } => Some(enabled),
            _ => None,
        })
        .await
    }

    pub async fn refresh_connections(&self) -> Result<ConnectionsSnapshot, AppError> {
        self.execute_typed(AppCommand::FetchConnections, |out| match out {
            CommandOutcome::ConnectionsSnapshot(snap) => Some(snap),
            _ => None,
        })
        .await
    }

    pub async fn refresh_rules(&self) -> Result<RulesSnapshot, AppError> {
        self.execute_typed(AppCommand::FetchRules, |out| match out {
            CommandOutcome::RulesSnapshot(snap) => Some(snap),
            _ => None,
        })
        .await
    }

    pub async fn close_connection(&self, id: &str) -> Result<ConnectionCloseResult, AppError> {
        self.execute_typed(
            AppCommand::CloseConnection { id: id.to_string() },
            |out| match out {
                CommandOutcome::ConnectionsClosed(res) => Some(res),
                _ => None,
            },
        )
        .await
    }

    pub async fn close_all_connections(&self) -> Result<ConnectionCloseResult, AppError> {
        self.execute_typed(AppCommand::CloseAllConnections, |out| match out {
            CommandOutcome::ConnectionsClosed(res) => Some(res),
            _ => None,
        })
        .await
    }

    pub async fn set_connections_page_visible(
        &self,
        visible: bool,
    ) -> Result<VisibilitySnapshot, AppError> {
        self.execute_typed(
            AppCommand::SetConnectionsPageVisible { visible },
            |out| match out {
                CommandOutcome::VisibilityChanged(snap) => Some(snap),
                _ => None,
            },
        )
        .await
    }

    pub async fn set_window_visible(&self, visible: bool) -> Result<VisibilitySnapshot, AppError> {
        self.execute_typed(AppCommand::SetWindowVisible { visible }, |out| match out {
            CommandOutcome::VisibilityChanged(snap) => Some(snap),
            _ => None,
        })
        .await
    }

    pub async fn set_connections_visibility(
        &self,
        page_visible: bool,
        window_visible: bool,
    ) -> Result<VisibilitySnapshot, AppError> {
        self.execute_typed(
            AppCommand::SetConnectionsVisibility {
                page_visible,
                window_visible,
            },
            |out| match out {
                CommandOutcome::VisibilityChanged(snap) => Some(snap),
                _ => None,
            },
        )
        .await
    }

    pub async fn start_stream(
        &self,
        kind: StreamKind,
        log_level: Option<LogLevel>,
    ) -> Result<StreamStateSummary, AppError> {
        self.execute_typed(
            AppCommand::StartStream { kind, log_level },
            |out| match out {
                CommandOutcome::StreamStateChanged { summary, .. } => Some(summary),
                _ => None,
            },
        )
        .await
    }

    pub async fn stop_stream(&self, kind: StreamKind) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::StopStream { kind })
            .await
            .map(|_| ())
    }

    pub async fn clear_logs(&self) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::ClearLogs)
            .await
            .map(|_| ())
    }

    pub async fn set_subscription_auto_update(
        &self,
        profile_id: &str,
        auto_update: bool,
    ) -> Result<ProfileSummary, AppError> {
        self.execute_typed(
            AppCommand::SetSubscriptionAutoUpdate {
                profile_id: profile_id.to_string(),
                auto_update,
            },
            |out| match out {
                CommandOutcome::ProfileUpdated(summary) => Some(summary),
                _ => None,
            },
        )
        .await
    }

    pub async fn set_subscription_interval(
        &self,
        profile_id: &str,
        interval_hours: Option<u64>,
    ) -> Result<ProfileSummary, AppError> {
        self.execute_typed(
            AppCommand::SetSubscriptionInterval {
                profile_id: profile_id.to_string(),
                interval_hours,
            },
            |out| match out {
                CommandOutcome::ProfileUpdated(summary) => Some(summary),
                _ => None,
            },
        )
        .await
    }

    pub async fn set_auto_launch(&self, enabled: bool) -> Result<AutoLaunchSnapshot, AppError> {
        self.execute_typed(AppCommand::SetAutoLaunch { enabled }, |out| match out {
            CommandOutcome::AutoLaunchChanged(snap) => Some(snap),
            _ => None,
        })
        .await
    }

    pub async fn set_deep_link_registration(
        &self,
        enabled: bool,
    ) -> Result<DeepLinkRegistrationStatus, AppError> {
        self.execute_typed(
            AppCommand::SetDeepLinkRegistration { enabled },
            |out| match out {
                CommandOutcome::DeepLinkRegistrationChanged(snap) => Some(snap),
                _ => None,
            },
        )
        .await
    }

    pub async fn request_deep_link_import(
        &self,
        deep_link: &str,
    ) -> Result<DeepLinkImportPrompt, AppError> {
        self.execute_typed(
            AppCommand::RequestDeepLinkImport {
                deep_link: deep_link.to_string(),
            },
            |out| match out {
                CommandOutcome::DeepLinkImportRequested(prompt) => Some(prompt),
                _ => None,
            },
        )
        .await
    }

    pub async fn request_import_url(&self, url: &str) -> Result<DeepLinkImportPrompt, AppError> {
        self.execute_typed(
            AppCommand::RequestImportUrl {
                url: url.to_string(),
            },
            |out| match out {
                CommandOutcome::DeepLinkImportRequested(prompt) => Some(prompt),
                _ => None,
            },
        )
        .await
    }

    pub async fn confirm_deep_link_import(
        &self,
        request_id: &str,
        name: Option<String>,
        activate: bool,
    ) -> Result<SubscriptionResult, AppError> {
        self.execute_typed(
            AppCommand::ConfirmDeepLinkImport {
                request_id: request_id.to_string(),
                name,
                activate,
            },
            |out| match out {
                CommandOutcome::SubscriptionAdded(res) => Some(res),
                _ => None,
            },
        )
        .await
    }

    pub async fn dismiss_deep_link_import(&self, request_id: &str) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::DismissDeepLinkImport {
            request_id: request_id.to_string(),
        })
        .await
        .map(|_| ())
    }

    pub async fn set_custom_core_path(
        &self,
        path: Option<PathBuf>,
    ) -> Result<SettingsSnapshot, AppError> {
        self.execute_for_typed(AppCommand::SetCustomCorePath { path })
            .await?;
        Ok(self.snapshot().settings)
    }

    pub async fn set_tun_enabled(&self, enabled: bool) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::SetTunEnabled { enabled })
            .await
            .map(|_| ())
    }

    pub async fn set_tun_stack(&self, stack: impl Into<String>) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::SetTunStack {
            stack: stack.into(),
        })
        .await
        .map(|_| ())
    }

    pub async fn retry_host_switch(&self) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::RetryHostSwitch)
            .await
            .map(|_| ())
    }

    pub async fn reconnect_service(&self) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::ReconnectService)
            .await
            .map(|_| ())
    }

    pub async fn refresh_service_status(&self) -> Result<ServiceSnapshot, AppError> {
        match self
            .execute_for_typed(AppCommand::RefreshServiceStatus)
            .await?
        {
            CommandOutcome::ServiceStatusChanged(snapshot) => Ok(snapshot),
            _ => Err(AppError::new(
                AppErrorKind::CoreQueryFailed,
                "unexpected outcome for refresh_service_status",
            )),
        }
    }

    pub async fn clear_recoverable_error(&self) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::ClearRecoverableError)
            .await
            .map(|_| ())
    }

    /// Graceful serialized shutdown: stops the ordinary core and runs platform compare-and-restore
    /// of application-owned system proxy settings (external modifications are preserved).
    /// When `report.clean_exit == true`, also joins the core supervisor, persists
    /// `last_exit_clean=true`, caches the report, and terminates the actor (remaining unexecuted
    /// commands receive explicit `ShuttingDown` completions). When `report.clean_exit == false`,
    /// the report is NOT cached and the actor stays alive in `Ready` phase so UI can fix external
    /// modifications/transient errors and call `shutdown()` again to retry, or call
    /// [`Self::force_shutdown`] to exit without further retry.
    pub async fn shutdown(&self) -> Result<ShutdownReport, AppError> {
        let _guard = self.inner.shutdown_lock.lock().await;
        if let Some(report) = self.cached_shutdown_report() {
            return Ok(report);
        }
        match self.execute_for_typed(AppCommand::Shutdown).await {
            Ok(CommandOutcome::Shutdown(report)) => {
                if report.clean_exit {
                    *self
                        .inner
                        .shutdown_report
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(report.clone());
                    self.inner.shut_down.store(true, Ordering::SeqCst);
                }
                Ok(report)
            }
            Ok(_) => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "actor exited without returning a shutdown report",
            )),
            Err(err) => Err(err),
        }
    }

    /// Explicit force quit after a failed shutdown (design §6.3/§10.2): performs best-effort core
    /// stop and app-owned system proxy restore, then terminates and caches the report even if
    /// `report.clean_exit` is `false` (and never rewrites `last_exit_clean` to `true` on failure).
    pub async fn force_shutdown(&self) -> Result<ShutdownReport, AppError> {
        let _guard = self.inner.shutdown_lock.lock().await;
        if let Some(report) = self.cached_shutdown_report() {
            return Ok(report);
        }
        match self.execute_for_typed(AppCommand::ForceShutdown).await {
            Ok(CommandOutcome::Shutdown(report)) => {
                *self
                    .inner
                    .shutdown_report
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(report.clone());
                self.inner.shut_down.store(true, Ordering::SeqCst);
                Ok(report)
            }
            Ok(_) => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "actor exited without returning a force shutdown report",
            )),
            Err(err) => Err(err),
        }
    }

    fn cached_shutdown_report(&self) -> Option<ShutdownReport> {
        self.inner
            .shutdown_report
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

struct Envelope {
    command: AppCommand,
    operation_id: String,
    selection_seq: Option<u64>,
    reply: oneshot::Sender<CommandCompletion>,
    op_seq: Option<u64>,
    follow_winner: bool,
    followers: Vec<FollowerReply>,
}

struct FollowerReply {
    operation_id: String,
    op_seq: u64,
    reply: oneshot::Sender<CommandCompletion>,
}

struct ActorState {
    options: AppActorOptions,
    paths: AppPaths,
    settings_store: SettingsStore,
    profile_store: ProfileStore,
    runtime_store: RuntimeStore,
    sysproxy_mgr: SysproxyManager,
    sysproxy_backend: DynProxyBackend,
    core: Option<Arc<dyn CoreBackend>>,
    core_events_rx: Option<async_channel::Receiver<CoreRuntimeEvent>>,
    core_init_error: Option<AppError>,
    settings: AppSettings,
    settings_revision: u64,
    next_op_seq: u64,
    unclean_exit_detected: bool,
    snapshot: AppSnapshot,
    snapshot_tx: watch::Sender<AppSnapshot>,
    event_tx: async_channel::Sender<AppEvent>,
    notification_seq: u64,
    group_selection_seq: HashMap<String, u64>,
    group_last_applied_seq: HashMap<String, u64>,
    tested_nodes: BTreeSet<String>,
    next_poll_at: Option<TokioInstant>,
    active_poll: Option<ActivePoll>,
    poll_session: u64,
    next_auto_refresh_at: Option<TokioInstant>,
    auto_refresh_backoff: HashMap<String, TokioInstant>,
    active_auto_refresh: Option<ActiveAutoRefresh>,
    shutdown_saved_streams: Option<([bool; 3], Option<LogLevel>)>,
    preferred_group_order_cache: Option<PreferredGroupOrderCache>,
    streams_rt: StreamsRuntime,
    stream_notices_rx: async_channel::Receiver<StreamNotice>,
    auto_launch_backend: Arc<Mutex<Box<dyn AutoLaunchRestoreBackend + Send>>>,
    deep_link_backend: Arc<Mutex<Box<dyn DeepLinkBackend + Send>>>,
    service_manager: Arc<dyn PrivilegedServiceManager>,
    platform_exe_path: PathBuf,
    pending_deep_link: Option<(DeepLinkImportPrompt, String)>,
    active_host: HostKind,
    service_client: Option<Arc<dyn ServiceClient>>,
    service_client_initialized: bool,
    injected_service_client: bool,
    service_installed: bool,
    service_status_cache: Option<ServiceStatus>,
    service_core_backend: Option<Arc<ServiceCoreBackend>>,
    local_core: Option<Arc<dyn CoreBackend>>,
    host_switch: Option<HostSwitchRecord>,
    cleared_host_switch_operation_id: Option<String>,
    recoverable_error: Option<RecoverableErrorSnapshot>,
    last_failed_switch_target: Option<HostKind>,
    host_ownership_unconfirmed: bool,
    host_switch_sysproxy_reconciled: bool,
    adoption_failure_recorded: bool,
    next_service_poll_at: Option<TokioInstant>,
}

impl ActorState {
    async fn init(
        mut options: AppActorOptions,
        event_tx: async_channel::Sender<AppEvent>,
        snapshot_tx: watch::Sender<AppSnapshot>,
        streams_rt: StreamsRuntime,
        stream_notices_rx: async_channel::Receiver<StreamNotice>,
    ) -> Result<Self, AppError> {
        let paths = options.paths.clone().unwrap_or_else(default_app_paths);
        let settings_store = SettingsStore::from_paths(paths.clone());
        let settings = settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, ""))?;
        let profile_store = ProfileStore::new(paths.root().to_path_buf());
        let profiles_file = profile_store
            .load_profiles()
            .map_err(|e| AppError::from_store(&e, &settings.controller_secret))?;
        let runtime_store = RuntimeStore::from_paths(paths.clone());

        let sysproxy_mgr = SysproxyManager::under_home(paths.root());
        let mut sysproxy_backend = DynProxyBackend(
            options
                .sysproxy_backend
                .take()
                .unwrap_or_else(gpui_proxy_platform::default_proxy_backend),
        );

        let service_manager = options
            .service_manager
            .clone()
            .unwrap_or_else(gpui_proxy_platform::default_service_manager);
        let ui_state_path = sysproxy_mgr.store().path().to_path_buf();
        let ui_map = read_ui_state_map(&ui_state_path)?;
        let initial_host_switch = parse_host_switch(&ui_map)?;
        let injected_service_client = options.service_client.is_some();
        let service_installed = options.service_installed_override.unwrap_or_else(|| {
            injected_service_client
                || service_manager
                    .query_status(gpui_proxy_platform::privilege::SERVICE_NAME)
                    .ok()
                    .flatten()
                    .is_some()
        });
        let unclean_exit_detected =
            ui_map.get("last_exit_clean").and_then(Value::as_bool) == Some(false);
        let next_op_seq = ui_map
            .get("next_op_seq")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1);
        write_ui_state_fields(
            &ui_state_path,
            &[
                ("last_exit_clean", json!(false)),
                ("next_op_seq", json!(next_op_seq)),
            ],
        )?;

        let settings_revision = runtime_store
            .load_state()
            .ok()
            .and_then(|s| s.committed_metadata.map(|m| m.settings_revision))
            .unwrap_or(0);

        let sysproxy_snapshot = sysproxy_mgr
            .status(&mut sysproxy_backend)
            .map(|st| SystemProxySnapshot::from_platform(&st, settings.system_proxy_enabled))
            .unwrap_or_else(|_| SystemProxySnapshot {
                enabled: settings.system_proxy_enabled,
                ownership: SystemProxyOwnership::Unowned,
                server: None,
            });

        let mut snapshot = initial_placeholder_snapshot();
        snapshot.unclean_exit_detected = unclean_exit_detected;
        snapshot.profiles = ProfilesSnapshot {
            active_profile_id: profiles_file.active_profile_id.clone(),
            profiles: profiles_file
                .profiles
                .iter()
                .map(|e| ProfileSummary::from_entry(e, profiles_file.active_profile_id.as_deref()))
                .collect(),
        };
        snapshot.settings = SettingsSnapshot::from_settings(&settings, &CoreStatus::default());
        snapshot.system_proxy = sysproxy_snapshot;
        snapshot.host_switch = initial_host_switch.clone();
        snapshot.tun.enabled = tun_enabled_setting(&settings);
        snapshot.tun.stack = tun_stack_setting(&settings);
        snapshot.tun.switching = initial_host_switch.is_some();
        snapshot.service.installed = service_installed;
        snapshot.service.install_required = !service_installed;
        snapshot.service.install_requirement = if service_installed {
            ServiceInstallRequirement::NotRequired
        } else {
            ServiceInstallRequirement::NotInstalled
        };
        snapshot.auto_update.enabled = settings.auto_update_subscriptions;

        let auto_launch_backend: Box<dyn AutoLaunchRestoreBackend + Send> =
            options.auto_launch_backend.take().unwrap_or_else(|| {
                Box::new(PlainAutoLaunchRestore(
                    gpui_proxy_platform::default_auto_launch_backend(),
                ))
            });
        let deep_link_backend: Box<dyn DeepLinkBackend + Send> = options
            .deep_link_backend
            .take()
            .unwrap_or_else(gpui_proxy_platform::default_deep_link_backend);
        let platform_exe_path = options
            .platform_exe_path
            .clone()
            .or_else(|| std::env::current_exe().ok())
            .unwrap_or_else(|| PathBuf::from(gpui_proxy_platform::APP_BINARY_NAME));
        let next_auto_refresh_at = Some(
            TokioInstant::now()
                + options
                    .auto_refresh_initial_delay
                    .min(Duration::from_secs(300)),
        );

        let initial_service_client = options.service_client.take();
        let initial_service_poll_interval =
            options.service_poll_interval.max(Duration::from_millis(50));
        let mut state = Self {
            options,
            paths,
            settings_store,
            profile_store,
            runtime_store,
            sysproxy_mgr,
            sysproxy_backend,
            core: None,
            core_events_rx: None,
            core_init_error: None,
            settings,
            settings_revision,
            next_op_seq,
            unclean_exit_detected,
            snapshot,
            snapshot_tx,
            event_tx,
            notification_seq: 0,
            group_selection_seq: HashMap::new(),
            group_last_applied_seq: HashMap::new(),
            tested_nodes: BTreeSet::new(),
            next_poll_at: None,
            active_poll: None,
            poll_session: 0,
            next_auto_refresh_at,
            auto_refresh_backoff: HashMap::new(),
            active_auto_refresh: None,
            shutdown_saved_streams: None,
            preferred_group_order_cache: None,
            streams_rt,
            stream_notices_rx,
            auto_launch_backend: Arc::new(Mutex::new(auto_launch_backend)),
            deep_link_backend: Arc::new(Mutex::new(deep_link_backend)),
            service_manager,
            platform_exe_path,
            pending_deep_link: None,
            active_host: HostKind::Local,
            service_client: initial_service_client,
            service_client_initialized: injected_service_client,
            injected_service_client,
            service_installed,
            service_status_cache: None,
            service_core_backend: None,
            local_core: None,
            host_switch: initial_host_switch.clone(),
            cleared_host_switch_operation_id: None,
            recoverable_error: None,
            last_failed_switch_target: None,
            host_ownership_unconfirmed: service_installed && initial_host_switch.is_none(),
            host_switch_sysproxy_reconciled: false,
            adoption_failure_recorded: false,
            next_service_poll_at: Some(TokioInstant::now() + initial_service_poll_interval),
        };
        state.refresh_auto_launch_snapshot();
        state.refresh_deep_link_registration_snapshot();
        Ok(state)
    }

    async fn finalize_startup(&mut self) -> Result<(), AppError> {
        if let Err(err) = self.reconcile_startup_hosts().await {
            self.record_recoverable_error(&err, self.host_switch.as_ref().map(|r| r.to_host));
            self.push_notification(
                NotificationLevel::Warning,
                format!("宿主启动对账未完成：{}", err.message),
                Some(err.kind),
                None,
                None,
                None,
            );
        }
        if self.host_switch.is_none()
            && !self.host_ownership_unconfirmed
            && self.active_host == HostKind::Local
            && let Err(err) = self.ensure_core_backend()
        {
            self.snapshot.core.last_error = Some(err.message.clone());
            self.core_init_error = Some(err);
        }
        self.refresh_profiles_snapshot()?;
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        self.refresh_host_snapshots();
        if self.snapshot.core.is_running()
            && let Err(err) = self.refresh_proxies_from_core().await
        {
            tracing::warn!(error = %err, "proxy snapshot refresh failed");
        }
        self.snapshot.phase = ActorPhase::Ready;
        self.publish();
        Ok(())
    }

    fn ensure_core_backend(&mut self) -> Result<Arc<dyn CoreBackend>, AppError> {
        if self.active_host == HostKind::Service {
            if self.core.is_none() {
                let st = self.service_status_cache.clone().unwrap_or_default();
                self.install_service_backend(st)?;
            }
            return self.core.clone().ok_or_else(|| {
                AppError::new(AppErrorKind::CoreNotRunning, "core backend is unavailable")
            });
        }
        if let Some(local) = self.local_core.clone() {
            if self.core.as_ref().is_none_or(|c| !Arc::ptr_eq(c, &local)) {
                self.core_events_rx = Some(local.events());
                self.core = Some(local.clone());
                self.refresh_core_snapshot();
            }
            return Ok(local);
        }
        if let Some(existing) = self.core.clone() {
            return Ok(existing);
        }
        let settings = self
            .settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, &self.settings.controller_secret))?;
        let secret = settings.controller_secret.clone();
        let mut sup_options = match &self.options.supervisor_options {
            Some(template) => {
                let mut opts = template.clone();
                opts.settings = settings.clone();
                opts.core_path =
                    resolve_core_path(self.options.core_path.as_deref(), &settings, &self.paths);
                opts
            }
            None => {
                let core_path =
                    resolve_core_path(self.options.core_path.as_deref(), &settings, &self.paths);
                SupervisorOptions::new(core_path, settings.clone())
            }
        };
        self.apply_local_metadata_policy(&mut sup_options);

        let built: Result<Box<dyn CoreBackend>, AppError> = match &self.options.core_factory {
            Some(factory) => factory(&self.paths, settings.clone(), &sup_options),
            None => SupervisorCoreBackend::new(&self.paths, sup_options)
                .map(|b| Box::new(b) as Box<dyn CoreBackend>)
                .map_err(|e| AppError::from_supervisor(&e, &secret)),
        };
        match built {
            Ok(backend) => {
                self.core_events_rx = Some(backend.events());
                let shared: Arc<dyn CoreBackend> = Arc::from(backend);
                self.local_core = Some(shared.clone());
                self.core = Some(shared.clone());
                self.core_init_error = None;
                self.settings = settings;
                let status = shared.status();
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                self.settings_revision = self
                    .runtime_store
                    .load_state()
                    .ok()
                    .and_then(|s| s.committed_metadata.map(|m| m.settings_revision))
                    .unwrap_or(self.settings_revision)
                    .max(self.settings_revision);
                Ok(shared)
            }
            Err(err) => {
                self.core_init_error = Some(err.clone());
                self.snapshot.core.last_error = Some(err.message.clone());
                Err(err)
            }
        }
    }

    fn publish(&mut self) {
        self.snapshot.revision = self.snapshot.revision.saturating_add(1);
        self.snapshot_tx.send_replace(self.snapshot.clone());
    }

    fn push_notification(
        &mut self,
        level: NotificationLevel,
        message: impl AsRef<str>,
        error_kind: Option<AppErrorKind>,
        operation_id: Option<String>,
        op_seq: Option<u64>,
        profile_id: Option<String>,
    ) {
        self.notification_seq += 1;
        let notification = AppNotification {
            seq: self.notification_seq,
            operation_id,
            op_seq,
            level,
            message: redact_text(message.as_ref(), &[&self.settings.controller_secret]),
            error_kind,
            profile_id,
        };
        self.snapshot.last_notification = Some(notification.clone());
        if self
            .event_tx
            .try_send(AppEvent::Notification(notification))
            .is_err()
        {
            self.snapshot.busy.dropped_events += 1;
        }
    }

    fn push_core_status_event(&mut self) {
        if self
            .event_tx
            .try_send(AppEvent::CoreStatus(self.snapshot.core.clone()))
            .is_err()
        {
            self.snapshot.busy.dropped_events += 1;
        }
    }

    fn refresh_core_snapshot(&mut self) {
        if let Some(core) = &self.core {
            let status = core.status();
            self.snapshot.core =
                CoreStatusSnapshot::from_core_status(&status, &self.settings.controller_secret);
        }
    }

    fn refresh_settings_snapshot(&mut self) {
        self.settings.sync_extra_from_typed();
        let status = self.core.as_ref().map(|c| c.status()).unwrap_or_default();
        self.snapshot.settings = SettingsSnapshot::from_settings(&self.settings, &status);
        self.snapshot.system_proxy.enabled = self.settings.system_proxy_enabled;
        self.snapshot.tun.enabled = tun_enabled_setting(&self.settings);
        self.snapshot.tun.stack = tun_stack_setting(&self.settings);
        self.snapshot.tun.switching = self.host_switch.is_some();
        self.snapshot.host_switch = self.host_switch.clone();
        self.snapshot.active_host = self.active_host;
    }

    fn refresh_sysproxy_snapshot(&mut self) {
        if let Ok(st) = self.sysproxy_mgr.status(&mut self.sysproxy_backend) {
            self.snapshot.system_proxy =
                SystemProxySnapshot::from_platform(&st, self.settings.system_proxy_enabled);
        } else {
            self.snapshot.system_proxy.enabled = self.settings.system_proxy_enabled;
        }
    }

    fn refresh_profiles_snapshot(&mut self) -> Result<(), AppError> {
        let secret = self.settings.controller_secret.clone();
        let file = self
            .profile_store
            .load_profiles()
            .map_err(|e| AppError::from_store(&e, &secret))?;
        self.snapshot.profiles = ProfilesSnapshot {
            active_profile_id: file.active_profile_id.clone(),
            profiles: file
                .profiles
                .iter()
                .map(|e| ProfileSummary::from_entry(e, file.active_profile_id.as_deref()))
                .collect(),
        };
        Ok(())
    }

    fn reload_settings_best_effort(&mut self) {
        if let Ok(settings) = self.settings_store.load() {
            self.settings = settings;
        }
    }

    async fn run_loop(
        &mut self,
        cmd_rx: async_channel::Receiver<Envelope>,
        query_rx: async_channel::Receiver<ActorQuery>,
    ) {
        let max_backlog = self.options.command_capacity.max(1);
        let mut pending: VecDeque<Envelope> = VecDeque::new();
        let open_done_rx = self.streams_rt.open_done_receiver();

        loop {
            for _ in 0..32 {
                match query_rx.try_recv() {
                    Ok(query) => self.handle_actor_query(query).await,
                    Err(_) => break,
                }
            }
            drain_bounded(&cmd_rx, &mut pending, max_backlog);

            if pending.is_empty() {
                let next_poll_at = self.next_poll_at;
                let next_auto_refresh_at = self.next_auto_refresh_at;
                let next_service_poll_at = self.next_service_poll_at;
                let service_poll_enabled = self.should_poll_service();
                let has_active_poll = self.active_poll.is_some();
                let polling = self.should_poll_connections() && !has_active_poll;
                let auto_timer = !matches!(
                    self.snapshot.phase,
                    ActorPhase::ShuttingDown | ActorPhase::Stopped
                ) && self.active_auto_refresh.is_none();
                let has_auto_refresh = self.active_auto_refresh.is_some();
                let streams_running = self.streams_rt.active_count() > 0;
                tokio::select! {
                    recv = cmd_rx.recv() => {
                        match recv {
                            Ok(env) => {
                                pending.push_back(env);
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                    ev = next_core_event(&self.core_events_rx) => {
                        match ev {
                            Some(ev) => self.handle_core_event(ev).await,
                            None => self.core_events_rx = None,
                        }
                        continue;
                    }
                    _ = sleep_until_opt(next_poll_at), if polling => {
                        self.start_connection_poll();
                        continue;
                    }
                    out = next_poll_output(&mut self.active_poll), if has_active_poll => {
                        self.complete_active_poll_from(out);
                        continue;
                    }
                    out = next_auto_refresh_output(&mut self.active_auto_refresh), if has_auto_refresh => {
                        self.complete_active_auto_refresh(out).await;
                        continue;
                    }
                    _ = sleep_until_opt(next_auto_refresh_at), if auto_timer => {
                        self.run_auto_refresh_tick().await;
                        continue;
                    }
                    open = open_done_rx.recv() => {
                        if let Ok(open) = open {
                            self.handle_open_finished(open);
                        }
                        continue;
                    }
                    _ = sleep_until_opt(next_service_poll_at), if service_poll_enabled => {
                        self.poll_service_status().await;
                        let interval = self
                            .options
                            .service_poll_interval
                            .clamp(Duration::from_millis(50), Duration::from_secs(60));
                        self.next_service_poll_at = Some(TokioInstant::now() + interval);
                        continue;
                    }
                    notice = self.stream_notices_rx.recv(), if streams_running => {
                        if let Ok(notice) = notice
                            && self.apply_stream_notice(notice)
                        {
                            self.publish();
                        }
                        continue;
                    }
                    query = query_rx.recv(), if !query_rx.is_closed() => {
                        if let Ok(query) = query {
                            self.handle_actor_query(query).await;
                        }
                        continue;
                    }
                }
            }

            if let Some(rx) = self.core_events_rx.clone() {
                for _ in 0..32 {
                    match rx.try_recv() {
                        Ok(ev) => self.handle_core_event(ev).await,
                        Err(_) => break,
                    }
                }
            }
            self.drain_finished_poll();
            let mut open_changed = false;
            for _ in 0..32 {
                match open_done_rx.try_recv() {
                    Ok(open) => {
                        open_changed |= self.apply_open_finished(open);
                    }
                    Err(_) => break,
                }
            }
            if open_changed {
                self.publish();
            }
            let mut notice_changed = false;
            for _ in 0..64 {
                match self.stream_notices_rx.try_recv() {
                    Ok(notice) => {
                        notice_changed |= self.apply_stream_notice(notice);
                    }
                    Err(_) => break,
                }
            }
            if notice_changed {
                self.publish();
            }
            drain_bounded(&cmd_rx, &mut pending, max_backlog);

            // Assign and persist op_seq for all queued envelopes before coalescing/executing so
            // follower replies also carry a concrete, monotonic sequence number.
            let unassigned_count = pending.iter().filter(|e| e.op_seq.is_none()).count();
            if unassigned_count > 0 {
                let first_seq = self.next_op_seq;
                self.next_op_seq = self.next_op_seq.saturating_add(unassigned_count as u64);
                let persist_res = write_ui_state_fields(
                    self.sysproxy_mgr.store().path(),
                    &[
                        ("last_exit_clean", json!(false)),
                        ("next_op_seq", json!(self.next_op_seq)),
                    ],
                );
                if let Err(err) = persist_res {
                    let mut kept = VecDeque::new();
                    for env in pending.drain(..) {
                        if env.op_seq.is_none() {
                            send_envelope_completion(env, 0, Err(err.clone()));
                        } else {
                            kept.push_back(env);
                        }
                    }
                    pending = kept;
                    continue;
                }
                for (seq, env) in
                    (first_seq..).zip(pending.iter_mut().filter(|e| e.op_seq.is_none()))
                {
                    env.op_seq = Some(seq);
                }
            }

            for item in coalesce_pending(&mut pending) {
                let _ = item.reply.send(CommandCompletion {
                    operation_id: item.operation_id,
                    op_seq: item.op_seq,
                    result: Ok(CommandOutcome::Coalesced {
                        superseded_by_operation_id: item.superseded_by_operation_id,
                    }),
                });
            }

            let Some(env) = pending.pop_front() else {
                continue;
            };
            let op_seq = env.op_seq.unwrap_or(0);

            if matches!(
                env.command,
                AppCommand::Shutdown | AppCommand::ForceShutdown
            ) {
                let is_force = matches!(env.command, AppCommand::ForceShutdown);
                self.snapshot.phase = ActorPhase::ShuttingDown;
                self.snapshot.busy.active = None;
                self.snapshot.busy.queued = 0;
                self.next_poll_at = None;
                self.next_auto_refresh_at = None;
                self.cancel_active_poll();
                self.cancel_active_auto_refresh();
                self.snapshot.visibility.connection_polling = false;
                self.publish();

                let report = self.run_shutdown_cleanup(is_force).await;

                if report.clean_exit || is_force {
                    cmd_rx.close();
                    let mut rejected: Vec<Envelope> = pending.drain(..).collect();
                    while let Ok(extra) = cmd_rx.try_recv() {
                        rejected.push(extra);
                    }

                    self.push_notification(
                        if report.clean_exit {
                            NotificationLevel::Success
                        } else {
                            NotificationLevel::Warning
                        },
                        if report.clean_exit {
                            "应用退出清理完成"
                        } else {
                            "应用退出清理未完全成功，按强制退出处理"
                        },
                        None,
                        Some(env.operation_id.clone()),
                        Some(op_seq),
                        None,
                    );
                    self.snapshot.phase = ActorPhase::Stopped;
                    let dropped = self.snapshot.busy.dropped_events;
                    self.snapshot.busy = BusySnapshot {
                        dropped_events: dropped,
                        ..BusySnapshot::default()
                    };
                    self.publish();

                    for item in rejected {
                        let seq = item.op_seq.unwrap_or(0);
                        send_envelope_completion(item, seq, Err(AppError::shutting_down()));
                    }

                    send_envelope_completion(env, op_seq, Ok(CommandOutcome::Shutdown(report)));
                    return;
                }

                let first_error = report
                    .errors
                    .first()
                    .map(|e| e.message.clone())
                    .unwrap_or_else(|| "cleanup incomplete".to_string());
                self.push_notification(
                    NotificationLevel::Warning,
                    format!("应用退出清理未完成（可修复后重试或强制退出）：{first_error}"),
                    report.errors.first().map(|e| e.kind),
                    Some(env.operation_id.clone()),
                    Some(op_seq),
                    None,
                );
                self.snapshot.phase = ActorPhase::Ready;
                self.snapshot.busy.active = None;
                self.snapshot.busy.queued = pending.len().min(u32::MAX as usize) as u32;
                if let Some((enabled, log_level)) = self.shutdown_saved_streams.take() {
                    self.streams_rt.restore_enabled_config(enabled, log_level);
                }
                self.rearm_auto_refresh_timer();
                self.reconcile_streams_and_polling().await;
                self.publish();
                send_envelope_completion(env, op_seq, Ok(CommandOutcome::Shutdown(report)));
                continue;
            }

            self.snapshot.busy.active = Some(BusyOperation {
                operation_id: env.operation_id.clone(),
                op_seq,
                kind: env.command.kind(),
                profile_id: env.command.profile_id(),
                group: env.command.group_name(),
            });
            self.snapshot.busy.queued = pending.len().min(u32::MAX as usize) as u32;
            self.publish();

            let result = self
                .execute_command(&env.command, op_seq, env.selection_seq)
                .await;

            self.clear_busy_for(&env.command, env.selection_seq);
            self.snapshot.busy.active = None;
            self.snapshot.busy.queued = pending.len().min(u32::MAX as usize) as u32;
            self.emit_completion_notification(&env.command, &result, &env.operation_id, op_seq);
            self.publish();

            send_envelope_completion(env, op_seq, result);
        }

        let report = self.run_shutdown_cleanup(true).await;
        if !report.clean_exit {
            for err in &report.errors {
                tracing::warn!(error = %err, kind = ?err.kind, "shutdown cleanup on loop exit reported error");
            }
        }
        self.snapshot.phase = ActorPhase::Stopped;
        self.publish();
    }

    fn clear_busy_for(&mut self, command: &AppCommand, selection_seq: Option<u64>) {
        if let Some(pid) = command.profile_id() {
            self.snapshot.busy.refreshing_profiles.remove(&pid);
        }
        match command {
            AppCommand::TestNodeDelay { name, .. } => {
                self.snapshot.busy.testing_nodes.remove(name);
            }
            AppCommand::TestGroupDelay { group, .. } => {
                self.snapshot.busy.testing_groups.remove(group);
            }
            AppCommand::SelectNode { group, .. } => {
                let latest = self.group_selection_seq.get(group).copied().unwrap_or(0);
                if selection_seq.unwrap_or(latest) >= latest {
                    self.snapshot.busy.selecting_groups.remove(group);
                }
            }
            _ => {}
        }
    }

    fn emit_completion_notification(
        &mut self,
        command: &AppCommand,
        result: &Result<CommandOutcome, AppError>,
        operation_id: &str,
        op_seq: u64,
    ) {
        match result {
            Err(err) => {
                if err.kind == AppErrorKind::ShuttingDown {
                    return;
                }
                self.push_notification(
                    NotificationLevel::Error,
                    err.message.clone(),
                    Some(err.kind),
                    Some(operation_id.to_string()),
                    Some(op_seq),
                    command.profile_id(),
                );
            }
            Ok(outcome) => {
                let text = match outcome {
                    CommandOutcome::SubscriptionAdded(r)
                    | CommandOutcome::LocalLinksImported(r)
                    | CommandOutcome::SubscriptionRefreshed(r) => {
                        let verb = match command {
                            AppCommand::AddSubscription { .. } => "订阅添加成功",
                            AppCommand::ImportLocalLinks { .. } => "本地节点导入成功",
                            _ => "订阅已刷新",
                        };
                        Some(format!(
                            "{verb}：{}（导入 {} 项，跳过 {} 项）",
                            r.name, r.imported_count, r.skipped_count
                        ))
                    }
                    CommandOutcome::SubscriptionActivated(r) => {
                        Some(format!("已启用订阅：{}", r.name))
                    }
                    CommandOutcome::SubscriptionDeleted { .. } => Some("订阅已删除".to_string()),
                    CommandOutcome::CoreStatus(_) => match command {
                        AppCommand::StartCore => Some("内核已启动".to_string()),
                        AppCommand::StopCore => Some("内核已停止".to_string()),
                        AppCommand::RestartCore => Some("内核已重启".to_string()),
                        AppCommand::RecoverCore => Some("内核恢复完成".to_string()),
                        _ => None,
                    },
                    CommandOutcome::ModeChanged { mode } => {
                        Some(format!("已切换为 {} 模式", mode.as_str()))
                    }
                    CommandOutcome::SettingsUpdated => Some("设置已保存".to_string()),
                    CommandOutcome::SystemProxyChanged { enabled } => Some(
                        if *enabled {
                            "系统代理已开启"
                        } else {
                            "系统代理已关闭"
                        }
                        .to_string(),
                    ),
                    CommandOutcome::StartupRecovered(_) => Some("启动恢复检查完成".to_string()),
                    CommandOutcome::AutoLaunchChanged(_) => Some("开机自启设置已更新".to_string()),
                    CommandOutcome::CustomCorePathChanged => {
                        Some("自定义内核路径已保存".to_string())
                    }
                    CommandOutcome::TunChanged { enabled } => Some(if *enabled {
                        "已切换到 TUN 服务模式".to_string()
                    } else {
                        "已切换到普通模式".to_string()
                    }),
                    CommandOutcome::ServiceStatusChanged(_) => None,
                    CommandOutcome::HostSwitchChanged { active } => Some(if *active {
                        "宿主切换已开始".to_string()
                    } else {
                        "宿主切换状态已更新".to_string()
                    }),
                    CommandOutcome::RecoverableErrorCleared => None,
                    _ => None,
                };
                if let Some(text) = text {
                    self.push_notification(
                        NotificationLevel::Success,
                        text,
                        None,
                        Some(operation_id.to_string()),
                        Some(op_seq),
                        command.profile_id(),
                    );
                }
            }
        }
    }

    async fn handle_core_event(&mut self, event: CoreRuntimeEvent) {
        let Some(core) = &self.core else {
            return;
        };
        let status = core.status();
        let secret = self.settings.controller_secret.clone();
        let ev_gen = event.core_generation.to_string();
        let current_gen = match &status.state {
            CoreState::Running { core_generation }
            | CoreState::Starting { core_generation }
            | CoreState::Stopping { core_generation }
            | CoreState::Restarting {
                core_generation, ..
            } => Some(core_generation.as_str()),
            CoreState::Crashed {
                last_core_generation,
            } => last_core_generation.as_deref(),
            CoreState::Stopped => None,
        };
        let generation_matches = current_gen == Some(ev_gen.as_str());

        match &event.kind {
            CoreRuntimeEventKind::Crashed { error } => {
                if !matches!(status.state, CoreState::Crashed { .. }) || !generation_matches {
                    return;
                }
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                self.disable_sysproxy_after_core_failure().await;
                self.push_notification(
                    NotificationLevel::Error,
                    format!("内核异常退出：{error}"),
                    Some(AppErrorKind::CoreCrashed),
                    None,
                    None,
                    None,
                );
            }
            CoreRuntimeEventKind::ConfigRejected { .. }
            | CoreRuntimeEventKind::ConfigRolledBack { .. } => {
                if current_gen.is_some() && !generation_matches {
                    return;
                }
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
            }
            CoreRuntimeEventKind::Exited { .. }
            | CoreRuntimeEventKind::Stopped
            | CoreRuntimeEventKind::StateChanged(CoreState::Stopped) => {
                let core_is_active = matches!(
                    status.state,
                    CoreState::Running { .. }
                        | CoreState::Starting { .. }
                        | CoreState::Restarting { .. }
                );
                if core_is_active && !generation_matches {
                    return;
                }
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                if matches!(
                    self.snapshot.core.state,
                    CoreLifecycleState::Stopped | CoreLifecycleState::Crashed
                ) {
                    self.snapshot.proxies = ProxiesSnapshot::default();
                    self.snapshot.connections = ConnectionsSnapshot::default();
                    self.snapshot.rules = RulesSnapshot::default();
                }
            }
            CoreRuntimeEventKind::Started { .. }
            | CoreRuntimeEventKind::ConfigCommitted { .. }
            | CoreRuntimeEventKind::StateChanged(CoreState::Running { .. }) => {
                if current_gen.is_some() && !generation_matches {
                    return;
                }
                self.reload_settings_best_effort();
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                if matches!(status.state, CoreState::Running { .. }) {
                    if let Err(err) = self.refresh_proxies_from_core().await {
                        tracing::warn!(error = %err, "proxy snapshot refresh failed");
                    }
                    self.sync_sysproxy_after_core_change().await;
                }
            }
            CoreRuntimeEventKind::Restarting { .. }
            | CoreRuntimeEventKind::StateChanged(CoreState::Restarting { .. })
            | CoreRuntimeEventKind::StateChanged(CoreState::Starting { .. }) => {
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
            }
            CoreRuntimeEventKind::StateChanged(other_state) => {
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                if matches!(other_state, CoreState::Crashed { .. }) {
                    self.disable_sysproxy_after_core_failure().await;
                }
            }
        }
        self.reconcile_streams_and_polling().await;
        self.push_core_status_event();
        self.publish();
    }

    async fn recover_startup_impl(&mut self) -> Result<RecoveryReport, AppError> {
        self.settings = self
            .settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, &self.settings.controller_secret))?;

        let had_host_switch = self.host_switch_sysproxy_reconciled;
        self.host_switch_sysproxy_reconciled = false;
        if let Err(err) = self.reconcile_startup_hosts().await {
            self.record_recoverable_error(&err, self.host_switch.as_ref().map(|r| r.to_host));
            self.push_notification(
                NotificationLevel::Warning,
                format!("启动宿主对账未完成，保持安全等待状态：{}", err.message),
                Some(err.kind),
                None,
                None,
                None,
            );
        }
        self.refresh_host_snapshots();
        if self.host_switch.is_some() || self.host_ownership_unconfirmed {
            self.publish();
            return Ok(RecoveryReport {
                sysproxy: SysproxyRecoveryStatus::SkippedHostSwitchUnresolved,
                core: CoreRecoveryStatus::SkippedHostSwitchUnresolved,
                core_running: false,
                unclean_exit_detected: self.unclean_exit_detected,
            });
        }

        if self.active_host == HostKind::Service {
            let mut errors = Vec::new();
            let restored = self.restore_owned_system_proxy(&mut errors).await;
            if restored {
                self.settings.system_proxy_enabled = false;
                self.settings_store
                    .save(&self.settings)
                    .map_err(|e| AppError::from_store(&e, &self.settings.controller_secret))?;
            }
            self.refresh_settings_snapshot();
            self.refresh_sysproxy_snapshot();
            if let Ok(st) = self.query_and_record_service_status(false).await
                && st.state == ServiceCoreState::Running
            {
                self.install_service_backend(st)?;
                if let Err(err) = self.refresh_proxies_from_core().await {
                    tracing::warn!(error = %err, "proxy snapshot refresh failed");
                }
                self.reconcile_streams_and_polling().await;
            }
            self.refresh_host_snapshots();
            self.publish();
            let core_running =
                self.active_host == HostKind::Service && self.snapshot.core.is_running();
            return Ok(RecoveryReport {
                sysproxy: if restored {
                    SysproxyRecoveryStatus::Clean
                } else {
                    SysproxyRecoveryStatus::ExternalModification
                },
                core: CoreRecoveryStatus::NotNeeded,
                core_running,
                unclean_exit_detected: self.unclean_exit_detected,
            });
        }

        let sysproxy_status = if had_host_switch {
            // Host-switch reconciliation/compensation already performed §10.1 sysproxy coordination;
            // generic crash recovery here would restore the pre-switch backup over a fresh re-apply.
            SysproxyRecoveryStatus::Clean
        } else {
            let sysproxy_outcome = self
                .sysproxy_mgr
                .recover_startup(&mut self.sysproxy_backend)
                .map_err(|e| {
                    AppError::from_anyhow(
                        AppErrorKind::SystemProxyFailed,
                        &e,
                        &[&self.settings.controller_secret],
                    )
                })?;
            match &sysproxy_outcome {
                RecoveryOutcome::Clean => SysproxyRecoveryStatus::Clean,
                RecoveryOutcome::IntentRolledBack { .. } => {
                    SysproxyRecoveryStatus::IntentRolledBack
                }
                RecoveryOutcome::IntentCompleted { .. } => SysproxyRecoveryStatus::IntentCompleted,
                RecoveryOutcome::BackupRestored { .. } => SysproxyRecoveryStatus::BackupRestored,
                RecoveryOutcome::ExternalModification { .. } => {
                    self.push_notification(
                        NotificationLevel::Warning,
                        "系统代理已被其他程序修改，启动恢复未覆盖外部设置",
                        Some(AppErrorKind::SystemProxyExternalModified),
                        None,
                        None,
                        None,
                    );
                    SysproxyRecoveryStatus::ExternalModification
                }
            }
        };

        self.refresh_sysproxy_snapshot();
        let actually_applied =
            self.snapshot.system_proxy.ownership == SystemProxyOwnership::Applied;
        if self.settings.system_proxy_enabled != actually_applied {
            self.settings.system_proxy_enabled = actually_applied;
            let secret = self.settings.controller_secret.clone();
            self.settings_store
                .save(&self.settings)
                .map_err(|e| AppError::from_store(&e, &secret))?;
        }

        if let Err(err) = self.ensure_core_backend() {
            tracing::warn!(error = %err, "core backend initialization during startup recovery failed");
        }
        let reconcile_res = self.reconcile_metadata_for_current_host();
        if let Err(err) = reconcile_res {
            self.push_notification(
                NotificationLevel::Error,
                err.message.clone(),
                Some(err.kind),
                None,
                None,
                None,
            );
        }

        let state = self.runtime_store.load_state().map_err(|e| {
            AppError::from_supervisor(
                &SupervisorError::Runtime(e),
                &self.settings.controller_secret,
            )
        })?;
        let mut core_recovery = if state.pending.is_some() {
            if let Some(core_arc) = self.core.clone() {
                let events_rx = self.core_events_rx.clone();
                let (res, events) = run_with_core_events(events_rx, core_arc.recover()).await;
                for ev in events {
                    self.handle_core_event(ev).await;
                }
                match res {
                    Ok(st) => {
                        if let Err(err) = self.reconcile_metadata_for_current_host() {
                            tracing::warn!(error = %err, "metadata reconcile after core recovery failed");
                        }
                        self.reload_settings_best_effort();
                        self.refresh_core_snapshot();
                        if let Err(err) = self.refresh_proxies_from_core().await {
                            tracing::warn!(error = %err, "proxy snapshot refresh failed");
                        }
                        self.sync_sysproxy_after_core_change().await;
                        CoreRecoveryStatus::Recovered {
                            core_generation: status_core_generation(&st),
                        }
                    }
                    Err(e) => {
                        let err = AppError::from_supervisor(&e, &self.settings.controller_secret);
                        self.refresh_core_snapshot();
                        self.push_notification(
                            NotificationLevel::Error,
                            err.message.clone(),
                            Some(err.kind),
                            None,
                            None,
                            None,
                        );
                        CoreRecoveryStatus::Failed(err)
                    }
                }
            } else {
                let err = self.core_init_error.clone().unwrap_or_else(|| {
                    AppError::new(
                        AppErrorKind::CoreNotFound,
                        "mihomo core is unavailable for recovery",
                    )
                });
                self.push_notification(
                    NotificationLevel::Error,
                    err.message.clone(),
                    Some(err.kind),
                    None,
                    None,
                    None,
                );
                CoreRecoveryStatus::Failed(err)
            }
        } else {
            CoreRecoveryStatus::NotNeeded
        };

        if self.options.auto_start_core_after_recovery
            && self.active_host == HostKind::Local
            && matches!(&core_recovery, CoreRecoveryStatus::NotNeeded)
            && !self.snapshot.core.is_running()
        {
            let result = match self.allocate_persisted_op_seq() {
                Ok(op_seq) => self.start_local_core_inner(op_seq).await,
                Err(err) => Err(err),
            };
            if let Err(err) = result {
                self.push_notification(
                    NotificationLevel::Error,
                    format!("内核自动启动失败，请手动重启：{}", err.message),
                    Some(err.kind),
                    None,
                    None,
                    None,
                );
                core_recovery = CoreRecoveryStatus::Failed(err);
            }
        }

        self.refresh_profiles_snapshot()?;
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot();
        self.reconcile_streams_and_polling().await;
        self.publish();

        let core_running = matches!(self.snapshot.core.state, CoreLifecycleState::Running);
        Ok(RecoveryReport {
            sysproxy: sysproxy_status,
            core: core_recovery,
            core_running,
            unclean_exit_detected: self.unclean_exit_detected,
        })
    }

    async fn run_shutdown_cleanup(&mut self, finalize_core: bool) -> ShutdownReport {
        if self.host_switch.is_some() || self.persisted_host_switch_present() {
            return self.run_unresolved_switch_shutdown_cleanup().await;
        }
        if self.active_host == HostKind::Service {
            return self.run_service_shutdown_cleanup(finalize_core).await;
        }
        let mut errors = Vec::new();
        self.snapshot.phase = ActorPhase::ShuttingDown;
        self.next_poll_at = None;
        self.next_auto_refresh_at = None;
        self.cancel_active_poll();
        self.cancel_active_auto_refresh();
        self.snapshot.visibility.connection_polling = false;
        self.shutdown_saved_streams = Some(self.streams_rt.enabled_config());
        self.streams_rt
            .stop_all(crate::snapshot::StreamConnectionStatus::Cancelled);
        for kind in StreamKind::ALL {
            *self.snapshot.streams.get_mut(kind) = self.streams_rt.summary(kind);
        }
        self.publish();

        let mut core_stopped = true;
        let mut stop_failed = false;
        if let Some(core) = self.core.clone() {
            let secret = self.settings.controller_secret.clone();
            let (stop_res, stop_events) = {
                let events_rx = self.core_events_rx.clone();
                run_with_core_events(events_rx, core.stop()).await
            };
            for ev in stop_events {
                self.handle_core_event(ev).await;
            }
            if let Err(e) = &stop_res
                && !matches!(e, SupervisorError::NotRunning)
            {
                stop_failed = true;
                let err = AppError::from_supervisor(e, &secret);
                tracing::warn!(error = %err, "core stop during shutdown failed");
                errors.push(err);
            }
            if finalize_core {
                let (shutdown_res, shutdown_events) = {
                    let events_rx = self.core_events_rx.clone();
                    run_with_core_events(events_rx, core.shutdown()).await
                };
                for ev in shutdown_events {
                    self.handle_core_event(ev).await;
                }
                match shutdown_res {
                    Ok(status) => {
                        core_stopped = !matches!(
                            status.state,
                            CoreState::Running { .. }
                                | CoreState::Starting { .. }
                                | CoreState::Restarting { .. }
                        );
                        self.clear_terminated_local_core(&core);
                    }
                    Err(e) => {
                        core_stopped = false;
                        let err = AppError::from_supervisor(&e, &secret);
                        tracing::warn!(error = %err, "core supervisor shutdown during cleanup failed");
                        errors.push(err);
                    }
                }
            } else {
                let status = core.status();
                core_stopped = !stop_failed && matches!(status.state, CoreState::Stopped);
            }
        }

        let sysproxy_restored = self.restore_owned_system_proxy(&mut errors).await;

        if sysproxy_restored {
            self.settings.system_proxy_enabled = false;
            let secret = self.settings.controller_secret.clone();
            if let Err(e) = self.settings_store.save(&self.settings) {
                errors.push(AppError::from_store(&e, &secret));
            }
        }
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot();
        self.refresh_core_snapshot();
        if !self.core.as_ref().is_some_and(|c| {
            matches!(
                c.status().state,
                CoreState::Running { .. }
                    | CoreState::Starting { .. }
                    | CoreState::Restarting { .. }
            )
        }) {
            self.snapshot.proxies = ProxiesSnapshot::default();
        }

        let mut pre_clean = core_stopped && sysproxy_restored && errors.is_empty();
        if !finalize_core
            && pre_clean
            && let Err(err) = self.join_core_supervisor().await
        {
            errors.push(err);
        }
        pre_clean = core_stopped && sysproxy_restored && errors.is_empty();
        let write_res = self.write_last_exit_clean(pre_clean);
        if let Err(err) = write_res {
            tracing::warn!(error = %err, "persisting last_exit_clean failed");
            errors.push(err);
        }
        let clean_exit = pre_clean && errors.is_empty();

        ShutdownReport {
            core_stopped,
            sysproxy_restored,
            clean_exit,
            errors,
        }
    }

    fn reconcile_metadata_for_current_host(&self) -> Result<bool, AppError> {
        let host = if self.active_host == HostKind::Local {
            CommittedMetadataHost::Local
        } else {
            CommittedMetadataHost::Service
        };
        reconcile_committed_metadata_for_host(&self.paths, host).map_err(|e| {
            AppError::with_secrets(
                AppErrorKind::StorageFailed,
                e.to_string(),
                &[&self.settings.controller_secret],
            )
        })
    }

    fn clear_terminated_local_core(&mut self, terminated: &Arc<dyn CoreBackend>) {
        let active_matches = self
            .core
            .as_ref()
            .is_some_and(|core| Arc::ptr_eq(core, terminated));
        if active_matches {
            self.core = None;
            self.core_events_rx = None;
        }
        if self
            .local_core
            .as_ref()
            .is_some_and(|core| Arc::ptr_eq(core, terminated))
        {
            self.local_core = None;
        }
    }

    fn write_last_exit_clean(&self, clean: bool) -> Result<(), AppError> {
        #[cfg(test)]
        if self
            .options
            .fail_last_exit_clean_write
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(AppError::new(
                AppErrorKind::StorageFailed,
                "injected last_exit_clean persistence failure",
            ));
        }
        write_ui_state_fields(
            self.sysproxy_mgr.store().path(),
            &[("last_exit_clean", json!(clean))],
        )
    }

    async fn join_core_supervisor(&mut self) -> Result<(), AppError> {
        if self.active_host == HostKind::Service {
            return Ok(());
        }
        let Some(core) = self.core.clone() else {
            return Ok(());
        };
        let secret = self.settings.controller_secret.clone();
        let (res, events) = {
            let events_rx = self.core_events_rx.clone();
            run_with_core_events(events_rx, core.shutdown()).await
        };
        for ev in events {
            self.handle_core_event(ev).await;
        }
        match res {
            Ok(_) => {
                self.clear_terminated_local_core(&core);
                Ok(())
            }
            Err(e) => {
                let err = AppError::from_supervisor(&e, &secret);
                tracing::warn!(error = %err, "joining core supervisor failed");
                Err(err)
            }
        }
    }

    async fn restore_owned_system_proxy(&mut self, errors: &mut Vec<AppError>) -> bool {
        const MAX_ATTEMPTS: u32 = 4;
        let mut last_err: Option<AppError> = None;
        for attempt in 0..MAX_ATTEMPTS {
            match self.sysproxy_mgr.restore(&mut self.sysproxy_backend) {
                Ok(RestoreOutcome::Restored { .. } | RestoreOutcome::AlreadyRestored { .. }) => {
                    self.refresh_sysproxy_snapshot();
                    return true;
                }
                Ok(RestoreOutcome::ExternalModification { .. }) => {
                    self.refresh_sysproxy_snapshot();
                    errors.push(AppError::new(
                        AppErrorKind::SystemProxyExternalModified,
                        "system proxy was modified by another program; external values were left untouched",
                    ));
                    return false;
                }
                Ok(RestoreOutcome::RecoveryRequired(_)) => {
                    last_err = Some(AppError::new(
                        AppErrorKind::SystemProxyRecoveryRequired,
                        "system proxy recovery is required before it can be restored",
                    ));
                    if attempt + 1 < MAX_ATTEMPTS
                        && let Err(err) = self
                            .sysproxy_mgr
                            .recover_startup(&mut self.sysproxy_backend)
                    {
                        let err = AppError::from_anyhow(
                            AppErrorKind::SystemProxyFailed,
                            &err,
                            &[&self.settings.controller_secret],
                        );
                        tracing::warn!(error = %err, "system proxy startup recovery attempt failed");
                    }
                }
                Err(e) => {
                    last_err = Some(AppError::from_anyhow(
                        AppErrorKind::SystemProxyFailed,
                        &e,
                        &[&self.settings.controller_secret],
                    ));
                }
            }
            if attempt + 1 < MAX_ATTEMPTS {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        self.refresh_sysproxy_snapshot();
        if let Some(err) = last_err {
            errors.push(err);
        }
        false
    }

    async fn disable_sysproxy_after_core_failure(&mut self) {
        self.reload_settings_best_effort();
        if !self.settings.disable_system_proxy_on_core_failure {
            self.refresh_sysproxy_snapshot();
            return;
        }
        let is_applied = self
            .sysproxy_mgr
            .status(&mut self.sysproxy_backend)
            .map(|s| s.ownership == SysproxyOwnership::Applied)
            .unwrap_or(false);
        if is_applied {
            let mut errs = Vec::new();
            let restored = self.restore_owned_system_proxy(&mut errs).await;
            for err in errs {
                self.push_notification(
                    NotificationLevel::Warning,
                    err.message.clone(),
                    Some(err.kind),
                    None,
                    None,
                    None,
                );
            }
            if restored {
                self.settings.system_proxy_enabled = false;
                if let Err(e) = self.settings_store.save(&self.settings) {
                    let err = AppError::from_store(&e, &self.settings.controller_secret);
                    self.push_notification(
                        NotificationLevel::Warning,
                        err.message,
                        Some(err.kind),
                        None,
                        None,
                        None,
                    );
                }
            }
        }
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot();
    }

    async fn sync_sysproxy_after_core_change(&mut self) {
        self.reload_settings_best_effort();
        let ownership = self
            .sysproxy_mgr
            .status(&mut self.sysproxy_backend)
            .map(|s| s.ownership)
            .ok();
        let ownership_applied = ownership == Some(SysproxyOwnership::Applied);
        let proxy_quiescent =
            ownership == Some(SysproxyOwnership::Unowned) && !self.settings.system_proxy_enabled;
        if proxy_quiescent {
            self.refresh_sysproxy_snapshot();
            return;
        }
        if let Err(err) = self.ensure_system_proxy_mutex_allows(false).await {
            self.handle_internal_sysproxy_mutex_block(err).await;
            return;
        }
        let actual_port = self.core.as_ref().and_then(|c| c.status().mixed_port);
        let Some(port) = actual_port else {
            self.refresh_sysproxy_snapshot();
            return;
        };
        if !self.settings.system_proxy_enabled && !ownership_applied {
            self.refresh_sysproxy_snapshot();
            return;
        }

        let bypass = self.settings.system_proxy_bypass.clone();
        let Ok(target) = ProxySnapshot::for_local_proxy(port, &bypass) else {
            self.refresh_sysproxy_snapshot();
            return;
        };

        for attempt in 0..2 {
            if let Err(err) = self.ensure_system_proxy_mutex_allows(false).await {
                self.handle_internal_sysproxy_mutex_block(err).await;
                return;
            }
            match self
                .sysproxy_mgr
                .apply(&mut self.sysproxy_backend, target.clone())
            {
                Ok(ApplyOutcome::Applied { .. }) => {
                    if !self.settings.system_proxy_enabled {
                        self.settings.system_proxy_enabled = true;
                        if let Err(e) = self.settings_store.save(&self.settings) {
                            let err = AppError::from_store(&e, &self.settings.controller_secret);
                            self.push_notification(
                                NotificationLevel::Warning,
                                err.message,
                                Some(err.kind),
                                None,
                                None,
                                None,
                            );
                        }
                    }
                    self.refresh_settings_snapshot();
                    self.refresh_sysproxy_snapshot();
                    return;
                }
                Ok(ApplyOutcome::ExternalModification { .. }) => {
                    self.push_notification(
                        NotificationLevel::Warning,
                        "系统代理已被其他程序修改，内核端口变化未写入系统代理",
                        Some(AppErrorKind::SystemProxyExternalModified),
                        None,
                        None,
                        None,
                    );
                    self.refresh_sysproxy_snapshot();
                    return;
                }
                Ok(ApplyOutcome::RecoveryRequired(_)) if attempt == 0 => {
                    if let Err(err) = self
                        .sysproxy_mgr
                        .recover_startup(&mut self.sysproxy_backend)
                    {
                        let err = AppError::from_anyhow(
                            AppErrorKind::SystemProxyFailed,
                            &err,
                            &[&self.settings.controller_secret],
                        );
                        tracing::warn!(error = %err, "system proxy recovery retry failed");
                    }
                    continue;
                }
                Ok(ApplyOutcome::RecoveryRequired(_)) => {
                    self.push_notification(
                        NotificationLevel::Warning,
                        "系统代理存在未完成的恢复状态，未更新系统代理",
                        Some(AppErrorKind::SystemProxyRecoveryRequired),
                        None,
                        None,
                        None,
                    );
                    self.refresh_sysproxy_snapshot();
                    return;
                }
                Err(e) => {
                    self.push_notification(
                        NotificationLevel::Warning,
                        format!("更新系统代理失败：{}", e),
                        Some(AppErrorKind::SystemProxyFailed),
                        None,
                        None,
                        None,
                    );
                    self.refresh_sysproxy_snapshot();
                    return;
                }
            }
        }
        self.refresh_sysproxy_snapshot();
    }
}

enum CandidateTarget {
    ActiveProfileOrBootstrap,
    SpecificProfile {
        profile_id: String,
        source_revision: Option<String>,
    },
    BootstrapDirect,
}

impl ActorState {
    async fn start_local_core_inner(
        &mut self,
        op_seq: u64,
    ) -> Result<CoreStatusSnapshot, AppError> {
        self.ensure_local_start_allowed().await?;
        self.ensure_core_backend()?;
        if self
            .core
            .as_ref()
            .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }))
        {
            self.refresh_core_snapshot();
            return Ok(self.snapshot.core.clone());
        }
        let settings_snap = self
            .settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, &self.settings.controller_secret))?
            .core_settings_snapshot();
        let input = self.candidate_input(
            CandidateTarget::ActiveProfileOrBootstrap,
            settings_snap,
            op_seq,
        )?;
        let status = self.apply_candidate(input).await?;
        Ok(CoreStatusSnapshot::from_core_status(
            &status,
            &self.settings.controller_secret,
        ))
    }

    async fn execute_command(
        &mut self,
        command: &AppCommand,
        op_seq: u64,
        selection_seq: Option<u64>,
    ) -> Result<CommandOutcome, AppError> {
        self.guard_command_host_mutex(command).await?;
        match command {
            AppCommand::RecoverStartup => self
                .recover_startup_impl()
                .await
                .map(CommandOutcome::StartupRecovered),
            AppCommand::AddSubscription {
                url,
                name,
                activate,
            } => self
                .add_subscription_inner(url, name.clone(), *activate, op_seq)
                .await
                .map(CommandOutcome::SubscriptionAdded),
            AppCommand::ImportLocalLinks {
                name,
                text,
                activate,
            } => self
                .import_local_links_inner(name, text, *activate, op_seq)
                .await
                .map(CommandOutcome::LocalLinksImported),
            AppCommand::RefreshSubscription { profile_id } => self
                .refresh_subscription_inner(profile_id, op_seq)
                .await
                .map(CommandOutcome::SubscriptionRefreshed),
            AppCommand::ActivateSubscription { profile_id } => self
                .activate_subscription_inner(profile_id, op_seq)
                .await
                .map(CommandOutcome::SubscriptionActivated),
            AppCommand::DeleteSubscription { profile_id } => {
                let was_active = self.delete_subscription_inner(profile_id, op_seq).await?;
                Ok(CommandOutcome::SubscriptionDeleted {
                    profile_id: profile_id.clone(),
                    was_active,
                })
            }
            AppCommand::StartCore if self.active_host == HostKind::Service => self
                .start_service_core_inner(op_seq)
                .await
                .map(CommandOutcome::CoreStatus),
            AppCommand::StopCore if self.active_host == HostKind::Service => self
                .stop_service_core_inner()
                .await
                .map(CommandOutcome::CoreStatus),
            AppCommand::RestartCore | AppCommand::RecoverCore
                if self.active_host == HostKind::Service =>
            {
                self.restart_service_core_inner()
                    .await
                    .map(CommandOutcome::CoreStatus)
            }
            AppCommand::StartCore => self
                .start_local_core_inner(op_seq)
                .await
                .map(CommandOutcome::CoreStatus),
            AppCommand::StopCore => self.stop_core_inner().await.map(CommandOutcome::CoreStatus),
            AppCommand::RestartCore => {
                let core_ref = self.ensure_core_backend()?;
                let events_rx = self.core_events_rx.clone();
                let (res, events) = run_with_core_events(events_rx, core_ref.restart()).await;
                for ev in events {
                    self.handle_core_event(ev).await;
                }
                match res {
                    Ok(_) => {
                        self.finish_lifecycle_success().await;
                        Ok(CommandOutcome::CoreStatus(self.snapshot.core.clone()))
                    }
                    Err(e) => {
                        self.refresh_core_snapshot();
                        Err(AppError::from_supervisor(
                            &e,
                            &self.settings.controller_secret,
                        ))
                    }
                }
            }
            AppCommand::RecoverCore => {
                let core_ref = self.ensure_core_backend()?;
                let events_rx = self.core_events_rx.clone();
                let (res, events) = run_with_core_events(events_rx, core_ref.recover()).await;
                for ev in events {
                    self.handle_core_event(ev).await;
                }
                match res {
                    Ok(_) => {
                        if let Err(err) = self.reconcile_metadata_for_current_host() {
                            tracing::warn!(error = %err, "metadata reconcile after core recover failed");
                        }
                        self.finish_lifecycle_success().await;
                        Ok(CommandOutcome::CoreStatus(self.snapshot.core.clone()))
                    }
                    Err(e) => {
                        self.refresh_core_snapshot();
                        Err(AppError::from_supervisor(
                            &e,
                            &self.settings.controller_secret,
                        ))
                    }
                }
            }
            AppCommand::SelectNode { group, node } => {
                let seq = selection_seq.unwrap_or(0);
                self.select_node_inner(group, node, seq)
                    .await
                    .map(CommandOutcome::NodeSelected)
            }
            AppCommand::TestNodeDelay {
                name,
                test_url,
                timeout_ms,
            } => self
                .test_node_delay_inner(name, test_url.clone(), *timeout_ms)
                .await
                .map(CommandOutcome::NodeDelayTested),
            AppCommand::TestGroupDelay {
                group,
                test_url,
                timeout_ms,
            } => self
                .test_group_delay_inner(group, test_url.clone(), *timeout_ms)
                .await
                .map(CommandOutcome::GroupDelayTested),
            AppCommand::SetMode { mode } => {
                self.set_mode_inner(*mode, op_seq).await?;
                Ok(CommandOutcome::ModeChanged { mode: *mode })
            }
            AppCommand::UpdateSettings { patch } => {
                self.update_settings_inner(patch, op_seq).await?;
                Ok(CommandOutcome::SettingsUpdated)
            }
            AppCommand::SetSystemProxy { enabled } => {
                self.set_system_proxy_inner(*enabled).await?;
                Ok(CommandOutcome::SystemProxyChanged { enabled: *enabled })
            }
            AppCommand::FetchConnections => self
                .fetch_connections_inner(op_seq)
                .await
                .map(CommandOutcome::ConnectionsSnapshot),
            AppCommand::FetchRules => self
                .fetch_rules_inner(op_seq)
                .await
                .map(CommandOutcome::RulesSnapshot),
            AppCommand::CloseConnection { id } => {
                self.close_connection_inner(Some(id.as_str()), op_seq).await
            }
            AppCommand::CloseAllConnections => self.close_connection_inner(None, op_seq).await,
            AppCommand::SetConnectionsPageVisible { visible } => {
                self.snapshot.visibility.connections_page_visible = *visible;
                self.sync_connection_polling();
                Ok(CommandOutcome::VisibilityChanged(
                    self.snapshot.visibility.clone(),
                ))
            }
            AppCommand::SetWindowVisible { visible } => {
                self.snapshot.visibility.window_visible = *visible;
                self.sync_connection_polling();
                Ok(CommandOutcome::VisibilityChanged(
                    self.snapshot.visibility.clone(),
                ))
            }
            AppCommand::SetConnectionsVisibility {
                page_visible,
                window_visible,
            } => {
                self.snapshot.visibility.connections_page_visible = *page_visible;
                self.snapshot.visibility.window_visible = *window_visible;
                self.sync_connection_polling();
                Ok(CommandOutcome::VisibilityChanged(
                    self.snapshot.visibility.clone(),
                ))
            }
            AppCommand::StartStream { kind, log_level } => {
                let summary = self.start_stream_inner(*kind, *log_level).await?;
                Ok(CommandOutcome::StreamStateChanged {
                    kind: *kind,
                    summary,
                })
            }
            AppCommand::StopStream { kind } => {
                self.streams_rt.set_enabled_off(*kind);
                *self.snapshot.streams.get_mut(*kind) = self.streams_rt.summary(*kind);
                Ok(CommandOutcome::StreamStateChanged {
                    kind: *kind,
                    summary: self.streams_rt.summary(*kind),
                })
            }
            AppCommand::ClearLogs => {
                self.streams_rt.clear_logs();
                Ok(CommandOutcome::LogsCleared)
            }
            AppCommand::SetSubscriptionAutoUpdate {
                profile_id,
                auto_update,
            } => self
                .set_subscription_auto_update_inner(profile_id, *auto_update)
                .await
                .map(CommandOutcome::ProfileUpdated),
            AppCommand::SetSubscriptionInterval {
                profile_id,
                interval_hours,
            } => self
                .set_subscription_interval_inner(profile_id, *interval_hours)
                .await
                .map(CommandOutcome::ProfileUpdated),
            AppCommand::SetAutoLaunch { enabled } => self
                .set_auto_launch_inner(*enabled)
                .await
                .map(CommandOutcome::AutoLaunchChanged),
            AppCommand::SetDeepLinkRegistration { enabled } => self
                .set_deep_link_registration_inner(*enabled)
                .await
                .map(CommandOutcome::DeepLinkRegistrationChanged),
            AppCommand::RequestDeepLinkImport { deep_link } => {
                let url = parse_clash_deep_link(deep_link).map_err(|e| {
                    AppError::with_secrets(
                        AppErrorKind::DeepLinkInvalid,
                        format!("invalid subscription deep link: {e}"),
                        &[&self.settings.controller_secret, deep_link],
                    )
                })?;
                self.stage_import_url_inner(url)
                    .map(CommandOutcome::DeepLinkImportRequested)
            }
            AppCommand::RequestImportUrl { url } => {
                validate_subscription_url(url).map_err(|e| {
                    AppError::with_secrets(
                        AppErrorKind::DeepLinkInvalid,
                        format!("invalid import URL: {e}"),
                        &[&self.settings.controller_secret, url],
                    )
                })?;
                self.stage_import_url_inner(url.clone())
                    .map(CommandOutcome::DeepLinkImportRequested)
            }
            AppCommand::ConfirmDeepLinkImport {
                request_id,
                name,
                activate,
            } => self
                .confirm_deep_link_import_inner(request_id, name.clone(), *activate, op_seq)
                .await
                .map(CommandOutcome::SubscriptionAdded),
            AppCommand::DismissDeepLinkImport { request_id } => {
                self.dismiss_deep_link_import_inner(request_id)?;
                Ok(CommandOutcome::DeepLinkImportDismissed {
                    request_id: request_id.clone(),
                })
            }
            AppCommand::SetCustomCorePath { path } => {
                self.set_custom_core_path_inner(path.clone()).await?;
                Ok(CommandOutcome::CustomCorePathChanged)
            }
            AppCommand::ToggleSystemProxy => {
                let current = self
                    .settings_store
                    .load()
                    .map_err(|e| AppError::from_store(&e, &self.settings.controller_secret))?
                    .system_proxy_enabled;
                let target = !current;
                self.set_system_proxy_inner(target).await?;
                Ok(CommandOutcome::SystemProxyChanged { enabled: target })
            }
            AppCommand::SetTunEnabled { enabled } => {
                self.switch_tun_inner(*enabled, op_seq).await?;
                Ok(CommandOutcome::TunChanged { enabled: *enabled })
            }
            AppCommand::SetTunStack { stack } => {
                self.set_tun_stack_inner(stack, op_seq).await?;
                Ok(CommandOutcome::SettingsUpdated)
            }
            AppCommand::RetryHostSwitch => {
                self.retry_host_switch_inner(op_seq).await?;
                Ok(CommandOutcome::HostSwitchChanged { active: false })
            }
            AppCommand::ReconnectService => {
                self.reconnect_service_inner().await?;
                Ok(CommandOutcome::ServiceStatusChanged(
                    self.snapshot.service.clone(),
                ))
            }
            AppCommand::RefreshServiceStatus => {
                self.refresh_service_status_command_inner().await?;
                Ok(CommandOutcome::ServiceStatusChanged(
                    self.snapshot.service.clone(),
                ))
            }
            AppCommand::ClearRecoverableError => {
                self.recoverable_error = None;
                self.last_failed_switch_target = None;
                self.snapshot.recoverable_error = None;
                self.snapshot.service.recoverable_error = None;
                self.snapshot.tun.last_error = None;
                self.publish();
                Ok(CommandOutcome::RecoverableErrorCleared)
            }
            AppCommand::Shutdown | AppCommand::ForceShutdown => Ok(CommandOutcome::Shutdown(
                self.run_shutdown_cleanup(true).await,
            )),
        }
    }

    async fn finish_lifecycle_success(&mut self) {
        self.reload_settings_best_effort();
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        if self.snapshot.core.is_running() {
            if let Err(err) = self.refresh_proxies_from_core().await {
                tracing::warn!(error = %err, "proxy snapshot refresh failed");
            }
        } else {
            self.snapshot.proxies = ProxiesSnapshot::default();
        }
        self.reconcile_streams_and_polling().await;
        self.sync_sysproxy_after_core_change().await;
        self.refresh_profiles_snapshot().ok();
    }

    fn candidate_input(
        &mut self,
        target: CandidateTarget,
        settings_snap: CoreSettingsSnapshot,
        op_seq: u64,
    ) -> Result<CandidateInput, AppError> {
        let secret = self.settings.controller_secret.clone();
        let resolved_profile: Option<(String, String)> = match &target {
            CandidateTarget::BootstrapDirect => None,
            CandidateTarget::ActiveProfileOrBootstrap => {
                let active_id = self
                    .profile_store
                    .load_profiles()
                    .map_err(|e| AppError::from_store(&e, &secret))?
                    .active_profile_id;
                match active_id {
                    Some(pid) => Some(self.resolve_profile_revision(&pid, None)?),
                    None => None,
                }
            }
            CandidateTarget::SpecificProfile {
                profile_id,
                source_revision,
            } => Some(self.resolve_profile_revision(profile_id, source_revision.clone())?),
        };

        let (source_yaml, merge_yaml, profile_id_out, source_revision_out) = match resolved_profile
        {
            Some((pid, rev)) => {
                let yaml = self
                    .profile_store
                    .read_source_revision(&pid, &rev)
                    .map_err(|e| AppError::from_store(&e, &secret))?;
                let merge_path = self
                    .paths
                    .merge_yaml(&pid)
                    .map_err(|e| AppError::from_store(&e, &secret))?;
                let merge = match std::fs::read_to_string(&merge_path) {
                    Ok(text) => Some(text),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(err) => {
                        return Err(AppError::with_secrets(
                            AppErrorKind::StorageFailed,
                            err.to_string(),
                            &[&secret],
                        ));
                    }
                };
                (Some(yaml), merge, Some(pid), Some(rev))
            }
            None => (None, None, None, None),
        };

        self.settings_revision = self.settings_revision.saturating_add(1);
        Ok(CandidateInput {
            source_yaml,
            merge_yaml,
            settings: settings_snap,
            profile_id: profile_id_out,
            source_revision: source_revision_out,
            settings_revision: self.settings_revision,
            op_seq,
        })
    }

    fn resolve_profile_revision(
        &self,
        profile_id: &str,
        source_revision: Option<String>,
    ) -> Result<(String, String), AppError> {
        let secret = self.settings.controller_secret.clone();
        let entry = self
            .profile_store
            .find_profile(profile_id)
            .map_err(|e| AppError::from_store(&e, &secret))?
            .ok_or_else(|| {
                AppError::from_store(
                    &StoreError::ProfileNotFound {
                        profile_id: profile_id.to_string(),
                    },
                    &secret,
                )
            })?;
        let rev = source_revision
            .or(entry.active_revision)
            .or_else(|| latest_revision_on_disk(&self.paths, profile_id));
        match rev {
            Some(rev) => Ok((profile_id.to_string(), rev)),
            None => Err(AppError::new(
                AppErrorKind::ProfileParse,
                "profile has no downloaded source revision to apply",
            )),
        }
    }

    async fn apply_candidate(&mut self, input: CandidateInput) -> Result<CoreStatus, AppError> {
        if self.active_host == HostKind::Local && self.host_ownership_unconfirmed {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "service core ownership is unconfirmed; refusing local candidate apply/start",
            ));
        }
        let core_ref = self.ensure_core_backend()?;
        let events_rx = self.core_events_rx.clone();
        let (in_profile_id, in_source_rev, in_settings) = (
            input.profile_id.clone(),
            input.source_revision.clone(),
            input.settings.clone(),
        );
        let (res, events) = {
            if matches!(core_ref.status().state, CoreState::Running { .. }) {
                run_with_core_events(events_rx, core_ref.apply(input)).await
            } else {
                run_with_core_events(events_rx, core_ref.start(input)).await
            }
        };
        for ev in events {
            self.handle_core_event(ev).await;
        }
        match res {
            Ok(status) => {
                self.post_commit_reconcile(
                    in_profile_id.as_deref(),
                    in_source_rev.as_deref(),
                    &in_settings,
                    &status,
                )
                .await?;
                Ok(status)
            }
            Err(e) => {
                self.refresh_core_snapshot();
                self.refresh_settings_snapshot();
                if let Err(err) = self.refresh_profiles_snapshot() {
                    tracing::warn!(error = %err, "profiles snapshot refresh after candidate failure failed");
                }
                Err(AppError::from_supervisor(
                    &e,
                    &self.settings.controller_secret,
                ))
            }
        }
    }

    async fn post_commit_reconcile(
        &mut self,
        profile_id: Option<&str>,
        source_revision: Option<&str>,
        input_settings: &CoreSettingsSnapshot,
        status: &CoreStatus,
    ) -> Result<(), AppError> {
        let secret = self.settings.controller_secret.clone();
        let mut settings = self
            .settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, &secret))?;
        let mut applied = input_settings.clone();
        if let Some(p) = status.mixed_port {
            applied.mixed_port = p;
        }
        if let Some(p) = status.controller_port {
            applied.controller_port = p;
        }
        settings.apply_core_settings_snapshot(&applied);
        self.settings_store
            .save(&settings)
            .map_err(|e| AppError::from_store(&e, &secret))?;
        self.profile_store
            .reconcile_active_profile(profile_id, source_revision)
            .map_err(|e| AppError::from_store(&e, &secret))?;

        self.settings = settings;
        self.settings_revision = self
            .runtime_store
            .load_state()
            .ok()
            .and_then(|s| s.committed_metadata.map(|m| m.settings_revision))
            .unwrap_or(self.settings_revision)
            .max(self.settings_revision);
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        self.refresh_profiles_snapshot()?;
        if (matches!(status.state, CoreState::Running { .. }) || self.snapshot.core.is_running())
            && let Err(err) = self.refresh_proxies_from_core().await
        {
            tracing::warn!(error = %err, "proxy snapshot refresh failed");
        }
        self.sync_sysproxy_after_core_change().await;
        Ok(())
    }

    async fn stop_core_inner(&mut self) -> Result<CoreStatusSnapshot, AppError> {
        let core_ref = self.ensure_core_backend()?;
        let events_rx = self.core_events_rx.clone();
        let (res, events) = { run_with_core_events(events_rx, core_ref.stop()).await };
        for ev in events {
            self.handle_core_event(ev).await;
        }
        match res {
            Ok(_) => {
                self.disable_sysproxy_after_core_failure().await;
                self.reload_settings_best_effort();
                self.refresh_core_snapshot();
                self.refresh_settings_snapshot();
                self.snapshot.proxies = ProxiesSnapshot::default();
                self.snapshot.connections = ConnectionsSnapshot::default();
                self.snapshot.rules = RulesSnapshot::default();
                self.reconcile_streams_and_polling().await;
                self.refresh_sysproxy_snapshot();
                Ok(self.snapshot.core.clone())
            }
            Err(e) => {
                self.refresh_core_snapshot();
                Err(AppError::from_supervisor(
                    &e,
                    &self.settings.controller_secret,
                ))
            }
        }
    }

    fn profile_service(&self) -> Result<ProfileService, AppError> {
        let secret = self.settings.controller_secret.clone();
        let direct =
            SubscriptionDownloader::new(self.options.download_options.clone()).map_err(|e| {
                AppError::from_subscription(
                    &core_manager::SubscriptionError::Download(e),
                    &[&secret],
                )
            })?;
        let mut service = ProfileService::new(self.profile_store.clone(), direct);
        let running_port = self.core.as_ref().and_then(|c| {
            let st = c.status();
            if matches!(st.state, CoreState::Running { .. }) {
                st.mixed_port
            } else {
                None
            }
        });
        if let Some(port) = running_port
            && let Ok(fallback) =
                SubscriptionDownloader::via_local_proxy(self.options.download_options.clone(), port)
        {
            service = service.with_proxy_fallback_downloader(fallback);
        }
        Ok(service)
    }

    async fn add_subscription_inner(
        &mut self,
        url: &str,
        name: Option<String>,
        activate: bool,
        op_seq: u64,
    ) -> Result<SubscriptionResult, AppError> {
        let trimmed = url.trim();
        let secret = self.settings.controller_secret.clone();
        let parsed = url::Url::parse(trimmed).map_err(|_| {
            AppError::with_secrets(
                AppErrorKind::ProfileDownload,
                "subscription URL is invalid",
                &[&secret, url],
            )
        })?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(AppError::with_secrets(
                AppErrorKind::ProfileDownload,
                "subscription URL scheme must be http or https",
                &[&secret, url],
            ));
        }
        let name_hint = name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| {
            url_host_hint(trimmed).unwrap_or_else(|| "subscription".to_string())
        });
        let service = self.profile_service()?;
        let fetch = service
            .refresh_remote(
                &RemoteFetchRequest {
                    profile_id: None,
                    name_hint: &name_hint,
                    url: trimmed,
                },
                None,
            )
            .await
            .map_err(|e| AppError::from_subscription(&e, &[&secret, url]))?;
        if activate {
            self.snapshot
                .busy
                .refreshing_profiles
                .insert(fetch.profile_id.clone());
            self.publish();
            let applied = self
                .apply_profile_revision_inner(&fetch.profile_id, &fetch.source_revision, op_seq)
                .await;
            self.snapshot
                .busy
                .refreshing_profiles
                .remove(&fetch.profile_id);
            if let Err(err) = applied {
                self.refresh_profiles_snapshot().ok();
                self.publish();
                return Err(err);
            }
        }
        let pid = fetch.profile_id.clone();
        self.build_subscription_result(&pid, Some(fetch), activate)
    }

    async fn import_local_links_inner(
        &mut self,
        name: &str,
        text: &str,
        activate: bool,
        op_seq: u64,
    ) -> Result<SubscriptionResult, AppError> {
        let service = self.profile_service()?;
        let secret = self.settings.controller_secret.clone();
        let fetch = service
            .import_local_links(name, text)
            .map_err(|e| AppError::from_subscription(&e, &[&secret]))?;
        if activate {
            self.apply_profile_revision_inner(&fetch.profile_id, &fetch.source_revision, op_seq)
                .await?;
        }
        let pid = fetch.profile_id.clone();
        self.build_subscription_result(&pid, Some(fetch), activate)
    }

    async fn apply_profile_revision_inner(
        &mut self,
        profile_id: &str,
        source_revision: &str,
        op_seq: u64,
    ) -> Result<(), AppError> {
        let settings_snap = self
            .settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, &self.settings.controller_secret))?
            .core_settings_snapshot();
        let input = self.candidate_input(
            CandidateTarget::SpecificProfile {
                profile_id: profile_id.to_string(),
                source_revision: Some(source_revision.to_string()),
            },
            settings_snap,
            op_seq,
        )?;
        self.apply_candidate(input).await.map(|_| ())
    }

    async fn refresh_subscription_inner(
        &mut self,
        profile_id: &str,
        op_seq: u64,
    ) -> Result<SubscriptionResult, AppError> {
        let secret = self.settings.controller_secret.clone();
        if self.host_switch.is_some()
            || self.persisted_host_switch_present()
            || self.host_ownership_unconfirmed
        {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "cannot refresh subscription while host switch or service ownership is unconfirmed",
            ));
        }
        let _ = self
            .profile_store
            .find_profile(profile_id)
            .map_err(|e| AppError::from_store(&e, &secret))?
            .ok_or_else(|| {
                AppError::from_store(
                    &StoreError::ProfileNotFound {
                        profile_id: profile_id.to_string(),
                    },
                    &secret,
                )
            })?;
        self.snapshot
            .busy
            .refreshing_profiles
            .insert(profile_id.to_string());
        self.publish();

        let service = self.profile_service()?;
        let fetched = service.refresh_profile(profile_id, None).await;
        let fetch = match fetched {
            Ok(f) => f,
            Err(e) => {
                self.snapshot.busy.refreshing_profiles.remove(profile_id);
                return Err(AppError::from_subscription(&e, &[&secret]));
            }
        };

        let is_active = self
            .profile_store
            .load_profiles()
            .map(|f| f.active_profile_id.as_deref() == Some(profile_id))
            .unwrap_or(false);
        if is_active
            && let Err(err) = self
                .apply_profile_revision_inner(profile_id, &fetch.source_revision, op_seq)
                .await
        {
            self.snapshot.busy.refreshing_profiles.remove(profile_id);
            self.refresh_profiles_snapshot().ok();
            self.publish();
            return Err(err);
        }
        self.snapshot.busy.refreshing_profiles.remove(profile_id);
        self.auto_refresh_backoff.remove(profile_id);
        self.build_subscription_result(profile_id, Some(fetch), is_active)
    }

    async fn activate_subscription_inner(
        &mut self,
        profile_id: &str,
        op_seq: u64,
    ) -> Result<SubscriptionResult, AppError> {
        let preferred_rev = latest_revision_on_disk(&self.paths, profile_id);
        let (_, rev) = self.resolve_profile_revision(profile_id, preferred_rev)?;
        self.snapshot
            .busy
            .refreshing_profiles
            .insert(profile_id.to_string());
        self.publish();
        let res = self
            .apply_profile_revision_inner(profile_id, &rev, op_seq)
            .await;
        self.snapshot.busy.refreshing_profiles.remove(profile_id);
        match res {
            Ok(()) => self.build_subscription_result(profile_id, None, true),
            Err(err) => {
                self.refresh_profiles_snapshot().ok();
                self.publish();
                Err(err)
            }
        }
    }

    async fn delete_subscription_inner(
        &mut self,
        profile_id: &str,
        op_seq: u64,
    ) -> Result<bool, AppError> {
        let secret = self.settings.controller_secret.clone();
        let profiles = self
            .profile_store
            .load_profiles()
            .map_err(|e| AppError::from_store(&e, &secret))?;
        let exists = profiles.profiles.iter().any(|p| p.id == profile_id);
        if !exists {
            return Err(AppError::from_store(
                &StoreError::ProfileNotFound {
                    profile_id: profile_id.to_string(),
                },
                &secret,
            ));
        }
        let was_active = profiles.active_profile_id.as_deref() == Some(profile_id);
        let running = self
            .core
            .as_ref()
            .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
        if was_active && running {
            let settings_snap = self
                .settings_store
                .load()
                .map_err(|e| AppError::from_store(&e, &secret))?
                .core_settings_snapshot();
            let input =
                self.candidate_input(CandidateTarget::BootstrapDirect, settings_snap, op_seq)?;
            self.apply_candidate(input).await?;
        } else if was_active {
            self.profile_store
                .reconcile_active_profile(None, None)
                .map_err(|e| AppError::from_store(&e, &secret))?;
            self.snapshot.proxies = ProxiesSnapshot::default();
        }
        if was_active {
            // Clear committed profile references before removing profile files so a later
            // reconcile_committed_metadata on actor restart never tries to restore deleted files.
            self.runtime_store
                .update_state(|state| {
                    if let Some(committed) = state.committed_metadata.as_mut() {
                        committed.profile_id = None;
                        committed.source_revision = None;
                    }
                    Ok(())
                })
                .map_err(|e| {
                    AppError::with_secrets(AppErrorKind::StorageFailed, e.to_string(), &[&secret])
                })?;
        }

        self.profile_store
            .delete_profile(profile_id)
            .map_err(|e| AppError::from_store(&e, &secret))?;

        if let Ok(dir) = self.paths.profile_dir(profile_id)
            && dir.exists()
            && let Err(err) = std::fs::remove_dir_all(&dir)
        {
            self.push_notification(
                NotificationLevel::Warning,
                format!("订阅元数据已删除，但清理本地目录失败：{err}"),
                None,
                None,
                None,
                Some(profile_id.to_string()),
            );
        }

        self.refresh_profiles_snapshot()?;
        self.refresh_core_snapshot();
        self.publish();
        Ok(was_active)
    }

    fn build_subscription_result(
        &mut self,
        profile_id: &str,
        fetch: Option<ProfileFetchOutcome>,
        applied: bool,
    ) -> Result<SubscriptionResult, AppError> {
        self.refresh_profiles_snapshot()?;
        self.publish();
        let file = self
            .profile_store
            .load_profiles()
            .map_err(|e| AppError::from_store(&e, &self.settings.controller_secret))?;
        let entry = file
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| {
                AppError::from_store(
                    &StoreError::ProfileNotFound {
                        profile_id: profile_id.to_string(),
                    },
                    &self.settings.controller_secret,
                )
            })?;
        let (source_revision, imported_count, skipped, skipped_count) = match &fetch {
            Some(f) => (
                f.source_revision.clone(),
                f.imported_count,
                f.skipped
                    .iter()
                    .map(|s| SkippedNodeSummary {
                        line: s.line,
                        reason: redact_text(&s.reason, &[]),
                    })
                    .collect::<Vec<_>>(),
                f.skipped_count(),
            ),
            None => (
                entry.active_revision.clone().unwrap_or_else(|| {
                    latest_revision_on_disk(&self.paths, profile_id).unwrap_or_default()
                }),
                0,
                Vec::new(),
                0,
            ),
        };
        Ok(SubscriptionResult {
            profile_id: entry.id.clone(),
            name: entry.name.clone(),
            source_revision,
            active_revision: entry.active_revision.clone(),
            is_active_profile: file.active_profile_id.as_deref() == Some(entry.id.as_str()),
            applied,
            imported_count,
            skipped_count,
            skipped,
            userinfo: entry.userinfo,
        })
    }

    async fn select_node_inner(
        &mut self,
        group: &str,
        node: &str,
        selection_seq: u64,
    ) -> Result<SelectionResult, AppError> {
        let latest = self.group_selection_seq.get(group).copied().unwrap_or(0);
        if selection_seq < latest {
            return Err(AppError::new(
                AppErrorKind::SelectionFailed,
                format!(
                    "stale selection_seq {selection_seq} for group '{group}' is below latest {latest}"
                ),
            ));
        }
        let core_ref = self.ensure_core_backend()?;
        if !matches!(core_ref.status().state, CoreState::Running { .. }) {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "cannot select a node while the core is not running",
            ));
        }
        let prev = self.group_selection_seq.get(group).copied().unwrap_or(0);
        self.group_selection_seq
            .insert(group.to_string(), prev.max(selection_seq));
        self.snapshot
            .busy
            .selecting_groups
            .insert(group.to_string());
        self.publish();

        let events_rx = self.core_events_rx.clone();
        let (res, events) =
            { run_with_core_events(events_rx, core_ref.switch_node(group, node)).await };
        for ev in events {
            self.handle_core_event(ev).await;
        }

        let current_gen = self
            .core
            .as_ref()
            .map(|c| status_core_generation(&c.status()))
            .unwrap_or(None);
        let is_latest = self
            .group_selection_seq
            .get(group)
            .copied()
            .unwrap_or(selection_seq)
            <= selection_seq;

        match res {
            Ok(outcome) => {
                let out_gen = outcome.core_generation.to_string();
                let prev_applied = self.group_last_applied_seq.get(group).copied().unwrap_or(0);
                if current_gen.as_deref() == Some(out_gen.as_str())
                    && is_latest
                    && selection_seq >= prev_applied
                {
                    self.group_last_applied_seq
                        .insert(group.to_string(), selection_seq);
                    let preferred = self.preferred_group_order();
                    let timeout_ms = self.settings.test_timeout_ms;
                    self.snapshot.proxies = build_proxies_snapshot(
                        outcome.proxies,
                        out_gen.clone(),
                        &preferred,
                        &self.group_last_applied_seq,
                        &self.tested_nodes,
                        timeout_ms,
                    );
                }
                self.refresh_core_snapshot();
                Ok(SelectionResult {
                    group: group.to_string(),
                    node: node.to_string(),
                    selection_seq,
                    core_generation: out_gen,
                })
            }
            Err(e) => {
                if let Err(err) = self.refresh_proxies_from_core().await {
                    tracing::warn!(error = %err, "proxy snapshot refresh failed");
                }
                self.refresh_core_snapshot();
                let mut err = AppError::from_supervisor(&e, &self.settings.controller_secret);
                if matches!(
                    err.kind,
                    AppErrorKind::CoreConfigRejected | AppErrorKind::CoreLifecycle
                ) && !matches!(e, SupervisorError::StartupFailed { .. })
                {
                    err.kind = AppErrorKind::SelectionFailed;
                }
                Err(err)
            }
        }
    }

    async fn test_node_delay_inner(
        &mut self,
        name: &str,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
    ) -> Result<NodeDelayResult, AppError> {
        let core_ref = self.ensure_core_backend()?;
        let (gen_at_start, settings_url, default_timeout) = {
            let status = core_ref.status();
            if !matches!(status.state, CoreState::Running { .. }) {
                return Err(AppError::new(
                    AppErrorKind::CoreNotRunning,
                    "cannot test delay while the core is not running",
                ));
            }
            let s = self
                .settings_store
                .load()
                .map_err(|e| AppError::from_store(&e, &self.settings.controller_secret))?;
            (
                status_core_generation(&status),
                s.test_url,
                s.test_timeout_ms,
            )
        };
        let url = test_url
            .filter(|u| !u.trim().is_empty())
            .unwrap_or(settings_url);
        let timeout = timeout_ms.unwrap_or(default_timeout).max(1);

        self.snapshot.busy.testing_nodes.insert(name.to_string());
        self.publish();

        let events_rx = self.core_events_rx.clone();
        let (res, events) =
            { run_with_core_events(events_rx, core_ref.delay_test(name, &url, timeout)).await };
        for ev in events {
            self.handle_core_event(ev).await;
        }
        let gen_after = self
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));

        match res {
            Ok(outcome) => {
                let usable = outcome.usable && outcome.delay_ms != 0 && outcome.delay_ms < timeout;
                let delay_ms = if usable { Some(outcome.delay_ms) } else { None };
                let out_gen = outcome.core_generation.to_string();
                if gen_at_start == gen_after && gen_at_start.as_deref() == Some(out_gen.as_str()) {
                    self.tested_nodes.insert(name.to_string());
                    self.set_node_delay_in_snapshot(name, delay_ms);
                }
                Ok(NodeDelayResult {
                    name: name.to_string(),
                    delay_ms,
                    usable,
                    core_generation: out_gen,
                })
            }
            Err(e) => {
                let start_gen = gen_at_start.clone().unwrap_or_default();
                if is_expected_node_probe_failure(&e) {
                    if gen_at_start == gen_after && gen_after.is_some() {
                        self.tested_nodes.insert(name.to_string());
                        self.set_node_delay_in_snapshot(name, None);
                    }
                    return Ok(NodeDelayResult {
                        name: name.to_string(),
                        delay_ms: None,
                        usable: false,
                        core_generation: start_gen,
                    });
                }
                // System/control-plane errors (transport, auth, decode, HTTP 5xx) must surface as
                // errors without fabricating a node-timeout delay entry in the snapshot.
                let mut err = AppError::from_supervisor(&e, &self.settings.controller_secret);
                if !matches!(
                    err.kind,
                    AppErrorKind::CoreNotRunning
                        | AppErrorKind::CoreCrashed
                        | AppErrorKind::ActorClosed
                ) {
                    err.kind = AppErrorKind::DelayTestFailed;
                }
                Err(err)
            }
        }
    }

    async fn test_group_delay_inner(
        &mut self,
        group: &str,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
    ) -> Result<GroupDelayResult, AppError> {
        let core_ref = self.ensure_core_backend()?;
        let (gen_at_start, settings_url, default_timeout) = {
            let status = core_ref.status();
            if !matches!(status.state, CoreState::Running { .. }) {
                return Err(AppError::new(
                    AppErrorKind::CoreNotRunning,
                    "cannot test group delay while the core is not running",
                ));
            }
            let s = self
                .settings_store
                .load()
                .map_err(|e| AppError::from_store(&e, &self.settings.controller_secret))?;
            (
                status_core_generation(&status),
                s.test_url,
                s.test_timeout_ms,
            )
        };
        let url = test_url
            .filter(|u| !u.trim().is_empty())
            .unwrap_or(settings_url);
        let timeout = timeout_ms.unwrap_or(default_timeout).max(1);

        self.snapshot.busy.testing_groups.insert(group.to_string());
        self.publish();

        let events_rx = self.core_events_rx.clone();
        let (res, events) = {
            run_with_core_events(events_rx, core_ref.group_delay_test(group, &url, timeout)).await
        };
        for ev in events {
            self.handle_core_event(ev).await;
        }
        let gen_after = self
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));

        match res {
            Ok(delays) => {
                if gen_at_start == gen_after && gen_at_start.is_some() {
                    for (node_name, raw) in &delays {
                        self.tested_nodes.insert(node_name.clone());
                        let display = if *raw != 0 && *raw < timeout {
                            Some(*raw)
                        } else {
                            None
                        };
                        self.set_node_delay_in_snapshot(node_name, display);
                    }
                }
                Ok(GroupDelayResult {
                    group: group.to_string(),
                    delays,
                    // Label with the generation that actually ran the probe, never a newer
                    // post-call generation that may have started while the call returned.
                    core_generation: gen_at_start.unwrap_or_default(),
                })
            }
            Err(e) => {
                let mut err = AppError::from_supervisor(&e, &self.settings.controller_secret);
                if err.kind == AppErrorKind::CoreLifecycle {
                    err.kind = AppErrorKind::DelayTestFailed;
                }
                Err(err)
            }
        }
    }

    fn set_node_delay_in_snapshot(&mut self, name: &str, delay: Option<u32>) {
        self.snapshot.proxies.delays.insert(name.to_string(), delay);
        for group in &mut self.snapshot.proxies.groups {
            for node in &mut group.nodes {
                if node.name == name {
                    node.delay_ms = delay;
                    node.tested = true;
                }
            }
        }
    }

    async fn refresh_proxies_from_core(&mut self) -> Result<(), AppError> {
        let Some(core) = &self.core else {
            self.snapshot.proxies = ProxiesSnapshot::default();
            return Ok(());
        };
        let status_before = core.status();
        if !matches!(status_before.state, CoreState::Running { .. }) {
            self.snapshot.proxies = ProxiesSnapshot::default();
            return Ok(());
        }
        let gen_before = status_core_generation(&status_before);
        let res = core.proxies().await;
        let gen_after = self
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        let response = res?;
        if gen_before.is_some() && gen_before == gen_after {
            let preferred = self.preferred_group_order();
            let timeout_ms = self.settings.test_timeout_ms;
            self.snapshot.proxies = build_proxies_snapshot(
                response,
                gen_after.unwrap_or_default(),
                &preferred,
                &self.group_last_applied_seq,
                &self.tested_nodes,
                timeout_ms,
            );
            self.publish();
        }
        Ok(())
    }

    fn preferred_group_order(&mut self) -> Vec<String> {
        let Some(active_id) = self.snapshot.profiles.active_profile_id.clone() else {
            self.preferred_group_order_cache = None;
            return Vec::new();
        };
        let rev = self
            .snapshot
            .profiles
            .profiles
            .iter()
            .find(|p| p.id == active_id)
            .and_then(|p| p.active_revision.clone());
        let merge_path = self.paths.merge_yaml(&active_id).ok();
        let merge_stamp = merge_path.as_ref().and_then(|p| {
            std::fs::metadata(p)
                .ok()
                .map(|m| (m.len(), m.modified().ok()))
        });
        let core_snap = self.settings.core_settings_snapshot();
        if let Some(cached) = self.preferred_group_order_cache.as_ref()
            && cached.active_id == active_id
            && cached.rev == rev
            && cached.settings == core_snap
            && cached.merge_stamp == merge_stamp
        {
            return cached.names.clone();
        }

        let names = match rev.as_deref() {
            Some(rev) => match self.profile_store.read_source_revision(&active_id, rev) {
                Ok(source_yaml) => {
                    let merge_yaml = merge_path
                        .as_ref()
                        .and_then(|p| std::fs::read_to_string(p).ok());
                    if let Ok((semantic, _, _)) = core_manager::merge::generate_semantic_candidate(
                        Some(&source_yaml),
                        merge_yaml.as_deref(),
                        &core_snap,
                        &core_manager::subscription::ParseLimits::default(),
                    ) && let Some(names) = extract_group_names(&semantic)
                    {
                        names
                    } else {
                        extract_group_names(&source_yaml).unwrap_or_default()
                    }
                }
                Err(_) => Vec::new(),
            },
            None => Vec::new(),
        };
        self.preferred_group_order_cache = Some(PreferredGroupOrderCache {
            active_id,
            rev,
            settings: core_snap,
            merge_stamp,
            names: names.clone(),
        });
        names
    }

    async fn set_mode_inner(&mut self, mode: ProxyMode, op_seq: u64) -> Result<(), AppError> {
        let secret = self.settings.controller_secret.clone();
        let mut settings = self
            .settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, &secret))?;
        if settings.mode == mode.as_str() {
            self.settings = settings;
            self.refresh_settings_snapshot();
            return Ok(());
        }
        settings.mode = mode.as_str().to_string();
        let running = self
            .core
            .as_ref()
            .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
        if running {
            let input = self.candidate_input(
                CandidateTarget::ActiveProfileOrBootstrap,
                settings.core_settings_snapshot(),
                op_seq,
            )?;
            self.apply_candidate(input).await?;
            self.reload_settings_best_effort();
            if self.settings.mode != mode.as_str() {
                self.settings.mode = mode.as_str().to_string();
                self.settings_store
                    .save(&self.settings)
                    .map_err(|e| AppError::from_store(&e, &secret))?;
                self.refresh_settings_snapshot();
            }
            self.refresh_core_snapshot();
            Ok(())
        } else {
            self.settings_store
                .save(&settings)
                .map_err(|e| AppError::from_store(&e, &secret))?;
            self.settings = settings;
            self.refresh_settings_snapshot();
            Ok(())
        }
    }

    async fn update_settings_inner(
        &mut self,
        patch: &SettingsPatch,
        op_seq: u64,
    ) -> Result<(), AppError> {
        let secret = self.settings.controller_secret.clone();
        if let Some(timeout) = patch.test_timeout_ms
            && timeout < 100
        {
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "test_timeout_ms must be at least 100 ms",
            ));
        }
        if let Some(url) = patch.test_url.as_deref() {
            let valid = url::Url::parse(url).ok().is_some_and(|u| {
                (u.scheme() == "http" || u.scheme() == "https") && u.host_str().is_some()
            });
            if !valid {
                return Err(AppError::new(
                    AppErrorKind::SettingsInvalid,
                    "test_url must be a valid http or https URL",
                ));
            }
        }

        let mut settings = self
            .settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, &secret))?;

        if patch.has_core_fields() {
            let mut core_snap = settings.core_settings_snapshot();
            if let Some(p) = patch.mixed_port {
                core_snap.mixed_port = p;
            }
            if let Some(p) = patch.controller_port {
                core_snap.controller_port = p;
            }
            if let Some(lan) = patch.allow_lan {
                core_snap.allow_lan = lan;
            }
            if let Some(level) = &patch.log_level {
                core_snap.log_level = level.clone();
            }
            core_snap
                .validate()
                .map_err(|msg| AppError::new(AppErrorKind::SettingsInvalid, msg))?;

            apply_non_core_patch(&mut settings, patch);
            self.settings_store
                .save(&settings)
                .map_err(|e| AppError::from_store(&e, &secret))?;

            let running = self
                .core
                .as_ref()
                .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
            if running {
                let input = self.candidate_input(
                    CandidateTarget::ActiveProfileOrBootstrap,
                    core_snap,
                    op_seq,
                )?;
                self.apply_candidate(input).await?;
            } else {
                settings.apply_core_settings_snapshot(&core_snap);
                self.settings_store
                    .save(&settings)
                    .map_err(|e| AppError::from_store(&e, &secret))?;
            }
            self.reload_settings_best_effort();
        } else {
            apply_non_core_patch(&mut settings, patch);
            self.settings_store
                .save(&settings)
                .map_err(|e| AppError::from_store(&e, &secret))?;
            self.settings = settings;
        }

        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        if patch.system_proxy_bypass.is_some() {
            self.sync_sysproxy_after_core_change().await;
        }
        self.publish();
        Ok(())
    }

    async fn set_system_proxy_inner(&mut self, enabled: bool) -> Result<(), AppError> {
        self.set_system_proxy_inner_with_permission(enabled, false)
            .await
    }

    async fn set_system_proxy_inner_with_permission(
        &mut self,
        enabled: bool,
        allow_host_switch_local_restore: bool,
    ) -> Result<(), AppError> {
        let secret = self.settings.controller_secret.clone();
        if enabled {
            self.ensure_system_proxy_mutex_allows(allow_host_switch_local_restore)
                .await?;
        }
        self.settings = self
            .settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, &secret))?;
        if enabled {
            let port = self
                .core
                .as_ref()
                .and_then(|c| {
                    let st = c.status();
                    if matches!(st.state, CoreState::Running { .. }) {
                        st.mixed_port
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    AppError::new(
                        AppErrorKind::CoreNotRunning,
                        "start the mihomo core before enabling system proxy",
                    )
                })?;
            let bypass = self.settings.system_proxy_bypass.clone();
            let target = ProxySnapshot::for_local_proxy(port, &bypass).map_err(|e| {
                AppError::from_anyhow(AppErrorKind::SystemProxyFailed, &e, &[&secret])
            })?;
            for attempt in 0..2 {
                match self
                    .sysproxy_mgr
                    .apply(&mut self.sysproxy_backend, target.clone())
                {
                    Ok(ApplyOutcome::Applied { .. }) => {
                        self.settings.system_proxy_enabled = true;
                        self.settings_store
                            .save(&self.settings)
                            .map_err(|e| AppError::from_store(&e, &secret))?;
                        self.refresh_settings_snapshot();
                        self.refresh_sysproxy_snapshot();
                        return Ok(());
                    }
                    Ok(ApplyOutcome::ExternalModification { .. }) => {
                        self.refresh_sysproxy_snapshot();
                        return Err(AppError::new(
                            AppErrorKind::SystemProxyExternalModified,
                            "system proxy was modified by another program; apply was refused to protect external settings",
                        ));
                    }
                    Ok(ApplyOutcome::RecoveryRequired(_)) if attempt == 0 => {
                        if let Err(err) = self
                            .sysproxy_mgr
                            .recover_startup(&mut self.sysproxy_backend)
                        {
                            let err = AppError::from_anyhow(
                                AppErrorKind::SystemProxyFailed,
                                &err,
                                &[&self.settings.controller_secret],
                            );
                            tracing::warn!(error = %err, "system proxy startup recovery attempt failed");
                        }
                        continue;
                    }
                    Ok(ApplyOutcome::RecoveryRequired(_)) => {
                        self.refresh_sysproxy_snapshot();
                        return Err(AppError::new(
                            AppErrorKind::SystemProxyRecoveryRequired,
                            "system proxy has pending recovery state; run startup recovery first",
                        ));
                    }
                    Err(e) => {
                        self.refresh_sysproxy_snapshot();
                        return Err(AppError::from_anyhow(
                            AppErrorKind::SystemProxyFailed,
                            &e,
                            &[&secret],
                        ));
                    }
                }
            }
            Ok(())
        } else {
            let mut errs = Vec::new();
            let restored = self.restore_owned_system_proxy(&mut errs).await;
            if restored {
                self.settings.system_proxy_enabled = false;
                self.settings_store
                    .save(&self.settings)
                    .map_err(|e| AppError::from_store(&e, &secret))?;
                self.refresh_settings_snapshot();
                self.refresh_sysproxy_snapshot();
                Ok(())
            } else {
                self.refresh_sysproxy_snapshot();
                Err(errs.into_iter().next().unwrap_or_else(|| {
                    AppError::new(
                        AppErrorKind::SystemProxyFailed,
                        "failed to restore system proxy to pre-application settings",
                    )
                }))
            }
        }
    }
}

impl ActorState {
    fn poll_interval_duration(&self) -> Duration {
        self.options
            .connection_poll_interval
            .clamp(Duration::from_millis(25), Duration::from_secs(60))
    }

    fn should_poll_connections(&self) -> bool {
        self.snapshot.visibility.connections_page_visible
            && self.snapshot.visibility.window_visible
            && self.snapshot.phase == ActorPhase::Ready
            && self
                .core
                .as_ref()
                .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }))
    }

    fn current_running_gen_str(&self) -> Option<String> {
        self.core.as_ref().and_then(|c| {
            let st = c.status();
            if matches!(st.state, CoreState::Running { .. }) {
                status_core_generation(&st)
            } else {
                None
            }
        })
    }

    fn cancel_active_poll(&mut self) {
        if let Some(poll) = self.active_poll.take() {
            poll.cancel.cancel();
            poll.join.abort();
        }
    }

    fn sync_connection_polling(&mut self) {
        let should = self.should_poll_connections();
        self.snapshot.visibility.connection_polling = should;
        let current_gen = self.current_running_gen_str();
        if let Some(active) = self.active_poll.as_ref()
            && (!should || Some(active.generation.as_str()) != current_gen.as_deref())
        {
            self.cancel_active_poll();
        }
        if should {
            if self.active_poll.is_none() && self.next_poll_at.is_none() {
                self.next_poll_at = Some(TokioInstant::now());
            }
        } else {
            self.next_poll_at = None;
        }
    }

    fn start_connection_poll(&mut self) {
        if self.active_poll.is_some() || !self.should_poll_connections() {
            self.sync_connection_polling();
            return;
        }
        let Some(core) = self.core.clone() else {
            self.sync_connection_polling();
            return;
        };
        let Some(gen_before) = status_core_generation(&core.status()) else {
            self.sync_connection_polling();
            return;
        };

        self.poll_session = self.poll_session.saturating_add(1);
        let poll_id = self.poll_session;
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let limit = self.options.max_connections_snapshot;
        let (tx, result_rx) = oneshot::channel();
        let gen_for_task = gen_before.clone();
        let join = tokio::spawn(async move {
            let fetch = core.connections();
            tokio::pin!(fetch);
            let response_res = tokio::select! {
                biased;
                _ = task_cancel.cancelled() => return,
                res = &mut fetch => res,
            };
            let gen_after = match &core.status().state {
                CoreState::Running { core_generation } => Some(core_generation.clone()),
                _ => status_core_generation(&core.status()),
            };
            let result = response_res
                .map(|resp| build_connections_snapshot(resp, Some(gen_for_task), 0, limit));
            let _ = tx.send((gen_after, result));
        });

        self.active_poll = Some(ActivePoll {
            id: poll_id,
            generation: gen_before,
            cancel,
            join,
            result_rx,
        });
        self.next_poll_at = None;
    }

    fn complete_active_poll_from(&mut self, finished: PollFinished) {
        if finished.id == 0 {
            self.active_poll = None;
            self.schedule_next_poll();
            return;
        }
        if let Some(active) = self.active_poll.take() {
            self.apply_poll_result(active, finished.outcome);
        }
        self.schedule_next_poll();
    }

    fn drain_finished_poll(&mut self) {
        enum Step {
            Empty,
            Done((Option<String>, Result<ConnectionsSnapshot, AppError>)),
            Closed,
        }
        let step = match self.active_poll.as_mut() {
            None => return,
            Some(active) => match active.result_rx.try_recv() {
                Ok(out) => Step::Done(out),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => Step::Empty,
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => Step::Closed,
            },
        };
        match step {
            Step::Empty => {}
            Step::Done(out) => {
                if let Some(active) = self.active_poll.take() {
                    self.apply_poll_result(active, Some(out));
                }
                self.schedule_next_poll();
            }
            Step::Closed => {
                self.active_poll = None;
                self.schedule_next_poll();
            }
        }
    }

    fn apply_poll_result(
        &mut self,
        active: ActivePoll,
        outcome: Option<(Option<String>, Result<ConnectionsSnapshot, AppError>)>,
    ) {
        let current_gen = self.current_running_gen_str();
        let gen_ok = Some(active.generation.as_str()) == current_gen.as_deref();
        if !self.should_poll_connections() || !gen_ok {
            return;
        }
        let Some((gen_after, result)) = outcome else {
            return;
        };
        if gen_after.as_deref() != Some(active.generation.as_str()) {
            return;
        }
        if let Ok(snap) = result
            && snap.core_generation.as_deref() == Some(active.generation.as_str())
        {
            self.snapshot.connections = snap;
            self.snapshot.visibility.polls_completed =
                self.snapshot.visibility.polls_completed.saturating_add(1);
            self.publish();
        }
    }

    fn schedule_next_poll(&mut self) {
        self.next_poll_at = if self.should_poll_connections() {
            Some(TokioInstant::now() + self.poll_interval_duration())
        } else {
            None
        };
    }

    async fn fetch_connections_inner(
        &mut self,
        op_seq: u64,
    ) -> Result<ConnectionsSnapshot, AppError> {
        let core = self.ensure_core_backend()?;
        let (gen_before, running_before) = {
            let status = core.status();
            (
                status_core_generation(&status),
                matches!(status.state, CoreState::Running { .. }),
            )
        };
        if !running_before {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "cannot fetch connections while the core is not running",
            ));
        }
        let res = core.connections().await;
        let gen_after = self
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        match res {
            Ok(response) => {
                let limit = self.options.max_connections_snapshot;
                let snap = build_connections_snapshot(response, gen_before.clone(), op_seq, limit);
                if gen_before.is_some() && gen_before == gen_after {
                    self.snapshot.connections = snap.clone();
                    self.publish();
                }
                Ok(snap)
            }
            Err(err) => {
                if gen_before == gen_after {
                    self.snapshot.connections.last_error = Some(err.message.clone());
                    self.publish();
                }
                Err(err)
            }
        }
    }

    async fn fetch_rules_inner(&mut self, op_seq: u64) -> Result<RulesSnapshot, AppError> {
        let core = self.ensure_core_backend()?;
        let (gen_before, running_before) = {
            let status = core.status();
            (
                status_core_generation(&status),
                matches!(status.state, CoreState::Running { .. }),
            )
        };
        if !running_before {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "cannot fetch rules while the core is not running",
            ));
        }
        let res = core.rules().await;
        let gen_after = self
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        match res {
            Ok(response) => {
                let limit = self.options.max_rules_snapshot;
                let total_count = response.rules.len();
                let truncated = total_count > limit;
                let rules: Vec<RuleEntry> = response
                    .rules
                    .iter()
                    .take(limit)
                    .enumerate()
                    .map(|(pos, info)| RuleEntry::from_info(pos, info))
                    .collect();
                let snap = RulesSnapshot {
                    core_generation: gen_before.clone(),
                    op_seq,
                    rules,
                    total_count,
                    truncated,
                    last_error: None,
                };
                if gen_before.is_some() && gen_before == gen_after {
                    self.snapshot.rules = snap.clone();
                    self.publish();
                }
                Ok(snap)
            }
            Err(err) => {
                if gen_before == gen_after {
                    self.snapshot.rules.last_error = Some(err.message.clone());
                    self.publish();
                }
                Err(err)
            }
        }
    }

    async fn close_connection_inner(
        &mut self,
        id: Option<&str>,
        op_seq: u64,
    ) -> Result<CommandOutcome, AppError> {
        let secret = self.settings.controller_secret.clone();
        if let Some(id) = id {
            core_api::rest::connection_path(id).map_err(|e| {
                AppError::from_api(AppErrorKind::ConnectionCloseFailed, &e, &secret)
            })?;
        }
        let core = self.ensure_core_backend()?;
        let (gen_before, running_before) = {
            let status = core.status();
            (
                status_core_generation(&status),
                matches!(status.state, CoreState::Running { .. }),
            )
        };
        if !running_before {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "cannot close connections while the core is not running",
            ));
        }
        let gen_before = gen_before.unwrap_or_default();
        {
            match id {
                Some(id) => core.close_connection(id).await?,
                None => core.close_all_connections().await?,
            }
        }
        let gen_after = self
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        let applied_to_current = gen_after.as_deref() == Some(gen_before.as_str());
        if applied_to_current {
            if let Err(err) = self.fetch_connections_inner(op_seq).await {
                tracing::warn!(error = %err, "connections refresh after close failed");
            }
        } else {
            self.reconcile_streams_and_polling().await;
        }
        self.publish();
        Ok(CommandOutcome::ConnectionsClosed(ConnectionCloseResult {
            id: id.map(str::to_string),
            core_generation: gen_before,
            applied_to_current,
        }))
    }

    fn apply_stream_notice(&mut self, notice: StreamNotice) -> bool {
        let kind = notice.kind;
        if self.streams_rt.apply_notice(notice) {
            *self.snapshot.streams.get_mut(kind) = self.streams_rt.summary(kind);
            true
        } else {
            false
        }
    }

    fn handle_open_finished(&mut self, open: crate::streams::OpenFinished) {
        if self.apply_open_finished(open) {
            self.publish();
        }
    }

    fn apply_open_finished(&mut self, open: crate::streams::OpenFinished) -> bool {
        let kind = open.kind;
        if self
            .streams_rt
            .complete_open(open, &self.settings.controller_secret)
        {
            *self.snapshot.streams.get_mut(kind) = self.streams_rt.summary(kind);
            true
        } else {
            false
        }
    }

    async fn reconcile_streams_and_polling(&mut self) {
        if matches!(
            self.snapshot.phase,
            ActorPhase::ShuttingDown | ActorPhase::Stopped
        ) {
            self.next_poll_at = None;
            self.cancel_active_poll();
            self.snapshot.visibility.connection_polling = false;
            return;
        }
        let running = self.core.as_ref().and_then(|c| {
            let st = c.status();
            if matches!(st.state, CoreState::Running { .. }) {
                status_core_generation(&st).and_then(|s| Uuid::parse_str(&s).ok().map(|u| (u, s)))
            } else {
                None
            }
        });
        let current_gen_str = running.as_ref().map(|(_, s)| s.as_str());
        if self
            .snapshot
            .connections
            .core_generation
            .as_deref()
            .is_some_and(|g| Some(g) != current_gen_str)
        {
            self.snapshot.connections = ConnectionsSnapshot::default();
        }
        if self
            .snapshot
            .rules
            .core_generation
            .as_deref()
            .is_some_and(|g| Some(g) != current_gen_str)
        {
            self.snapshot.rules = RulesSnapshot::default();
        }

        let transport = running
            .as_ref()
            .and_then(|_| self.core.as_ref().and_then(|c| c.realtime_source().ok()));
        self.streams_rt.reconcile_with_core(
            running,
            transport,
            self.options.stream_options.clone(),
        );
        for kind in StreamKind::ALL {
            *self.snapshot.streams.get_mut(kind) = self.streams_rt.summary(kind);
        }
        self.sync_connection_polling();
    }

    async fn start_stream_inner(
        &mut self,
        kind: StreamKind,
        log_level: Option<LogLevel>,
    ) -> Result<StreamStateSummary, AppError> {
        let core = self.ensure_core_backend()?;
        let running = matches!(core.status().state, CoreState::Running { .. });
        if !running {
            self.streams_rt.enable_waiting(kind, log_level);
            let summary = self.streams_rt.summary(kind);
            *self.snapshot.streams.get_mut(kind) = summary.clone();
            self.publish();
            return Ok(summary);
        }
        let transport = core.realtime_source()?;
        let res = self
            .streams_rt
            .start_kind(
                kind,
                transport,
                self.options.stream_options.clone(),
                &self.settings.controller_secret,
                log_level,
                true,
            )
            .await;
        let summary = self.streams_rt.summary(kind);
        *self.snapshot.streams.get_mut(kind) = summary;
        self.publish();
        res.map(|_| self.streams_rt.summary(kind))
    }

    fn auto_launch_mgr(&self) -> Result<AutoLaunchManager<SharedAutoLaunchBackend>, AppError> {
        let secret = &self.settings.controller_secret;
        AutoLaunchManager::with_backend(
            SharedAutoLaunchBackend(self.auto_launch_backend.clone()),
            self.platform_exe_path.clone(),
            DEFAULT_AUTOLAUNCH_VALUE_NAME,
        )
        .map_err(|e| AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[secret]))
    }

    fn auto_launch_snapshot_from(
        status: &gpui_proxy_platform::autolaunch::AutoLaunchStatus,
        desired: bool,
    ) -> AutoLaunchSnapshot {
        AutoLaunchSnapshot {
            enabled: status.enabled,
            entry_present: status.entry_present,
            matches_current_exe: status.matches_current_exe,
            desired,
            expected_command: status.expected_command.clone(),
        }
    }

    async fn handle_actor_query(&mut self, query: ActorQuery) {
        match query {
            ActorQuery::RefreshAutoLaunch(reply) => {
                let res = self.refresh_auto_launch_status_now();
                let _ = reply.send(res);
            }
            ActorQuery::InspectCoreResources(reply) => {
                let status = self.inspect_core_resources_now();
                let _ = reply.send(Ok(status));
            }
        }
    }

    fn refresh_auto_launch_status_now(&mut self) -> Result<AutoLaunchSnapshot, AppError> {
        let desired = self.settings.auto_launch;
        let secret = self.settings.controller_secret.clone();
        let mut mgr = self.auto_launch_mgr()?;
        let status = mgr
            .status()
            .map_err(|e| AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret]))?;
        let snap = Self::auto_launch_snapshot_from(&status, desired);
        self.snapshot.auto_launch = snap.clone();
        self.publish();
        Ok(snap)
    }

    fn inspect_core_resources_now(&self) -> CoreResourceStatus {
        let (resolved_core, source_label) = resolve_core_selection(
            self.options.core_path.as_deref(),
            &self.settings,
            &self.paths,
        );
        let user_core_dir = self.paths.core_data_dir();
        let (mut core_bytes, mut core_is_file) = (0u64, false);
        if let Ok(meta) = std::fs::metadata(&resolved_core) {
            core_bytes = meta.len();
            core_is_file = meta.is_file();
        }

        let mut geodata = Vec::new();
        for name in ["geoip.metadb", "geosite.dat", "country.mmdb"] {
            let in_user = user_core_dir.join(name);
            let chosen = if std::fs::metadata(&in_user).is_ok_and(|m| m.is_file()) {
                in_user
            } else {
                resolved_core.parent().unwrap_or(&user_core_dir).join(name)
            };
            let bytes = std::fs::metadata(&chosen).map(|m| m.len()).unwrap_or(0);
            geodata.push(GeoResourceState {
                name: name.to_string(),
                present: bytes > 0,
                bytes,
            });
        }

        CoreResourceStatus {
            core_exists: core_is_file && core_bytes > 0,
            resolved_core,
            source_label: source_label.to_string(),
            core_bytes,
            geodata,
        }
    }

    fn refresh_auto_launch_snapshot(&mut self) {
        let desired = self.settings.auto_launch;
        if let Ok(mut mgr) = self.auto_launch_mgr()
            && let Ok(status) = mgr.status()
        {
            self.snapshot.auto_launch = Self::auto_launch_snapshot_from(&status, desired);
        } else {
            self.snapshot.auto_launch.desired = desired;
        }
    }

    fn restore_prior_auto_launch_entry(&self, prior: &Option<RunValueEntry>) -> Result<(), String> {
        let mut backend = self
            .auto_launch_backend
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let write_res = match prior {
            None => backend.delete_entry(DEFAULT_AUTOLAUNCH_VALUE_NAME),
            Some(entry) => backend.restore_run_value(DEFAULT_AUTOLAUNCH_VALUE_NAME, entry),
        };
        write_res.map_err(|e| format!("registry restore failed: {e:#}"))?;
        let actual = backend
            .read_entry(DEFAULT_AUTOLAUNCH_VALUE_NAME)
            .map_err(|e| format!("registry readback failed: {e:#}"))?;
        if &actual != prior {
            return Err(format!(
                "registry rollback readback mismatch: expected {prior:?}, got {actual:?}"
            ));
        }
        Ok(())
    }

    async fn set_auto_launch_inner(
        &mut self,
        enabled: bool,
    ) -> Result<AutoLaunchSnapshot, AppError> {
        let secret = self.settings.controller_secret.clone();
        let prior_entry = {
            self.auto_launch_backend
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .read_entry(DEFAULT_AUTOLAUNCH_VALUE_NAME)
                .map_err(|e| {
                    AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret])
                })?
        };
        let mut mgr = self.auto_launch_mgr()?;

        let attempt: Result<AutoLaunchSnapshot, AppError> = (|| {
            let apply_res = if enabled { mgr.enable() } else { mgr.disable() };
            apply_res.map_err(|e| {
                AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret])
            })?;
            let status = mgr.status().map_err(|e| {
                AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret])
            })?;

            let mut settings = self
                .settings_store
                .load()
                .map_err(|e| AppError::from_store(&e, &secret))?;
            settings.auto_launch = enabled;
            settings
                .extra
                .insert("auto_launch".to_string(), Value::Bool(enabled));
            #[cfg(test)]
            if self
                .options
                .fail_next_settings_save
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(AppError::new(
                    AppErrorKind::StorageFailed,
                    "injected settings persistence failure",
                ));
            }
            self.settings_store
                .save(&settings)
                .map_err(|e| AppError::from_store(&e, &secret))?;

            self.settings = settings;
            self.refresh_settings_snapshot();
            self.snapshot.auto_launch = Self::auto_launch_snapshot_from(&status, enabled);
            Ok(self.snapshot.auto_launch.clone())
        })();

        match attempt {
            Ok(snap) => {
                self.publish();
                Ok(snap)
            }
            Err(err) => {
                let rollback = self.restore_prior_auto_launch_entry(&prior_entry);
                self.refresh_auto_launch_snapshot();
                self.publish();
                match rollback {
                    Ok(()) => Err(err),
                    Err(rb_msg) => Err(AppError::with_secrets(
                        AppErrorKind::AutoLaunchFailed,
                        format!(
                            "auto-launch change failed ({err}); prior registry entry rollback failed: {rb_msg}"
                        ),
                        &[&secret],
                    )),
                }
            }
        }
    }

    fn deep_link_registrar(&self) -> Result<DeepLinkRegistrar<SharedDeepLinkBackend>, AppError> {
        let secret = &self.settings.controller_secret;
        DeepLinkRegistrar::for_scheme(
            SharedDeepLinkBackend(self.deep_link_backend.clone()),
            CLASH_SCHEME,
            self.platform_exe_path.clone(),
        )
        .map_err(|e| AppError::from_anyhow(AppErrorKind::DeepLinkRegistrationFailed, &e, &[secret]))
    }

    fn refresh_deep_link_registration_snapshot(&mut self) {
        if let Ok(mut reg) = self.deep_link_registrar()
            && let Ok(status) = reg.status()
        {
            self.snapshot.deep_link.registered = status.registered;
            self.snapshot.deep_link.matches_current_exe = status.matches_current_exe;
        }
    }

    async fn set_deep_link_registration_inner(
        &mut self,
        enabled: bool,
    ) -> Result<DeepLinkRegistrationStatus, AppError> {
        let secret = self.settings.controller_secret.clone();
        let mut reg = self.deep_link_registrar()?;
        let res = if enabled {
            reg.register()
        } else {
            reg.unregister()
        };
        if let Err(err) = res {
            self.refresh_deep_link_registration_snapshot();
            self.publish();
            return Err(AppError::from_anyhow(
                AppErrorKind::DeepLinkRegistrationFailed,
                &err,
                &[&secret],
            ));
        }
        let status = reg.status().map_err(|e| {
            AppError::from_anyhow(AppErrorKind::DeepLinkRegistrationFailed, &e, &[&secret])
        })?;
        self.snapshot.deep_link.registered = status.registered;
        self.snapshot.deep_link.matches_current_exe = status.matches_current_exe;
        let out = DeepLinkRegistrationStatus {
            registered: status.registered,
            matches_current_exe: status.matches_current_exe,
        };
        self.publish();
        Ok(out)
    }

    fn stage_import_url_inner(&mut self, url: String) -> Result<DeepLinkImportPrompt, AppError> {
        let prompt = DeepLinkImportPrompt {
            request_id: Uuid::new_v4().to_string(),
            url_display: url_display(&url),
            created_at_unix: now_unix_seconds(),
        };
        self.pending_deep_link = Some((prompt.clone(), url));
        self.snapshot.deep_link.pending_import = Some(prompt.clone());
        if self
            .event_tx
            .try_send(AppEvent::DeepLinkImportRequested(prompt.clone()))
            .is_err()
        {
            self.snapshot.busy.dropped_events += 1;
        }
        self.push_notification(
            NotificationLevel::Info,
            format!(
                "收到订阅导入请求（{}），请在确认对话框中确认后导入",
                prompt.url_display
            ),
            None,
            None,
            None,
            None,
        );
        Ok(prompt)
    }

    async fn confirm_deep_link_import_inner(
        &mut self,
        request_id: &str,
        name: Option<String>,
        activate: bool,
        op_seq: u64,
    ) -> Result<SubscriptionResult, AppError> {
        let matches = self
            .pending_deep_link
            .as_ref()
            .is_some_and(|(prompt, _)| prompt.request_id == request_id);
        if !matches {
            return Err(AppError::new(
                AppErrorKind::DeepLinkConfirmationMismatch,
                "subscription import confirmation is no longer pending or request_id does not match",
            ));
        }
        let Some((_, url)) = self.pending_deep_link.take() else {
            return Err(AppError::new(
                AppErrorKind::DeepLinkConfirmationMismatch,
                "subscription import confirmation is no longer pending",
            ));
        };
        self.snapshot.deep_link.pending_import = None;
        self.publish();
        self.add_subscription_inner(&url, name, activate, op_seq)
            .await
    }

    fn dismiss_deep_link_import_inner(&mut self, request_id: &str) -> Result<(), AppError> {
        let matches = self
            .pending_deep_link
            .as_ref()
            .is_some_and(|(prompt, _)| prompt.request_id == request_id);
        if !matches {
            return Err(AppError::new(
                AppErrorKind::DeepLinkConfirmationMismatch,
                "subscription import confirmation is no longer pending or request_id does not match",
            ));
        }
        self.pending_deep_link = None;
        self.snapshot.deep_link.pending_import = None;
        self.publish();
        Ok(())
    }

    async fn set_custom_core_path_inner(&mut self, path: Option<PathBuf>) -> Result<(), AppError> {
        let secret = self.settings.controller_secret.clone();
        let normalized = match path {
            Some(raw) => {
                if raw.as_os_str().is_empty() {
                    return Err(AppError::new(
                        AppErrorKind::SettingsInvalid,
                        "custom_core_path must not be empty",
                    ));
                }
                let abs = make_absolute(&raw);
                if !abs.is_file() {
                    return Err(AppError::with_secrets(
                        AppErrorKind::CoreNotFound,
                        format!("custom core executable does not exist: {}", abs.display()),
                        &[&secret],
                    ));
                }
                Some(abs)
            }
            None => None,
        };

        let local_running_backend = self.local_core.clone().or_else(|| {
            if self.active_host == HostKind::Local {
                self.core.clone()
            } else {
                None
            }
        });
        if local_running_backend.as_ref().is_some_and(|c| {
            matches!(
                c.status().state,
                CoreState::Running { .. }
                    | CoreState::Starting { .. }
                    | CoreState::Restarting { .. }
            )
        }) {
            return Err(AppError::new(
                AppErrorKind::CoreLifecycle,
                "stop the core before changing custom_core_path",
            ));
        }

        let mut settings = self
            .settings_store
            .load()
            .map_err(|e| AppError::from_store(&e, &secret))?;
        settings.custom_core_path = normalized;
        self.settings_store
            .save(&settings)
            .map_err(|e| AppError::from_store(&e, &secret))?;
        self.settings = settings;

        if let Some(local) = self.local_core.take() {
            let events_rx = self.core_events_rx.clone().or_else(|| Some(local.events()));
            let (_, events) = run_with_core_events(events_rx, local.shutdown()).await;
            for ev in events {
                if self.active_host == HostKind::Local
                    && self.core.as_ref().is_some_and(|c| Arc::ptr_eq(c, &local))
                {
                    self.handle_core_event(ev).await;
                }
            }
        }
        self.local_core = None;
        self.core_init_error = None;
        if self.active_host == HostKind::Local {
            self.core = None;
            self.core_events_rx = None;
            self.ensure_core_backend()?;
        }
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        self.reconcile_streams_and_polling().await;
        self.publish();
        Ok(())
    }

    async fn set_subscription_auto_update_inner(
        &mut self,
        profile_id: &str,
        auto_update: bool,
    ) -> Result<ProfileSummary, AppError> {
        let secret = self.settings.controller_secret.clone();
        self.profile_store
            .set_auto_update(profile_id, auto_update)
            .map_err(|e| AppError::from_store(&e, &secret))?;
        if !auto_update {
            self.auto_refresh_backoff.remove(profile_id);
        }
        self.refresh_profiles_snapshot()?;
        self.publish();
        self.snapshot
            .profiles
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or_else(|| {
                AppError::from_store(
                    &StoreError::ProfileNotFound {
                        profile_id: profile_id.to_string(),
                    },
                    &secret,
                )
            })
    }

    async fn set_subscription_interval_inner(
        &mut self,
        profile_id: &str,
        interval_hours: Option<u64>,
    ) -> Result<ProfileSummary, AppError> {
        let secret = self.settings.controller_secret.clone();
        if let Some(hours) = interval_hours
            && !(1..=8760).contains(&hours)
        {
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "interval_hours must be between 1 and 8760",
            ));
        }
        self.profile_store
            .set_user_interval(profile_id, interval_hours)
            .map_err(|e| AppError::from_store(&e, &secret))?;
        self.auto_refresh_backoff.remove(profile_id);
        self.refresh_profiles_snapshot()?;
        self.publish();
        self.snapshot
            .profiles
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or_else(|| {
                AppError::from_store(
                    &StoreError::ProfileNotFound {
                        profile_id: profile_id.to_string(),
                    },
                    &secret,
                )
            })
    }

    fn allocate_persisted_op_seq(&mut self) -> Result<u64, AppError> {
        let seq = self.next_op_seq;
        let next = seq.saturating_add(1);
        write_ui_state_fields(
            self.sysproxy_mgr.store().path(),
            &[("next_op_seq", json!(next))],
        )?;
        self.next_op_seq = next;
        Ok(seq)
    }

    fn rearm_auto_refresh_timer(&mut self) {
        let tick = self
            .options
            .auto_refresh_tick_interval
            .clamp(Duration::from_millis(50), Duration::from_secs(60));
        self.next_auto_refresh_at = Some(TokioInstant::now() + tick);
    }

    async fn run_auto_refresh_tick(&mut self) {
        let tick = self
            .options
            .auto_refresh_tick_interval
            .clamp(Duration::from_millis(30), Duration::from_secs(3600));
        self.next_auto_refresh_at = Some(TokioInstant::now() + tick);

        if self.snapshot.phase != ActorPhase::Ready
            || self.active_auto_refresh.is_some()
            || self.host_switch.is_some()
            || self.persisted_host_switch_present()
            || self.host_ownership_unconfirmed
        {
            return;
        }
        let global_enabled = self.settings.auto_update_subscriptions;
        self.snapshot.auto_update.enabled = global_enabled;
        if !global_enabled {
            self.publish();
            return;
        }

        let Ok(file) = self.profile_store.load_profiles() else {
            return;
        };
        self.auto_refresh_backoff
            .retain(|pid, _| file.profiles.iter().any(|p| &p.id == pid));
        let now_unix = now_unix_seconds();
        let now_instant = TokioInstant::now();
        let mut candidates: Vec<(i64, String)> = Vec::new();
        for entry in &file.profiles {
            if entry.kind != ProfileKind::Remote
                || !entry.auto_update
                || !entry.url.as_deref().is_some_and(|u| !u.trim().is_empty())
            {
                continue;
            }
            if self.snapshot.busy.refreshing_profiles.contains(&entry.id)
                || self.snapshot.auto_update.running_profile_id.as_deref()
                    == Some(entry.id.as_str())
            {
                continue;
            }
            if let Some(until) = self.auto_refresh_backoff.get(&entry.id).copied() {
                if until > now_instant {
                    continue;
                }
                candidates.push((i64::MAX / 8, entry.id.clone()));
                continue;
            }
            let hours = entry
                .interval_hours
                .unwrap_or(DEFAULT_AUTO_INTERVAL_HOURS)
                .clamp(1, 8760);
            let interval_secs = (hours.saturating_mul(3600)) as i64;
            let overdue = match entry.last_updated_at {
                Some(ts) if ts <= now_unix => {
                    now_unix.saturating_sub(ts).saturating_sub(interval_secs)
                }
                Some(_) => continue,
                None => i64::MAX / 4,
            };
            if overdue >= 0 {
                candidates.push((overdue, entry.id.clone()));
            }
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let Some((_, profile_id)) = candidates.into_iter().next() else {
            return;
        };

        let service = match self.profile_service() {
            Ok(service) => service,
            Err(err) => {
                self.snapshot.auto_update.failed_refreshes =
                    self.snapshot.auto_update.failed_refreshes.saturating_add(1);
                self.snapshot.auto_update.last_error = Some(err.message.clone());
                self.push_notification(
                    NotificationLevel::Error,
                    format!("订阅自动更新失败：{}", err.message),
                    Some(err.kind),
                    None,
                    None,
                    Some(profile_id.clone()),
                );
                self.publish();
                return;
            }
        };

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let secret = self.settings.controller_secret.clone();
        let task_pid = profile_id.clone();
        let (tx, result_rx) = oneshot::channel();
        let join = tokio::spawn(async move {
            let fetch = service.refresh_profile(&task_pid, Some(&task_cancel));
            tokio::pin!(fetch);
            let res = tokio::select! {
                biased;
                _ = task_cancel.cancelled() => return,
                r = &mut fetch => r.map_err(|e| AppError::from_subscription(&e, &[&secret])),
            };
            let _ = tx.send(res);
        });

        self.active_auto_refresh = Some(ActiveAutoRefresh {
            profile_id: profile_id.clone(),
            cancel,
            join,
            result_rx,
        });
        self.snapshot
            .busy
            .refreshing_profiles
            .insert(profile_id.clone());
        self.snapshot.auto_update.running_profile_id = Some(profile_id);
        self.publish();
    }

    fn auto_refresh_can_apply(&self) -> bool {
        self.snapshot.phase == ActorPhase::Ready
            && self.host_switch.is_none()
            && !self.persisted_host_switch_present()
            && !self.host_ownership_unconfirmed
    }

    fn cancel_active_auto_refresh(&mut self) {
        if let Some(active) = self.active_auto_refresh.take() {
            active.cancel.cancel();
            active.join.abort();
            self.snapshot
                .busy
                .refreshing_profiles
                .remove(&active.profile_id);
            if self.snapshot.auto_update.running_profile_id.as_deref()
                == Some(active.profile_id.as_str())
            {
                self.snapshot.auto_update.running_profile_id = None;
            }
        }
    }

    async fn complete_active_auto_refresh(
        &mut self,
        outcome: Option<Result<ProfileFetchOutcome, AppError>>,
    ) {
        let Some(active) = self.active_auto_refresh.take() else {
            return;
        };
        let profile_id = active.profile_id;
        let tick = self
            .options
            .auto_refresh_tick_interval
            .clamp(Duration::from_millis(30), Duration::from_secs(3600));
        self.snapshot.busy.refreshing_profiles.remove(&profile_id);
        if self.snapshot.auto_update.running_profile_id.as_deref() == Some(profile_id.as_str()) {
            self.snapshot.auto_update.running_profile_id = None;
        }
        self.rearm_auto_refresh_timer();

        if !self.auto_refresh_can_apply() {
            self.publish();
            return;
        }
        let Some(fetch_res) = outcome else {
            self.publish();
            return;
        };
        let fetch = match fetch_res {
            Ok(fetch) => fetch,
            Err(err) => {
                if err.kind != AppErrorKind::ShuttingDown {
                    self.record_auto_refresh_failure(&profile_id, tick, &err);
                }
                self.publish();
                return;
            }
        };

        let is_active = self
            .profile_store
            .load_profiles()
            .map(|f| f.active_profile_id.as_deref() == Some(profile_id.as_str()))
            .unwrap_or(false);

        let apply_res: Result<(), AppError> = if is_active {
            match self.allocate_persisted_op_seq() {
                Ok(op_seq) => {
                    self.apply_profile_revision_inner(&profile_id, &fetch.source_revision, op_seq)
                        .await
                }
                Err(err) => Err(err),
            }
        } else {
            Ok(())
        };
        match apply_res {
            Ok(()) => {
                self.snapshot.auto_update.completed_refreshes = self
                    .snapshot
                    .auto_update
                    .completed_refreshes
                    .saturating_add(1);
                self.snapshot.auto_update.last_error = None;
                self.auto_refresh_backoff.remove(&profile_id);
                self.refresh_profiles_snapshot().ok();
            }
            Err(err) => {
                self.record_auto_refresh_failure(&profile_id, tick, &err);
                self.refresh_profiles_snapshot().ok();
            }
        }
        self.publish();
    }

    fn record_auto_refresh_failure(&mut self, profile_id: &str, tick: Duration, err: &AppError) {
        let retry_after = tick.saturating_mul(5).max(Duration::from_millis(150));
        self.snapshot.auto_update.failed_refreshes =
            self.snapshot.auto_update.failed_refreshes.saturating_add(1);
        self.snapshot.auto_update.last_error = Some(err.message.clone());
        self.auto_refresh_backoff
            .insert(profile_id.to_string(), TokioInstant::now() + retry_after);
        self.push_notification(
            NotificationLevel::Error,
            format!("订阅自动更新失败：{}", err.message),
            Some(err.kind),
            None,
            None,
            Some(profile_id.to_string()),
        );
    }
}

struct ActiveAutoRefresh {
    profile_id: String,
    cancel: CancellationToken,
    join: JoinHandle<()>,
    result_rx: oneshot::Receiver<Result<ProfileFetchOutcome, AppError>>,
}

async fn next_auto_refresh_output(
    slot: &mut Option<ActiveAutoRefresh>,
) -> Option<Result<ProfileFetchOutcome, AppError>> {
    let active = slot.as_mut()?;
    (&mut active.result_rx).await.ok()
}

struct PreferredGroupOrderCache {
    active_id: String,
    rev: Option<String>,
    settings: CoreSettingsSnapshot,
    merge_stamp: Option<(u64, Option<std::time::SystemTime>)>,
    names: Vec<String>,
}

struct ActivePoll {
    id: u64,
    generation: String,
    cancel: CancellationToken,
    join: JoinHandle<()>,
    result_rx: oneshot::Receiver<(Option<String>, Result<ConnectionsSnapshot, AppError>)>,
}

struct PollFinished {
    id: u64,
    outcome: Option<(Option<String>, Result<ConnectionsSnapshot, AppError>)>,
}

async fn next_poll_output(slot: &mut Option<ActivePoll>) -> PollFinished {
    let Some(poll) = slot.as_mut() else {
        return PollFinished {
            id: 0,
            outcome: None,
        };
    };
    let id = poll.id;
    let outcome = (&mut poll.result_rx).await.ok();
    PollFinished { id, outcome }
}

fn build_connections_snapshot(
    response: core_api::ConnectionsResponse,
    core_generation: Option<String>,
    op_seq: u64,
    limit: usize,
) -> ConnectionsSnapshot {
    let total_count = response.connections.len();
    let truncated = total_count > limit;
    let entries: Vec<ConnectionEntry> = response
        .connections
        .iter()
        .take(limit)
        .map(ConnectionEntry::from_info)
        .collect();
    ConnectionsSnapshot {
        core_generation,
        op_seq,
        download_total: response.download_total,
        upload_total: response.upload_total,
        connections: entries,
        total_count,
        truncated,
        last_error: None,
    }
}

async fn sleep_until_opt(deadline: Option<TokioInstant>) {
    match deadline {
        Some(t) => sleep_until(t).await,
        None => pending::<()>().await,
    }
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn run_with_core_events<F, T>(
    events_rx: Option<async_channel::Receiver<CoreRuntimeEvent>>,
    fut: F,
) -> (T, Vec<CoreRuntimeEvent>)
where
    F: Future<Output = T>,
{
    let Some(rx) = events_rx else {
        return (fut.await, Vec::new());
    };
    let mut buffered: VecDeque<CoreRuntimeEvent> = VecDeque::new();
    tokio::pin!(fut);
    loop {
        tokio::select! {
            out = &mut fut => return (out, buffered.into_iter().collect()),
            ev = rx.recv() => {
                match ev {
                    Ok(event) => {
                        if buffered.len() >= MAX_BUFFERED_CORE_EVENTS {
                            buffered.pop_front();
                        }
                        buffered.push_back(event);
                    }
                    Err(_) => return (fut.await, buffered.into_iter().collect()),
                }
            }
        }
    }
}

async fn next_core_event(
    rx: &Option<async_channel::Receiver<CoreRuntimeEvent>>,
) -> Option<CoreRuntimeEvent> {
    match rx {
        Some(receiver) => receiver.recv().await.ok(),
        None => {
            pending::<()>().await;
            None
        }
    }
}

fn is_expected_node_probe_failure(err: &SupervisorError) -> bool {
    match err {
        SupervisorError::Api(api) => matches!(
            &api.kind,
            ApiErrorKind::Timeout
                | ApiErrorKind::HttpStatus { status: 408, .. }
                | ApiErrorKind::HttpStatus { status: 504, .. }
        ),
        _ => false,
    }
}

struct CoalescedCompletion {
    operation_id: String,
    op_seq: u64,
    superseded_by_operation_id: String,
    reply: oneshot::Sender<CommandCompletion>,
}

fn drain_bounded(
    cmd_rx: &async_channel::Receiver<Envelope>,
    pending: &mut VecDeque<Envelope>,
    max_backlog: usize,
) {
    while pending.len() < max_backlog {
        match cmd_rx.try_recv() {
            Ok(env) => pending.push_back(env),
            Err(_) => break,
        }
    }
}

fn send_followers(followers: Vec<FollowerReply>, result: &Result<CommandOutcome, AppError>) {
    for follower in followers {
        let _ = follower.reply.send(CommandCompletion {
            operation_id: follower.operation_id,
            op_seq: follower.op_seq,
            result: result.clone(),
        });
    }
}

fn send_envelope_completion(env: Envelope, op_seq: u64, result: Result<CommandOutcome, AppError>) {
    send_followers(env.followers, &result);
    let _ = env.reply.send(CommandCompletion {
        operation_id: env.operation_id,
        op_seq,
        result,
    });
}

fn coalesce_pending(pending: &mut VecDeque<Envelope>) -> Vec<CoalescedCompletion> {
    let items: Vec<Envelope> = pending.drain(..).collect();
    let mut out: VecDeque<Envelope> = VecDeque::with_capacity(items.len());
    let mut superseded: Vec<CoalescedCompletion> = Vec::new();

    let mut iter = items.into_iter().peekable();
    while let Some(first) = iter.next() {
        if first.command.coalesce_key().is_none() {
            out.push_back(first);
            continue;
        }
        let mut run: Vec<Envelope> = vec![first];
        while matches!(iter.peek(), Some(next) if next.command.coalesce_key().is_some()) {
            if let Some(next) = iter.next() {
                run.push(next);
            }
        }
        let len = run.len();
        let mut winner_by_key: HashMap<String, usize> = HashMap::new();
        for (offset, env) in run.iter().enumerate() {
            if let Some(key) = env.command.coalesce_key() {
                let replace = match winner_by_key.get(&key) {
                    None => true,
                    Some(&prev) => {
                        if matches!(env.command, AppCommand::SelectNode { .. }) {
                            env.selection_seq.unwrap_or(0) >= run[prev].selection_seq.unwrap_or(0)
                        } else {
                            true
                        }
                    }
                };
                if replace {
                    winner_by_key.insert(key, offset);
                }
            }
        }
        let winner_offsets: Vec<usize> = (0..len)
            .map(|offset| {
                let key = run[offset].command.coalesce_key().unwrap_or_default();
                winner_by_key.get(&key).copied().unwrap_or(offset)
            })
            .collect();

        let winner_op_ids: Vec<String> = winner_offsets
            .iter()
            .map(|winner_offset| run[*winner_offset].operation_id.clone())
            .collect();
        let mut slots: Vec<Option<Envelope>> = run.into_iter().map(Some).collect();
        let mut forwarded_followers: HashMap<usize, Vec<FollowerReply>> = HashMap::new();

        for offset in 0..len {
            let winner_offset = winner_offsets[offset];
            if winner_offset != offset {
                let Some(env) = slots[offset].take() else {
                    continue;
                };
                let Envelope {
                    operation_id,
                    reply,
                    op_seq,
                    follow_winner,
                    followers,
                    ..
                } = env;
                let seq = op_seq.unwrap_or(0);
                let target = forwarded_followers.entry(winner_offset).or_default();
                target.extend(followers);
                if follow_winner {
                    target.push(FollowerReply {
                        operation_id,
                        op_seq: seq,
                        reply,
                    });
                } else {
                    superseded.push(CoalescedCompletion {
                        operation_id,
                        op_seq: seq,
                        superseded_by_operation_id: winner_op_ids[offset].clone(),
                        reply,
                    });
                }
            }
        }

        for (offset, slot) in slots.iter_mut().enumerate().take(len) {
            if let Some(mut env) = slot.take() {
                if let Some(mut extra) = forwarded_followers.remove(&offset) {
                    env.followers.append(&mut extra);
                }
                out.push_back(env);
            }
        }
    }
    *pending = out;
    superseded
}

fn apply_non_core_patch(settings: &mut AppSettings, patch: &SettingsPatch) {
    if let Some(url) = &patch.test_url {
        settings.test_url = url.clone();
    }
    if let Some(timeout) = patch.test_timeout_ms {
        settings.test_timeout_ms = timeout;
    }
    if let Some(bypass) = &patch.system_proxy_bypass {
        settings.system_proxy_bypass = bypass.clone();
    }
    if let Some(flag) = patch.disable_system_proxy_on_core_failure {
        settings.disable_system_proxy_on_core_failure = flag;
    }
    if let Some(flag) = patch.auto_update_subscriptions {
        settings.auto_update_subscriptions = flag;
    }
    if let Some(flag) = patch.close_to_tray {
        settings.close_to_tray = flag;
    }
    settings.sync_extra_from_typed();
}

pub(crate) fn build_proxies_snapshot(
    response: ProxiesResponse,
    core_generation: String,
    preferred_groups: &[String],
    group_selection_seq: &HashMap<String, u64>,
    tested_nodes: &BTreeSet<String>,
    timeout_ms: u32,
) -> ProxiesSnapshot {
    let mut group_names: BTreeSet<String> = BTreeSet::new();
    for (name, info) in &response.proxies {
        if is_group_entry(name, info, preferred_groups) {
            group_names.insert(name.clone());
        }
    }

    let mut ordered_names = Vec::with_capacity(group_names.len());
    let mut seen = BTreeSet::new();
    for preferred in preferred_groups {
        if group_names.contains(preferred) && seen.insert(preferred.clone()) {
            ordered_names.push(preferred.clone());
        }
    }
    for name in &group_names {
        if seen.insert(name.clone()) {
            ordered_names.push(name.clone());
        }
    }

    let mut delays = BTreeMap::new();
    for (name, info) in &response.proxies {
        if !group_names.contains(name) {
            let tested = info.history.last().is_some() || tested_nodes.contains(name);
            delays.insert(
                name.clone(),
                if tested {
                    info.effective_delay_ms(timeout_ms)
                } else {
                    None
                },
            );
        }
    }

    let mut groups = Vec::with_capacity(ordered_names.len());
    for name in ordered_names {
        let Some(info) = response.proxies.get(&name) else {
            continue;
        };
        let mut nodes = Vec::with_capacity(info.all.len());
        for node_name in &info.all {
            let node = make_node_snapshot(node_name, &response.proxies, timeout_ms, tested_nodes);
            delays.insert(node_name.clone(), node.delay_ms);
            nodes.push(node);
        }
        groups.push(ProxyGroupSnapshot {
            name: name.clone(),
            group_type: info.proxy_type.clone(),
            selected: info.now.clone(),
            selection_seq: group_selection_seq.get(&name).copied().unwrap_or(0),
            nodes,
        });
    }

    ProxiesSnapshot {
        core_generation: Some(core_generation),
        groups,
        delays,
    }
}

fn is_group_entry(name: &str, info: &core_api::ProxyInfo, preferred: &[String]) -> bool {
    !info.all.is_empty()
        || preferred.iter().any(|p| p == name)
        || matches!(
            info.proxy_type.as_str(),
            "Selector" | "URLTest" | "Fallback" | "LoadBalance" | "Relay" | "Smart"
        )
}

fn make_node_snapshot(
    name: &str,
    all: &BTreeMap<String, core_api::ProxyInfo>,
    timeout_ms: u32,
    tested_nodes: &BTreeSet<String>,
) -> ProxyNodeSnapshot {
    match all.get(name) {
        Some(info) => {
            let tested = info.history.last().is_some() || tested_nodes.contains(name);
            ProxyNodeSnapshot {
                name: name.to_string(),
                proxy_type: info.proxy_type.clone(),
                delay_ms: if tested {
                    info.effective_delay_ms(timeout_ms)
                } else {
                    None
                },
                tested,
            }
        }
        None => ProxyNodeSnapshot {
            name: name.to_string(),
            proxy_type: String::new(),
            delay_ms: None,
            tested: false,
        },
    }
}

fn read_ui_state_map(path: &Path) -> Result<Map<String, Value>, AppError> {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Map<String, Value>>(&bytes) {
            Ok(map) => Ok(map),
            Err(_) => {
                let bak_path = backup_path(path);
                if let Ok(bak_bytes) = std::fs::read(&bak_path)
                    && let Ok(map) = serde_json::from_slice::<Map<String, Value>>(&bak_bytes)
                {
                    return Ok(map);
                }
                Err(AppError::new(
                    AppErrorKind::StorageFailed,
                    "ui-state.json is corrupt and has no valid backup; files were preserved",
                ))
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let bak_path = backup_path(path);
            if let Ok(bak_bytes) = std::fs::read(&bak_path)
                && let Ok(map) = serde_json::from_slice::<Map<String, Value>>(&bak_bytes)
            {
                return Ok(map);
            }
            Ok(Map::new())
        }
        Err(err) => Err(AppError::new(
            AppErrorKind::StorageFailed,
            format!("failed to read ui-state.json: {err}"),
        )),
    }
}

fn write_ui_state_fields(path: &Path, updates: &[(&str, Value)]) -> Result<(), AppError> {
    let main_bytes = match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(AppError::new(
                AppErrorKind::StorageFailed,
                format!("failed to read ui-state.json: {err}"),
            ));
        }
    };
    let main_valid = main_bytes
        .as_deref()
        .filter(|b| serde_json::from_slice::<Map<String, Value>>(b).is_ok());
    if main_bytes.is_some() && main_valid.is_none() {
        let bak_ok = std::fs::read(backup_path(path))
            .ok()
            .is_some_and(|b| serde_json::from_slice::<Map<String, Value>>(&b).is_ok());
        if !bak_ok {
            return Err(AppError::new(
                AppErrorKind::StorageFailed,
                "ui-state.json is corrupt and has no valid backup; files were preserved",
            ));
        }
    }
    let mut map = read_ui_state_map(path)?;
    map.entry("version").or_insert_with(|| Value::from(1u64));
    for (key, value) in updates {
        map.insert((*key).to_string(), value.clone());
    }
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(map))
        .map_err(|e| AppError::new(AppErrorKind::StorageFailed, e.to_string()))?;
    bytes.push(b'\n');
    let mut last_err = None;
    for attempt in 0..4 {
        match atomic_write_bytes_with_backup(path, &bytes, main_valid) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 3 {
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
        }
    }
    Err(AppError::new(
        AppErrorKind::StorageFailed,
        format!(
            "failed to update ui-state.json: {}",
            last_err.map(|e| e.to_string()).unwrap_or_default()
        ),
    ))
}

fn default_app_paths() -> AppPaths {
    if let Ok(paths) = AppPaths::from_env() {
        return paths;
    }
    AppPaths::new(gpui_proxy_platform::default_app_data_dir())
}

fn make_absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    }
}

fn resolve_core_path(explicit: Option<&Path>, settings: &AppSettings, paths: &AppPaths) -> PathBuf {
    resolve_core_selection(explicit, settings, paths).0
}

fn resolve_core_selection(
    explicit: Option<&Path>,
    settings: &AppSettings,
    paths: &AppPaths,
) -> (PathBuf, &'static str) {
    if let Some(custom) = settings
        .custom_core_path
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        return (make_absolute(custom), "自定义内核路径");
    }
    if let Some(explicit) = explicit {
        return (make_absolute(explicit), "环境变量指定内核");
    }
    let core_name = gpui_proxy_platform::CORE_BINARY_NAME;
    let mut candidates = vec![(
        paths.core_data_dir().join(core_name),
        "用户 Core 目录（安装器同步）",
    )];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push((
            dir.join("resources").join("core").join(core_name),
            "安装程序资源目录",
        ));
        candidates.push((dir.join(core_name), "可执行文件同级目录"));
    }
    #[cfg(debug_assertions)]
    if let Some(workspace_root) = PathBuf::from(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2) {
        candidates.push((
            workspace_root
                .join("resources")
                .join("core")
                .join(core_name),
            "仓库内置资源",
        ));
    }
    candidates.push((
        make_absolute(&Path::new("resources").join("core").join(core_name)),
        "工作目录 resources/core",
    ));
    candidates
        .iter()
        .find(|(p, _)| p.exists())
        .cloned()
        .unwrap_or_else(|| candidates[0].clone())
}

fn latest_revision_on_disk(paths: &AppPaths, profile_id: &str) -> Option<String> {
    let dir = paths.revisions_dir(profile_id).ok()?;
    let entries = std::fs::read_dir(dir).ok()?;
    let mut best: Option<(std::time::SystemTime, String)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let Some(stem) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        if core_manager::paths::validate_id(&stem, "source revision").is_err() {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        if best
            .as_ref()
            .is_none_or(|(t, existing)| (modified, &stem) > (*t, existing))
        {
            best = Some((modified, stem));
        }
    }
    best.map(|(_, stem)| stem)
}

#[cfg(test)]
pub(crate) type CoalesceQueueTestResult = (
    Vec<(String, Option<u64>)>,
    Vec<oneshot::Receiver<CommandCompletion>>,
);

#[cfg(test)]
pub(crate) fn coalesce_select_queue_for_test(
    items: Vec<(String, Option<u64>, bool)>,
) -> CoalesceQueueTestResult {
    let mut pending: VecDeque<Envelope> = VecDeque::new();
    let mut receivers = Vec::with_capacity(items.len());
    for (idx, (node, seq, follow_winner)) in items.into_iter().enumerate() {
        let (tx, rx) = oneshot::channel();
        pending.push_back(Envelope {
            command: AppCommand::SelectNode {
                group: "Proxy".to_string(),
                node,
            },
            operation_id: format!("op-{idx}"),
            selection_seq: seq,
            reply: tx,
            op_seq: Some(idx as u64 + 1),
            follow_winner,
            followers: Vec::new(),
        });
        receivers.push(rx);
    }

    for item in coalesce_pending(&mut pending) {
        let _ = item.reply.send(CommandCompletion {
            operation_id: item.operation_id,
            op_seq: item.op_seq,
            result: Ok(CommandOutcome::Coalesced {
                superseded_by_operation_id: item.superseded_by_operation_id,
            }),
        });
    }

    let mut retained = Vec::new();
    for env in &pending {
        let AppCommand::SelectNode { node, .. } = &env.command else {
            continue;
        };
        retained.push((node.clone(), env.selection_seq));
    }

    for env in pending {
        let op_seq = env.op_seq.unwrap_or(0);
        let AppCommand::SelectNode { node, .. } = &env.command else {
            continue;
        };
        let node = node.clone();
        let selection_seq = env.selection_seq.unwrap_or(0);
        send_envelope_completion(
            env,
            op_seq,
            Ok(CommandOutcome::NodeSelected(SelectionResult {
                group: "Proxy".to_string(),
                node,
                selection_seq,
                core_generation: "test-gen".to_string(),
            })),
        );
    }
    (retained, receivers)
}

#[cfg(test)]
mod wp08a_boundary_tests {
    use super::*;
    use core_manager::settings::SettingsStore;
    use gpui_proxy_platform::autolaunch::format_autolaunch_command;
    use gpui_proxy_platform::privilege::{
        PrivilegedServiceManager, ServiceError, ServiceStartType, ServiceStatusInfo, StartOutcome,
        StopOutcome,
    };
    use gpui_proxy_platform::sysproxy::{ProxyKey, RegistryValue};

    struct NoopProxy;

    impl ProxyBackend for NoopProxy {
        fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
            Ok(ProxySnapshot::default())
        }

        fn write_value(&mut self, _: ProxyKey, _: &Option<RegistryValue>) -> anyhow::Result<()> {
            Ok(())
        }

        fn refresh(&mut self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct MemAutoLaunch {
        entry: Arc<std::sync::Mutex<Option<RunValueEntry>>>,
    }

    impl AutoLaunchBackend for MemAutoLaunch {
        fn read_entry(&mut self, _: &str) -> anyhow::Result<Option<RunValueEntry>> {
            Ok(self.entry.lock().unwrap().clone())
        }

        fn write_sz_entry(&mut self, _: &str, data: &str) -> anyhow::Result<()> {
            *self.entry.lock().unwrap() = Some(RunValueEntry {
                reg_type: 1,
                data: data.to_string(),
            });
            Ok(())
        }

        fn delete_entry(&mut self, _: &str) -> anyhow::Result<()> {
            *self.entry.lock().unwrap() = None;
            Ok(())
        }
    }

    struct MockServiceManager {
        queries: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl PrivilegedServiceManager for MockServiceManager {
        fn query_status(&self, _: &str) -> Result<Option<ServiceStatusInfo>, ServiceError> {
            self.queries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        }

        fn query_config(
            &self,
            _: &str,
        ) -> Result<Option<gpui_proxy_platform::privilege::ServiceConfigInfo>, ServiceError>
        {
            Ok(None)
        }

        fn start_service(&self, _: &str) -> Result<StartOutcome, ServiceError> {
            Ok(StartOutcome::Started)
        }

        fn stop_service(&self, _: &str) -> Result<StopOutcome, ServiceError> {
            Ok(StopOutcome::AlreadyStopped)
        }

        fn change_service_start_type(
            &self,
            _: &str,
            _: ServiceStartType,
        ) -> Result<(), ServiceError> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn actor_handle_exposes_auto_launch_refresh_and_core_resource_inspection() {
        let temp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(temp.path().join("home"));
        let mut settings = AppSettings::default();
        let custom_core = temp.path().join("custom-core-bin.exe");
        std::fs::write(&custom_core, b"MZ-custom-core").unwrap();
        settings.custom_core_path = Some(custom_core.clone());
        settings.system_proxy_bypass = "custom-bypass".to_string();
        SettingsStore::from_paths(paths.clone())
            .save(&settings)
            .unwrap();

        let exe_path = temp.path().join("gpui-proxy-test.exe");
        let expected_cmd = format_autolaunch_command(&exe_path).unwrap();
        let auto = MemAutoLaunch {
            entry: Arc::new(std::sync::Mutex::new(Some(RunValueEntry {
                reg_type: 1,
                data: expected_cmd.clone(),
            }))),
        };
        let queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let opts = AppActorOptions {
            paths: Some(paths.clone()),
            service_installed_override: Some(false),
            service_manager: Some(Arc::new(MockServiceManager {
                queries: queries.clone(),
            })),
            auto_launch_backend: Some(Box::new(PlainAutoLaunchRestore(Box::new(auto.clone())))),
            sysproxy_backend: Some(Box::new(NoopProxy)),
            ..AppActorOptions::default()
        };
        let handle = AppActor::spawn_with_tokio_handle(
            tokio::runtime::Handle::current(),
            opts.with_platform_exe_path(exe_path),
        )
        .expect("spawn isolated actor");

        let auto_snap = handle.refresh_auto_launch_status().await.unwrap();
        assert!(auto_snap.entry_present && auto_snap.matches_current_exe);
        assert_eq!(auto_snap.expected_command, expected_cmd);
        assert_eq!(handle.snapshot().auto_launch, auto_snap);

        let resources = handle.inspect_core_resources().await.unwrap();
        assert_eq!(resources.resolved_core, custom_core);
        assert!(resources.core_exists);
        assert_eq!(resources.core_bytes, b"MZ-custom-core".len() as u64);
        assert_eq!(resources.source_label, "自定义内核路径");
        assert_eq!(resources.geodata.len(), 3);
        assert!(resources.geodata.iter().all(|g| !g.present));

        assert_eq!(queries.load(std::sync::atomic::Ordering::SeqCst), 0);
        let _ = handle.force_shutdown().await;
    }
}
