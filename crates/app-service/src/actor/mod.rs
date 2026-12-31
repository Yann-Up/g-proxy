use self::ui_state::UiStateStore;
use crate::RuntimeHandle;
use crate::backend::{
    AutoLaunchRestoreBackend, CandidateCommitState, CoreBackend, DynProxyBackend,
    PlainAutoLaunchRestore, ServiceClient, ServiceCoreBackend, SharedAutoLaunchBackend,
    SharedDeepLinkBackend, SupervisorCoreBackend, core_status_from_service,
    service_client_from_transport, status_core_generation,
};
use crate::command::{AppCommand, ProxyMode, SettingsPatch};
use crate::error::{AppError, AppErrorKind};
use crate::event::{
    AppEvent, AppNotification, CommandCompletion, CommandOutcome, ConnectionCloseResult,
    CoreRecoveryStatus, GroupDelayResult, NodeDelayResult, NodesDelayResult, NotificationLevel,
    RecoveryReport, SelectionResult, ShutdownReport, SkippedNodeSummary, Submission,
    SubscriptionResult, SysproxyRecoveryStatus,
};
use crate::host_switch::{
    HostKind, HostSwitchPhase, HostSwitchRecord, generate_forward_semantic_candidate,
    set_tun_enabled_setting, to_service_core_snapshot, tun_enabled_setting, tun_stack_setting,
    validate_tun_stack,
};
use crate::redact::{redact_text, url_display, url_host_hint};
use crate::snapshot::{
    ActorPhase, AppSnapshot, AutoLaunchSnapshot, BusyOperation, BusySnapshot, ConnectionEntry,
    ConnectionsSnapshot, CoreLifecycleState, CoreStatusSnapshot, DEFAULT_AUTO_INTERVAL_HOURS,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_PROVIDERS, DEFAULT_MAX_RULES, DeepLinkImportPrompt,
    DeepLinkRegistrationStatus, DelayProbeSnapshot, LogSnapshot, MemorySnapshot, NodeDelayMeta,
    ProfileSummary, ProfilesSnapshot, ProviderActionItemResult, ProviderActionReport,
    ProviderActionStatus, ProviderKind, ProviderOperation, ProviderUsageSnapshot,
    ProvidersSnapshot, ProxiesSnapshot, ProxyGroupSnapshot, ProxyNodeSnapshot, ProxyProviderEntry,
    RecoverableErrorSnapshot, RuleEntry, RuleProviderEntry, RulesSnapshot, ServiceConnectionState,
    ServiceInstallRequirement, ServiceSnapshot, SettingsSnapshot, StreamKind, StreamStateSummary,
    SystemProxyOwnership, SystemProxySnapshot, TrafficSnapshot, VisibilitySnapshot,
};
use crate::streams::{StreamNotice, StreamsRuntime};
use core_api::{
    ApiError, ApiErrorKind, CancellationToken, LogLevel, ProxiesResponse, ServiceTransport,
    ServiceTransportOptions, StreamOptions,
};
use core_manager::merge::extract_group_names;
use core_manager::settings::CoreSettingsSnapshot as LocalCoreSettingsSnapshot;
use core_manager::settings::{AppSettings, CoreSettingsSnapshot, SettingsStore};
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreRuntimeEventKind, CoreState, CoreStatus,
    SupervisorOptions,
};
use core_manager::transaction::{CommittedMetadataHost, RuntimeStore};
use core_manager::{AppPaths, StoreError, SupervisorError};
use gpui_proxy_platform::autolaunch::{
    AutoLaunchBackend, AutoLaunchManager, DEFAULT_AUTOLAUNCH_VALUE_NAME, RunValueEntry,
    SILENT_START_ARG,
};
use gpui_proxy_platform::deeplink::{
    CLASH_SCHEME, DeepLinkBackend, DeepLinkRegistrar, parse_clash_deep_link,
    validate_subscription_url,
};
use gpui_proxy_platform::privilege::PrivilegedServiceManager;
use gpui_proxy_platform::privilege::ServiceState as ScmServiceState;
use gpui_proxy_platform::sysproxy::{
    ApplyOutcome, ProxyBackend, ProxySnapshot, RecoveryOutcome, RestoreOutcome, SysproxyManager,
    SysproxyOwnership,
};
use serde_json::{Value, json};
use service_ipc::{OperationState, ServiceCoreState, ServiceStatus, StartCoreCommand};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::future::{Future, pending};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subscription::download::{DownloadOptions, DownloadedSubscription, SubscriptionDownloader};
use subscription::profile::{ProfileEditPatch, ProfileKind, ProfileRefreshToken, ProfileStore};
use subscription::service::{ProfileFetchOutcome, ProfileService, RemoteFetchRequest};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant as TokioInstant, sleep_until};
use uuid::Uuid;

mod agent_status;
mod app_update;
mod backup;
mod connections;
mod core_ops;
mod delay;
mod fakeip;
mod geo_update;
mod handle;
mod host;
mod hotkeys;
mod lifecycle;
mod merge;
mod options;
mod platform_ops;
mod profiles;
mod providers;
mod proxies;
mod queue;
mod scheduler;
mod settings;
pub(crate) mod settings_reconcile;
mod sysproxy;
#[cfg(test)]
pub use self::host::ForwardContext;
#[cfg(test)]
pub use self::options::CoreFactory;

pub(crate) mod ui_state;

pub use self::agent_status::{
    AGENT_STATUS_SCHEMA_VERSION, AgentStatusSnapshot, DEFAULT_AGENT_NO_PROXY,
};
pub(crate) use self::app_update::AppUpdateActorState;
pub use self::app_update::{
    AppUpdateLaunchOutcome, DEFAULT_APP_UPDATE_COOLDOWN, DEFAULT_APP_UPDATE_INITIAL_DELAY,
};
pub use self::connections::{
    ActivePoll, PollFinished, build_connections_snapshot, build_proxies_snapshot, coalesce_pending,
    next_poll_output,
};
pub use self::core_ops::{
    CoreResourceStatus, GeoResourceState, resolve_core_path, resolve_core_selection,
    run_blocking_io,
};
pub use self::delay::{DEFAULT_DELAY_CONCURRENCY, MAX_DELAY_CONCURRENCY};
pub(crate) use self::delay::{
    DELAY_BG_SLOT, DelayBatchUpdate, NodesDelayFinalPayload, is_builtin_non_probe_node,
    sanitize_delay_test_url,
};
#[cfg(test)]
pub(crate) use self::geo_update::GeoAdmissionTestFault;
pub(crate) use self::geo_update::GeoUpdateActorState;
pub use self::geo_update::{
    GeoUpdateEvent, GeoUpdateProgress, GeoUpdateReport, GeoUpdateStage, GeoUpdateTicket,
};
pub use self::handle::{ActorQuery, AppActorHandle, HandleInner};
pub use self::host::{
    ActiveServicePoll, ServicePollFinished, forward_semantic_candidate_blocking,
    from_service_core_snapshot, is_service_tun_running, next_service_poll_output,
};
#[cfg(test)]
pub use self::lifecycle::coalesce_select_queue_for_test;
pub use self::lifecycle::{
    AppActor, default_app_paths, default_app_root_dir, default_core_data_dir,
    default_sandbox_data_root,
};
pub use self::options::{AppActorOptions, LocalBackendBuildSpec, build_local_backend_from_config};
pub use self::platform_ops::inspect_core_resources_sync;
pub use self::profiles::{
    CandidateSources, CandidateTarget, apply_non_core_patch, latest_revision_on_disk,
    resolve_profile_revision_sync,
};
pub(crate) use self::providers::{
    PROVIDER_BG_SLOT, apply_provider_busy, is_provider_command, provider_duplicate_key,
};
pub use self::proxies::{
    PreferredGroupOrderCache, compute_preferred_groups, is_expected_node_probe_failure,
    is_group_entry, make_node_snapshot,
};
#[cfg(test)]
pub use self::queue::CoalesceQueueTestResult;
pub use self::queue::{
    ActiveBackgroundCommand, BgOutcome, BgTaskDone, CoalescedCompletion, Envelope, FollowerReply,
    PreparedBg, ProviderBgPayload, bg_slot_index, drain_bounded, next_core_event,
    prioritize_force_shutdown, resolve_candidate_sources, run_with_core_events,
    send_envelope_completion, sleep_until_opt,
};
pub use self::scheduler::{ActiveAutoRefresh, next_auto_refresh_output};
pub use self::settings::now_unix_seconds;
pub use self::sysproxy::SysproxyOps;

pub const DEFAULT_COMMAND_CAPACITY: usize = 64;

pub const DEFAULT_EVENT_CAPACITY: usize = 256;

pub const INIT_TIMEOUT_SECS: u64 = 30;

pub const MAX_BUFFERED_CORE_EVENTS: usize = 256;

pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);

pub const DEFAULT_AUTO_REFRESH_TICK: Duration = Duration::from_secs(30);

pub const DEFAULT_AUTO_REFRESH_INITIAL_DELAY: Duration = Duration::from_secs(10);

pub const DEFAULT_LOG_FLUSH_INTERVAL: Duration = Duration::from_millis(150);

pub const MAX_BG_SLOTS: usize = 4;

pub const SERVICE_DISCONNECT_ERROR_KINDS: [AppErrorKind; 4] = [
    AppErrorKind::ServiceUnavailable,
    AppErrorKind::ServiceReconnectFailed,
    AppErrorKind::HostSwitchFailed,
    AppErrorKind::HostSwitchInProgress,
];

pub(crate) struct StorageContext {
    pub(crate) paths: AppPaths,
    pub(crate) settings_store: SettingsStore,
    pub(crate) profile_store: ProfileStore,
    pub(crate) runtime_store: RuntimeStore,
    pub(crate) ui_state: UiStateStore,
    pub(crate) settings: AppSettings,
    pub(crate) settings_revision: u64,
    pub(crate) next_op_seq: u64,
    pub(crate) unclean_exit_detected: bool,
    pub(crate) last_command_settings: Option<SettingsSnapshot>,
}

pub(crate) struct HostRuntime {
    pub(crate) core: Option<Arc<dyn CoreBackend>>,
    pub(crate) core_events_rx: Option<async_channel::Receiver<CoreRuntimeEvent>>,
    pub(crate) core_init_error: Option<AppError>,
    pub(crate) active_host: HostKind,
    pub(crate) service_client: Option<Arc<dyn ServiceClient>>,
    pub(crate) service_client_initialized: bool,
    pub(crate) injected_service_client: bool,
    pub(crate) service_installed: bool,
    pub(crate) service_status_cache: Option<ServiceStatus>,
    pub(crate) service_core_backend: Option<Arc<ServiceCoreBackend>>,
    pub(crate) local_core: Option<Arc<dyn CoreBackend>>,
    pub(crate) host_switch: Option<HostSwitchRecord>,
    pub(crate) cleared_host_switch_operation_id: Option<String>,
    pub(crate) recoverable_error: Option<RecoverableErrorSnapshot>,
    pub(crate) last_failed_switch_target: Option<HostKind>,
    pub(crate) host_ownership_unconfirmed: bool,
    pub(crate) host_switch_sysproxy_reconciled: bool,
    pub(crate) adoption_failure_recorded: bool,
    pub(crate) next_service_poll_at: Option<TokioInstant>,
    pub(crate) active_service_poll: Option<ActiveServicePoll>,
    pub(crate) next_service_poll_seq: u64,
    pub(crate) service_poll_epoch: u64,
    pub(crate) shutdown_saved_streams: Option<([bool; 3], Option<LogLevel>)>,
}

pub(crate) struct ProxySelectionState {
    pub(crate) group_selection_seq: HashMap<String, u64>,
    pub(crate) group_last_applied_seq: HashMap<String, u64>,
    pub(crate) tested_nodes: BTreeSet<String>,
    pub(crate) preferred_group_order_cache: Option<PreferredGroupOrderCache>,
}

pub(crate) struct PollingAndScheduler {
    pub(crate) next_poll_at: Option<TokioInstant>,
    pub(crate) active_poll: Option<ActivePoll>,
    pub(crate) poll_session: u64,
    pub(crate) next_auto_refresh_at: Option<TokioInstant>,
    pub(crate) auto_refresh_backoff: HashMap<String, TokioInstant>,
    pub(crate) active_auto_refresh: Option<ActiveAutoRefresh>,
    pub(crate) next_bg_task_id: u64,
    pub(crate) bg_slots: [Option<ActiveBackgroundCommand>; MAX_BG_SLOTS],
    pub(crate) bg_pending: VecDeque<Envelope>,
    pub(crate) bg_done_tx: async_channel::Sender<BgTaskDone>,
    pub(crate) bg_done_rx: async_channel::Receiver<BgTaskDone>,
    pub(crate) delay_progress_tx: async_channel::Sender<DelayBatchUpdate>,
    pub(crate) delay_progress_rx: async_channel::Receiver<DelayBatchUpdate>,
    pub(crate) force_preempt: Arc<AtomicBool>,
    pub(crate) force_notify: Arc<tokio::sync::Notify>,
}

pub(crate) struct PlatformRuntime {
    pub(crate) sysproxy_ops: Arc<std::sync::Mutex<SysproxyOps>>,
    pub(crate) auto_launch_backend: Arc<Mutex<Box<dyn AutoLaunchRestoreBackend + Send>>>,
    pub(crate) deep_link_backend: Arc<Mutex<Box<dyn DeepLinkBackend + Send>>>,
    pub(crate) service_manager: Arc<dyn PrivilegedServiceManager>,
    pub(crate) config_shell_backend: Arc<dyn crate::merge::ConfigShellBackend>,
    pub(crate) platform_exe_path: PathBuf,
    pub(crate) pending_deep_link: Option<(DeepLinkImportPrompt, String)>,
}

pub(crate) struct ActorState {
    pub(crate) options: AppActorOptions,
    pub(crate) storage: StorageContext,
    pub(crate) host: HostRuntime,
    pub(crate) selection: ProxySelectionState,
    pub(crate) polling: PollingAndScheduler,
    pub(crate) provider_contexts: HashMap<String, providers::ProviderTaskContext>,
    pub(crate) platform: PlatformRuntime,
    pub(crate) snapshot: AppSnapshot,
    pub(crate) uwp_loopback: crate::uwp::UwpLoopbackActorRuntime,
    pub(crate) snapshot_tx: watch::Sender<AppSnapshot>,
    pub(crate) event_tx: async_channel::Sender<AppEvent>,
    pub(crate) notification_seq: u64,
    pub(crate) streams_rt: StreamsRuntime,
    pub(crate) stream_notices_rx: async_channel::Receiver<StreamNotice>,
    pub(crate) geo_update: GeoUpdateActorState,
    pub(crate) app_update: AppUpdateActorState,
    pub(crate) hotkeys: hotkeys::HotkeyActorState,
    pub(crate) agent_status: agent_status::AgentStatusWriter,
}

pub fn initial_placeholder_snapshot() -> AppSnapshot {
    AppSnapshot::default()
}

impl ActorState {
    pub(crate) async fn init(
        mut options: AppActorOptions,
        event_tx: async_channel::Sender<AppEvent>,
        snapshot_tx: watch::Sender<AppSnapshot>,
        streams_rt: StreamsRuntime,
        stream_notices_rx: async_channel::Receiver<StreamNotice>,
    ) -> Result<Self, AppError> {
        #[cfg(test)]
        if options.service_installed_override.is_none()
            && options.service_client.is_none()
            && options.service_transport_options.is_none()
        {
            options.service_installed_override = Some(false);
        }
        let paths = options.paths.clone().unwrap_or_else(default_app_paths);
        let settings_store = SettingsStore::from_paths(paths.clone());
        let profile_store = ProfileStore::new(paths.root().to_path_buf());
        let store_for_load = settings_store.clone();
        let profile_store_for_load = profile_store.clone();
        let (settings, profiles_file) = tokio::task::spawn_blocking(move || {
            let settings = store_for_load
                .load()
                .map_err(|e| AppError::from_store(&e, ""))?;
            let profiles_file = profile_store_for_load
                .load_profiles()
                .map_err(|e| AppError::from_store(&e, &settings.controller_secret))?;
            Ok::<_, AppError>((settings, profiles_file))
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::StorageFailed,
                format!("startup store load task failed: {err}"),
            )
        })??;
        let runtime_store = RuntimeStore::from_paths(paths.clone());

        let sysproxy_mgr = SysproxyManager::under_home(paths.root());
        let sysproxy_backend = DynProxyBackend(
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
        let mut ui_state = UiStateStore::load(ui_state_path).await?;
        let initial_host_switch = ui_state.host_switch()?;
        let injected_service_client = options.service_client.is_some();
        let service_installed = match options.service_installed_override {
            Some(override_value) => override_value,
            None if injected_service_client => true,
            None => {
                let mgr = service_manager.clone();
                tokio::task::spawn_blocking(move || {
                    mgr.query_status(gpui_proxy_platform::privilege::SERVICE_NAME)
                        .ok()
                        .flatten()
                        .is_some()
                })
                .await
                .unwrap_or(false)
            }
        };
        let unclean_exit_detected =
            ui_state.get("last_exit_clean").and_then(Value::as_bool) == Some(false);
        let next_op_seq = ui_state
            .get("next_op_seq")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1);
        ui_state
            .write_fields(&[
                ("last_exit_clean", json!(false)),
                ("next_op_seq", json!(next_op_seq)),
            ])
            .await?;

        let runtime_store_for_load = runtime_store.clone();
        let settings_revision =
            tokio::task::spawn_blocking(move || runtime_store_for_load.load_state().ok())
                .await
                .ok()
                .flatten()
                .and_then(|s| s.committed_metadata.map(|m| m.settings_revision))
                .unwrap_or(0);

        let sysproxy_ops = Arc::new(std::sync::Mutex::new(SysproxyOps {
            mgr: sysproxy_mgr,
            backend: sysproxy_backend,
        }));
        let status_ops = sysproxy_ops.clone();
        let sysproxy_snapshot = tokio::task::spawn_blocking(move || {
            let mut guard = status_ops
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let SysproxyOps { mgr, backend } = &mut *guard;
            mgr.status(backend)
        })
        .await
        .ok()
        .and_then(Result::ok)
        .map(|st| SystemProxySnapshot::from_platform(&st, settings.system_proxy_enabled))
        .unwrap_or_else(|| SystemProxySnapshot {
            enabled: settings.system_proxy_enabled,
            ownership: SystemProxyOwnership::Unowned,
            server: None,
        });

        let mut snapshot = initial_placeholder_snapshot();
        snapshot.unclean_exit_detected = unclean_exit_detected;
        snapshot.profiles = Arc::new(ProfilesSnapshot {
            active_profile_id: profiles_file.active_profile_id.clone(),
            profiles: profiles_file
                .profiles
                .iter()
                .map(|e| ProfileSummary::from_entry(e, profiles_file.active_profile_id.as_deref()))
                .collect(),
        });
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
        snapshot.app_update.last_checked_at_unix = ui_state
            .get("last_app_update_check_unix")
            .and_then(Value::as_i64);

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
        snapshot.app_update.install_mode =
            gpui_proxy_platform::app_update::detect_install_mode(&platform_exe_path);
        let next_auto_refresh_at = Some(
            TokioInstant::now()
                + options
                    .auto_refresh_initial_delay
                    .min(Duration::from_secs(300)),
        );

        let initial_service_client = options.service_client.take();
        let initial_service_poll_interval =
            options.service_poll_interval.max(Duration::from_millis(50));
        let config_shell_backend = options
            .config_shell_backend
            .take()
            .unwrap_or_else(|| Arc::new(crate::merge::PlatformConfigShellBackend));
        let (bg_done_tx, bg_done_rx) = async_channel::bounded(32);
        let (delay_progress_tx, delay_progress_rx) = async_channel::bounded(64);
        let hotkey_runtime = options
            .hotkey_runtime
            .take()
            .unwrap_or_else(gpui_proxy_platform::hotkey::default_global_hotkey_runtime);
        let agent_status_path = paths.agent_status_json();
        let mut state = Self {
            options,
            storage: StorageContext {
                paths,
                settings_store,
                profile_store,
                runtime_store,
                ui_state,
                settings,
                settings_revision,
                next_op_seq,
                unclean_exit_detected,
                last_command_settings: None,
            },
            host: HostRuntime {
                core: None,
                core_events_rx: None,
                core_init_error: None,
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
                active_service_poll: None,
                next_service_poll_seq: 0,
                service_poll_epoch: 0,
                shutdown_saved_streams: None,
            },
            selection: ProxySelectionState {
                group_selection_seq: HashMap::new(),
                group_last_applied_seq: HashMap::new(),
                tested_nodes: BTreeSet::new(),
                preferred_group_order_cache: None,
            },
            polling: PollingAndScheduler {
                next_poll_at: None,
                active_poll: None,
                poll_session: 0,
                next_auto_refresh_at,
                auto_refresh_backoff: HashMap::new(),
                active_auto_refresh: None,
                next_bg_task_id: 0,
                bg_slots: [None, None, None, None],
                bg_pending: VecDeque::new(),
                bg_done_tx,
                bg_done_rx,
                delay_progress_tx,
                delay_progress_rx,
                force_preempt: Arc::new(AtomicBool::new(false)),
                force_notify: Arc::new(tokio::sync::Notify::new()),
            },
            platform: PlatformRuntime {
                sysproxy_ops,
                auto_launch_backend: Arc::new(Mutex::new(auto_launch_backend)),
                deep_link_backend: Arc::new(Mutex::new(deep_link_backend)),
                config_shell_backend,
                service_manager,
                platform_exe_path,
                pending_deep_link: None,
            },
            provider_contexts: HashMap::new(),
            snapshot,
            uwp_loopback: crate::uwp::UwpLoopbackActorRuntime::new(),
            snapshot_tx,
            event_tx,
            notification_seq: 0,
            streams_rt,
            stream_notices_rx,
            geo_update: GeoUpdateActorState::new(),
            app_update: AppUpdateActorState::new(),
            hotkeys: hotkeys::HotkeyActorState::new(hotkey_runtime),
            agent_status: agent_status::AgentStatusWriter::new(agent_status_path),
        };
        state.arm_app_update_timer(true);
        state.refresh_auto_launch_snapshot().await;
        state.refresh_deep_link_registration_snapshot().await;
        state.agent_status.publish_if_changed(&state.snapshot);
        Ok(state)
    }

    pub(crate) fn publish(&mut self) {
        self.snapshot.revision = self.snapshot.revision.saturating_add(1);
        self.snapshot_tx.send_replace(self.snapshot.clone());
        self.agent_status.publish_if_changed(&self.snapshot);
    }
}
