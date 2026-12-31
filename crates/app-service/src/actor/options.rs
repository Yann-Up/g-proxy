use super::*;

pub type CoreFactory = Arc<
    dyn Fn(&AppPaths, AppSettings, &SupervisorOptions) -> Result<Box<dyn CoreBackend>, AppError>
        + Send
        + Sync,
>;

pub struct AppActorOptions {
    pub paths: Option<AppPaths>,
    pub core_path: Option<PathBuf>,
    pub supervisor_options: Option<SupervisorOptions>,
    pub download_options: DownloadOptions,
    pub geo_source_endpoints: Option<subscription::geo_update::GeoSourceEndpoints>,
    pub app_update_sandbox_mode: bool,
    pub app_update_check_options_override: Option<subscription::AppUpdateCheckOptions>,
    pub app_update_initial_delay: Duration,
    pub app_update_cooldown: Duration,
    pub app_update_current_version: String,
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
    pub(crate) config_shell_backend: Option<Arc<dyn crate::merge::ConfigShellBackend>>,
    pub(crate) hotkey_runtime: Option<Arc<dyn gpui_proxy_platform::hotkey::GlobalHotkeyRuntime>>,
    #[cfg(test)]
    pub(crate) fail_next_settings_save: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    pub(crate) fail_last_exit_clean_write: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    pub(crate) fail_host_switch_clears: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

pub fn launch_actor(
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
    let force_preempt = Arc::new(AtomicBool::new(false));
    let force_notify = Arc::new(tokio::sync::Notify::new());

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
            force_preempt: Arc::clone(&force_preempt),
            force_notify: Arc::clone(&force_notify),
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
                state.polling.force_preempt = force_preempt;
                state.polling.force_notify = force_notify;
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

pub struct LocalBackendBuildSpec {
    pub paths: AppPaths,
    pub settings: AppSettings,
    pub explicit_core: Option<PathBuf>,
    pub template_opts: Option<SupervisorOptions>,
    pub factory: Option<CoreFactory>,
    pub metadata_host: core_manager::CommittedMetadataHost,
    pub reconcile_local_metadata: bool,
    pub secret: String,
}

pub fn build_local_backend_from_config(
    spec: LocalBackendBuildSpec,
) -> Result<Box<dyn CoreBackend>, AppError> {
    let core_path = resolve_core_path(spec.explicit_core.as_deref(), &spec.settings, &spec.paths);
    let mut sup_options = match spec.template_opts {
        Some(mut opts) => {
            opts.core_path = core_path;
            opts
        }
        None => SupervisorOptions::new(core_path, spec.settings.clone()),
    };
    sup_options.settings = spec.settings.clone();
    sup_options.metadata_host = spec.metadata_host;
    sup_options.reconcile_local_metadata_on_init = spec.reconcile_local_metadata;
    sup_options.reconcile_profile =
        if spec.metadata_host == core_manager::CommittedMetadataHost::Local {
            Some(subscription::profile_reconcile_hook(
                spec.paths.root().to_path_buf(),
            ))
        } else {
            None
        };
    match spec.factory {
        Some(factory) => factory(&spec.paths, spec.settings, &sup_options),
        None => SupervisorCoreBackend::new(&spec.paths, sup_options)
            .map(|b| Box::new(b) as Box<dyn CoreBackend>)
            .map_err(|e| AppError::from_supervisor(&e, &spec.secret)),
    }
}

impl Default for AppActorOptions {
    fn default() -> Self {
        Self {
            paths: None,
            core_path: None,
            supervisor_options: None,
            download_options: DownloadOptions::default(),
            geo_source_endpoints: None,
            app_update_sandbox_mode: false,
            app_update_check_options_override: None,
            app_update_initial_delay: DEFAULT_APP_UPDATE_INITIAL_DELAY,
            app_update_cooldown: DEFAULT_APP_UPDATE_COOLDOWN,
            app_update_current_version: env!("CARGO_PKG_VERSION").to_owned(),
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
            config_shell_backend: None,
            hotkey_runtime: None,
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

    pub fn with_config_shell_backend(
        mut self,
        backend: Arc<dyn crate::merge::ConfigShellBackend>,
    ) -> Self {
        self.config_shell_backend = Some(backend);
        self
    }

    pub fn with_hotkey_runtime(
        mut self,
        runtime: Arc<dyn gpui_proxy_platform::hotkey::GlobalHotkeyRuntime>,
    ) -> Self {
        self.hotkey_runtime = Some(runtime);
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

impl ActorState {
    pub(crate) fn should_poll_service(&self) -> bool {
        self.snapshot.phase == ActorPhase::Ready
            && self.host.host_switch.is_none()
            && (self.host.service_installed
                || self.host.service_client.is_some()
                || self.host.active_host == HostKind::Service)
    }

    pub(crate) fn cancel_active_service_poll(&mut self) {
        if let Some(poll) = self.host.active_service_poll.take() {
            poll.cancel.cancel();
            poll.join.abort();
        }
    }

    pub(crate) async fn local_backend_handle(&mut self) -> Result<Arc<dyn CoreBackend>, AppError> {
        if let Some(local) = &self.host.local_core {
            return Ok(local.clone());
        }
        if self.host.active_host == HostKind::Local
            && let Some(core) = &self.host.core
        {
            return Ok(core.clone());
        }
        self.build_local_backend().await
    }

    pub(crate) fn local_metadata_policy_values(
        &self,
    ) -> (core_manager::CommittedMetadataHost, bool) {
        use core_manager::CommittedMetadataHost;
        if self.host.active_host == HostKind::Service {
            (CommittedMetadataHost::Service, false)
        } else {
            (
                CommittedMetadataHost::Local,
                self.host.host_switch.is_none() && !self.host.host_ownership_unconfirmed,
            )
        }
    }

    pub(crate) async fn build_local_backend(&mut self) -> Result<Arc<dyn CoreBackend>, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        let settings = self.load_settings_from_disk().await?;
        let paths_for_task = self.storage.paths.clone();
        let factory = self.options.core_factory.clone();
        let explicit_core = self.options.core_path.clone();
        let template_opts = self.options.supervisor_options.clone();
        let (metadata_host, reconcile_local_metadata) = self.local_metadata_policy_values();
        let built = run_blocking_io(move || {
            build_local_backend_from_config(LocalBackendBuildSpec {
                paths: paths_for_task,
                settings,
                explicit_core,
                template_opts,
                factory,
                metadata_host,
                reconcile_local_metadata,
                secret,
            })
        })
        .await?;
        Ok(Arc::from(built))
    }
}

impl AppActorHandle {
    pub fn subscribe_memory(&self) -> watch::Receiver<MemorySnapshot> {
        self.inner.memory_rx.clone()
    }

    pub fn memory_snapshot(&self) -> MemorySnapshot {
        self.inner.memory_rx.borrow().clone()
    }

    pub fn subscribe_logs(&self) -> watch::Receiver<LogSnapshot> {
        self.inner.logs_rx.clone()
    }

    pub async fn submit(&self, command: AppCommand) -> Submission {
        self.submit_with(command, false).await
    }

    /// Raw command submission returning the explicit `CommandOutcome` (a superseded coalesced
    /// submission returns `Ok(CommandOutcome::Coalesced { .. })`). Typed helpers such as
    /// [`Self::set_mode`] and [`Self::select_node`] instead follow the winning operation's outcome.
    pub async fn execute(&self, command: AppCommand) -> Result<CommandOutcome, AppError> {
        let submission = self.submit(command).await;
        submission.await.result
    }

    pub async fn stop_core(&self) -> Result<CoreStatusSnapshot, AppError> {
        self.execute_core_status(AppCommand::StopCore).await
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
        self.execute_settings(AppCommand::UpdateSettings { patch })
            .await
    }

    pub async fn refresh_connections(&self) -> Result<ConnectionsSnapshot, AppError> {
        self.execute_typed(AppCommand::FetchConnections, |out| match out {
            CommandOutcome::ConnectionsSnapshot(snap) => Some(snap),
            _ => None,
        })
        .await
    }

    pub async fn set_auto_launch(&self, enabled: bool) -> Result<AutoLaunchSnapshot, AppError> {
        self.execute_typed(AppCommand::SetAutoLaunch { enabled }, |out| match out {
            CommandOutcome::AutoLaunchChanged(snap) => Some(snap),
            _ => None,
        })
        .await
    }

    pub async fn set_silent_start_to_tray(
        &self,
        enabled: bool,
    ) -> Result<SettingsSnapshot, AppError> {
        self.execute_settings(AppCommand::SetSilentStartToTray { enabled })
            .await
    }

    pub async fn set_custom_core_path(
        &self,
        path: Option<PathBuf>,
    ) -> Result<SettingsSnapshot, AppError> {
        self.execute_settings(AppCommand::SetCustomCorePath { path })
            .await
    }
}

impl ActorState {
    pub(crate) fn apply_node_delay_outcome(
        &mut self,
        name: &str,
        timeout_ms: u32,
        test_url_display: &str,
        gen_at_start: Option<String>,
        res: Result<core_manager::supervisor::DelayOutcome, SupervisorError>,
    ) -> Result<NodeDelayResult, AppError> {
        let gen_after = self
            .host
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));

        match res {
            Ok(outcome) => {
                let usable =
                    outcome.usable && outcome.delay_ms != 0 && outcome.delay_ms < timeout_ms;
                let delay_ms = if usable { Some(outcome.delay_ms) } else { None };
                let out_gen = outcome.core_generation.to_string();
                if gen_at_start == gen_after && gen_at_start.as_deref() == Some(out_gen.as_str()) {
                    self.selection.tested_nodes.insert(name.to_string());
                    self.set_node_delay_in_snapshot(name, delay_ms);
                    self.record_node_delay_meta(name, test_url_display);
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
                        self.selection.tested_nodes.insert(name.to_string());
                        self.set_node_delay_in_snapshot(name, None);
                        self.record_node_delay_meta(name, test_url_display);
                    }
                    return Ok(NodeDelayResult {
                        name: name.to_string(),
                        delay_ms: None,
                        usable: false,
                        core_generation: start_gen,
                    });
                }
                let mut err =
                    AppError::from_supervisor(&e, &self.storage.settings.controller_secret);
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
}
