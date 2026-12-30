use super::*;

pub enum ActorQuery {
    RefreshAutoLaunch(oneshot::Sender<Result<AutoLaunchSnapshot, AppError>>),
    InspectCoreResources(oneshot::Sender<Result<CoreResourceStatus, AppError>>),
    CheckAppUpdate {
        current_version: String,
        policy: subscription::profile::SubscriptionUpdatePolicy,
        reply: oneshot::Sender<Result<subscription::AppUpdateCheckResult, AppError>>,
    },
    #[cfg(test)]
    TestSeedDiagnosticLogs(Vec<crate::snapshot::LogLine>, oneshot::Sender<()>),
    StartGeoUpdate {
        policy: subscription::profile::SubscriptionUpdatePolicy,
        events_tx: async_channel::Sender<GeoUpdateEvent>,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    UwpLoopbackStart(crate::uwp::UwpLoopbackStartRequest),
    #[cfg(test)]
    TestProviderEnqueue(
        AppCommand,
        oneshot::Sender<oneshot::Receiver<CommandCompletion>>,
    ),
    #[cfg(test)]
    TestProviderReconcile(oneshot::Sender<(usize, usize)>),
    #[cfg(test)]
    TestProviderSetHost(HostKind, oneshot::Sender<()>),
    #[cfg(test)]
    TestProviderSetHostSwitch(Option<HostSwitchRecord>, oneshot::Sender<()>),
    #[cfg(test)]
    TestGeoAdmissionFault(GeoAdmissionTestFault, oneshot::Sender<()>),
}

pub struct HandleInner {
    pub cmd_tx: async_channel::Sender<Envelope>,
    pub query_tx: async_channel::Sender<ActorQuery>,
    pub event_rx: async_channel::Receiver<AppEvent>,
    pub snap_rx: watch::Receiver<AppSnapshot>,
    pub traffic_rx: watch::Receiver<TrafficSnapshot>,
    pub memory_rx: watch::Receiver<MemorySnapshot>,
    pub logs_rx: watch::Receiver<LogSnapshot>,
    pub selection_counters: Mutex<HashMap<String, u64>>,
    pub shut_down: AtomicBool,
    pub shutdown_lock: tokio::sync::Mutex<()>,
    pub shutdown_report: Mutex<Option<ShutdownReport>>,
    pub force_preempt: Arc<AtomicBool>,
    pub force_notify: Arc<tokio::sync::Notify>,
}

/// Cloneable, thread-safe handle to the single background [`AppActor`]. All methods are safe to
/// call from GPUI listeners/`cx.spawn` (UI framework types are never used here).
#[derive(Clone)]
pub struct AppActorHandle {
    pub(crate) inner: Arc<HandleInner>,
}

impl HandleInner {
    pub fn next_selection_seq(&self, group: &str) -> u64 {
        let mut map = self
            .selection_counters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = map.entry(group.to_string()).or_insert(0);
        *entry += 1;
        *entry
    }
}

impl fmt::Debug for AppActorHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppActorHandle")
            .field("closed", &self.inner.cmd_tx.is_closed())
            .finish()
    }
}

impl AppActorHandle {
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

    /// Manually checks GitHub Releases for a newer GProxy version (strictly on-demand, never
    /// automatic on startup). Runs off the actor command loop.
    pub async fn check_app_update(
        &self,
        current_version: impl Into<String>,
        policy: subscription::profile::SubscriptionUpdatePolicy,
    ) -> Result<subscription::AppUpdateCheckResult, AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(ActorQuery::CheckAppUpdate {
                current_version: current_version.into(),
                policy,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                AppError::new(AppErrorKind::ActorClosed, "actor query channel is closed")
            })?;
        reply_rx
            .await
            .map_err(|_| AppError::new(AppErrorKind::ActorClosed, "actor dropped query response"))?
    }

    #[cfg(test)]
    pub(crate) async fn test_seed_diagnostic_logs(&self, lines: Vec<crate::snapshot::LogLine>) {
        let (tx, rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(ActorQuery::TestSeedDiagnosticLogs(lines, tx))
            .await
            .expect("actor query channel open for test log seed");
        let _ = rx.await;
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
            settings_reply: None,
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

    pub(crate) async fn submit_with(&self, command: AppCommand, follow_winner: bool) -> Submission {
        let (operation_id, selection_seq, env, receiver) =
            self.make_envelope(command, follow_winner);
        if self.inner.shut_down.load(Ordering::SeqCst) {
            return Submission::completed(operation_id, Err(AppError::shutting_down()));
        }
        match self.inner.cmd_tx.send(env).await {
            Ok(()) => Submission {
                operation_id,
                selection_seq,
                receiver,
            },
            Err(_) => Submission::completed(operation_id, Err(AppError::shutting_down())),
        }
    }

    pub(crate) fn try_submit_with(&self, command: AppCommand, follow_winner: bool) -> Submission {
        let (operation_id, selection_seq, env, receiver) =
            self.make_envelope(command, follow_winner);
        if self.inner.shut_down.load(Ordering::SeqCst) {
            return Submission::completed(operation_id, Err(AppError::shutting_down()));
        }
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

    pub(crate) async fn execute_settings(
        &self,
        command: AppCommand,
    ) -> Result<SettingsSnapshot, AppError> {
        if self.inner.shut_down.load(Ordering::SeqCst) {
            return Err(AppError::shutting_down());
        }
        let operation_id = Uuid::new_v4().to_string();
        let (reply_tx, reply_rx) = oneshot::channel();
        let (settings_tx, settings_rx) = oneshot::channel();
        let env = Envelope {
            command,
            operation_id,
            selection_seq: None,
            reply: reply_tx,
            op_seq: None,
            follow_winner: false,
            followers: Vec::new(),
            settings_reply: Some(settings_tx),
        };
        if self.inner.cmd_tx.send(env).await.is_err() {
            return Err(AppError::shutting_down());
        }
        drop(reply_rx);
        match settings_rx.await {
            Ok(res) => res,
            Err(_) => Err(AppError::new(
                AppErrorKind::ShuttingDown,
                "actor closed before returning settings snapshot",
            )),
        }
    }

    pub(crate) async fn execute_typed<T, F>(
        &self,
        command: AppCommand,
        extract: F,
    ) -> Result<T, AppError>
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

    pub async fn import_local_yaml_file(
        &self,
        path: impl Into<PathBuf>,
        name: Option<String>,
        activate: bool,
    ) -> Result<SubscriptionResult, AppError> {
        self.execute_typed(
            AppCommand::ImportLocalYamlFile {
                path: path.into(),
                name,
                activate,
            },
            |out| match out {
                CommandOutcome::LocalYamlFileImported(result) => Some(result),
                _ => None,
            },
        )
        .await
    }

    pub async fn edit_subscription(
        &self,
        profile_id: &str,
        patch: ProfileEditPatch,
    ) -> Result<ProfileSummary, AppError> {
        self.execute_typed(
            AppCommand::EditSubscription {
                profile_id: profile_id.to_string(),
                patch,
            },
            |out| match out {
                CommandOutcome::ProfileUpdated(summary) => Some(summary),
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

    #[allow(clippy::too_many_arguments)]
    pub async fn test_nodes_delay(
        &self,
        label: impl Into<String>,
        nodes: Vec<String>,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
        expected_status: Option<String>,
        concurrency: Option<usize>,
        show_progress: bool,
    ) -> Result<NodesDelayResult, AppError> {
        self.execute_typed(
            AppCommand::TestNodesDelay {
                label: label.into(),
                nodes,
                test_url,
                timeout_ms,
                expected_status,
                concurrency,
                show_progress,
            },
            |out| match out {
                CommandOutcome::NodesDelayTested(result) => Some(result),
                _ => None,
            },
        )
        .await
    }

    pub async fn cancel_delay_tests(&self) -> Result<(bool, usize), AppError> {
        self.execute_typed(AppCommand::CancelDelayTests, |out| match out {
            CommandOutcome::DelayTestsCancelled {
                cancelled_active,
                dropped_queued,
            } => Some((cancelled_active, dropped_queued)),
            _ => None,
        })
        .await
    }

    /// Exports a bounded redacted JSON diagnostic bundle through the serialized actor to a
    /// user-selected `.json` path using atomic create-if-absent semantics. Never overwrites an
    /// existing file and never emits network/core mutations. The returned path is for local UI display.
    pub async fn export_diagnostics(
        &self,
        destination: impl Into<PathBuf>,
    ) -> Result<crate::DiagnosticExportResult, AppError> {
        self.execute_typed(
            AppCommand::ExportDiagnostics {
                destination: destination.into(),
            },
            |out| match out {
                CommandOutcome::DiagnosticsExported(result) => Some(result),
                _ => None,
            },
        )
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

    /// Graceful serialized shutdown: stops the ordinary core and runs platform compare-and-restore
    /// of application-owned system proxy settings (external modifications are preserved).
    /// When `report.clean_exit == true`, also joins the core supervisor, persists
    /// `last_exit_clean=true`, caches the report, and terminates the actor (remaining unexecuted
    /// commands receive explicit `ShuttingDown` completions). When `report.clean_exit == false`,
    /// the report is NOT cached and the actor stays alive in `Ready` phase so UI can fix external
    /// modifications/transient errors and call `shutdown()` again to retry, or call
    /// [`Self::force_shutdown`] to exit without further retry.
    pub async fn shutdown(&self) -> Result<ShutdownReport, AppError> {
        self.run_shutdown_command(
            AppCommand::Shutdown,
            false,
            "actor exited without returning a shutdown report",
        )
        .await
    }

    /// Explicit force quit after a failed shutdown (design §6.3/§10.2): performs best-effort core
    /// stop and app-owned system proxy restore, then terminates and caches the report even if
    /// `report.clean_exit` is `false` (and never rewrites `last_exit_clean` to `true` on failure).
    pub async fn force_shutdown(&self) -> Result<ShutdownReport, AppError> {
        self.inner.force_preempt.store(true, Ordering::SeqCst);
        self.inner.force_notify.notify_waiters();
        self.run_shutdown_command(
            AppCommand::ForceShutdown,
            true,
            "actor exited without returning a force shutdown report",
        )
        .await
    }

    fn make_envelope(
        &self,
        command: AppCommand,
        follow_winner: bool,
    ) -> (
        String,
        Option<u64>,
        Envelope,
        oneshot::Receiver<CommandCompletion>,
    ) {
        let operation_id = Uuid::new_v4().to_string();
        let selection_seq = match &command {
            AppCommand::SelectNode { group, .. } => Some(self.inner.next_selection_seq(group)),
            _ => None,
        };
        let (reply_tx, receiver) = oneshot::channel();
        let env = Envelope {
            command,
            operation_id: operation_id.clone(),
            selection_seq,
            reply: reply_tx,
            op_seq: None,
            follow_winner,
            followers: Vec::new(),
            settings_reply: None,
        };
        (operation_id, selection_seq, env, receiver)
    }

    pub(crate) async fn run_shutdown_command(
        &self,
        command: AppCommand,
        cache_unclean: bool,
        unexpected_message: &str,
    ) -> Result<ShutdownReport, AppError> {
        let _guard = self.inner.shutdown_lock.lock().await;
        if let Some(report) = self.cached_shutdown_report() {
            return Ok(report);
        }
        match self.execute_for_typed(command).await {
            Ok(CommandOutcome::Shutdown(report)) => {
                if cache_unclean || report.clean_exit {
                    *self
                        .inner
                        .shutdown_report
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(report.clone());
                    self.inner.shut_down.store(true, Ordering::SeqCst);
                }
                Ok(report)
            }
            Ok(_) => Err(AppError::new(AppErrorKind::ActorClosed, unexpected_message)),
            Err(err) => Err(err),
        }
    }
}

impl AppActorHandle {
    pub async fn export_backup(
        &self,
        path: impl Into<PathBuf>,
    ) -> Result<crate::backup::BackupExportReport, AppError> {
        self.execute_typed(
            AppCommand::ExportBackup { path: path.into() },
            |out| match out {
                CommandOutcome::BackupExported(report) => Some(report),
                _ => None,
            },
        )
        .await
    }

    pub async fn import_backup(
        &self,
        path: impl Into<PathBuf>,
    ) -> Result<crate::backup::BackupImportReport, AppError> {
        self.import_backup_with_options(path, crate::backup::BackupImportOptions::default())
            .await
    }

    pub async fn import_backup_with_options(
        &self,
        path: impl Into<PathBuf>,
        options: crate::backup::BackupImportOptions,
    ) -> Result<crate::backup::BackupImportReport, AppError> {
        self.execute_typed(
            AppCommand::ImportBackup {
                path: path.into(),
                options,
            },
            |out| match out {
                CommandOutcome::BackupImported(report) => Some(report),
                _ => None,
            },
        )
        .await
    }

    pub async fn set_global_hotkeys(
        &self,
        hotkeys: core_manager::hotkeys::GlobalHotkeys,
    ) -> Result<crate::snapshot::HotkeysSnapshot, AppError> {
        self.execute_typed(AppCommand::SetGlobalHotkeys { hotkeys }, |out| match out {
            CommandOutcome::HotkeysChanged(snapshot) => Some(snapshot),
            _ => None,
        })
        .await
    }

    pub async fn cycle_proxy_mode(&self) -> Result<ProxyMode, AppError> {
        self.execute_typed(AppCommand::CycleProxyMode, |out| match out {
            CommandOutcome::ModeChanged { mode } => Some(mode),
            _ => None,
        })
        .await
    }
}
