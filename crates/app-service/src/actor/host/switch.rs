use super::*;

#[derive(Default)]
pub struct ForwardContext {
    pub input: Option<CandidateInput>,
    pub local_backend: Option<Arc<dyn CoreBackend>>,
}

pub(crate) struct CandidateApplyFailure {
    pub error: AppError,
    pub commit: CandidateCommitState,
}

pub async fn forward_semantic_candidate_blocking(
    input: &CandidateInput,
    target: HostKind,
    tun_stack: &str,
) -> Result<String, AppError> {
    let input_owned = input.clone();
    let stack = tun_stack.to_string();
    tokio::task::spawn_blocking(move || {
        generate_forward_semantic_candidate(&input_owned, target, &stack)
    })
    .await
    .map_err(|err| {
        AppError::new(
            AppErrorKind::CoreConfigRejected,
            format!("candidate merge task failed: {err}"),
        )
    })?
}

impl ActorState {
    pub(crate) async fn refresh_sysproxy_snapshot(&mut self) {
        if let Ok(st) = self.sysproxy_status().await {
            self.snapshot.system_proxy =
                SystemProxySnapshot::from_platform(&st, self.storage.settings.system_proxy_enabled);
        } else {
            self.snapshot.system_proxy.enabled = self.storage.settings.system_proxy_enabled;
        }
    }

    pub(crate) async fn recover_startup_impl(&mut self) -> Result<RecoveryReport, AppError> {
        self.storage.settings = self.load_settings_from_disk().await?;

        let had_host_switch = self.host.host_switch_sysproxy_reconciled;
        self.host.host_switch_sysproxy_reconciled = false;
        if let Err(err) = self.reconcile_startup_hosts().await {
            self.record_recoverable_error(&err, self.host.host_switch.as_ref().map(|r| r.to_host));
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
        if self.host.host_switch.is_some() || self.host.host_ownership_unconfirmed {
            self.publish();
            return Ok(RecoveryReport {
                sysproxy: SysproxyRecoveryStatus::SkippedHostSwitchUnresolved,
                core: CoreRecoveryStatus::SkippedHostSwitchUnresolved,
                core_running: false,
                unclean_exit_detected: self.storage.unclean_exit_detected,
            });
        }

        if self.host.active_host == HostKind::Service {
            let mut errors = Vec::new();
            let restored = self.restore_owned_system_proxy(&mut errors).await;
            if restored {
                self.storage.settings.system_proxy_enabled = false;
                self.save_settings_to_disk(self.storage.settings.clone())
                    .await?;
            }
            self.refresh_settings_snapshot();
            self.refresh_sysproxy_snapshot().await;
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
                self.host.active_host == HostKind::Service && self.snapshot.core.is_running();
            return Ok(RecoveryReport {
                sysproxy: if restored {
                    SysproxyRecoveryStatus::Clean
                } else {
                    SysproxyRecoveryStatus::ExternalModification
                },
                core: CoreRecoveryStatus::NotNeeded,
                core_running,
                unclean_exit_detected: self.storage.unclean_exit_detected,
            });
        }

        let sysproxy_status = if had_host_switch {
            // Host-switch reconciliation/compensation already performed §10.1 sysproxy coordination;
            // generic crash recovery here would restore the pre-switch backup over a fresh re-apply.
            SysproxyRecoveryStatus::Clean
        } else {
            let sysproxy_outcome = self
                .with_sysproxy(|mgr, backend| mgr.recover_startup(backend))
                .await?;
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

        self.refresh_sysproxy_snapshot().await;
        let actually_applied =
            self.snapshot.system_proxy.ownership == SystemProxyOwnership::Applied;
        if self.storage.settings.system_proxy_enabled != actually_applied {
            self.storage.settings.system_proxy_enabled = actually_applied;
            self.save_settings_to_disk(self.storage.settings.clone())
                .await?;
        }

        if let Err(err) = self.ensure_core_backend().await {
            tracing::warn!(error = %err, "core backend initialization during startup recovery failed");
        }
        let reconcile_res = self.reconcile_metadata_for_current_host().await;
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

        let runtime_store_for_state = self.storage.runtime_store.clone();
        let secret_for_state = self.storage.settings.controller_secret.clone();
        let state = run_blocking_io(move || {
            runtime_store_for_state.load_state().map_err(|e| {
                AppError::from_supervisor(&SupervisorError::Runtime(e), &secret_for_state)
            })
        })
        .await?;
        let mut core_recovery = if state.pending.is_some() {
            if let Some(core_arc) = self.host.core.clone() {
                let events_rx = self.host.core_events_rx.clone();
                let (res, events) = run_with_core_events(events_rx, core_arc.recover()).await;
                for ev in events {
                    self.handle_core_event(ev).await;
                }
                match res {
                    Ok(st) => {
                        if let Err(err) = self.reconcile_metadata_for_current_host().await {
                            tracing::warn!(error = %err, "metadata reconcile after core recovery failed");
                        }
                        self.reload_settings_best_effort().await;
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
                        let err =
                            AppError::from_supervisor(&e, &self.storage.settings.controller_secret);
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
                let err = self.host.core_init_error.clone().unwrap_or_else(|| {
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
            && self.host.active_host == HostKind::Local
            && matches!(&core_recovery, CoreRecoveryStatus::NotNeeded)
            && !self.snapshot.core.is_running()
        {
            let result = match self.allocate_persisted_op_seq().await {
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

        self.refresh_profiles_snapshot().await?;
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        self.reconcile_streams_and_polling().await;
        self.publish();

        let core_running = matches!(self.snapshot.core.state, CoreLifecycleState::Running);
        Ok(RecoveryReport {
            sysproxy: sysproxy_status,
            core: core_recovery,
            core_running,
            unclean_exit_detected: self.storage.unclean_exit_detected,
        })
    }

    pub(crate) fn clear_terminated_local_core(&mut self, terminated: &Arc<dyn CoreBackend>) {
        let active_matches = self
            .host
            .core
            .as_ref()
            .is_some_and(|core| Arc::ptr_eq(core, terminated));
        if active_matches {
            self.host.core = None;
            self.host.core_events_rx = None;
        }
        if self
            .host
            .local_core
            .as_ref()
            .is_some_and(|core| Arc::ptr_eq(core, terminated))
        {
            self.host.local_core = None;
        }
    }

    pub(crate) async fn disable_sysproxy_after_core_failure(&mut self) {
        self.reload_settings_best_effort().await;
        if !self.storage.settings.disable_system_proxy_on_core_failure {
            self.refresh_sysproxy_snapshot().await;
            return;
        }
        let is_applied = self
            .sysproxy_status()
            .await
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
                self.storage.settings.system_proxy_enabled = false;
                if let Err(err) = self
                    .save_settings_to_disk(self.storage.settings.clone())
                    .await
                {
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
        self.refresh_sysproxy_snapshot().await;
    }

    pub(crate) async fn apply_candidate(
        &mut self,
        input: CandidateInput,
    ) -> Result<CoreStatus, AppError> {
        self.apply_candidate_tracked(input)
            .await
            .map_err(|failure| failure.error)
    }

    pub(crate) async fn apply_candidate_tracked(
        &mut self,
        input: CandidateInput,
    ) -> Result<CoreStatus, CandidateApplyFailure> {
        if self.host.active_host == HostKind::Local && self.host.host_ownership_unconfirmed {
            return Err(CandidateApplyFailure {
                error: AppError::new(
                    AppErrorKind::HostSwitchInProgress,
                    "service core ownership is unconfirmed; refusing local candidate apply/start",
                ),
                commit: CandidateCommitState::Rejected,
            });
        }
        let core_ref = self
            .ensure_core_backend()
            .await
            .map_err(|error| CandidateApplyFailure {
                error,
                commit: CandidateCommitState::Rejected,
            })?;
        let events_rx = self.host.core_events_rx.clone();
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
                match self
                    .post_commit_reconcile(
                        in_profile_id.as_deref(),
                        in_source_rev.as_deref(),
                        &in_settings,
                        &status,
                    )
                    .await
                {
                    Ok(()) => Ok(status),
                    Err(error) => {
                        self.refresh_core_snapshot();
                        Err(CandidateApplyFailure {
                            error,
                            commit: CandidateCommitState::Committed,
                        })
                    }
                }
            }
            Err(e) => {
                if e.commit != CandidateCommitState::Rejected
                    && self.host.active_host == HostKind::Service
                {
                    let _ = self.fetch_service_status_once().await;
                }
                self.refresh_core_snapshot();
                self.refresh_settings_snapshot();
                if let Err(err) = self.refresh_profiles_snapshot().await {
                    tracing::warn!(error = %err, "profiles snapshot refresh after candidate failure failed");
                }
                let error =
                    AppError::from_supervisor(&e.source, &self.storage.settings.controller_secret);
                Err(CandidateApplyFailure {
                    error,
                    commit: e.commit,
                })
            }
        }
    }

    pub(crate) async fn stop_core_inner(&mut self) -> Result<CoreStatusSnapshot, AppError> {
        let core_ref = self.ensure_core_backend().await?;
        let events_rx = self.host.core_events_rx.clone();
        let (res, events) = { run_with_core_events(events_rx, core_ref.stop()).await };
        for ev in events {
            self.handle_core_event(ev).await;
        }
        match res {
            Ok(_) => {
                self.disable_sysproxy_after_core_failure().await;
                self.reload_settings_best_effort().await;
                self.refresh_core_snapshot();
                self.refresh_settings_snapshot();
                self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
                self.snapshot.connections = Arc::new(ConnectionsSnapshot::default());
                self.snapshot.rules = Arc::new(RulesSnapshot::default());
                self.reconcile_streams_and_polling().await;
                self.refresh_sysproxy_snapshot().await;
                Ok(self.snapshot.core.clone())
            }
            Err(e) => {
                self.refresh_core_snapshot();
                Err(AppError::from_supervisor(
                    &e,
                    &self.storage.settings.controller_secret,
                ))
            }
        }
    }

    pub(crate) fn record_service_status_success(&mut self, st: &ServiceStatus) {
        self.host.service_status_cache = Some(st.clone());
        self.host.service_installed = true;
        if let Some(backend) = &self.host.service_core_backend {
            backend.update_service_status(st);
        }
        if let Some(core) = &self.host.core {
            core.update_service_status(st);
        }
        self.snapshot.service.connected = true;
        self.snapshot.service.connection = ServiceConnectionState::Connected;
        self.snapshot.service.reconnecting = false;
        self.apply_service_status_fields(st);
    }

    pub(crate) fn sync_service_polling(&mut self) {
        let should = self.should_poll_service();
        if self.host.active_service_poll.is_some() && !should {
            self.cancel_active_service_poll();
        }
        if should {
            if self.host.active_service_poll.is_none() && self.host.next_service_poll_at.is_none() {
                self.host.next_service_poll_at = Some(TokioInstant::now());
            }
        } else {
            self.host.next_service_poll_at = None;
        }
    }

    pub(crate) async fn apply_service_poll_outcome(
        &mut self,
        epoch: u64,
        outcome: Option<Result<ServiceStatus, AppError>>,
    ) {
        if epoch != self.host.service_poll_epoch
            || !self.should_poll_service()
            || self.host.host_switch.is_some()
            || self.persisted_host_switch_present()
        {
            return;
        }
        let Some(res) = outcome else {
            return;
        };
        let previous_gen = self
            .host
            .service_status_cache
            .as_ref()
            .and_then(|s| s.core_generation);
        let was_active_service = self.host.active_host == HostKind::Service;
        let was_connected = self.snapshot.service.connected;
        match res {
            Ok(st) => {
                self.record_service_status_success(&st);
                if self.host.host_switch.is_none() {
                    self.snapshot.service.reconnecting = false;
                }
                if was_active_service {
                    let generation_changed = previous_gen != st.core_generation;
                    match self.install_service_backend(st.clone()) {
                        Ok(()) => {
                            self.host.host_ownership_unconfirmed = false;
                            if st.state == ServiceCoreState::Running {
                                if (generation_changed
                                    || self.snapshot.proxies.core_generation.as_deref()
                                        != st.core_generation.map(|g| g.to_string()).as_deref())
                                    && let Err(err) = self.refresh_proxies_from_core().await
                                {
                                    tracing::warn!(error = %err, "proxy snapshot refresh failed");
                                }
                                self.reconcile_streams_and_polling().await;
                            } else {
                                self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
                                self.reconcile_streams_and_polling().await;
                            }
                        }
                        Err(err) => self.record_service_disconnected(&err.message),
                    }
                } else if self.host.host_switch.is_none()
                    && (st.desired_running
                        || matches!(
                            st.state,
                            ServiceCoreState::Starting
                                | ServiceCoreState::Running
                                | ServiceCoreState::Restarting
                        ))
                {
                    if self.adopt_service_host_fail_closed(st).await.is_ok() {
                        self.push_notification(
                            NotificationLevel::Warning,
                            "检测到服务内核正在运行或恢复，已切换到服务传输并保持系统代理关闭",
                            Some(AppErrorKind::CoreAlreadyRunning),
                            None,
                            None,
                            None,
                        );
                        self.refresh_host_snapshots();
                        self.publish();
                    }
                } else if self.host.active_host == HostKind::Local {
                    self.host.host_ownership_unconfirmed = false;
                    self.refresh_host_snapshots();
                    self.publish();
                }
            }
            Err(err) => {
                self.host.service_status_cache = None;
                self.record_service_disconnected(&err.message);
                self.snapshot.service.reconnecting = was_connected || was_active_service;
                self.snapshot.service.connection = if self.snapshot.service.reconnecting {
                    ServiceConnectionState::Reconnecting
                } else {
                    ServiceConnectionState::Disconnected
                };
                self.snapshot.service.last_error = Some(err.message.clone());
                if let Some(client) = &self.host.service_client {
                    client.close().await;
                }
                self.publish();
            }
        }
    }

    pub(crate) async fn handle_internal_sysproxy_mutex_block(&mut self, block_err: AppError) {
        let mut errors = Vec::new();
        let restored = self.restore_owned_system_proxy(&mut errors).await;
        let mut proxy_err: Option<AppError> = if restored {
            None
        } else {
            Some(errors.into_iter().next().unwrap_or_else(|| {
                AppError::new(
                    AppErrorKind::SystemProxyFailed,
                    "app-owned system proxy could not be safely disabled after mutex block",
                )
            }))
        };
        if restored {
            self.storage.settings.system_proxy_enabled = false;
            if let Err(e) = self
                .save_settings_to_disk(self.storage.settings.clone())
                .await
            {
                proxy_err = Some(e);
            }
        }
        self.reload_settings_best_effort().await;
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        let combined = match proxy_err {
            Some(pe) => AppError::new(
                AppErrorKind::SystemProxyFailed,
                format!(
                    "{}; system proxy disable failed: {}",
                    block_err.message, pe.message
                ),
            ),
            None => block_err,
        };
        self.record_recoverable_error(&combined, None);
    }

    pub(crate) async fn set_tun_stack_inner(
        &mut self,
        stack: &str,
        op_seq: u64,
    ) -> Result<(), AppError> {
        validate_tun_stack(stack)?;
        if self.host.host_switch.is_some() || self.persisted_host_switch_present() {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "cannot change tun_stack during a host switch",
            ));
        }
        let old_stack = tun_stack_setting(&self.storage.settings);
        if old_stack == stack {
            return Ok(());
        }

        let running_service = self.host.active_host == HostKind::Service
            && self
                .host
                .core
                .as_ref()
                .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
        if running_service {
            let backend = self.host.service_core_backend.clone();
            if let Some(backend) = &backend {
                backend.set_tun_stack(stack.to_string());
            }
            let settings_snap = self
                .load_settings_from_disk()
                .await?
                .core_settings_snapshot();
            let input = self
                .candidate_input(
                    CandidateTarget::ActiveProfileOrBootstrap,
                    settings_snap,
                    op_seq,
                )
                .await?;
            match self.apply_candidate(input).await {
                Ok(_) => {
                    if let Some(backend) = backend {
                        backend.set_tun_stack(stack.to_string());
                    }
                }
                Err(err) => {
                    if let Some(backend) = backend {
                        backend.set_tun_stack(old_stack);
                    }
                    return Err(err);
                }
            }
        }

        let mut settings = self.load_settings_from_disk().await?;
        settings.tun_stack = stack.to_string();
        self.save_settings_to_disk(settings.clone()).await?;
        self.storage.settings = settings;
        self.refresh_settings_snapshot();
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }
}

impl AppActorHandle {
    pub async fn start_core(&self) -> Result<CoreStatusSnapshot, AppError> {
        self.execute_core_status(AppCommand::StartCore).await
    }

    pub(crate) async fn execute_core_status(
        &self,
        command: AppCommand,
    ) -> Result<CoreStatusSnapshot, AppError> {
        self.execute_typed(command, |out| match out {
            CommandOutcome::CoreStatus(status) => Some(status),
            _ => None,
        })
        .await
    }
}
