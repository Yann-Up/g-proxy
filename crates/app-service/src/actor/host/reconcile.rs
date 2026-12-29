use super::*;

impl ActorState {
    pub(crate) async fn with_sysproxy<T, F>(&mut self, op: F) -> Result<T, AppError>
    where
        F: FnOnce(&SysproxyManager, &mut DynProxyBackend) -> anyhow::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let ops = self.platform.sysproxy_ops.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let joined = tokio::task::spawn_blocking(move || {
            let mut guard = ops.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let SysproxyOps { mgr, backend } = &mut *guard;
            op(mgr, backend)
        })
        .await;
        match joined {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) => Err(AppError::from_anyhow(
                AppErrorKind::SystemProxyFailed,
                &err,
                &[&secret],
            )),
            Err(err) => Err(AppError::new(
                AppErrorKind::SystemProxyFailed,
                format!("system proxy task failed: {err}"),
            )),
        }
    }

    pub(crate) async fn reconcile_metadata_for_current_host(&mut self) -> Result<bool, AppError> {
        let host = if self.host.active_host == HostKind::Local {
            CommittedMetadataHost::Local
        } else {
            CommittedMetadataHost::Service
        };
        let paths = self.storage.paths.clone();
        let secret = self.storage.settings.controller_secret.clone();
        run_blocking_io(move || {
            subscription::reconcile_committed_metadata_for_host(&paths, host).map_err(|e| {
                AppError::with_secrets(AppErrorKind::StorageFailed, e.to_string(), &[&secret])
            })
        })
        .await
    }

    pub(crate) async fn try_start_scm_service_once(&mut self) {
        if self.host.injected_service_client || self.options.service_installed_override.is_some() {
            return;
        }
        let mgr = self.platform.service_manager.clone();
        let res = tokio::task::spawn_blocking(move || {
            let info = mgr
                .query_status(gpui_proxy_platform::privilege::SERVICE_NAME)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "service not installed".to_string())?;
            if info.state != ScmServiceState::Stopped {
                return Ok(());
            }
            mgr.start_service(gpui_proxy_platform::privilege::SERVICE_NAME)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .await;
        match res {
            Ok(Ok(())) => {}
            Ok(Err(msg)) if msg == "service not installed" => {}
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "SCM start_service for gpui-proxy-service failed")
            }
            Err(err) => tracing::warn!(error = %err, "SCM start task failed"),
        }
    }

    pub(crate) async fn close_system_proxy_for_switch(&mut self) -> Result<(), AppError> {
        self.set_system_proxy_inner_with_permission(false, true)
            .await?;
        if self.storage.settings.system_proxy_enabled {
            self.storage.settings.system_proxy_enabled = false;
            self.save_settings_to_disk(self.storage.settings.clone())
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn close_system_proxy_with_retries(&mut self) -> Result<(), AppError> {
        let mut last_err = None;
        for attempt in 0..4 {
            match self.close_system_proxy_for_switch().await {
                Ok(()) => {
                    self.refresh_sysproxy_snapshot().await;
                    return Ok(());
                }
                Err(err) => {
                    last_err = Some(err);
                    self.reload_settings_best_effort().await;
                    self.refresh_sysproxy_snapshot().await;
                    if attempt < 3 {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            AppError::new(
                AppErrorKind::SystemProxyFailed,
                "system proxy could not be confirmed disabled",
            )
        }))
    }

    pub(crate) async fn stop_local_for_switch(&mut self) -> Result<(), AppError> {
        let budget = self
            .options
            .host_switch_timeout
            .max(Duration::from_millis(100));
        self.stop_local_with_budget(budget).await
    }

    pub(crate) async fn start_local_target_for_switch(
        &mut self,
        backend: Arc<dyn CoreBackend>,
        input: CandidateInput,
    ) -> Result<CoreStatus, AppError> {
        let mut join = {
            let backend = backend.clone();
            tokio::spawn(async move { backend.start(input).await })
        };
        let deadline = TokioInstant::now() + self.options.host_switch_timeout;
        let start_result: Result<CoreStatus, AppError> = 'wait: loop {
            tokio::select! {
                biased;
                res = &mut join => {
                    break 'wait res
                        .map_err(|e| {
                            AppError::new(
                                AppErrorKind::HostSwitchFailed,
                                format!("local start task failed: {e}"),
                            )
                        })?
                        .map_err(|e: crate::backend::CandidateBackendError| {
                            AppError::from_supervisor(
                                &e.source,
                                &self.storage.settings.controller_secret,
                            )
                        });
                }
                _ = tokio::time::sleep(self.switch_poll_interval()) => {
                    if TokioInstant::now() >= deadline {
                        join.abort();
                        if let Err(err) = join.await {
                            let err = redact_text(
                                &err.to_string(),
                                &[&self.storage.settings.controller_secret],
                            );
                            tracing::warn!(error = %err, "aborted local start task join failed");
                        }
                        let stop_budget = self
                            .options
                            .host_switch_timeout
                            .min(Duration::from_secs(2));
                        match tokio::time::timeout(stop_budget, backend.stop()).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(stop_err)) => {
                                let stop_err = AppError::from_supervisor(
                                    &stop_err,
                                    &self.storage.settings.controller_secret,
                                );
                                tracing::warn!(error = %stop_err, "local target stop after start timeout failed");
                            }
                            Err(_) => {
                                tracing::warn!("local target stop after start timeout timed out");
                            }
                        }
                        break 'wait Err(AppError::new(
                            AppErrorKind::HostSwitchFailed,
                            "timed out waiting for local target core commit",
                        ));
                    }
                    let status = backend.status();
                    if status.pid.is_some()
                        && self.host.host_switch
                            .as_ref()
                            .map(|r| r.phase.order())
                            .unwrap_or(0)
                            < HostSwitchPhase::TargetStarted.order()
                    {
                        self.set_switch_phase(HostSwitchPhase::TargetStarted).await?;
                    }
                }
            }
        };
        let status = start_result?;
        if self
            .host
            .host_switch
            .as_ref()
            .map(|r| r.phase.order())
            .unwrap_or(0)
            < HostSwitchPhase::TargetStarted.order()
        {
            self.set_switch_phase(HostSwitchPhase::TargetStarted)
                .await?;
        }
        if !matches!(status.state, CoreState::Running { .. }) {
            return Err(AppError::new(
                AppErrorKind::HostSwitchFailed,
                "local target did not reach Running state",
            ));
        }
        Ok(status)
    }

    pub(crate) async fn restore_local_committed_or_bootstrap(
        &mut self,
        local: &Arc<dyn CoreBackend>,
        bootstrap_when_missing: bool,
    ) -> Result<CoreStatus, AppError> {
        let runtime_store_for_active = self.storage.runtime_store.clone();
        let has_active = run_blocking_io(move || {
            runtime_store_for_active
                .load_state()
                .map_err(|e| AppError::new(AppErrorKind::StorageFailed, e.to_string()))
        })
        .await
        .ok()
        .and_then(|s| s.active_config_generation)
        .is_some();
        if has_active {
            let (res, _) = run_with_core_events(None, local.restart()).await;
            return res.map_err(|e| {
                AppError::from_supervisor(&e, &self.storage.settings.controller_secret)
            });
        }
        if bootstrap_when_missing {
            let snap = self
                .load_settings_from_disk()
                .await?
                .core_settings_snapshot();
            let op_seq = self.allocate_persisted_op_seq().await?;
            let input = self
                .candidate_input(CandidateTarget::LocalEmergencyBootstrap, snap, op_seq)
                .await?;
            return local.start(input).await.map_err(|e| {
                AppError::from_supervisor(&e.source, &self.storage.settings.controller_secret)
            });
        }
        Err(AppError::new(
            AppErrorKind::CoreNotRunning,
            "ordinary host has no committed active configuration to restore",
        ))
    }

    pub(crate) async fn compensate_switch(
        &mut self,
        record: &HostSwitchRecord,
        reason: AppError,
        local_temp: Option<Arc<dyn CoreBackend>>,
    ) -> Result<(), AppError> {
        if record.to_host == HostKind::Service {
            if let Err(stop_err) = self.confirm_service_stopped(true).await {
                if self.fetch_service_status_once().await.is_err() {
                    return self
                        .rollback_from_service_unreachable(
                            record,
                            &reason,
                            &stop_err,
                            record.phase == HostSwitchPhase::Prepared,
                        )
                        .await;
                }
                return Err(stop_err);
            }
            let local = match self.host.local_core.clone() {
                Some(l) => l,
                None => self.build_local_backend().await?,
            };
            match self
                .restore_local_committed_or_bootstrap(&local, false)
                .await
            {
                Ok(st) if matches!(st.state, CoreState::Running { .. }) => {
                    self.drain_core_receiver(&local.events());
                    if let Err(proxy_err) = self.close_system_proxy_with_retries().await {
                        let err = AppError::new(
                            proxy_err.kind,
                            format!(
                                "{}; proxy coordination failed during rollback ({}); retaining host_switch",
                                reason.message, proxy_err.message
                            ),
                        );
                        self.record_recoverable_error(&err, Some(record.to_host));
                        return Err(err);
                    }
                    self.coordinate_local_commit_settings(&st, None, false)
                        .await?;
                    self.install_local_backend_arc(local);

                    let mut proxy_error = None;
                    if record.prev_system_proxy_enabled
                        && let Err(err) = self
                            .set_system_proxy_inner_with_permission(true, true)
                            .await
                    {
                        match self
                            .set_system_proxy_inner_with_permission(false, true)
                            .await
                        {
                            Ok(()) => proxy_error = Some(err),
                            Err(off_err) => {
                                self.storage.settings.system_proxy_enabled = true;
                                if let Err(save_err) = self
                                    .save_settings_to_disk(self.storage.settings.clone())
                                    .await
                                {
                                    tracing::error!(
                                        error = %save_err,
                                        "saving system_proxy_enabled=true during rollback failed"
                                    );
                                }
                                self.reload_settings_best_effort().await;
                                self.refresh_sysproxy_snapshot().await;
                                let combined = AppError::new(
                                    AppErrorKind::SystemProxyFailed,
                                    format!(
                                        "{}; prior system proxy reapply failed ({}) and disable failed ({}); retaining host_switch",
                                        reason.message, err.message, off_err.message
                                    ),
                                );
                                self.record_recoverable_error(&combined, Some(record.to_host));
                                return Err(combined);
                            }
                        }
                    }
                    self.clear_host_switch().await?;
                    self.host.host_ownership_unconfirmed = false;
                    let detail = match &proxy_error {
                        Some(err) => format!(
                            "{reason_message}; local active restored but system proxy restore failed: {proxy_message}",
                            reason_message = reason.message,
                            proxy_message = err.message
                        ),
                        None => format!("{}; rolled back to ordinary active", reason.message),
                    };
                    let combined = AppError::new(reason.kind, detail);
                    self.record_recoverable_error(&combined, Some(record.to_host));
                    self.refresh_profiles_snapshot().await?;
                    self.refresh_core_snapshot();
                    self.refresh_settings_snapshot();
                    self.refresh_sysproxy_snapshot().await;
                    if let Err(err) = self.refresh_proxies_from_core().await {
                        tracing::warn!(error = %err, "proxy snapshot refresh failed");
                    }
                    self.reconcile_streams_and_polling().await;
                    self.publish();
                    return Ok(());
                }
                other => {
                    let detail = match other {
                        Ok(st) => format!("ordinary restore status was {:?}", st.state),
                        Err(err) => err.message,
                    };
                    return self
                        .enter_safe_stopped(record, &reason, Some(&detail))
                        .await;
                }
            }
        }

        if let Some(temp) = &local_temp
            && matches!(temp.status().state, CoreState::Running { .. })
        {
            match tokio::time::timeout(Duration::from_secs(10), temp.stop()).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    let err =
                        AppError::from_supervisor(&err, &self.storage.settings.controller_secret);
                    tracing::warn!(error = %err, "temporary local core stop failed during compensation");
                }
                Err(_) => {
                    tracing::warn!("temporary local core stop timed out during compensation");
                }
            }
        }
        let st = match self.query_and_record_service_status(false).await {
            Ok(st) => st,
            Err(status_err) => {
                return self
                    .rollback_to_local_with_service_unreachable(
                        record,
                        &reason,
                        &status_err,
                        local_temp,
                    )
                    .await;
            }
        };
        if record.phase == HostSwitchPhase::Prepared && is_service_tun_running(&st) {
            if let Some(temp) = &local_temp
                && !matches!(temp.status().state, CoreState::Stopped)
                && let Err(err) = temp.stop().await
            {
                let err = AppError::from_supervisor(&err, &self.storage.settings.controller_secret);
                tracing::warn!(error = %err, "temporary local core stop failed before compensation");
            }
            if let Err(proxy_err) = self.close_system_proxy_with_retries().await {
                let err = AppError::new(
                    proxy_err.kind,
                    format!(
                        "{}; proxy disable failed while keeping service host ({}); retaining host_switch",
                        reason.message, proxy_err.message
                    ),
                );
                self.record_recoverable_error(&err, Some(record.to_host));
                return Err(err);
            }
            let mut settings = self.load_settings_from_disk().await?;
            set_tun_enabled_setting(&mut settings, true);
            settings.system_proxy_enabled = false;
            self.save_settings_to_disk(settings.clone()).await?;
            self.storage.settings = settings;
            self.install_service_backend(st)?;
            self.clear_host_switch().await?;
            self.host.host_ownership_unconfirmed = false;
            let combined = AppError::new(
                reason.kind,
                format!(
                    "{}; remained on the healthy service TUN host",
                    reason.message
                ),
            );
            self.record_recoverable_error(&combined, Some(record.to_host));
            self.reconcile_streams_and_polling().await;
            self.publish();
            return Ok(());
        }

        if let Err(stop_err) = self.confirm_service_stopped(true).await {
            if self.fetch_service_status_once().await.is_err() {
                return self
                    .rollback_to_local_with_service_unreachable(
                        record, &reason, &stop_err, local_temp,
                    )
                    .await;
            }
            return Err(stop_err);
        }
        let local = match local_temp {
            Some(temp) => temp,
            None => self.local_backend_handle().await?,
        };
        match self
            .restore_local_committed_or_bootstrap(&local, true)
            .await
        {
            Ok(st) if matches!(st.state, CoreState::Running { .. }) => {
                let rx = local.events();
                self.drain_core_receiver(&rx);
                if let Err(proxy_err) = self.close_system_proxy_with_retries().await {
                    let err = AppError::new(
                        AppErrorKind::SystemProxyFailed,
                        format!(
                            "{}; local active restored but system proxy disable failed ({}); retaining host_switch and mode flags",
                            reason.message, proxy_err.message
                        ),
                    );
                    self.record_recoverable_error(&err, Some(record.to_host));
                    return Err(err);
                }
                self.coordinate_local_commit_settings(&st, None, false)
                    .await?;
                self.install_local_backend_arc(local);
                self.clear_host_switch().await?;
                self.host.host_ownership_unconfirmed = false;
                let combined = AppError::new(
                    reason.kind,
                    format!(
                        "{}; restored ordinary active/bootstrap with system proxy off",
                        reason.message
                    ),
                );
                self.record_recoverable_error(&combined, Some(record.to_host));
                self.refresh_profiles_snapshot().await?;
                self.refresh_core_snapshot();
                self.refresh_sysproxy_snapshot().await;
                if let Err(err) = self.refresh_proxies_from_core().await {
                    tracing::warn!(error = %err, "proxy snapshot refresh failed");
                }
                self.reconcile_streams_and_polling().await;
                self.publish();
                Ok(())
            }
            other => {
                let detail = match other {
                    Ok(st) => format!("ordinary fallback status was {:?}", st.state),
                    Err(err) => err.message,
                };
                self.enter_safe_stopped(record, &reason, Some(&detail))
                    .await
            }
        }
    }

    pub(crate) async fn rollback_from_service_unreachable(
        &mut self,
        record: &HostSwitchRecord,
        reason: &AppError,
        service_err: &AppError,
        local_untouched: bool,
    ) -> Result<(), AppError> {
        let detail = format!(
            "{}; service unreachable during compensation ({}); host_switch cleared and safe state restored",
            reason.message, service_err.message
        );
        if local_untouched {
            if let Some(local) = self.host.local_core.clone() {
                self.install_local_backend_arc(local);
            } else {
                self.host.active_host = HostKind::Local;
            }
        } else {
            if let Some(local) = self.host.local_core.clone() {
                if let Err(err) = self
                    .stop_local_with_budget(Duration::from_millis(500))
                    .await
                {
                    tracing::warn!(error = %err, "stopping local core during rollback failed");
                }
                if let Err(err) = self.close_system_proxy_with_retries().await {
                    tracing::warn!(error = %err, "closing system proxy during rollback failed");
                }
                self.install_local_backend_arc(local);
            } else {
                self.host.active_host = HostKind::Local;
                self.host.core = None;
            }
            self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        }
        self.reload_settings_best_effort().await;
        if let Err(err) = self.clear_host_switch().await {
            self.record_recoverable_error(&err, Some(record.to_host));
        }
        self.host.host_ownership_unconfirmed = true;
        self.record_recoverable_error(&AppError::new(reason.kind, detail), Some(record.to_host));
        self.reconcile_streams_and_polling().await;
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }

    pub(crate) async fn run_service_shutdown_cleanup(
        &mut self,
        _finalize_core: bool,
    ) -> ShutdownReport {
        self.snapshot.phase = ActorPhase::ShuttingDown;
        self.reload_settings_best_effort().await;
        self.reset_transient_runtime_for_shutdown();
        let mut errors = Vec::new();
        let sysproxy_restored = self.restore_owned_system_proxy(&mut errors).await;
        if sysproxy_restored {
            self.storage.settings.system_proxy_enabled = false;
            if let Err(err) = self
                .save_settings_to_disk(self.storage.settings.clone())
                .await
            {
                errors.push(err);
            }
        }

        let keep_running = self.service_keep_running_on_exit();
        let mut core_clean = true;
        let core_stopped = if keep_running {
            if let Some(client) = &self.host.service_client {
                client.close().await;
            }
            self.snapshot.service.connected = false;
            self.snapshot.service.connection = ServiceConnectionState::Disconnected;
            self.snapshot.service.reconnecting = false;
            false
        } else {
            match self.confirm_service_stopped(true).await {
                Ok(st) => {
                    if let Some(backend) = &self.host.service_core_backend {
                        backend.update_service_status(&st);
                    }
                    self.host.service_status_cache = Some(st.clone());
                    self.snapshot.core = CoreStatusSnapshot::from_service_status(&st);
                    self.apply_service_status_fields(&st);
                    true
                }
                Err(err) => {
                    core_clean = false;
                    errors.push(err);
                    false
                }
            }
        };

        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        self.refresh_host_snapshots();
        self.snapshot.tun.active = false;
        let pre_clean = core_clean && sysproxy_restored && errors.is_empty();
        if let Err(err) = self.write_last_exit_clean(pre_clean).await {
            errors.push(err);
        }
        let clean_exit = pre_clean && errors.is_empty();
        self.agent_status.flush_snapshot(&self.snapshot).await;
        ShutdownReport {
            core_stopped,
            sysproxy_restored,
            clean_exit,
            errors,
        }
    }
}

impl AppActorHandle {
    pub async fn toggle_system_proxy(&self) -> Result<bool, AppError> {
        self.execute_typed(AppCommand::ToggleSystemProxy, |out| match out {
            CommandOutcome::SystemProxyChanged { enabled } => Some(enabled),
            _ => None,
        })
        .await
    }
}
