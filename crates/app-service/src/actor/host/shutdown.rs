use super::*;

impl ActorState {
    pub(crate) async fn write_last_exit_clean(&mut self, clean: bool) -> Result<(), AppError> {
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
        self.storage
            .ui_state
            .write_fields(&[("last_exit_clean", json!(clean))])
            .await
    }

    pub(crate) fn persisted_host_switch_present(&self) -> bool {
        if self.storage.ui_state.is_poisoned() {
            return true;
        }
        match self.storage.ui_state.host_switch() {
            Ok(Some(record)) => {
                self.host.cleared_host_switch_operation_id.as_deref()
                    != Some(record.operation_id.as_str())
            }
            Ok(None) => false,
            Err(_) => true,
        }
    }

    pub(crate) fn install_service_backend(&mut self, st: ServiceStatus) -> Result<(), AppError> {
        self.bump_service_poll_epoch();
        let client = self.ensure_service_client()?;
        let tun_stack = tun_stack_setting(&self.storage.settings);
        let keep_running = self.service_keep_running_on_exit();
        let backend = match &self.host.service_core_backend {
            Some(existing) => {
                existing.update_service_status(&st);
                existing.set_tun_stack(tun_stack);
                existing.clone()
            }
            None => {
                let backend = Arc::new(ServiceCoreBackend::new(
                    client,
                    st.clone(),
                    tun_stack,
                    keep_running,
                ));
                self.host.service_core_backend = Some(backend.clone());
                backend
            }
        };
        self.host.core_events_rx = Some(backend.events());
        self.host.core = Some(backend);
        self.host.active_host = HostKind::Service;
        self.snapshot.core = CoreStatusSnapshot::from_service_status(&st);
        self.host.service_status_cache = Some(st.clone());
        self.host.service_installed = true;
        self.snapshot.service.installed = true;
        self.snapshot.service.connected = true;
        self.snapshot.service.connection = ServiceConnectionState::Connected;
        self.snapshot.service.reconnecting = false;
        self.apply_service_status_fields(&st);
        self.refresh_settings_snapshot();
        self.refresh_host_snapshots();
        Ok(())
    }

    pub(crate) fn install_local_backend_arc(&mut self, backend: Arc<dyn CoreBackend>) {
        self.bump_service_poll_epoch();
        self.host.core_events_rx = Some(backend.events());
        self.host.local_core = Some(backend.clone());
        self.host.core = Some(backend);
        self.host.active_host = HostKind::Local;
        self.refresh_core_snapshot();
        self.refresh_host_snapshots();
    }

    pub(crate) async fn fetch_service_status_once(&mut self) -> Result<ServiceStatus, AppError> {
        let client = self.ensure_service_client()?;
        let timeout_dur = self
            .options
            .service_status_timeout
            .max(Duration::from_millis(100));
        let result = tokio::time::timeout(timeout_dur, client.status()).await;
        self.bump_service_poll_epoch();
        match result {
            Ok(Ok(st)) => {
                self.record_service_status_success(&st);
                Ok(st)
            }
            Ok(Err(err)) => Err(AppError::from_service_api(
                AppErrorKind::ServiceUnavailable,
                &err,
            )),
            Err(_) => Err(AppError::new(
                AppErrorKind::ServiceUnavailable,
                "timed out querying service status",
            )),
        }
    }

    pub(crate) async fn complete_service_poll_from(&mut self, finished: ServicePollFinished) {
        if finished.id == 0 {
            self.schedule_next_service_poll();
            return;
        }
        if !self
            .host
            .active_service_poll
            .as_ref()
            .is_some_and(|p| p.id == finished.id && p.epoch == finished.epoch)
        {
            return;
        }
        self.host.active_service_poll = None;
        self.retry_cleared_host_switch_disk().await;
        self.apply_service_poll_outcome(finished.epoch, finished.outcome)
            .await;
        self.schedule_next_service_poll();
        self.sync_service_polling();
    }

    pub(crate) fn record_adoption_error(&mut self, err: &AppError) {
        let first = !self.host.adoption_failure_recorded;
        self.host.adoption_failure_recorded = true;
        self.host.host_ownership_unconfirmed = true;
        let clean = AppError::with_secrets(
            err.kind,
            &err.message,
            &[&self.storage.settings.controller_secret],
        );
        self.host.recoverable_error = Some(RecoverableErrorSnapshot {
            kind: clean.kind,
            message: clean.message.clone(),
            recoverable: true,
            target_host: None,
        });
        self.refresh_settings_snapshot();
        self.refresh_host_snapshots();
        if first {
            self.push_notification(
                NotificationLevel::Warning,
                format!("服务宿主接管已拒绝并保持未决状态：{}", clean.message),
                Some(clean.kind),
                None,
                None,
                None,
            );
        }
        self.publish();
    }

    pub(crate) async fn confirm_service_stopped(
        &mut self,
        issue_initial_stop: bool,
    ) -> Result<ServiceStatus, AppError> {
        let client = self.ensure_service_client()?;
        let budget = self
            .options
            .host_switch_timeout
            .max(Duration::from_millis(100));
        let deadline = TokioInstant::now() + budget;
        let mut last_err: Option<AppError> = None;
        let mut issued = false;
        let mut last_stop_at = TokioInstant::now() - Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(TokioInstant::now());
            if remaining.is_zero() {
                break;
            }
            if (!issued && issue_initial_stop)
                || (issued && last_stop_at.elapsed() >= Duration::from_millis(250))
            {
                let call_budget = remaining.min(Duration::from_secs(10));
                match tokio::time::timeout(call_budget, client.stop_core()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        last_err = Some(AppError::from_service_api(
                            AppErrorKind::HostSwitchFailed,
                            &err,
                        ));
                    }
                    Err(_) => {
                        last_err = Some(AppError::new(
                            AppErrorKind::HostSwitchFailed,
                            "timed out requesting service stop_core",
                        ));
                    }
                }
                issued = true;
                last_stop_at = TokioInstant::now();
            }

            match self.fetch_service_status_once().await {
                Ok(st) => {
                    if st.state == ServiceCoreState::Stopped
                        && st.pid.is_none()
                        && !st.desired_running
                    {
                        return Ok(st);
                    }
                }
                Err(err) => last_err = Some(err),
            }

            let now = TokioInstant::now();
            if now >= deadline {
                break;
            }
            let sleep_for = self
                .switch_poll_interval()
                .min(deadline.saturating_duration_since(now));
            tokio::time::sleep(sleep_for).await;
        }

        Err(last_err.unwrap_or_else(|| {
            AppError::new(
                AppErrorKind::HostSwitchFailed,
                "service core did not confirm stopped/desired_running=false and TUN release",
            )
        }))
    }

    pub(crate) async fn switch_tun_inner_mode(
        &mut self,
        enabled: bool,
        op_seq: u64,
        force: bool,
    ) -> Result<(), AppError> {
        self.storage.ui_state.reload().await?;
        if let Some(disk_record) = self.storage.ui_state.host_switch()? {
            self.host.host_switch = Some(disk_record.clone());
            self.snapshot.host_switch = Some(disk_record);
            self.refresh_host_snapshots();
            self.publish();
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "a host switch is still pending reconciliation; retry or recover startup first",
            ));
        }

        self.storage.settings = self.load_settings_from_disk().await?;
        let target_host = if enabled {
            HostKind::Service
        } else {
            HostKind::Local
        };
        let target_tun = enabled;

        if !force {
            if target_host == HostKind::Local && self.host.active_host == HostKind::Local {
                let cached_service_busy = self
                    .host
                    .service_status_cache
                    .as_ref()
                    .is_some_and(|st| st.desired_running || is_service_tun_running(st));
                if !self.host.host_ownership_unconfirmed && !cached_service_busy {
                    if tun_enabled_setting(&self.storage.settings) {
                        let mut settings = self.storage.settings.clone();
                        set_tun_enabled_setting(&mut settings, false);
                        settings.system_proxy_enabled = self.storage.settings.system_proxy_enabled;
                        self.save_settings_to_disk(settings.clone()).await?;
                        self.storage.settings = settings;
                    }
                    self.host.recoverable_error = None;
                    self.host.last_failed_switch_target = None;
                    self.refresh_settings_snapshot();
                    self.refresh_host_snapshots();
                    self.publish();
                    return Ok(());
                }
                if self.host.host_ownership_unconfirmed {
                    let stopped = match self.confirm_service_stopped(true).await {
                        Ok(st) => st,
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "set_tun_enabled(false) could not confirm service stopped with unconfirmed ownership"
                            );
                            self.record_recoverable_error(&err, None);
                            return Err(err);
                        }
                    };
                    self.host.host_ownership_unconfirmed = false;
                    self.host.service_status_cache = Some(stopped);
                    if tun_enabled_setting(&self.storage.settings) {
                        let mut settings = self.storage.settings.clone();
                        set_tun_enabled_setting(&mut settings, false);
                        settings.system_proxy_enabled = self.storage.settings.system_proxy_enabled;
                        self.save_settings_to_disk(settings.clone()).await?;
                        self.storage.settings = settings;
                    }
                    self.host.recoverable_error = None;
                    self.host.last_failed_switch_target = None;
                    self.refresh_settings_snapshot();
                    self.refresh_host_snapshots();
                    self.publish();
                    return Ok(());
                }
            }
            if target_host == HostKind::Service
                && self.host.active_host == HostKind::Service
                && tun_enabled_setting(&self.storage.settings)
                && let Ok(st) = self.fetch_service_status_once().await
                && st.state == ServiceCoreState::Running
            {
                self.install_service_backend(st)?;
                self.refresh_host_snapshots();
                self.publish();
                return Ok(());
            }
        }

        if target_host == HostKind::Service {
            self.recompute_service_installed().await;
            if !self.host.service_installed {
                let err = AppError::new(
                    AppErrorKind::ServiceNotInstalled,
                    "TUN service is not installed; run the elevated service installer to enable TUN",
                );
                self.record_recoverable_error(&err, Some(HostKind::Service));
                return Err(err);
            }
        }

        if self.host.active_host == target_host && force {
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
            let status = self.apply_candidate(input).await?;
            self.coordinate_local_commit_settings(&status, None, target_tun)
                .await?;
            if target_host == HostKind::Service {
                let fetched = self.fetch_service_status_once().await?;
                self.install_service_backend(fetched)?;
            }
            self.host.recoverable_error = None;
            self.host.last_failed_switch_target = None;
            self.refresh_host_snapshots();
            self.publish();
            return Ok(());
        }

        self.cancel_active_auto_refresh();
        self.cancel_background_downloads(AppError::new(
            AppErrorKind::HostSwitchInProgress,
            "host switch preempted in-flight manual subscription download",
        ));
        let from_host = if target_host == HostKind::Service {
            HostKind::Local
        } else {
            HostKind::Service
        };
        let prev_system_proxy_enabled = self.storage.settings.system_proxy_enabled;
        let record = HostSwitchRecord {
            operation_id: Uuid::new_v4().to_string(),
            from_host,
            to_host: target_host,
            phase: HostSwitchPhase::Prepared,
            prev_system_proxy_enabled,
        };
        self.host.cleared_host_switch_operation_id = None;
        self.persist_host_switch_disk(Some(&record)).await?;
        self.host.host_switch = Some(record.clone());
        self.bump_service_poll_epoch();
        self.snapshot.host_switch = Some(record.clone());
        self.notify_phase_observed(HostSwitchPhase::Prepared);
        self.host.host_ownership_unconfirmed = true;
        self.refresh_host_snapshots();
        self.publish();

        let mut forward = ForwardContext::default();
        match self.run_forward_switch(&record, op_seq, &mut forward).await {
            Ok(()) => {
                self.host.host_ownership_unconfirmed = false;
                self.host.recoverable_error = None;
                self.host.last_failed_switch_target = None;
                self.refresh_host_snapshots();
                self.publish();
                Ok(())
            }
            Err(reason) => {
                let current_record = self
                    .host
                    .host_switch
                    .clone()
                    .unwrap_or_else(|| record.clone());
                let comp = self
                    .compensate_switch(&current_record, reason.clone(), forward.local_backend)
                    .await;
                match comp {
                    Ok(()) => {
                        self.publish();
                        Err(reason)
                    }
                    Err(comp_err) => {
                        self.record_recoverable_error(&comp_err, Some(target_host));
                        let combined = AppError::new(
                            reason.kind,
                            format!(
                                "{}; compensation did not complete: {}",
                                reason.message, comp_err.message
                            ),
                        );
                        Err(combined)
                    }
                }
            }
        }
    }

    pub(crate) async fn rollback_to_local_with_service_unreachable(
        &mut self,
        record: &HostSwitchRecord,
        reason: &AppError,
        service_err: &AppError,
        local_temp: Option<Arc<dyn CoreBackend>>,
    ) -> Result<(), AppError> {
        if let Some(temp) = &local_temp
            && !matches!(temp.status().state, CoreState::Stopped)
        {
            match tokio::time::timeout(Duration::from_secs(2), temp.stop()).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    let err =
                        AppError::from_supervisor(&err, &self.storage.settings.controller_secret);
                    tracing::warn!(error = %err, "temporary local stop in unreachable rollback failed");
                }
                Err(_) => {
                    tracing::warn!("temporary local stop timed out in unreachable rollback");
                }
            }
        }
        if let Ok(local) = self.local_backend_handle().await {
            self.install_local_backend_arc(local);
        } else {
            self.host.active_host = HostKind::Local;
            self.host.core = None;
        }
        self.host.host_ownership_unconfirmed = true;
        self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        let detail = format!(
            "{}; service unreachable during rollback ({}); host_switch cleared, local core kept stopped and system proxy guarded until service status confirmed",
            reason.message, service_err.message
        );
        if let Err(err) = self.clear_host_switch().await {
            self.record_recoverable_error(&err, Some(record.to_host));
        }
        self.record_recoverable_error(&AppError::new(reason.kind, detail), Some(record.to_host));
        self.reconcile_streams_and_polling().await;
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }

    pub(crate) async fn enter_safe_stopped(
        &mut self,
        record: &HostSwitchRecord,
        reason: &AppError,
        extra: Option<&str>,
    ) -> Result<(), AppError> {
        let local = match self.local_backend_handle().await {
            Ok(local) => local,
            Err(err) => {
                let err = AppError::new(
                    reason.kind,
                    format!(
                        "{}; safe-stop backend unavailable: {}",
                        reason.message, err.message
                    ),
                );
                self.record_recoverable_error(&err, Some(record.to_host));
                return Err(err);
            }
        };
        let local_budget = self
            .options
            .host_switch_timeout
            .max(Duration::from_millis(100));
        let stop_attempt = self.stop_local_with_budget(local_budget).await;
        let st = local.status();
        let confirmed_exit = match &stop_attempt {
            Ok(()) => true,
            Err(_) => Self::local_exit_confirmed(&st),
        };
        if !confirmed_exit {
            let detail = match stop_attempt {
                Ok(()) => format!("local status remains {:?}", st.state),
                Err(stop_err) => stop_err.message,
            };
            let err = AppError::new(
                reason.kind,
                format!(
                    "{}; local process exit is unconfirmed (state {:?}, pid {:?}, {}) — retaining host_switch{}",
                    reason.message,
                    st.state,
                    st.pid,
                    detail,
                    extra.map(|e| format!(" ({e})")).unwrap_or_default()
                ),
            );
            self.record_recoverable_error(&err, Some(record.to_host));
            self.refresh_sysproxy_snapshot().await;
            self.publish();
            return Err(err);
        }

        if let Err(proxy_err) = self.close_system_proxy_with_retries().await {
            self.reload_settings_best_effort().await;
            self.refresh_settings_snapshot();
            self.refresh_sysproxy_snapshot().await;
            let err = AppError::new(
                AppErrorKind::SystemProxyFailed,
                format!(
                    "{}; system proxy could not be coordinated off ({}); retaining host_switch and prior persisted flags{}",
                    reason.message,
                    proxy_err.message,
                    extra.map(|e| format!(" ({e})")).unwrap_or_default()
                ),
            );
            self.record_recoverable_error(&err, Some(record.to_host));
            self.publish();
            return Err(err);
        }

        let mut settings = self.load_settings_from_disk().await?;
        set_tun_enabled_setting(&mut settings, false);
        settings.system_proxy_enabled = false;
        if let Err(err) = self.save_settings_to_disk(settings.clone()).await {
            self.record_recoverable_error(&err, Some(record.to_host));
            return Err(err);
        }
        self.storage.settings = settings;
        self.install_local_backend_arc(local);
        let secret = self.storage.settings.controller_secret.clone();
        self.snapshot.core = CoreStatusSnapshot::from_core_status(&st, &secret);
        self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        if let Err(err) = self.clear_host_switch().await {
            self.record_recoverable_error(&err, Some(record.to_host));
            return Err(err);
        }
        self.host.host_ownership_unconfirmed = false;
        self.host.adoption_failure_recorded = false;
        let detail = extra
            .map(|e| format!("{}; {}; entered safe stopped state", reason.message, e))
            .unwrap_or_else(|| format!("{}; entered safe stopped state", reason.message));
        self.record_recoverable_error(&AppError::new(reason.kind, detail), Some(record.to_host));
        self.reconcile_streams_and_polling().await;
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        self.publish();
        Ok(())
    }

    pub(crate) async fn ensure_local_start_allowed(&mut self) -> Result<(), AppError> {
        if self.host.host_switch.is_some() || self.persisted_host_switch_present() {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "cannot start local core while host_switch is pending",
            ));
        }
        if self.host.host_ownership_unconfirmed && self.host.service_installed {
            return Err(AppError::new(
                AppErrorKind::ServiceUnavailable,
                "service core state is unconfirmed; refusing to start a local core",
            ));
        }
        if self.host.service_installed || self.host.service_client.is_some() {
            match self.fetch_service_status_once().await {
                Ok(st) => {
                    self.host.host_ownership_unconfirmed = false;
                    if st.desired_running
                        || st.pid.is_some()
                        || matches!(
                            st.state,
                            ServiceCoreState::Running
                                | ServiceCoreState::Starting
                                | ServiceCoreState::Restarting
                        )
                    {
                        return Err(AppError::new(
                            AppErrorKind::CoreAlreadyRunning,
                            "service core is running or desired_running=true; use set_tun_enabled to switch hosts",
                        ));
                    }
                    if tun_enabled_setting(&self.storage.settings) {
                        return Err(AppError::new(
                            AppErrorKind::CoreAlreadyRunning,
                            "TUN mode is selected; use set_tun_enabled(false) to switch to ordinary mode",
                        ));
                    }
                }
                Err(err) => {
                    if self.scm_service_stopped_hint().await {
                        self.host.host_ownership_unconfirmed = false;
                        return Ok(());
                    }
                    self.host.host_ownership_unconfirmed = true;
                    return Err(AppError::new(
                        AppErrorKind::ServiceUnavailable,
                        format!("cannot confirm service core is stopped: {}", err.message),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl AppActorHandle {
    pub async fn set_tun_stack(&self, stack: impl Into<String>) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::SetTunStack {
            stack: stack.into(),
        })
        .await
        .map(|_| ())
    }
}
