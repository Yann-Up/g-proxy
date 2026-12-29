use super::*;
use core_manager::settings::CoreSettingsSnapshot as LocalCoreSettingsSnapshot;
use gpui_proxy_platform::privilege::ServiceState as ScmServiceState;

#[cfg(test)]
mod poll_tests;
mod reconcile;
mod service_sync;
mod shutdown;
mod switch;

pub use self::service_sync::{
    ActiveServicePoll, ServicePollFinished, from_service_core_snapshot, is_service_tun_running,
    next_service_poll_output,
};

pub use self::switch::{ForwardContext, forward_semantic_candidate_blocking};

impl ActorState {
    pub(crate) async fn persist_host_switch_disk(
        &mut self,
        record: Option<&HostSwitchRecord>,
    ) -> Result<(), AppError> {
        #[cfg(test)]
        if record.is_none()
            && self
                .options
                .fail_host_switch_clears
                .try_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |n| n.checked_sub(1),
                )
                .is_ok()
        {
            return Err(AppError::new(
                AppErrorKind::StorageFailed,
                "injected host_switch clear persistence failure",
            ));
        }
        let value = match record {
            Some(record) => serde_json::to_value(record)
                .map_err(|e| AppError::new(AppErrorKind::StorageFailed, e.to_string()))?,
            None => Value::Null,
        };
        self.storage
            .ui_state
            .write_fields(&[("host_switch", value)])
            .await
    }

    pub(crate) fn notify_phase_observed(&self, phase: HostSwitchPhase) {
        #[cfg(test)]
        if let Some(observer) = &self.options.host_switch_phase_observer {
            observer(phase);
        }
        let _ = phase;
    }

    pub(crate) fn ensure_service_client(&mut self) -> Result<Arc<dyn ServiceClient>, AppError> {
        if let Some(client) = &self.host.service_client {
            self.host.service_client_initialized = true;
            return Ok(client.clone());
        }
        let options = self
            .options
            .service_transport_options
            .clone()
            .unwrap_or_default();
        let transport = ServiceTransport::with_options(options)
            .map_err(|e| AppError::from_service_api(AppErrorKind::ServiceUnavailable, &e))?;
        let client = service_client_from_transport(transport);
        self.host.service_client = Some(client.clone());
        self.host.service_client_initialized = true;
        Ok(client)
    }

    pub(crate) async fn recompute_service_installed(&mut self) -> bool {
        if let Some(override_value) = self.options.service_installed_override {
            self.host.service_installed = override_value;
        } else if self.host.injected_service_client {
            self.host.service_installed = true;
        } else {
            let mgr = self.platform.service_manager.clone();
            self.host.service_installed = tokio::task::spawn_blocking(move || {
                mgr.query_status(gpui_proxy_platform::privilege::SERVICE_NAME)
                    .ok()
                    .flatten()
                    .is_some()
            })
            .await
            .unwrap_or(false);
        }
        self.refresh_host_snapshots();
        self.host.service_installed
    }

    pub(crate) async fn operation_status_bounded(
        &mut self,
        operation_id: Uuid,
    ) -> Result<service_ipc::OperationStatusReport, AppError> {
        let client = self.ensure_service_client()?;
        let timeout_dur = self
            .options
            .service_status_timeout
            .max(Duration::from_millis(100));
        match tokio::time::timeout(timeout_dur, client.operation_status(operation_id)).await {
            Ok(Ok(report)) => Ok(report),
            Ok(Err(err)) => Err(AppError::from_service_api(
                AppErrorKind::ServiceUnavailable,
                &err,
            )),
            Err(_) => Err(AppError::new(
                AppErrorKind::ServiceUnavailable,
                "timed out querying service operation_status",
            )),
        }
    }

    pub(crate) async fn reconnect_service_inner(&mut self) -> Result<(), AppError> {
        self.recompute_service_installed().await;
        if !self.host.service_installed {
            let err = AppError::new(
                AppErrorKind::ServiceNotInstalled,
                "TUN service is not installed; run the elevated service installer first",
            );
            self.record_recoverable_error(&err, self.host.last_failed_switch_target);
            return Err(err);
        }
        self.snapshot.service.connection = ServiceConnectionState::Reconnecting;
        self.snapshot.service.reconnecting = true;
        self.publish();
        let client = self.ensure_service_client()?;
        client.close().await;
        let budget = self
            .options
            .host_switch_reconcile_timeout
            .max(Duration::from_secs(2));
        let deadline = TokioInstant::now() + budget;
        let last_err: AppError = loop {
            match self.fetch_service_status_once().await {
                Ok(st) => {
                    if self.host.active_host == HostKind::Local
                        && self.host.host_switch.is_none()
                        && (st.desired_running
                            || matches!(
                                st.state,
                                ServiceCoreState::Starting
                                    | ServiceCoreState::Running
                                    | ServiceCoreState::Restarting
                            ))
                    {
                        self.adopt_service_host_fail_closed(st.clone()).await?;
                    } else {
                        self.host.host_ownership_unconfirmed = self.host.host_switch.is_some();
                    }
                    if self.host.active_host == HostKind::Service
                        && st.state == ServiceCoreState::Running
                    {
                        let st_gen = st.core_generation.map(|g| g.to_string());
                        self.install_service_backend(st)?;
                        if self.snapshot.proxies.core_generation.as_deref() != st_gen.as_deref()
                            && let Err(err) = self.refresh_proxies_from_core().await
                        {
                            tracing::warn!(error = %err, "proxy snapshot refresh failed");
                        }
                        self.reconcile_streams_and_polling().await;
                    }
                    if self.persisted_host_switch_present() || self.host.host_switch.is_some() {
                        self.reconcile_startup_hosts().await?;
                    }
                    if self
                        .host
                        .service_status_cache
                        .as_ref()
                        .is_some_and(|s| !matches!(s.state, ServiceCoreState::Crashed))
                    {
                        self.snapshot.service.reconnecting = false;
                        self.snapshot.service.connection = ServiceConnectionState::Connected;
                    }
                    if let Some(rec) = &self.host.recoverable_error
                        && SERVICE_DISCONNECT_ERROR_KINDS.contains(&rec.kind)
                        && self.host.host_switch.is_none()
                        && rec.target_host.is_none()
                    {
                        self.host.recoverable_error = None;
                    }
                    self.refresh_host_snapshots();
                    self.publish();
                    return Ok(());
                }
                Err(err) => {
                    if TokioInstant::now() >= deadline {
                        break err;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        };
        let err = AppError::new(
            AppErrorKind::ServiceReconnectFailed,
            format!("failed to reconnect to the service: {}", last_err.message),
        );
        self.record_service_disconnected(&err.message);
        self.record_recoverable_error(&err, self.host.last_failed_switch_target);
        Err(err)
    }

    pub(crate) async fn reconcile_startup_hosts(&mut self) -> Result<(), AppError> {
        self.storage.settings = self.load_settings_from_disk().await?;
        self.storage.ui_state.reload().await?;
        let disk_switch = self.storage.ui_state.host_switch()?;
        self.host.host_switch = disk_switch.clone();
        self.snapshot.host_switch = disk_switch.clone();
        self.recompute_service_installed().await;

        if self.host.service_installed
            || disk_switch.is_some()
            || self.host.service_client.is_some()
        {
            match self.fetch_service_status_once().await {
                Ok(_) => {
                    if disk_switch.is_none() {
                        self.host.host_ownership_unconfirmed = false;
                    }
                }
                Err(err) => {
                    self.record_service_disconnected(&err.message);
                    self.host.host_ownership_unconfirmed = disk_switch.is_some()
                        || (self.host.service_installed && !self.scm_service_stopped_hint().await);
                    if let Some(client) = &self.host.service_client {
                        client.close().await;
                    }
                    if disk_switch.is_none() && !self.host.host_ownership_unconfirmed {
                        // SCM confirms the service process is stopped, so ordinary host is safe.
                    } else if let Some(record) = disk_switch {
                        self.record_recoverable_error(&err, Some(record.to_host));
                        self.refresh_host_snapshots();
                        self.publish();
                        return Err(err);
                    } else {
                        self.refresh_host_snapshots();
                        self.publish();
                        return Ok(());
                    }
                }
            }
        } else {
            self.host.host_ownership_unconfirmed = false;
        }

        if let Some(record) = disk_switch {
            self.host.host_ownership_unconfirmed = true;
            match self.reconcile_persisted_host_switch(record).await {
                Ok(()) => {
                    self.host.host_switch_sysproxy_reconciled = true;
                    self.refresh_host_snapshots();
                    self.publish();
                    Ok(())
                }
                Err(err) => {
                    self.host.host_ownership_unconfirmed = true;
                    self.record_recoverable_error(
                        &err,
                        self.host.host_switch.as_ref().map(|r| r.to_host),
                    );
                    self.refresh_host_snapshots();
                    self.publish();
                    Err(err)
                }
            }
        } else {
            self.host.host_ownership_unconfirmed = false;
            let service_active = self.host.service_status_cache.as_ref().is_some_and(|st| {
                st.desired_running
                    || matches!(
                        st.state,
                        ServiceCoreState::Starting
                            | ServiceCoreState::Running
                            | ServiceCoreState::Restarting
                    )
            });
            if let Some(st) = self.host.service_status_cache.clone()
                && (service_active || tun_enabled_setting(&self.storage.settings))
            {
                self.adopt_service_host_fail_closed(st).await?;
            } else if self.host.active_host == HostKind::Local {
                if let Some(local) = self.host.local_core.clone() {
                    self.install_local_backend_arc(local);
                } else {
                    self.ensure_core_backend().await?;
                }
            } else {
                self.host.active_host = HostKind::Local;
                self.host.core = None;
                self.host.core_events_rx = None;
                if let Some(local) = self.host.local_core.clone() {
                    self.install_local_backend_arc(local);
                } else {
                    self.ensure_core_backend().await?;
                }
            }
            self.refresh_host_snapshots();
            self.publish();
            Ok(())
        }
    }

    pub(crate) fn drain_core_receiver(&self, rx: &async_channel::Receiver<CoreRuntimeEvent>) {
        for _ in 0..256 {
            if rx.try_recv().is_err() {
                break;
            }
        }
    }

    pub(crate) async fn adopt_service_host_fail_closed(
        &mut self,
        st: ServiceStatus,
    ) -> Result<(), AppError> {
        self.host.host_ownership_unconfirmed = true;
        let stop_budget = self
            .options
            .host_switch_timeout
            .min(Duration::from_secs(3))
            .max(Duration::from_millis(100));
        if let Err(stop_err) = self.stop_local_with_budget(stop_budget).await {
            let proxy_note = match self.close_system_proxy_with_retries().await {
                Ok(()) => String::new(),
                Err(proxy_err) => format!(
                    "; system proxy disable also failed (registry state kept unmasked): {}",
                    proxy_err.message
                ),
            };
            let err = AppError::new(
                stop_err.kind,
                format!(
                    "local core exit is unconfirmed; refusing service adoption: {}{proxy_note}",
                    stop_err.message
                ),
            );
            self.record_adoption_error(&err);
            return Err(err);
        }
        if let Err(proxy_err) = self.close_system_proxy_with_retries().await {
            let err = AppError::new(
                proxy_err.kind,
                format!(
                    "system proxy could not be safely disabled; refusing service adoption: {}",
                    proxy_err.message
                ),
            );
            self.record_adoption_error(&err);
            return Err(err);
        }
        self.install_service_backend(st)?;
        self.host.host_ownership_unconfirmed = false;
        if self.host.adoption_failure_recorded {
            self.host.adoption_failure_recorded = false;
            if self.host.host_switch.is_none() {
                self.host.recoverable_error = None;
            }
        }
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }

    pub(crate) async fn ensure_service_reachable_for_switch(&mut self) -> Result<(), AppError> {
        if self.fetch_service_status_once().await.is_ok() {
            return Ok(());
        }
        if let Some(client) = &self.host.service_client {
            client.close().await;
        }
        self.try_start_scm_service_once().await;
        let budget = self
            .options
            .host_switch_timeout
            .min(Duration::from_secs(10));
        let deadline = TokioInstant::now() + budget.max(Duration::from_millis(200));
        let last_err: AppError = loop {
            match self.fetch_service_status_once().await {
                Ok(_) => return Ok(()),
                Err(err) => {
                    if TokioInstant::now() >= deadline {
                        break err;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        };
        Err(last_err)
    }

    pub(crate) async fn retry_host_switch_inner(&mut self, op_seq: u64) -> Result<(), AppError> {
        self.storage.ui_state.reload().await?;
        let disk_record = self.storage.ui_state.host_switch()?;
        let target = disk_record
            .as_ref()
            .map(|r| r.to_host)
            .or(self.host.last_failed_switch_target)
            .or_else(|| self.host.host_switch.as_ref().map(|r| r.to_host))
            .unwrap_or(if self.host.active_host == HostKind::Service {
                HostKind::Local
            } else {
                HostKind::Service
            });

        if disk_record.is_some()
            || self.host.host_switch.is_some()
            || self.persisted_host_switch_present()
        {
            self.reconcile_startup_hosts().await?;
            if self.host.host_switch.is_some() || self.persisted_host_switch_present() {
                return Err(AppError::new(
                    AppErrorKind::HostSwitchInProgress,
                    "host switch is still unresolved after reconciliation",
                ));
            }
            let already_done = match target {
                HostKind::Service => {
                    self.host.active_host == HostKind::Service
                        && tun_enabled_setting(&self.storage.settings)
                }
                HostKind::Local => {
                    self.host.active_host == HostKind::Local
                        && !tun_enabled_setting(&self.storage.settings)
                }
            };
            if already_done && self.host.last_failed_switch_target != Some(target) {
                return Ok(());
            }
        }

        self.switch_tun_inner_mode(target == HostKind::Service, op_seq, true)
            .await
    }

    pub(crate) fn reset_transient_runtime_for_shutdown(&mut self) {
        self.polling.next_poll_at = None;
        self.polling.next_auto_refresh_at = None;
        self.cancel_active_poll();
        self.cancel_active_auto_refresh();
        self.snapshot.visibility.connection_polling = false;
        self.host.shutdown_saved_streams = Some(self.streams_rt.enabled_config());
        self.streams_rt
            .stop_all(crate::snapshot::StreamConnectionStatus::Cancelled);
        for kind in StreamKind::ALL {
            *self.snapshot.streams.get_mut(kind) = self.streams_rt.summary(kind);
        }
        self.publish();
    }

    pub(crate) async fn run_unresolved_switch_shutdown_cleanup(&mut self) -> ShutdownReport {
        self.snapshot.phase = ActorPhase::ShuttingDown;
        self.reset_transient_runtime_for_shutdown();
        self.storage.ui_state.reload().await.ok();
        if let Ok(Some(disk_record)) = self.storage.ui_state.host_switch() {
            self.host.host_switch = Some(disk_record);
            self.snapshot.host_switch = self.host.host_switch.clone();
        }

        let mut errors = Vec::new();
        let shutdown_budget = self
            .options
            .host_switch_timeout
            .max(Duration::from_millis(100));
        let (local_exit_confirmed, local_status_snapshot) = if let Some(local) =
            self.host.local_core.clone().or_else(|| {
                if self.host.active_host == HostKind::Local {
                    self.host.core.clone()
                } else {
                    None
                }
            }) {
            let stop_result = self.stop_local_with_budget(shutdown_budget).await;
            let after = local.status();
            let confirmed = match &stop_result {
                Ok(()) => after.state == CoreState::Stopped && after.pid.is_none(),
                Err(_) => Self::local_exit_confirmed(&after),
            } && after.pid.is_none();
            if !confirmed {
                let stop_detail = match &stop_result {
                    Ok(()) => format!("local status after stop was {:?}", after.state),
                    Err(err) => err.message.clone(),
                };
                errors.push(AppError::new(
                        AppErrorKind::HostSwitchFailed,
                        format!(
                            "unresolved-switch shutdown could not confirm local process exit (state {:?}, pid {:?}): {stop_detail}; retaining settings flags and host_switch",
                            after.state, after.pid
                        ),
                    ));
            }
            (
                confirmed,
                Some(CoreStatusSnapshot::from_core_status(
                    &after,
                    &self.storage.settings.controller_secret,
                )),
            )
        } else {
            (true, None)
        };

        let service_stopped = match self.confirm_service_stopped(true).await {
            Ok(_) => true,
            Err(err) => {
                errors.push(AppError::new(
                    AppErrorKind::HostSwitchFailed,
                    format!(
                        "unresolved-switch shutdown could not confirm service stopped: {}",
                        err.message
                    ),
                ));
                false
            }
        };

        let sides_exit_confirmed = local_exit_confirmed && service_stopped;
        let mut proxy_errors = Vec::new();
        let sysproxy_restored = if sides_exit_confirmed {
            self.restore_owned_system_proxy(&mut proxy_errors).await
        } else {
            false
        };
        errors.extend(proxy_errors);
        let proxy_coordinated = sides_exit_confirmed && sysproxy_restored;

        let mut settings_saved = false;
        if proxy_coordinated {
            match self.load_settings_from_disk().await {
                Ok(mut settings) => {
                    settings.system_proxy_enabled = false;
                    set_tun_enabled_setting(&mut settings, false);
                    match self.save_settings_to_disk(settings.clone()).await {
                        Ok(()) => {
                            self.storage.settings = settings;
                            settings_saved = true;
                        }
                        Err(e) => errors.push(e),
                    }
                }
                Err(e) => errors.push(e),
            }
        } else {
            self.reload_settings_best_effort().await;
        }

        let mut cleared = false;
        if settings_saved && errors.is_empty() {
            match self.clear_host_switch().await {
                Ok(()) => cleared = true,
                Err(err) => errors.push(err),
            }
        }
        self.host.host_ownership_unconfirmed = !cleared;
        let pre_clean = proxy_coordinated
            && settings_saved
            && cleared
            && local_exit_confirmed
            && service_stopped
            && errors.is_empty();
        let write_clean_res = self.write_last_exit_clean(pre_clean).await;
        if let Err(err) = write_clean_res {
            errors.push(err);
        }
        let clean_exit = pre_clean && errors.is_empty();
        if clean_exit {
            self.host.recoverable_error = None;
            self.host.adoption_failure_recorded = false;
        } else if let Some(first) = errors.first() {
            let mut recoverable = first.clone();
            if recoverable.message.is_empty() {
                recoverable.message = "unresolved host switch cleanup did not complete".to_string();
            }
            self.host.recoverable_error = Some(RecoverableErrorSnapshot {
                kind: recoverable.kind,
                message: redact_text(
                    &recoverable.message,
                    &[&self.storage.settings.controller_secret],
                ),
                recoverable: true,
                target_host: self.host.host_switch.as_ref().map(|r| r.to_host),
            });
        }

        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        if let Some(local_snap) = local_status_snapshot
            && !local_exit_confirmed
            && self.host.active_host == HostKind::Local
        {
            self.snapshot.core = local_snap;
        } else {
            self.refresh_core_snapshot();
        }
        self.refresh_host_snapshots();
        self.agent_status.flush_snapshot(&self.snapshot).await;
        ShutdownReport {
            core_stopped: local_exit_confirmed && service_stopped,
            sysproxy_restored: proxy_coordinated,
            clean_exit,
            errors,
        }
    }
}
