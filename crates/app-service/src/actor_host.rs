use super::*;
use core_manager::settings::CoreSettingsSnapshot as LocalCoreSettingsSnapshot;
use gpui_proxy_platform::privilege::ServiceState as ScmServiceState;

const SERVICE_DISCONNECT_ERROR_KINDS: [AppErrorKind; 4] = [
    AppErrorKind::ServiceUnavailable,
    AppErrorKind::ServiceReconnectFailed,
    AppErrorKind::HostSwitchFailed,
    AppErrorKind::HostSwitchInProgress,
];

#[derive(Default)]
struct ForwardContext {
    input: Option<CandidateInput>,
    local_backend: Option<Arc<dyn CoreBackend>>,
}

fn from_service_core_snapshot(s: &service_ipc::CoreSettingsSnapshot) -> LocalCoreSettingsSnapshot {
    LocalCoreSettingsSnapshot {
        mixed_port: s.mixed_port,
        controller_port: s.controller_port,
        allow_lan: s.allow_lan,
        mode: s.mode.clone(),
        log_level: s.log_level.clone(),
    }
}

fn service_operation_state_name(state: OperationState) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{state:?}"))
}

fn is_service_tun_running(st: &ServiceStatus) -> bool {
    st.state == ServiceCoreState::Running && st.pid.is_some() && st.core_generation.is_some()
}

impl ActorState {
    pub(super) fn persisted_host_switch_present(&self) -> bool {
        if self.ui_state.is_poisoned() {
            return true;
        }
        match self.ui_state.host_switch() {
            Ok(Some(record)) => {
                self.cleared_host_switch_operation_id.as_deref()
                    != Some(record.operation_id.as_str())
            }
            Ok(None) => false,
            Err(_) => true,
        }
    }

    pub(super) async fn retry_cleared_host_switch_disk(&mut self) {
        let Some(cleared_id) = self.cleared_host_switch_operation_id.clone() else {
            return;
        };
        if let Ok(Some(record)) = self.ui_state.host_switch()
            && record.operation_id == cleared_id
            && self.persist_host_switch_disk(None).await.is_ok()
        {
            self.cleared_host_switch_operation_id = None;
        }
    }

    async fn persist_host_switch_disk(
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
        self.ui_state.write_fields(&[("host_switch", value)]).await
    }

    async fn clear_host_switch(&mut self) -> Result<(), AppError> {
        let cleared_id = self.host_switch.as_ref().map(|r| r.operation_id.clone());
        let persist_res = self.persist_host_switch_disk(None).await;
        self.host_switch = None;
        self.snapshot.host_switch = None;
        self.snapshot.tun.switching = false;
        match &persist_res {
            Ok(()) => self.cleared_host_switch_operation_id = None,
            Err(_) => {
                if cleared_id.is_some() {
                    self.cleared_host_switch_operation_id = cleared_id;
                }
            }
        }
        persist_res
    }

    async fn set_switch_phase(&mut self, phase: HostSwitchPhase) -> Result<(), AppError> {
        let mut record = self.host_switch.clone().ok_or_else(|| {
            AppError::new(
                AppErrorKind::HostSwitchFailed,
                "host_switch record is missing",
            )
        })?;
        if record.phase.order() > phase.order() {
            return Ok(());
        }
        record.phase = phase;
        self.persist_host_switch_disk(Some(&record)).await?;
        self.host_switch = Some(record.clone());
        self.snapshot.host_switch = Some(record);
        self.notify_phase_observed(phase);
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }

    fn notify_phase_observed(&self, phase: HostSwitchPhase) {
        #[cfg(test)]
        if let Some(observer) = &self.options.host_switch_phase_observer {
            observer(phase);
        }
        let _ = phase;
    }

    pub(super) fn refresh_host_snapshots(&mut self) {
        self.snapshot.active_host = self.active_host;
        self.snapshot.host_switch = self.host_switch.clone();
        self.snapshot.tun.enabled = tun_enabled_setting(&self.settings);
        self.snapshot.tun.stack = tun_stack_setting(&self.settings);
        self.snapshot.tun.switching = self.host_switch.is_some();
        self.snapshot.tun.active = self.active_host == HostKind::Service
            && self.snapshot.service.connected
            && self
                .service_status_cache
                .as_ref()
                .is_some_and(is_service_tun_running)
            && self
                .host_switch
                .as_ref()
                .map(|r| r.phase == HostSwitchPhase::Committed)
                .unwrap_or(true);
        self.snapshot.tun.last_error = self
            .recoverable_error
            .as_ref()
            .filter(|e| e.target_host.is_some() || e.kind == AppErrorKind::HostSwitchFailed)
            .map(|e| e.message.clone());
        self.snapshot.recoverable_error = self.recoverable_error.clone();
        self.snapshot.service.recoverable_error = self.recoverable_error.clone();
        self.snapshot.service.installed = self.service_installed;
        self.snapshot.service.install_required = !self.service_installed;
        self.snapshot.service.install_requirement = if self.service_installed {
            ServiceInstallRequirement::NotRequired
        } else {
            ServiceInstallRequirement::NotInstalled
        };
    }

    fn apply_service_status_fields(&mut self, st: &ServiceStatus) {
        let snapshot_core = CoreStatusSnapshot::from_service_status(st);
        self.snapshot.service.state = snapshot_core.state;
        self.snapshot.service.desired_running = st.desired_running;
        self.snapshot.service.tun_active = is_service_tun_running(st);
        self.snapshot.service.core_generation = snapshot_core.core_generation.clone();
        self.snapshot.service.active_config_generation =
            snapshot_core.active_config_generation.clone();
        self.snapshot.service.pid = st.pid;
        self.snapshot.service.mixed_port = st.actual_mixed_port;
        self.snapshot.service.controller_port = st.actual_controller_port;
        self.snapshot.service.last_error = st
            .last_error
            .as_ref()
            .map(|e| redact_text(e, &[&self.settings.controller_secret]));
        if let Some(last) = &st.last_operation {
            self.snapshot.service.last_operation_id = Some(last.operation_id.to_string());
            self.snapshot.service.last_operation_status =
                Some(service_operation_state_name(last.status));
        }
        if self.active_host == HostKind::Service {
            self.snapshot.core = snapshot_core.clone();
        }
    }

    fn record_service_disconnected(&mut self, message: &str) {
        self.snapshot.service.connected = false;
        self.snapshot.service.connection = if self.service_installed {
            ServiceConnectionState::Reconnecting
        } else {
            ServiceConnectionState::Disconnected
        };
        self.snapshot.service.reconnecting = self.service_installed;
        if self.active_host == HostKind::Service || self.host_switch.is_some() {
            self.snapshot.tun.active = false;
            self.snapshot.core.last_error = Some(message.to_string());
        }
    }

    pub(super) fn record_recoverable_error(
        &mut self,
        err: &AppError,
        target_host: Option<HostKind>,
    ) {
        let recoverable = !matches!(
            err.kind,
            AppErrorKind::ShuttingDown | AppErrorKind::ActorClosed
        );
        if target_host.is_some() {
            self.last_failed_switch_target = target_host;
        }
        let target_host = target_host.or(self.last_failed_switch_target);
        self.recoverable_error = Some(RecoverableErrorSnapshot {
            kind: err.kind,
            message: redact_text(&err.message, &[&self.settings.controller_secret]),
            recoverable,
            target_host,
        });
        self.refresh_host_snapshots();
        self.publish();
    }

    pub(super) fn install_service_backend(&mut self, st: ServiceStatus) -> Result<(), AppError> {
        let client = self.ensure_service_client()?;
        let tun_stack = tun_stack_setting(&self.settings);
        let keep_running = self.service_keep_running_on_exit();
        let backend = match &self.service_core_backend {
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
                self.service_core_backend = Some(backend.clone());
                backend
            }
        };
        self.core_events_rx = Some(backend.events());
        self.core = Some(backend);
        self.active_host = HostKind::Service;
        self.snapshot.core = CoreStatusSnapshot::from_service_status(&st);
        self.service_status_cache = Some(st.clone());
        self.service_installed = true;
        self.snapshot.service.installed = true;
        self.snapshot.service.connected = true;
        self.snapshot.service.connection = ServiceConnectionState::Connected;
        self.snapshot.service.reconnecting = false;
        self.apply_service_status_fields(&st);
        self.refresh_settings_snapshot();
        self.refresh_host_snapshots();
        Ok(())
    }

    fn install_local_backend_arc(&mut self, backend: Arc<dyn CoreBackend>) {
        self.core_events_rx = Some(backend.events());
        self.local_core = Some(backend.clone());
        self.core = Some(backend);
        self.active_host = HostKind::Local;
        self.refresh_core_snapshot();
        self.refresh_host_snapshots();
    }

    fn service_keep_running_on_exit(&self) -> bool {
        self.settings.service_keep_running_on_ui_exit
    }

    fn ensure_service_client(&mut self) -> Result<Arc<dyn ServiceClient>, AppError> {
        if let Some(client) = &self.service_client {
            self.service_client_initialized = true;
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
        self.service_client = Some(client.clone());
        self.service_client_initialized = true;
        Ok(client)
    }

    async fn scm_service_stopped_hint(&mut self) -> bool {
        if self.injected_service_client || self.options.service_installed_override.is_some() {
            return false;
        }
        let mgr = self.service_manager.clone();
        let res = tokio::task::spawn_blocking(move || {
            mgr.query_status(gpui_proxy_platform::privilege::SERVICE_NAME)
        })
        .await;
        match res {
            Ok(Ok(opt)) => opt.is_none_or(|info| info.state == ScmServiceState::Stopped),
            _ => false,
        }
    }

    async fn recompute_service_installed(&mut self) -> bool {
        if let Some(override_value) = self.options.service_installed_override {
            self.service_installed = override_value;
        } else if self.injected_service_client {
            self.service_installed = true;
        } else {
            let mgr = self.service_manager.clone();
            self.service_installed = tokio::task::spawn_blocking(move || {
                mgr.query_status(gpui_proxy_platform::privilege::SERVICE_NAME)
                    .ok()
                    .flatten()
                    .is_some()
            })
            .await
            .unwrap_or(false);
        }
        self.refresh_host_snapshots();
        self.service_installed
    }

    async fn fetch_service_status_once(&mut self) -> Result<ServiceStatus, AppError> {
        let client = self.ensure_service_client()?;
        let timeout_dur = self
            .options
            .service_status_timeout
            .max(Duration::from_millis(100));
        let result = tokio::time::timeout(timeout_dur, client.status()).await;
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

    fn record_service_status_success(&mut self, st: &ServiceStatus) {
        self.service_status_cache = Some(st.clone());
        self.service_installed = true;
        if let Some(backend) = &self.service_core_backend {
            backend.update_service_status(st);
        }
        if let Some(core) = &self.core {
            core.update_service_status(st);
        }
        self.snapshot.service.connected = true;
        self.snapshot.service.connection = ServiceConnectionState::Connected;
        self.snapshot.service.reconnecting = false;
        self.apply_service_status_fields(st);
    }

    pub(super) async fn query_and_record_service_status(
        &mut self,
        _reconnecting_hint: bool,
    ) -> Result<ServiceStatus, AppError> {
        self.fetch_service_status_once().await
    }

    async fn operation_status_bounded(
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

    async fn try_start_scm_service_once(&mut self) {
        if self.injected_service_client || self.options.service_installed_override.is_some() {
            return;
        }
        let mgr = self.service_manager.clone();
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

    pub(super) fn should_poll_service(&self) -> bool {
        self.snapshot.phase == ActorPhase::Ready
            && self.host_switch.is_none()
            && (self.service_installed
                || self.service_client.is_some()
                || self.active_host == HostKind::Service)
    }

    pub(super) fn sync_service_polling(&mut self) {
        let should = self.should_poll_service();
        if self.active_service_poll.is_some() && !should {
            self.cancel_active_service_poll();
        }
        if should {
            if self.active_service_poll.is_none() && self.next_service_poll_at.is_none() {
                self.next_service_poll_at = Some(TokioInstant::now());
            }
        } else {
            self.next_service_poll_at = None;
        }
    }

    pub(super) fn cancel_active_service_poll(&mut self) {
        if let Some(poll) = self.active_service_poll.take() {
            poll.cancel.cancel();
            poll.join.abort();
        }
    }

    pub(super) fn start_service_poll(&mut self) {
        if self.active_service_poll.is_some() || !self.should_poll_service() {
            self.sync_service_polling();
            return;
        }
        let client = match self.ensure_service_client() {
            Ok(client) => client,
            Err(_) => {
                self.schedule_next_service_poll();
                return;
            }
        };
        let timeout_dur = self
            .options
            .service_status_timeout
            .max(Duration::from_millis(100));
        self.next_service_poll_seq = self.next_service_poll_seq.saturating_add(1);
        let id = self.next_service_poll_seq;
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let (tx, result_rx) = oneshot::channel();
        let join = tokio::spawn(async move {
            let fut = tokio::time::timeout(timeout_dur, client.status());
            tokio::pin!(fut);
            let res = tokio::select! {
                biased;
                _ = task_cancel.cancelled() => return,
                r = &mut fut => match r {
                    Ok(Ok(st)) => Ok(st),
                    Ok(Err(err)) => Err(AppError::from_service_api(
                        AppErrorKind::ServiceUnavailable,
                        &err,
                    )),
                    Err(_) => Err(AppError::new(
                        AppErrorKind::ServiceUnavailable,
                        "timed out querying service status",
                    )),
                },
            };
            let _ = tx.send(res);
        });
        self.active_service_poll = Some(ActiveServicePoll {
            id,
            cancel,
            join,
            result_rx,
        });
        self.next_service_poll_at = None;
    }

    fn schedule_next_service_poll(&mut self) {
        if self.should_poll_service() && self.active_service_poll.is_none() {
            let interval = self
                .options
                .service_poll_interval
                .clamp(Duration::from_millis(50), Duration::from_secs(60));
            self.next_service_poll_at = Some(TokioInstant::now() + interval);
        } else {
            self.next_service_poll_at = None;
        }
    }

    pub(super) async fn complete_service_poll_from(&mut self, finished: ServicePollFinished) {
        if finished.id == 0 {
            self.schedule_next_service_poll();
            return;
        }
        if self
            .active_service_poll
            .as_ref()
            .is_some_and(|p| p.id != finished.id)
        {
            return;
        }
        if self.active_service_poll.is_some() {
            self.active_service_poll = None;
        }
        self.retry_cleared_host_switch_disk().await;
        self.apply_service_poll_outcome(finished.outcome).await;
        self.schedule_next_service_poll();
        self.sync_service_polling();
    }

    pub(super) async fn drain_finished_service_poll(&mut self) {
        let outcome = match self.active_service_poll.as_mut() {
            None => return,
            Some(poll) => match poll.result_rx.try_recv() {
                Ok(res) => Some(res),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => return,
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    let id = self.active_service_poll.as_ref().map(|p| p.id).unwrap_or(0);
                    self.complete_service_poll_from(ServicePollFinished { id, outcome: None })
                        .await;
                    return;
                }
            },
        };
        let id = self.active_service_poll.as_ref().map(|p| p.id).unwrap_or(0);
        self.complete_service_poll_from(ServicePollFinished { id, outcome })
            .await;
    }

    async fn apply_service_poll_outcome(
        &mut self,
        outcome: Option<Result<ServiceStatus, AppError>>,
    ) {
        if !self.should_poll_service()
            || self.host_switch.is_some()
            || self.persisted_host_switch_present()
        {
            return;
        }
        let Some(res) = outcome else {
            return;
        };
        let previous_gen = self
            .service_status_cache
            .as_ref()
            .and_then(|s| s.core_generation);
        let was_active_service = self.active_host == HostKind::Service;
        let was_connected = self.snapshot.service.connected;
        match res {
            Ok(st) => {
                self.record_service_status_success(&st);
                if self.host_switch.is_none() {
                    self.snapshot.service.reconnecting = false;
                }
                if was_active_service {
                    let generation_changed = previous_gen != st.core_generation;
                    match self.install_service_backend(st.clone()) {
                        Ok(()) => {
                            self.host_ownership_unconfirmed = false;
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
                } else if self.host_switch.is_none()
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
                } else if self.active_host == HostKind::Local {
                    self.host_ownership_unconfirmed = false;
                    self.refresh_host_snapshots();
                    self.publish();
                }
            }
            Err(err) => {
                self.service_status_cache = None;
                self.record_service_disconnected(&err.message);
                self.snapshot.service.reconnecting = was_connected || was_active_service;
                self.snapshot.service.connection = if self.snapshot.service.reconnecting {
                    ServiceConnectionState::Reconnecting
                } else {
                    ServiceConnectionState::Disconnected
                };
                self.snapshot.service.last_error = Some(err.message.clone());
                if let Some(client) = &self.service_client {
                    client.close().await;
                }
                self.publish();
            }
        }
    }

    pub(super) async fn reconnect_service_inner(&mut self) -> Result<(), AppError> {
        self.recompute_service_installed().await;
        if !self.service_installed {
            let err = AppError::new(
                AppErrorKind::ServiceNotInstalled,
                "TUN service is not installed; run the elevated service installer first",
            );
            self.record_recoverable_error(&err, self.last_failed_switch_target);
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
                    if self.active_host == HostKind::Local
                        && self.host_switch.is_none()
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
                        self.host_ownership_unconfirmed = self.host_switch.is_some();
                    }
                    if self.active_host == HostKind::Service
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
                    if self.persisted_host_switch_present() || self.host_switch.is_some() {
                        self.reconcile_startup_hosts().await?;
                    }
                    if self
                        .service_status_cache
                        .as_ref()
                        .is_some_and(|s| !matches!(s.state, ServiceCoreState::Crashed))
                    {
                        self.snapshot.service.reconnecting = false;
                        self.snapshot.service.connection = ServiceConnectionState::Connected;
                    }
                    if let Some(rec) = &self.recoverable_error
                        && SERVICE_DISCONNECT_ERROR_KINDS.contains(&rec.kind)
                        && self.host_switch.is_none()
                        && rec.target_host.is_none()
                    {
                        self.recoverable_error = None;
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
        self.record_recoverable_error(&err, self.last_failed_switch_target);
        Err(err)
    }

    pub(super) async fn refresh_service_status_command_inner(&mut self) -> Result<(), AppError> {
        self.recompute_service_installed().await;
        if !self.service_installed {
            self.refresh_host_snapshots();
            self.publish();
            return Ok(());
        }
        match self.fetch_service_status_once().await {
            Ok(st) => {
                if self.active_host == HostKind::Local
                    && self.host_switch.is_none()
                    && (st.desired_running
                        || matches!(
                            st.state,
                            ServiceCoreState::Starting
                                | ServiceCoreState::Running
                                | ServiceCoreState::Restarting
                        ))
                {
                    self.adopt_service_host_fail_closed(st).await?;
                    self.refresh_host_snapshots();
                    self.publish();
                    return Ok(());
                }
                if self.active_host == HostKind::Service {
                    self.install_service_backend(st)?;
                }
                self.host_ownership_unconfirmed = false;
                self.refresh_host_snapshots();
                self.publish();
                Ok(())
            }
            Err(err) => {
                self.record_service_disconnected(&err.message);
                if self.active_host == HostKind::Service || self.host_switch.is_some() {
                    self.record_recoverable_error(
                        &err,
                        self.host_switch.as_ref().map(|r| r.to_host),
                    );
                } else {
                    self.publish();
                }
                Err(err)
            }
        }
    }

    pub(super) async fn reconcile_startup_hosts(&mut self) -> Result<(), AppError> {
        self.settings = self.load_settings_from_disk().await?;
        self.ui_state.reload().await?;
        let disk_switch = self.ui_state.host_switch()?;
        self.host_switch = disk_switch.clone();
        self.snapshot.host_switch = disk_switch.clone();
        self.recompute_service_installed().await;

        if self.service_installed || disk_switch.is_some() || self.service_client.is_some() {
            match self.fetch_service_status_once().await {
                Ok(_) => {
                    if disk_switch.is_none() {
                        self.host_ownership_unconfirmed = false;
                    }
                }
                Err(err) => {
                    self.record_service_disconnected(&err.message);
                    self.host_ownership_unconfirmed = disk_switch.is_some()
                        || (self.service_installed && !self.scm_service_stopped_hint().await);
                    if let Some(client) = &self.service_client {
                        client.close().await;
                    }
                    if disk_switch.is_none() && !self.host_ownership_unconfirmed {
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
            self.host_ownership_unconfirmed = false;
        }

        if let Some(record) = disk_switch {
            self.host_ownership_unconfirmed = true;
            match self.reconcile_persisted_host_switch(record).await {
                Ok(()) => {
                    self.host_switch_sysproxy_reconciled = true;
                    self.refresh_host_snapshots();
                    self.publish();
                    Ok(())
                }
                Err(err) => {
                    self.host_ownership_unconfirmed = true;
                    self.record_recoverable_error(
                        &err,
                        self.host_switch.as_ref().map(|r| r.to_host),
                    );
                    self.refresh_host_snapshots();
                    self.publish();
                    Err(err)
                }
            }
        } else {
            self.host_ownership_unconfirmed = false;
            let service_active = self.service_status_cache.as_ref().is_some_and(|st| {
                st.desired_running
                    || matches!(
                        st.state,
                        ServiceCoreState::Starting
                            | ServiceCoreState::Running
                            | ServiceCoreState::Restarting
                    )
            });
            if let Some(st) = self.service_status_cache.clone()
                && (service_active || tun_enabled_setting(&self.settings))
            {
                self.adopt_service_host_fail_closed(st).await?;
            } else if self.active_host == HostKind::Local {
                if let Some(local) = self.local_core.clone() {
                    self.install_local_backend_arc(local);
                } else {
                    self.ensure_core_backend().await?;
                }
            } else {
                self.active_host = HostKind::Local;
                self.core = None;
                self.core_events_rx = None;
                if let Some(local) = self.local_core.clone() {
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

    async fn reconcile_persisted_host_switch(
        &mut self,
        record: HostSwitchRecord,
    ) -> Result<(), AppError> {
        let op_id = Uuid::parse_str(&record.operation_id).map_err(|_| {
            AppError::new(
                AppErrorKind::StorageFailed,
                "host_switch operation_id is invalid",
            )
        })?;
        self.host_switch = Some(record.clone());
        self.snapshot.host_switch = Some(record.clone());
        self.refresh_host_snapshots();
        self.publish();

        if record.to_host == HostKind::Service {
            let mut report = self.operation_status_bounded(op_id).await?;
            let deadline = TokioInstant::now() + self.options.host_switch_reconcile_timeout;
            while report.state == OperationState::InProgress {
                if TokioInstant::now() >= deadline {
                    let reason = AppError::new(
                        AppErrorKind::HostSwitchFailed,
                        "service target operation was still in progress after bounded startup reconciliation",
                    );
                    return self.compensate_switch(&record, reason, None).await;
                }
                tokio::time::sleep(self.switch_poll_interval()).await;
                report = self.operation_status_bounded(op_id).await?;
            }
            let st = self.query_and_record_service_status(false).await?;
            let committed_metadata_matches = st.committed.as_ref().is_some_and(|meta| {
                meta.operation_id
                    .to_string()
                    .eq_ignore_ascii_case(&record.operation_id)
            });
            let committed = matches!(
                report.state,
                OperationState::Committed | OperationState::Completed
            ) || (report.state == OperationState::NotFound
                && is_service_tun_running(&st)
                && committed_metadata_matches);

            if committed && is_service_tun_running(&st) {
                return self
                    .complete_service_target_after_reconcile(&record, st)
                    .await;
            }

            let reason = match &report.error {
                Some(service_err) => AppError::from_service_api(
                    AppErrorKind::HostSwitchFailed,
                    &ApiError::new(ApiErrorKind::Service {
                        code: service_err.code,
                        message: service_err.message.clone(),
                    }),
                ),
                None => AppError::new(
                    AppErrorKind::HostSwitchFailed,
                    format!(
                        "host switch target did not commit (operation state {:?}, phase {})",
                        report.state, record.phase
                    ),
                ),
            };
            return self.compensate_switch(&record, reason, None).await;
        }

        if let Err(err) = self.operation_status_bounded(op_id).await {
            tracing::warn!(
                operation_id = %op_id,
                error = %err,
                "operation_status query during local host switch reconcile failed"
            );
        }
        if record.phase == HostSwitchPhase::Committed {
            let st = self.query_and_record_service_status(false).await?;
            if is_service_tun_running(&st) || st.desired_running {
                self.confirm_service_stopped(true).await?;
            }
            let local = self.local_backend_handle().await?;
            let (res, _) = run_with_core_events(None, local.restart()).await;
            match res {
                Ok(status) if matches!(status.state, CoreState::Running { .. }) => {
                    self.coordinate_local_commit_settings(&status, None, false)
                        .await?;
                    self.drain_core_receiver(&local.events());
                    self.install_local_backend_arc(local);
                    self.clear_host_switch().await?;
                    self.host_ownership_unconfirmed = false;
                    self.recoverable_error = None;
                    self.last_failed_switch_target = None;
                    if let Err(err) = self.refresh_proxies_from_core().await {
                        tracing::warn!(error = %err, "proxy snapshot refresh failed");
                    }
                    self.reconcile_streams_and_polling().await;
                    self.refresh_host_snapshots();
                    self.publish();
                    return Ok(());
                }
                Ok(_) | Err(_) => {}
            }
        }

        let reason = AppError::new(
            AppErrorKind::HostSwitchFailed,
            format!(
                "interrupted ordinary target switch recovered at phase {}",
                record.phase
            ),
        );
        self.compensate_switch(&record, reason, None).await
    }

    async fn complete_service_target_after_reconcile(
        &mut self,
        record: &HostSwitchRecord,
        st: ServiceStatus,
    ) -> Result<(), AppError> {
        self.stop_local_for_switch().await?;
        self.close_system_proxy_for_switch().await?;
        if record.phase != HostSwitchPhase::Committed {
            self.set_switch_phase(HostSwitchPhase::Committed).await?;
        }
        let mut settings = self.load_settings_from_disk().await?;
        if let Some(meta) = &st.committed {
            let mut snap = from_service_core_snapshot(&meta.core_settings_snapshot);
            if let Some(port) = st.actual_mixed_port {
                snap.mixed_port = port;
            }
            if let Some(port) = st.actual_controller_port {
                snap.controller_port = port;
            }
            settings.apply_core_settings_snapshot(&snap);
            self.reconcile_profile_metadata(
                meta.profile_id.as_deref(),
                meta.source_revision.as_deref(),
            )
            .await?;
        }
        set_tun_enabled_setting(&mut settings, true);
        settings.system_proxy_enabled = false;
        self.save_settings_to_disk(settings.clone()).await?;
        self.settings = settings;
        self.install_service_backend(st)?;
        self.clear_host_switch().await?;
        self.host_ownership_unconfirmed = false;
        self.recoverable_error = None;
        self.last_failed_switch_target = None;
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        self.refresh_profiles_snapshot().await?;
        if let Err(err) = self.refresh_proxies_from_core().await {
            tracing::warn!(error = %err, "proxy snapshot refresh failed");
        }
        self.reconcile_streams_and_polling().await;
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }

    fn switch_poll_interval(&self) -> Duration {
        self.options
            .host_switch_poll_interval
            .clamp(Duration::from_millis(10), Duration::from_secs(1))
    }

    fn drain_core_receiver(&self, rx: &async_channel::Receiver<CoreRuntimeEvent>) {
        for _ in 0..256 {
            if rx.try_recv().is_err() {
                break;
            }
        }
    }

    async fn local_backend_handle(&mut self) -> Result<Arc<dyn CoreBackend>, AppError> {
        if let Some(local) = &self.local_core {
            return Ok(local.clone());
        }
        if self.active_host == HostKind::Local
            && let Some(core) = &self.core
        {
            return Ok(core.clone());
        }
        self.build_local_backend().await
    }

    pub(super) fn local_metadata_policy_values(
        &self,
    ) -> (core_manager::CommittedMetadataHost, bool) {
        use core_manager::CommittedMetadataHost;
        if self.active_host == HostKind::Service {
            (CommittedMetadataHost::Service, false)
        } else {
            (
                CommittedMetadataHost::Local,
                self.host_switch.is_none() && !self.host_ownership_unconfirmed,
            )
        }
    }

    async fn build_local_backend(&mut self) -> Result<Arc<dyn CoreBackend>, AppError> {
        let secret = self.settings.controller_secret.clone();
        let settings = self.load_settings_from_disk().await?;
        let paths_for_task = self.paths.clone();
        let factory = self.options.core_factory.clone();
        let secret_for_task = secret.clone();
        let settings_for_task = settings;
        let explicit_core = self.options.core_path.clone();
        let template_opts = self.options.supervisor_options.clone();
        let (metadata_host, reconcile_local_metadata) = self.local_metadata_policy_values();
        let built = run_blocking_io(move || {
            let core_path = resolve_core_path(
                explicit_core.as_deref(),
                &settings_for_task,
                &paths_for_task,
            );
            let mut sup_options = match template_opts {
                Some(mut opts) => {
                    opts.core_path = core_path;
                    opts
                }
                None => SupervisorOptions::new(core_path, settings_for_task.clone()),
            };
            sup_options.settings = settings_for_task.clone();
            sup_options.metadata_host = metadata_host;
            sup_options.reconcile_local_metadata_on_init = reconcile_local_metadata;
            sup_options.reconcile_profile =
                if metadata_host == core_manager::CommittedMetadataHost::Local {
                    Some(subscription::profile_reconcile_hook(
                        paths_for_task.root().to_path_buf(),
                    ))
                } else {
                    None
                };
            let res: Result<Box<dyn CoreBackend>, AppError> = match factory {
                Some(factory) => factory(&paths_for_task, settings_for_task, &sup_options),
                None => SupervisorCoreBackend::new(&paths_for_task, sup_options)
                    .map(|b| Box::new(b) as Box<dyn CoreBackend>)
                    .map_err(|e| AppError::from_supervisor(&e, &secret_for_task)),
            };
            res
        })
        .await?;
        Ok(Arc::from(built))
    }
}

impl ActorState {
    async fn close_system_proxy_for_switch(&mut self) -> Result<(), AppError> {
        self.set_system_proxy_inner_with_permission(false, true)
            .await?;
        if self.settings.system_proxy_enabled {
            self.settings.system_proxy_enabled = false;
            self.save_settings_to_disk(self.settings.clone()).await?;
        }
        Ok(())
    }

    async fn close_system_proxy_with_retries(&mut self) -> Result<(), AppError> {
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

    fn local_exit_confirmed(st: &CoreStatus) -> bool {
        st.pid.is_none() && matches!(st.state, CoreState::Stopped | CoreState::Crashed { .. })
    }

    fn record_adoption_error(&mut self, err: &AppError) {
        let first = !self.adoption_failure_recorded;
        self.adoption_failure_recorded = true;
        self.host_ownership_unconfirmed = true;
        let clean =
            AppError::with_secrets(err.kind, &err.message, &[&self.settings.controller_secret]);
        self.recoverable_error = Some(RecoverableErrorSnapshot {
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

    async fn adopt_service_host_fail_closed(&mut self, st: ServiceStatus) -> Result<(), AppError> {
        self.host_ownership_unconfirmed = true;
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
        self.host_ownership_unconfirmed = false;
        if self.adoption_failure_recorded {
            self.adoption_failure_recorded = false;
            if self.host_switch.is_none() {
                self.recoverable_error = None;
            }
        }
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }

    pub(super) async fn handle_internal_sysproxy_mutex_block(&mut self, block_err: AppError) {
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
            self.settings.system_proxy_enabled = false;
            if let Err(e) = self.save_settings_to_disk(self.settings.clone()).await {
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

    async fn confirm_service_stopped(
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

    async fn stop_local_for_switch(&mut self) -> Result<(), AppError> {
        let budget = self
            .options
            .host_switch_timeout
            .max(Duration::from_millis(100));
        self.stop_local_with_budget(budget).await
    }

    async fn stop_local_with_budget(&mut self, budget: Duration) -> Result<(), AppError> {
        let backend = self.local_core.clone().or_else(|| {
            if self.active_host == HostKind::Local {
                self.core.clone()
            } else {
                None
            }
        });
        let Some(backend) = backend else {
            return Ok(());
        };
        let budget = budget.max(Duration::from_millis(50));
        let deadline = TokioInstant::now() + budget;
        let secret = self.settings.controller_secret.clone();
        let last_err: AppError = loop {
            let current = backend.status();
            if current.state == CoreState::Stopped && current.pid.is_none() {
                let rx = backend.events();
                self.drain_core_receiver(&rx);
                if self.active_host == HostKind::Local {
                    self.snapshot.core = CoreStatusSnapshot::from_core_status(&current, &secret);
                }
                self.reconcile_streams_and_polling().await;
                return Ok(());
            }

            let remaining = deadline.saturating_duration_since(TokioInstant::now());
            let call_budget = remaining
                .min(Duration::from_secs(5))
                .max(Duration::from_millis(10));
            let call_result = tokio::time::timeout(call_budget, backend.stop()).await;
            let after = backend.status();
            if after.state == CoreState::Stopped && after.pid.is_none() {
                let rx = backend.events();
                self.drain_core_receiver(&rx);
                if self.active_host == HostKind::Local {
                    self.snapshot.core = CoreStatusSnapshot::from_core_status(&after, &secret);
                }
                self.reconcile_streams_and_polling().await;
                return Ok(());
            }

            let attempt_err = match call_result {
                Ok(Ok(st)) => AppError::new(
                    AppErrorKind::HostSwitchFailed,
                    format!(
                        "local core stop unconfirmed: state {:?}, pid {:?} still present or not Stopped",
                        st.state, after.pid
                    ),
                ),
                Ok(Err(SupervisorError::NotRunning)) => AppError::new(
                    AppErrorKind::HostSwitchFailed,
                    format!(
                        "local core NotRunning but exit state unconfirmed (pid {:?})",
                        after.pid
                    ),
                ),
                Ok(Err(err)) => AppError::from_supervisor(&err, &secret),
                Err(_) => AppError::new(
                    AppErrorKind::HostSwitchFailed,
                    format!("timed out stopping local core (pid {:?})", after.pid),
                ),
            };

            if TokioInstant::now() >= deadline {
                break attempt_err;
            }
            let sleep_for = self
                .switch_poll_interval()
                .min(deadline.saturating_duration_since(TokioInstant::now()));
            tokio::time::sleep(sleep_for).await;
        };
        let after = backend.status();
        if self.active_host == HostKind::Local {
            self.snapshot.core = CoreStatusSnapshot::from_core_status(&after, &secret);
            self.publish();
        }
        self.reconcile_streams_and_polling().await;
        Err(last_err)
    }

    pub(super) async fn switch_tun_inner(
        &mut self,
        enabled: bool,
        op_seq: u64,
    ) -> Result<(), AppError> {
        self.switch_tun_inner_mode(enabled, op_seq, false).await
    }

    async fn switch_tun_inner_mode(
        &mut self,
        enabled: bool,
        op_seq: u64,
        force: bool,
    ) -> Result<(), AppError> {
        self.ui_state.reload().await?;
        if let Some(disk_record) = self.ui_state.host_switch()? {
            self.host_switch = Some(disk_record.clone());
            self.snapshot.host_switch = Some(disk_record);
            self.refresh_host_snapshots();
            self.publish();
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "a host switch is still pending reconciliation; retry or recover startup first",
            ));
        }

        self.settings = self.load_settings_from_disk().await?;
        let target_host = if enabled {
            HostKind::Service
        } else {
            HostKind::Local
        };
        let target_tun = enabled;

        if !force {
            if target_host == HostKind::Local && self.active_host == HostKind::Local {
                let cached_service_busy = self
                    .service_status_cache
                    .as_ref()
                    .is_some_and(|st| st.desired_running || is_service_tun_running(st));
                if !self.host_ownership_unconfirmed && !cached_service_busy {
                    if tun_enabled_setting(&self.settings) {
                        let mut settings = self.settings.clone();
                        set_tun_enabled_setting(&mut settings, false);
                        settings.system_proxy_enabled = self.settings.system_proxy_enabled;
                        self.save_settings_to_disk(settings.clone()).await?;
                        self.settings = settings;
                    }
                    self.recoverable_error = None;
                    self.last_failed_switch_target = None;
                    self.refresh_settings_snapshot();
                    self.refresh_host_snapshots();
                    self.publish();
                    return Ok(());
                }
                if self.host_ownership_unconfirmed {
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
                    self.host_ownership_unconfirmed = false;
                    self.service_status_cache = Some(stopped);
                    if tun_enabled_setting(&self.settings) {
                        let mut settings = self.settings.clone();
                        set_tun_enabled_setting(&mut settings, false);
                        settings.system_proxy_enabled = self.settings.system_proxy_enabled;
                        self.save_settings_to_disk(settings.clone()).await?;
                        self.settings = settings;
                    }
                    self.recoverable_error = None;
                    self.last_failed_switch_target = None;
                    self.refresh_settings_snapshot();
                    self.refresh_host_snapshots();
                    self.publish();
                    return Ok(());
                }
            }
            if target_host == HostKind::Service
                && self.active_host == HostKind::Service
                && tun_enabled_setting(&self.settings)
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
            if !self.service_installed {
                let err = AppError::new(
                    AppErrorKind::ServiceNotInstalled,
                    "TUN service is not installed; run the elevated service installer to enable TUN",
                );
                self.record_recoverable_error(&err, Some(HostKind::Service));
                return Err(err);
            }
        }

        if self.active_host == target_host && force {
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
            self.recoverable_error = None;
            self.last_failed_switch_target = None;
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
        let prev_system_proxy_enabled = self.settings.system_proxy_enabled;
        let record = HostSwitchRecord {
            operation_id: Uuid::new_v4().to_string(),
            from_host,
            to_host: target_host,
            phase: HostSwitchPhase::Prepared,
            prev_system_proxy_enabled,
        };
        self.cleared_host_switch_operation_id = None;
        self.persist_host_switch_disk(Some(&record)).await?;
        self.host_switch = Some(record.clone());
        self.snapshot.host_switch = Some(record.clone());
        self.notify_phase_observed(HostSwitchPhase::Prepared);
        self.host_ownership_unconfirmed = true;
        self.refresh_host_snapshots();
        self.publish();

        let mut forward = ForwardContext::default();
        match self.run_forward_switch(&record, op_seq, &mut forward).await {
            Ok(()) => {
                self.host_ownership_unconfirmed = false;
                self.recoverable_error = None;
                self.last_failed_switch_target = None;
                self.refresh_host_snapshots();
                self.publish();
                Ok(())
            }
            Err(reason) => {
                let current_record = self.host_switch.clone().unwrap_or_else(|| record.clone());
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

    async fn ensure_service_reachable_for_switch(&mut self) -> Result<(), AppError> {
        if self.fetch_service_status_once().await.is_ok() {
            return Ok(());
        }
        if let Some(client) = &self.service_client {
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

    async fn run_forward_switch(
        &mut self,
        record: &HostSwitchRecord,
        op_seq: u64,
        forward: &mut ForwardContext,
    ) -> Result<(), AppError> {
        let latest_settings = self.load_settings_from_disk().await?;

        if record.to_host == HostKind::Service {
            self.ensure_service_reachable_for_switch().await?;
            self.close_system_proxy_for_switch().await?;
            let settings_snap = latest_settings.core_settings_snapshot();
            let input = self
                .candidate_input(
                    CandidateTarget::ActiveProfileOrBootstrap,
                    settings_snap,
                    op_seq,
                )
                .await?;
            let stack = tun_stack_setting(&latest_settings);
            let semantic_yaml =
                forward_semantic_candidate_blocking(&input, HostKind::Service, &stack).await?;
            forward.input = Some(input.clone());

            self.stop_local_for_switch().await?;
            self.set_switch_phase(HostSwitchPhase::OldStopped).await?;

            let st = self
                .start_service_target_for_switch(record, op_seq, input, semantic_yaml)
                .await?;
            self.set_switch_phase(HostSwitchPhase::Committed).await?;

            let mut settings = self.load_settings_from_disk().await?;
            if let Some(input) = &forward.input {
                let mut applied = input.settings.clone();
                if let Some(port) = st.actual_mixed_port {
                    applied.mixed_port = port;
                }
                if let Some(port) = st.actual_controller_port {
                    applied.controller_port = port;
                }
                settings.apply_core_settings_snapshot(&applied);
                self.reconcile_profile_metadata(
                    input.profile_id.as_deref(),
                    input.source_revision.as_deref(),
                )
                .await?;
            }
            set_tun_enabled_setting(&mut settings, true);
            settings.system_proxy_enabled = false;
            self.save_settings_to_disk(settings.clone()).await?;
            self.settings = settings;
            self.install_service_backend(st)?;
            self.clear_host_switch().await?;
            self.refresh_settings_snapshot();
            self.refresh_sysproxy_snapshot().await;
            self.refresh_profiles_snapshot().await?;
            if let Err(err) = self.refresh_proxies_from_core().await {
                tracing::warn!(error = %err, "proxy snapshot refresh failed");
            }
            self.reconcile_streams_and_polling().await;
            self.refresh_host_snapshots();
            self.publish();
            Ok(())
        } else {
            let settings_snap = latest_settings.core_settings_snapshot();
            let input = self
                .candidate_input(
                    CandidateTarget::ActiveProfileOrBootstrap,
                    settings_snap,
                    op_seq,
                )
                .await?;
            forward_semantic_candidate_blocking(&input, HostKind::Local, "mixed").await?;
            if self.settings.system_proxy_enabled {
                self.close_system_proxy_for_switch().await?;
            }
            forward.input = Some(input.clone());

            self.confirm_service_stopped(true).await?;
            self.set_switch_phase(HostSwitchPhase::OldStopped).await?;

            let local = self.build_local_backend().await?;
            forward.local_backend = Some(local.clone());
            let status = self
                .start_local_target_for_switch(local.clone(), input.clone())
                .await?;
            self.set_switch_phase(HostSwitchPhase::Committed).await?;

            self.coordinate_local_commit_settings(&status, Some(&input.settings), false)
                .await?;
            if let Some(input_meta) = &forward.input {
                self.reconcile_profile_metadata(
                    input_meta.profile_id.as_deref(),
                    input_meta.source_revision.as_deref(),
                )
                .await?;
            }
            if let Some(local) = &self.local_core {
                self.drain_core_receiver(&local.events());
            }
            self.drain_core_receiver(&local.events());
            self.install_local_backend_arc(local);
            self.clear_host_switch().await?;
            self.refresh_settings_snapshot();
            self.refresh_sysproxy_snapshot().await;
            self.refresh_profiles_snapshot().await?;
            if let Err(err) = self.refresh_proxies_from_core().await {
                tracing::warn!(error = %err, "proxy snapshot refresh failed");
            }
            self.reconcile_streams_and_polling().await;
            self.refresh_host_snapshots();
            self.publish();
            Ok(())
        }
    }

    async fn start_service_target_for_switch(
        &mut self,
        record: &HostSwitchRecord,
        op_seq: u64,
        input: CandidateInput,
        semantic_yaml: String,
    ) -> Result<ServiceStatus, AppError> {
        let client = self.ensure_service_client()?;
        let command = StartCoreCommand {
            operation_id: Uuid::parse_str(&record.operation_id).map_err(|_| {
                AppError::new(AppErrorKind::HostSwitchFailed, "invalid host switch UUID")
            })?,
            op_seq: op_seq.max(1),
            semantic_yaml,
            profile_id: input.profile_id.clone(),
            source_revision: input.source_revision.clone(),
            settings_revision: input.settings_revision,
            core_settings_snapshot: to_service_core_snapshot(&input.settings),
        };

        let mut join = tokio::spawn(async move { client.start_core(command).await });
        let deadline = TokioInstant::now() + self.options.host_switch_timeout;
        let start_result: Result<service_ipc::StartCoreResult, AppError> = 'wait: loop {
            tokio::select! {
                biased;
                res = &mut join => {
                    break 'wait res
                        .map_err(|e| {
                            AppError::new(
                                AppErrorKind::HostSwitchFailed,
                                format!("service start task failed: {e}"),
                            )
                        })?
                        .map_err(|e| AppError::from_service_api(AppErrorKind::HostSwitchFailed, &e));
                }
                _ = tokio::time::sleep(self.switch_poll_interval()) => {
                    if TokioInstant::now() >= deadline {
                        join.abort();
                        if let Err(err) =
                            tokio::time::timeout(Duration::from_secs(1), &mut join).await
                        {
                            let err = redact_text(
                                &err.to_string(),
                                &[&self.settings.controller_secret],
                            );
                            tracing::warn!(error = %err, "timed out joining aborted service start task");
                        }
                        break 'wait Err(AppError::new(
                            AppErrorKind::HostSwitchFailed,
                            "timed out waiting for service target core commit",
                        ));
                    }
                    if let Ok(st) = self.fetch_service_status_once().await
                        && (st.pid.is_some() || st.state == ServiceCoreState::Running)
                        && self
                            .host_switch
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
        let start_result = start_result?;
        if self
            .host_switch
            .as_ref()
            .map(|r| r.phase.order())
            .unwrap_or(0)
            < HostSwitchPhase::TargetStarted.order()
        {
            self.set_switch_phase(HostSwitchPhase::TargetStarted)
                .await?;
        }
        let verify_budget = self
            .options
            .host_switch_timeout
            .min(Duration::from_secs(5))
            .max(Duration::from_millis(200));
        let verify_deadline = TokioInstant::now() + verify_budget;
        let st = loop {
            match self.fetch_service_status_once().await {
                Ok(st)
                    if is_service_tun_running(&st)
                        && st.active_config_generation == Some(start_result.config_generation) =>
                {
                    break st;
                }
                Ok(_) => {
                    if TokioInstant::now() >= verify_deadline {
                        return Err(AppError::new(
                            AppErrorKind::HostSwitchFailed,
                            "service target did not verify Running with the committed config generation",
                        ));
                    }
                    tokio::time::sleep(self.switch_poll_interval()).await;
                }
                Err(err) => {
                    if TokioInstant::now() >= verify_deadline {
                        return Err(err);
                    }
                    tokio::time::sleep(self.switch_poll_interval()).await;
                }
            }
        };
        Ok(st)
    }
}

impl ActorState {
    async fn start_local_target_for_switch(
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
                        .map_err(|e| {
                            AppError::from_supervisor(&e, &self.settings.controller_secret)
                        });
                }
                _ = tokio::time::sleep(self.switch_poll_interval()) => {
                    if TokioInstant::now() >= deadline {
                        join.abort();
                        if let Err(err) = join.await {
                            let err = redact_text(
                                &err.to_string(),
                                &[&self.settings.controller_secret],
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
                                    &self.settings.controller_secret,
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
                        && self
                            .host_switch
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

    async fn coordinate_local_commit_settings(
        &mut self,
        status: &CoreStatus,
        input_settings: Option<&LocalCoreSettingsSnapshot>,
        target_tun: bool,
    ) -> Result<(), AppError> {
        let mut settings = self.load_settings_from_disk().await?;
        let runtime_state = if input_settings.is_none() {
            let runtime_store = self.runtime_store.clone();
            run_blocking_io(move || {
                runtime_store
                    .load_state()
                    .map_err(|e| AppError::new(AppErrorKind::StorageFailed, e.to_string()))
            })
            .await
            .ok()
        } else {
            None
        };
        let mut applied = input_settings
            .cloned()
            .or_else(|| {
                runtime_state.and_then(|s| s.committed_metadata.map(|m| m.core_settings_snapshot))
            })
            .unwrap_or_else(|| settings.core_settings_snapshot());
        if let Some(port) = status.mixed_port {
            applied.mixed_port = port;
        }
        if let Some(port) = status.controller_port {
            applied.controller_port = port;
        }
        settings.apply_core_settings_snapshot(&applied);
        set_tun_enabled_setting(&mut settings, target_tun);
        settings.system_proxy_enabled = false;
        self.save_settings_to_disk(settings.clone()).await?;
        self.settings = settings;
        self.refresh_settings_snapshot();
        Ok(())
    }

    async fn restore_local_committed_or_bootstrap(
        &mut self,
        local: &Arc<dyn CoreBackend>,
        bootstrap_when_missing: bool,
    ) -> Result<CoreStatus, AppError> {
        let runtime_store_for_active = self.runtime_store.clone();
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
            return res
                .map_err(|e| AppError::from_supervisor(&e, &self.settings.controller_secret));
        }
        if bootstrap_when_missing {
            let snap = self
                .load_settings_from_disk()
                .await?
                .core_settings_snapshot();
            let op_seq = self.allocate_persisted_op_seq().await?;
            let input = self
                .candidate_input(CandidateTarget::BootstrapDirect, snap, op_seq)
                .await?;
            return local
                .start(input)
                .await
                .map_err(|e| AppError::from_supervisor(&e, &self.settings.controller_secret));
        }
        Err(AppError::new(
            AppErrorKind::CoreNotRunning,
            "ordinary host has no committed active configuration to restore",
        ))
    }

    async fn compensate_switch(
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
            let local = match self.local_core.clone() {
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
                                self.settings.system_proxy_enabled = true;
                                if let Err(save_err) =
                                    self.save_settings_to_disk(self.settings.clone()).await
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
                    self.host_ownership_unconfirmed = false;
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
                    let err = AppError::from_supervisor(&err, &self.settings.controller_secret);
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
                let err = AppError::from_supervisor(&err, &self.settings.controller_secret);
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
            self.settings = settings;
            self.install_service_backend(st)?;
            self.clear_host_switch().await?;
            self.host_ownership_unconfirmed = false;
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
                self.host_ownership_unconfirmed = false;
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

    async fn rollback_from_service_unreachable(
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
            if let Some(local) = self.local_core.clone() {
                self.install_local_backend_arc(local);
            } else {
                self.active_host = HostKind::Local;
            }
        } else {
            if let Some(local) = self.local_core.clone() {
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
                self.active_host = HostKind::Local;
                self.core = None;
            }
            self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        }
        self.reload_settings_best_effort().await;
        if let Err(err) = self.clear_host_switch().await {
            self.record_recoverable_error(&err, Some(record.to_host));
        }
        self.host_ownership_unconfirmed = true;
        self.record_recoverable_error(&AppError::new(reason.kind, detail), Some(record.to_host));
        self.reconcile_streams_and_polling().await;
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }

    async fn rollback_to_local_with_service_unreachable(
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
                    let err = AppError::from_supervisor(&err, &self.settings.controller_secret);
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
            self.active_host = HostKind::Local;
            self.core = None;
        }
        self.host_ownership_unconfirmed = true;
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

    async fn enter_safe_stopped(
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
        self.settings = settings;
        self.install_local_backend_arc(local);
        let secret = self.settings.controller_secret.clone();
        self.snapshot.core = CoreStatusSnapshot::from_core_status(&st, &secret);
        self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        if let Err(err) = self.clear_host_switch().await {
            self.record_recoverable_error(&err, Some(record.to_host));
            return Err(err);
        }
        self.host_ownership_unconfirmed = false;
        self.adoption_failure_recorded = false;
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

    pub(super) async fn retry_host_switch_inner(&mut self, op_seq: u64) -> Result<(), AppError> {
        self.ui_state.reload().await?;
        let disk_record = self.ui_state.host_switch()?;
        let target = disk_record
            .as_ref()
            .map(|r| r.to_host)
            .or(self.last_failed_switch_target)
            .or_else(|| self.host_switch.as_ref().map(|r| r.to_host))
            .unwrap_or(if self.active_host == HostKind::Service {
                HostKind::Local
            } else {
                HostKind::Service
            });

        if disk_record.is_some()
            || self.host_switch.is_some()
            || self.persisted_host_switch_present()
        {
            self.reconcile_startup_hosts().await?;
            if self.host_switch.is_some() || self.persisted_host_switch_present() {
                return Err(AppError::new(
                    AppErrorKind::HostSwitchInProgress,
                    "host switch is still unresolved after reconciliation",
                ));
            }
            let already_done = match target {
                HostKind::Service => {
                    self.active_host == HostKind::Service && tun_enabled_setting(&self.settings)
                }
                HostKind::Local => {
                    self.active_host == HostKind::Local && !tun_enabled_setting(&self.settings)
                }
            };
            if already_done && self.last_failed_switch_target != Some(target) {
                return Ok(());
            }
        }

        self.switch_tun_inner_mode(target == HostKind::Service, op_seq, true)
            .await
    }

    pub(super) async fn set_tun_stack_inner(
        &mut self,
        stack: &str,
        op_seq: u64,
    ) -> Result<(), AppError> {
        validate_tun_stack(stack)?;
        if self.host_switch.is_some() || self.persisted_host_switch_present() {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "cannot change tun_stack during a host switch",
            ));
        }
        let old_stack = tun_stack_setting(&self.settings);
        if old_stack == stack {
            return Ok(());
        }

        let running_service = self.active_host == HostKind::Service
            && self
                .core
                .as_ref()
                .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
        if running_service {
            let backend = self.service_core_backend.clone();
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
        self.settings = settings;
        self.refresh_settings_snapshot();
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }

    pub(super) async fn ensure_system_proxy_mutex_allows(
        &mut self,
        allow_switch_local_restore: bool,
    ) -> Result<(), AppError> {
        if !allow_switch_local_restore
            && (self.host_switch.is_some() || self.persisted_host_switch_present())
        {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "system proxy cannot be enabled while host_switch is unfinished",
            ));
        }
        if self.active_host == HostKind::Service {
            return Err(AppError::new(
                AppErrorKind::TunSystemProxyConflict,
                "system proxy is mutually exclusive with service TUN mode",
            ));
        }
        if self.service_installed
            || self.service_client.is_some()
            || self.service_status_cache.is_some()
        {
            match self.fetch_service_status_once().await {
                Ok(st) => {
                    if st.desired_running
                        || st.pid.is_some()
                        || matches!(
                            st.state,
                            ServiceCoreState::Running
                                | ServiceCoreState::Starting
                                | ServiceCoreState::Restarting
                                | ServiceCoreState::Stopping
                        )
                    {
                        return Err(AppError::new(
                            AppErrorKind::TunSystemProxyConflict,
                            "service TUN core is active or desired_running=true; refusing system proxy",
                        ));
                    }
                    self.host_ownership_unconfirmed = false;
                }
                Err(err) => {
                    if allow_switch_local_restore && self.scm_service_stopped_hint().await {
                        return Ok(());
                    }
                    return Err(AppError::new(
                        AppErrorKind::TunSystemProxyConflict,
                        format!(
                            "cannot verify service TUN state before enabling system proxy: {}",
                            err.message
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) async fn ensure_local_start_allowed(&mut self) -> Result<(), AppError> {
        if self.host_switch.is_some() || self.persisted_host_switch_present() {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "cannot start local core while host_switch is pending",
            ));
        }
        if self.host_ownership_unconfirmed && self.service_installed {
            return Err(AppError::new(
                AppErrorKind::ServiceUnavailable,
                "service core state is unconfirmed; refusing to start a local core",
            ));
        }
        if self.service_installed || self.service_client.is_some() {
            match self.fetch_service_status_once().await {
                Ok(st) => {
                    self.host_ownership_unconfirmed = false;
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
                    if tun_enabled_setting(&self.settings) {
                        return Err(AppError::new(
                            AppErrorKind::CoreAlreadyRunning,
                            "TUN mode is selected; use set_tun_enabled(false) to switch to ordinary mode",
                        ));
                    }
                }
                Err(err) => {
                    if self.scm_service_stopped_hint().await {
                        self.host_ownership_unconfirmed = false;
                        return Ok(());
                    }
                    self.host_ownership_unconfirmed = true;
                    return Err(AppError::new(
                        AppErrorKind::ServiceUnavailable,
                        format!("cannot confirm service core is stopped: {}", err.message),
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) async fn guard_command_host_mutex(
        &mut self,
        command: &AppCommand,
    ) -> Result<(), AppError> {
        if self.cleared_host_switch_operation_id.is_some() {
            self.retry_cleared_host_switch_disk().await;
        }
        let unresolved = self.host_switch.is_some() || self.persisted_host_switch_present();
        if !unresolved {
            return Ok(());
        }
        let allowed = matches!(
            command,
            AppCommand::RecoverStartup
                | AppCommand::RetryHostSwitch
                | AppCommand::ReconnectService
                | AppCommand::RefreshServiceStatus
                | AppCommand::ClearRecoverableError
                | AppCommand::SetSystemProxy { .. }
                | AppCommand::ToggleSystemProxy
                | AppCommand::FetchConnections
                | AppCommand::FetchRules
                | AppCommand::SetConnectionsPageVisible { .. }
                | AppCommand::SetWindowVisible { .. }
                | AppCommand::SetConnectionsVisibility { .. }
                | AppCommand::StopStream { .. }
                | AppCommand::ClearLogs
                | AppCommand::Shutdown
                | AppCommand::ForceShutdown
        );
        if allowed {
            Ok(())
        } else {
            Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "host switch is unfinished; reconcile or retry the switch before issuing other mutations",
            ))
        }
    }

    pub(super) async fn start_service_core_inner(
        &mut self,
        op_seq: u64,
    ) -> Result<CoreStatusSnapshot, AppError> {
        if let Err(err) = self.ensure_service_reachable_for_switch().await {
            self.record_recoverable_error(&err, Some(HostKind::Service));
            return Err(err);
        }
        let st = self.fetch_service_status_once().await?;
        if st.state == ServiceCoreState::Running {
            self.install_service_backend(st)?;
            if let Err(err) = self.refresh_proxies_from_core().await {
                tracing::warn!(error = %err, "proxy snapshot refresh failed");
            }
            self.reconcile_streams_and_polling().await;
            return Ok(self.snapshot.core.clone());
        }
        self.close_system_proxy_for_switch().await?;
        let settings = self.load_settings_from_disk().await?;
        let settings_snap = settings.core_settings_snapshot();
        let input = self
            .candidate_input(
                CandidateTarget::ActiveProfileOrBootstrap,
                settings_snap,
                op_seq,
            )
            .await?;
        let semantic_yaml = forward_semantic_candidate_blocking(
            &input,
            HostKind::Service,
            &tun_stack_setting(&settings),
        )
        .await?;
        let client = self.ensure_service_client()?;
        let cmd = StartCoreCommand {
            operation_id: Uuid::new_v4(),
            op_seq: op_seq.max(1),
            semantic_yaml,
            profile_id: input.profile_id.clone(),
            source_revision: input.source_revision.clone(),
            settings_revision: input.settings_revision,
            core_settings_snapshot: to_service_core_snapshot(&input.settings),
        };
        if let Err(err) = client.start_core(cmd).await {
            let app_err = AppError::from_service_api(AppErrorKind::CoreLifecycle, &err);
            self.record_recoverable_error(&app_err, Some(HostKind::Service));
            return Err(app_err);
        }
        let st = self.fetch_service_status_once().await?;
        self.install_service_backend(st.clone())?;
        self.coordinate_local_commit_settings(
            &core_status_from_service(&st),
            Some(&input.settings),
            true,
        )
        .await?;
        self.reconcile_profile_metadata(
            input.profile_id.as_deref(),
            input.source_revision.as_deref(),
        )
        .await?;
        self.recoverable_error = None;
        self.refresh_settings_snapshot();
        self.refresh_profiles_snapshot().await?;
        if let Err(err) = self.refresh_proxies_from_core().await {
            tracing::warn!(error = %err, "proxy snapshot refresh failed");
        }
        self.reconcile_streams_and_polling().await;
        self.refresh_host_snapshots();
        Ok(self.snapshot.core.clone())
    }

    pub(super) async fn stop_service_core_inner(&mut self) -> Result<CoreStatusSnapshot, AppError> {
        let st = self.confirm_service_stopped(true).await?;
        self.close_system_proxy_for_switch().await?;
        self.install_service_backend(st)?;
        self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        self.reconcile_streams_and_polling().await;
        self.refresh_settings_snapshot();
        self.refresh_host_snapshots();
        Ok(self.snapshot.core.clone())
    }

    pub(super) async fn restart_service_core_inner(
        &mut self,
    ) -> Result<CoreStatusSnapshot, AppError> {
        self.close_system_proxy_for_switch().await?;
        let client = self.ensure_service_client()?;
        let budget = self.options.host_switch_timeout.max(Duration::from_secs(5));
        match tokio::time::timeout(budget, client.restart_core()).await {
            Ok(Ok(())) => {
                let st = self.fetch_service_status_once().await?;
                if st.state != ServiceCoreState::Running {
                    let err = AppError::new(
                        AppErrorKind::CoreLifecycle,
                        "service restart did not leave core Running",
                    );
                    self.record_recoverable_error(&err, Some(HostKind::Service));
                    return Err(err);
                }
                self.install_service_backend(st)?;
                self.finish_lifecycle_success().await;
                self.refresh_host_snapshots();
                Ok(self.snapshot.core.clone())
            }
            Ok(Err(err)) => {
                let app_err = AppError::from_service_api(AppErrorKind::CoreLifecycle, &err);
                self.record_recoverable_error(&app_err, Some(HostKind::Service));
                Err(app_err)
            }
            Err(_) => {
                let err = AppError::new(
                    AppErrorKind::ServiceUnavailable,
                    "timed out restarting service core",
                );
                self.record_recoverable_error(&err, Some(HostKind::Service));
                Err(err)
            }
        }
    }

    fn reset_transient_runtime_for_shutdown(&mut self) {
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
    }

    pub(super) async fn run_service_shutdown_cleanup(
        &mut self,
        _finalize_core: bool,
    ) -> ShutdownReport {
        self.snapshot.phase = ActorPhase::ShuttingDown;
        self.reload_settings_best_effort().await;
        self.reset_transient_runtime_for_shutdown();
        let mut errors = Vec::new();
        let sysproxy_restored = self.restore_owned_system_proxy(&mut errors).await;
        if sysproxy_restored {
            self.settings.system_proxy_enabled = false;
            if let Err(err) = self.save_settings_to_disk(self.settings.clone()).await {
                errors.push(err);
            }
        }

        let keep_running = self.service_keep_running_on_exit();
        let mut core_clean = true;
        let core_stopped = if keep_running {
            if let Some(client) = &self.service_client {
                client.close().await;
            }
            self.snapshot.service.connected = false;
            self.snapshot.service.connection = ServiceConnectionState::Disconnected;
            self.snapshot.service.reconnecting = false;
            false
        } else {
            match self.confirm_service_stopped(true).await {
                Ok(st) => {
                    if let Some(backend) = &self.service_core_backend {
                        backend.update_service_status(&st);
                    }
                    self.service_status_cache = Some(st.clone());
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
        ShutdownReport {
            core_stopped,
            sysproxy_restored,
            clean_exit,
            errors,
        }
    }

    pub(super) async fn run_unresolved_switch_shutdown_cleanup(&mut self) -> ShutdownReport {
        self.snapshot.phase = ActorPhase::ShuttingDown;
        self.reset_transient_runtime_for_shutdown();
        self.ui_state.reload().await.ok();
        if let Ok(Some(disk_record)) = self.ui_state.host_switch() {
            self.host_switch = Some(disk_record);
            self.snapshot.host_switch = self.host_switch.clone();
        }

        let mut errors = Vec::new();
        let shutdown_budget = self
            .options
            .host_switch_timeout
            .max(Duration::from_millis(100));
        let (local_exit_confirmed, local_status_snapshot) = if let Some(local) =
            self.local_core.clone().or_else(|| {
                if self.active_host == HostKind::Local {
                    self.core.clone()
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
                    &self.settings.controller_secret,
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
                            self.settings = settings;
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
        self.host_ownership_unconfirmed = !cleared;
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
            self.recoverable_error = None;
            self.adoption_failure_recorded = false;
        } else if let Some(first) = errors.first() {
            let mut recoverable = first.clone();
            if recoverable.message.is_empty() {
                recoverable.message = "unresolved host switch cleanup did not complete".to_string();
            }
            self.recoverable_error = Some(RecoverableErrorSnapshot {
                kind: recoverable.kind,
                message: redact_text(&recoverable.message, &[&self.settings.controller_secret]),
                recoverable: true,
                target_host: self.host_switch.as_ref().map(|r| r.to_host),
            });
        }

        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        if let Some(local_snap) = local_status_snapshot
            && !local_exit_confirmed
            && self.active_host == HostKind::Local
        {
            self.snapshot.core = local_snap;
        } else {
            self.refresh_core_snapshot();
        }
        self.refresh_host_snapshots();
        ShutdownReport {
            core_stopped: local_exit_confirmed && service_stopped,
            sysproxy_restored: proxy_coordinated,
            clean_exit,
            errors,
        }
    }
}

async fn forward_semantic_candidate_blocking(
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use core_manager::AppPaths;
    use core_manager::settings::{AppSettings, SettingsStore};
    use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};
    use tokio::sync::watch;

    use super::super::{ActorState, initial_placeholder_snapshot};
    use crate::host_switch::{HostKind, HostSwitchPhase, HostSwitchRecord};
    use crate::streams::StreamsRuntime;
    use crate::{AppActorOptions, AppError, AppErrorKind};

    struct NoopProxy;

    impl ProxyBackend for NoopProxy {
        fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
            Ok(ProxySnapshot::default())
        }

        fn write_value(
            &mut self,
            _key: ProxyKey,
            _value: &Option<RegistryValue>,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        fn refresh(&mut self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn invalid_persisted_operation_id_returns_storage_failed_without_logging_raw_id() {
        let temp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(temp.path().join("home"));
        SettingsStore::from_paths(paths.clone())
            .save(&AppSettings::default())
            .unwrap();
        let options = AppActorOptions {
            paths: Some(paths),
            ..AppActorOptions::default()
        }
        .with_sysproxy_backend(NoopProxy)
        .with_service_installed(false);

        let (event_tx, _event_rx) = async_channel::bounded(64);
        let (snapshot_tx, _snapshot_rx) = watch::channel(initial_placeholder_snapshot());
        let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
        let mut state = ActorState::init(
            options,
            event_tx,
            snapshot_tx,
            streams_rt,
            stream_bus.notices,
        )
        .await
        .unwrap();

        let invalid_id = format!("not-a-uuid-{}", "0123456789abcdef".repeat(4));
        for (from_host, to_host) in [
            (HostKind::Service, HostKind::Local),
            (HostKind::Local, HostKind::Service),
        ] {
            let record = HostSwitchRecord {
                operation_id: invalid_id.clone(),
                from_host,
                to_host,
                phase: HostSwitchPhase::Prepared,
                prev_system_proxy_enabled: false,
            };
            let err = state
                .reconcile_persisted_host_switch(record)
                .await
                .unwrap_err();
            assert_eq!(
                err,
                AppError::new(
                    AppErrorKind::StorageFailed,
                    "host_switch operation_id is invalid",
                )
            );
            assert!(!err.message.contains(&invalid_id));
        }
    }

    #[tokio::test]
    async fn malformed_local_candidate_fails_before_proxy_close_or_service_stop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use uuid::Uuid;

        use service_ipc::{
            ApplyConfigCommand, ApplyConfigResult, OperationStatusReport, ServiceStatus,
            StartCoreCommand, StartCoreResult,
        };
        use subscription::profile::{ProfileEntry, ProfilesFile};

        use crate::backend::{ServiceClient, ServiceFut, ServiceUnitFut};

        struct CountingProxy {
            writes: Arc<AtomicUsize>,
        }

        impl ProxyBackend for CountingProxy {
            fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
                Ok(ProxySnapshot::default())
            }

            fn write_value(
                &mut self,
                _: ProxyKey,
                _: &Option<RegistryValue>,
            ) -> anyhow::Result<()> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn refresh(&mut self) -> anyhow::Result<()> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        struct CountingServiceClient {
            stop_calls: Arc<AtomicUsize>,
        }

        impl ServiceClient for CountingServiceClient {
            fn status(&self) -> ServiceFut<'_, ServiceStatus> {
                Box::pin(async { Ok(ServiceStatus::default()) })
            }

            fn operation_status(&self, _: Uuid) -> ServiceFut<'_, OperationStatusReport> {
                Box::pin(async { Err(core_api::ApiError::new(core_api::ApiErrorKind::Timeout)) })
            }

            fn start_core(&self, _: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
                Box::pin(async { Err(core_api::ApiError::new(core_api::ApiErrorKind::Timeout)) })
            }

            fn apply_config(&self, _: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
                Box::pin(async { Err(core_api::ApiError::new(core_api::ApiErrorKind::Timeout)) })
            }

            fn stop_core(&self) -> ServiceUnitFut<'_> {
                self.stop_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }

            fn restart_core(&self) -> ServiceUnitFut<'_> {
                self.stop_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(temp.path().join("home"));
        let settings = AppSettings {
            system_proxy_enabled: true,
            tun_enabled: true,
            ..AppSettings::default()
        };
        SettingsStore::from_paths(paths.clone())
            .save(&settings)
            .unwrap();

        let entry = ProfileEntry {
            id: "p1".to_string(),
            name: "p1".to_string(),
            active_revision: Some("rev-1".to_string()),
            ..ProfileEntry::default()
        };
        let profiles = ProfilesFile {
            active_profile_id: Some("p1".to_string()),
            profiles: vec![entry],
            ..ProfilesFile::default()
        };
        std::fs::write(
            paths.profiles_json(),
            serde_json::to_vec_pretty(&profiles).unwrap(),
        )
        .unwrap();
        let revision_path = paths.revision_yaml("p1", "rev-1").unwrap();
        std::fs::create_dir_all(revision_path.parent().unwrap()).unwrap();
        std::fs::write(&revision_path, b"tun: [unclosed\n").unwrap();

        let proxy_writes = Arc::new(AtomicUsize::new(0));
        let service_stops = Arc::new(AtomicUsize::new(0));
        let options = AppActorOptions {
            paths: Some(paths.clone()),
            service_client: Some(Arc::new(CountingServiceClient {
                stop_calls: service_stops.clone(),
            })),
            service_installed_override: Some(true),
            sysproxy_backend: Some(Box::new(CountingProxy {
                writes: proxy_writes.clone(),
            })),
            ..AppActorOptions::default()
        };
        let (event_tx, _event_rx) = async_channel::bounded(64);
        let (snapshot_tx, _snapshot_rx) =
            tokio::sync::watch::channel(initial_placeholder_snapshot());
        let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
        let mut state = ActorState::init(
            options,
            event_tx,
            snapshot_tx,
            streams_rt,
            stream_bus.notices,
        )
        .await
        .unwrap();
        state.active_host = HostKind::Service;

        let record = HostSwitchRecord {
            operation_id: Uuid::new_v4().to_string(),
            from_host: HostKind::Service,
            to_host: HostKind::Local,
            phase: HostSwitchPhase::Prepared,
            prev_system_proxy_enabled: true,
        };
        let mut forward = super::ForwardContext::default();
        let err = state
            .run_forward_switch(&record, 1, &mut forward)
            .await
            .expect_err("malformed on-disk candidate must fail validation");

        assert_eq!(err.kind, AppErrorKind::CoreConfigRejected);
        assert_eq!(proxy_writes.load(Ordering::SeqCst), 0);
        assert_eq!(service_stops.load(Ordering::SeqCst), 0);
        assert!(state.settings.system_proxy_enabled);
        assert!(
            SettingsStore::from_paths(paths)
                .load()
                .unwrap()
                .system_proxy_enabled
        );
    }
}
