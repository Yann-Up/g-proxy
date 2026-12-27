use super::*;

pub struct ActiveServicePoll {
    pub id: u64,
    pub epoch: u64,
    pub cancel: CancellationToken,
    pub join: JoinHandle<()>,
    pub result_rx: oneshot::Receiver<Result<ServiceStatus, AppError>>,
}

pub struct ServicePollFinished {
    pub id: u64,
    pub epoch: u64,
    pub outcome: Option<Result<ServiceStatus, AppError>>,
}

pub async fn next_service_poll_output(slot: &mut Option<ActiveServicePoll>) -> ServicePollFinished {
    let Some(poll) = slot.as_mut() else {
        return ServicePollFinished {
            id: 0,
            epoch: 0,
            outcome: None,
        };
    };
    let id = poll.id;
    let epoch = poll.epoch;
    let outcome = (&mut poll.result_rx).await.ok();
    ServicePollFinished { id, epoch, outcome }
}

pub fn from_service_core_snapshot(
    s: &service_ipc::CoreSettingsSnapshot,
) -> LocalCoreSettingsSnapshot {
    LocalCoreSettingsSnapshot {
        mixed_port: s.mixed_port,
        controller_port: s.controller_port,
        allow_lan: s.allow_lan,
        mode: s.mode.clone(),
        log_level: s.log_level.clone(),
        tun_strict_route: s.tun_strict_route,
        dns_ipv6: s.dns_ipv6,
        dns_enhanced_mode: s.dns_enhanced_mode.clone(),
        custom_fake_ip_filter: s.custom_fake_ip_filter.clone(),
        upstream_dns: s.upstream_dns.clone(),
    }
}

pub fn service_operation_state_name(state: OperationState) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{state:?}"))
}

pub fn is_service_tun_running(st: &ServiceStatus) -> bool {
    st.state == ServiceCoreState::Running && st.pid.is_some() && st.core_generation.is_some()
}

impl ActorState {
    pub(crate) fn bump_service_poll_epoch(&mut self) {
        self.host.service_poll_epoch = self.host.service_poll_epoch.saturating_add(1);
    }

    pub(crate) async fn retry_cleared_host_switch_disk(&mut self) {
        let Some(cleared_id) = self.host.cleared_host_switch_operation_id.clone() else {
            return;
        };
        if let Ok(Some(record)) = self.storage.ui_state.host_switch()
            && record.operation_id == cleared_id
            && self.persist_host_switch_disk(None).await.is_ok()
        {
            self.host.cleared_host_switch_operation_id = None;
        }
    }

    pub(crate) async fn clear_host_switch(&mut self) -> Result<(), AppError> {
        let cleared_id = self
            .host
            .host_switch
            .as_ref()
            .map(|r| r.operation_id.clone());
        let persist_res = self.persist_host_switch_disk(None).await;
        self.host.host_switch = None;
        self.bump_service_poll_epoch();
        self.snapshot.host_switch = None;
        self.snapshot.tun.switching = false;
        match &persist_res {
            Ok(()) => self.host.cleared_host_switch_operation_id = None,
            Err(_) => {
                if cleared_id.is_some() {
                    self.host.cleared_host_switch_operation_id = cleared_id;
                }
            }
        }
        persist_res
    }

    pub(crate) async fn set_switch_phase(
        &mut self,
        phase: HostSwitchPhase,
    ) -> Result<(), AppError> {
        let mut record = self.host.host_switch.clone().ok_or_else(|| {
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
        self.host.host_switch = Some(record.clone());
        self.snapshot.host_switch = Some(record);
        self.notify_phase_observed(phase);
        self.refresh_host_snapshots();
        self.publish();
        Ok(())
    }

    pub(crate) fn refresh_host_snapshots(&mut self) {
        self.snapshot.active_host = self.host.active_host;
        self.snapshot.host_switch = self.host.host_switch.clone();
        self.snapshot.tun.enabled = tun_enabled_setting(&self.storage.settings);
        self.snapshot.tun.stack = tun_stack_setting(&self.storage.settings);
        self.snapshot.tun.switching = self.host.host_switch.is_some();
        self.snapshot.tun.active = self.host.active_host == HostKind::Service
            && self.snapshot.service.connected
            && self
                .host
                .service_status_cache
                .as_ref()
                .is_some_and(is_service_tun_running)
            && self
                .host
                .host_switch
                .as_ref()
                .map(|r| r.phase == HostSwitchPhase::Committed)
                .unwrap_or(true);
        self.snapshot.tun.last_error = self
            .host
            .recoverable_error
            .as_ref()
            .filter(|e| e.target_host.is_some() || e.kind == AppErrorKind::HostSwitchFailed)
            .map(|e| e.message.clone());
        self.snapshot.recoverable_error = self.host.recoverable_error.clone();
        self.snapshot.service.recoverable_error = self.host.recoverable_error.clone();
        self.snapshot.service.installed = self.host.service_installed;
        self.snapshot.service.install_required = !self.host.service_installed;
        self.snapshot.service.install_requirement = if self.host.service_installed {
            ServiceInstallRequirement::NotRequired
        } else {
            ServiceInstallRequirement::NotInstalled
        };
    }

    pub(crate) fn apply_service_status_fields(&mut self, st: &ServiceStatus) {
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
            .map(|e| redact_text(e, &[&self.storage.settings.controller_secret]));
        if let Some(last) = &st.last_operation {
            self.snapshot.service.last_operation_id = Some(last.operation_id.to_string());
            self.snapshot.service.last_operation_status =
                Some(service_operation_state_name(last.status));
        }
        if self.host.active_host == HostKind::Service {
            self.snapshot.core = snapshot_core.clone();
        }
    }

    pub(crate) fn record_recoverable_error(
        &mut self,
        err: &AppError,
        target_host: Option<HostKind>,
    ) {
        let recoverable = !matches!(
            err.kind,
            AppErrorKind::ShuttingDown | AppErrorKind::ActorClosed
        );
        if target_host.is_some() {
            self.host.last_failed_switch_target = target_host;
        }
        let target_host = target_host.or(self.host.last_failed_switch_target);
        self.host.recoverable_error = Some(RecoverableErrorSnapshot {
            kind: err.kind,
            message: redact_text(&err.message, &[&self.storage.settings.controller_secret]),
            recoverable,
            target_host,
        });
        self.refresh_host_snapshots();
        self.publish();
    }

    pub(crate) fn start_service_poll(&mut self) {
        if self.host.active_service_poll.is_some() || !self.should_poll_service() {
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
        self.host.next_service_poll_seq = self.host.next_service_poll_seq.saturating_add(1);
        let id = self.host.next_service_poll_seq;
        let epoch = self.host.service_poll_epoch;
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
        self.host.active_service_poll = Some(ActiveServicePoll {
            id,
            epoch,
            cancel,
            join,
            result_rx,
        });
        self.host.next_service_poll_at = None;
    }

    pub(crate) fn schedule_next_service_poll(&mut self) {
        if self.should_poll_service() && self.host.active_service_poll.is_none() {
            let interval = self
                .options
                .service_poll_interval
                .clamp(Duration::from_millis(50), Duration::from_secs(60));
            self.host.next_service_poll_at = Some(TokioInstant::now() + interval);
        } else {
            self.host.next_service_poll_at = None;
        }
    }

    pub(crate) async fn reconcile_persisted_host_switch(
        &mut self,
        record: HostSwitchRecord,
    ) -> Result<(), AppError> {
        let op_id = Uuid::parse_str(&record.operation_id).map_err(|_| {
            AppError::new(
                AppErrorKind::StorageFailed,
                "host_switch operation_id is invalid",
            )
        })?;
        self.host.host_switch = Some(record.clone());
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
                    self.host.host_ownership_unconfirmed = false;
                    self.host.recoverable_error = None;
                    self.host.last_failed_switch_target = None;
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

    pub(crate) async fn stop_local_with_budget(
        &mut self,
        budget: Duration,
    ) -> Result<(), AppError> {
        let backend = self.host.local_core.clone().or_else(|| {
            if self.host.active_host == HostKind::Local {
                self.host.core.clone()
            } else {
                None
            }
        });
        let Some(backend) = backend else {
            return Ok(());
        };
        let budget = budget.max(Duration::from_millis(50));
        let deadline = TokioInstant::now() + budget;
        let secret = self.storage.settings.controller_secret.clone();
        let last_err: AppError = loop {
            let current = backend.status();
            if current.state == CoreState::Stopped && current.pid.is_none() {
                let rx = backend.events();
                self.drain_core_receiver(&rx);
                if self.host.active_host == HostKind::Local {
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
                if self.host.active_host == HostKind::Local {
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
        if self.host.active_host == HostKind::Local {
            self.snapshot.core = CoreStatusSnapshot::from_core_status(&after, &secret);
            self.publish();
        }
        self.reconcile_streams_and_polling().await;
        Err(last_err)
    }

    pub(crate) async fn run_forward_switch(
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
            self.storage.settings = settings;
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
            if self.storage.settings.system_proxy_enabled {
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
            if let Some(local) = &self.host.local_core {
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
}
