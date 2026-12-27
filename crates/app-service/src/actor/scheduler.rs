use super::*;

pub struct ActiveAutoRefresh {
    pub profile_id: String,
    pub name_hint: String,
    pub url: String,
    pub token: ProfileRefreshToken,
    pub cancel: CancellationToken,
    pub join: JoinHandle<()>,
    pub result_rx: oneshot::Receiver<Result<DownloadedSubscription, AppError>>,
}

pub async fn next_auto_refresh_output(
    slot: &mut Option<ActiveAutoRefresh>,
) -> Option<Result<DownloadedSubscription, AppError>> {
    let active = slot.as_mut()?;
    (&mut active.result_rx).await.ok()
}

impl ActorState {
    pub(crate) fn refresh_core_snapshot(&mut self) {
        if let Some(core) = &self.host.core {
            let status = core.status();
            if !self.snapshot.fake_ip_flush.in_flight
                && self.snapshot.fake_ip_flush.last_core_generation.is_some()
            {
                let live_gen = if matches!(status.state, CoreState::Running { .. }) {
                    status_core_generation(&status)
                } else {
                    None
                };
                if self.snapshot.fake_ip_flush.last_core_generation != live_gen {
                    self.snapshot.fake_ip_flush.last_core_generation = None;
                    self.snapshot.fake_ip_flush.last_completed_at_unix = None;
                    self.snapshot.fake_ip_flush.last_error = None;
                }
            }
            self.snapshot.core = CoreStatusSnapshot::from_core_status(
                &status,
                &self.storage.settings.controller_secret,
            );
        }
    }

    pub(crate) async fn sysproxy_status(
        &mut self,
    ) -> Result<gpui_proxy_platform::sysproxy::SysproxyStatus, AppError> {
        self.with_sysproxy(|mgr, backend| mgr.status(backend)).await
    }

    pub(crate) async fn reload_settings_best_effort(&mut self) {
        if let Ok(settings) = self.load_settings_from_disk().await {
            self.storage.settings = settings;
        }
    }

    pub(crate) async fn start_local_core_inner(
        &mut self,
        op_seq: u64,
    ) -> Result<CoreStatusSnapshot, AppError> {
        self.ensure_local_start_allowed().await?;
        self.ensure_core_backend().await?;
        if self
            .host
            .core
            .as_ref()
            .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }))
        {
            self.refresh_core_snapshot();
            return Ok(self.snapshot.core.clone());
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
        let status = self.apply_candidate(input).await?;
        Ok(CoreStatusSnapshot::from_core_status(
            &status,
            &self.storage.settings.controller_secret,
        ))
    }

    pub(crate) async fn delete_subscription_inner(
        &mut self,
        profile_id: &str,
        op_seq: u64,
    ) -> Result<bool, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        let profiles = self.load_profiles_file().await?;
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
            .host
            .core
            .as_ref()
            .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
        if was_active && running {
            let settings_snap = self
                .load_settings_from_disk()
                .await?
                .core_settings_snapshot();
            let input = self
                .candidate_input(CandidateTarget::BootstrapDirect, settings_snap, op_seq)
                .await?;
            self.apply_candidate(input).await?;
        } else if was_active {
            self.reconcile_profile_metadata(None, None).await?;
            self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        }

        let store = self.storage.profile_store.clone();
        let runtime_store = self.storage.runtime_store.clone();
        let paths = self.storage.paths.clone();
        let pid_for_task = profile_id.to_string();
        let secret_for_task = secret.clone();
        let dir_clean_warning = run_blocking_io(move || {
            if was_active {
                // Clear committed profile references before removing profile files so a later
                // reconcile_committed_metadata on actor restart never tries to restore deleted files.
                runtime_store
                    .update_state(|state| {
                        if let Some(committed) = state.committed_metadata.as_mut() {
                            committed.profile_id = None;
                            committed.source_revision = None;
                        }
                        Ok(())
                    })
                    .map_err(|e| {
                        AppError::with_secrets(
                            AppErrorKind::StorageFailed,
                            e.to_string(),
                            &[&secret_for_task],
                        )
                    })?;
            }

            store
                .delete_profile(&pid_for_task)
                .map_err(|e| AppError::from_store(&e, &secret_for_task))?;

            let warning = match paths.profile_dir(&pid_for_task) {
                Ok(dir) if dir.exists() => match std::fs::remove_dir_all(&dir) {
                    Ok(()) => None,
                    Err(err) => Some(format!("{err}")),
                },
                _ => None,
            };
            Ok(warning)
        })
        .await?;

        if let Some(err) = dir_clean_warning {
            self.push_notification(
                NotificationLevel::Warning,
                format!("订阅元数据已删除，但清理本地目录失败：{err}"),
                None,
                None,
                None,
                Some(profile_id.to_string()),
            );
        }

        self.refresh_profiles_snapshot().await?;
        self.refresh_core_snapshot();
        self.publish();
        Ok(was_active)
    }

    pub(crate) async fn build_subscription_result(
        &mut self,
        profile_id: &str,
        fetch: Option<ProfileFetchOutcome>,
        applied: bool,
    ) -> Result<SubscriptionResult, AppError> {
        self.refresh_profiles_snapshot().await?;
        self.publish();
        let file = self.load_profiles_file().await?;
        let entry = file
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| {
                AppError::from_store(
                    &StoreError::ProfileNotFound {
                        profile_id: profile_id.to_string(),
                    },
                    &self.storage.settings.controller_secret,
                )
            })?;
        let paths_for_latest = self.storage.paths.clone();
        let pid_for_latest = profile_id.to_string();
        let latest_fallback = tokio::task::spawn_blocking(move || {
            latest_revision_on_disk(&paths_for_latest, &pid_for_latest)
        })
        .await
        .ok()
        .flatten();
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
                entry
                    .active_revision
                    .clone()
                    .unwrap_or_else(|| latest_fallback.unwrap_or_default()),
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

    pub(crate) async fn set_system_proxy_inner(&mut self, enabled: bool) -> Result<(), AppError> {
        self.set_system_proxy_inner_with_permission(enabled, false)
            .await
    }

    pub(crate) fn poll_interval_duration(&self) -> Duration {
        self.options
            .connection_poll_interval
            .clamp(Duration::from_millis(25), Duration::from_secs(60))
    }

    pub(crate) fn cancel_active_poll(&mut self) {
        if let Some(poll) = self.polling.active_poll.take() {
            poll.cancel.cancel();
            poll.join.abort();
        }
    }

    pub(crate) fn schedule_next_poll(&mut self) {
        self.polling.next_poll_at = if self.should_poll_connections() {
            Some(TokioInstant::now() + self.poll_interval_duration())
        } else {
            None
        };
    }

    pub(crate) fn handle_open_finished(&mut self, open: crate::streams::OpenFinished) {
        if self.apply_open_finished(open) {
            self.publish();
        }
    }

    pub(crate) fn dismiss_deep_link_import_inner(
        &mut self,
        request_id: &str,
    ) -> Result<(), AppError> {
        let matches = self
            .platform
            .pending_deep_link
            .as_ref()
            .is_some_and(|(prompt, _)| prompt.request_id == *request_id);
        if !matches {
            return Err(AppError::new(
                AppErrorKind::DeepLinkConfirmationMismatch,
                "subscription import confirmation is no longer pending or request_id does not match",
            ));
        }
        self.platform.pending_deep_link = None;
        self.snapshot.deep_link.pending_import = None;
        self.publish();
        Ok(())
    }

    pub(crate) async fn set_subscription_interval_inner(
        &mut self,
        profile_id: &str,
        interval_hours: Option<u64>,
    ) -> Result<ProfileSummary, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        if let Some(hours) = interval_hours
            && !(1..=8760).contains(&hours)
        {
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "interval_hours must be between 1 and 8760",
            ));
        }
        let store = self.storage.profile_store.clone();
        let pid_owned = profile_id.to_string();
        let secret_for_save = secret.clone();
        run_blocking_io(move || {
            store
                .set_user_interval(&pid_owned, interval_hours)
                .map_err(|e| AppError::from_store(&e, &secret_for_save))
        })
        .await?;
        self.polling.auto_refresh_backoff.remove(profile_id);
        self.refresh_profiles_snapshot().await?;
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

    pub(crate) fn finish_background_now(
        &mut self,
        env: Envelope,
        result: Result<CommandOutcome, AppError>,
    ) {
        let op_seq = env.op_seq.unwrap_or(0);
        self.provider_contexts.remove(&env.operation_id);
        self.clear_busy_for(&env.command, env.selection_seq);
        self.emit_completion_notification(&env.command, &result, &env.operation_id, op_seq);
        self.publish();
        send_envelope_completion(env, op_seq, result);
    }

    pub(crate) fn prepare_manual_add(
        &self,
        url: String,
        name: Option<String>,
        activate: bool,
    ) -> Result<(ProfileService, String, String, bool), AppError> {
        let trimmed = url.trim();
        let secret = self.storage.settings.controller_secret.clone();
        let parsed = url::Url::parse(trimmed).map_err(|_| {
            AppError::with_secrets(
                AppErrorKind::ProfileDownload,
                "subscription URL is invalid",
                &[&secret, &url],
            )
        })?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(AppError::with_secrets(
                AppErrorKind::ProfileDownload,
                "subscription URL scheme must be http or https",
                &[&secret, &url],
            ));
        }
        let name_hint = name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| {
            url_host_hint(trimmed).unwrap_or_else(|| "subscription".to_string())
        });
        let service = self.profile_service()?;
        Ok((service, trimmed.to_string(), name_hint, activate))
    }

    pub(crate) async fn drain_ready_bg_tasks(
        &mut self,
        bg_done_rx: &async_channel::Receiver<BgTaskDone>,
    ) {
        let mut batch = Vec::new();
        for _ in 0..32 {
            match bg_done_rx.try_recv() {
                Ok(done) => batch.push(done),
                Err(_) => break,
            }
        }
        for done in batch {
            self.handle_bg_task_done(done).await;
        }
    }

    pub(crate) async fn allocate_persisted_op_seq(&mut self) -> Result<u64, AppError> {
        let seq = self.storage.next_op_seq;
        let next = seq.saturating_add(1);
        self.storage
            .ui_state
            .write_fields(&[("next_op_seq", json!(next))])
            .await?;
        self.storage.next_op_seq = next;
        Ok(seq)
    }

    pub(crate) fn rearm_auto_refresh_timer(&mut self) {
        let tick = self
            .options
            .auto_refresh_tick_interval
            .clamp(Duration::from_millis(50), Duration::from_secs(60));
        self.polling.next_auto_refresh_at = Some(TokioInstant::now() + tick);
    }

    pub(crate) fn auto_refresh_can_apply(&self) -> bool {
        self.snapshot.phase == ActorPhase::Ready
            && self.host.host_switch.is_none()
            && !self.persisted_host_switch_present()
            && !self.host.host_ownership_unconfirmed
    }

    pub(crate) fn service_keep_running_on_exit(&self) -> bool {
        self.storage.settings.service_keep_running_on_ui_exit
    }

    pub(crate) async fn query_and_record_service_status(
        &mut self,
        _reconnecting_hint: bool,
    ) -> Result<ServiceStatus, AppError> {
        self.fetch_service_status_once().await
    }

    pub(crate) async fn drain_finished_service_poll(&mut self) {
        let outcome = match self.host.active_service_poll.as_mut() {
            None => return,
            Some(poll) => match poll.result_rx.try_recv() {
                Ok(res) => Some(res),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => return,
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    let (id, epoch) = self
                        .host
                        .active_service_poll
                        .as_ref()
                        .map(|p| (p.id, p.epoch))
                        .unwrap_or((0, 0));
                    self.complete_service_poll_from(ServicePollFinished {
                        id,
                        epoch,
                        outcome: None,
                    })
                    .await;
                    return;
                }
            },
        };
        let (id, epoch) = self
            .host
            .active_service_poll
            .as_ref()
            .map(|p| (p.id, p.epoch))
            .unwrap_or((0, 0));
        self.complete_service_poll_from(ServicePollFinished { id, epoch, outcome })
            .await;
    }

    pub(crate) async fn complete_service_target_after_reconcile(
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
        self.storage.settings = settings;
        self.install_service_backend(st)?;
        self.clear_host_switch().await?;
        self.host.host_ownership_unconfirmed = false;
        self.host.recoverable_error = None;
        self.host.last_failed_switch_target = None;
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

    pub(crate) fn switch_poll_interval(&self) -> Duration {
        self.options
            .host_switch_poll_interval
            .clamp(Duration::from_millis(10), Duration::from_secs(1))
    }

    pub(crate) fn local_exit_confirmed(st: &CoreStatus) -> bool {
        st.pid.is_none() && matches!(st.state, CoreState::Stopped | CoreState::Crashed { .. })
    }

    pub(crate) async fn switch_tun_inner(
        &mut self,
        enabled: bool,
        op_seq: u64,
    ) -> Result<(), AppError> {
        self.switch_tun_inner_mode(enabled, op_seq, false).await
    }
}

impl AppActorHandle {
    /// Latest snapshot synchronously from a `watch` slot (never blocks the actor).
    pub fn snapshot(&self) -> AppSnapshot {
        self.inner.snap_rx.borrow().clone()
    }

    #[cfg(test)]
    pub(crate) fn queued_command_count(&self) -> usize {
        self.inner.cmd_tx.len()
    }

    /// Latest-only snapshot stream. In `cx.spawn`, await `changed().await` then call
    /// `borrow_and_update()` to read and mark the value seen so the loop never busy-spins.
    pub fn subscribe_snapshots(&self) -> watch::Receiver<AppSnapshot> {
        self.inner.snap_rx.clone()
    }

    pub fn subscribe_traffic(&self) -> watch::Receiver<TrafficSnapshot> {
        self.inner.traffic_rx.clone()
    }

    pub fn traffic_snapshot(&self) -> TrafficSnapshot {
        self.inner.traffic_rx.borrow().clone()
    }

    pub fn logs_snapshot(&self) -> LogSnapshot {
        self.inner.logs_rx.borrow().clone()
    }

    pub fn try_submit(&self, command: AppCommand) -> Submission {
        self.try_submit_with(command, false)
    }

    pub(crate) async fn execute_for_typed(
        &self,
        command: AppCommand,
    ) -> Result<CommandOutcome, AppError> {
        let submission = self.submit_with(command, true).await;
        submission.await.result
    }

    pub async fn delete_subscription(&self, profile_id: &str) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::DeleteSubscription {
            profile_id: profile_id.to_string(),
        })
        .await
        .map(|_| ())
    }

    pub async fn recover_core(&self) -> Result<CoreStatusSnapshot, AppError> {
        self.execute_core_status(AppCommand::RecoverCore).await
    }

    pub async fn set_system_proxy(&self, enabled: bool) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::SetSystemProxy { enabled })
            .await
            .map(|_| ())
    }

    pub async fn refresh_rules(&self) -> Result<RulesSnapshot, AppError> {
        self.execute_typed(AppCommand::FetchRules, |out| match out {
            CommandOutcome::RulesSnapshot(snap) => Some(snap),
            _ => None,
        })
        .await
    }

    pub async fn close_all_connections(&self) -> Result<ConnectionCloseResult, AppError> {
        self.execute_typed(AppCommand::CloseAllConnections, |out| match out {
            CommandOutcome::ConnectionsClosed(res) => Some(res),
            _ => None,
        })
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

    pub async fn dismiss_deep_link_import(&self, request_id: &str) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::DismissDeepLinkImport {
            request_id: request_id.to_string(),
        })
        .await
        .map(|_| ())
    }

    pub async fn set_tun_enabled(&self, enabled: bool) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::SetTunEnabled { enabled })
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

    pub async fn clear_recoverable_error(&self) -> Result<(), AppError> {
        self.execute_for_typed(AppCommand::ClearRecoverableError)
            .await
            .map(|_| ())
    }

    pub(crate) fn cached_shutdown_report(&self) -> Option<ShutdownReport> {
        self.inner
            .shutdown_report
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}
