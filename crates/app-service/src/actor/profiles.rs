use super::*;
use subscription::profile::SubscriptionUpdatePolicy;

pub(crate) struct PreparedSubscriptionRefresh {
    pub(crate) service: ProfileService,
    pub(crate) profile_id: String,
    pub(crate) name_hint: String,
    pub(crate) url: String,
    pub(crate) user_agent: Option<String>,
    pub(crate) update_policy: SubscriptionUpdatePolicy,
    pub(crate) token: ProfileRefreshToken,
}

pub fn resolve_profile_revision_sync(
    store: &ProfileStore,
    paths: &AppPaths,
    secret: &str,
    profile_id: &str,
    source_revision: Option<String>,
) -> Result<(String, String), AppError> {
    let entry = store
        .find_profile(profile_id)
        .map_err(|e| AppError::from_store(&e, secret))?
        .ok_or_else(|| {
            AppError::from_store(
                &StoreError::ProfileNotFound {
                    profile_id: profile_id.to_string(),
                },
                secret,
            )
        })?;
    let rev = source_revision
        .or(entry.active_revision)
        .or_else(|| latest_revision_on_disk(paths, profile_id));
    match rev {
        Some(rev) => Ok((profile_id.to_string(), rev)),
        None => Err(AppError::new(
            AppErrorKind::ProfileParse,
            "profile has no downloaded source revision to apply",
        )),
    }
}

pub type CandidateSources = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

pub enum CandidateTarget {
    ActiveProfileOrBootstrap,
    SpecificProfile {
        profile_id: String,
        source_revision: Option<String>,
    },
    BootstrapDirect,
    LocalEmergencyBootstrap,
}

pub fn apply_non_core_patch(settings: &mut AppSettings, patch: &SettingsPatch) {
    if let Some(url) = &patch.test_url {
        settings.test_url = url.clone();
    }
    if let Some(timeout) = patch.test_timeout_ms {
        settings.test_timeout_ms = timeout;
    }
    if let Some(bypass) = &patch.system_proxy_bypass {
        settings.system_proxy_bypass = bypass.clone();
    }
    if let Some(flag) = patch.disable_system_proxy_on_core_failure {
        settings.disable_system_proxy_on_core_failure = flag;
    }
    if let Some(flag) = patch.auto_update_subscriptions {
        settings.auto_update_subscriptions = flag;
    }
    if let Some(flag) = patch.close_to_tray {
        settings.close_to_tray = flag;
    }
    if let Some(flag) = patch.auto_check_app_update {
        settings.auto_check_app_update = flag;
    }
    if let Some(source) = &patch.app_update_source {
        settings.app_update_source = source.clone();
    }
    if let Some(ignored) = &patch.ignored_app_update_version {
        settings.ignored_app_update_version = ignored.clone();
    }
}

pub fn latest_revision_on_disk(paths: &AppPaths, profile_id: &str) -> Option<String> {
    let dir = paths.revisions_dir(profile_id).ok()?;
    let entries = std::fs::read_dir(dir).ok()?;
    let mut best: Option<(std::time::SystemTime, String)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let Some(stem) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        if core_manager::paths::validate_id(&stem, "source revision").is_err() {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        if best
            .as_ref()
            .is_none_or(|(t, existing)| (modified, &stem) > (*t, existing))
        {
            best = Some((modified, stem));
        }
    }
    best.map(|(_, stem)| stem)
}

impl ActorState {
    pub(crate) async fn reconcile_profile_metadata(
        &mut self,
        profile_id: Option<&str>,
        source_revision: Option<&str>,
    ) -> Result<(), AppError> {
        let store = self.storage.profile_store.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let pid = profile_id.map(str::to_string);
        let rev = source_revision.map(str::to_string);
        run_blocking_io(move || {
            store
                .reconcile_active_profile(pid.as_deref(), rev.as_deref())
                .map(|_| ())
                .map_err(|e| AppError::from_store(&e, &secret))
        })
        .await
    }

    pub(crate) fn push_core_status_event(&mut self) {
        if self
            .event_tx
            .try_send(AppEvent::CoreStatus(self.snapshot.core.clone()))
            .is_err()
        {
            self.snapshot.busy.dropped_events += 1;
        }
    }

    pub(crate) async fn promote_bg_pending(&mut self) {
        loop {
            let mut promoted = false;
            for slot_idx in 0..MAX_BG_SLOTS {
                if self.polling.bg_slots[slot_idx].is_some() {
                    continue;
                }
                if let Some(pos) = self
                    .polling
                    .bg_pending
                    .iter()
                    .position(|env| bg_slot_index(&env.command) == slot_idx)
                    && let Some(env) = self.polling.bg_pending.remove(pos)
                {
                    self.launch_background_command(env, slot_idx).await;
                    promoted = true;
                }
            }
            if !promoted {
                break;
            }
        }
    }

    pub(crate) async fn prepare_manual_refresh(
        &mut self,
        profile_id: &str,
    ) -> Result<PreparedSubscriptionRefresh, AppError> {
        if self.host.host_switch.is_some()
            || self.persisted_host_switch_present()
            || self.host.host_ownership_unconfirmed
        {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "cannot refresh subscription while host switch or service ownership is unconfirmed",
            ));
        }
        let secret = self.storage.settings.controller_secret.clone();
        let service = self.profile_service()?;
        let pid = profile_id.to_string();
        let pid_for_lookup = pid.clone();
        let (service, spec) = tokio::task::spawn_blocking(move || {
            service
                .remote_request_spec(&pid_for_lookup)
                .map(|spec| (service, spec))
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::StorageFailed,
                format!("profile lookup task failed: {err}"),
            )
        })?
        .map_err(|e| AppError::from_subscription(&e, &[&secret]))?;
        self.snapshot.busy.refreshing_profiles.insert(pid.clone());
        self.publish();
        Ok(PreparedSubscriptionRefresh {
            service,
            profile_id: pid,
            name_hint: spec.name_hint,
            url: spec.url,
            user_agent: spec.user_agent,
            update_policy: spec.update_policy,
            token: spec.token,
        })
    }

    pub(crate) async fn run_auto_refresh_tick(&mut self) {
        let tick = self
            .options
            .auto_refresh_tick_interval
            .clamp(Duration::from_millis(30), Duration::from_secs(3600));
        self.polling.next_auto_refresh_at = Some(TokioInstant::now() + tick);
        if self.storage.ui_state.reload().await.is_err() {
            return;
        }

        if self.snapshot.phase != ActorPhase::Ready
            || self.polling.active_auto_refresh.is_some()
            || self.host.host_switch.is_some()
            || self.persisted_host_switch_present()
            || self.host.host_ownership_unconfirmed
        {
            return;
        }
        let global_enabled = self.storage.settings.auto_update_subscriptions;
        self.snapshot.auto_update.enabled = global_enabled;
        if !global_enabled {
            self.publish();
            return;
        }

        let Ok(file) = self.load_profiles_file().await else {
            return;
        };
        self.polling
            .auto_refresh_backoff
            .retain(|pid, _| file.profiles.iter().any(|p| &p.id == pid));
        let now_unix = now_unix_seconds();
        let now_instant = TokioInstant::now();
        let mut candidates: Vec<(i64, String)> = Vec::new();
        for entry in &file.profiles {
            if entry.kind != ProfileKind::Remote
                || !entry.auto_update
                || !entry.url.as_deref().is_some_and(|u| !u.trim().is_empty())
            {
                continue;
            }
            if self.snapshot.busy.refreshing_profiles.contains(&entry.id)
                || self.snapshot.auto_update.running_profile_id.as_deref()
                    == Some(entry.id.as_str())
            {
                continue;
            }
            if let Some(until) = self.polling.auto_refresh_backoff.get(&entry.id).copied() {
                if until > now_instant {
                    continue;
                }
                candidates.push((i64::MAX / 8, entry.id.clone()));
                continue;
            }
            let hours = entry
                .interval_hours
                .unwrap_or(DEFAULT_AUTO_INTERVAL_HOURS)
                .clamp(1, 8760);
            let interval_secs = (hours.saturating_mul(3600)) as i64;
            let overdue = match entry.last_updated_at {
                Some(ts) if ts <= now_unix => {
                    now_unix.saturating_sub(ts).saturating_sub(interval_secs)
                }
                Some(_) => continue,
                None => i64::MAX / 4,
            };
            if overdue >= 0 {
                candidates.push((overdue, entry.id.clone()));
            }
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let Some((_, profile_id)) = candidates.into_iter().next() else {
            return;
        };

        let service = match self.profile_service() {
            Ok(service) => service,
            Err(err) => {
                self.snapshot.auto_update.failed_refreshes =
                    self.snapshot.auto_update.failed_refreshes.saturating_add(1);
                self.snapshot.auto_update.last_error = Some(err.message.clone());
                self.push_notification(
                    NotificationLevel::Error,
                    format!("订阅自动更新失败：{}", err.message),
                    Some(err.kind),
                    None,
                    None,
                    Some(profile_id.clone()),
                );
                self.publish();
                return;
            }
        };

        let pid_for_lookup = profile_id.clone();
        let (service, spec) = match tokio::task::spawn_blocking(move || {
            service
                .remote_request_spec(&pid_for_lookup)
                .map(|spec| (service, spec))
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::StorageFailed,
                format!("auto refresh lookup task failed: {err}"),
            )
        }) {
            Ok(Ok(parts)) => parts,
            Ok(Err(e)) => {
                let err =
                    AppError::from_subscription(&e, &[&self.storage.settings.controller_secret]);
                self.record_auto_refresh_failure(&profile_id, tick, &err);
                self.publish();
                return;
            }
            Err(err) => {
                self.record_auto_refresh_failure(&profile_id, tick, &err);
                self.publish();
                return;
            }
        };

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let task_pid = profile_id.clone();
        let task_name = spec.name_hint.clone();
        let task_url = spec.url.clone();
        let user_agent = spec.user_agent.clone();
        let update_policy = spec.update_policy;
        let token = spec.token;
        let name_hint = spec.name_hint;
        let url = spec.url;
        let (tx, result_rx) = oneshot::channel();
        let join = tokio::spawn(async move {
            let req = RemoteFetchRequest {
                profile_id: Some(&task_pid),
                name_hint: &task_name,
                url: &task_url,
            };
            let fetch = service.download_remote_with_policy(
                &req,
                user_agent.as_deref(),
                update_policy,
                Some(&task_cancel),
            );
            tokio::pin!(fetch);
            let res = tokio::select! {
                biased;
                _ = task_cancel.cancelled() => return,
                r = &mut fetch => r.map_err(|e| AppError::from_subscription(&e, &[&secret])),
            };
            let _ = tx.send(res);
        });

        self.polling.active_auto_refresh = Some(ActiveAutoRefresh {
            profile_id: profile_id.clone(),
            name_hint,
            url,
            token,
            cancel,
            join,
            result_rx,
        });
        self.snapshot
            .busy
            .refreshing_profiles
            .insert(profile_id.clone());
        self.snapshot.auto_update.running_profile_id = Some(profile_id);
        self.publish();
    }

    pub(crate) async fn complete_active_auto_refresh(
        &mut self,
        outcome: Option<Result<DownloadedSubscription, AppError>>,
    ) {
        let Some(active) = self.polling.active_auto_refresh.take() else {
            return;
        };
        let ActiveAutoRefresh {
            profile_id,
            name_hint,
            url,
            token,
            ..
        } = active;
        let tick = self
            .options
            .auto_refresh_tick_interval
            .clamp(Duration::from_millis(30), Duration::from_secs(3600));
        self.snapshot.busy.refreshing_profiles.remove(&profile_id);
        if self.snapshot.auto_update.running_profile_id.as_deref() == Some(profile_id.as_str()) {
            self.snapshot.auto_update.running_profile_id = None;
        }
        self.rearm_auto_refresh_timer();
        if self.storage.ui_state.reload().await.is_err() || !self.auto_refresh_can_apply() {
            self.publish();
            return;
        }
        let Some(fetch_res) = outcome else {
            self.publish();
            return;
        };
        let downloaded = match fetch_res {
            Ok(downloaded) => downloaded,
            Err(err) => {
                if err.kind != AppErrorKind::ShuttingDown {
                    self.record_auto_refresh_failure(&profile_id, tick, &err);
                }
                self.publish();
                return;
            }
        };

        let fetch = match self
            .persist_download_off_actor(
                Some(profile_id.clone()),
                name_hint,
                url,
                downloaded,
                Some(token),
            )
            .await
        {
            Ok(Some(fetch)) => fetch,
            Ok(None) => {
                self.refresh_profiles_snapshot().await.ok();
                self.publish();
                return;
            }
            Err(err) => {
                if err.kind == AppErrorKind::ProfileNotFound {
                    self.refresh_profiles_snapshot().await.ok();
                } else if err.kind != AppErrorKind::ShuttingDown {
                    self.record_auto_refresh_failure(&profile_id, tick, &err);
                }
                self.publish();
                return;
            }
        };

        let is_active = self
            .load_profiles_file()
            .await
            .map(|f| f.active_profile_id.as_deref() == Some(profile_id.as_str()))
            .unwrap_or(false);

        let apply_res: Result<(), AppError> = if is_active {
            match self.allocate_persisted_op_seq().await {
                Ok(op_seq) => {
                    self.apply_profile_revision_inner(&profile_id, &fetch.source_revision, op_seq)
                        .await
                }
                Err(err) => Err(err),
            }
        } else {
            Ok(())
        };
        match apply_res {
            Ok(()) => {
                self.snapshot.auto_update.completed_refreshes = self
                    .snapshot
                    .auto_update
                    .completed_refreshes
                    .saturating_add(1);
                self.snapshot.auto_update.last_error = None;
                self.polling.auto_refresh_backoff.remove(&profile_id);
                self.refresh_profiles_snapshot().await.ok();
            }
            Err(err) => {
                self.record_auto_refresh_failure(&profile_id, tick, &err);
                self.refresh_profiles_snapshot().await.ok();
            }
        }
        self.publish();
    }

    pub(crate) async fn refresh_service_status_command_inner(&mut self) -> Result<(), AppError> {
        self.recompute_service_installed().await;
        if !self.host.service_installed {
            self.refresh_host_snapshots();
            self.publish();
            return Ok(());
        }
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
                    self.adopt_service_host_fail_closed(st).await?;
                    self.refresh_host_snapshots();
                    self.publish();
                    return Ok(());
                }
                if self.host.active_host == HostKind::Service {
                    self.install_service_backend(st)?;
                }
                self.host.host_ownership_unconfirmed = false;
                self.refresh_host_snapshots();
                self.publish();
                Ok(())
            }
            Err(err) => {
                self.record_service_disconnected(&err.message);
                if self.host.active_host == HostKind::Service || self.host.host_switch.is_some() {
                    self.record_recoverable_error(
                        &err,
                        self.host.host_switch.as_ref().map(|r| r.to_host),
                    );
                } else {
                    self.publish();
                }
                Err(err)
            }
        }
    }

    pub(crate) async fn guard_command_host_mutex(
        &mut self,
        command: &AppCommand,
    ) -> Result<(), AppError> {
        if self.host.cleared_host_switch_operation_id.is_some() {
            self.retry_cleared_host_switch_disk().await;
        }
        let unresolved = self.host.host_switch.is_some() || self.persisted_host_switch_present();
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
                | AppCommand::FetchProviders
                | AppCommand::SetConnectionsPageVisible { .. }
                | AppCommand::SetWindowVisible { .. }
                | AppCommand::SetConnectionsVisibility { .. }
                | AppCommand::StopStream { .. }
                | AppCommand::ClearLogs
                | AppCommand::ReadMerge { .. }
                | AppCommand::ValidateMerge { .. }
                | AppCommand::ExportDiagnostics { .. }
                | AppCommand::ExportBackup { .. }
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

    pub(crate) async fn start_service_core_inner(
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
        self.host.recoverable_error = None;
        self.refresh_settings_snapshot();
        self.refresh_profiles_snapshot().await?;
        if let Err(err) = self.refresh_proxies_from_core().await {
            tracing::warn!(error = %err, "proxy snapshot refresh failed");
        }
        self.reconcile_streams_and_polling().await;
        self.refresh_host_snapshots();
        Ok(self.snapshot.core.clone())
    }
}

impl AppActorHandle {
    pub async fn set_window_visible(&self, visible: bool) -> Result<VisibilitySnapshot, AppError> {
        self.execute_typed(AppCommand::SetWindowVisible { visible }, |out| match out {
            CommandOutcome::VisibilityChanged(snap) => Some(snap),
            _ => None,
        })
        .await
    }
}
