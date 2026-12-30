use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoResourceState {
    pub name: String,
    pub present: bool,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreResourceStatus {
    pub resolved_core: PathBuf,
    pub core_exists: bool,
    pub source_label: String,
    pub core_bytes: u64,
    pub geodata: Vec<GeoResourceState>,
    pub geo_commit_sha: Option<String>,
    pub geo_source_label: String,
    pub geo_service_host: bool,
}

pub async fn run_blocking_io<F, T>(op: F) -> Result<T, AppError>
where
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(op).await.map_err(|err| {
        AppError::new(
            AppErrorKind::StorageFailed,
            format!("blocking I/O task failed: {err}"),
        )
    })?
}

pub fn make_absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    }
}

pub fn resolve_core_path(
    explicit: Option<&Path>,
    settings: &AppSettings,
    paths: &AppPaths,
) -> PathBuf {
    resolve_core_selection(explicit, settings, paths).0
}

pub fn resolve_core_selection(
    explicit: Option<&Path>,
    settings: &AppSettings,
    paths: &AppPaths,
) -> (PathBuf, &'static str) {
    if let Some(custom) = settings
        .custom_core_path
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        return (make_absolute(custom), "自定义内核路径");
    }
    if let Some(explicit) = explicit {
        return (make_absolute(explicit), "环境变量指定内核");
    }
    let core_name = gpui_proxy_platform::CORE_BINARY_NAME;
    let mut candidates = vec![(
        paths.core_data_dir().join(core_name),
        "用户 Core 目录（安装器同步）",
    )];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push((
            dir.join("resources").join("core").join(core_name),
            "安装程序资源目录",
        ));
        candidates.push((dir.join(core_name), "可执行文件同级目录"));
    }
    #[cfg(debug_assertions)]
    if let Some(workspace_root) = PathBuf::from(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2) {
        candidates.push((
            workspace_root
                .join("resources")
                .join("core")
                .join(core_name),
            "仓库内置资源",
        ));
    }
    candidates.push((
        make_absolute(&Path::new("resources").join("core").join(core_name)),
        "工作目录 resources/core",
    ));
    candidates
        .iter()
        .find(|(p, _)| p.exists())
        .cloned()
        .unwrap_or_else(|| candidates[0].clone())
}

impl ActorState {
    pub(crate) async fn run_shutdown_cleanup(&mut self, finalize_core: bool) -> ShutdownReport {
        let reload_err = self.storage.ui_state.reload().await.err();
        if self.host.host_switch.is_some() || self.persisted_host_switch_present() {
            let mut report = self.run_unresolved_switch_shutdown_cleanup().await;
            if let Some(err) = reload_err {
                report.clean_exit = false;
                report.errors.push(err);
            }
            return report;
        }
        if self.host.active_host == HostKind::Service {
            return self.run_service_shutdown_cleanup(finalize_core).await;
        }
        let mut errors = Vec::new();
        self.snapshot.phase = ActorPhase::ShuttingDown;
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

        let mut core_stopped = true;
        let mut stop_failed = false;
        if let Some(core) = self.host.core.clone() {
            let secret = self.storage.settings.controller_secret.clone();
            let (stop_res, stop_events) = {
                let events_rx = self.host.core_events_rx.clone();
                run_with_core_events(events_rx, core.stop()).await
            };
            for ev in stop_events {
                self.handle_core_event(ev).await;
            }
            if let Err(e) = &stop_res
                && !matches!(e, SupervisorError::NotRunning)
            {
                stop_failed = true;
                let err = AppError::from_supervisor(e, &secret);
                tracing::warn!(error = %err, "core stop during shutdown failed");
                errors.push(err);
            }
            if finalize_core {
                let (shutdown_res, shutdown_events) = {
                    let events_rx = self.host.core_events_rx.clone();
                    run_with_core_events(events_rx, core.shutdown()).await
                };
                for ev in shutdown_events {
                    self.handle_core_event(ev).await;
                }
                match shutdown_res {
                    Ok(status) => {
                        core_stopped = !matches!(
                            status.state,
                            CoreState::Running { .. }
                                | CoreState::Starting { .. }
                                | CoreState::Restarting { .. }
                        );
                        self.clear_terminated_local_core(&core);
                    }
                    Err(e) => {
                        core_stopped = false;
                        let err = AppError::from_supervisor(&e, &secret);
                        tracing::warn!(error = %err, "core supervisor shutdown during cleanup failed");
                        errors.push(err);
                    }
                }
            } else {
                let status = core.status();
                core_stopped = !stop_failed && matches!(status.state, CoreState::Stopped);
            }
        }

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
        self.refresh_settings_snapshot();
        self.refresh_sysproxy_snapshot().await;
        self.refresh_core_snapshot();
        if !self.host.core.as_ref().is_some_and(|c| {
            matches!(
                c.status().state,
                CoreState::Running { .. }
                    | CoreState::Starting { .. }
                    | CoreState::Restarting { .. }
            )
        }) {
            self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        }

        let mut pre_clean = core_stopped && sysproxy_restored && errors.is_empty();
        if !finalize_core
            && pre_clean
            && let Err(err) = self.join_core_supervisor().await
        {
            errors.push(err);
        }
        pre_clean = core_stopped && sysproxy_restored && errors.is_empty();
        let write_res = self.write_last_exit_clean(pre_clean).await;
        if let Err(err) = write_res {
            tracing::warn!(error = %err, "persisting last_exit_clean failed");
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

    pub(crate) async fn post_commit_reconcile(
        &mut self,
        profile_id: Option<&str>,
        source_revision: Option<&str>,
        input_settings: &CoreSettingsSnapshot,
        status: &CoreStatus,
    ) -> Result<(), AppError> {
        let mut settings = self.load_settings_from_disk().await?;
        let mut applied = input_settings.clone();
        if let Some(p) = status.mixed_port {
            applied.mixed_port = p;
        }
        if let Some(p) = status.controller_port {
            applied.controller_port = p;
        }
        settings.apply_core_settings_snapshot(&applied);
        self.save_settings_to_disk(settings.clone()).await?;
        self.reconcile_profile_metadata(profile_id, source_revision)
            .await?;

        self.storage.settings = settings;
        let runtime_store_for_rev = self.storage.runtime_store.clone();
        let runtime_state = run_blocking_io(move || {
            runtime_store_for_rev
                .load_state()
                .map_err(|e| AppError::new(AppErrorKind::StorageFailed, e.to_string()))
        })
        .await
        .ok();
        self.storage.settings_revision = runtime_state
            .and_then(|s| s.committed_metadata.map(|m| m.settings_revision))
            .unwrap_or(self.storage.settings_revision)
            .max(self.storage.settings_revision);
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        self.refresh_profiles_snapshot().await?;
        if (matches!(status.state, CoreState::Running { .. }) || self.snapshot.core.is_running())
            && let Err(err) = self.refresh_proxies_from_core().await
        {
            tracing::warn!(error = %err, "proxy snapshot refresh failed");
        }
        self.sync_sysproxy_after_core_change().await;
        Ok(())
    }

    pub(crate) async fn apply_profile_revision_inner(
        &mut self,
        profile_id: &str,
        source_revision: &str,
        op_seq: u64,
    ) -> Result<(), AppError> {
        let settings_snap = self
            .load_settings_from_disk()
            .await?
            .core_settings_snapshot();
        let input = self
            .candidate_input(
                CandidateTarget::SpecificProfile {
                    profile_id: profile_id.to_string(),
                    source_revision: Some(source_revision.to_string()),
                },
                settings_snap,
                op_seq,
            )
            .await?;
        self.apply_candidate(input).await.map(|_| ())
    }

    pub(crate) async fn select_node_inner(
        &mut self,
        group: &str,
        node: &str,
        selection_seq: u64,
    ) -> Result<SelectionResult, AppError> {
        let latest = self
            .selection
            .group_selection_seq
            .get(group)
            .copied()
            .unwrap_or(0);
        if selection_seq < latest {
            return Err(AppError::new(
                AppErrorKind::SelectionFailed,
                format!(
                    "stale selection_seq {selection_seq} for group '{group}' is below latest {latest}"
                ),
            ));
        }
        let core_ref = self.ensure_core_backend().await?;
        if !matches!(core_ref.status().state, CoreState::Running { .. }) {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "cannot select a node while the core is not running",
            ));
        }
        let prev = self
            .selection
            .group_selection_seq
            .get(group)
            .copied()
            .unwrap_or(0);
        self.selection
            .group_selection_seq
            .insert(group.to_string(), prev.max(selection_seq));
        self.snapshot
            .busy
            .selecting_groups
            .insert(group.to_string());
        self.publish();

        let events_rx = self.host.core_events_rx.clone();
        let (res, events) =
            { run_with_core_events(events_rx, core_ref.switch_node(group, node)).await };
        for ev in events {
            self.handle_core_event(ev).await;
        }

        let current_gen = self
            .host
            .core
            .as_ref()
            .map(|c| status_core_generation(&c.status()))
            .unwrap_or(None);
        let is_latest = self
            .selection
            .group_selection_seq
            .get(group)
            .copied()
            .unwrap_or(selection_seq)
            <= selection_seq;

        match res {
            Ok(outcome) => {
                let out_gen = outcome.core_generation.to_string();
                let prev_applied = self
                    .selection
                    .group_last_applied_seq
                    .get(group)
                    .copied()
                    .unwrap_or(0);
                if current_gen.as_deref() == Some(out_gen.as_str())
                    && is_latest
                    && selection_seq >= prev_applied
                {
                    self.selection
                        .group_last_applied_seq
                        .insert(group.to_string(), selection_seq);
                    let preferred = self.preferred_group_order().await;
                    let timeout_ms = self.storage.settings.test_timeout_ms;
                    let preserved_meta = if self.snapshot.proxies.core_generation.as_deref()
                        == Some(out_gen.as_str())
                    {
                        self.snapshot.proxies.delay_meta.clone()
                    } else {
                        BTreeMap::new()
                    };
                    let mut built = build_proxies_snapshot(
                        outcome.proxies,
                        out_gen.clone(),
                        &preferred,
                        &self.selection.group_last_applied_seq,
                        &self.selection.tested_nodes,
                        timeout_ms,
                    );
                    built.delay_meta = preserved_meta;
                    self.snapshot.proxies = Arc::new(built);
                }
                self.refresh_core_snapshot();
                Ok(SelectionResult {
                    group: group.to_string(),
                    node: node.to_string(),
                    selection_seq,
                    core_generation: out_gen,
                })
            }
            Err(e) => {
                if let Err(err) = self.refresh_proxies_from_core().await {
                    tracing::warn!(error = %err, "proxy snapshot refresh failed");
                }
                self.refresh_core_snapshot();
                let mut err =
                    AppError::from_supervisor(&e, &self.storage.settings.controller_secret);
                if matches!(
                    err.kind,
                    AppErrorKind::CoreConfigRejected | AppErrorKind::CoreLifecycle
                ) && !matches!(e, SupervisorError::StartupFailed { .. })
                {
                    err.kind = AppErrorKind::SelectionFailed;
                }
                Err(err)
            }
        }
    }

    pub(crate) async fn set_custom_core_path_inner(
        &mut self,
        path: Option<PathBuf>,
    ) -> Result<SettingsSnapshot, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        let normalized = match path {
            Some(raw) => {
                if raw.as_os_str().is_empty() {
                    return Err(AppError::new(
                        AppErrorKind::SettingsInvalid,
                        "custom_core_path must not be empty",
                    ));
                }
                let abs = make_absolute(&raw);
                let abs_for_check = abs.clone();
                let is_file = tokio::task::spawn_blocking(move || abs_for_check.is_file())
                    .await
                    .unwrap_or(false);
                if !is_file {
                    return Err(AppError::with_secrets(
                        AppErrorKind::CoreNotFound,
                        format!("custom core executable does not exist: {}", abs.display()),
                        &[&secret],
                    ));
                }
                Some(abs)
            }
            None => None,
        };

        let local_running_backend = self.host.local_core.clone().or_else(|| {
            if self.host.active_host == HostKind::Local {
                self.host.core.clone()
            } else {
                None
            }
        });
        if local_running_backend.as_ref().is_some_and(|c| {
            matches!(
                c.status().state,
                CoreState::Running { .. }
                    | CoreState::Starting { .. }
                    | CoreState::Restarting { .. }
            )
        }) {
            return Err(AppError::new(
                AppErrorKind::CoreLifecycle,
                "stop the core before changing custom_core_path",
            ));
        }

        let mut settings = self.load_settings_from_disk().await?;
        settings.custom_core_path = normalized;
        self.save_settings_to_disk(settings.clone()).await?;
        self.storage.settings = settings;

        if let Some(local) = self.host.local_core.take() {
            let events_rx = self
                .host
                .core_events_rx
                .clone()
                .or_else(|| Some(local.events()));
            let (_, events) = run_with_core_events(events_rx, local.shutdown()).await;
            for ev in events {
                if self.host.active_host == HostKind::Local
                    && self
                        .host
                        .core
                        .as_ref()
                        .is_some_and(|c| Arc::ptr_eq(c, &local))
                {
                    self.handle_core_event(ev).await;
                }
            }
        }
        self.host.local_core = None;
        self.host.core_init_error = None;
        if self.host.active_host == HostKind::Local {
            self.host.core = None;
            self.host.core_events_rx = None;
            self.ensure_core_backend().await?;
        }
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        self.reconcile_streams_and_polling().await;
        self.publish();
        Ok(self.snapshot.settings.clone())
    }

    pub(crate) async fn set_subscription_auto_update_inner(
        &mut self,
        profile_id: &str,
        auto_update: bool,
    ) -> Result<ProfileSummary, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        let store = self.storage.profile_store.clone();
        let pid_owned = profile_id.to_string();
        let secret_for_save = secret.clone();
        run_blocking_io(move || {
            store
                .set_auto_update(&pid_owned, auto_update)
                .map_err(|e| AppError::from_store(&e, &secret_for_save))
        })
        .await?;
        if !auto_update {
            self.polling.auto_refresh_backoff.remove(profile_id);
        }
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

    pub(crate) async fn edit_subscription_inner(
        &mut self,
        profile_id: &str,
        patch: &ProfileEditPatch,
    ) -> Result<ProfileSummary, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        let service = self.profile_service()?;
        let pid_owned = profile_id.to_string();
        let patch_owned = patch.clone();
        let extra_secret_a = patch.url.clone().unwrap_or_default();
        let extra_secret_b = patch.user_agent.clone().unwrap_or_default();
        let entry = run_blocking_io(move || {
            service.edit_profile(&pid_owned, &patch_owned).map_err(|e| {
                AppError::from_subscription(&e, &[&secret, &extra_secret_a, &extra_secret_b])
            })
        })
        .await?;
        if patch.url.is_some() || patch.update_policy.is_some() {
            self.polling.auto_refresh_backoff.remove(profile_id);
        }
        self.refresh_profiles_snapshot().await?;
        self.publish();
        self.snapshot
            .profiles
            .profiles
            .iter()
            .find(|p| p.id == entry.id)
            .cloned()
            .ok_or_else(|| {
                AppError::from_store(
                    &StoreError::ProfileNotFound {
                        profile_id: profile_id.to_string(),
                    },
                    &self.storage.settings.controller_secret,
                )
            })
    }

    pub(crate) fn is_background_command(&self, command: &AppCommand) -> bool {
        matches!(
            command,
            AppCommand::AddSubscription { .. }
                | AppCommand::RefreshSubscription { .. }
                | AppCommand::ConfirmDeepLinkImport { .. }
                | AppCommand::TestNodeDelay { .. }
                | AppCommand::TestGroupDelay { .. }
                | AppCommand::TestNodesDelay { .. }
                | AppCommand::StartStream { .. }
                | AppCommand::FlushFakeIpCache
        ) || is_provider_command(command)
    }

    pub(crate) async fn start_background_command(&mut self, env: Envelope) {
        if matches!(
            self.snapshot.phase,
            ActorPhase::ShuttingDown | ActorPhase::Stopped
        ) {
            self.finish_background_now(env, Err(AppError::shutting_down()));
            return;
        }
        if let Err(err) = self.guard_command_host_mutex(&env.command).await {
            self.finish_background_now(env, Err(err));
            return;
        }
        if is_provider_command(&env.command) {
            self.register_provider_context(&env.operation_id);
        }
        let slot_idx = bg_slot_index(&env.command);
        if let Some(dup_key) = provider_duplicate_key(&env.command) {
            let active_same = self.polling.bg_slots[PROVIDER_BG_SLOT]
                .as_ref()
                .and_then(|t| provider_duplicate_key(&t.env.command))
                .is_some_and(|k| k == dup_key);
            let queued_same = self
                .polling
                .bg_pending
                .iter()
                .filter_map(|queued| provider_duplicate_key(&queued.command))
                .any(|k| k == dup_key);
            if active_same || queued_same {
                self.finish_background_now(
                    env,
                    Err(AppError::new(
                        AppErrorKind::QueueFull,
                        "相同的集合操作正在进行或排队中，请稍候重试",
                    )),
                );
                return;
            }
        }
        if matches!(env.command, AppCommand::FlushFakeIpCache)
            && (self.snapshot.fake_ip_flush.in_flight
                || self.polling.bg_slots[slot_idx]
                    .as_ref()
                    .is_some_and(|task| matches!(task.env.command, AppCommand::FlushFakeIpCache))
                || self
                    .polling
                    .bg_pending
                    .iter()
                    .any(|queued| matches!(queued.command, AppCommand::FlushFakeIpCache)))
        {
            self.finish_background_now(
                env,
                Err(AppError::new(
                    AppErrorKind::QueueFull,
                    "正在清空 Fake-IP 缓存，请勿重复提交",
                )),
            );
            return;
        }
        if self.polling.bg_slots[slot_idx].is_some() {
            let cap = self.options.command_capacity.max(1);
            if self.polling.bg_pending.len() >= cap {
                self.finish_background_now(env, Err(AppError::queue_full()));
            } else {
                self.polling.bg_pending.push_back(env);
            }
            return;
        }
        self.launch_background_command(env, slot_idx).await;
    }

    pub(crate) fn record_service_disconnected(&mut self, message: &str) {
        self.snapshot.service.connected = false;
        self.snapshot.service.connection = if self.host.service_installed {
            ServiceConnectionState::Reconnecting
        } else {
            ServiceConnectionState::Disconnected
        };
        self.snapshot.service.reconnecting = self.host.service_installed;
        if self.host.active_host == HostKind::Service || self.host.host_switch.is_some() {
            self.snapshot.tun.active = false;
            self.snapshot.core.last_error = Some(message.to_string());
        }
    }

    pub(crate) async fn stop_service_core_inner(&mut self) -> Result<CoreStatusSnapshot, AppError> {
        let st = self.confirm_service_stopped(true).await?;
        self.close_system_proxy_for_switch().await?;
        self.install_service_backend(st)?;
        self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        self.reconcile_streams_and_polling().await;
        self.refresh_settings_snapshot();
        self.refresh_host_snapshots();
        Ok(self.snapshot.core.clone())
    }
}
