use super::*;

pub enum ProxyRestoreStep {
    Restored,
    ExternalModification,
    RecoveryRequired,
    StorageFailed(String),
    RestoreFailed(String),
}

pub struct DisableProxyAttempt {
    pub step: ProxyRestoreStep,
    pub settings: Option<AppSettings>,
    pub sysproxy_status: Option<gpui_proxy_platform::sysproxy::SysproxyStatus>,
    pub recover_err: Option<String>,
}

pub struct SysproxyOps {
    pub mgr: SysproxyManager,
    pub backend: DynProxyBackend,
}

impl ActorState {
    pub(crate) async fn ensure_core_backend(&mut self) -> Result<Arc<dyn CoreBackend>, AppError> {
        if self.host.active_host == HostKind::Service {
            if self.host.core.is_none() {
                let st = self.host.service_status_cache.clone().unwrap_or_default();
                self.install_service_backend(st)?;
            }
            return self.host.core.clone().ok_or_else(|| {
                AppError::new(AppErrorKind::CoreNotRunning, "core backend is unavailable")
            });
        }
        if let Some(local) = self.host.local_core.clone() {
            if self
                .host
                .core
                .as_ref()
                .is_none_or(|c| !Arc::ptr_eq(c, &local))
            {
                self.host.core_events_rx = Some(local.events());
                self.host.core = Some(local.clone());
                self.refresh_core_snapshot();
            }
            return Ok(local);
        }
        if let Some(existing) = self.host.core.clone() {
            return Ok(existing);
        }
        let settings = self.load_settings_from_disk().await?;
        let secret = settings.controller_secret.clone();
        let paths_for_task = self.storage.paths.clone();
        let factory = self.options.core_factory.clone();
        let settings_for_task = settings.clone();
        let secret_for_task = secret.clone();
        let explicit_core = self.options.core_path.clone();
        let template_opts = self.options.supervisor_options.clone();
        let (metadata_host, reconcile_local_metadata) = self.local_metadata_policy_values();
        let built: Result<Box<dyn CoreBackend>, AppError> =
            tokio::task::spawn_blocking(move || {
                build_local_backend_from_config(LocalBackendBuildSpec {
                    paths: paths_for_task,
                    settings: settings_for_task,
                    explicit_core,
                    template_opts,
                    factory,
                    metadata_host,
                    reconcile_local_metadata,
                    secret: secret_for_task,
                })
            })
            .await
            .map_err(|err| {
                AppError::new(
                    AppErrorKind::CoreLifecycle,
                    format!("core backend construction task failed: {err}"),
                )
            })?;
        match built {
            Ok(backend) => {
                self.host.core_events_rx = Some(backend.events());
                let shared: Arc<dyn CoreBackend> = Arc::from(backend);
                self.host.local_core = Some(shared.clone());
                self.host.core = Some(shared.clone());
                self.host.core_init_error = None;
                self.storage.settings = settings;
                let status = shared.status();
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                let runtime_store = self.storage.runtime_store.clone();
                let loaded_state = run_blocking_io(move || {
                    runtime_store
                        .load_state()
                        .map_err(|e| AppError::new(AppErrorKind::StorageFailed, e.to_string()))
                })
                .await
                .ok();
                self.storage.settings_revision = loaded_state
                    .and_then(|s| s.committed_metadata.map(|m| m.settings_revision))
                    .unwrap_or(self.storage.settings_revision)
                    .max(self.storage.settings_revision);
                Ok(shared)
            }
            Err(err) => {
                self.host.core_init_error = Some(err.clone());
                self.snapshot.core.last_error = Some(err.message.clone());
                Err(err)
            }
        }
    }

    pub(crate) fn refresh_settings_snapshot(&mut self) {
        self.refresh_settings_snapshot_inner(false);
    }

    pub(crate) fn refresh_settings_snapshot_clear_unknown(&mut self) {
        self.refresh_settings_snapshot_inner(true);
    }

    fn refresh_settings_snapshot_inner(&mut self, clear_unknown: bool) {
        let status = self
            .host
            .core
            .as_ref()
            .map(|c| c.status())
            .unwrap_or_default();
        let prev_unknown = self.snapshot.settings.apply_outcome_unknown;
        let prev_note = self.snapshot.settings.apply_outcome_note.clone();
        self.snapshot.settings = SettingsSnapshot::from_settings(&self.storage.settings, &status);
        if !clear_unknown {
            self.snapshot.settings.apply_outcome_unknown = prev_unknown;
            self.snapshot.settings.apply_outcome_note = prev_note;
        }
        self.snapshot.system_proxy.enabled = self.storage.settings.system_proxy_enabled;
        self.snapshot.tun.enabled = tun_enabled_setting(&self.storage.settings);
        self.snapshot.tun.stack = tun_stack_setting(&self.storage.settings);
        self.snapshot.tun.switching = self.host.host_switch.is_some();
        self.snapshot.host_switch = self.host.host_switch.clone();
        self.snapshot.active_host = self.host.active_host;
    }

    pub(crate) fn clear_busy_for(&mut self, command: &AppCommand, selection_seq: Option<u64>) {
        apply_provider_busy(command, &mut self.snapshot.busy, false);
        if let Some(pid) = command.profile_id() {
            self.snapshot.busy.refreshing_profiles.remove(&pid);
        }
        match command {
            AppCommand::TestNodeDelay { name, .. } => {
                self.snapshot.busy.testing_nodes.remove(name);
            }
            AppCommand::TestGroupDelay { group, .. } => {
                self.snapshot.busy.testing_groups.remove(group);
                self.snapshot.busy.delay_probe = None;
            }
            AppCommand::TestNodesDelay { .. } => {
                self.snapshot.busy.testing_nodes.clear();
                self.snapshot.busy.delay_probe = None;
            }
            AppCommand::SelectNode { group, .. } => {
                let latest = self
                    .selection
                    .group_selection_seq
                    .get(group)
                    .copied()
                    .unwrap_or(0);
                if selection_seq.unwrap_or(latest) >= latest {
                    self.snapshot.busy.selecting_groups.remove(group);
                }
            }
            _ => {}
        }
    }

    pub(crate) async fn finish_lifecycle_success(&mut self) {
        self.reload_settings_best_effort().await;
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        if self.snapshot.core.is_running() {
            if let Err(err) = self.refresh_proxies_from_core().await {
                tracing::warn!(error = %err, "proxy snapshot refresh failed");
            }
        } else {
            self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
        }
        self.reconcile_streams_and_polling().await;
        self.sync_sysproxy_after_core_change().await;
        self.refresh_profiles_snapshot().await.ok();
    }

    pub(crate) fn set_node_delay_in_snapshot(&mut self, name: &str, delay: Option<u32>) {
        let proxies = Arc::make_mut(&mut self.snapshot.proxies);
        proxies.delays.insert(name.to_string(), delay);
        for group in &mut proxies.groups {
            for node in &mut group.nodes {
                if node.name == name {
                    node.delay_ms = delay;
                    node.tested = true;
                }
            }
        }
    }

    pub(crate) async fn refresh_proxies_from_core(&mut self) -> Result<(), AppError> {
        let Some(core) = &self.host.core else {
            self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
            return Ok(());
        };
        let status_before = core.status();
        if !matches!(status_before.state, CoreState::Running { .. }) {
            self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
            return Ok(());
        }
        let gen_before = status_core_generation(&status_before);
        let res = core.proxies().await;
        let gen_after = self
            .host
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        let response = res?;
        if gen_before.is_some() && gen_before == gen_after {
            let preferred = self.preferred_group_order().await;
            let timeout_ms = self.storage.settings.test_timeout_ms;
            let next_gen = gen_after.unwrap_or_default();
            let preserved_meta =
                if self.snapshot.proxies.core_generation.as_deref() == Some(next_gen.as_str()) {
                    self.snapshot.proxies.delay_meta.clone()
                } else {
                    BTreeMap::new()
                };
            let mut built = build_proxies_snapshot(
                response,
                next_gen,
                &preferred,
                &self.selection.group_last_applied_seq,
                &self.selection.tested_nodes,
                timeout_ms,
            );
            built.delay_meta = preserved_meta;
            self.snapshot.proxies = Arc::new(built);
            self.publish();
        }
        Ok(())
    }

    pub(crate) async fn update_settings_inner(
        &mut self,
        patch: &SettingsPatch,
        op_seq: u64,
    ) -> Result<SettingsSnapshot, AppError> {
        if let Some(timeout) = patch.test_timeout_ms
            && !(core_manager::settings::MIN_TEST_TIMEOUT_MS
                ..=core_manager::settings::MAX_TEST_TIMEOUT_MS)
                .contains(&timeout)
        {
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                format!(
                    "test_timeout_ms must be in {}..={} ms",
                    core_manager::settings::MIN_TEST_TIMEOUT_MS,
                    core_manager::settings::MAX_TEST_TIMEOUT_MS
                ),
            ));
        }
        if let Some(url) = patch.test_url.as_deref() {
            let valid = url::Url::parse(url).ok().is_some_and(|u| {
                (u.scheme() == "http" || u.scheme() == "https") && u.host_str().is_some()
            });
            if !valid {
                return Err(AppError::new(
                    AppErrorKind::SettingsInvalid,
                    "test_url must be a valid http or https URL",
                ));
            }
        }

        if let Some(source) = patch.app_update_source.as_deref() {
            core_manager::settings::validate_app_update_source(source)
                .map_err(|msg| AppError::new(AppErrorKind::SettingsInvalid, msg))?;
        }
        if let Some(ignored) = patch.ignored_app_update_version.as_ref() {
            core_manager::settings::validate_ignored_app_update_version(ignored.as_deref())
                .map_err(|msg| AppError::new(AppErrorKind::SettingsInvalid, msg))?;
        }

        self.guard_no_unresolved_settings_unknown().await?;

        let mut settings = self.load_settings_from_disk().await?;
        if !patch.has_core_fields() {
            apply_non_core_patch(&mut settings, patch);
            self.save_settings_to_disk(settings.clone()).await?;
            self.storage.settings = settings;
            self.refresh_core_snapshot();
            self.refresh_settings_snapshot();
            if patch.auto_check_app_update.is_some() {
                self.arm_app_update_timer(false);
            }
            if patch.system_proxy_bypass.is_some() {
                self.sync_sysproxy_after_core_change().await;
            }
            self.publish();
            return Ok(self.snapshot.settings.clone());
        }

        let mut core_snap = settings.core_settings_snapshot();
        if let Some(p) = patch.mixed_port {
            core_snap.mixed_port = p;
        }
        if let Some(p) = patch.controller_port {
            core_snap.controller_port = p;
        }
        if let Some(lan) = patch.allow_lan {
            core_snap.allow_lan = lan;
        }
        if let Some(level) = &patch.log_level {
            core_snap.log_level = level.clone();
        }
        if let Some(v) = patch.tun_strict_route {
            core_snap.tun_strict_route = v;
        }
        if let Some(v) = patch.dns_ipv6 {
            core_snap.dns_ipv6 = v;
        }
        if let Some(mode) = &patch.dns_enhanced_mode {
            core_snap.dns_enhanced_mode = mode.clone();
        }
        if let Some(filter) = &patch.custom_fake_ip_filter {
            core_snap.custom_fake_ip_filter = filter.clone();
        }
        if let Some(dns) = &patch.upstream_dns {
            core_snap.upstream_dns = dns.clone();
        }
        core_snap
            .validate()
            .map_err(|msg| AppError::new(AppErrorKind::SettingsInvalid, msg))?;

        let running = self
            .host
            .core
            .as_ref()
            .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
        if running {
            let input = self
                .candidate_input(
                    CandidateTarget::ActiveProfileOrBootstrap,
                    core_snap.clone(),
                    op_seq,
                )
                .await?;
            let reconcile_input = input.clone();
            match self.apply_candidate_tracked(input).await {
                Ok(_) => {
                    if patch.has_non_core_fields() {
                        let mut latest = self.load_settings_from_disk().await?;
                        apply_non_core_patch(&mut latest, patch);
                        self.save_settings_to_disk(latest.clone()).await?;
                        self.storage.settings = latest;
                        if patch.auto_check_app_update.is_some() {
                            self.arm_app_update_timer(false);
                        }
                    } else {
                        self.reload_settings_best_effort().await;
                    }
                }
                Err(failure) => {
                    if failure.commit == crate::backend::CandidateCommitState::Committed {
                        let status_now = self
                            .host
                            .core
                            .as_ref()
                            .map(|c| c.status())
                            .unwrap_or_default();
                        if let Err(err) = self
                            .post_commit_reconcile(
                                reconcile_input.profile_id.as_deref(),
                                reconcile_input.source_revision.as_deref(),
                                &reconcile_input.settings,
                                &status_now,
                            )
                            .await
                        {
                            tracing::warn!(error = %err, "retry of post-commit settings reconcile failed");
                            if self.host.active_host == HostKind::Local {
                                let paths = self.storage.paths.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    core_manager::transaction::reconcile_committed_metadata(
                                        &paths,
                                        |_, _| Ok(false),
                                    )
                                })
                                .await;
                            }
                        }
                        self.reload_settings_best_effort().await;
                        self.refresh_core_snapshot();
                        self.refresh_settings_snapshot();
                        if let Err(err) = self.refresh_profiles_snapshot().await {
                            tracing::warn!(error = %err, "profiles refresh after settings failure failed");
                        }
                        self.publish();
                        return Err(failure.error);
                    }
                    if failure.commit == crate::backend::CandidateCommitState::Uncertain {
                        if let Some(committed) = self
                            .resolve_uncertain_candidate_commit(&reconcile_input)
                            .await
                        {
                            if let Err(err) = self
                                .persist_verified_committed_settings(
                                    &committed,
                                    reconcile_input.profile_id.as_deref(),
                                    reconcile_input.source_revision.as_deref(),
                                )
                                .await
                            {
                                tracing::warn!(error = %err, "persist of verified committed settings failed after uncertain outcome");
                                self.reload_settings_best_effort().await;
                                self.refresh_core_snapshot();
                                self.refresh_settings_snapshot();
                                let note = self.mark_unknown_settings_note();
                                self.publish();
                                return Err(AppError::new(
                                    failure.error.kind,
                                    format!("{}；{}", failure.error.message, note),
                                ));
                            }
                            self.publish();
                            let msg = format!(
                                "候选请求结果不确定但已核实服务端已提交本次设置，已对齐为已提交快照（非核心表单项未保存）。原错误：{}",
                                failure.error.message
                            );
                            return Err(AppError::new(failure.error.kind, msg));
                        }
                        self.reload_settings_best_effort().await;
                        self.refresh_core_snapshot();
                        self.refresh_settings_snapshot();
                        let note = self.mark_unknown_settings_note();
                        self.publish();
                        return Err(AppError::new(
                            failure.error.kind,
                            format!("{}；{}", failure.error.message, note),
                        ));
                    }
                    self.reload_settings_best_effort().await;
                    self.refresh_core_snapshot();
                    self.refresh_settings_snapshot();
                    if let Err(err) = self.refresh_profiles_snapshot().await {
                        tracing::warn!(error = %err, "profiles refresh after settings failure failed");
                    }
                    self.publish();
                    return Err(failure.error);
                }
            }
        } else {
            apply_non_core_patch(&mut settings, patch);
            settings.apply_core_settings_snapshot(&core_snap);
            self.save_settings_to_disk(settings.clone()).await?;
            self.storage.settings = settings;
        }

        self.reload_settings_best_effort().await;
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        if patch.system_proxy_bypass.is_some() {
            self.sync_sysproxy_after_core_change().await;
        }
        self.publish();
        Ok(self.snapshot.settings.clone())
    }

    pub(crate) async fn set_system_proxy_inner_with_permission(
        &mut self,
        enabled: bool,
        allow_host_switch_local_restore: bool,
    ) -> Result<(), AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        if enabled {
            self.ensure_system_proxy_mutex_allows(allow_host_switch_local_restore)
                .await?;
            self.storage.settings = self.load_settings_from_disk().await?;
            let port = self
                .host
                .core
                .as_ref()
                .and_then(|c| {
                    let st = c.status();
                    if matches!(st.state, CoreState::Running { .. }) {
                        st.mixed_port
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    AppError::new(
                        AppErrorKind::CoreNotRunning,
                        "start the mihomo core before enabling system proxy",
                    )
                })?;
            let bypass = self.storage.settings.system_proxy_bypass.clone();
            let target = ProxySnapshot::for_local_proxy(port, &bypass).map_err(|e| {
                AppError::from_anyhow(AppErrorKind::SystemProxyFailed, &e, &[&secret])
            })?;
            for attempt in 0..2 {
                let target_op = target.clone();
                match self
                    .with_sysproxy(move |mgr, backend| mgr.apply(backend, target_op))
                    .await
                {
                    Ok(ApplyOutcome::Applied { .. }) => {
                        self.storage.settings.system_proxy_enabled = true;
                        self.save_settings_to_disk(self.storage.settings.clone())
                            .await?;
                        self.refresh_settings_snapshot();
                        self.refresh_sysproxy_snapshot().await;
                        return Ok(());
                    }
                    Ok(ApplyOutcome::ExternalModification { .. }) => {
                        self.refresh_sysproxy_snapshot().await;
                        return Err(AppError::new(
                            AppErrorKind::SystemProxyExternalModified,
                            "system proxy was modified by another program; apply was refused to protect external settings",
                        ));
                    }
                    Ok(ApplyOutcome::RecoveryRequired(_)) if attempt == 0 => {
                        if let Err(e) = self
                            .with_sysproxy(|mgr, backend| mgr.recover_startup(backend))
                            .await
                        {
                            tracing::warn!(error = %e, "system proxy startup recovery attempt failed");
                        }
                        continue;
                    }
                    Ok(ApplyOutcome::RecoveryRequired(_)) => {
                        self.refresh_sysproxy_snapshot().await;
                        return Err(AppError::new(
                            AppErrorKind::SystemProxyRecoveryRequired,
                            "system proxy has pending recovery state; run startup recovery first",
                        ));
                    }
                    Err(err) => {
                        self.refresh_sysproxy_snapshot().await;
                        return Err(err);
                    }
                }
            }
            Ok(())
        } else {
            const MAX_ATTEMPTS: u32 = 4;
            let mut last_err: Option<AppError> = None;
            for attempt in 0..MAX_ATTEMPTS {
                let joined = self
                    .run_sysproxy_with_settings(move |mgr, backend, store| {
                        let settings_res = store.load();
                        let out_res = mgr.restore(backend);
                        let (step, saved_settings, rec_msg) = match (settings_res, out_res) {
                            (
                                Ok(mut settings),
                                Ok(
                                    RestoreOutcome::Restored { .. }
                                    | RestoreOutcome::AlreadyRestored { .. },
                                ),
                            ) => {
                                settings.system_proxy_enabled = false;
                                match store.save(&settings) {
                                    Ok(()) => (ProxyRestoreStep::Restored, Some(settings), None),
                                    Err(e) => {
                                        (ProxyRestoreStep::StorageFailed(e.to_string()), None, None)
                                    }
                                }
                            }
                            (Err(e), _) => {
                                (ProxyRestoreStep::StorageFailed(e.to_string()), None, None)
                            }
                            (_, Ok(RestoreOutcome::ExternalModification { .. })) => {
                                (ProxyRestoreStep::ExternalModification, None, None)
                            }
                            (_, Ok(RestoreOutcome::RecoveryRequired(_))) => {
                                let rec = if attempt + 1 < MAX_ATTEMPTS {
                                    mgr.recover_startup(backend).err().map(|e| format!("{e:#}"))
                                } else {
                                    None
                                };
                                (ProxyRestoreStep::RecoveryRequired, None, rec)
                            }
                            (_, Err(e)) => {
                                (ProxyRestoreStep::RestoreFailed(e.to_string()), None, None)
                            }
                        };
                        DisableProxyAttempt {
                            step,
                            settings: saved_settings,
                            sysproxy_status: mgr.status(backend).ok(),
                            recover_err: rec_msg,
                        }
                    })
                    .await;

                match joined {
                    Ok(out) => {
                        if let Some(st) = out.sysproxy_status {
                            self.snapshot.system_proxy = SystemProxySnapshot::from_platform(
                                &st,
                                self.storage.settings.system_proxy_enabled,
                            );
                        }
                        if let Some(msg) = out.recover_err {
                            tracing::warn!(error = %msg, "system proxy startup recovery attempt failed");
                        }
                        match out.step {
                            ProxyRestoreStep::Restored => {
                                if let Some(settings) = out.settings {
                                    self.storage.settings = settings;
                                }
                                self.refresh_settings_snapshot();
                                return Ok(());
                            }
                            ProxyRestoreStep::ExternalModification => {
                                return Err(AppError::new(
                                    AppErrorKind::SystemProxyExternalModified,
                                    "system proxy was modified by another program; external values were left untouched",
                                ));
                            }
                            ProxyRestoreStep::RecoveryRequired => {
                                last_err = Some(AppError::new(
                                    AppErrorKind::SystemProxyRecoveryRequired,
                                    "system proxy recovery is required before it can be restored",
                                ));
                            }
                            ProxyRestoreStep::StorageFailed(msg) => {
                                last_err = Some(AppError::with_secrets(
                                    AppErrorKind::StorageFailed,
                                    msg,
                                    &[&secret],
                                ));
                            }
                            ProxyRestoreStep::RestoreFailed(msg) => {
                                last_err = Some(AppError::with_secrets(
                                    AppErrorKind::SystemProxyFailed,
                                    msg,
                                    &[&secret],
                                ));
                            }
                        }
                    }
                    Err(err) => last_err = Some(err),
                }
                if attempt + 1 < MAX_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            Err(last_err.unwrap_or_else(|| {
                AppError::new(
                    AppErrorKind::SystemProxyFailed,
                    "failed to restore system proxy to pre-application settings",
                )
            }))
        }
    }

    pub(crate) async fn handle_actor_query(&mut self, query: ActorQuery) {
        match query {
            ActorQuery::RefreshAutoLaunch(reply) => {
                let res = self.refresh_auto_launch_status_now().await;
                let _ = reply.send(res);
            }
            #[cfg(test)]
            ActorQuery::TestSeedDiagnosticLogs(lines, reply) => {
                {
                    let mut guard = self
                        .streams_rt
                        .log_buffer
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    for line in lines {
                        guard.entries.push_back(line);
                        guard.received_total = guard.received_total.saturating_add(1);
                        guard.next_seq = guard.next_seq.saturating_add(1);
                        while guard.entries.len() > crate::MAX_LOG_ENTRIES {
                            guard.entries.pop_front();
                            guard.evicted_oldest = guard.evicted_oldest.saturating_add(1);
                        }
                    }
                    guard.revision = guard.revision.saturating_add(1);
                }
                let _ = reply.send(());
            }
            ActorQuery::CheckAppUpdate {
                current_version,
                policy,
                source_override,
                reply,
            } => {
                self.handle_check_app_update_query(current_version, policy, source_override, reply);
            }
            ActorQuery::StartAppUpdateDownload { policy, reply } => {
                self.handle_start_app_update_download_query(policy, reply);
            }
            ActorQuery::CancelAppUpdateDownload { reply } => {
                self.handle_cancel_app_update_download_query(reply);
            }
            ActorQuery::LaunchDownloadedAppUpdate { reply } => {
                self.handle_launch_downloaded_app_update_query(reply).await;
            }
            ActorQuery::InspectCoreResources(reply) => {
                let explicit = self.options.core_path.clone();
                let settings = self.storage.settings.clone();
                let paths = self.storage.paths.clone();
                let res = tokio::task::spawn_blocking(move || {
                    inspect_core_resources_sync(explicit.as_deref(), &settings, &paths)
                })
                .await
                .map_err(|err| {
                    AppError::new(
                        AppErrorKind::StorageFailed,
                        format!("core resource inspection task failed: {err}"),
                    )
                });
                let mut res = res;
                if self.host.active_host == HostKind::Service {
                    if let Ok(st) = res.as_mut() {
                        st.geo_service_host = true;
                    }
                    if let Some(client) = self.host.service_client.clone() {
                        if let Ok(gs) = client.geo_status().await {
                            if let Ok(st) = res.as_mut() {
                                super::geo_update::map_ipc_status_to_core_fields(st, &gs);
                            }
                        } else if let Ok(st) = res.as_mut() {
                            st.geo_source_label =
                                "服务模式（受保护目录状态查询暂不可用）".to_owned();
                        }
                    } else if let Ok(st) = res.as_mut() {
                        st.geo_source_label = "服务模式（受保护目录状态查询不可用）".to_owned();
                    }
                }
                let _ = reply.send(res);
            }
            ActorQuery::StartGeoUpdate {
                policy,
                events_tx,
                reply,
            } => {
                self.start_geo_update_from_query(policy, events_tx, reply);
            }
            #[cfg(test)]
            ActorQuery::TestGeoAdmissionFault(fault, reply) => {
                match fault {
                    GeoAdmissionTestFault::UnknownSettings => {
                        self.snapshot.settings.apply_outcome_unknown = true;
                    }
                    GeoAdmissionTestFault::ClearUnknownSettings => {
                        self.snapshot.settings.apply_outcome_unknown = false;
                    }
                    GeoAdmissionTestFault::MissingBackend => {
                        self.host.core = None;
                    }
                    GeoAdmissionTestFault::RestoreBackend(backend) => {
                        self.host.core = Some(backend);
                    }
                }
                let _ = reply.send(());
            }
            ActorQuery::UwpLoopbackStart(req) => {
                self.start_uwp_loopback_request(req);
            }
            #[cfg(test)]
            ActorQuery::TestProviderEnqueue(command, reply) => {
                let (reply_tx, receiver) = oneshot::channel();
                let env = Envelope {
                    command,
                    operation_id: Uuid::new_v4().to_string(),
                    selection_seq: None,
                    reply: reply_tx,
                    op_seq: Some(1),
                    follow_winner: false,
                    followers: Vec::new(),
                    settings_reply: None,
                };
                self.start_background_command(env).await;
                let _ = reply.send(receiver);
            }
            #[cfg(test)]
            ActorQuery::TestProviderReconcile(reply) => {
                self.reconcile_streams_and_polling().await;
                let _ = reply.send((self.provider_contexts.len(), self.polling.bg_pending.len()));
            }
            #[cfg(test)]
            ActorQuery::TestProviderSetHost(host, reply) => {
                self.host.active_host = host;
                self.reconcile_streams_and_polling().await;
                let _ = reply.send(());
            }
            #[cfg(test)]
            ActorQuery::TestProviderSetHostSwitch(record, reply) => {
                self.host.host_switch = record.clone();
                let field_val = match &record {
                    Some(rec) => json!(rec),
                    None => Value::Null,
                };
                let _ = self
                    .storage
                    .ui_state
                    .write_fields(&[("host_switch", field_val)])
                    .await;
                self.reconcile_streams_and_polling().await;
                let _ = reply.send(());
            }
        }
    }

    pub(crate) async fn set_deep_link_registration_inner(
        &mut self,
        enabled: bool,
    ) -> Result<DeepLinkRegistrationStatus, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        let mut reg = self.deep_link_registrar()?;
        let status_res = tokio::task::spawn_blocking(move || {
            if enabled {
                reg.register()
            } else {
                reg.unregister()
            }?;
            reg.status()
        })
        .await;
        let status = match status_res {
            Ok(Ok(status)) => status,
            Ok(Err(err)) => {
                self.refresh_deep_link_registration_snapshot().await;
                self.publish();
                return Err(AppError::from_anyhow(
                    AppErrorKind::DeepLinkRegistrationFailed,
                    &err,
                    &[&secret],
                ));
            }
            Err(err) => {
                self.refresh_deep_link_registration_snapshot().await;
                self.publish();
                return Err(AppError::new(
                    AppErrorKind::DeepLinkRegistrationFailed,
                    format!("deep link task failed: {err}"),
                ));
            }
        };
        self.snapshot.deep_link.registered = status.registered;
        self.snapshot.deep_link.matches_current_exe = status.matches_current_exe;
        let out = DeepLinkRegistrationStatus {
            registered: status.registered,
            matches_current_exe: status.matches_current_exe,
        };
        self.publish();
        Ok(out)
    }

    pub(crate) async fn ensure_system_proxy_mutex_allows(
        &mut self,
        allow_switch_local_restore: bool,
    ) -> Result<(), AppError> {
        if !allow_switch_local_restore
            && (self.host.host_switch.is_some() || self.persisted_host_switch_present())
        {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "system proxy cannot be enabled while host_switch is unfinished",
            ));
        }
        if self.host.active_host == HostKind::Service {
            return Err(AppError::new(
                AppErrorKind::TunSystemProxyConflict,
                "system proxy is mutually exclusive with service TUN mode",
            ));
        }
        if self.host.service_installed
            || self.host.service_client.is_some()
            || self.host.service_status_cache.is_some()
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
                    self.host.host_ownership_unconfirmed = false;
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
}
