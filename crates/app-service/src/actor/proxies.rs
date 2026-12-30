use super::*;

pub fn compute_preferred_groups(
    store: &ProfileStore,
    paths: &AppPaths,
    active_id: &str,
    rev: Option<&str>,
    core_snap: &CoreSettingsSnapshot,
) -> Vec<String> {
    match rev {
        Some(rev) => match store.read_source_revision(active_id, rev) {
            Ok(source_yaml) => {
                let source_groups = || extract_group_names(&source_yaml).unwrap_or_default();
                let global_merge = match core_manager::merge::read_merge_file(
                    paths,
                    &core_manager::merge::MergeTarget::Global,
                ) {
                    Ok(text) => text,
                    Err(_) => return source_groups(),
                };
                let profile_merge = match core_manager::merge::read_merge_file(
                    paths,
                    &core_manager::merge::MergeTarget::Profile {
                        profile_id: active_id.to_string(),
                    },
                ) {
                    Ok(text) => text,
                    Err(_) => return source_groups(),
                };
                if let Ok((semantic, _, _)) =
                    core_manager::merge::generate_semantic_candidate_with_layers(
                        Some(&source_yaml),
                        global_merge.as_deref(),
                        profile_merge.as_deref(),
                        core_snap,
                        &core_manager::subscription::ParseLimits::default(),
                    )
                    && let Some(names) = extract_group_names(&semantic)
                {
                    names
                } else {
                    source_groups()
                }
            }
            Err(_) => Vec::new(),
        },
        None => Vec::new(),
    }
}

pub type MergeFileStamp = (u64, Option<std::time::SystemTime>);

pub struct PreferredGroupOrderCache {
    pub active_id: String,
    pub rev: Option<String>,
    pub settings: CoreSettingsSnapshot,
    pub merge_stamps: [Option<MergeFileStamp>; 2],
    pub names: Vec<String>,
}

pub fn is_expected_node_probe_failure(err: &SupervisorError) -> bool {
    match err {
        SupervisorError::Api(api) => matches!(
            &api.kind,
            ApiErrorKind::Timeout
                | ApiErrorKind::HttpStatus { status: 408, .. }
                | ApiErrorKind::HttpStatus { status: 504, .. }
        ),
        _ => false,
    }
}

pub fn is_group_entry(name: &str, info: &core_api::ProxyInfo, preferred: &[String]) -> bool {
    !info.all.is_empty()
        || preferred.iter().any(|p| p == name)
        || matches!(
            info.proxy_type.as_str(),
            "Selector" | "URLTest" | "Fallback" | "LoadBalance" | "Relay" | "Smart"
        )
}

pub fn make_node_snapshot(
    name: &str,
    all: &BTreeMap<String, core_api::ProxyInfo>,
    timeout_ms: u32,
    tested_nodes: &BTreeSet<String>,
) -> ProxyNodeSnapshot {
    match all.get(name) {
        Some(info) => {
            let tested = info.history.last().is_some() || tested_nodes.contains(name);
            ProxyNodeSnapshot {
                name: name.to_string(),
                proxy_type: info.proxy_type.clone(),
                delay_ms: if tested {
                    info.effective_delay_ms(timeout_ms)
                } else {
                    None
                },
                tested,
            }
        }
        None => ProxyNodeSnapshot {
            name: name.to_string(),
            proxy_type: String::new(),
            delay_ms: None,
            tested: false,
        },
    }
}

impl ActorState {
    pub(crate) async fn load_profiles_file(
        &mut self,
    ) -> Result<subscription::profile::ProfilesFile, AppError> {
        let store = self.storage.profile_store.clone();
        let secret = self.storage.settings.controller_secret.clone();
        tokio::task::spawn_blocking(move || store.load_profiles())
            .await
            .map_err(|err| {
                AppError::new(
                    AppErrorKind::StorageFailed,
                    format!("profiles load task failed: {err}"),
                )
            })?
            .map_err(|e| AppError::from_store(&e, &secret))
    }

    pub(crate) async fn refresh_profiles_snapshot(&mut self) -> Result<(), AppError> {
        let file = self.load_profiles_file().await?;
        self.snapshot.profiles = Arc::new(ProfilesSnapshot {
            active_profile_id: file.active_profile_id.clone(),
            profiles: file
                .profiles
                .iter()
                .map(|e| ProfileSummary::from_entry(e, file.active_profile_id.as_deref()))
                .collect(),
        });
        Ok(())
    }

    pub(crate) async fn handle_core_event(&mut self, event: CoreRuntimeEvent) {
        if matches!(
            &event.kind,
            CoreRuntimeEventKind::Started { .. }
                | CoreRuntimeEventKind::ConfigCommitted { .. }
                | CoreRuntimeEventKind::StateChanged(CoreState::Running { .. })
        ) {
            self.reload_settings_best_effort().await;
        }
        let Some(core) = &self.host.core else {
            return;
        };
        let status = core.status();
        let secret = self.storage.settings.controller_secret.clone();
        let ev_gen = event.core_generation.to_string();
        let current_gen = match &status.state {
            CoreState::Running { core_generation }
            | CoreState::Starting { core_generation }
            | CoreState::Stopping { core_generation }
            | CoreState::Restarting {
                core_generation, ..
            } => Some(core_generation.as_str()),
            CoreState::Crashed {
                last_core_generation,
            } => last_core_generation.as_deref(),
            CoreState::Stopped => None,
        };
        let generation_matches = current_gen == Some(ev_gen.as_str());

        match &event.kind {
            CoreRuntimeEventKind::Crashed { error } => {
                if !matches!(status.state, CoreState::Crashed { .. }) || !generation_matches {
                    return;
                }
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                self.disable_sysproxy_after_core_failure().await;
                self.push_notification(
                    NotificationLevel::Error,
                    format!("内核异常退出：{error}"),
                    Some(AppErrorKind::CoreCrashed),
                    None,
                    None,
                    None,
                );
            }
            CoreRuntimeEventKind::ConfigRejected { .. }
            | CoreRuntimeEventKind::ConfigRolledBack { .. } => {
                if current_gen.is_some() && !generation_matches {
                    return;
                }
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
            }
            CoreRuntimeEventKind::Exited { .. }
            | CoreRuntimeEventKind::Stopped
            | CoreRuntimeEventKind::StateChanged(CoreState::Stopped) => {
                let core_is_active = matches!(
                    status.state,
                    CoreState::Running { .. }
                        | CoreState::Starting { .. }
                        | CoreState::Restarting { .. }
                );
                if core_is_active && !generation_matches {
                    return;
                }
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                if matches!(
                    self.snapshot.core.state,
                    CoreLifecycleState::Stopped | CoreLifecycleState::Crashed
                ) {
                    self.snapshot.proxies = Arc::new(ProxiesSnapshot::default());
                    self.snapshot.connections = Arc::new(ConnectionsSnapshot::default());
                    self.snapshot.rules = Arc::new(RulesSnapshot::default());
                }
            }
            CoreRuntimeEventKind::Started { .. }
            | CoreRuntimeEventKind::ConfigCommitted { .. }
            | CoreRuntimeEventKind::StateChanged(CoreState::Running { .. }) => {
                if current_gen.is_some() && !generation_matches {
                    return;
                }
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                if matches!(status.state, CoreState::Running { .. }) {
                    if let Err(err) = self.refresh_proxies_from_core().await {
                        tracing::warn!(error = %err, "proxy snapshot refresh failed");
                    }
                    self.sync_sysproxy_after_core_change().await;
                }
            }
            CoreRuntimeEventKind::Restarting { .. }
            | CoreRuntimeEventKind::StateChanged(CoreState::Restarting { .. })
            | CoreRuntimeEventKind::StateChanged(CoreState::Starting { .. }) => {
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
            }
            CoreRuntimeEventKind::StateChanged(other_state) => {
                self.snapshot.core = CoreStatusSnapshot::from_core_status(&status, &secret);
                if matches!(other_state, CoreState::Crashed { .. }) {
                    self.disable_sysproxy_after_core_failure().await;
                }
            }
        }
        self.reconcile_streams_and_polling().await;
        self.push_core_status_event();
        self.publish();
    }

    pub(crate) async fn sync_sysproxy_after_core_change(&mut self) {
        self.reload_settings_best_effort().await;
        let ownership = self.sysproxy_status().await.map(|s| s.ownership).ok();
        let ownership_applied = ownership == Some(SysproxyOwnership::Applied);
        let proxy_quiescent = ownership == Some(SysproxyOwnership::Unowned)
            && !self.storage.settings.system_proxy_enabled;
        if proxy_quiescent {
            self.refresh_sysproxy_snapshot().await;
            return;
        }
        if let Err(err) = self.ensure_system_proxy_mutex_allows(false).await {
            self.handle_internal_sysproxy_mutex_block(err).await;
            return;
        }
        let actual_port = self.host.core.as_ref().and_then(|c| c.status().mixed_port);
        let Some(port) = actual_port else {
            self.refresh_sysproxy_snapshot().await;
            return;
        };
        if !self.storage.settings.system_proxy_enabled && !ownership_applied {
            self.refresh_sysproxy_snapshot().await;
            return;
        }

        let bypass = self.storage.settings.system_proxy_bypass.clone();
        let Ok(target) = ProxySnapshot::for_local_proxy(port, &bypass) else {
            self.refresh_sysproxy_snapshot().await;
            return;
        };

        for attempt in 0..2 {
            if let Err(err) = self.ensure_system_proxy_mutex_allows(false).await {
                self.handle_internal_sysproxy_mutex_block(err).await;
                return;
            }
            let target_op = target.clone();
            match self
                .with_sysproxy(move |mgr, backend| mgr.apply(backend, target_op))
                .await
            {
                Ok(ApplyOutcome::Applied { .. }) => {
                    if !self.storage.settings.system_proxy_enabled {
                        self.storage.settings.system_proxy_enabled = true;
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
                    self.refresh_settings_snapshot();
                    self.refresh_sysproxy_snapshot().await;
                    return;
                }
                Ok(ApplyOutcome::ExternalModification { .. }) => {
                    self.push_notification(
                        NotificationLevel::Warning,
                        "系统代理已被其他程序修改，内核端口变化未写入系统代理",
                        Some(AppErrorKind::SystemProxyExternalModified),
                        None,
                        None,
                        None,
                    );
                    self.refresh_sysproxy_snapshot().await;
                    return;
                }
                Ok(ApplyOutcome::RecoveryRequired(_)) if attempt == 0 => {
                    if let Err(err) = self
                        .with_sysproxy(|mgr, backend| mgr.recover_startup(backend))
                        .await
                    {
                        tracing::warn!(error = %err, "system proxy recovery retry failed");
                    }
                    continue;
                }
                Ok(ApplyOutcome::RecoveryRequired(_)) => {
                    self.push_notification(
                        NotificationLevel::Warning,
                        "系统代理存在未完成的恢复状态，未更新系统代理",
                        Some(AppErrorKind::SystemProxyRecoveryRequired),
                        None,
                        None,
                        None,
                    );
                    self.refresh_sysproxy_snapshot().await;
                    return;
                }
                Err(e) => {
                    self.push_notification(
                        NotificationLevel::Warning,
                        format!("更新系统代理失败：{}", e.message),
                        Some(AppErrorKind::SystemProxyFailed),
                        None,
                        None,
                        None,
                    );
                    self.refresh_sysproxy_snapshot().await;
                    return;
                }
            }
        }
        self.refresh_sysproxy_snapshot().await;
    }

    pub(crate) async fn candidate_input(
        &mut self,
        target: CandidateTarget,
        settings_snap: CoreSettingsSnapshot,
        op_seq: u64,
    ) -> Result<CandidateInput, AppError> {
        let effective_settings = self
            .guard_candidate_settings_before_build(&target, settings_snap)
            .await?;
        let secret = self.storage.settings.controller_secret.clone();
        let store = self.storage.profile_store.clone();
        let paths = self.storage.paths.clone();
        let (source_yaml, global_merge_yaml, merge_yaml, profile_id_out, source_revision_out) =
            tokio::task::spawn_blocking(move || {
                resolve_candidate_sources(&store, &paths, &secret, &target)
            })
            .await
            .map_err(|err| {
                AppError::new(
                    AppErrorKind::StorageFailed,
                    format!("candidate input task failed: {err}"),
                )
            })??;

        self.storage.settings_revision = self.storage.settings_revision.saturating_add(1);
        Ok(CandidateInput {
            source_yaml,
            global_merge_yaml,
            merge_yaml,
            settings: effective_settings,
            profile_id: profile_id_out,
            source_revision: source_revision_out,
            settings_revision: self.storage.settings_revision,
            op_seq,
        })
    }

    pub(crate) fn apply_group_delay_outcome(
        &mut self,
        group: &str,
        timeout_ms: u32,
        test_url_display: &str,
        gen_at_start: Option<String>,
        res: Result<BTreeMap<String, u32>, SupervisorError>,
    ) -> Result<GroupDelayResult, AppError> {
        let gen_after = self
            .host
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));

        match res {
            Ok(delays) => {
                if gen_at_start == gen_after && gen_at_start.is_some() {
                    let group_names: BTreeSet<String> = self
                        .snapshot
                        .proxies
                        .groups
                        .iter()
                        .map(|g| g.name.clone())
                        .collect();
                    let missing_leaf_nodes: Vec<String> = self
                        .snapshot
                        .proxies
                        .find_group(group)
                        .map(|g| {
                            g.nodes
                                .iter()
                                .filter(|node| {
                                    !delays.contains_key(&node.name)
                                        && !group_names.contains(&node.name)
                                        && !is_builtin_non_probe_node(&node.name)
                                })
                                .map(|node| node.name.clone())
                                .collect()
                        })
                        .unwrap_or_default();

                    let mut batch = Vec::with_capacity(delays.len() + missing_leaf_nodes.len());
                    for (node_name, raw) in &delays {
                        let display = if *raw != 0 && *raw < timeout_ms {
                            Some(*raw)
                        } else {
                            None
                        };
                        batch.push(delay::DelayNodeOutcomeEntry {
                            name: node_name.clone(),
                            delay_ms: display,
                            mark_tested: true,
                        });
                    }
                    for node_name in missing_leaf_nodes {
                        batch.push(delay::DelayNodeOutcomeEntry {
                            name: node_name,
                            delay_ms: None,
                            mark_tested: true,
                        });
                    }
                    self.set_nodes_delay_batch_in_snapshot(
                        &batch,
                        test_url_display,
                        now_unix_seconds(),
                    );
                }
                Ok(GroupDelayResult {
                    group: group.to_string(),
                    delays,
                    core_generation: gen_at_start.unwrap_or_default(),
                })
            }
            Err(e) => {
                let mut err =
                    AppError::from_supervisor(&e, &self.storage.settings.controller_secret);
                if err.kind == AppErrorKind::CoreLifecycle {
                    err.kind = AppErrorKind::DelayTestFailed;
                }
                Err(err)
            }
        }
    }

    pub(crate) fn should_poll_connections(&self) -> bool {
        self.snapshot.visibility.connections_page_visible
            && self.snapshot.visibility.window_visible
            && self.snapshot.phase == ActorPhase::Ready
            && self
                .host
                .core
                .as_ref()
                .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }))
    }

    pub(crate) async fn fetch_rules_inner(
        &mut self,
        op_seq: u64,
    ) -> Result<RulesSnapshot, AppError> {
        let core = self.ensure_core_backend().await?;
        let (gen_before, running_before) = {
            let status = core.status();
            (
                status_core_generation(&status),
                matches!(status.state, CoreState::Running { .. }),
            )
        };
        if !running_before {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "cannot fetch rules while the core is not running",
            ));
        }
        let res = core.rules().await;
        let gen_after = self
            .host
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        match res {
            Ok(response) => {
                let limit = self.options.max_rules_snapshot;
                let total_count = response.rules.len();
                let truncated = total_count > limit;
                let rules: Vec<RuleEntry> = response
                    .rules
                    .iter()
                    .take(limit)
                    .enumerate()
                    .map(|(pos, info)| RuleEntry::from_info(pos, info))
                    .collect();
                let snap = RulesSnapshot {
                    core_generation: gen_before.clone(),
                    op_seq,
                    rules,
                    total_count,
                    truncated,
                    last_error: None,
                };
                if gen_before.is_some() && gen_before == gen_after {
                    self.snapshot.rules = Arc::new(snap.clone());
                    self.publish();
                }
                Ok(snap)
            }
            Err(err) => {
                if gen_before == gen_after {
                    Arc::make_mut(&mut self.snapshot.rules).last_error = Some(err.message.clone());
                    self.publish();
                }
                Err(err)
            }
        }
    }

    pub(crate) async fn set_auto_launch_inner(
        &mut self,
        enabled: bool,
    ) -> Result<AutoLaunchSnapshot, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        let backend = self.platform.auto_launch_backend.clone();
        let prior_entry = tokio::task::spawn_blocking(move || {
            backend
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .read_entry(DEFAULT_AUTOLAUNCH_VALUE_NAME)
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::AutoLaunchFailed,
                format!("auto-launch read task failed: {err}"),
            )
        })?
        .map_err(|e| AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret]))?;

        let mut mgr = self.auto_launch_mgr()?;
        let secret_for_task = secret.clone();
        let apply_res = tokio::task::spawn_blocking(move || {
            let apply = if enabled { mgr.enable() } else { mgr.disable() };
            apply.map_err(|e| {
                AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret_for_task])
            })?;
            mgr.status().map_err(|e| {
                AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret_for_task])
            })
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::AutoLaunchFailed,
                format!("auto-launch apply task failed: {err}"),
            )
        })?;

        let persist_res: Result<
            (
                gpui_proxy_platform::autolaunch::AutoLaunchStatus,
                AppSettings,
            ),
            AppError,
        > = async {
            let status = apply_res?;
            let mut settings = self.load_settings_from_disk().await?;
            settings.auto_launch = enabled;
            #[cfg(test)]
            if self
                .options
                .fail_next_settings_save
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(AppError::new(
                    AppErrorKind::StorageFailed,
                    "injected settings persistence failure",
                ));
            }
            self.save_settings_to_disk(settings.clone()).await?;
            Ok((status, settings))
        }
        .await;

        match persist_res {
            Ok((status, settings)) => {
                self.storage.settings = settings;
                self.refresh_settings_snapshot();
                self.snapshot.auto_launch = Self::auto_launch_snapshot_from(&status, enabled);
                self.publish();
                Ok(self.snapshot.auto_launch.clone())
            }
            Err(err) => {
                let rollback = self.restore_prior_auto_launch_entry(&prior_entry).await;
                self.refresh_auto_launch_snapshot().await;
                self.publish();
                match rollback {
                    Ok(()) => Err(err),
                    Err(rb_msg) => Err(AppError::with_secrets(
                        AppErrorKind::AutoLaunchFailed,
                        format!(
                            "auto-launch change failed ({err}); prior registry entry rollback failed: {rb_msg}"
                        ),
                        &[&secret],
                    )),
                }
            }
        }
    }

    pub(crate) fn stage_import_url_inner(
        &mut self,
        url: String,
    ) -> Result<DeepLinkImportPrompt, AppError> {
        let prompt = DeepLinkImportPrompt {
            request_id: Uuid::new_v4().to_string(),
            url_display: url_display(&url),
            created_at_unix: now_unix_seconds(),
        };
        self.platform.pending_deep_link = Some((prompt.clone(), url));
        self.snapshot.deep_link.pending_import = Some(prompt.clone());
        if self
            .event_tx
            .try_send(AppEvent::DeepLinkImportRequested(prompt.clone()))
            .is_err()
        {
            self.snapshot.busy.dropped_events += 1;
        }
        self.push_notification(
            NotificationLevel::Info,
            format!(
                "收到订阅导入请求（{}），请在确认对话框中确认后导入",
                prompt.url_display
            ),
            None,
            None,
            None,
            None,
        );
        Ok(prompt)
    }

    pub(crate) fn record_auto_refresh_failure(
        &mut self,
        profile_id: &str,
        tick: Duration,
        err: &AppError,
    ) {
        let retry_after = tick.saturating_mul(5).max(Duration::from_millis(150));
        self.snapshot.auto_update.failed_refreshes =
            self.snapshot.auto_update.failed_refreshes.saturating_add(1);
        self.snapshot.auto_update.last_error = Some(err.message.clone());
        self.polling
            .auto_refresh_backoff
            .insert(profile_id.to_string(), TokioInstant::now() + retry_after);
        self.push_notification(
            NotificationLevel::Error,
            format!("订阅自动更新失败：{}", err.message),
            Some(err.kind),
            None,
            None,
            Some(profile_id.to_string()),
        );
    }
}

impl AppActorHandle {
    /// Bounded best-effort stream of notifications and core status changes. Receivers share one
    /// consumer queue (subscribe once in UI). A full channel never blocks or stops the actor, and
    /// never drops command completions (those arrive on each `Submission`'s `oneshot`). The latest
    /// notification is also stored in `AppSnapshot::last_notification`.
    pub fn events(&self) -> async_channel::Receiver<AppEvent> {
        self.inner.event_rx.clone()
    }
}
