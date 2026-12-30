use super::*;

pub struct AppActor;

pub fn default_app_paths() -> AppPaths {
    if let Ok(paths) = AppPaths::from_env() {
        return paths;
    }
    AppPaths::new(default_install_root_dir())
}

pub fn default_sandbox_data_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|ws| ws.join("target").join("dev-home"))
        .unwrap_or_else(|| std::env::temp_dir().join("gpui-proxy-sandbox"))
}

pub fn default_app_root_dir() -> PathBuf {
    default_app_paths().root().to_path_buf()
}

pub fn default_core_data_dir() -> PathBuf {
    default_app_paths().core_data_dir()
}

fn default_install_root_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(PathBuf::from))
        .unwrap_or_else(gpui_proxy_platform::default_app_data_dir)
}

#[cfg(test)]
pub fn coalesce_select_queue_for_test(
    items: Vec<(String, Option<u64>, bool)>,
) -> CoalesceQueueTestResult {
    let mut pending: VecDeque<Envelope> = VecDeque::new();
    let mut receivers = Vec::with_capacity(items.len());
    for (idx, (node, seq, follow_winner)) in items.into_iter().enumerate() {
        let (tx, rx) = oneshot::channel();
        pending.push_back(Envelope {
            command: AppCommand::SelectNode {
                group: "Proxy".to_string(),
                node,
            },
            operation_id: format!("op-{idx}"),
            selection_seq: seq,
            reply: tx,
            op_seq: Some(idx as u64 + 1),
            follow_winner,
            followers: Vec::new(),
            settings_reply: None,
        });
        receivers.push(rx);
    }

    for item in coalesce_pending(&mut pending) {
        let _ = item.reply.send(CommandCompletion {
            operation_id: item.operation_id,
            op_seq: item.op_seq,
            result: Ok(CommandOutcome::Coalesced {
                superseded_by_operation_id: item.superseded_by_operation_id,
            }),
        });
    }

    let mut retained = Vec::new();
    for env in &pending {
        let AppCommand::SelectNode { node, .. } = &env.command else {
            continue;
        };
        retained.push((node.clone(), env.selection_seq));
    }

    for env in pending {
        let op_seq = env.op_seq.unwrap_or(0);
        let AppCommand::SelectNode { node, .. } = &env.command else {
            continue;
        };
        let node = node.clone();
        let selection_seq = env.selection_seq.unwrap_or(0);
        send_envelope_completion(
            env,
            op_seq,
            Ok(CommandOutcome::NodeSelected(SelectionResult {
                group: "Proxy".to_string(),
                node,
                selection_seq,
                core_generation: "test-gen".to_string(),
            })),
        );
    }
    (retained, receivers)
}

impl ActorState {
    pub(crate) async fn run_sysproxy_plain<T, F>(&mut self, op: F) -> Result<T, AppError>
    where
        F: FnOnce(&SysproxyManager, &mut DynProxyBackend) -> T + Send + 'static,
        T: Send + 'static,
    {
        let ops = self.platform.sysproxy_ops.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = ops.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let SysproxyOps { mgr, backend } = &mut *guard;
            op(mgr, backend)
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::SystemProxyFailed,
                format!("system proxy task failed: {err}"),
            )
        })
    }

    pub(crate) async fn join_core_supervisor(&mut self) -> Result<(), AppError> {
        if self.host.active_host == HostKind::Service {
            return Ok(());
        }
        let Some(core) = self.host.core.clone() else {
            return Ok(());
        };
        let secret = self.storage.settings.controller_secret.clone();
        let (res, events) = {
            let events_rx = self.host.core_events_rx.clone();
            run_with_core_events(events_rx, core.shutdown()).await
        };
        for ev in events {
            self.handle_core_event(ev).await;
        }
        match res {
            Ok(_) => {
                self.clear_terminated_local_core(&core);
                Ok(())
            }
            Err(e) => {
                let err = AppError::from_supervisor(&e, &secret);
                tracing::warn!(error = %err, "joining core supervisor failed");
                Err(err)
            }
        }
    }

    pub(crate) async fn restore_owned_system_proxy(&mut self, errors: &mut Vec<AppError>) -> bool {
        const MAX_ATTEMPTS: u32 = 4;
        let mut last_err: Option<AppError> = None;
        for attempt in 0..MAX_ATTEMPTS {
            let joined = self
                .run_sysproxy_plain(move |mgr, backend| {
                    let out = mgr.restore(backend);
                    let rec_err = if matches!(out, Ok(RestoreOutcome::RecoveryRequired(_)))
                        && attempt + 1 < MAX_ATTEMPTS
                    {
                        mgr.recover_startup(backend).err().map(|e| format!("{e:#}"))
                    } else {
                        None
                    };
                    let st = mgr.status(backend).ok();
                    (out, rec_err, st)
                })
                .await;

            match joined {
                Ok((out, rec_err, st)) => {
                    if let Some(st) = st {
                        self.snapshot.system_proxy = SystemProxySnapshot::from_platform(
                            &st,
                            self.storage.settings.system_proxy_enabled,
                        );
                    }
                    if let Some(msg) = rec_err {
                        tracing::warn!(error = %msg, "system proxy startup recovery attempt failed");
                    }
                    match out {
                        Ok(
                            RestoreOutcome::Restored { .. }
                            | RestoreOutcome::AlreadyRestored { .. },
                        ) => {
                            return true;
                        }
                        Ok(RestoreOutcome::ExternalModification { .. }) => {
                            errors.push(AppError::new(
                                AppErrorKind::SystemProxyExternalModified,
                                "system proxy was modified by another program; external values were left untouched",
                            ));
                            return false;
                        }
                        Ok(RestoreOutcome::RecoveryRequired(_)) => {
                            last_err = Some(AppError::new(
                                AppErrorKind::SystemProxyRecoveryRequired,
                                "system proxy recovery is required before it can be restored",
                            ));
                        }
                        Err(err) => {
                            last_err = Some(AppError::from_anyhow(
                                AppErrorKind::SystemProxyFailed,
                                &err,
                                &[&self.storage.settings.controller_secret],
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
        if self.snapshot.system_proxy.enabled != self.storage.settings.system_proxy_enabled {
            self.refresh_sysproxy_snapshot().await;
        }
        if let Some(err) = last_err {
            errors.push(err);
        }
        false
    }

    pub(crate) async fn execute_command(
        &mut self,
        command: &AppCommand,
        op_seq: u64,
        selection_seq: Option<u64>,
    ) -> Result<CommandOutcome, AppError> {
        self.storage.last_command_settings = None;
        self.guard_command_host_mutex(command).await?;
        match command {
            AppCommand::RecoverStartup => self
                .recover_startup_impl()
                .await
                .map(CommandOutcome::StartupRecovered),
            AppCommand::AddSubscription { .. } => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "add subscription runs in background",
            )),
            AppCommand::ImportLocalLinks {
                name,
                text,
                activate,
            } => self
                .import_local_links_inner(name, text, *activate, op_seq)
                .await
                .map(CommandOutcome::LocalLinksImported),
            AppCommand::ImportLocalYamlFile {
                path,
                name,
                activate,
            } => self
                .import_local_yaml_file_inner(path, name.as_deref(), *activate, op_seq)
                .await
                .map(CommandOutcome::LocalYamlFileImported),
            AppCommand::EditSubscription { profile_id, patch } => self
                .edit_subscription_inner(profile_id, patch)
                .await
                .map(CommandOutcome::ProfileUpdated),
            AppCommand::RefreshSubscription { .. } => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "subscription refresh runs in background",
            )),
            AppCommand::ActivateSubscription { profile_id } => self
                .activate_subscription_inner(profile_id, op_seq)
                .await
                .map(CommandOutcome::SubscriptionActivated),
            AppCommand::DeleteSubscription { profile_id } => {
                let was_active = self.delete_subscription_inner(profile_id, op_seq).await?;
                Ok(CommandOutcome::SubscriptionDeleted {
                    profile_id: profile_id.clone(),
                    was_active,
                })
            }
            AppCommand::StartCore if self.host.active_host == HostKind::Service => self
                .start_service_core_inner(op_seq)
                .await
                .map(CommandOutcome::CoreStatus),
            AppCommand::StopCore if self.host.active_host == HostKind::Service => self
                .stop_service_core_inner()
                .await
                .map(CommandOutcome::CoreStatus),
            AppCommand::RestartCore | AppCommand::RecoverCore
                if self.host.active_host == HostKind::Service =>
            {
                self.restart_service_core_inner()
                    .await
                    .map(CommandOutcome::CoreStatus)
            }
            AppCommand::StartCore => self
                .start_local_core_inner(op_seq)
                .await
                .map(CommandOutcome::CoreStatus),
            AppCommand::StopCore => self.stop_core_inner().await.map(CommandOutcome::CoreStatus),
            AppCommand::RestartCore => {
                let core_ref = self.ensure_core_backend().await?;
                let events_rx = self.host.core_events_rx.clone();
                let (res, events) = run_with_core_events(events_rx, core_ref.restart()).await;
                for ev in events {
                    self.handle_core_event(ev).await;
                }
                match res {
                    Ok(_) => {
                        self.finish_lifecycle_success().await;
                        Ok(CommandOutcome::CoreStatus(self.snapshot.core.clone()))
                    }
                    Err(e) => {
                        self.refresh_core_snapshot();
                        Err(AppError::from_supervisor(
                            &e,
                            &self.storage.settings.controller_secret,
                        ))
                    }
                }
            }
            AppCommand::RecoverCore => {
                let core_ref = self.ensure_core_backend().await?;
                let events_rx = self.host.core_events_rx.clone();
                let (res, events) = run_with_core_events(events_rx, core_ref.recover()).await;
                for ev in events {
                    self.handle_core_event(ev).await;
                }
                match res {
                    Ok(_) => {
                        if let Err(err) = self.reconcile_metadata_for_current_host().await {
                            tracing::warn!(error = %err, "metadata reconcile after core recover failed");
                        }
                        self.finish_lifecycle_success().await;
                        Ok(CommandOutcome::CoreStatus(self.snapshot.core.clone()))
                    }
                    Err(e) => {
                        self.refresh_core_snapshot();
                        Err(AppError::from_supervisor(
                            &e,
                            &self.storage.settings.controller_secret,
                        ))
                    }
                }
            }
            AppCommand::SelectNode { group, node } => {
                let seq = selection_seq.unwrap_or(0);
                self.select_node_inner(group, node, seq)
                    .await
                    .map(CommandOutcome::NodeSelected)
            }
            AppCommand::TestNodeDelay { .. } => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "node delay runs in background",
            )),
            AppCommand::TestGroupDelay { .. } => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "group delay runs in background",
            )),
            AppCommand::TestNodesDelay { .. } => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "batch node delay runs in background",
            )),
            AppCommand::CancelDelayTests => {
                let (cancelled_active, dropped_queued) = self.cancel_delay_tests_inner();
                Ok(CommandOutcome::DelayTestsCancelled {
                    cancelled_active,
                    dropped_queued,
                })
            }
            AppCommand::SetMode { mode } => {
                self.set_mode_inner(*mode, op_seq).await?;
                Ok(CommandOutcome::ModeChanged { mode: *mode })
            }
            AppCommand::UpdateSettings { patch } => {
                let settings = self.update_settings_inner(patch, op_seq).await?;
                self.storage.last_command_settings = Some(settings);
                Ok(CommandOutcome::SettingsUpdated)
            }
            AppCommand::SetSystemProxy { enabled } => {
                self.set_system_proxy_inner(*enabled).await?;
                Ok(CommandOutcome::SystemProxyChanged { enabled: *enabled })
            }
            AppCommand::FetchConnections => self
                .fetch_connections_inner(op_seq)
                .await
                .map(CommandOutcome::ConnectionsSnapshot),
            AppCommand::FetchRules => self
                .fetch_rules_inner(op_seq)
                .await
                .map(CommandOutcome::RulesSnapshot),
            AppCommand::FetchProviders
            | AppCommand::RefreshProxyProvider { .. }
            | AppCommand::RefreshAllProxyProviders
            | AppCommand::RefreshRuleProvider { .. }
            | AppCommand::RefreshAllRuleProviders
            | AppCommand::HealthCheckProxyProvider { .. }
            | AppCommand::HealthCheckAllProxyProviders
            | AppCommand::HealthCheckRuleProvider { .. } => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "provider commands run in background",
            )),
            AppCommand::CloseConnection { id } => {
                self.close_connection_inner(Some(id.as_str()), op_seq).await
            }
            AppCommand::CloseAllConnections => self.close_connection_inner(None, op_seq).await,
            AppCommand::ExportDiagnostics { destination } => self
                .export_diagnostics_inner(destination.clone())
                .await
                .map(CommandOutcome::DiagnosticsExported),
            AppCommand::FlushFakeIpCache => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "fake-ip cache flush runs in background",
            )),
            AppCommand::SetConnectionsPageVisible { visible } => {
                self.snapshot.visibility.connections_page_visible = *visible;
                self.sync_connection_polling();
                Ok(CommandOutcome::VisibilityChanged(
                    self.snapshot.visibility.clone(),
                ))
            }
            AppCommand::SetWindowVisible { visible } => {
                self.snapshot.visibility.window_visible = *visible;
                self.sync_connection_polling();
                Ok(CommandOutcome::VisibilityChanged(
                    self.snapshot.visibility.clone(),
                ))
            }
            AppCommand::SetConnectionsVisibility {
                page_visible,
                window_visible,
            } => {
                self.snapshot.visibility.connections_page_visible = *page_visible;
                self.snapshot.visibility.window_visible = *window_visible;
                self.sync_connection_polling();
                Ok(CommandOutcome::VisibilityChanged(
                    self.snapshot.visibility.clone(),
                ))
            }
            AppCommand::StartStream { .. } => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "stream start runs in background",
            )),
            AppCommand::StopStream { kind } => {
                let stopped_kind = *kind;
                if self.cancel_matching_stream_tasks(
                    move |k, _| k == stopped_kind,
                    move |cmd| matches!(cmd, AppCommand::StartStream { kind, .. } if *kind == stopped_kind),
                    AppError::new(
                        AppErrorKind::StreamFailed,
                        "stream start cancelled by stop_stream",
                    ),
                ) {
                    self.promote_bg_pending().await;
                }
                self.streams_rt.set_enabled_off(*kind);
                *self.snapshot.streams.get_mut(*kind) = self.streams_rt.summary(*kind);
                Ok(CommandOutcome::StreamStateChanged {
                    kind: *kind,
                    summary: self.streams_rt.summary(*kind),
                })
            }
            AppCommand::ClearLogs => {
                self.streams_rt.clear_logs();
                Ok(CommandOutcome::LogsCleared)
            }
            AppCommand::SetSubscriptionAutoUpdate {
                profile_id,
                auto_update,
            } => self
                .set_subscription_auto_update_inner(profile_id, *auto_update)
                .await
                .map(CommandOutcome::ProfileUpdated),
            AppCommand::SetSubscriptionInterval {
                profile_id,
                interval_hours,
            } => self
                .set_subscription_interval_inner(profile_id, *interval_hours)
                .await
                .map(CommandOutcome::ProfileUpdated),
            AppCommand::SetAutoLaunch { enabled } => self
                .set_auto_launch_inner(*enabled)
                .await
                .map(CommandOutcome::AutoLaunchChanged),
            AppCommand::SetSilentStartToTray { enabled } => {
                let settings = self.set_silent_start_to_tray_inner(*enabled).await?;
                self.storage.last_command_settings = Some(settings);
                Ok(CommandOutcome::SettingsUpdated)
            }
            AppCommand::SetDeepLinkRegistration { enabled } => self
                .set_deep_link_registration_inner(*enabled)
                .await
                .map(CommandOutcome::DeepLinkRegistrationChanged),
            AppCommand::RequestDeepLinkImport { deep_link } => {
                let url = parse_clash_deep_link(deep_link).map_err(|e| {
                    AppError::with_secrets(
                        AppErrorKind::DeepLinkInvalid,
                        format!("invalid subscription deep link: {e}"),
                        &[&self.storage.settings.controller_secret, deep_link],
                    )
                })?;
                self.stage_import_url_inner(url)
                    .map(CommandOutcome::DeepLinkImportRequested)
            }
            AppCommand::RequestImportUrl { url } => {
                validate_subscription_url(url).map_err(|e| {
                    AppError::with_secrets(
                        AppErrorKind::DeepLinkInvalid,
                        format!("invalid import URL: {e}"),
                        &[&self.storage.settings.controller_secret, url],
                    )
                })?;
                self.stage_import_url_inner(url.clone())
                    .map(CommandOutcome::DeepLinkImportRequested)
            }
            AppCommand::ConfirmDeepLinkImport { .. } => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "deep link import runs in background",
            )),
            AppCommand::DismissDeepLinkImport { request_id } => {
                self.dismiss_deep_link_import_inner(request_id)?;
                Ok(CommandOutcome::DeepLinkImportDismissed {
                    request_id: request_id.clone(),
                })
            }
            AppCommand::SetCustomCorePath { path } => {
                self.storage.last_command_settings = None;
                let settings = self.set_custom_core_path_inner(path.clone()).await?;
                self.storage.last_command_settings = Some(settings);
                Ok(CommandOutcome::CustomCorePathChanged)
            }
            AppCommand::ToggleSystemProxy => {
                let current = self.load_settings_from_disk().await?.system_proxy_enabled;
                let target = !current;
                self.set_system_proxy_inner(target).await?;
                Ok(CommandOutcome::SystemProxyChanged { enabled: target })
            }
            AppCommand::SetTunEnabled { enabled } => {
                self.switch_tun_inner(*enabled, op_seq).await?;
                Ok(CommandOutcome::TunChanged { enabled: *enabled })
            }
            AppCommand::SetTunStack { stack } => {
                self.set_tun_stack_inner(stack, op_seq).await?;
                Ok(CommandOutcome::SettingsUpdated)
            }
            AppCommand::RetryHostSwitch => {
                self.retry_host_switch_inner(op_seq).await?;
                Ok(CommandOutcome::HostSwitchChanged { active: false })
            }
            AppCommand::ReconnectService => {
                self.reconnect_service_inner().await?;
                Ok(CommandOutcome::ServiceStatusChanged(
                    self.snapshot.service.clone(),
                ))
            }
            AppCommand::RefreshServiceStatus => {
                self.refresh_service_status_command_inner().await?;
                self.reconcile_uncertain_settings_outcome().await;
                Ok(CommandOutcome::ServiceStatusChanged(
                    self.snapshot.service.clone(),
                ))
            }
            AppCommand::ClearRecoverableError => {
                self.host.recoverable_error = None;
                self.host.last_failed_switch_target = None;
                self.snapshot.recoverable_error = None;
                self.snapshot.service.recoverable_error = None;
                self.snapshot.tun.last_error = None;
                self.publish();
                Ok(CommandOutcome::RecoverableErrorCleared)
            }
            AppCommand::ReadMerge { target } => self
                .read_merge_inner(target)
                .await
                .map(CommandOutcome::MergeRead),
            AppCommand::ValidateMerge { target, content } => self
                .validate_merge_inner(target, content)
                .await
                .map(CommandOutcome::MergeValidated),
            AppCommand::SaveMerge {
                target,
                content,
                apply,
                condition,
            } => self
                .save_merge_inner(target, content, *apply, condition.clone(), op_seq)
                .await
                .map(|result| CommandOutcome::MergeSaved(Box::new(result))),
            AppCommand::ReloadMerge { target } => self
                .reload_merge_inner(target, op_seq)
                .await
                .map(|result| CommandOutcome::MergeReloaded(Box::new(result))),
            AppCommand::OpenMerge { target, mode } => self
                .open_merge_inner(target, *mode)
                .await
                .map(CommandOutcome::MergeLocationOpened),
            AppCommand::ExportBackup { path } => self
                .export_backup_inner(path)
                .await
                .map(CommandOutcome::BackupExported),
            AppCommand::ImportBackup { path, options } => self
                .import_backup_inner(path, *options, op_seq)
                .await
                .map(CommandOutcome::BackupImported),
            AppCommand::SetGlobalHotkeys { hotkeys } => self
                .set_global_hotkeys_inner(hotkeys.clone())
                .await
                .map(CommandOutcome::HotkeysChanged),
            AppCommand::CycleProxyMode => self
                .cycle_proxy_mode_inner(op_seq)
                .await
                .map(|mode| CommandOutcome::ModeChanged { mode }),
            AppCommand::Shutdown | AppCommand::ForceShutdown => Ok(CommandOutcome::Shutdown(
                self.run_shutdown_cleanup(true).await,
            )),
        }
    }

    pub(crate) fn drain_finished_poll(&mut self) {
        enum Step {
            Empty,
            Done((Option<String>, Result<ConnectionsSnapshot, AppError>)),
            Closed,
        }
        let step = match self.polling.active_poll.as_mut() {
            None => return,
            Some(active) => match active.result_rx.try_recv() {
                Ok(out) => Step::Done(out),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => Step::Empty,
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => Step::Closed,
            },
        };
        match step {
            Step::Empty => {}
            Step::Done(out) => {
                if let Some(active) = self.polling.active_poll.take() {
                    self.apply_poll_result(active, Some(out));
                }
                self.schedule_next_poll();
            }
            Step::Closed => {
                self.polling.active_poll = None;
                self.schedule_next_poll();
            }
        }
    }

    pub(crate) async fn fetch_connections_inner(
        &mut self,
        op_seq: u64,
    ) -> Result<ConnectionsSnapshot, AppError> {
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
                "cannot fetch connections while the core is not running",
            ));
        }
        let res = core.connections().await;
        let gen_after = self
            .host
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        match res {
            Ok(response) => {
                let limit = self.options.max_connections_snapshot;
                let snap = build_connections_snapshot(response, gen_before.clone(), op_seq, limit);
                if gen_before.is_some() && gen_before == gen_after {
                    self.snapshot.connections = Arc::new(snap.clone());
                    self.publish();
                }
                Ok(snap)
            }
            Err(err) => {
                if gen_before == gen_after {
                    Arc::make_mut(&mut self.snapshot.connections).last_error =
                        Some(err.message.clone());
                    self.publish();
                }
                Err(err)
            }
        }
    }

    pub(crate) fn auto_launch_mgr(
        &self,
    ) -> Result<AutoLaunchManager<SharedAutoLaunchBackend>, AppError> {
        self.auto_launch_mgr_with_silent(self.storage.settings.silent_start_to_tray)
    }

    pub(crate) fn auto_launch_mgr_with_silent(
        &self,
        silent_start_to_tray: bool,
    ) -> Result<AutoLaunchManager<SharedAutoLaunchBackend>, AppError> {
        let secret = &self.storage.settings.controller_secret;
        let extra_args = if silent_start_to_tray {
            vec![SILENT_START_ARG.to_string()]
        } else {
            Vec::new()
        };
        AutoLaunchManager::with_extra_args(
            SharedAutoLaunchBackend(self.platform.auto_launch_backend.clone()),
            self.platform.platform_exe_path.clone(),
            DEFAULT_AUTOLAUNCH_VALUE_NAME,
            extra_args,
        )
        .map_err(|e| AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[secret]))
    }

    pub(crate) fn auto_launch_snapshot_from(
        status: &gpui_proxy_platform::autolaunch::AutoLaunchStatus,
        desired: bool,
    ) -> AutoLaunchSnapshot {
        AutoLaunchSnapshot {
            enabled: status.enabled,
            entry_present: status.entry_present,
            matches_current_exe: status.matches_current_exe,
            desired,
            expected_command: status.expected_command.clone(),
        }
    }

    pub(crate) fn cancel_active_auto_refresh(&mut self) {
        if let Some(active) = self.polling.active_auto_refresh.take() {
            active.cancel.cancel();
            active.join.abort();
            self.snapshot
                .busy
                .refreshing_profiles
                .remove(&active.profile_id);
            if self.snapshot.auto_update.running_profile_id.as_deref()
                == Some(active.profile_id.as_str())
            {
                self.snapshot.auto_update.running_profile_id = None;
            }
        }
    }
}

impl AppActorHandle {
    pub async fn restart_core(&self) -> Result<CoreStatusSnapshot, AppError> {
        self.execute_core_status(AppCommand::RestartCore).await
    }
}
