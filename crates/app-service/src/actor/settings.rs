use super::profiles::PreparedSubscriptionRefresh;
use super::*;

pub fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl ActorState {
    pub(crate) fn push_notification(
        &mut self,
        level: NotificationLevel,
        message: impl AsRef<str>,
        error_kind: Option<AppErrorKind>,
        operation_id: Option<String>,
        op_seq: Option<u64>,
        profile_id: Option<String>,
    ) {
        self.notification_seq += 1;
        let notification = AppNotification {
            seq: self.notification_seq,
            operation_id,
            op_seq,
            level,
            message: redact_text(
                message.as_ref(),
                &[&self.storage.settings.controller_secret],
            ),
            error_kind,
            profile_id,
        };
        self.snapshot.last_notification = Some(notification.clone());
        if self
            .event_tx
            .try_send(AppEvent::Notification(notification))
            .is_err()
        {
            self.snapshot.busy.dropped_events += 1;
        }
    }

    pub(crate) async fn save_settings_to_disk(
        &mut self,
        settings: AppSettings,
    ) -> Result<(), AppError> {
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
        let store = self.storage.settings_store.clone();
        let secret = settings.controller_secret.clone();
        tokio::task::spawn_blocking(move || store.save(&settings))
            .await
            .map_err(|err| {
                AppError::new(
                    AppErrorKind::StorageFailed,
                    format!("settings save task failed: {err}"),
                )
            })?
            .map_err(|e| AppError::from_store(&e, &secret))
    }

    pub(crate) async fn set_mode_inner(
        &mut self,
        mode: ProxyMode,
        op_seq: u64,
    ) -> Result<(), AppError> {
        let mut settings = self.load_settings_from_disk().await?;
        if settings.mode == mode.as_str() {
            self.storage.settings = settings;
            self.refresh_settings_snapshot();
            return Ok(());
        }
        settings.mode = mode.as_str().to_string();
        let running = self
            .host
            .core
            .as_ref()
            .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
        if running {
            let input = self
                .candidate_input(
                    CandidateTarget::ActiveProfileOrBootstrap,
                    settings.core_settings_snapshot(),
                    op_seq,
                )
                .await?;
            self.apply_candidate(input).await?;
            self.reload_settings_best_effort().await;
            if self.storage.settings.mode != mode.as_str() {
                self.storage.settings.mode = mode.as_str().to_string();
                self.save_settings_to_disk(self.storage.settings.clone())
                    .await?;
                self.refresh_settings_snapshot();
            }
            self.refresh_core_snapshot();
            Ok(())
        } else {
            self.save_settings_to_disk(settings.clone()).await?;
            self.storage.settings = settings;
            self.refresh_settings_snapshot();
            Ok(())
        }
    }

    pub(crate) async fn close_connection_inner(
        &mut self,
        id: Option<&str>,
        op_seq: u64,
    ) -> Result<CommandOutcome, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        if let Some(id) = id {
            core_api::rest::connection_path(id).map_err(|e| {
                AppError::from_api(AppErrorKind::ConnectionCloseFailed, &e, &secret)
            })?;
        }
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
                "cannot close connections while the core is not running",
            ));
        }
        let gen_before = gen_before.unwrap_or_default();
        {
            match id {
                Some(id) => core.close_connection(id).await?,
                None => core.close_all_connections().await?,
            }
        }
        let gen_after = self
            .host
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        let applied_to_current = gen_after.as_deref() == Some(gen_before.as_str());
        if applied_to_current {
            if let Err(err) = self.fetch_connections_inner(op_seq).await {
                tracing::warn!(error = %err, "connections refresh after close failed");
            }
        } else {
            self.reconcile_streams_and_polling().await;
        }
        self.publish();
        Ok(CommandOutcome::ConnectionsClosed(ConnectionCloseResult {
            id: id.map(str::to_string),
            core_generation: gen_before,
            applied_to_current,
        }))
    }

    pub(crate) async fn reconcile_streams_and_polling(&mut self) {
        if matches!(
            self.snapshot.phase,
            ActorPhase::ShuttingDown | ActorPhase::Stopped
        ) {
            self.polling.next_poll_at = None;
            self.cancel_active_poll();
            self.snapshot.visibility.connection_polling = false;
            return;
        }
        let running = self.host.core.as_ref().and_then(|c| {
            let st = c.status();
            if matches!(st.state, CoreState::Running { .. }) {
                status_core_generation(&st).and_then(|s| Uuid::parse_str(&s).ok().map(|u| (u, s)))
            } else {
                None
            }
        });
        let current_gen_str = running.as_ref().map(|(_, s)| s.as_str());
        let gen_for_cancel = current_gen_str.map(str::to_string);
        if self.cancel_matching_stream_tasks(
            move |_, open_gen| Some(open_gen) != gen_for_cancel.as_deref(),
            |_| false,
            AppError::new(
                AppErrorKind::StreamFailed,
                "stream open cancelled because core generation changed",
            ),
        ) {
            self.promote_bg_pending().await;
        }
        if self
            .snapshot
            .connections
            .core_generation
            .as_deref()
            .is_some_and(|g| Some(g) != current_gen_str)
        {
            self.snapshot.connections = Arc::new(ConnectionsSnapshot::default());
        }
        if self
            .snapshot
            .rules
            .core_generation
            .as_deref()
            .is_some_and(|g| Some(g) != current_gen_str)
        {
            self.snapshot.rules = Arc::new(RulesSnapshot::default());
        }
        if self
            .snapshot
            .providers
            .core_generation
            .as_deref()
            .is_some_and(|g| Some(g) != current_gen_str)
        {
            self.snapshot.providers = Arc::new(ProvidersSnapshot::default());
        }
        if self.cancel_stale_provider_tasks(current_gen_str) {
            self.promote_bg_pending().await;
        }
        if self.cancel_stale_delay_tasks(current_gen_str) {
            self.promote_bg_pending().await;
        }

        let transport = running.as_ref().and_then(|_| {
            self.host
                .core
                .as_ref()
                .and_then(|c| c.realtime_source().ok())
        });
        self.streams_rt.reconcile_with_core(
            running,
            transport,
            self.options.stream_options.clone(),
        );
        for kind in StreamKind::ALL {
            *self.snapshot.streams.get_mut(kind) = self.streams_rt.summary(kind);
        }
        self.sync_connection_polling();
    }

    pub(crate) async fn refresh_auto_launch_snapshot(&mut self) {
        let desired = self.storage.settings.auto_launch;
        if let Ok(mut mgr) = self.auto_launch_mgr()
            && let Ok(Ok(status)) = tokio::task::spawn_blocking(move || mgr.status()).await
        {
            self.snapshot.auto_launch = Self::auto_launch_snapshot_from(&status, desired);
        } else {
            self.snapshot.auto_launch.desired = desired;
        }
    }

    pub(crate) async fn set_silent_start_to_tray_inner(
        &mut self,
        enabled: bool,
    ) -> Result<SettingsSnapshot, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        let mut settings = self.load_settings_from_disk().await?;
        if settings.silent_start_to_tray == enabled {
            self.storage.settings = settings;
            self.refresh_settings_snapshot();
            self.refresh_auto_launch_snapshot().await;
            self.publish();
            return Ok(self.snapshot.settings.clone());
        }

        let mut old_mgr = self.auto_launch_mgr_with_silent(settings.silent_start_to_tray)?;
        let backend = self.platform.auto_launch_backend.clone();
        let pre_read = tokio::task::spawn_blocking(move || {
            let prior_entry = backend
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .read_entry(DEFAULT_AUTOLAUNCH_VALUE_NAME)?;
            let prior_status = old_mgr.status()?;
            Ok::<_, anyhow::Error>((prior_entry, prior_status))
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::AutoLaunchFailed,
                format!("auto-launch pre-change read task failed: {err}"),
            )
        })?
        .map_err(|e| AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret]))?;
        let (prior_entry, prior_status) = pre_read;

        let rewrite_existing = prior_status.enabled && prior_status.matches_current_exe;
        let mut updated_status = None;
        if rewrite_existing {
            let mut mgr = self.auto_launch_mgr_with_silent(enabled)?;
            let secret_for_task = secret.clone();
            let apply_res = match tokio::task::spawn_blocking(move || {
                mgr.enable().map_err(|e| {
                    AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret_for_task])
                })?;
                mgr.status().map_err(|e| {
                    AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret_for_task])
                })
            })
            .await
            {
                Ok(res) => res,
                Err(join_err) => Err(AppError::new(
                    AppErrorKind::AutoLaunchFailed,
                    format!("auto-launch apply task failed: {join_err}"),
                )),
            };
            match apply_res {
                Ok(status) => updated_status = Some(status),
                Err(err) => {
                    let rollback = self.restore_prior_auto_launch_entry(&prior_entry).await;
                    self.refresh_auto_launch_snapshot().await;
                    self.publish();
                    return Err(match rollback {
                        Ok(()) => err,
                        Err(rb_msg) => AppError::with_secrets(
                            AppErrorKind::AutoLaunchFailed,
                            format!(
                                "auto-launch silent command update failed ({err}); prior registry entry rollback failed: {rb_msg}"
                            ),
                            &[&secret],
                        ),
                    });
                }
            }
        }

        settings.silent_start_to_tray = enabled;
        if let Err(err) = self.save_settings_to_disk(settings.clone()).await {
            let rollback = if rewrite_existing {
                self.restore_prior_auto_launch_entry(&prior_entry).await
            } else {
                Ok(())
            };
            self.refresh_auto_launch_snapshot().await;
            self.publish();
            return match rollback {
                Ok(()) => Err(err),
                Err(rb_msg) => Err(AppError::with_secrets(
                    AppErrorKind::AutoLaunchFailed,
                    format!(
                        "silent auto-launch save failed ({err}); registry rollback failed: {rb_msg}"
                    ),
                    &[&secret],
                )),
            };
        }

        self.storage.settings = settings;
        self.refresh_settings_snapshot();
        if let Some(status) = updated_status {
            let desired = self.storage.settings.auto_launch;
            self.snapshot.auto_launch = Self::auto_launch_snapshot_from(&status, desired);
        } else {
            self.refresh_auto_launch_snapshot().await;
        }
        self.publish();
        Ok(self.snapshot.settings.clone())
    }

    pub(crate) async fn launch_background_command(&mut self, env: Envelope, slot_idx: usize) {
        if self.polling.bg_slots[slot_idx].is_some() {
            self.polling.bg_pending.push_back(env);
            return;
        }

        if let Err(err) = self.guard_command_host_mutex(&env.command).await {
            self.finish_background_now(env, Err(err));
            return;
        }
        let mut stream_info: Option<(StreamKind, String)> = None;

        let done_tx = self.polling.bg_done_tx.clone();
        self.polling.next_bg_task_id = self.polling.next_bg_task_id.saturating_add(1);
        let task_id = self.polling.next_bg_task_id;
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();

        let prepared: PreparedBg = match &env.command {
            AppCommand::AddSubscription {
                url,
                name,
                activate,
            } => match self.prepare_manual_add(url.clone(), name.clone(), *activate) {
                Ok((service, url_owned, name_hint, activate_flag)) => {
                    let secret = self.storage.settings.controller_secret.clone();
                    let url_err = url_owned.clone();
                    let task_c = task_cancel.clone();
                    let url_for_done = url_owned.clone();
                    let name_for_done = name_hint.clone();
                    let join = tokio::spawn(async move {
                        let downloaded = {
                            let req = RemoteFetchRequest {
                                profile_id: None,
                                name_hint: &name_hint,
                                url: &url_owned,
                            };
                            let fut = service.download_remote(&req, Some(&task_c));
                            tokio::pin!(fut);
                            tokio::select! {
                                biased;
                                _ = task_c.cancelled() => return,
                                r = &mut fut => r.map_err(|e| AppError::from_subscription(&e, &[&secret, &url_err])),
                            }
                        };
                        let _ = done_tx
                            .send(BgTaskDone {
                                task_id,
                                outcome: BgOutcome::AddDownloaded {
                                    downloaded,
                                    url: url_for_done,
                                    name_hint: name_for_done,
                                    activate: activate_flag,
                                },
                            })
                            .await;
                    });
                    PreparedBg::Ready {
                        join,
                        core_generation: None,
                    }
                }
                Err(err) => PreparedBg::Done(Err(err)),
            },
            AppCommand::ConfirmDeepLinkImport {
                request_id,
                name,
                activate,
            } => {
                let matches_pending = self
                    .platform
                    .pending_deep_link
                    .as_ref()
                    .is_some_and(|(prompt, _)| prompt.request_id.as_str() == request_id.as_str());
                if !matches_pending {
                    PreparedBg::Done(Err(AppError::new(
                        AppErrorKind::DeepLinkConfirmationMismatch,
                        "subscription import confirmation is no longer pending or request_id does not match",
                    )))
                } else if let Some((_, url_owned)) = self.platform.pending_deep_link.take() {
                    self.snapshot.deep_link.pending_import = None;
                    self.publish();
                    match self.prepare_manual_add(url_owned, name.clone(), *activate) {
                        Ok((service, url_owned2, name_hint, activate_flag2)) => {
                            let secret = self.storage.settings.controller_secret.clone();
                            let url_err = url_owned2.clone();
                            let task_c = task_cancel.clone();
                            let url_for_done = url_owned2.clone();
                            let name_for_done = name_hint.clone();
                            let join = tokio::spawn(async move {
                                let downloaded = {
                                    let req = RemoteFetchRequest {
                                        profile_id: None,
                                        name_hint: &name_hint,
                                        url: &url_owned2,
                                    };
                                    let fut = service.download_remote(&req, Some(&task_c));
                                    tokio::pin!(fut);
                                    tokio::select! {
                                        biased;
                                        _ = task_c.cancelled() => return,
                                        r = &mut fut => r.map_err(|e| AppError::from_subscription(&e, &[&secret, &url_err])),
                                    }
                                };
                                let _ = done_tx
                                    .send(BgTaskDone {
                                        task_id,
                                        outcome: BgOutcome::AddDownloaded {
                                            downloaded,
                                            url: url_for_done,
                                            name_hint: name_for_done,
                                            activate: activate_flag2,
                                        },
                                    })
                                    .await;
                            });
                            PreparedBg::Ready {
                                join,
                                core_generation: None,
                            }
                        }
                        Err(err) => PreparedBg::Done(Err(err)),
                    }
                } else {
                    PreparedBg::Done(Err(AppError::new(
                        AppErrorKind::DeepLinkConfirmationMismatch,
                        "subscription import confirmation is no longer pending",
                    )))
                }
            }
            AppCommand::RefreshSubscription { profile_id } => {
                match self.prepare_manual_refresh(profile_id).await {
                    Ok(prepared) => {
                        let secret = self.storage.settings.controller_secret.clone();
                        let task_c = task_cancel.clone();
                        let PreparedSubscriptionRefresh {
                            service,
                            profile_id: pid_owned,
                            name_hint,
                            url: url_owned,
                            user_agent,
                            update_policy,
                            token,
                        } = prepared;
                        let name_for_done = name_hint.clone();
                        let url_for_done = url_owned.clone();
                        let join = tokio::spawn(async move {
                            let downloaded = {
                                let req = RemoteFetchRequest {
                                    profile_id: Some(&pid_owned),
                                    name_hint: &name_hint,
                                    url: &url_owned,
                                };
                                let fut = service.download_remote_with_policy(
                                    &req,
                                    user_agent.as_deref(),
                                    update_policy,
                                    Some(&task_c),
                                );
                                tokio::pin!(fut);
                                tokio::select! {
                                    biased;
                                    _ = task_c.cancelled() => return,
                                    r = &mut fut => r.map_err(|e| AppError::from_subscription(&e, &[&secret])),
                                }
                            };
                            let _ = done_tx
                                .send(BgTaskDone {
                                    task_id,
                                    outcome: BgOutcome::RefreshDownloaded {
                                        profile_id: pid_owned,
                                        name_hint: name_for_done,
                                        url: url_for_done,
                                        downloaded,
                                        token,
                                    },
                                })
                                .await;
                        });
                        PreparedBg::Ready {
                            join,
                            core_generation: None,
                        }
                    }
                    Err(err) => PreparedBg::Done(Err(err)),
                }
            }
            AppCommand::TestNodeDelay {
                name,
                test_url,
                timeout_ms,
            } => {
                match self
                    .prepare_delay_probe_with_expected(test_url.clone(), *timeout_ms, None)
                    .await
                {
                    Ok((core, url, timeout, expected, gen_at_start)) => {
                        let node_name = name.clone();
                        let test_url_display = sanitize_delay_test_url(&url);
                        let gen_for_slot = gen_at_start.clone();
                        self.snapshot.busy.testing_nodes.insert(node_name.clone());
                        self.publish();
                        let task_c = task_cancel.clone();
                        let join = tokio::spawn(async move {
                            let result = {
                                let fut = core.delay_test_with_expected(
                                    &node_name,
                                    &url,
                                    timeout,
                                    expected.as_deref(),
                                );
                                tokio::pin!(fut);
                                tokio::select! {
                                    biased;
                                    _ = task_c.cancelled() => return,
                                    r = &mut fut => r,
                                }
                            };
                            let _ = done_tx
                                .send(BgTaskDone {
                                    task_id,
                                    outcome: BgOutcome::NodeDelay {
                                        name: node_name,
                                        timeout_ms: timeout,
                                        test_url_display,
                                        gen_at_start,
                                        result,
                                    },
                                })
                                .await;
                        });
                        PreparedBg::Ready {
                            join,
                            core_generation: gen_for_slot,
                        }
                    }
                    Err(err) => PreparedBg::Done(Err(err)),
                }
            }
            AppCommand::TestGroupDelay {
                group,
                test_url,
                timeout_ms,
            } => {
                match self
                    .prepare_delay_probe_with_expected(test_url.clone(), *timeout_ms, None)
                    .await
                {
                    Ok((core, url, timeout, expected, gen_at_start)) => {
                        let group_name = group.clone();
                        let test_url_display = sanitize_delay_test_url(&url);
                        let gen_for_slot = gen_at_start.clone();
                        let total_nodes = self
                            .snapshot
                            .proxies
                            .find_group(&group_name)
                            .map_or(0, |g| g.nodes.len());
                        self.snapshot.busy.testing_groups.insert(group_name.clone());
                        self.snapshot.busy.delay_probe = Some(DelayProbeSnapshot {
                            label: group_name.clone(),
                            finished: 0,
                            total: total_nodes,
                            available: 0,
                            timed_out: 0,
                            current_target: Some(group_name.clone()),
                            test_url: test_url_display.clone(),
                            is_group_probe: true,
                        });
                        self.publish();
                        let task_c = task_cancel.clone();
                        let join = tokio::spawn(async move {
                            let result = {
                                let fut = core.group_delay_test_with_expected(
                                    &group_name,
                                    &url,
                                    timeout,
                                    expected.as_deref(),
                                );
                                tokio::pin!(fut);
                                tokio::select! {
                                    biased;
                                    _ = task_c.cancelled() => return,
                                    r = &mut fut => r,
                                }
                            };
                            let _ = done_tx
                                .send(BgTaskDone {
                                    task_id,
                                    outcome: BgOutcome::GroupDelay {
                                        group: group_name,
                                        timeout_ms: timeout,
                                        test_url_display,
                                        gen_at_start,
                                        result,
                                    },
                                })
                                .await;
                        });
                        PreparedBg::Ready {
                            join,
                            core_generation: gen_for_slot,
                        }
                    }
                    Err(err) => PreparedBg::Done(Err(err)),
                }
            }
            AppCommand::TestNodesDelay {
                label,
                nodes,
                test_url,
                timeout_ms,
                expected_status,
                concurrency,
                show_progress,
            } => {
                self.prepare_nodes_delay_background(
                    task_id,
                    label.clone(),
                    nodes.clone(),
                    test_url.clone(),
                    *timeout_ms,
                    expected_status.clone(),
                    *concurrency,
                    *show_progress,
                    done_tx.clone(),
                    task_cancel.clone(),
                )
                .await
            }
            AppCommand::StartStream { kind, log_level } => {
                let kind = *kind;
                match self.ensure_core_backend().await {
                    Ok(core) if matches!(core.status().state, CoreState::Running { .. }) => {
                        match core.realtime_source().and_then(|transport| {
                            self.streams_rt.begin_manual_open(
                                kind,
                                transport,
                                self.options.stream_options.clone(),
                                *log_level,
                            )
                        }) {
                            Ok(request) => {
                                stream_info = Some((kind, request.gen_str.clone()));
                                let request = Arc::new(request);
                                *self.snapshot.streams.get_mut(kind) =
                                    self.streams_rt.summary(kind);
                                self.publish();
                                let task_c = task_cancel.clone();
                                let req_for_task = request.clone();
                                let join = tokio::spawn(async move {
                                    let result = {
                                        let fut = req_for_task.run();
                                        tokio::pin!(fut);
                                        tokio::select! {
                                            biased;
                                            _ = task_c.cancelled() => {
                                                req_for_task.cancel.cancel();
                                                return;
                                            },
                                            r = &mut fut => r,
                                        }
                                    };
                                    let _ = done_tx
                                        .send(BgTaskDone {
                                            task_id,
                                            outcome: BgOutcome::StreamOpen {
                                                request: req_for_task,
                                                result,
                                            },
                                        })
                                        .await;
                                });
                                PreparedBg::Ready {
                                    join,
                                    core_generation: None,
                                }
                            }
                            Err(err) => PreparedBg::Done(Err(err)),
                        }
                    }
                    Ok(_) => {
                        self.streams_rt.enable_waiting(kind, *log_level);
                        let summary = self.streams_rt.summary(kind);
                        *self.snapshot.streams.get_mut(kind) = summary.clone();
                        PreparedBg::Done(Ok(CommandOutcome::StreamStateChanged { kind, summary }))
                    }
                    Err(err) => PreparedBg::Done(Err(err)),
                }
            }
            AppCommand::FlushFakeIpCache => match self.prepare_fake_ip_flush_background().await {
                Ok(ticket) => {
                    let task_c = task_cancel.clone();
                    let join = tokio::spawn(async move {
                        let result = {
                            let fut = ticket.core.flush_fake_ip_cache();
                            tokio::pin!(fut);
                            tokio::select! {
                                biased;
                                _ = task_c.cancelled() => return,
                                r = &mut fut => r,
                            }
                        };
                        let _ = done_tx
                            .send(BgTaskDone {
                                task_id,
                                outcome: BgOutcome::FakeIpFlushed {
                                    gen_at_start: ticket.core_generation,
                                    host_at_start: ticket.host,
                                    result,
                                },
                            })
                            .await;
                    });
                    PreparedBg::Ready {
                        join,
                        core_generation: None,
                    }
                }
                Err(err) => PreparedBg::Done(Err(err)),
            },
            command if is_provider_command(command) => {
                self.prepare_provider_background(
                    command,
                    task_id,
                    done_tx.clone(),
                    task_cancel.clone(),
                )
                .await
            }
            _ => PreparedBg::Done(Err(AppError::new(
                AppErrorKind::ActorClosed,
                "command is not a background command",
            ))),
        };

        match prepared {
            PreparedBg::Done(result) => {
                self.finish_background_now(env, result);
            }
            PreparedBg::Ready {
                join,
                core_generation,
            } => {
                self.polling.bg_slots[slot_idx] = Some(ActiveBackgroundCommand {
                    id: task_id,
                    env,
                    cancel,
                    join,
                    stream_info,
                    core_generation,
                });
            }
        }
    }

    pub(crate) fn cancel_background_downloads(&mut self, err: AppError) {
        self.cancel_background_tasks_where(
            |env| {
                matches!(
                    env.command,
                    AppCommand::AddSubscription { .. }
                        | AppCommand::RefreshSubscription { .. }
                        | AppCommand::ConfirmDeepLinkImport { .. }
                )
            },
            err,
        );
    }

    pub(crate) async fn restart_service_core_inner(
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
                self.install_service_backend(st.clone())?;
                self.sync_service_committed_settings_from_status(&st).await;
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
}
