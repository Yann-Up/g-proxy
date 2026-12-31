use super::*;

pub fn inspect_core_resources_sync(
    explicit: Option<&Path>,
    settings: &AppSettings,
    paths: &AppPaths,
) -> CoreResourceStatus {
    let (resolved_core, source_label) = resolve_core_selection(explicit, settings, paths);
    let user_core_dir = paths.core_data_dir();
    let (mut core_bytes, mut core_is_file) = (0u64, false);
    if let Ok(meta) = std::fs::metadata(&resolved_core) {
        core_bytes = meta.len();
        core_is_file = meta.is_file();
    }

    let mut geodata = Vec::new();
    for name in ["geoip.metadb", "geosite.dat", "country.mmdb"] {
        let in_user = user_core_dir.join(name);
        let chosen = if std::fs::metadata(&in_user).is_ok_and(|m| m.is_file()) {
            in_user
        } else {
            resolved_core.parent().unwrap_or(&user_core_dir).join(name)
        };
        let bytes = std::fs::metadata(&chosen).map(|m| m.len()).unwrap_or(0);
        geodata.push(GeoResourceState {
            name: name.to_string(),
            present: bytes > 0,
            bytes,
        });
    }

    let prov =
        core_manager::geo::read_current_verified_geo_provenance(&user_core_dir).or_else(|| {
            resolved_core.parent().and_then(|parent| {
                if parent == user_core_dir {
                    None
                } else {
                    core_manager::geo::read_current_verified_geo_provenance(parent)
                }
            })
        });
    let geo_commit_sha = prov.as_ref().map(|p| p.commit_sha.clone());
    let geo_source_label = super::geo_update::source_label_zh(
        prov.as_ref().map(|p| p.source_label.as_str()).unwrap_or(""),
        geo_commit_sha.as_deref(),
    );
    CoreResourceStatus {
        core_exists: core_is_file && core_bytes > 0,
        resolved_core,
        source_label: source_label.to_string(),
        core_bytes,
        geodata,
        geo_commit_sha,
        geo_source_label,
        geo_service_host: false,
    }
}

impl ActorState {
    pub(crate) async fn load_settings_from_disk(&mut self) -> Result<AppSettings, AppError> {
        let store = self.storage.settings_store.clone();
        let secret = self.storage.settings.controller_secret.clone();
        tokio::task::spawn_blocking(move || store.load())
            .await
            .map_err(|err| {
                AppError::new(
                    AppErrorKind::StorageFailed,
                    format!("settings load task failed: {err}"),
                )
            })?
            .map_err(|e| AppError::from_store(&e, &secret))
    }

    pub(crate) async fn run_loop(
        &mut self,
        cmd_rx: async_channel::Receiver<Envelope>,
        query_rx: async_channel::Receiver<ActorQuery>,
    ) {
        let max_backlog = self.options.command_capacity.max(1);
        let mut pending: VecDeque<Envelope> = VecDeque::new();
        let open_done_rx = self.streams_rt.open_done_receiver();
        let bg_done_rx = self.polling.bg_done_rx.clone();
        let delay_progress_rx = self.polling.delay_progress_rx.clone();
        let geo_done_rx = self.geo_update.done_rx.clone();
        let app_update_check_done_rx = self.app_update.check_done_rx.clone();
        let app_update_dl_progress_rx = self.app_update.download_progress_rx.clone();
        let app_update_dl_done_rx = self.app_update.download_done_rx.clone();
        let uwp_done_rx = self.uwp_loopback.done_rx.clone();
        let hotkey_rx = self.hotkeys.event_rx.clone();

        loop {
            self.sync_service_polling();
            self.reconcile_geo_update_guard();
            self.reconcile_app_update_guard();
            for _ in 0..32 {
                match query_rx.try_recv() {
                    Ok(query) => self.handle_actor_query(query).await,
                    Err(_) => break,
                }
            }
            drain_bounded(&cmd_rx, &mut pending, max_backlog);
            self.drain_hotkey_triggers(&hotkey_rx, &mut pending, 4);
            prioritize_force_shutdown(&mut pending);

            if pending.is_empty() {
                let next_poll_at = self.polling.next_poll_at;
                let next_auto_refresh_at = self.polling.next_auto_refresh_at;
                let next_service_poll_at = self.host.next_service_poll_at;
                let service_poll_enabled =
                    self.should_poll_service() && self.host.active_service_poll.is_none();
                let has_active_service_poll = self.host.active_service_poll.is_some();
                let has_active_poll = self.polling.active_poll.is_some();
                let polling = self.should_poll_connections() && !has_active_poll;
                let auto_timer = !matches!(
                    self.snapshot.phase,
                    ActorPhase::ShuttingDown | ActorPhase::Stopped
                ) && self.polling.active_auto_refresh.is_none();
                let next_app_update_check_at = self.app_update.next_check_at;
                let app_update_timer_enabled = self.snapshot.phase == ActorPhase::Ready
                    && self.storage.settings.auto_check_app_update
                    && !self.app_update.check_in_flight
                    && next_app_update_check_at.is_some();
                let has_auto_refresh = self.polling.active_auto_refresh.is_some();
                let streams_running = self.streams_rt.active_count() > 0;
                let force_notify = self.polling.force_notify.clone();
                tokio::select! {
                    recv = cmd_rx.recv() => {
                        match recv {
                            Ok(env) => {
                                pending.push_back(env);
                                drain_bounded(&cmd_rx, &mut pending, max_backlog);
                                prioritize_force_shutdown(&mut pending);
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                    _ = force_notify.notified() => {
                        self.polling.force_preempt.store(true, Ordering::SeqCst);
                        self.cancel_background_tasks_where(|_| true, AppError::shutting_down());
                        self.cancel_active_service_poll();
                        drain_bounded(&cmd_rx, &mut pending, max_backlog);
                        prioritize_force_shutdown(&mut pending);
                        continue;
                    }
                    ev = next_core_event(&self.host.core_events_rx) => {
                        match ev {
                            Some(ev) => self.handle_core_event(ev).await,
                            None => self.host.core_events_rx = None,
                        }
                        continue;
                    }
                    _ = sleep_until_opt(next_poll_at), if polling => {
                        self.start_connection_poll();
                        continue;
                    }
                    out = next_poll_output(&mut self.polling.active_poll), if has_active_poll => {
                        self.complete_active_poll_from(out);
                        continue;
                    }
                    out = next_auto_refresh_output(&mut self.polling.active_auto_refresh), if has_auto_refresh => {
                        self.complete_active_auto_refresh(out).await;
                        continue;
                    }
                    _ = sleep_until_opt(next_auto_refresh_at), if auto_timer => {
                        self.run_auto_refresh_tick().await;
                        continue;
                    }
                    open = open_done_rx.recv() => {
                        if let Ok(open) = open {
                            self.handle_open_finished(open);
                        }
                        continue;
                    }
                    _ = sleep_until_opt(next_service_poll_at), if service_poll_enabled => {
                        self.start_service_poll();
                        continue;
                    }
                    out = next_service_poll_output(&mut self.host.active_service_poll), if has_active_service_poll => {
                        self.complete_service_poll_from(out).await;
                        continue;
                    }
                    done = bg_done_rx.recv() => {
                        if let Ok(done) = done {
                            self.handle_bg_task_done(done).await;
                        }
                        continue;
                    }
                    update = delay_progress_rx.recv() => {
                        if let Ok(update) = update {
                            self.apply_delay_batch_update(update);
                        }
                        continue;
                    }
                    done = geo_done_rx.recv() => {
                        if let Ok(done) = done {
                            self.handle_geo_update_done(done).await;
                        }
                        continue;
                    }
                    _ = sleep_until_opt(next_app_update_check_at), if app_update_timer_enabled => {
                        self.start_auto_app_update_check();
                        continue;
                    }
                    done = app_update_check_done_rx.recv() => {
                        if let Ok(done) = done {
                            self.handle_app_update_check_done(done).await;
                        }
                        continue;
                    }
                    progress = app_update_dl_progress_rx.recv() => {
                        if let Ok(progress) = progress {
                            self.handle_app_update_download_progress(progress);
                        }
                        continue;
                    }
                    done = app_update_dl_done_rx.recv() => {
                        if let Ok(done) = done {
                            self.handle_app_update_download_done(done);
                        }
                        continue;
                    }
                    done = uwp_done_rx.recv() => {
                        if let Ok(done) = done {
                            self.complete_uwp_loopback_from(done);
                        }
                        continue;
                    }
                    notice = self.stream_notices_rx.recv(), if streams_running => {
                        if let Ok(notice) = notice
                            && self.apply_stream_notice(notice)
                        {
                            self.publish();
                        }
                        continue;
                    }
                    query = query_rx.recv(), if !query_rx.is_closed() => {
                        if let Ok(query) = query {
                            self.handle_actor_query(query).await;
                        }
                        continue;
                    }
                    trigger = hotkey_rx.recv(), if !hotkey_rx.is_closed() => {
                        if let Ok(trigger) = trigger {
                            self.enqueue_hotkey_trigger(trigger, &mut pending);
                        }
                        continue;
                    }
                }
            }

            if let Some(rx) = self.host.core_events_rx.clone() {
                for _ in 0..32 {
                    match rx.try_recv() {
                        Ok(ev) => self.handle_core_event(ev).await,
                        Err(_) => break,
                    }
                }
            }
            self.drain_finished_poll();
            self.drain_finished_service_poll().await;
            for _ in 0..16 {
                match uwp_done_rx.try_recv() {
                    Ok(done) => self.complete_uwp_loopback_from(done),
                    Err(_) => break,
                }
            }
            for _ in 0..32 {
                match delay_progress_rx.try_recv() {
                    Ok(update) => self.apply_delay_batch_update(update),
                    Err(_) => break,
                }
            }
            let mut bg_batch = Vec::new();
            for _ in 0..32 {
                match bg_done_rx.try_recv() {
                    Ok(done) => bg_batch.push(done),
                    Err(_) => break,
                }
            }
            if !bg_batch.is_empty() {
                for done in bg_batch {
                    self.handle_bg_task_done(done).await;
                }
                continue;
            }
            self.promote_bg_pending().await;
            self.sync_service_polling();
            let mut open_changed = false;
            for _ in 0..32 {
                match open_done_rx.try_recv() {
                    Ok(open) => {
                        open_changed |= self.apply_open_finished(open);
                    }
                    Err(_) => break,
                }
            }
            if open_changed {
                self.publish();
            }
            let mut notice_changed = false;
            for _ in 0..64 {
                match self.stream_notices_rx.try_recv() {
                    Ok(notice) => {
                        notice_changed |= self.apply_stream_notice(notice);
                    }
                    Err(_) => break,
                }
            }
            if notice_changed {
                self.publish();
            }
            drain_bounded(&cmd_rx, &mut pending, max_backlog);
            prioritize_force_shutdown(&mut pending);

            // Assign and persist op_seq for all queued envelopes before coalescing/executing so
            // follower replies also carry a concrete, monotonic sequence number.
            let unassigned_count = pending.iter().filter(|e| e.op_seq.is_none()).count();
            if unassigned_count > 0 {
                let first_seq = self.storage.next_op_seq;
                self.storage.next_op_seq = self
                    .storage
                    .next_op_seq
                    .saturating_add(unassigned_count as u64);
                let persist_res = self
                    .storage
                    .ui_state
                    .write_fields(&[
                        ("last_exit_clean", json!(false)),
                        ("next_op_seq", json!(self.storage.next_op_seq)),
                    ])
                    .await;
                if let Err(err) = persist_res {
                    let mut kept = VecDeque::new();
                    for env in pending.drain(..) {
                        if env.op_seq.is_none() {
                            send_envelope_completion(env, 0, Err(err.clone()));
                        } else {
                            kept.push_back(env);
                        }
                    }
                    pending = kept;
                    continue;
                }
                for (seq, env) in
                    (first_seq..).zip(pending.iter_mut().filter(|e| e.op_seq.is_none()))
                {
                    env.op_seq = Some(seq);
                }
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

            prioritize_force_shutdown(&mut pending);
            let Some(mut env) = pending.pop_front() else {
                continue;
            };
            let op_seq = env.op_seq.unwrap_or(0);

            if matches!(
                env.command,
                AppCommand::Shutdown | AppCommand::ForceShutdown
            ) {
                let is_force = matches!(env.command, AppCommand::ForceShutdown);
                self.snapshot.phase = ActorPhase::ShuttingDown;
                self.snapshot.busy.active = None;
                self.snapshot.busy.queued = 0;
                self.polling.next_poll_at = None;
                self.polling.next_auto_refresh_at = None;
                self.host.next_service_poll_at = None;
                self.cancel_active_poll();
                self.cancel_active_service_poll();
                self.cancel_active_auto_refresh();
                self.cancel_background_tasks_where(|_| true, AppError::shutting_down());
                self.snapshot.visibility.connection_polling = false;
                self.publish();

                let report = self.run_shutdown_cleanup(is_force).await;

                if report.clean_exit || is_force {
                    cmd_rx.close();
                    let mut rejected: Vec<Envelope> = pending.drain(..).collect();
                    while let Ok(extra) = cmd_rx.try_recv() {
                        rejected.push(extra);
                    }

                    self.push_notification(
                        if report.clean_exit {
                            NotificationLevel::Success
                        } else {
                            NotificationLevel::Warning
                        },
                        if report.clean_exit {
                            "应用退出清理完成"
                        } else {
                            "应用退出清理未完全成功，按强制退出处理"
                        },
                        None,
                        Some(env.operation_id.clone()),
                        Some(op_seq),
                        None,
                    );
                    self.snapshot.phase = ActorPhase::Stopped;
                    let dropped = self.snapshot.busy.dropped_events;
                    self.snapshot.busy = BusySnapshot {
                        dropped_events: dropped,
                        ..BusySnapshot::default()
                    };
                    self.publish();

                    for item in rejected {
                        let seq = item.op_seq.unwrap_or(0);
                        send_envelope_completion(item, seq, Err(AppError::shutting_down()));
                    }

                    self.shutdown_hotkeys_runtime().await;
                    send_envelope_completion(env, op_seq, Ok(CommandOutcome::Shutdown(report)));
                    return;
                }

                let first_error = report
                    .errors
                    .first()
                    .map(|e| e.message.clone())
                    .unwrap_or_else(|| "cleanup incomplete".to_string());
                self.push_notification(
                    NotificationLevel::Warning,
                    format!("应用退出清理未完成（可修复后重试或强制退出）：{first_error}"),
                    report.errors.first().map(|e| e.kind),
                    Some(env.operation_id.clone()),
                    Some(op_seq),
                    None,
                );
                self.snapshot.phase = ActorPhase::Ready;
                self.snapshot.busy.active = None;
                self.snapshot.busy.queued = pending.len().min(u32::MAX as usize) as u32;
                if let Some((enabled, log_level)) = self.host.shutdown_saved_streams.take() {
                    self.streams_rt.restore_enabled_config(enabled, log_level);
                }
                self.rearm_auto_refresh_timer();
                self.reconcile_streams_and_polling().await;
                self.sync_service_polling();
                self.publish();
                send_envelope_completion(env, op_seq, Ok(CommandOutcome::Shutdown(report)));
                continue;
            }

            if self.is_background_command(&env.command) {
                self.start_background_command(env).await;
                self.drain_ready_bg_tasks(&bg_done_rx).await;
                continue;
            }

            self.snapshot.busy.active = Some(BusyOperation {
                operation_id: env.operation_id.clone(),
                op_seq,
                kind: env.command.kind(),
                profile_id: env.command.profile_id(),
                group: env.command.group_name(),
            });
            self.snapshot.busy.queued = pending.len().min(u32::MAX as usize) as u32;
            self.publish();

            let result = self
                .execute_command(&env.command, op_seq, env.selection_seq)
                .await;

            self.clear_busy_for(&env.command, env.selection_seq);
            self.snapshot.busy.active = None;
            self.snapshot.busy.queued = pending.len().min(u32::MAX as usize) as u32;
            self.emit_completion_notification(&env.command, &result, &env.operation_id, op_seq);
            if let Some(settings_tx) = env.settings_reply.take() {
                let settings_res = match &result {
                    Ok(_) => self
                        .storage
                        .last_command_settings
                        .take()
                        .map(Ok)
                        .unwrap_or_else(|| {
                            Err(AppError::new(
                                AppErrorKind::ActorClosed,
                                "settings snapshot was not produced",
                            ))
                        }),
                    Err(err) => Err(err.clone()),
                };
                let _ = settings_tx.send(settings_res);
            }
            self.publish();

            send_envelope_completion(env, op_seq, result);
        }

        self.cancel_background_tasks_where(|_| true, AppError::shutting_down());
        self.cancel_active_service_poll();
        let report = self.run_shutdown_cleanup(true).await;
        self.shutdown_hotkeys_runtime().await;
        if !report.clean_exit {
            for err in &report.errors {
                tracing::warn!(error = %err, kind = ?err.kind, "shutdown cleanup on loop exit reported error");
            }
        }
        self.snapshot.phase = ActorPhase::Stopped;
        self.publish();
    }

    pub(crate) async fn preferred_group_order(&mut self) -> Vec<String> {
        let Some(active_id) = self.snapshot.profiles.active_profile_id.clone() else {
            self.selection.preferred_group_order_cache = None;
            return Vec::new();
        };
        let rev = self
            .snapshot
            .profiles
            .profiles
            .iter()
            .find(|p| p.id == active_id)
            .and_then(|p| p.active_revision.clone());
        let global_merge_path = Some(self.storage.paths.global_merge_yaml());
        let merge_path = self.storage.paths.merge_yaml(&active_id).ok();
        let stamp_paths = [global_merge_path.clone(), merge_path.clone()];
        let merge_stamps = tokio::task::spawn_blocking(move || {
            stamp_paths.each_ref().map(|entry| {
                entry.as_ref().and_then(|p| {
                    std::fs::metadata(p)
                        .ok()
                        .filter(|m| m.is_file())
                        .map(|m| (m.len(), m.modified().ok()))
                })
            })
        })
        .await
        .unwrap_or([None, None]);
        let core_snap = self.storage.settings.core_settings_snapshot();
        if let Some(cached) = self.selection.preferred_group_order_cache.as_ref()
            && cached.active_id == active_id
            && cached.rev == rev
            && cached.settings == core_snap
            && cached.merge_stamps == merge_stamps
        {
            return cached.names.clone();
        }

        let store = self.storage.profile_store.clone();
        let paths_for_task = self.storage.paths.clone();
        let active_for_task = active_id.clone();
        let rev_for_task = rev.clone();
        let snap_for_task = core_snap.clone();
        let names = tokio::task::spawn_blocking(move || {
            compute_preferred_groups(
                &store,
                &paths_for_task,
                &active_for_task,
                rev_for_task.as_deref(),
                &snap_for_task,
            )
        })
        .await
        .unwrap_or_default();

        self.selection.preferred_group_order_cache = Some(PreferredGroupOrderCache {
            active_id,
            rev,
            settings: core_snap,
            merge_stamps,
            names: names.clone(),
        });
        names
    }

    pub(crate) fn current_running_gen_str(&self) -> Option<String> {
        self.host.core.as_ref().and_then(|c| {
            let st = c.status();
            if matches!(st.state, CoreState::Running { .. }) {
                status_core_generation(&st)
            } else {
                None
            }
        })
    }

    pub(crate) fn apply_poll_result(
        &mut self,
        active: ActivePoll,
        outcome: Option<(Option<String>, Result<ConnectionsSnapshot, AppError>)>,
    ) {
        let current_gen = self.current_running_gen_str();
        let gen_ok = Some(active.generation.as_str()) == current_gen.as_deref();
        if !self.should_poll_connections() || !gen_ok {
            return;
        }
        let Some((gen_after, result)) = outcome else {
            return;
        };
        if gen_after.as_deref() != Some(active.generation.as_str()) {
            return;
        }
        if let Ok(snap) = result
            && snap.core_generation.as_deref() == Some(active.generation.as_str())
        {
            self.snapshot.connections = Arc::new(snap);
            self.snapshot.visibility.polls_completed =
                self.snapshot.visibility.polls_completed.saturating_add(1);
            self.publish();
        }
    }

    pub(crate) async fn refresh_auto_launch_status_now(
        &mut self,
    ) -> Result<AutoLaunchSnapshot, AppError> {
        let desired = self.storage.settings.auto_launch;
        let secret = self.storage.settings.controller_secret.clone();
        let mut mgr = self.auto_launch_mgr()?;
        let status = tokio::task::spawn_blocking(move || mgr.status())
            .await
            .map_err(|err| {
                AppError::new(
                    AppErrorKind::AutoLaunchFailed,
                    format!("auto-launch status task failed: {err}"),
                )
            })?
            .map_err(|e| AppError::from_anyhow(AppErrorKind::AutoLaunchFailed, &e, &[&secret]))?;
        let snap = Self::auto_launch_snapshot_from(&status, desired);
        self.snapshot.auto_launch = snap.clone();
        self.publish();
        Ok(snap)
    }

    pub(crate) async fn restore_prior_auto_launch_entry(
        &mut self,
        prior: &Option<RunValueEntry>,
    ) -> Result<(), String> {
        let backend = self.platform.auto_launch_backend.clone();
        let prior_for_task = prior.clone();
        tokio::task::spawn_blocking(move || {
            let mut backend = backend
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let write_res = match &prior_for_task {
                None => backend.delete_entry(DEFAULT_AUTOLAUNCH_VALUE_NAME),
                Some(entry) => {
                    backend.restore_run_value(DEFAULT_AUTOLAUNCH_VALUE_NAME, entry)
                }
            };
            write_res.map_err(|e| format!("registry restore failed: {e:#}"))?;
            let actual = backend
                .read_entry(DEFAULT_AUTOLAUNCH_VALUE_NAME)
                .map_err(|e| format!("registry readback failed: {e:#}"))?;
            if actual != prior_for_task {
                return Err(format!(
                    "registry rollback readback mismatch: expected {prior_for_task:?}, got {actual:?}"
                ));
            }
            Ok(())
        })
        .await
        .map_err(|err| format!("registry restore task failed: {err}"))?
    }

    pub(crate) async fn refresh_deep_link_registration_snapshot(&mut self) {
        if let Ok(mut reg) = self.deep_link_registrar()
            && let Ok(Ok(status)) = tokio::task::spawn_blocking(move || reg.status()).await
        {
            self.snapshot.deep_link.registered = status.registered;
            self.snapshot.deep_link.matches_current_exe = status.matches_current_exe;
        }
    }

    pub(crate) fn cancel_matching_stream_tasks<F, G>(
        &mut self,
        mut match_open: F,
        mut match_queued: G,
        err: AppError,
    ) -> bool
    where
        F: FnMut(StreamKind, &str) -> bool,
        G: FnMut(&AppCommand) -> bool,
    {
        let mut cancelled = Vec::new();
        for slot in &mut self.polling.bg_slots {
            if let Some(task) = slot.as_ref()
                && let Some((kind, open_gen)) = &task.stream_info
                && match_open(*kind, open_gen)
                && let Some(task) = slot.take()
            {
                cancelled.push(task);
            }
        }
        let mut changed = !cancelled.is_empty();
        for task in cancelled {
            task.cancel.cancel();
            task.join.abort();
            self.clear_busy_for(&task.env.command, task.env.selection_seq);
            let op_seq = task.env.op_seq.unwrap_or(0);
            send_envelope_completion(task.env, op_seq, Err(err.clone()));
        }
        let mut kept = VecDeque::new();
        for env in std::mem::take(&mut self.polling.bg_pending) {
            if match_queued(&env.command) {
                let op_seq = env.op_seq.unwrap_or(0);
                send_envelope_completion(env, op_seq, Err(err.clone()));
                changed = true;
            } else {
                kept.push_back(env);
            }
        }
        self.polling.bg_pending = kept;
        if changed {
            self.publish();
        }
        changed
    }
}
