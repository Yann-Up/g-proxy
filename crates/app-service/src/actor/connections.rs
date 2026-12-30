use super::*;

pub struct ActivePoll {
    pub id: u64,
    pub generation: String,
    pub cancel: CancellationToken,
    pub join: JoinHandle<()>,
    pub result_rx: oneshot::Receiver<(Option<String>, Result<ConnectionsSnapshot, AppError>)>,
}

pub struct PollFinished {
    pub id: u64,
    pub outcome: Option<(Option<String>, Result<ConnectionsSnapshot, AppError>)>,
}

pub async fn next_poll_output(slot: &mut Option<ActivePoll>) -> PollFinished {
    let Some(poll) = slot.as_mut() else {
        return PollFinished {
            id: 0,
            outcome: None,
        };
    };
    let id = poll.id;
    let outcome = (&mut poll.result_rx).await.ok();
    PollFinished { id, outcome }
}

pub fn build_connections_snapshot(
    response: core_api::ConnectionsResponse,
    core_generation: Option<String>,
    op_seq: u64,
    limit: usize,
) -> ConnectionsSnapshot {
    let total_count = response.connections.len();
    let truncated = total_count > limit;
    let entries: Vec<ConnectionEntry> = response
        .connections
        .iter()
        .take(limit)
        .map(ConnectionEntry::from_info)
        .collect();
    ConnectionsSnapshot {
        core_generation,
        op_seq,
        download_total: response.download_total,
        upload_total: response.upload_total,
        connections: entries,
        total_count,
        truncated,
        last_error: None,
    }
}

pub fn coalesce_pending(pending: &mut VecDeque<Envelope>) -> Vec<CoalescedCompletion> {
    let items: Vec<Envelope> = pending.drain(..).collect();
    let mut out: VecDeque<Envelope> = VecDeque::with_capacity(items.len());
    let mut superseded: Vec<CoalescedCompletion> = Vec::new();

    let mut iter = items.into_iter().peekable();
    while let Some(first) = iter.next() {
        if first.command.coalesce_key().is_none() {
            out.push_back(first);
            continue;
        }
        let mut run: Vec<Envelope> = vec![first];
        while matches!(iter.peek(), Some(next) if next.command.coalesce_key().is_some()) {
            if let Some(next) = iter.next() {
                run.push(next);
            }
        }
        let len = run.len();
        let mut winner_by_key: HashMap<String, usize> = HashMap::new();
        for (offset, env) in run.iter().enumerate() {
            if let Some(key) = env.command.coalesce_key() {
                let replace = match winner_by_key.get(&key) {
                    None => true,
                    Some(&prev) => {
                        if matches!(env.command, AppCommand::SelectNode { .. }) {
                            env.selection_seq.unwrap_or(0) >= run[prev].selection_seq.unwrap_or(0)
                        } else {
                            true
                        }
                    }
                };
                if replace {
                    winner_by_key.insert(key, offset);
                }
            }
        }
        let winner_offsets: Vec<usize> = (0..len)
            .map(|offset| {
                let key = run[offset].command.coalesce_key().unwrap_or_default();
                winner_by_key.get(&key).copied().unwrap_or(offset)
            })
            .collect();

        let winner_op_ids: Vec<String> = winner_offsets
            .iter()
            .map(|winner_offset| run[*winner_offset].operation_id.clone())
            .collect();
        let mut slots: Vec<Option<Envelope>> = run.into_iter().map(Some).collect();
        let mut forwarded_followers: HashMap<usize, Vec<FollowerReply>> = HashMap::new();

        for offset in 0..len {
            let winner_offset = winner_offsets[offset];
            if winner_offset != offset {
                let Some(env) = slots[offset].take() else {
                    continue;
                };
                let Envelope {
                    operation_id,
                    reply,
                    op_seq,
                    follow_winner,
                    followers,
                    ..
                } = env;
                let seq = op_seq.unwrap_or(0);
                let target = forwarded_followers.entry(winner_offset).or_default();
                target.extend(followers);
                if follow_winner {
                    target.push(FollowerReply {
                        operation_id,
                        op_seq: seq,
                        reply,
                    });
                } else {
                    superseded.push(CoalescedCompletion {
                        operation_id,
                        op_seq: seq,
                        superseded_by_operation_id: winner_op_ids[offset].clone(),
                        reply,
                    });
                }
            }
        }

        for (offset, slot) in slots.iter_mut().enumerate().take(len) {
            if let Some(mut env) = slot.take() {
                if let Some(mut extra) = forwarded_followers.remove(&offset) {
                    env.followers.append(&mut extra);
                }
                out.push_back(env);
            }
        }
    }
    *pending = out;
    superseded
}

pub fn build_proxies_snapshot(
    response: ProxiesResponse,
    core_generation: String,
    preferred_groups: &[String],
    group_selection_seq: &HashMap<String, u64>,
    tested_nodes: &BTreeSet<String>,
    timeout_ms: u32,
) -> ProxiesSnapshot {
    let mut group_names: BTreeSet<String> = BTreeSet::new();
    for (name, info) in &response.proxies {
        if is_group_entry(name, info, preferred_groups) {
            group_names.insert(name.clone());
        }
    }

    let mut ordered_names = Vec::with_capacity(group_names.len());
    let mut seen = BTreeSet::new();
    for preferred in preferred_groups {
        if group_names.contains(preferred) && seen.insert(preferred.clone()) {
            ordered_names.push(preferred.clone());
        }
    }
    for name in &group_names {
        if seen.insert(name.clone()) {
            ordered_names.push(name.clone());
        }
    }

    let mut delays = BTreeMap::new();
    for (name, info) in &response.proxies {
        if !group_names.contains(name) {
            let tested = info.history.last().is_some() || tested_nodes.contains(name);
            delays.insert(
                name.clone(),
                if tested {
                    info.effective_delay_ms(timeout_ms)
                } else {
                    None
                },
            );
        }
    }

    let mut groups = Vec::with_capacity(ordered_names.len());
    for name in ordered_names {
        let Some(info) = response.proxies.get(&name) else {
            continue;
        };
        let mut nodes = Vec::with_capacity(info.all.len());
        for node_name in &info.all {
            let node = make_node_snapshot(node_name, &response.proxies, timeout_ms, tested_nodes);
            delays.insert(node_name.clone(), node.delay_ms);
            nodes.push(node);
        }
        groups.push(ProxyGroupSnapshot {
            name: name.clone(),
            group_type: info.proxy_type.clone(),
            selected: info.now.clone(),
            selection_seq: group_selection_seq.get(&name).copied().unwrap_or(0),
            nodes,
        });
    }

    ProxiesSnapshot {
        core_generation: Some(core_generation),
        groups,
        delays,
        delay_meta: BTreeMap::new(),
    }
}

impl ActorState {
    pub(crate) async fn run_sysproxy_with_settings<T, F>(&mut self, op: F) -> Result<T, AppError>
    where
        F: FnOnce(&SysproxyManager, &mut DynProxyBackend, &SettingsStore) -> T + Send + 'static,
        T: Send + 'static,
    {
        let store = self.storage.settings_store.clone();
        self.run_sysproxy_plain(move |mgr, backend| op(mgr, backend, &store))
            .await
    }

    pub(crate) async fn import_local_links_inner(
        &mut self,
        name: &str,
        text: &str,
        activate: bool,
        op_seq: u64,
    ) -> Result<SubscriptionResult, AppError> {
        let service = self.profile_service()?;
        let secret = self.storage.settings.controller_secret.clone();
        let name_owned = name.to_string();
        let text_owned = text.to_string();
        let fetch = tokio::task::spawn_blocking(move || {
            service.import_local_links(&name_owned, &text_owned)
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::ProfileParse,
                format!("local import task failed: {err}"),
            )
        })?
        .map_err(|e| AppError::from_subscription(&e, &[&secret]))?;
        if activate {
            self.apply_profile_revision_inner(&fetch.profile_id, &fetch.source_revision, op_seq)
                .await?;
        }
        let pid = fetch.profile_id.clone();
        self.build_subscription_result(&pid, Some(fetch), activate)
            .await
    }

    pub(crate) async fn import_local_yaml_file_inner(
        &mut self,
        path: &Path,
        name: Option<&str>,
        activate: bool,
        op_seq: u64,
    ) -> Result<SubscriptionResult, AppError> {
        if activate && self.host.host_ownership_unconfirmed {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "service ownership is unconfirmed; cannot activate an imported local YAML profile",
            ));
        }
        let service = self.profile_service()?;
        let secret = self.storage.settings.controller_secret.clone();
        let path_owned = path.to_path_buf();
        let path_secret = path.to_string_lossy().into_owned();
        let name_owned = name.map(str::to_string);
        let fetch = run_blocking_io(move || {
            service
                .import_local_yaml_file(&path_owned, name_owned.as_deref())
                .map_err(|e| AppError::from_subscription(&e, &[&secret, &path_secret]))
        })
        .await?;
        if activate {
            let applied = self
                .apply_profile_revision_inner(&fetch.profile_id, &fetch.source_revision, op_seq)
                .await;
            if let Err(err) = applied {
                self.refresh_profiles_snapshot().await.ok();
                self.publish();
                return Err(err);
            }
        }
        let pid = fetch.profile_id.clone();
        self.build_subscription_result(&pid, Some(fetch), activate)
            .await
    }

    pub(crate) async fn activate_subscription_inner(
        &mut self,
        profile_id: &str,
        op_seq: u64,
    ) -> Result<SubscriptionResult, AppError> {
        let paths = self.storage.paths.clone();
        let store = self.storage.profile_store.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let pid_for_resolve = profile_id.to_string();
        let (_, rev) = tokio::task::spawn_blocking(move || {
            let preferred_rev = latest_revision_on_disk(&paths, &pid_for_resolve);
            resolve_profile_revision_sync(&store, &paths, &secret, &pid_for_resolve, preferred_rev)
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::StorageFailed,
                format!("profile revision task failed: {err}"),
            )
        })??;
        self.snapshot
            .busy
            .refreshing_profiles
            .insert(profile_id.to_string());
        self.publish();
        let res = self
            .apply_profile_revision_inner(profile_id, &rev, op_seq)
            .await;
        self.snapshot.busy.refreshing_profiles.remove(profile_id);
        match res {
            Ok(()) => self.build_subscription_result(profile_id, None, true).await,
            Err(err) => {
                self.refresh_profiles_snapshot().await.ok();
                self.publish();
                Err(err)
            }
        }
    }

    pub(crate) fn sync_connection_polling(&mut self) {
        let should = self.should_poll_connections();
        self.snapshot.visibility.connection_polling = should;
        let current_gen = self.current_running_gen_str();
        if let Some(active) = self.polling.active_poll.as_ref()
            && (!should || Some(active.generation.as_str()) != current_gen.as_deref())
        {
            self.cancel_active_poll();
        }
        if should {
            if self.polling.active_poll.is_none() && self.polling.next_poll_at.is_none() {
                self.polling.next_poll_at = Some(TokioInstant::now());
            }
        } else {
            self.polling.next_poll_at = None;
        }
    }

    pub(crate) fn start_connection_poll(&mut self) {
        if self.polling.active_poll.is_some() || !self.should_poll_connections() {
            self.sync_connection_polling();
            return;
        }
        let Some(core) = self.host.core.clone() else {
            self.sync_connection_polling();
            return;
        };
        let Some(gen_before) = status_core_generation(&core.status()) else {
            self.sync_connection_polling();
            return;
        };

        self.polling.poll_session = self.polling.poll_session.saturating_add(1);
        let poll_id = self.polling.poll_session;
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let limit = self.options.max_connections_snapshot;
        let (tx, result_rx) = oneshot::channel();
        let gen_for_task = gen_before.clone();
        let join = tokio::spawn(async move {
            let fetch = core.connections();
            tokio::pin!(fetch);
            let response_res = tokio::select! {
                biased;
                _ = task_cancel.cancelled() => return,
                res = &mut fetch => res,
            };
            let gen_after = match &core.status().state {
                CoreState::Running { core_generation } => Some(core_generation.clone()),
                _ => status_core_generation(&core.status()),
            };
            let result = response_res
                .map(|resp| build_connections_snapshot(resp, Some(gen_for_task), 0, limit));
            let _ = tx.send((gen_after, result));
        });

        self.polling.active_poll = Some(ActivePoll {
            id: poll_id,
            generation: gen_before,
            cancel,
            join,
            result_rx,
        });
        self.polling.next_poll_at = None;
    }

    pub(crate) fn apply_stream_notice(&mut self, notice: StreamNotice) -> bool {
        let kind = notice.kind;
        if self.streams_rt.apply_notice(notice) {
            *self.snapshot.streams.get_mut(kind) = self.streams_rt.summary(kind);
            true
        } else {
            false
        }
    }

    pub(crate) fn apply_open_finished(&mut self, open: crate::streams::OpenFinished) -> bool {
        let kind = open.kind;
        if self
            .streams_rt
            .complete_open(open, &self.storage.settings.controller_secret)
        {
            *self.snapshot.streams.get_mut(kind) = self.streams_rt.summary(kind);
            true
        } else {
            false
        }
    }

    pub(crate) async fn handle_bg_task_done(&mut self, done: BgTaskDone) {
        let Some(slot_idx) = self
            .polling
            .bg_slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|t| t.id == done.task_id))
        else {
            return;
        };
        let Some(task) = self.polling.bg_slots[slot_idx].take() else {
            return;
        };
        let env = task.env;
        if matches!(env.command, AppCommand::FlushFakeIpCache) {
            self.snapshot.fake_ip_flush.in_flight = false;
        }
        self.provider_contexts.remove(&env.operation_id);
        let op_seq = env.op_seq.unwrap_or(0);
        if matches!(
            self.snapshot.phase,
            ActorPhase::ShuttingDown | ActorPhase::Stopped
        ) {
            self.clear_busy_for(&env.command, env.selection_seq);
            send_envelope_completion(env, op_seq, Err(AppError::shutting_down()));
            return;
        }

        let result: Result<CommandOutcome, AppError> = match done.outcome {
            BgOutcome::AddDownloaded {
                downloaded,
                url,
                name_hint,
                activate,
            } => match downloaded {
                Err(err) => Err(err),
                Ok(downloaded) => {
                    if self.host.host_switch.is_some()
                        || self.persisted_host_switch_present()
                        || (activate && self.host.host_ownership_unconfirmed)
                    {
                        Err(AppError::new(
                            AppErrorKind::HostSwitchInProgress,
                            "host switch is pending; refusing to persist or activate downloaded subscription",
                        ))
                    } else {
                        let persisted = self
                            .persist_download_off_actor(None, name_hint, url, downloaded, None)
                            .await;
                        match persisted {
                            Err(err) => Err(err),
                            Ok(None) => Err(AppError::new(
                                AppErrorKind::ProfileDownload,
                                "subscription profile changed while refresh was in progress; stale result discarded",
                            )),
                            Ok(Some(fetch)) => {
                                let pid = fetch.profile_id.clone();
                                if activate {
                                    self.snapshot.busy.refreshing_profiles.insert(pid.clone());
                                    self.publish();
                                    let applied = self
                                        .apply_profile_revision_inner(
                                            &pid,
                                            &fetch.source_revision,
                                            op_seq,
                                        )
                                        .await;
                                    self.snapshot.busy.refreshing_profiles.remove(&pid);
                                    match applied {
                                        Ok(()) => self
                                            .build_subscription_result(&pid, Some(fetch), true)
                                            .await
                                            .map(CommandOutcome::SubscriptionAdded),
                                        Err(err) => {
                                            self.refresh_profiles_snapshot().await.ok();
                                            Err(err)
                                        }
                                    }
                                } else {
                                    self.build_subscription_result(&pid, Some(fetch), false)
                                        .await
                                        .map(CommandOutcome::SubscriptionAdded)
                                }
                            }
                        }
                    }
                }
            },
            BgOutcome::RefreshDownloaded {
                profile_id,
                name_hint,
                url,
                downloaded,
                token,
            } => {
                self.snapshot.busy.refreshing_profiles.remove(&profile_id);
                match downloaded {
                    Err(err) => Err(err),
                    Ok(downloaded) => {
                        if self.host.host_switch.is_some()
                            || self.persisted_host_switch_present()
                            || self.host.host_ownership_unconfirmed
                        {
                            Err(AppError::new(
                                AppErrorKind::HostSwitchInProgress,
                                "host switch started while subscription download was in progress; refresh not persisted",
                            ))
                        } else {
                            match self
                                .persist_download_off_actor(
                                    Some(profile_id.clone()),
                                    name_hint,
                                    url,
                                    downloaded,
                                    Some(token),
                                )
                                .await
                            {
                                Err(err) => Err(err),
                                Ok(None) => {
                                    self.refresh_profiles_snapshot().await.ok();
                                    self.publish();
                                    Err(AppError::new(
                                        AppErrorKind::ProfileDownload,
                                        "subscription profile changed while refresh was in progress; stale result discarded",
                                    ))
                                }
                                Ok(Some(fetch)) => {
                                    let is_active = self
                                        .load_profiles_file()
                                        .await
                                        .map(|f| {
                                            f.active_profile_id.as_deref()
                                                == Some(profile_id.as_str())
                                        })
                                        .unwrap_or(false);
                                    let apply_res = if is_active {
                                        self.apply_profile_revision_inner(
                                            &profile_id,
                                            &fetch.source_revision,
                                            op_seq,
                                        )
                                        .await
                                    } else {
                                        Ok(())
                                    };
                                    match apply_res {
                                        Ok(()) => {
                                            self.polling.auto_refresh_backoff.remove(&profile_id);
                                            self.build_subscription_result(
                                                &profile_id,
                                                Some(fetch),
                                                is_active,
                                            )
                                            .await
                                            .map(CommandOutcome::SubscriptionRefreshed)
                                        }
                                        Err(err) => {
                                            self.refresh_profiles_snapshot().await.ok();
                                            Err(err)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            BgOutcome::NodeDelay {
                name,
                timeout_ms,
                test_url_display,
                gen_at_start,
                result,
            } => self
                .apply_node_delay_outcome(
                    &name,
                    timeout_ms,
                    &test_url_display,
                    gen_at_start,
                    result,
                )
                .map(CommandOutcome::NodeDelayTested),
            BgOutcome::GroupDelay {
                group,
                timeout_ms,
                test_url_display,
                gen_at_start,
                result,
            } => self
                .apply_group_delay_outcome(
                    &group,
                    timeout_ms,
                    &test_url_display,
                    gen_at_start,
                    result,
                )
                .map(CommandOutcome::GroupDelayTested),
            BgOutcome::NodesDelay(payload) => self
                .apply_nodes_delay_outcome(payload)
                .map(CommandOutcome::NodesDelayTested),
            BgOutcome::StreamOpen { request, result } => {
                let kind = request.kind;
                let (res, _changed) = self.streams_rt.complete_manual_open(
                    &request,
                    result,
                    &self.storage.settings.controller_secret,
                );
                *self.snapshot.streams.get_mut(kind) = self.streams_rt.summary(kind);
                res.map(|summary| CommandOutcome::StreamStateChanged { kind, summary })
            }
            BgOutcome::Providers {
                gen_at_start,
                host_at_start,
                payload,
            } => self.complete_provider_bg(
                &env.command,
                gen_at_start,
                host_at_start,
                payload,
                op_seq,
            ),
            BgOutcome::FakeIpFlushed {
                gen_at_start,
                host_at_start,
                result,
            } => self.complete_fake_ip_flush_background(gen_at_start, host_at_start, result),
        };

        self.clear_busy_for(&env.command, env.selection_seq);
        self.emit_completion_notification(&env.command, &result, &env.operation_id, op_seq);
        self.publish();
        send_envelope_completion(env, op_seq, result);
        self.promote_bg_pending().await;
    }

    pub(crate) fn cancel_background_tasks_where<F>(&mut self, mut pred: F, err: AppError)
    where
        F: FnMut(&Envelope) -> bool,
    {
        let mut cancelled = Vec::new();
        for slot in &mut self.polling.bg_slots {
            if let Some(task) = slot.as_ref()
                && pred(&task.env)
                && let Some(task) = slot.take()
            {
                cancelled.push(task);
            }
        }
        let mut kept_pending = VecDeque::new();
        for env in std::mem::take(&mut self.polling.bg_pending) {
            if pred(&env) {
                self.provider_contexts.remove(&env.operation_id);
                let op_seq = env.op_seq.unwrap_or(0);
                send_envelope_completion(env, op_seq, Err(err.clone()));
            } else {
                kept_pending.push_back(env);
            }
        }
        self.polling.bg_pending = kept_pending;

        for task in cancelled {
            if matches!(task.env.command, AppCommand::FlushFakeIpCache) {
                self.snapshot.fake_ip_flush.in_flight = false;
            }
            task.cancel.cancel();
            task.join.abort();
            self.provider_contexts.remove(&task.env.operation_id);
            self.clear_busy_for(&task.env.command, task.env.selection_seq);
            let op_seq = task.env.op_seq.unwrap_or(0);
            send_envelope_completion(task.env, op_seq, Err(err.clone()));
        }
        self.publish();
    }
}
