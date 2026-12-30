use super::*;

pub struct Envelope {
    pub command: AppCommand,
    pub operation_id: String,
    pub selection_seq: Option<u64>,
    pub reply: oneshot::Sender<CommandCompletion>,
    pub op_seq: Option<u64>,
    pub follow_winner: bool,
    pub followers: Vec<FollowerReply>,
    pub settings_reply: Option<oneshot::Sender<Result<SettingsSnapshot, AppError>>>,
}

pub struct FollowerReply {
    pub operation_id: String,
    pub op_seq: u64,
    pub reply: oneshot::Sender<CommandCompletion>,
}

pub fn resolve_candidate_sources(
    store: &ProfileStore,
    paths: &AppPaths,
    secret: &str,
    target: &CandidateTarget,
) -> Result<CandidateSources, AppError> {
    let resolved_profile: Option<(String, String)> = match target {
        CandidateTarget::BootstrapDirect | CandidateTarget::LocalEmergencyBootstrap => None,
        CandidateTarget::ActiveProfileOrBootstrap => {
            let active_id = store
                .load_profiles()
                .map_err(|e| AppError::from_store(&e, secret))?
                .active_profile_id;
            match active_id {
                Some(pid) => Some(resolve_profile_revision_sync(
                    store, paths, secret, &pid, None,
                )?),
                None => None,
            }
        }
        CandidateTarget::SpecificProfile {
            profile_id,
            source_revision,
        } => Some(resolve_profile_revision_sync(
            store,
            paths,
            secret,
            profile_id,
            source_revision.clone(),
        )?),
    };

    if matches!(
        target,
        CandidateTarget::BootstrapDirect | CandidateTarget::LocalEmergencyBootstrap
    ) {
        return Ok((None, None, None, None, None));
    }

    let global_merge = super::merge::read_merge_text_mapped(
        paths,
        &core_manager::merge::MergeTarget::Global,
        secret,
    )?;
    match resolved_profile {
        Some((pid, rev)) => {
            let yaml = store
                .read_source_revision(&pid, &rev)
                .map_err(|e| AppError::from_store(&e, secret))?;
            let merge = super::merge::read_merge_text_mapped(
                paths,
                &core_manager::merge::MergeTarget::Profile {
                    profile_id: pid.clone(),
                },
                secret,
            )?;
            Ok((Some(yaml), global_merge, merge, Some(pid), Some(rev)))
        }
        None => Ok((None, global_merge, None, None, None)),
    }
}

pub fn bg_slot_index(command: &AppCommand) -> usize {
    if is_provider_command(command) {
        return PROVIDER_BG_SLOT;
    }
    match command {
        AppCommand::TestNodeDelay { .. }
        | AppCommand::TestGroupDelay { .. }
        | AppCommand::TestNodesDelay { .. } => DELAY_BG_SLOT,
        AppCommand::StartStream { .. } => 2,
        _ => 0,
    }
}

pub struct ActiveBackgroundCommand {
    pub id: u64,
    pub env: Envelope,
    pub cancel: CancellationToken,
    pub join: JoinHandle<()>,
    pub stream_info: Option<(StreamKind, String)>,
    pub core_generation: Option<String>,
}

pub enum PreparedBg {
    Ready {
        join: JoinHandle<()>,
        core_generation: Option<String>,
    },
    Done(Result<CommandOutcome, AppError>),
}

pub enum ProviderBgPayload {
    Fetch {
        proxy: Result<core_api::ProxyProvidersResponse, AppError>,
        rule: Result<core_api::RuleProvidersResponse, AppError>,
    },
    Action {
        report: ProviderActionReport,
        pre_proxy: Option<core_api::ProxyProvidersResponse>,
        pre_rule: Option<core_api::RuleProvidersResponse>,
        post_proxy: Option<Result<core_api::ProxyProvidersResponse, AppError>>,
        post_rule: Option<Result<core_api::RuleProvidersResponse, AppError>>,
        preflight_error: Option<AppError>,
    },
}

pub struct BgTaskDone {
    pub task_id: u64,
    pub outcome: BgOutcome,
}

pub enum BgOutcome {
    AddDownloaded {
        downloaded: Result<DownloadedSubscription, AppError>,
        url: String,
        name_hint: String,
        activate: bool,
    },
    RefreshDownloaded {
        profile_id: String,
        name_hint: String,
        url: String,
        downloaded: Result<DownloadedSubscription, AppError>,
        token: ProfileRefreshToken,
    },
    NodeDelay {
        name: String,
        timeout_ms: u32,
        test_url_display: String,
        gen_at_start: Option<String>,
        result: Result<core_manager::supervisor::DelayOutcome, SupervisorError>,
    },
    GroupDelay {
        group: String,
        timeout_ms: u32,
        test_url_display: String,
        gen_at_start: Option<String>,
        result: Result<BTreeMap<String, u32>, SupervisorError>,
    },
    NodesDelay(NodesDelayFinalPayload),
    StreamOpen {
        request: Arc<crate::streams::ManualOpenRequest>,
        result: Result<crate::streams::StreamSource, core_api::ApiError>,
    },
    Providers {
        gen_at_start: String,
        host_at_start: HostKind,
        payload: ProviderBgPayload,
    },
    FakeIpFlushed {
        gen_at_start: String,
        host_at_start: HostKind,
        result: Result<(), AppError>,
    },
}

pub fn prioritize_force_shutdown(pending: &mut VecDeque<Envelope>) {
    if let Some(pos) = pending
        .iter()
        .position(|env| matches!(env.command, AppCommand::ForceShutdown))
        && let Some(env) = pending.remove(pos)
    {
        pending.push_front(env);
    }
}

pub async fn sleep_until_opt(deadline: Option<TokioInstant>) {
    match deadline {
        Some(t) => sleep_until(t).await,
        None => pending::<()>().await,
    }
}

pub async fn run_with_core_events<F, T>(
    events_rx: Option<async_channel::Receiver<CoreRuntimeEvent>>,
    fut: F,
) -> (T, Vec<CoreRuntimeEvent>)
where
    F: Future<Output = T>,
{
    let Some(rx) = events_rx else {
        return (fut.await, Vec::new());
    };
    let mut buffered: VecDeque<CoreRuntimeEvent> = VecDeque::new();
    tokio::pin!(fut);
    loop {
        tokio::select! {
            out = &mut fut => return (out, buffered.into_iter().collect()),
            ev = rx.recv() => {
                match ev {
                    Ok(event) => {
                        if buffered.len() >= MAX_BUFFERED_CORE_EVENTS {
                            buffered.pop_front();
                        }
                        buffered.push_back(event);
                    }
                    Err(_) => return (fut.await, buffered.into_iter().collect()),
                }
            }
        }
    }
}

pub async fn next_core_event(
    rx: &Option<async_channel::Receiver<CoreRuntimeEvent>>,
) -> Option<CoreRuntimeEvent> {
    match rx {
        Some(receiver) => receiver.recv().await.ok(),
        None => {
            pending::<()>().await;
            None
        }
    }
}

pub struct CoalescedCompletion {
    pub operation_id: String,
    pub op_seq: u64,
    pub superseded_by_operation_id: String,
    pub reply: oneshot::Sender<CommandCompletion>,
}

pub fn drain_bounded(
    cmd_rx: &async_channel::Receiver<Envelope>,
    pending: &mut VecDeque<Envelope>,
    max_backlog: usize,
) {
    while pending.len() < max_backlog {
        match cmd_rx.try_recv() {
            Ok(env) => pending.push_back(env),
            Err(_) => break,
        }
    }
}

pub fn send_followers(followers: Vec<FollowerReply>, result: &Result<CommandOutcome, AppError>) {
    for follower in followers {
        let _ = follower.reply.send(CommandCompletion {
            operation_id: follower.operation_id,
            op_seq: follower.op_seq,
            result: result.clone(),
        });
    }
}

pub fn send_envelope_completion(
    mut env: Envelope,
    op_seq: u64,
    result: Result<CommandOutcome, AppError>,
) {
    if let Some(settings_tx) = env.settings_reply.take() {
        let settings_res = match &result {
            Ok(_) => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "settings snapshot unavailable",
            )),
            Err(err) => Err(err.clone()),
        };
        let _ = settings_tx.send(settings_res);
    }
    send_followers(env.followers, &result);
    let _ = env.reply.send(CommandCompletion {
        operation_id: env.operation_id,
        op_seq,
        result,
    });
}

#[cfg(test)]
pub type CoalesceQueueTestResult = (
    Vec<(String, Option<u64>)>,
    Vec<oneshot::Receiver<CommandCompletion>>,
);

impl ActorState {
    pub(crate) async fn finalize_startup(&mut self) -> Result<(), AppError> {
        if let Err(err) = self.reconcile_startup_hosts().await {
            self.record_recoverable_error(&err, self.host.host_switch.as_ref().map(|r| r.to_host));
            self.push_notification(
                NotificationLevel::Warning,
                format!("宿主启动对账未完成：{}", err.message),
                Some(err.kind),
                None,
                None,
                None,
            );
        }
        if self.host.host_switch.is_none()
            && !self.host.host_ownership_unconfirmed
            && self.host.active_host == HostKind::Local
            && let Err(err) = self.ensure_core_backend().await
        {
            self.snapshot.core.last_error = Some(err.message.clone());
            self.host.core_init_error = Some(err);
        }
        self.refresh_profiles_snapshot().await?;
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        self.refresh_host_snapshots();
        if self.snapshot.core.is_running()
            && let Err(err) = self.refresh_proxies_from_core().await
        {
            tracing::warn!(error = %err, "proxy snapshot refresh failed");
        }
        self.reconcile_startup_hotkeys().await;
        self.snapshot.phase = ActorPhase::Ready;
        self.publish();
        Ok(())
    }

    pub(crate) fn emit_completion_notification(
        &mut self,
        command: &AppCommand,
        result: &Result<CommandOutcome, AppError>,
        operation_id: &str,
        op_seq: u64,
    ) {
        match result {
            Err(err) => {
                if err.kind == AppErrorKind::ShuttingDown {
                    return;
                }
                self.push_notification(
                    NotificationLevel::Error,
                    err.message.clone(),
                    Some(err.kind),
                    Some(operation_id.to_string()),
                    Some(op_seq),
                    command.profile_id(),
                );
            }
            Ok(outcome) => {
                let text = match outcome {
                    CommandOutcome::SubscriptionAdded(r)
                    | CommandOutcome::LocalLinksImported(r)
                    | CommandOutcome::LocalYamlFileImported(r)
                    | CommandOutcome::SubscriptionRefreshed(r) => {
                        let verb = match command {
                            AppCommand::AddSubscription { .. } => "订阅添加成功",
                            AppCommand::ImportLocalLinks { .. } => "本地节点导入成功",
                            AppCommand::ImportLocalYamlFile { .. } => "本地 YAML 导入成功",
                            _ => "订阅已刷新",
                        };
                        Some(format!(
                            "{verb}：{}（导入 {} 项，跳过 {} 项）",
                            r.name, r.imported_count, r.skipped_count
                        ))
                    }
                    CommandOutcome::SubscriptionActivated(r) => {
                        Some(format!("已启用订阅：{}", r.name))
                    }
                    CommandOutcome::SubscriptionDeleted { .. } => Some("订阅已删除".to_string()),
                    CommandOutcome::CoreStatus(_) => match command {
                        AppCommand::StartCore => Some("内核已启动".to_string()),
                        AppCommand::StopCore => Some("内核已停止".to_string()),
                        AppCommand::RestartCore => Some("内核已重启".to_string()),
                        AppCommand::RecoverCore => Some("内核恢复完成".to_string()),
                        _ => None,
                    },
                    CommandOutcome::ModeChanged { mode } => {
                        Some(format!("已切换为 {} 模式", mode.as_str()))
                    }
                    CommandOutcome::SettingsUpdated
                        if matches!(command, AppCommand::SetSilentStartToTray { .. }) =>
                    {
                        None
                    }
                    CommandOutcome::SettingsUpdated => Some("设置已保存".to_string()),
                    CommandOutcome::ProfileUpdated(_)
                        if matches!(command, AppCommand::EditSubscription { .. }) =>
                    {
                        Some("订阅设置已更新".to_string())
                    }
                    CommandOutcome::SystemProxyChanged { enabled } => Some(
                        if *enabled {
                            "系统代理已开启"
                        } else {
                            "系统代理已关闭"
                        }
                        .to_string(),
                    ),
                    CommandOutcome::StartupRecovered(_) => Some("启动恢复检查完成".to_string()),
                    CommandOutcome::AutoLaunchChanged(_) => Some("开机自启设置已更新".to_string()),
                    CommandOutcome::CustomCorePathChanged => {
                        Some("自定义内核路径已保存".to_string())
                    }
                    CommandOutcome::TunChanged { enabled } => Some(if *enabled {
                        "已切换到 TUN 服务模式".to_string()
                    } else {
                        "已切换到普通模式".to_string()
                    }),
                    CommandOutcome::ServiceStatusChanged(_) => None,
                    CommandOutcome::HostSwitchChanged { active } => Some(if *active {
                        "宿主切换已开始".to_string()
                    } else {
                        "宿主切换状态已更新".to_string()
                    }),
                    CommandOutcome::RecoverableErrorCleared => None,
                    CommandOutcome::MergeSaved(r) => Some(if r.applied_to_core {
                        "覆写配置已保存并热重载".to_string()
                    } else {
                        "覆写配置已保存".to_string()
                    }),
                    CommandOutcome::MergeReloaded(r) => Some(if r.applied_to_core {
                        "覆写配置已重新校验并应用".to_string()
                    } else {
                        "覆写配置校验通过".to_string()
                    }),
                    CommandOutcome::BackupExported(_)
                    | CommandOutcome::BackupImported(_)
                    | CommandOutcome::HotkeysChanged(_) => None,
                    _ => None,
                };
                if let Some(text) = text {
                    self.push_notification(
                        NotificationLevel::Success,
                        text,
                        None,
                        Some(operation_id.to_string()),
                        Some(op_seq),
                        command.profile_id(),
                    );
                }
            }
        }
    }

    pub(crate) fn profile_service(&self) -> Result<ProfileService, AppError> {
        let secret = self.storage.settings.controller_secret.clone();
        let direct =
            SubscriptionDownloader::new(self.options.download_options.clone()).map_err(|e| {
                AppError::from_subscription(
                    &subscription::SubscriptionError::Download(e),
                    &[&secret],
                )
            })?;
        let mut service = ProfileService::new(self.storage.profile_store.clone(), direct);
        let running_port = self.host.core.as_ref().and_then(|c| {
            let st = c.status();
            if matches!(st.state, CoreState::Running { .. }) {
                st.mixed_port
            } else {
                None
            }
        });
        if let Some(port) = running_port
            && let Ok(fallback) =
                SubscriptionDownloader::via_local_proxy(self.options.download_options.clone(), port)
        {
            service = service.with_proxy_fallback_downloader(fallback);
        }
        Ok(service)
    }

    pub(crate) fn complete_active_poll_from(&mut self, finished: PollFinished) {
        if finished.id == 0 {
            self.polling.active_poll = None;
            self.schedule_next_poll();
            return;
        }
        if let Some(active) = self.polling.active_poll.take() {
            self.apply_poll_result(active, finished.outcome);
        }
        self.schedule_next_poll();
    }

    pub(crate) fn deep_link_registrar(
        &self,
    ) -> Result<DeepLinkRegistrar<SharedDeepLinkBackend>, AppError> {
        let secret = &self.storage.settings.controller_secret;
        DeepLinkRegistrar::for_scheme(
            SharedDeepLinkBackend(self.platform.deep_link_backend.clone()),
            CLASH_SCHEME,
            self.platform.platform_exe_path.clone(),
        )
        .map_err(|e| AppError::from_anyhow(AppErrorKind::DeepLinkRegistrationFailed, &e, &[secret]))
    }

    pub(crate) async fn persist_download_off_actor(
        &mut self,
        profile_id: Option<String>,
        name_hint: String,
        url: String,
        downloaded: DownloadedSubscription,
        expected_token: Option<ProfileRefreshToken>,
    ) -> Result<Option<ProfileFetchOutcome>, AppError> {
        let service = self.profile_service()?;
        let secret = self.storage.settings.controller_secret.clone();
        tokio::task::spawn_blocking(move || {
            let req = RemoteFetchRequest {
                profile_id: profile_id.as_deref(),
                name_hint: &name_hint,
                url: &url,
            };
            match service.persist_downloaded_with_token(&req, downloaded, expected_token.as_ref()) {
                Ok(outcome) => Ok(Some(outcome)),
                Err(subscription::SubscriptionError::StaleRefresh) => Ok(None),
                Err(e) => Err(AppError::from_subscription(&e, &[&secret, &url])),
            }
        })
        .await
        .map_err(|err| {
            AppError::new(
                AppErrorKind::StorageFailed,
                format!("persist downloaded subscription task failed: {err}"),
            )
        })?
    }

    pub(crate) async fn scm_service_stopped_hint(&mut self) -> bool {
        if self.host.injected_service_client || self.options.service_installed_override.is_some() {
            return false;
        }
        let mgr = self.platform.service_manager.clone();
        let res = tokio::task::spawn_blocking(move || {
            mgr.query_status(gpui_proxy_platform::privilege::SERVICE_NAME)
        })
        .await;
        match res {
            Ok(Ok(opt)) => opt.is_none_or(|info| info.state == ScmServiceState::Stopped),
            _ => false,
        }
    }

    pub(crate) async fn start_service_target_for_switch(
        &mut self,
        record: &HostSwitchRecord,
        op_seq: u64,
        input: CandidateInput,
        semantic_yaml: String,
    ) -> Result<ServiceStatus, AppError> {
        let client = self.ensure_service_client()?;
        let command = StartCoreCommand {
            operation_id: Uuid::parse_str(&record.operation_id).map_err(|_| {
                AppError::new(AppErrorKind::HostSwitchFailed, "invalid host switch UUID")
            })?,
            op_seq: op_seq.max(1),
            semantic_yaml,
            profile_id: input.profile_id.clone(),
            source_revision: input.source_revision.clone(),
            settings_revision: input.settings_revision,
            core_settings_snapshot: to_service_core_snapshot(&input.settings),
        };

        let mut join = tokio::spawn(async move { client.start_core(command).await });
        let deadline = TokioInstant::now() + self.options.host_switch_timeout;
        let start_result: Result<service_ipc::StartCoreResult, AppError> = 'wait: loop {
            tokio::select! {
                biased;
                res = &mut join => {
                    break 'wait res
                        .map_err(|e| {
                            AppError::new(
                                AppErrorKind::HostSwitchFailed,
                                format!("service start task failed: {e}"),
                            )
                        })?
                        .map_err(|e| AppError::from_service_api(AppErrorKind::HostSwitchFailed, &e));
                }
                _ = tokio::time::sleep(self.switch_poll_interval()) => {
                    if TokioInstant::now() >= deadline {
                        join.abort();
                        if let Err(err) =
                            tokio::time::timeout(Duration::from_secs(1), &mut join).await
                        {
                            let err = redact_text(
                                &err.to_string(),
                                &[&self.storage.settings.controller_secret],
                            );
                            tracing::warn!(error = %err, "timed out joining aborted service start task");
                        }
                        break 'wait Err(AppError::new(
                            AppErrorKind::HostSwitchFailed,
                            "timed out waiting for service target core commit",
                        ));
                    }
                    if let Ok(st) = self.fetch_service_status_once().await
                        && (st.pid.is_some() || st.state == ServiceCoreState::Running)
                        && self.host.host_switch
                            .as_ref()
                            .map(|r| r.phase.order())
                            .unwrap_or(0)
                            < HostSwitchPhase::TargetStarted.order()
                    {
                        self.set_switch_phase(HostSwitchPhase::TargetStarted).await?;
                    }
                }
            }
        };
        let start_result = start_result?;
        if self
            .host
            .host_switch
            .as_ref()
            .map(|r| r.phase.order())
            .unwrap_or(0)
            < HostSwitchPhase::TargetStarted.order()
        {
            self.set_switch_phase(HostSwitchPhase::TargetStarted)
                .await?;
        }
        let verify_budget = self
            .options
            .host_switch_timeout
            .min(Duration::from_secs(5))
            .max(Duration::from_millis(200));
        let verify_deadline = TokioInstant::now() + verify_budget;
        let st = loop {
            match self.fetch_service_status_once().await {
                Ok(st)
                    if is_service_tun_running(&st)
                        && st.active_config_generation == Some(start_result.config_generation) =>
                {
                    break st;
                }
                Ok(_) => {
                    if TokioInstant::now() >= verify_deadline {
                        return Err(AppError::new(
                            AppErrorKind::HostSwitchFailed,
                            "service target did not verify Running with the committed config generation",
                        ));
                    }
                    tokio::time::sleep(self.switch_poll_interval()).await;
                }
                Err(err) => {
                    if TokioInstant::now() >= verify_deadline {
                        return Err(err);
                    }
                    tokio::time::sleep(self.switch_poll_interval()).await;
                }
            }
        };
        Ok(st)
    }

    pub(crate) async fn coordinate_local_commit_settings(
        &mut self,
        status: &CoreStatus,
        input_settings: Option<&LocalCoreSettingsSnapshot>,
        target_tun: bool,
    ) -> Result<(), AppError> {
        let mut settings = self.load_settings_from_disk().await?;
        let runtime_state = if input_settings.is_none() {
            let runtime_store = self.storage.runtime_store.clone();
            run_blocking_io(move || {
                runtime_store
                    .load_state()
                    .map_err(|e| AppError::new(AppErrorKind::StorageFailed, e.to_string()))
            })
            .await
            .ok()
        } else {
            None
        };
        let mut applied = input_settings
            .cloned()
            .or_else(|| {
                runtime_state.and_then(|s| s.committed_metadata.map(|m| m.core_settings_snapshot))
            })
            .unwrap_or_else(|| settings.core_settings_snapshot());
        if let Some(port) = status.mixed_port {
            applied.mixed_port = port;
        }
        if let Some(port) = status.controller_port {
            applied.controller_port = port;
        }
        settings.apply_core_settings_snapshot(&applied);
        set_tun_enabled_setting(&mut settings, target_tun);
        settings.system_proxy_enabled = false;
        self.save_settings_to_disk(settings.clone()).await?;
        self.storage.settings = settings;
        self.refresh_settings_snapshot();
        Ok(())
    }
}
