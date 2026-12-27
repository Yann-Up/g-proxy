use std::sync::Arc;

use super::*;

pub(crate) const PROVIDER_BG_SLOT: usize = MAX_BG_SLOTS - 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProviderTaskContext {
    pub(crate) core_gen: Option<String>,
    pub(crate) host: HostKind,
}

mod exec;

use self::exec::{
    apply_post_proxy, apply_post_rule, apply_proxy_ok, apply_rule_ok, provider_name_label,
    run_provider_payload, stale_provider_error, validate_provider_name,
};
pub(crate) use self::exec::{apply_provider_busy, is_provider_command, provider_duplicate_key};

#[cfg(test)]
use self::exec::{PROVIDER_BATCH_CONCURRENCY, rfc3339_unix_seconds};

#[cfg(test)]
mod tests;

impl ActorState {
    pub(crate) async fn prepare_provider_background(
        &mut self,
        command: &AppCommand,
        task_id: u64,
        done_tx: async_channel::Sender<BgTaskDone>,
        task_cancel: CancellationToken,
    ) -> PreparedBg {
        if let AppCommand::HealthCheckRuleProvider { name } = command {
            if let Err(err) = validate_provider_name(name) {
                return PreparedBg::Done(Err(err));
            }
            return PreparedBg::Done(Err(AppError::new(
                AppErrorKind::ProviderCapabilityUnsupported,
                format!(
                    "规则集合「{}」不支持健康检查：mihomo 未提供规则集合健康检查接口",
                    provider_name_label(name)
                ),
            )));
        }

        let core = match self.ensure_core_backend().await {
            Ok(core) => core,
            Err(err) => return PreparedBg::Done(Err(err)),
        };
        let status = core.status();
        if !matches!(status.state, CoreState::Running { .. }) {
            return PreparedBg::Done(Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "内核未运行，无法执行集合查询或刷新操作",
            )));
        }
        let Some(gen_at_start) = status_core_generation(&status).filter(|g| !g.is_empty()) else {
            return PreparedBg::Done(Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "内核实例代次不可用，拒绝执行集合操作",
            )));
        };
        match command {
            AppCommand::RefreshProxyProvider { name }
            | AppCommand::RefreshRuleProvider { name }
            | AppCommand::HealthCheckProxyProvider { name } => {
                if let Err(err) = validate_provider_name(name) {
                    return PreparedBg::Done(Err(err));
                }
            }
            _ => {}
        }

        apply_provider_busy(command, &mut self.snapshot.busy, true);
        self.publish();

        let host_at_start = self.host.active_host;
        let gen_for_task = gen_at_start.clone();
        let gen_for_done = gen_at_start.clone();
        let cmd_owned = command.clone();
        let task_c = task_cancel.clone();
        let join = tokio::spawn(async move {
            let payload = tokio::select! {
                biased;
                _ = task_c.cancelled() => return,
                out = run_provider_payload(core, cmd_owned, gen_for_task) => out,
            };
            let _ = done_tx
                .send(BgTaskDone {
                    task_id,
                    outcome: BgOutcome::Providers {
                        gen_at_start: gen_for_done,
                        host_at_start,
                        payload,
                    },
                })
                .await;
        });
        PreparedBg::Ready {
            join,
            core_generation: Some(gen_at_start),
        }
    }

    pub(crate) fn complete_provider_bg(
        &mut self,
        command: &AppCommand,
        gen_at_start: String,
        host_at_start: HostKind,
        payload: ProviderBgPayload,
        op_seq: u64,
    ) -> Result<CommandOutcome, AppError> {
        let current_gen = self.host.core.as_ref().and_then(|c| {
            let st = c.status();
            if matches!(st.state, CoreState::Running { .. }) {
                status_core_generation(&st)
            } else {
                None
            }
        });
        if current_gen.as_deref() != Some(gen_at_start.as_str())
            || self.host.active_host != host_at_start
            || self.host.host_switch.is_some()
            || self.persisted_host_switch_present()
        {
            return Err(stale_provider_error());
        }

        let limit = DEFAULT_MAX_PROVIDERS;
        match payload {
            ProviderBgPayload::Fetch { proxy, rule } => {
                let both_failed = proxy.is_err() && rule.is_err();
                let err_to_return = if both_failed {
                    proxy.as_ref().err().cloned()
                } else {
                    None
                };
                let mut snap = (*self.snapshot.providers).clone();
                if snap.core_generation.as_deref() != Some(gen_at_start.as_str()) {
                    snap = ProvidersSnapshot {
                        core_generation: Some(gen_at_start.clone()),
                        ..ProvidersSnapshot::default()
                    };
                }
                match proxy {
                    Ok(resp) => apply_proxy_ok(&mut snap, resp, limit),
                    Err(err) => snap.proxy_last_error = Some(err.message),
                }
                match rule {
                    Ok(resp) => apply_rule_ok(&mut snap, resp, limit),
                    Err(err) => snap.rule_last_error = Some(err.message),
                }
                snap.core_generation = Some(gen_at_start);
                snap.op_seq = op_seq;
                snap.fetched_at_unix = Some(now_unix_seconds());
                self.snapshot.providers = Arc::new(snap.clone());
                if let Some(err) = err_to_return {
                    return Err(err);
                }
                Ok(CommandOutcome::ProvidersSnapshot(snap))
            }
            ProviderBgPayload::Action {
                mut report,
                pre_proxy,
                pre_rule,
                post_proxy,
                post_rule,
                preflight_error,
            } => {
                if let Some(err) = preflight_error {
                    return Err(err);
                }
                let mut snap = (*self.snapshot.providers).clone();
                if snap.core_generation.as_deref() != Some(gen_at_start.as_str()) {
                    snap = ProvidersSnapshot {
                        core_generation: Some(gen_at_start.clone()),
                        ..ProvidersSnapshot::default()
                    };
                }
                apply_post_proxy(&mut snap, pre_proxy, post_proxy, limit);
                apply_post_rule(&mut snap, pre_rule, post_rule, limit);
                snap.core_generation = Some(gen_at_start);
                self.snapshot.providers = Arc::new(snap);
                report.op_seq = op_seq;

                let is_single = matches!(
                    command,
                    AppCommand::RefreshProxyProvider { .. }
                        | AppCommand::RefreshRuleProvider { .. }
                        | AppCommand::HealthCheckProxyProvider { .. }
                );
                if is_single
                    && let Some(item) = report.items.first()
                    && item.status != ProviderActionStatus::Succeeded
                {
                    let kind = item
                        .error_kind
                        .unwrap_or(AppErrorKind::ProviderOperationFailed);
                    let msg = item
                        .message
                        .clone()
                        .unwrap_or_else(|| "集合操作未成功完成".to_string());
                    return Err(AppError::new(kind, msg));
                }
                Ok(CommandOutcome::ProviderActionCompleted(report))
            }
        }
    }

    pub(crate) fn register_provider_context(&mut self, operation_id: &str) {
        let core_gen = self.host.core.as_ref().and_then(|c| {
            let st = c.status();
            if matches!(st.state, CoreState::Running { .. }) {
                status_core_generation(&st)
            } else {
                None
            }
        });
        let ctx = ProviderTaskContext {
            core_gen,
            host: self.host.active_host,
        };
        self.provider_contexts.insert(operation_id.to_string(), ctx);
    }

    fn provider_context_is_current(
        &self,
        operation_id: &str,
        fallback_gen: Option<&str>,
        current_gen: Option<&str>,
        current_host: HostKind,
        host_switch_pending: bool,
    ) -> bool {
        if host_switch_pending {
            return false;
        }
        match self.provider_contexts.get(operation_id) {
            Some(ctx) => ctx.core_gen.as_deref() == current_gen && ctx.host == current_host,
            None => fallback_gen.is_none_or(|g| Some(g) == current_gen),
        }
    }

    pub(crate) fn cancel_stale_provider_tasks(&mut self, current_gen: Option<&str>) -> bool {
        let current_host = self.host.active_host;
        let host_switch_pending =
            self.host.host_switch.is_some() || self.persisted_host_switch_present();
        let mut changed = false;

        let active_stale = self.polling.bg_slots[PROVIDER_BG_SLOT]
            .as_ref()
            .is_some_and(|task| {
                !self.provider_context_is_current(
                    &task.env.operation_id,
                    task.core_generation.as_deref(),
                    current_gen,
                    current_host,
                    host_switch_pending,
                )
            });
        if active_stale && let Some(task) = self.polling.bg_slots[PROVIDER_BG_SLOT].take() {
            task.cancel.cancel();
            task.join.abort();
            self.provider_contexts.remove(&task.env.operation_id);
            self.clear_busy_for(&task.env.command, task.env.selection_seq);
            let op_seq = task.env.op_seq.unwrap_or(0);
            send_envelope_completion(task.env, op_seq, Err(stale_provider_error()));
            changed = true;
        }

        let mut kept = VecDeque::new();
        for env in std::mem::take(&mut self.polling.bg_pending) {
            if is_provider_command(&env.command)
                && !self.provider_context_is_current(
                    &env.operation_id,
                    None,
                    current_gen,
                    current_host,
                    host_switch_pending,
                )
            {
                self.provider_contexts.remove(&env.operation_id);
                let op_seq = env.op_seq.unwrap_or(0);
                send_envelope_completion(env, op_seq, Err(stale_provider_error()));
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

#[cfg(test)]
impl AppActorHandle {
    async fn test_provider_query<R>(
        &self,
        make: impl FnOnce(oneshot::Sender<R>) -> ActorQuery,
    ) -> R {
        let (tx, rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(make(tx))
            .await
            .expect("actor query channel open");
        rx.await.expect("actor query reply delivered")
    }

    pub(crate) async fn test_enqueue_provider(
        &self,
        command: AppCommand,
    ) -> oneshot::Receiver<CommandCompletion> {
        self.test_provider_query(|tx| ActorQuery::TestProviderEnqueue(command, tx))
            .await
    }

    pub(crate) async fn test_reconcile_providers(&self) -> (usize, usize) {
        self.test_provider_query(ActorQuery::TestProviderReconcile)
            .await
    }

    pub(crate) async fn test_set_provider_host(&self, host: HostKind) {
        self.test_provider_query(|tx| ActorQuery::TestProviderSetHost(host, tx))
            .await
    }

    pub(crate) async fn test_set_provider_host_switch(&self, record: Option<HostSwitchRecord>) {
        self.test_provider_query(|tx| ActorQuery::TestProviderSetHostSwitch(record, tx))
            .await
    }
}

impl AppActorHandle {
    pub async fn fetch_providers(&self) -> Result<ProvidersSnapshot, AppError> {
        self.execute_typed(AppCommand::FetchProviders, |out| match out {
            CommandOutcome::ProvidersSnapshot(snap) => Some(snap),
            _ => None,
        })
        .await
    }

    pub async fn refresh_proxy_provider(
        &self,
        name: &str,
    ) -> Result<ProviderActionReport, AppError> {
        self.execute_typed(
            AppCommand::RefreshProxyProvider {
                name: name.to_string(),
            },
            |out| match out {
                CommandOutcome::ProviderActionCompleted(report) => Some(report),
                _ => None,
            },
        )
        .await
    }

    pub async fn refresh_all_proxy_providers(&self) -> Result<ProviderActionReport, AppError> {
        self.execute_typed(AppCommand::RefreshAllProxyProviders, |out| match out {
            CommandOutcome::ProviderActionCompleted(report) => Some(report),
            _ => None,
        })
        .await
    }

    pub async fn refresh_rule_provider(
        &self,
        name: &str,
    ) -> Result<ProviderActionReport, AppError> {
        self.execute_typed(
            AppCommand::RefreshRuleProvider {
                name: name.to_string(),
            },
            |out| match out {
                CommandOutcome::ProviderActionCompleted(report) => Some(report),
                _ => None,
            },
        )
        .await
    }

    pub async fn refresh_all_rule_providers(&self) -> Result<ProviderActionReport, AppError> {
        self.execute_typed(AppCommand::RefreshAllRuleProviders, |out| match out {
            CommandOutcome::ProviderActionCompleted(report) => Some(report),
            _ => None,
        })
        .await
    }

    pub async fn healthcheck_proxy_provider(
        &self,
        name: &str,
    ) -> Result<ProviderActionReport, AppError> {
        self.execute_typed(
            AppCommand::HealthCheckProxyProvider {
                name: name.to_string(),
            },
            |out| match out {
                CommandOutcome::ProviderActionCompleted(report) => Some(report),
                _ => None,
            },
        )
        .await
    }

    pub async fn healthcheck_all_proxy_providers(&self) -> Result<ProviderActionReport, AppError> {
        self.execute_typed(AppCommand::HealthCheckAllProxyProviders, |out| match out {
            CommandOutcome::ProviderActionCompleted(report) => Some(report),
            _ => None,
        })
        .await
    }

    pub async fn healthcheck_rule_provider(
        &self,
        name: &str,
    ) -> Result<ProviderActionReport, AppError> {
        self.execute_typed(
            AppCommand::HealthCheckRuleProvider {
                name: name.to_string(),
            },
            |out| match out {
                CommandOutcome::ProviderActionCompleted(report) => Some(report),
                _ => None,
            },
        )
        .await
    }
}
