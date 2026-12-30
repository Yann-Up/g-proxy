use super::*;
use crate::geo::{GeoBundleFailure, GeoLocalApplyRequest, GeoLocalBundleReport};
use crate::supervisor::support::LoopEvent;
use crate::supervisor::support::ensure_status_running_generation;
use crate::supervisor::support::finish_without_commit_off;
use crate::supervisor::support::kill_and_wait;
use crate::supervisor::support::load_runtime_state_off;
use crate::supervisor::support::sleep_until_opt;
use crate::supervisor::support::token_cancelled_opt;

pub(super) enum ActorCommand {
    Start {
        input: CandidateInput,
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    Apply {
        input: CandidateInput,
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    ApplyOrStart {
        input: CandidateInput,
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    Restart {
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    ApplyGeoBundle {
        request: GeoLocalApplyRequest,
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<GeoLocalBundleReport, GeoBundleFailure>>,
    },
    Recover {
        cancel: CancellationToken,
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    Stop {
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<CoreStatus, SupervisorError>>,
    },
    SwitchNode {
        group: String,
        node: String,
        reply: oneshot::Sender<Result<SelectionOutcome, SupervisorError>>,
    },
    DelayTest {
        name: String,
        test_url: String,
        timeout_ms: u32,
        expected_status: Option<String>,
        reply: oneshot::Sender<Result<DelayOutcome, SupervisorError>>,
    },
    GroupDelayTest {
        group: String,
        test_url: String,
        timeout_ms: u32,
        expected_status: Option<String>,
        reply: oneshot::Sender<Result<BTreeMap<String, u32>, SupervisorError>>,
    },
}

#[derive(Clone, Default)]
pub(super) struct LifecycleTokens {
    pub(super) user: Arc<Mutex<Option<CancellationToken>>>,
    pub(super) auto_restart: Arc<Mutex<Option<CancellationToken>>>,
    pub(super) signal: Arc<Mutex<CancellationToken>>,
}

impl LifecycleTokens {
    pub(super) fn next_user_token(&self) -> CancellationToken {
        let token = CancellationToken::new();
        {
            let mut slot = self.user.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = slot.take() {
                prev.cancel();
            }
            *slot = Some(token.clone());
        }
        self.rotate_signal();
        self.cancel_auto_restart();
        token
    }

    pub(super) fn register_auto_restart(&self) -> CancellationToken {
        let token = CancellationToken::new();
        let mut slot = self.auto_restart.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = slot.take() {
            prev.cancel();
        }
        *slot = Some(token.clone());
        token
    }

    pub(super) fn cancel_inflight(&self) {
        if let Some(token) = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            token.cancel();
        }
        self.cancel_auto_restart();
        self.rotate_signal();
    }

    pub(super) fn rotate_signal(&self) {
        let mut slot = self.signal.lock().unwrap_or_else(|e| e.into_inner());
        slot.cancel();
        *slot = CancellationToken::new();
    }

    pub(super) fn cancel_auto_restart(&self) {
        if let Some(token) = self
            .auto_restart
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            token.cancel();
        }
    }

    pub(super) fn delay_child_token(&self) -> CancellationToken {
        self.signal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl SupervisorInner {
    pub(super) fn read_status(&self) -> CoreStatus {
        self.status
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn update_status<F>(&self, f: F) -> CoreStatus
    where
        F: FnOnce(&mut CoreStatus),
    {
        let mut guard = self.status.write().unwrap_or_else(|e| e.into_inner());
        f(&mut guard);
        guard.clone()
    }

    pub(super) fn emit(&self, generation: Uuid, kind: CoreRuntimeEventKind) {
        let _ = self.event_tx.try_send(CoreRuntimeEvent {
            core_generation: generation,
            kind,
        });
    }

    pub(super) fn max_attempts(&self) -> usize {
        self.options
            .max_port_attempts
            .clamp(1, MAX_PORT_ATTEMPTS_LIMIT)
    }

    pub(super) fn clear_restart_schedule(&mut self) {
        self.restart_at = None;
        self.restart_attempt = 0;
        self.restart_cancel = None;
        self.tokens.cancel_auto_restart();
    }

    pub(super) async fn handle_command(&mut self, cmd: ActorCommand) -> bool {
        match cmd {
            ActorCommand::Start {
                input,
                cancel,
                reply,
            } => {
                self.clear_restart_schedule();
                let result = if self.running.is_some() {
                    Err(SupervisorError::AlreadyRunning)
                } else {
                    self.desired_running = true;
                    // Candidate apply replaces pending via begin_applying; never pre-clear LKG pending.
                    self.run_candidate(input, cancel).await
                };
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::Apply {
                input,
                cancel,
                reply,
            } => {
                self.clear_restart_schedule();
                self.desired_running = true;
                let result = self.run_candidate(input, cancel).await;
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::ApplyOrStart {
                input,
                cancel,
                reply,
            } => {
                self.clear_restart_schedule();
                self.desired_running = true;
                let result = self.run_candidate(input, cancel).await;
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::Restart { cancel, reply } => {
                self.clear_restart_schedule();
                self.desired_running = true;
                let result = match self.restart_or_bootstrap(cancel).await {
                    Ok(_) => {
                        // Verified LKG Running: clear stale failed-recovery pending only now.
                        // Preserve post-commit maintenance warnings on last_error and leave Err paths alone.
                        self.finalize_successful_restart_pending().await;
                        Ok(self.read_status())
                    }
                    Err(err) => Err(err),
                };
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::Recover { cancel, reply } => {
                self.clear_restart_schedule();
                self.desired_running = true;
                // Preserve pending recovery_error throughout manual recovery until verified success.
                let result = self.restart_or_bootstrap(cancel).await;
                let result = self.finalize_manual_recovery(result).await;
                let result = self.settle_lifecycle_result(result).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::Stop { reply } => {
                self.clear_restart_schedule();
                self.desired_running = false;
                self.restart_times.clear();
                let stop_res = self.stop_running_internal().await;
                let result = match stop_res {
                    Ok(()) => Ok(self.apply_explicit_stop_status().await),
                    Err(e) => Err(e),
                };
                let _ = reply.send(result);
                false
            }
            ActorCommand::Shutdown { reply } => {
                self.clear_restart_schedule();
                self.desired_running = false;
                self.restart_times.clear();
                let stop_res = self.stop_running_internal().await;
                let status = if stop_res.is_ok() {
                    self.apply_explicit_stop_status().await
                } else {
                    self.update_status(|s| {
                        s.desired_running = false;
                        s.pid = None;
                    })
                };
                let result = stop_res.map(|_| status);
                let _ = reply.send(result);
                true
            }
            ActorCommand::ApplyGeoBundle {
                request,
                cancel,
                reply,
            } => {
                let result = self.handle_apply_geo_bundle(request, cancel).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::SwitchNode { group, node, reply } => {
                let result = self.do_switch_node(&group, &node).await;
                let _ = reply.send(result);
                false
            }
            ActorCommand::DelayTest {
                name,
                test_url,
                timeout_ms,
                expected_status,
                reply,
            } => {
                self.spawn_delay_test(name, test_url, timeout_ms, expected_status, reply);
                false
            }
            ActorCommand::GroupDelayTest {
                group,
                test_url,
                timeout_ms,
                expected_status,
                reply,
            } => {
                self.spawn_group_delay_test(group, test_url, timeout_ms, expected_status, reply);
                false
            }
        }
    }

    pub(super) async fn settle_lifecycle_result(
        &mut self,
        result: Result<CoreStatus, SupervisorError>,
    ) -> Result<CoreStatus, SupervisorError> {
        let state = self.read_status().state;
        let in_progress = matches!(
            state,
            CoreState::Starting { .. } | CoreState::Restarting { .. }
        );
        if result.is_err() && (in_progress || matches!(result, Err(SupervisorError::Cancelled))) {
            self.restore_status_after_cancel().await;
        }
        result
    }

    pub(super) async fn restore_status_after_cancel(&mut self) {
        let state = load_runtime_state_off(self.runtime_store.clone())
            .await
            .ok();
        let pending_error = state
            .as_ref()
            .and_then(|s| s.pending.as_ref())
            .and_then(|p| p.recovery_error.as_ref())
            .is_some();
        if pending_error || !self.failed_cleanup.is_empty() {
            self.desired_running = false;
            let live_pid = self.running.as_ref().map(|i| i.pid);
            self.update_status(|s| {
                s.state = CoreState::Crashed {
                    last_core_generation: s.last_core_generation.clone(),
                };
                s.desired_running = false;
                s.pid = live_pid.or(s.pid);
            });
            return;
        }
        if let Some(inst) = self.running.as_ref() {
            let core_gen = inst.core_generation.to_string();
            let pid = inst.pid;
            let mixed = inst.mixed_port;
            let ctrl = inst.controller_port;
            let active_gen = state.and_then(|s| s.active_config_generation);
            self.update_status(|s| {
                s.state = CoreState::Running {
                    core_generation: core_gen,
                };
                s.desired_running = true;
                s.pid = Some(pid);
                s.mixed_port = Some(mixed);
                s.controller_port = Some(ctrl);
                if active_gen.is_some() {
                    s.active_config_generation = active_gen;
                }
            });
            return;
        }
        self.desired_running = false;
        let active_gen = state.and_then(|s| s.active_config_generation);
        self.update_status(|s| {
            s.state = CoreState::Stopped;
            s.desired_running = false;
            s.pid = None;
            s.active_config_generation = active_gen;
            s.last_error = None;
        });
    }

    pub(super) fn delay_cancel_token(&self) -> CancellationToken {
        self.tokens.delay_child_token()
    }

    pub(super) fn spawn_delay_test(
        &self,
        name: String,
        test_url: String,
        timeout_ms: u32,
        expected_status: Option<String>,
        reply: oneshot::Sender<Result<DelayOutcome, SupervisorError>>,
    ) {
        if !matches!(self.read_status().state, CoreState::Running { .. }) {
            let _ = reply.send(Err(SupervisorError::NotRunning));
            return;
        }
        let Some(inst) = self.running.as_ref() else {
            let _ = reply.send(Err(SupervisorError::NotRunning));
            return;
        };
        let client = inst.client.clone();
        let expected_gen = inst.core_generation;
        let status = self.status.clone();
        let cancel = self.delay_cancel_token();
        tokio::spawn(async move {
            let fetched = tokio::select! {
                _ = cancel.cancelled() => Err(SupervisorError::Cancelled),
                res = client.node_delay_with_expected(&name, &test_url, timeout_ms, expected_status.as_deref()) => {
                    res.map_err(SupervisorError::Api)
                }
            };
            let result = match fetched {
                Ok(delay_ms) => {
                    ensure_status_running_generation(&status, expected_gen).map(|()| DelayOutcome {
                        core_generation: expected_gen,
                        delay_ms,
                        usable: delay_ms != 0 && delay_ms < timeout_ms,
                    })
                }
                Err(err) => Err(err),
            };
            let _ = reply.send(result);
        });
    }

    pub(super) fn spawn_group_delay_test(
        &self,
        group: String,
        test_url: String,
        timeout_ms: u32,
        expected_status: Option<String>,
        reply: oneshot::Sender<Result<BTreeMap<String, u32>, SupervisorError>>,
    ) {
        if !matches!(self.read_status().state, CoreState::Running { .. }) {
            let _ = reply.send(Err(SupervisorError::NotRunning));
            return;
        }
        let Some(inst) = self.running.as_ref() else {
            let _ = reply.send(Err(SupervisorError::NotRunning));
            return;
        };
        let client = inst.client.clone();
        let expected_gen = inst.core_generation;
        let status = self.status.clone();
        let cancel = self.delay_cancel_token();
        tokio::spawn(async move {
            let fetched = tokio::select! {
                _ = cancel.cancelled() => Err(SupervisorError::Cancelled),
                res = client.group_delay_with_expected(&group, &test_url, timeout_ms, expected_status.as_deref()) => {
                    res.map_err(SupervisorError::Api)
                }
            };
            let result = match fetched {
                Ok(map) => ensure_status_running_generation(&status, expected_gen).map(|()| map),
                Err(err) => Err(err),
            };
            let _ = reply.send(result);
        });
    }

    pub(super) async fn do_switch_node(
        &self,
        group: &str,
        node: &str,
    ) -> Result<SelectionOutcome, SupervisorError> {
        let inst = self.running.as_ref().ok_or(SupervisorError::NotRunning)?;
        if !matches!(self.read_status().state, CoreState::Running { .. }) {
            return Err(SupervisorError::NotRunning);
        }
        let expected_gen = inst.core_generation;
        inst.client.select_proxy(group, node).await?;
        self.ensure_running_generation(expected_gen).await?;
        let proxies = inst.client.proxies().await?;
        self.ensure_running_generation(expected_gen).await?;
        Ok(SelectionOutcome {
            core_generation: expected_gen,
            proxies,
        })
    }

    pub(super) async fn ensure_running_generation(
        &self,
        expected: Uuid,
    ) -> Result<(), SupervisorError> {
        match self.running.as_ref() {
            Some(inst) if inst.core_generation == expected => Ok(()),
            _ => Err(SupervisorError::Unhealthy {
                detail: "core_generation changed during control request".to_string(),
            }),
        }
    }

    pub(super) fn drop_waited_instance(&self, inst: RunningInstance) {
        self.runtime_store
            .unprotect_generation(&inst.config_generation);
        drop(inst);
    }

    pub(super) async fn drain_failed_cleanup(&mut self) -> Result<(), SupervisorError> {
        let pending = std::mem::take(&mut self.failed_cleanup);
        for mut inst in pending {
            if self.kill_and_wait_checked(&mut inst).await.is_ok() {
                self.drop_waited_instance(inst);
            } else {
                self.failed_cleanup.push(inst);
            }
        }
        if self.failed_cleanup.is_empty() {
            Ok(())
        } else {
            Err(SupervisorError::CleanupFailed {
                detail: format!(
                    "{} old core process(es) are not yet waited; refusing replacement spawn",
                    self.failed_cleanup.len()
                ),
            })
        }
    }

    pub(super) async fn apply_explicit_stop_status(&self) -> CoreStatus {
        let pending_recovery_error = load_runtime_state_off(self.runtime_store.clone())
            .await
            .ok()
            .and_then(|st| st.pending)
            .and_then(|p| p.recovery_error)
            .is_some();
        if pending_recovery_error || !self.failed_cleanup.is_empty() {
            // Core processes were stopped, but an unrecovered failure must remain visible.
            return self.update_status(|s| {
                s.state = CoreState::Crashed {
                    last_core_generation: s.last_core_generation.clone(),
                };
                s.desired_running = false;
                s.pid = None;
                if s.last_error.is_none() {
                    s.last_error = Some(
                        "core stopped; unrecovered pending recovery_error retained".to_string(),
                    );
                }
            });
        }
        self.update_status(|s| {
            s.state = CoreState::Stopped;
            s.desired_running = false;
            s.pid = None;
            s.last_error = None;
        })
    }

    pub(super) async fn cancel_restart_cleanup(
        &mut self,
        pending_op: &mut Option<(String, String)>,
    ) -> SupervisorError {
        if let Some((op_id, cfg_gen)) = pending_op.take() {
            let _ = finish_without_commit_off(
                self.runtime_store.clone(),
                op_id,
                Some(cfg_gen),
                OperationStatus::Failed,
                Some("restart cancelled".to_string()),
            )
            .await;
        }
        self.restore_status_after_cancel().await;
        SupervisorError::Cancelled
    }
}

pub(super) async fn run_actor(mut inner: SupervisorInner) {
    loop {
        let event = {
            let at = inner.restart_at;
            let restart_cancel = inner.restart_cancel.clone();
            match inner.running.as_mut() {
                Some(inst) => {
                    let cmd_rx = &mut inner.cmd_rx;
                    let child = &mut inst.child;
                    tokio::select! {
                        biased;
                        cmd = cmd_rx.recv() => LoopEvent::Command(cmd.map(Box::new)),
                        res = child.wait() => LoopEvent::ChildExit(res),
                        _ = sleep_until_opt(at) => LoopEvent::BackoffElapsed,
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        cmd = inner.cmd_rx.recv() => LoopEvent::Command(cmd.map(Box::new)),
                        _ = token_cancelled_opt(restart_cancel), if at.is_some() => LoopEvent::RestartCancelled,
                        _ = sleep_until_opt(at) => LoopEvent::BackoffElapsed,
                    }
                }
            }
        };
        match event {
            LoopEvent::Command(None) => {
                inner.restart_at = None;
                inner.restart_cancel = None;
                inner.desired_running = false;
                let _ = inner.stop_running_internal().await;
                break;
            }
            LoopEvent::Command(Some(cmd)) => {
                if inner.handle_command(*cmd).await {
                    break;
                }
            }
            LoopEvent::ChildExit(res) => {
                inner.handle_unexpected_exit(res).await;
            }
            LoopEvent::BackoffElapsed => {
                inner.handle_backoff_elapsed().await;
            }
            LoopEvent::RestartCancelled => {
                inner.handle_auto_restart_cancelled().await;
            }
        }
    }
    if let Some(mut inst) = inner.running.take() {
        let _ = kill_and_wait(&mut inst, inner.options.stop_timeout).await;
        inner
            .runtime_store
            .unprotect_generation(&inst.config_generation);
    }
    for mut inst in std::mem::take(&mut inner.failed_cleanup) {
        let _ = kill_and_wait(&mut inst, inner.options.stop_timeout).await;
        inner
            .runtime_store
            .unprotect_generation(&inst.config_generation);
    }
}
