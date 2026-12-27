use super::*;
use crate::core::launch::cleanup_launch_files;

pub(super) async fn run_actor(mut actor: CoreActor) {
    loop {
        let event = if let Some(inst) = actor.running.as_mut() {
            let at = actor.restart_at;
            let cmd_rx = &mut actor.cmd_rx;
            let child = &mut inst.child;
            tokio::select! {
                cmd = cmd_rx.recv() => LoopEvent::Cmd(cmd.map(Box::new)),
                res = child.wait() => LoopEvent::ChildExit(res),
                _ = sleep_until_opt(at) => LoopEvent::BackoffElapsed,
            }
        } else {
            let at = actor.restart_at;
            tokio::select! {
                cmd = actor.cmd_rx.recv() => LoopEvent::Cmd(cmd.map(Box::new)),
                _ = sleep_until_opt(at) => LoopEvent::BackoffElapsed,
            }
        };
        match event {
            LoopEvent::Cmd(None) => {
                actor.stopping = true;
                let _ = actor.stop_running().await;
                break;
            }
            LoopEvent::Cmd(Some(cmd)) => {
                if actor.handle_cmd(*cmd).await {
                    break;
                }
            }
            LoopEvent::ChildExit(res) => {
                actor.handle_unexpected_exit(res).await;
            }
            LoopEvent::BackoffElapsed => {
                actor.restart_at = None;
                if !actor.stopping && actor.desired_running {
                    match actor.launch_active_lkg().await {
                        Ok(()) => {
                            actor.restart_attempt = 0;
                        }
                        Err(e) => {
                            let se = actor.service_err(ServiceErrorCode::CoreNotRunning, &e);
                            actor.schedule_crash_backoff(Some(se));
                        }
                    }
                }
            }
        }
    }
    if let Some(mut inst) = actor.running.take() {
        let _ = core_manager::runtime::process::kill_and_wait_child(
            &mut inst.child,
            &mut inst.log_task,
            actor.options.stop_timeout,
        )
        .await;
        drop(inst.job);
        actor
            .runtime_store
            .unprotect_generation(&inst.config_generation);
    }
    *actor.endpoint.write().unwrap_or_else(|e| e.into_inner()) = None;
    cleanup_launch_files(&actor.options.paths.runtime_dir.join("launch"));
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(t) => sleep_until(t).await,
        None => std::future::pending::<()>().await,
    }
}

async fn sleep_until(t: Instant) {
    tokio::time::sleep_until(t).await;
}

impl CoreActor {
    pub(super) fn status(&self) -> ServiceStatus {
        self.status_tx.borrow().clone()
    }

    pub(super) fn publish<F>(&self, f: F)
    where
        F: FnOnce(&mut ServiceStatus),
    {
        let mut st = self.status_tx.borrow().clone();
        f(&mut st);
        self.status_tx.send_replace(st);
    }

    pub(super) fn redacted(&self, raw: &str) -> String {
        service_ipc::redact::redact_log_line(raw, &[self.secret.as_str()])
            .chars()
            .take(500)
            .collect()
    }

    pub(super) fn service_err(&self, code: ServiceErrorCode, msg: &str) -> ServiceError {
        let clean = self.redacted(msg);
        ServiceError::new(code, clean).with_status(self.status())
    }

    pub(super) fn sync_runtime_state(&self, state: &RuntimeState) {
        self.publish(|st| {
            st.active_config_generation = state
                .active_config_generation
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok());
            st.active_config_sha256 = state.active_config_sha256.clone();
            st.committed = state.committed_metadata.as_ref().and_then(to_ipc_committed);
            st.pending = state.pending.as_ref().and_then(to_ipc_pending);
            st.last_operation = state
                .last_operation
                .as_ref()
                .and_then(|l| to_ipc_last_operation(l, self.secret.as_str()));
        });
    }

    pub(super) fn set_desired(&mut self, desired: bool) -> Result<(), HostError> {
        self.state_store.update_persisted(|s| {
            s.desired_running = desired;
            if desired {
                s.last_exit_clean = false;
            }
        })?;
        self.desired_running = desired;
        self.publish(|st| st.desired_running = desired);
        Ok(())
    }

    pub(super) async fn handle_cmd(&mut self, cmd: CoreCmd) -> bool {
        match cmd {
            CoreCmd::Start { cmd, reply } => {
                let res = self.do_start_core(cmd).await;
                let _ = reply.send(res);
                false
            }
            CoreCmd::Apply { cmd, reply } => {
                let res = self.do_apply_config(cmd).await;
                let _ = reply.send(res);
                false
            }
            CoreCmd::Stop { reply } => {
                self.restart_at = None;
                self.restart_attempt = 0;
                self.restart_times.clear();
                let res = self.do_stop_core().await;
                let _ = reply.send(res);
                false
            }
            CoreCmd::Restart { reply } => {
                self.restart_at = None;
                self.restart_attempt = 0;
                let res = self.do_restart_core().await;
                let _ = reply.send(res);
                false
            }
            CoreCmd::RestoreActive { reply } => {
                let res = self.launch_active_lkg().await.map_err(|e| {
                    self.service_err(
                        ServiceErrorCode::CoreNotRunning,
                        &format!("restore active failed: {e}"),
                    )
                });
                if let Err(err) = &res {
                    self.restart_at = None;
                    self.restart_attempt = 0;
                    let _ = self.set_desired(false);
                    self.publish(|st| {
                        st.state = ServiceCoreState::Crashed;
                        st.desired_running = false;
                        st.pid = None;
                        st.core_generation = None;
                        st.actual_mixed_port = None;
                        st.actual_controller_port = None;
                        st.version = None;
                        st.last_error = Some(err.message.clone());
                    });
                }
                let _ = reply.send(res);
                false
            }
            CoreCmd::ShutdownForScm { reply } => {
                self.stopping = true;
                self.restart_at = None;
                self.restart_attempt = 0;
                self.restart_times.clear();
                let stop_res = self.stop_running().await;
                let _ = self.state_store.update_persisted(|s| {
                    s.last_exit_clean = stop_res.is_ok();
                });
                match stop_res {
                    Ok(()) => {
                        self.publish(|st| {
                            st.state = ServiceCoreState::Stopped;
                            st.pid = None;
                            st.core_generation = None;
                            st.actual_mixed_port = None;
                            st.actual_controller_port = None;
                            st.version = None;
                        });
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        self.publish(|st| {
                            st.state = ServiceCoreState::Crashed;
                            st.last_error = Some(self.redacted(&e.to_string()));
                        });
                        let _ = reply.send(Err(e));
                    }
                }
                true
            }
        }
    }

    pub(super) fn is_running_healthy_generation(&mut self, generation: Uuid) -> bool {
        let alive = match self.running.as_mut() {
            Some(r) if r.core_generation == generation => matches!(r.child.try_wait(), Ok(None)),
            _ => false,
        };
        alive && self.status().state == ServiceCoreState::Running
    }

    pub(super) async fn stop_running(&mut self) -> Result<(), HostError> {
        *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = None;
        let Some(mut inst) = self.running.take() else {
            return Ok(());
        };
        self.publish(|st| st.state = ServiceCoreState::Stopping);
        self.last_core_generation = Some(inst.core_generation);
        let kill_res = core_manager::runtime::process::kill_and_wait_child(
            &mut inst.child,
            &mut inst.log_task,
            self.options.stop_timeout,
        )
        .await;
        cleanup_launch_files(&self.options.paths.runtime_dir.join("launch"));
        drop(inst.job);
        self.runtime_store
            .unprotect_generation(&inst.config_generation);
        match kill_res {
            Ok(()) => {
                self.publish(|st| {
                    st.state = ServiceCoreState::Stopped;
                    st.pid = None;
                    st.core_generation = None;
                    st.actual_mixed_port = None;
                    st.actual_controller_port = None;
                    st.version = None;
                });
                Ok(())
            }
            Err(e) => {
                let clean = self.redacted(&e);
                self.publish(|st| {
                    st.state = ServiceCoreState::Crashed;
                    st.pid = None;
                    st.last_error = Some(clean.clone());
                });
                Err(HostError::Core(clean))
            }
        }
    }

    pub(super) async fn do_stop_core(&mut self) -> Result<(), ServiceError> {
        self.set_desired(false)
            .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;
        self.stop_running()
            .await
            .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;
        Ok(())
    }

    pub(super) async fn do_restart_core(&mut self) -> Result<(), ServiceError> {
        let has_active = self
            .runtime_store
            .active_generation_path()
            .map_err(|e| {
                self.service_err(ServiceErrorCode::Internal, &format!("verify active: {e}"))
            })?
            .is_some();
        if !has_active {
            return Err(self.service_err(
                ServiceErrorCode::CoreNotRunning,
                "no committed active config to restart",
            ));
        }
        self.restart_at = None;
        self.set_desired(true)
            .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;
        if self.running.is_some() {
            self.publish(|st| st.state = ServiceCoreState::Restarting);
            self.stop_running().await.map_err(|e| {
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("stop before restart failed: {e}"),
                )
            })?;
        }
        match self.launch_active_lkg().await {
            Ok(()) => Ok(()),
            Err(detail) => {
                self.restart_at = None;
                self.restart_attempt = 0;
                let clean = self.redacted(&format!(
                    "manual restart failed to restore committed active config: {detail}"
                ));
                let _ = self.set_desired(false);
                self.publish(|st| {
                    st.state = ServiceCoreState::Crashed;
                    st.desired_running = false;
                    st.pid = None;
                    st.core_generation = None;
                    st.actual_mixed_port = None;
                    st.actual_controller_port = None;
                    st.version = None;
                    st.last_error = Some(clean.clone());
                });
                Err(self.service_err(ServiceErrorCode::Internal, &clean))
            }
        }
    }
}
