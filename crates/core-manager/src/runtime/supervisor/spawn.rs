use super::*;
use crate::supervisor::support::finish_without_commit_off;
use crate::supervisor::support::kill_and_wait;
use crate::supervisor::support::load_runtime_state_off;
use crate::supervisor::support::run_supervisor_blocking;
use crate::supervisor::support::set_recovery_error_off;
use crate::supervisor::types::CounterKind;

impl SupervisorInner {
    pub(super) fn check_child_alive(&mut self, expected: Uuid) -> Result<(), SupervisorError> {
        match self.running.as_mut() {
            Some(inst) if inst.core_generation == expected => match inst.child.try_wait() {
                Ok(None) => Ok(()),
                Ok(Some(status)) => Err(SupervisorError::Unhealthy {
                    detail: format!("core exited with status {status}"),
                }),
                Err(e) => Err(SupervisorError::Unhealthy {
                    detail: format!("core try_wait failed: {e}"),
                }),
            },
            _ => Err(SupervisorError::Unhealthy {
                detail: "core_generation is no longer current".to_string(),
            }),
        }
    }

    pub(super) async fn kill_and_wait_checked(
        &self,
        inst: &mut RunningInstance,
    ) -> Result<(), SupervisorError> {
        // Already-exited children only need reaping; simulated stop timeouts must not block that.
        if matches!(inst.child.try_wait(), Ok(Some(_))) {
            return kill_and_wait(inst, self.options.stop_timeout).await;
        }
        if fault_counter_hit(&self.options, CounterKind::StopWaitTimeouts) {
            return Err(SupervisorError::CleanupFailed {
                detail: "injected stop wait timeout (test fault hook)".to_string(),
            });
        }
        kill_and_wait(inst, self.options.stop_timeout).await
    }

    pub(super) async fn rollback_previous_runtime(
        &mut self,
        expected_core_gen: Uuid,
        cancel: &CancellationToken,
    ) -> Result<Uuid, SupervisorError> {
        let runtime_store_for_rollback = self.runtime_store.clone();
        let (prev_active, prev_meta, prev_path) = run_supervisor_blocking(
            move || -> Result<(String, crate::transaction::CommittedMetadata, PathBuf), SupervisorError> {
                let prev_state = runtime_store_for_rollback.load_state()?;
                let prev_active = prev_state
                    .active_config_generation
                    .clone()
                    .ok_or(SupervisorError::NotRunning)?;
                let prev_sha = prev_state.active_config_sha256.clone().unwrap_or_default();
                let prev_meta = prev_state
                    .committed_metadata
                    .clone()
                    .ok_or(SupervisorError::Runtime(
                        crate::error::RuntimeError::PendingMismatch,
                    ))?;
                let prev_path = runtime_store_for_rollback.verify_generation(&prev_active, &prev_sha)?;
                Ok((prev_active, prev_meta, prev_path))
            },
        )
        .await?;
        let prev_mixed = prev_meta.actual_mixed_port;
        let prev_ctrl = prev_meta.actual_controller_port;

        let can_reload_in_place = self.check_child_alive(expected_core_gen).is_ok()
            && self
                .running
                .as_ref()
                .map(|r| r.core_generation == expected_core_gen && r.controller_port == prev_ctrl)
                .unwrap_or(false);
        if can_reload_in_place && let Some(running) = self.running.as_ref() {
            let client = running.client.clone();
            if matches!(
                timeout(
                    self.options.verify_timeout.max(Duration::from_secs(5)),
                    client.reload_configs(&prev_path, true),
                )
                .await,
                Ok(Ok(()))
            ) && self
                .verify_runtime(
                    &client,
                    expected_core_gen,
                    prev_mixed,
                    &prev_meta.core_settings_snapshot,
                    self.options.verify_timeout.max(Duration::from_secs(5)),
                    cancel,
                )
                .await
                .is_ok()
            {
                if let Some(inst) = self.running.as_mut() {
                    inst.config_generation = prev_active.clone();
                    inst.mixed_port = prev_mixed;
                }
                self.update_status(|s| {
                    s.active_config_generation = Some(prev_active.clone());
                    s.mixed_port = Some(prev_mixed);
                    s.controller_port = Some(prev_ctrl);
                });
                return Ok(expected_core_gen);
            }
        }

        // Controller changed, process died, or rollback reload failed: kill + wait then restart previous active.
        self.stop_running_internal().await?;
        let st = self.restart_committed_active(cancel.clone()).await?;
        Ok(st
            .last_core_generation
            .and_then(|g| g.parse::<Uuid>().ok())
            .unwrap_or(expected_core_gen))
    }

    pub(super) async fn run_spawn_candidate(
        &mut self,
        input: CandidateInput,
        previous_active: Option<String>,
        operation_id: String,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        let mut failed_ports = HashSet::new();
        let max_attempts = self.max_attempts();
        let mut last_error: Option<String> = None;
        let mut last_core_gen = Uuid::new_v4();

        for attempt in 0..max_attempts {
            if cancel.is_cancelled() {
                let _ = finish_without_commit_off(
                    self.runtime_store.clone(),
                    operation_id.clone(),
                    None,
                    OperationStatus::Failed,
                    None,
                )
                .await;
                self.restore_status_after_cancel().await;
                return Err(SupervisorError::Cancelled);
            }
            let (mixed_port, ctrl_port) = match select_port_pair_async(
                input.settings.mixed_port,
                input.settings.controller_port,
                failed_ports.clone(),
            )
            .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    let msg = format!("port selection failed: {e}");
                    if let Ok(st) = load_runtime_state_off(self.runtime_store.clone()).await
                        && let Some(p) = st.pending
                    {
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            p.config_generation.to_string(),
                            msg.to_string(),
                        )
                        .await;
                    }
                    self.desired_running = false;
                    self.mark_crashed(last_core_gen, &msg);
                    return Err(SupervisorError::NoAvailablePort { detail: msg });
                }
            };
            let mut attempt_settings = input.settings.clone();
            attempt_settings.mixed_port = mixed_port;
            attempt_settings.controller_port = ctrl_port;
            let source_yaml = input.source_yaml.clone();
            let global_merge_yaml = input.global_merge_yaml.clone();
            let merge_yaml = input.merge_yaml.clone();
            let runtime_store = self.runtime_store.clone();
            let local_secret = self.local_secret.clone();
            let pending_op_id = operation_id.clone();
            let prev_active_for_task = previous_active.clone();
            let profile_id_for_task = input.profile_id.clone();
            let source_rev_for_task = input.source_revision.clone();
            let settings_rev_for_task = input.settings_revision;
            let op_seq_for_task = input.op_seq;
            let settings_snap_for_pending = input.settings.clone();
            #[cfg(test)]
            let probe_hook = self.options.fault_hooks.candidate_prep_probe.clone();
            let (config_gen, final_path) =
                run_supervisor_blocking(move || -> Result<(String, PathBuf), SupervisorError> {
                    let (semantic, _notices, merge_hash) =
                        crate::merge::generate_semantic_candidate_with_layers(
                            source_yaml.as_deref(),
                            global_merge_yaml.as_deref(),
                            merge_yaml.as_deref(),
                            &attempt_settings,
                            &ParseLimits::default(),
                        )?;
                    let final_bytes = inject_host_runtime(&semantic, ctrl_port, &local_secret)?;
                    let (config_gen, final_path, sha) =
                        runtime_store.prepare_generation_files(&semantic, &final_bytes)?;
                    let pending = PendingOperation {
                        operation_id: pending_op_id,
                        op_seq: op_seq_for_task,
                        config_generation: config_gen.clone(),
                        previous_active: prev_active_for_task,
                        config_sha256: sha,
                        profile_id: profile_id_for_task,
                        source_revision: source_rev_for_task,
                        settings_revision: settings_rev_for_task,
                        core_settings_snapshot: settings_snap_for_pending,
                        actual_mixed_port: mixed_port,
                        actual_controller_port: ctrl_port,
                        merge_hash,
                        recovery_error: None,
                    };
                    runtime_store.begin_applying(pending)?;
                    #[cfg(test)]
                    invoke_candidate_prep_probe(&probe_hook);
                    Ok((config_gen, final_path))
                })
                .await?;

            if let Err(e) = self.stop_running_internal().await {
                let msg = e.to_string();
                set_recovery_error_off(
                    self.runtime_store.clone(),
                    config_gen.to_string(),
                    msg.to_string(),
                )
                .await;
                return Err(e);
            }

            let core_gen = Uuid::new_v4();
            last_core_gen = core_gen;
            self.update_status(|s| {
                s.state = CoreState::Starting {
                    core_generation: core_gen.to_string(),
                };
                s.desired_running = true;
                s.last_core_generation = Some(core_gen.to_string());
            });
            self.emit(
                core_gen,
                CoreRuntimeEventKind::StateChanged(self.read_status().state.clone()),
            );

            match self
                .spawn_and_ready(&SpawnSpec {
                    final_path: &final_path,
                    mixed_port,
                    ctrl_port,
                    expected: &input.settings,
                    config_generation: &config_gen,
                    core_gen,
                    cancel: &cancel,
                })
                .await
            {
                Ok(inst) => {
                    if cancel.is_cancelled() {
                        let mut inst = inst;
                        if self.kill_and_wait_checked(&mut inst).await.is_ok() {
                            self.drop_waited_instance(inst);
                            let _ = finish_without_commit_off(
                                self.runtime_store.clone(),
                                operation_id.clone(),
                                Some(config_gen.clone()),
                                OperationStatus::Failed,
                                Some("start cancelled after spawn".to_string()),
                            )
                            .await;
                            self.restore_status_after_cancel().await;
                            return Err(SupervisorError::Cancelled);
                        }
                        self.failed_cleanup.push(inst);
                        let msg =
                            "start cancelled but candidate child wait was unconfirmed".to_string();
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            config_gen.to_string(),
                            msg.to_string(),
                        )
                        .await;
                        self.desired_running = false;
                        self.mark_crashed(core_gen, &msg);
                        return Err(SupervisorError::Crashed { detail: msg });
                    }
                    let committed = match self.commit_candidate_active(&config_gen).await {
                        Ok(c) => c,
                        Err(e) => {
                            return self.handle_pre_commit_failure(&config_gen, inst, e).await;
                        }
                    };
                    let prune_warning = committed.maintenance_warning.clone();
                    let mixed_port = inst.mixed_port;
                    let ctrl_port = inst.controller_port;
                    // Point of no return: install verified running instance before metadata writes.
                    self.install_running_instance(inst, &committed, true);
                    self.emit(
                        core_gen,
                        CoreRuntimeEventKind::ConfigCommitted {
                            config_generation: config_gen.clone(),
                        },
                    );
                    self.apply_post_commit_metadata(PostCommitMeta {
                        snapshot: &input.settings,
                        actual_mixed: mixed_port,
                        actual_ctrl: ctrl_port,
                        profile_id: input.profile_id.as_deref(),
                        source_revision: input.source_revision.as_deref(),
                        prune_warning,
                    })
                    .await;
                    return Ok(self.read_status());
                }
                Err(err) => {
                    last_error = Some(err.error.to_string());
                    // Check cleanup failure BEFORE cancellation: never clear pending or hide Crashed.
                    if err.cleanup_failed || !self.failed_cleanup.is_empty() {
                        let msg = format!(
                            "candidate cleanup incomplete; refusing replacement spawn and retaining pending: {}",
                            err.error
                        );
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            config_gen.to_string(),
                            msg.to_string(),
                        )
                        .await;
                        self.desired_running = false;
                        self.mark_crashed(core_gen, &msg);
                        return Err(SupervisorError::Crashed { detail: msg });
                    }
                    if err.cancelled || cancel.is_cancelled() {
                        let _ = finish_without_commit_off(
                            self.runtime_store.clone(),
                            operation_id.clone(),
                            Some(config_gen.clone()),
                            OperationStatus::Failed,
                            None,
                        )
                        .await;
                        self.restore_status_after_cancel().await;
                        return Err(SupervisorError::Cancelled);
                    }
                    if err.retryable_port && attempt + 1 < max_attempts {
                        failed_ports.insert(mixed_port);
                        failed_ports.insert(ctrl_port);
                        let d = self
                            .options
                            .readiness_interval
                            .min(Duration::from_millis(500));
                        tokio::select! {
                            _ = sleep(d) => {}
                            _ = cancel.cancelled() => {
                                let _ = finish_without_commit_off(
                                    self.runtime_store.clone(),
                                    operation_id.clone(),
                                    Some(config_gen.clone()),
                                    OperationStatus::Failed,
                                    None,
                                )
                                .await;
                                self.restore_status_after_cancel().await;
                                return Err(SupervisorError::Cancelled);
                            }
                        }
                        continue;
                    }

                    // Non-port-retryable failure or attempts exhausted.
                    if previous_active.is_some() {
                        match self.restart_committed_active(cancel.clone()).await {
                            Ok(_) => {
                                finish_without_commit_off(
                                    self.runtime_store.clone(),
                                    operation_id.clone(),
                                    Some(config_gen.clone()),
                                    OperationStatus::RolledBack,
                                    last_error.clone(),
                                )
                                .await?;
                                return Err(SupervisorError::StartupFailed {
                                    attempts: attempt + 1,
                                    detail: format!(
                                        "candidate failed; restored previous active: {}",
                                        last_error.clone().unwrap_or_default()
                                    ),
                                });
                            }
                            Err(restore_err) => {
                                let msg = format!(
                                    "{}; restore of previous active failed: {}",
                                    last_error.clone().unwrap_or_default(),
                                    restore_err
                                );
                                set_recovery_error_off(
                                    self.runtime_store.clone(),
                                    config_gen.to_string(),
                                    msg.to_string(),
                                )
                                .await;
                                self.mark_crashed(core_gen, &msg);
                                return Err(SupervisorError::Crashed { detail: msg });
                            }
                        }
                    } else {
                        let msg = last_error
                            .clone()
                            .unwrap_or_else(|| "bootstrap failed".to_string());
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            config_gen.to_string(),
                            msg.to_string(),
                        )
                        .await;
                        self.mark_crashed(core_gen, &msg);
                        return Err(SupervisorError::Crashed { detail: msg });
                    }
                }
            }
        }

        let detail = last_error.unwrap_or_else(|| "no candidate attempts ran".to_string());
        self.mark_crashed(last_core_gen, &detail);
        Err(SupervisorError::Crashed { detail })
    }

    pub(super) async fn verify_runtime(
        &mut self,
        client: &LocalTransport,
        core_gen: Uuid,
        expected_mixed_port: u16,
        settings: &CoreSettingsSnapshot,
        verify_timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<(), SupervisorError> {
        let deadline = Instant::now() + verify_timeout;
        loop {
            if cancel.is_cancelled() {
                return Err(SupervisorError::Cancelled);
            }
            if let Some(running) = self.running.as_ref()
                && running.core_generation == core_gen
            {
                self.check_child_alive(core_gen)?;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SupervisorError::Unhealthy {
                    detail: "configuration verify timed out".to_string(),
                });
            }
            let probe_budget = PROBE_REQUEST_TIMEOUT.min(remaining);
            let version_ok = matches!(timeout(probe_budget, client.version()).await, Ok(Ok(_)));
            if version_ok && let Ok(Ok(configs)) = timeout(probe_budget, client.configs()).await {
                let ports_match = configs.mixed_port == expected_mixed_port;
                let mode_match = configs.mode.eq_ignore_ascii_case(&settings.mode);
                let lan_match = configs.allow_lan == settings.allow_lan;
                if ports_match && mode_match && lan_match && !configs.tun.enable {
                    return Ok(());
                }
            }
            let step = self
                .options
                .readiness_interval
                .min(deadline.saturating_duration_since(Instant::now()));
            if !step.is_zero() {
                tokio::select! {
                    _ = sleep(step) => {}
                    _ = cancel.cancelled() => return Err(SupervisorError::Cancelled),
                }
            }
        }
    }

    pub(super) async fn cleanup_failed_spawn(&mut self, mut inst: RunningInstance) -> bool {
        if self.kill_and_wait_checked(&mut inst).await.is_ok() {
            self.drop_waited_instance(inst);
            true
        } else {
            self.failed_cleanup.push(inst);
            false
        }
    }

    pub(super) async fn handle_unexpected_exit(
        &mut self,
        exit_res: std::io::Result<std::process::ExitStatus>,
    ) {
        let Some(mut inst) = self.running.take() else {
            return;
        };
        let old_gen = inst.core_generation;
        let old_str = old_gen.to_string();
        let code = exit_res.ok().and_then(|s| s.code());
        let _ = timeout(Duration::from_millis(400), &mut inst.log_task).await;
        let log_tail = inst.logs.summary(30);
        // Child has been waited on; unprotect its generation and close Job after wait.
        self.drop_waited_instance(inst);

        self.emit(old_gen, CoreRuntimeEventKind::Exited { code });
        self.update_status(|s| {
            s.last_core_generation = Some(old_str.clone());
            s.pid = None;
            s.version = None;
        });

        self.restart_at = None;
        self.restart_cancel = None;
        if !self.desired_running || !self.options.auto_restart {
            self.desired_running = false;
            let detail = format!("core exited (code {code:?}): {log_tail}");
            self.mark_crashed(old_gen, &detail);
            return;
        }

        self.restart_origin_gen = old_gen;
        self.restart_attempt = 0;
        self.schedule_crash_backoff(old_gen, &log_tail);
    }
}
