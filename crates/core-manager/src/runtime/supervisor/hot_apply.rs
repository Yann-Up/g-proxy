use super::*;
use crate::supervisor::support::ensure_pending_recovery_error_off;
use crate::supervisor::support::finish_without_commit_off;
use crate::supervisor::support::load_runtime_state_off;
use crate::supervisor::support::run_supervisor_blocking;
use crate::supervisor::support::set_recovery_error_off;

impl SupervisorInner {
    pub(super) async fn stop_running_internal(&mut self) -> Result<(), SupervisorError> {
        if let Some(mut inst) = self.running.take() {
            let old_gen = inst.core_generation;
            let old_str = old_gen.to_string();
            let old_pid = inst.pid;
            self.update_status(|s| {
                s.state = CoreState::Stopping {
                    core_generation: old_str.clone(),
                };
                s.last_core_generation = Some(old_str.clone());
                s.pid = Some(old_pid);
            });
            self.emit(
                old_gen,
                CoreRuntimeEventKind::StateChanged(self.read_status().state.clone()),
            );
            match self.kill_and_wait_checked(&mut inst).await {
                Ok(()) => {
                    self.drop_waited_instance(inst);
                    self.emit(old_gen, CoreRuntimeEventKind::Stopped);
                }
                Err(e) => {
                    self.failed_cleanup.push(inst);
                    self.desired_running = false;
                    self.update_status(|s| {
                        s.state = CoreState::Crashed {
                            last_core_generation: Some(old_str.clone()),
                        };
                        s.desired_running = false;
                        s.pid = Some(old_pid);
                    });
                    let _ = self.drain_failed_cleanup().await;
                    return Err(e);
                }
            }
        }
        self.drain_failed_cleanup().await
    }

    pub(super) async fn run_candidate(
        &mut self,
        input: CandidateInput,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        input
            .settings
            .validate()
            .map_err(ConfigError::InvalidSettings)?;
        let state = load_runtime_state_off(self.runtime_store.clone()).await?;
        let previous_active = state.active_config_generation.clone();
        let prev_meta = state.committed_metadata.clone();
        let operation_id = Uuid::new_v4().to_string();

        let can_hot = self.options.hot_reload
            && self.running.is_some()
            && previous_active.is_some()
            && prev_meta
                .as_ref()
                .map(|m| m.actual_controller_port)
                .unwrap_or(0)
                == input.settings.controller_port
            && input.settings.controller_port
                == self
                    .running
                    .as_ref()
                    .map(|r| r.controller_port)
                    .unwrap_or(0);

        if can_hot {
            return self
                .run_hot_candidate(input, previous_active, prev_meta, operation_id, cancel)
                .await;
        }
        self.run_spawn_candidate(input, previous_active, operation_id, cancel)
            .await
    }

    pub(super) async fn run_hot_candidate(
        &mut self,
        input: CandidateInput,
        previous_active: Option<String>,
        _prev_meta: Option<crate::transaction::CommittedMetadata>,
        operation_id: String,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        let (running_mixed, ctrl_port, client, core_gen) = self
            .running
            .as_ref()
            .map(|r| {
                (
                    r.mixed_port,
                    r.controller_port,
                    r.client.clone(),
                    r.core_generation,
                )
            })
            .ok_or(SupervisorError::NotRunning)?;
        let mixed_port = if input.settings.mixed_port == running_mixed {
            running_mixed
        } else {
            let mut excluded = HashSet::new();
            excluded.insert(running_mixed);
            next_free_port_with_retry(input.settings.mixed_port.max(1024), ctrl_port, &excluded)
                .await
                .map_err(|e| SupervisorError::NoAvailablePort {
                    detail: e.to_string(),
                })?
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

        let before_fp = self.runtime_fingerprint(&client).await;

        let apply_outcome = tokio::select! {
            _ = cancel.cancelled() => HotApplyOutcome::Cancelled,
            out = async {
                match timeout(
                    self.options.verify_timeout.max(Duration::from_secs(5)),
                    client.reload_configs(&final_path, true),
                )
                .await
                {
                    Ok(Ok(())) => match self
                        .verify_runtime(
                            &client,
                            core_gen,
                            mixed_port,
                            &input.settings,
                            self.options.verify_timeout,
                            &cancel,
                        )
                        .await
                    {
                        Ok(()) => HotApplyOutcome::Verified,
                        Err(_) if cancel.is_cancelled() => HotApplyOutcome::Cancelled,
                        Err(e) => HotApplyOutcome::VerifyFailed(e.to_string()),
                    },
                    Ok(Err(api_err)) => {
                        if cancel.is_cancelled() {
                            HotApplyOutcome::Cancelled
                        } else if api_err.status().is_some() {
                            HotApplyOutcome::Non2xxRejected(api_err)
                        } else {
                            HotApplyOutcome::TransportOrTimeout(api_err.to_string())
                        }
                    }
                    Err(_) => {
                        if cancel.is_cancelled() {
                            HotApplyOutcome::Cancelled
                        } else {
                            HotApplyOutcome::TransportOrTimeout("PUT /configs timed out".to_string())
                        }
                    }
                }
            } => out,
        };

        match apply_outcome {
            HotApplyOutcome::Verified => {
                if cancel.is_cancelled() || self.check_child_alive(core_gen).is_err() {
                    return self
                        .finish_failed_hot_apply(
                            ApplyFailureKind::Verify,
                            "core became unavailable before commit".to_string(),
                            &HotFailureCtx {
                                before_fp: &before_fp,
                                client: &client,
                                core_gen,
                                operation_id: &operation_id,
                                config_gen: &config_gen,
                                cancelled: false,
                            },
                        )
                        .await;
                }
                let committed = match self.commit_candidate_active(&config_gen).await {
                    Ok(c) => c,
                    Err(e) => {
                        return self
                            .finish_failed_hot_apply(
                                ApplyFailureKind::Verify,
                                format!("state commit failed: {e}"),
                                &HotFailureCtx {
                                    before_fp: &before_fp,
                                    client: &client,
                                    core_gen,
                                    operation_id: &operation_id,
                                    config_gen: &config_gen,
                                    cancelled: false,
                                },
                            )
                            .await;
                    }
                };
                let prune_warning = committed.maintenance_warning.clone();
                self.apply_committed_hot_runtime(&config_gen, mixed_port, ctrl_port, core_gen);
                self.emit(
                    core_gen,
                    CoreRuntimeEventKind::ConfigCommitted {
                        config_generation: config_gen,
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
                Ok(self.read_status())
            }
            HotApplyOutcome::Cancelled => {
                self.finish_failed_hot_apply(
                    ApplyFailureKind::Verify,
                    "apply cancelled by caller".to_string(),
                    &HotFailureCtx {
                        before_fp: &before_fp,
                        client: &client,
                        core_gen,
                        operation_id: &operation_id,
                        config_gen: &config_gen,
                        cancelled: true,
                    },
                )
                .await
            }
            outcome => {
                let mapped = match outcome {
                    HotApplyOutcome::Non2xxRejected(e) => {
                        Some((ApplyFailureKind::Non2xx, e.to_string()))
                    }
                    HotApplyOutcome::TransportOrTimeout(s) => {
                        Some((ApplyFailureKind::Transport, s))
                    }
                    HotApplyOutcome::VerifyFailed(s) => Some((ApplyFailureKind::Verify, s)),
                    HotApplyOutcome::Verified | HotApplyOutcome::Cancelled => None,
                };
                let Some((kind, detail)) = mapped else {
                    return Err(SupervisorError::Unhealthy {
                        detail: "unexpected hot apply outcome".to_string(),
                    });
                };
                self.finish_failed_hot_apply(
                    kind,
                    detail,
                    &HotFailureCtx {
                        before_fp: &before_fp,
                        client: &client,
                        core_gen,
                        operation_id: &operation_id,
                        config_gen: &config_gen,
                        cancelled: false,
                    },
                )
                .await
            }
        }
    }

    pub(super) fn apply_committed_hot_runtime(
        &mut self,
        config_gen: &str,
        mixed_port: u16,
        ctrl_port: u16,
        core_gen: Uuid,
    ) {
        let previous_cfg = if let Some(inst) = self.running.as_mut() {
            let old = std::mem::replace(&mut inst.config_generation, config_gen.to_string());
            inst.mixed_port = mixed_port;
            inst.controller_port = ctrl_port;
            Some(old)
        } else {
            None
        };
        if let Some(old_id) = previous_cfg
            && old_id != config_gen
        {
            self.runtime_store.protect_generation(config_gen);
            self.runtime_store.unprotect_generation(&old_id);
        }
        self.update_status(|s| {
            s.state = CoreState::Running {
                core_generation: core_gen.to_string(),
            };
            s.active_config_generation = Some(config_gen.to_string());
            s.mixed_port = Some(mixed_port);
            s.controller_port = Some(ctrl_port);
            s.last_error = None;
        });
    }

    pub(super) async fn finish_failed_hot_apply(
        &mut self,
        kind: ApplyFailureKind,
        detail: String,
        ctx: &HotFailureCtx<'_>,
    ) -> Result<CoreStatus, SupervisorError> {
        let HotFailureCtx {
            before_fp: _,
            client,
            core_gen,
            operation_id,
            config_gen,
            cancelled,
        } = *ctx;
        let clean_detail = redact_for_error(&detail, &self.local_secret);

        // Direct Reject is only valid for a non-2xx apply that provably left runtime unchanged.
        let unchanged_non2xx = if kind == ApplyFailureKind::Non2xx
            && !cancelled
            && ctx.before_fp.is_some()
            && self.check_child_alive(core_gen).is_ok()
        {
            matches!(self.runtime_fingerprint(client).await, Some(after) if Some(&after) == ctx.before_fp.as_ref())
        } else {
            false
        };

        if unchanged_non2xx {
            let state = finish_without_commit_off(
                self.runtime_store.clone(),
                operation_id.to_string(),
                Some(config_gen.to_string()),
                OperationStatus::Rejected,
                Some(clean_detail.clone()),
            )
            .await?;
            self.update_status(|s| {
                s.active_config_generation = state.active_config_generation;
                s.last_error = Some(clean_detail.clone());
            });
            self.emit(
                core_gen,
                CoreRuntimeEventKind::ConfigRejected {
                    error: clean_detail.clone(),
                },
            );
            return Err(SupervisorError::Unhealthy {
                detail: format!("candidate rejected; last-known-good preserved: {clean_detail}"),
            });
        }

        // Partial effect, transport ambiguity, or post-204 verify failure: must restore previous active.
        let rb_cancel = CancellationToken::new();
        match self.rollback_previous_runtime(core_gen, &rb_cancel).await {
            Ok(current_core_gen) => {
                let state = finish_without_commit_off(
                    self.runtime_store.clone(),
                    operation_id.to_string(),
                    Some(config_gen.to_string()),
                    OperationStatus::RolledBack,
                    Some(clean_detail.clone()),
                )
                .await?;
                let running_fields = self.running.as_ref().map(|r| {
                    (
                        r.pid,
                        r.mixed_port,
                        r.controller_port,
                        r.core_generation.to_string(),
                    )
                });
                self.update_status(|s| {
                    s.state = CoreState::Running {
                        core_generation: running_fields
                            .as_ref()
                            .map(|f| f.3.clone())
                            .unwrap_or_else(|| current_core_gen.to_string()),
                    };
                    s.active_config_generation = state.active_config_generation.clone();
                    if let Some((pid, mixed, ctrl, _)) = &running_fields {
                        s.pid = Some(*pid);
                        s.mixed_port = Some(*mixed);
                        s.controller_port = Some(*ctrl);
                    }
                    s.last_error = Some(clean_detail.clone());
                });
                self.emit(
                    current_core_gen,
                    CoreRuntimeEventKind::ConfigRolledBack {
                        error: clean_detail.clone(),
                    },
                );
                if cancelled {
                    Err(SupervisorError::Cancelled)
                } else {
                    Err(SupervisorError::Unhealthy {
                        detail: format!(
                            "candidate failed and was rolled back to last-known-good: {clean_detail}"
                        ),
                    })
                }
            }
            Err(rb_err) => {
                let msg = format!("{clean_detail}; rollback failed: {rb_err}");
                set_recovery_error_off(
                    self.runtime_store.clone(),
                    config_gen.to_string(),
                    msg.to_string(),
                )
                .await;
                self.mark_crashed(core_gen, &msg);
                Err(SupervisorError::Crashed { detail: msg })
            }
        }
    }

    pub(super) async fn runtime_fingerprint(&self, client: &LocalTransport) -> Option<String> {
        let cfg = timeout(Duration::from_secs(3), client.configs())
            .await
            .ok()?
            .ok()?;
        let mut proxies = timeout(Duration::from_secs(3), client.proxies())
            .await
            .ok()?
            .ok()?;
        for p in proxies.proxies.values_mut() {
            p.history.clear();
        }
        let rules = timeout(Duration::from_secs(3), client.rules())
            .await
            .ok()?
            .ok()?;
        serde_json::to_string(&(&cfg, &proxies, &rules)).ok()
    }

    pub(super) fn mark_crashed(&mut self, core_gen: Uuid, detail: &str) {
        let clean = redact_for_error(detail, &self.local_secret);
        let core_str = core_gen.to_string();
        self.restart_at = None;
        self.restart_attempt = 0;
        self.restart_cancel = None;
        self.desired_running = false;
        self.update_status(|s| {
            s.state = CoreState::Crashed {
                last_core_generation: Some(core_str.clone()),
            };
            s.desired_running = false;
            s.pid = self.failed_cleanup.last().map(|i| i.pid);
            s.last_error = Some(clean.clone());
        });
        self.emit(core_gen, CoreRuntimeEventKind::Crashed { error: clean });
    }

    pub(super) async fn handle_auto_restart_cancelled(&mut self) {
        if self.restart_at.is_none() {
            return;
        }
        self.restart_at = None;
        self.restart_attempt = 0;
        self.restart_cancel = None;
        self.desired_running = false;
        self.restore_status_after_cancel().await;
    }

    pub(super) async fn handle_backoff_elapsed(&mut self) {
        self.restart_at = None;
        let Some(token) = self.restart_cancel.take() else {
            return;
        };
        if token.is_cancelled() || !self.desired_running {
            self.restart_attempt = 0;
            self.desired_running = false;
            self.restore_status_after_cancel().await;
            return;
        }

        let origin_gen = self.restart_origin_gen;
        match self
            .restart_committed_active_policy(token.clone(), false)
            .await
        {
            Ok(_) => {
                self.restart_attempt = 0;
            }
            Err(SupervisorError::Cancelled) => {
                self.restart_attempt = 0;
                self.desired_running = false;
                self.restore_status_after_cancel().await;
            }
            Err(err) => {
                if token.is_cancelled() || !self.desired_running {
                    self.restart_attempt = 0;
                    self.desired_running = false;
                    self.restore_status_after_cancel().await;
                    return;
                }
                if matches!(self.read_status().state, CoreState::Crashed { .. }) {
                    self.restart_at = None;
                    self.restart_cancel = None;
                    return;
                }
                let max_backoff_attempts =
                    u32::try_from(self.options.restart_backoffs.len().max(1)).unwrap_or(u32::MAX);
                if self.restart_attempt < max_backoff_attempts {
                    let tail = err.to_string();
                    self.schedule_crash_backoff(origin_gen, &tail);
                } else {
                    ensure_pending_recovery_error_off(self.runtime_store.clone(), err.to_string())
                        .await;
                    self.mark_crashed(origin_gen, &err.to_string());
                }
            }
        }
    }
}
