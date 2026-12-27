use super::*;
use crate::supervisor::support::ensure_pending_recovery_error_off;
use crate::supervisor::support::final_bytes_with_ports;
use crate::supervisor::support::load_runtime_state_off;
use crate::supervisor::support::run_supervisor_blocking;
use crate::supervisor::support::set_recovery_error_off;
use crate::supervisor::types::CounterKind;

impl SupervisorInner {
    pub(super) async fn finalize_successful_restart_pending(&mut self) {
        let runtime_store = self.runtime_store.clone();
        let cleared = run_supervisor_blocking(move || -> Result<_, SupervisorError> {
            Ok(runtime_store.clear_pending_after_verified_recovery()?)
        })
        .await;
        if let Ok(state) = cleared {
            let active_gen = state.active_config_generation;
            self.update_status(|s| {
                s.active_config_generation = active_gen;
                s.desired_running = true;
            });
        } else {
            self.update_status(|s| {
                s.desired_running = true;
            });
        }
    }

    pub(super) async fn finalize_manual_recovery(
        &mut self,
        result: Result<CoreStatus, SupervisorError>,
    ) -> Result<CoreStatus, SupervisorError> {
        match result {
            Ok(_) => {
                let runtime_store = self.runtime_store.clone();
                let cleared = run_supervisor_blocking(move || -> Result<_, SupervisorError> {
                    Ok(runtime_store.clear_pending_after_verified_recovery()?)
                })
                .await;
                if let Ok(state) = cleared {
                    let active_gen = state.active_config_generation;
                    self.update_status(|s| {
                        s.active_config_generation = active_gen;
                        s.desired_running = true;
                    });
                } else {
                    self.update_status(|s| {
                        s.desired_running = true;
                    });
                }
                Ok(self.read_status())
            }
            Err(err) => {
                if !matches!(err, SupervisorError::Cancelled) {
                    let running_restored =
                        matches!(self.read_status().state, CoreState::Running { .. })
                            && self.running.is_some();
                    if !running_restored {
                        // Genuine failed recovery: keep/recreate pending recovery_error and Crashed.
                        let clean = redact_for_error(&err.to_string(), &self.local_secret);
                        ensure_pending_recovery_error_off(
                            self.runtime_store.clone(),
                            clean.clone(),
                        )
                        .await;
                        let last_core = self.read_status().last_core_generation;
                        self.update_status(|s| {
                            s.state = CoreState::Crashed {
                                last_core_generation: last_core.clone(),
                            };
                            s.desired_running = false;
                            s.last_error = Some(clean.clone());
                        });
                    }
                }
                Err(err)
            }
        }
    }

    pub(super) async fn restart_or_bootstrap(
        &mut self,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        let has_active = load_runtime_state_off(self.runtime_store.clone())
            .await?
            .active_config_generation
            .is_some();
        if has_active {
            self.restart_committed_active(cancel).await
        } else {
            let settings = self.settings_snapshot_fallback();
            self.run_candidate(CandidateInput::bootstrap(settings), cancel)
                .await
        }
    }

    pub(super) async fn restart_committed_active(
        &mut self,
        cancel: CancellationToken,
    ) -> Result<CoreStatus, SupervisorError> {
        self.restart_committed_active_policy(cancel, true).await
    }

    pub(super) async fn restart_committed_active_policy(
        &mut self,
        cancel: CancellationToken,
        mark_failure: bool,
    ) -> Result<CoreStatus, SupervisorError> {
        if let Err(e) = self.stop_running_internal().await {
            self.desired_running = false;
            self.update_status(|s| {
                s.state = CoreState::Crashed {
                    last_core_generation: self
                        .failed_cleanup
                        .last()
                        .map(|i| i.core_generation.to_string())
                        .or_else(|| s.last_core_generation.clone()),
                };
                s.desired_running = false;
            });
            return Err(e);
        }
        let runtime_store_for_restart = self.runtime_store.clone();
        let (active_gen, active_path, committed_bytes, meta) = run_supervisor_blocking(
            move || -> Result<(String, PathBuf, Vec<u8>, Option<crate::transaction::CommittedMetadata>), SupervisorError> {
                let state = runtime_store_for_restart.load_state()?;
                let active_gen = state
                    .active_config_generation
                    .clone()
                    .ok_or(SupervisorError::NotRunning)?;
                let sha = state.active_config_sha256.clone().unwrap_or_default();
                let active_path = runtime_store_for_restart.verify_generation(&active_gen, &sha)?;
                let committed_bytes = runtime_store_for_restart.read_generation(&active_gen)?;
                let meta = state.committed_metadata.clone();
                Ok((active_gen, active_path, committed_bytes, meta))
            },
        )
        .await?;
        let requested_mixed = meta
            .as_ref()
            .map(|m| m.actual_mixed_port)
            .unwrap_or_else(|| self.settings_snapshot_fallback().mixed_port);
        let requested_ctrl = meta
            .as_ref()
            .map(|m| m.actual_controller_port)
            .unwrap_or_else(|| self.settings_snapshot_fallback().controller_port);
        let expected_snapshot = meta
            .as_ref()
            .map(|m| m.core_settings_snapshot.clone())
            .unwrap_or_else(|| self.settings_snapshot_fallback());

        let mut failed_ports = HashSet::new();
        let max_attempts = self.max_attempts();
        let mut last_detail = String::from("committed active start failed");
        let mut last_core_gen = Uuid::new_v4();
        let mut last_gen_for_recovery = active_gen.clone();
        let mut pending_op: Option<(String, String)> = None;

        for attempt in 0..max_attempts {
            if cancel.is_cancelled() {
                return Err(self.cancel_restart_cleanup(&mut pending_op).await);
            }
            let (mixed_port, ctrl_port) =
                match select_port_pair_async(requested_mixed, requested_ctrl, failed_ports.clone())
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        last_detail = format!("port selection failed: {e}");
                        break;
                    }
                };
            let ports_unchanged = mixed_port == requested_mixed && ctrl_port == requested_ctrl;

            let (gen_for_spawn, final_path, is_new_config) = if ports_unchanged {
                (active_gen.clone(), active_path.clone(), false)
            } else {
                let runtime_store_for_port = self.runtime_store.clone();
                let committed_for_port = committed_bytes.clone();
                let secret_for_port = self.local_secret.clone();
                let meta_for_port = meta.clone();
                let active_for_port = active_gen.clone();
                let expected_for_port = expected_snapshot.clone();
                let (port_op_id, new_gen, path) = run_supervisor_blocking(
                    move || -> Result<(String, String, PathBuf), SupervisorError> {
                        let (semantic, final_bytes) = final_bytes_with_ports(
                            &committed_for_port,
                            mixed_port,
                            ctrl_port,
                            &secret_for_port,
                        )?;
                        let (new_gen, path, new_sha) = runtime_store_for_port
                            .prepare_generation_files(&semantic, &final_bytes)?;
                        // Port-only recovery preserves all prior committed identity metadata.
                        let port_op_id = Uuid::new_v4().to_string();
                        let pending = PendingOperation {
                            operation_id: port_op_id.clone(),
                            op_seq: meta_for_port.as_ref().map(|m| m.op_seq).unwrap_or(1),
                            config_generation: new_gen.clone(),
                            previous_active: Some(active_for_port),
                            config_sha256: new_sha,
                            profile_id: meta_for_port.as_ref().and_then(|m| m.profile_id.clone()),
                            source_revision: meta_for_port
                                .as_ref()
                                .and_then(|m| m.source_revision.clone()),
                            settings_revision: meta_for_port
                                .as_ref()
                                .map(|m| m.settings_revision)
                                .unwrap_or(0),
                            core_settings_snapshot: meta_for_port
                                .as_ref()
                                .map(|m| m.core_settings_snapshot.clone())
                                .unwrap_or(expected_for_port),
                            actual_mixed_port: mixed_port,
                            actual_controller_port: ctrl_port,
                            merge_hash: meta_for_port.as_ref().and_then(|m| m.merge_hash.clone()),
                            recovery_error: None,
                        };
                        runtime_store_for_port.begin_applying(pending)?;
                        Ok((port_op_id, new_gen, path))
                    },
                )
                .await?;
                pending_op = Some((port_op_id, new_gen.clone()));
                (new_gen, path, true)
            };

            let core_gen = Uuid::new_v4();
            last_core_gen = core_gen;
            last_gen_for_recovery = gen_for_spawn.clone();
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

            if !self.failed_cleanup.is_empty()
                && let Err(e) = self.drain_failed_cleanup().await
            {
                set_recovery_error_off(
                    self.runtime_store.clone(),
                    gen_for_spawn.clone(),
                    e.to_string(),
                )
                .await;
                return Err(SupervisorError::StartupFailed {
                    attempts: attempt + 1,
                    detail: e.to_string(),
                });
            }
            match self
                .spawn_and_ready(&SpawnSpec {
                    final_path: &final_path,
                    mixed_port,
                    ctrl_port,
                    expected: &expected_snapshot,
                    config_generation: &gen_for_spawn,
                    core_gen,
                    cancel: &cancel,
                })
                .await
            {
                Ok(mut inst) => {
                    if cancel.is_cancelled() {
                        let clean = self.cleanup_failed_spawn(inst).await;
                        if !clean || !self.failed_cleanup.is_empty() {
                            let msg =
                                "cancelled restart candidate cleanup was unconfirmed".to_string();
                            set_recovery_error_off(
                                self.runtime_store.clone(),
                                gen_for_spawn.to_string(),
                                msg.to_string(),
                            )
                            .await;
                            self.desired_running = false;
                            self.mark_crashed(core_gen, &msg);
                            return Err(SupervisorError::Crashed { detail: msg });
                        }
                        return Err(self.cancel_restart_cleanup(&mut pending_op).await);
                    }
                    inst.mixed_port = mixed_port;
                    inst.controller_port = ctrl_port;
                    if is_new_config {
                        let committed = match self.commit_candidate_active(&gen_for_spawn).await {
                            Ok(c) => c,
                            Err(e) => {
                                return self
                                    .handle_pre_commit_failure(&gen_for_spawn, inst, e)
                                    .await;
                            }
                        };
                        let prune_warning = committed.maintenance_warning.clone();
                        self.install_running_instance(inst, &committed, true);
                        self.apply_post_commit_metadata(PostCommitMeta {
                            snapshot: &expected_snapshot,
                            actual_mixed: mixed_port,
                            actual_ctrl: ctrl_port,
                            profile_id: meta.as_ref().and_then(|m| m.profile_id.as_deref()),
                            source_revision: meta
                                .as_ref()
                                .and_then(|m| m.source_revision.as_deref()),
                            prune_warning,
                        })
                        .await;
                    } else {
                        let committed = load_runtime_state_off(self.runtime_store.clone()).await?;
                        self.install_running_instance(inst, &committed, true);
                        self.apply_post_commit_metadata(PostCommitMeta {
                            snapshot: &expected_snapshot,
                            actual_mixed: mixed_port,
                            actual_ctrl: ctrl_port,
                            profile_id: meta.as_ref().and_then(|m| m.profile_id.as_deref()),
                            source_revision: meta
                                .as_ref()
                                .and_then(|m| m.source_revision.as_deref()),
                            prune_warning: None,
                        })
                        .await;
                    }
                    return Ok(self.read_status());
                }
                Err(err) => {
                    last_detail = err.error.to_string();
                    if err.cleanup_failed || !self.failed_cleanup.is_empty() {
                        last_detail = format!(
                            "failed candidate cleanup incomplete; refusing replacement spawn: {}",
                            err.error
                        );
                        set_recovery_error_off(
                            self.runtime_store.clone(),
                            gen_for_spawn.to_string(),
                            last_detail.to_string(),
                        )
                        .await;
                        break;
                    }
                    if err.cancelled || cancel.is_cancelled() {
                        return Err(self.cancel_restart_cleanup(&mut pending_op).await);
                    }
                    if err.retryable_port && attempt + 1 < max_attempts {
                        failed_ports.insert(mixed_port);
                        failed_ports.insert(ctrl_port);
                        tokio::select! {
                            _ = sleep(self.options.readiness_interval.min(Duration::from_millis(500))) => {}
                            _ = cancel.cancelled() => {
                                return Err(self.cancel_restart_cleanup(&mut pending_op).await);
                            }
                        }
                        continue;
                    }
                    break;
                }
            }
        }
        if mark_failure {
            set_recovery_error_off(
                self.runtime_store.clone(),
                last_gen_for_recovery.to_string(),
                last_detail.to_string(),
            )
            .await;
            self.mark_crashed(last_core_gen, &last_detail);
        }
        Err(SupervisorError::StartupFailed {
            attempts: max_attempts,
            detail: last_detail,
        })
    }

    pub(super) fn settings_snapshot_fallback(&self) -> CoreSettingsSnapshot {
        self.settings_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn install_running_instance(
        &mut self,
        inst: RunningInstance,
        committed: &crate::transaction::RuntimeState,
        desired_running: bool,
    ) -> CoreStatus {
        let core_gen_str = inst.core_generation.to_string();
        let pid = inst.pid;
        let mixed = inst.mixed_port;
        let ctrl = inst.controller_port;
        let version = inst.version.clone();
        let log_buf = inst.logs.clone();
        let core_uuid = inst.core_generation;
        *self.logs_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(log_buf);
        self.running = Some(inst);
        let status = self.update_status(|s| {
            s.state = CoreState::Running {
                core_generation: core_gen_str.clone(),
            };
            s.desired_running = desired_running;
            s.last_core_generation = Some(core_gen_str.clone());
            s.active_config_generation = committed.active_config_generation.clone();
            s.pid = Some(pid);
            s.mixed_port = Some(mixed);
            s.controller_port = Some(ctrl);
            s.version = Some(version.clone());
            s.last_error = None;
        });
        self.emit(
            core_uuid,
            CoreRuntimeEventKind::StateChanged(status.state.clone()),
        );
        self.emit(core_uuid, CoreRuntimeEventKind::Started { version });
        status
    }

    pub(super) async fn commit_candidate_active(
        &mut self,
        config_generation: &str,
    ) -> Result<crate::transaction::RuntimeState, crate::error::RuntimeError> {
        let options = self.options.clone();
        let paths = self.paths.clone();
        let paths_for_err = paths.clone();
        let runtime_store = self.runtime_store.clone();
        let config_gen = config_generation.to_string();
        tokio::task::spawn_blocking(move || -> Result<_, crate::error::RuntimeError> {
            if fault_counter_hit(&options, CounterKind::StateCommitFailures) {
                return Err(crate::error::RuntimeError::Store(
                    crate::error::StoreError::io(
                        "write runtime state.json (injected pre-atomic-commit failure)",
                        paths.runtime_state_json(),
                        std::io::Error::other("injected pre-atomic-commit failure (test hook)"),
                    ),
                ));
            }
            let inject_prune = fault_counter_hit(&options, CounterKind::PruneFailures);
            runtime_store.commit_active_with_fault(&config_gen, inject_prune)
        })
        .await
        .map_err(|err| {
            crate::error::RuntimeError::Store(crate::error::StoreError::io(
                "join candidate commit task",
                paths_for_err.runtime_state_json(),
                std::io::Error::other(err.to_string()),
            ))
        })?
    }

    pub(super) async fn handle_pre_commit_failure(
        &mut self,
        candidate_gen: &str,
        inst: RunningInstance,
        original_err: crate::error::RuntimeError,
    ) -> Result<CoreStatus, SupervisorError> {
        let candidate_core_gen = inst.core_generation;
        let clean_detail = redact_for_error(&original_err.to_string(), &self.local_secret);
        let clean = self.cleanup_failed_spawn(inst).await;
        if !clean || !self.failed_cleanup.is_empty() {
            // Unconfirmed candidate wait: never spawn replacement LKG over an un-waited child.
            let msg = format!(
                "pre-commit state write failed ({clean_detail}) and candidate cleanup was unconfirmed; retained Child+Job without starting replacement"
            );
            set_recovery_error_off(
                self.runtime_store.clone(),
                candidate_gen.to_string(),
                msg.to_string(),
            )
            .await;
            self.desired_running = false;
            self.mark_crashed(candidate_core_gen, &msg);
            return Err(SupervisorError::Crashed { detail: msg });
        }

        // Candidate confirmed waited and unprotected. Check committed active LKG on disk.
        let prev_active = load_runtime_state_off(self.runtime_store.clone())
            .await?
            .active_config_generation;
        if prev_active.is_none() {
            let msg = format!("pre-commit state write failed: {clean_detail}");
            set_recovery_error_off(
                self.runtime_store.clone(),
                candidate_gen.to_string(),
                msg.to_string(),
            )
            .await;
            self.desired_running = false;
            self.mark_crashed(candidate_core_gen, &msg);
            return Err(SupervisorError::Crashed { detail: msg });
        }

        match Box::pin(self.restart_committed_active(CancellationToken::new())).await {
            Ok(_) => {
                let note = format!(
                    "pre-commit state write failed ({clean_detail}); previous active restored"
                );
                let runtime_store_for_finish = self.runtime_store.clone();
                let cand_gen_for_finish = candidate_gen.to_string();
                let note_for_finish = note.clone();
                let state_after = run_supervisor_blocking(move || -> Result<_, SupervisorError> {
                    let candidate_op_id = runtime_store_for_finish
                        .load_state()
                        .ok()
                        .and_then(|st| st.pending)
                        .filter(|p| p.config_generation == cand_gen_for_finish)
                        .map(|p| p.operation_id)
                        .unwrap_or_else(|| Uuid::new_v4().to_string());
                    Ok(runtime_store_for_finish.finish_without_commit(
                        &candidate_op_id,
                        Some(&cand_gen_for_finish),
                        OperationStatus::RolledBack,
                        Some(note_for_finish),
                    )?)
                })
                .await?;
                self.update_status(|s| {
                    s.active_config_generation = state_after.active_config_generation.clone();
                    s.last_error = Some(note.clone());
                });
                Err(SupervisorError::Runtime(original_err))
            }
            Err(restore_err) => {
                let msg = format!(
                    "pre-commit state write failed ({clean_detail}) and previous-active restore failed: {restore_err}"
                );
                set_recovery_error_off(
                    self.runtime_store.clone(),
                    candidate_gen.to_string(),
                    msg.to_string(),
                )
                .await;
                self.desired_running = false;
                self.mark_crashed(candidate_core_gen, &msg);
                Err(SupervisorError::Crashed { detail: msg })
            }
        }
    }
}
