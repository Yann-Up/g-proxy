use super::*;
use crate::core::launch::cleanup_launch_files;
use crate::core::launch::cleanup_stale_launch_files;
use crate::core::launch::shift_port;

impl CoreActor {
    pub(super) async fn do_apply_config(
        &mut self,
        cmd: ApplyConfigCommand,
    ) -> Result<ApplyConfigResult, ServiceError> {
        cmd.validate()?;
        if self.running.is_none() {
            return Err(self.service_err(ServiceErrorCode::CoreNotRunning, "core is not running"));
        }
        let (cur_gen, cur_ctrl, cur_mixed) = match self.running.as_ref() {
            Some(inst) => (inst.core_generation, inst.controller_port, inst.mixed_port),
            None => unreachable!(),
        };
        if cur_gen != cmd.expected_core_generation {
            return Err(self.service_err(
                ServiceErrorCode::CoreGenerationMismatch,
                "expected_core_generation does not match running core_generation",
            ));
        }
        if !self.is_running_healthy_generation(cur_gen) {
            return Err(self.service_err(
                ServiceErrorCode::CoreGenerationMismatch,
                "core is not healthy for apply_config",
            ));
        }

        let mixed_target = if cmd.core_settings_snapshot.mixed_port == cur_mixed {
            cur_mixed
        } else {
            let mut ex = HashSet::new();
            ex.insert(cur_mixed);
            match next_free_port(cmd.core_settings_snapshot.mixed_port, cur_ctrl, &ex) {
                Ok(port) => port,
                Err(e) => {
                    return Err(self.service_err(
                        ServiceErrorCode::CoreNotRunning,
                        &format!("no free mixed port: {e}"),
                    ));
                }
            }
        };
        let compiled = compile_service_candidate(&CandidateCompileInput {
            input_yaml: &cmd.semantic_yaml,
            profile_id: cmd.profile_id.as_deref(),
            snapshot: &cmd.core_settings_snapshot,
            providers_root: &self.options.paths.providers_dir,
            secret: self.secret.as_str(),
            actual_controller_port: cur_ctrl,
            actual_mixed_port: mixed_target,
            force_tun: self.options.force_tun,
        })
        .map_err(|e| self.service_err(e.code, &e.message))?;

        let prev_state = self.runtime_store.load_state().map_err(|e| {
            self.service_err(
                ServiceErrorCode::Internal,
                &format!("load runtime state: {e}"),
            )
        })?;
        let prev_active_gen = prev_state.active_config_generation.clone();
        let prev_committed = prev_state.committed_metadata.clone();

        let (config_gen_str, final_path, sha256) = self
            .runtime_store
            .prepare_generation_files(&compiled.semantic_yaml, &compiled.final_yaml)
            .map_err(|e| {
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("prepare generation: {e}"),
                )
            })?;
        let pending = CmPending {
            operation_id: cmd.operation_id.to_string(),
            op_seq: cmd.op_seq,
            config_generation: config_gen_str.clone(),
            previous_active: prev_active_gen.clone(),
            config_sha256: sha256,
            profile_id: cmd.profile_id.clone(),
            source_revision: cmd.source_revision.clone(),
            settings_revision: cmd.settings_revision,
            core_settings_snapshot: to_cm_snapshot(&cmd.core_settings_snapshot),
            actual_mixed_port: mixed_target,
            actual_controller_port: cur_ctrl,
            merge_hash: None,
            recovery_error: None,
        };
        self.runtime_store.begin_applying(pending).map_err(|e| {
            self.service_err(ServiceErrorCode::Internal, &format!("begin applying: {e}"))
        })?;
        if let Ok(st) = self.runtime_store.load_state() {
            self.sync_runtime_state(&st);
        }

        let client = self.client_for(cur_ctrl, cur_gen)?;
        let apply_outcome = timeout(
            self.options.verify_timeout.max(Duration::from_secs(5)),
            client.reload_configs(&final_path, true),
        )
        .await;

        let verify_result = match apply_outcome {
            Ok(Ok(())) => {
                self.verify_runtime(
                    &client,
                    &cmd.core_settings_snapshot,
                    mixed_target,
                    self.options.force_tun,
                    self.options.verify_timeout,
                )
                .await
            }
            Ok(Err(api_err)) => Err(format!(
                "PUT /configs returned error: {}",
                self.redacted(&api_err.to_string())
            )),
            Err(_) => Err("PUT /configs timed out".to_string()),
        };

        if verify_result.is_ok()
            && matches!(
                self.running.as_mut().map(|r| r.child.try_wait()),
                Some(Ok(None))
            )
        {
            match self.runtime_store.commit_active(&config_gen_str) {
                Ok(committed_state) => {
                    let cfg_gen = Uuid::parse_str(&config_gen_str).map_err(|_| {
                        self.service_err(ServiceErrorCode::Internal, "bad config gen")
                    })?;
                    self.sync_runtime_state(&committed_state);
                    self.publish(|st| {
                        st.actual_mixed_port = Some(mixed_target);
                        st.actual_controller_port = Some(cur_ctrl);
                        st.last_error = None;
                    });
                    let old_cfg_gen = if let Some(inst) = self.running.as_mut() {
                        let old =
                            std::mem::replace(&mut inst.config_generation, config_gen_str.clone());
                        inst.mixed_port = mixed_target;
                        Some(old)
                    } else {
                        None
                    };
                    self.runtime_store.protect_generation(&config_gen_str);
                    if let Some(old_id) = old_cfg_gen
                        && old_id != config_gen_str
                    {
                        self.runtime_store.unprotect_generation(&old_id);
                    }
                    *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) =
                        Some(RunningEndpoint {
                            core_generation: cur_gen,
                            controller_port: cur_ctrl,
                            mixed_port: mixed_target,
                            pid: self.running.as_ref().map(|r| r.pid).unwrap_or(0),
                        });
                    return Ok(ApplyConfigResult {
                        core_generation: cur_gen,
                        config_generation: cfg_gen,
                    });
                }
                Err(e) => {
                    return Err(self
                        .recover_failed_apply(
                            cmd.operation_id,
                            &config_gen_str,
                            format!("commit failed: {e}"),
                            prev_committed,
                        )
                        .await);
                }
            }
        }

        let detail = verify_result
            .err()
            .unwrap_or_else(|| "core exited during apply".to_string());
        Err(self
            .recover_failed_apply(cmd.operation_id, &config_gen_str, detail, prev_committed)
            .await)
    }

    pub(super) async fn recover_failed_apply(
        &mut self,
        operation_id: Uuid,
        config_gen_str: &str,
        detail: String,
        prev_committed: Option<core_manager::transaction::CommittedMetadata>,
    ) -> ServiceError {
        let clean_detail = self.redacted(&detail);
        let mut recovered_inplace = false;

        let running_ctx = match self.running.as_mut() {
            Some(inst) => match inst.child.try_wait() {
                Ok(None) => Some((inst.controller_port, inst.core_generation, inst.mixed_port)),
                _ => None,
            },
            None => None,
        };
        if let Some((ctrl_port, core_gen, running_mixed)) = running_ctx
            && let Ok(client) = self.client_for(ctrl_port, core_gen)
        {
            let prev_verified = self
                .runtime_store
                .load_state()
                .ok()
                .and_then(|s| s.active_config_generation.zip(s.active_config_sha256))
                .and_then(|(prev_gen, prev_sha)| {
                    self.runtime_store
                        .verify_generation(&prev_gen, &prev_sha)
                        .map_err(|e| {
                            tracing::warn!(error = %e, "previous active generation SHA-256 verification failed; skipping in-place rollback reload");
                            e
                        })
                        .ok()
                });
            if let Some(prev_path) = prev_verified
                && matches!(
                    timeout(
                        Duration::from_secs(5),
                        client.reload_configs(&prev_path, true)
                    )
                    .await,
                    Ok(Ok(()))
                )
            {
                let snap = prev_committed
                    .as_ref()
                    .map(|c| to_ipc_snapshot(&c.core_settings_snapshot))
                    .unwrap_or_default();
                let mixed = prev_committed
                    .as_ref()
                    .map(|c| c.actual_mixed_port)
                    .unwrap_or(running_mixed);
                if self
                    .verify_runtime(
                        &client,
                        &snap,
                        mixed,
                        self.options.force_tun,
                        self.options.verify_timeout,
                    )
                    .await
                    .is_ok()
                {
                    recovered_inplace = true;
                }
            }
        }

        if recovered_inplace {
            let _ = self.runtime_store.finish_without_commit(
                &operation_id.to_string(),
                Some(config_gen_str),
                CmOperationStatus::RolledBack,
                Some(clean_detail.clone()),
            );
            if let Ok(state) = self.runtime_store.load_state() {
                self.sync_runtime_state(&state);
            }
            return self.service_err(
                ServiceErrorCode::InvalidRequest,
                &format!("apply_config candidate rejected; rolled back to last-known-good: {clean_detail}"),
            );
        }

        let _ = self.runtime_store.finish_without_commit(
            &operation_id.to_string(),
            Some(config_gen_str),
            CmOperationStatus::RolledBack,
            Some(clean_detail.clone()),
        );
        self.stop_running().await.ok();

        match self.launch_active_lkg().await {
            Ok(()) => {
                let state = self.runtime_store.load_state().ok();
                if let Some(state) = &state {
                    self.sync_runtime_state(state);
                }
                self.publish(|st| {
                    st.desired_running = true;
                    st.last_operation = Some(service_ipc::LastOperation {
                        operation_id,
                        op_seq: self
                            .state_store
                            .operation_status(operation_id)
                            .op_seq
                            .unwrap_or(0),
                        status: service_ipc::OperationState::RolledBack,
                        config_generation: st.active_config_generation,
                        error: Some(format!(
                            "candidate rolled back after restart: {clean_detail}"
                        )),
                    });
                });
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("apply_config failed and was rolled back via restart to last-known-good: {clean_detail}"),
                )
            }
            Err(rec_err) => {
                let _ = self.set_desired(false);
                self.runtime_store
                    .ensure_pending_recovery_error(&clean_detail)
                    .ok();
                if let Ok(state) = self.runtime_store.load_state() {
                    self.sync_runtime_state(&state);
                }
                self.publish(|st| {
                    st.state = ServiceCoreState::Crashed;
                    st.last_error = Some(self.redacted(&rec_err));
                });
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("apply_config failed and LKG recovery failed: {rec_err}"),
                )
            }
        }
    }

    pub(super) async fn launch_active_lkg(&mut self) -> Result<(), String> {
        let state = self.runtime_store.load_state().map_err(|e| e.to_string())?;
        let active_gen_str = state
            .active_config_generation
            .clone()
            .ok_or_else(|| "no committed active generation available".to_string())?;
        let active_sha = state
            .active_config_sha256
            .clone()
            .ok_or_else(|| "committed active config hash missing".to_string())?;
        let verified_path = self
            .runtime_store
            .verify_generation(&active_gen_str, &active_sha)
            .map_err(|e| format!("active generation verify failed: {e}"))?;
        let verified_final = std::fs::read(&verified_path)
            .map_err(|e| format!("read verified active final YAML: {e}"))?;
        if core_manager::merge::sha256_hex(&verified_final) != active_sha.to_ascii_lowercase() {
            return Err("verified active final hash mismatch".to_string());
        }
        let committed = state
            .committed_metadata
            .clone()
            .ok_or_else(|| "committed metadata missing for active generation".to_string())?;
        let expected_snap = to_ipc_snapshot(&committed.core_settings_snapshot);
        let max_attempts = self.options.max_port_attempts.clamp(1, 20);
        let mut excluded = HashSet::new();
        let mut last_err = String::new();

        for attempt in 0..max_attempts {
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            if ServiceFaultHooks::take(&self.options.fault_hooks.fail_lkg_launch_attempts) {
                last_err = "injected LKG launch failure".to_string();
                self.publish(|st| {
                    st.state = ServiceCoreState::Restarting;
                    st.last_error = Some(last_err.clone());
                });
                continue;
            }
            let (mixed, ctrl) = match select_port_pair(
                shift_port(expected_snap.mixed_port, attempt),
                shift_port(expected_snap.controller_port, attempt),
                &excluded,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    last_err = format!("no free port pair: {e}");
                    continue;
                }
            };
            excluded.insert(mixed);
            excluded.insert(ctrl);
            // Derive recovery ONLY from verified active final bytes; never trust semantic candidates.
            let final_bytes = match core_manager::merge::rehost_final_yaml(
                &verified_final,
                ctrl,
                mixed,
                self.secret.as_str(),
            ) {
                Ok(b) => b,
                Err(e) => {
                    last_err = format!("rehost stored final YAML: {e}");
                    continue;
                }
            };

            let launch_dir = self.options.paths.runtime_dir.join("launch");
            if let Err(e) = std::fs::create_dir_all(&launch_dir) {
                last_err = format!("create launch dir: {e}");
                continue;
            }
            let core_gen = Uuid::new_v4();
            let launch_path = launch_dir.join(format!("{}.yaml", core_gen.simple()));
            if let Err(e) = atomic_write_bytes(&launch_path, &final_bytes) {
                last_err = format!("write launch YAML: {e}");
                continue;
            }

            self.publish(|st| {
                st.state = ServiceCoreState::Restarting;
                st.last_error = None;
            });
            match self
                .spawn_and_verify(core_gen, &launch_path, mixed, ctrl, &expected_snap)
                .await
            {
                Ok(inst) => {
                    let mut inst = inst;
                    inst.config_generation = active_gen_str.clone();
                    self.install_running(inst, &state);
                    cleanup_stale_launch_files(&launch_dir, core_gen.simple().to_string());
                    return Ok(());
                }
                Err((e, retryable_port)) => {
                    let _ = std::fs::remove_file(&launch_path);
                    last_err = e.message;
                    self.publish(|st| st.last_error = Some(last_err.clone()));
                    if !retryable_port {
                        break;
                    }
                }
            }
        }

        Err(format!("exhausted active LKG launch attempts: {last_err}"))
    }

    pub(super) async fn handle_unexpected_exit(
        &mut self,
        res: std::io::Result<std::process::ExitStatus>,
    ) {
        let Some(inst) = self.running.take() else {
            return;
        };
        let exited_core_gen = inst.core_generation;
        *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = None;
        let mut log_task = inst.log_task;
        let _ = timeout(Duration::from_secs(1), &mut log_task).await;
        drop(inst.job);
        self.runtime_store
            .unprotect_generation(&inst.config_generation);
        cleanup_launch_files(&self.options.paths.runtime_dir.join("launch"));
        self.last_core_generation = Some(exited_core_gen);

        let msg = match &res {
            Ok(status) => format!("mihomo exited unexpectedly with status {status}"),
            Err(e) => format!("mihomo wait failed: {e}"),
        };
        let clean_msg = self.redacted(&msg);
        self.publish(|st| {
            st.pid = None;
            st.core_generation = None;
            st.last_error = Some(clean_msg.clone());
        });

        if self.stopping || !self.desired_running || !self.options.auto_restart {
            self.publish(|st| {
                st.state = ServiceCoreState::Stopped;
                st.last_error = Some(clean_msg.clone());
            });
            return;
        }

        self.schedule_crash_backoff(Some(
            self.service_err(ServiceErrorCode::CoreNotRunning, &clean_msg),
        ));
    }

    pub(super) fn schedule_crash_backoff(&mut self, last_err: Option<ServiceError>) {
        let now = Instant::now();
        while self
            .restart_times
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
        {
            self.restart_times.pop_front();
        }
        if self.restart_times.len() >= self.options.max_restarts_per_minute.max(1) {
            let _ = self.set_desired(false);
            self.restart_at = None;
            self.publish(|st| {
                st.state = ServiceCoreState::Crashed;
                st.last_error = Some("core exceeded maximum crash restarts within 60s".to_string());
            });
            return;
        }
        self.restart_times.push_back(now);
        let backoffs = if self.options.restart_backoffs.is_empty() {
            vec![Duration::from_secs(1)]
        } else {
            self.options.restart_backoffs.clone()
        };
        let idx = (self.restart_attempt as usize).min(backoffs.len() - 1);
        let backoff = backoffs[idx];
        self.restart_attempt = self.restart_attempt.saturating_add(1);
        self.restart_at = Some(Instant::now() + backoff);
        self.publish(|st| {
            st.state = ServiceCoreState::Restarting;
            if let Some(e) = last_err {
                st.last_error = Some(e.message);
            }
        });
    }
}
