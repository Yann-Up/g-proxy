use super::*;

pub(super) fn shift_port(port: u16, attempt: usize) -> u16 {
    let base = u32::from(port.clamp(1024, 65535));
    let shifted = (base - 1024 + attempt as u32) % (65535 - 1024 + 1);
    (1024 + shifted) as u16
}

pub(super) fn cleanup_launch_files(launch_dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(launch_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("yaml") {
                continue;
            }
            let is_uuid_file = p.file_stem().and_then(|s| s.to_str()).is_some_and(|stem| {
                let h = stem.strip_prefix("launch-").unwrap_or(stem);
                h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit())
            });
            if is_uuid_file && p.is_file() {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

pub(super) fn cleanup_stale_launch_files(launch_dir: &Path, keep_stem: String) {
    if let Ok(entries) = std::fs::read_dir(launch_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("yaml") {
                continue;
            }
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let keep = stem
                .strip_prefix("launch-")
                .map(|s| s == keep_stem)
                .unwrap_or(stem == keep_stem);
            if !keep {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

impl CoreActor {
    pub(super) async fn do_start_core(
        &mut self,
        cmd: StartCoreCommand,
    ) -> Result<StartCoreResult, ServiceError> {
        cmd.validate()?;
        self.restart_at = None;

        if self.running.is_some() {
            let probe = match self.running.as_mut() {
                Some(inst) => match inst.child.try_wait() {
                    Ok(None) => Some((inst.core_generation, inst.controller_port)),
                    _ => None,
                },
                None => None,
            };
            let mut healthy_same_meta = false;
            let mut alive_running = false;
            if let Some((generation, ctrl)) = probe {
                alive_running = true;
                if let Ok(client) = self.client_for(ctrl, generation)
                    && client.version().await.is_ok()
                {
                    healthy_same_meta = self
                        .runtime_store
                        .load_state()
                        .ok()
                        .and_then(|s| s.committed_metadata)
                        .map(|m| {
                            m.profile_id == cmd.profile_id
                                && m.source_revision == cmd.source_revision
                                && m.settings_revision == cmd.settings_revision
                                && to_ipc_snapshot(&m.core_settings_snapshot)
                                    == cmd.core_settings_snapshot
                        })
                        .unwrap_or(false);
                }
            }
            if healthy_same_meta {
                let st = self.status();
                let core_gen = self
                    .running
                    .as_ref()
                    .map(|r| r.core_generation)
                    .or(st.core_generation);
                if let (Some(core_generation), Some(config_generation)) =
                    (core_gen, st.active_config_generation)
                {
                    return Ok(StartCoreResult {
                        core_generation,
                        config_generation,
                        already_running: true,
                    });
                }
            }
            if alive_running {
                return Err(self.service_err(
                    ServiceErrorCode::AlreadyRunning,
                    "core is already running with a different configuration; use apply_config",
                ));
            }
            self.stop_running()
                .await
                .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;
        }

        self.set_desired(true)
            .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;

        let spec = SemanticLaunchSpec {
            semantic_yaml: cmd.semantic_yaml.clone(),
            profile_id: cmd.profile_id.clone(),
            source_revision: cmd.source_revision.clone(),
            settings_revision: cmd.settings_revision,
            snapshot: cmd.core_settings_snapshot.clone(),
            operation_id: cmd.operation_id.to_string(),
            op_seq: cmd.op_seq,
        };
        let launch_res = self.launch_semantic_candidate(&spec).await;
        match launch_res {
            Ok((core_gen, config_gen_str)) => {
                let config_gen = Uuid::parse_str(&config_gen_str).map_err(|_| {
                    self.service_err(ServiceErrorCode::Internal, "invalid config generation uuid")
                })?;
                Ok(StartCoreResult {
                    core_generation: core_gen,
                    config_generation: config_gen,
                    already_running: false,
                })
            }
            Err(err) => {
                let _ = self.set_desired(false);
                self.publish(|st| {
                    st.state = ServiceCoreState::Crashed;
                    st.last_error = Some(err.message.clone());
                    st.pid = None;
                    st.core_generation = None;
                });
                Err(self.service_err(err.code, &err.message))
            }
        }
    }

    pub(super) async fn launch_semantic_candidate(
        &mut self,
        spec: &SemanticLaunchSpec,
    ) -> Result<(Uuid, String), ServiceError> {
        let semantic_yaml = &spec.semantic_yaml;
        let profile_id_for_compile = spec.profile_id.clone();
        let op_id = spec.operation_id.clone();
        let op_seq = spec.op_seq;
        let profile_id = spec.profile_id.clone();
        let snapshot = &spec.snapshot;
        let source_revision = spec.source_revision.clone();
        let settings_revision = spec.settings_revision;
        let max_attempts = self.options.max_port_attempts.clamp(1, 20);
        let mut excluded = HashSet::new();
        let prev_active = self
            .runtime_store
            .load_state()
            .ok()
            .and_then(|s| s.active_config_generation);
        let mut last_err: Option<ServiceError> = None;
        let mut last_gen: Option<String> = None;

        for attempt in 0..max_attempts {
            let req_mixed = shift_port(snapshot.mixed_port, attempt);
            let req_ctrl = shift_port(snapshot.controller_port, attempt);
            let (mixed, ctrl) = select_port_pair(req_mixed, req_ctrl, &excluded).map_err(|e| {
                self.service_err(
                    ServiceErrorCode::CoreNotRunning,
                    &format!("no free port pair: {e}"),
                )
            })?;
            excluded.insert(mixed);
            excluded.insert(ctrl);

            let compiled = match compile_service_candidate(&CandidateCompileInput {
                input_yaml: semantic_yaml,
                profile_id: profile_id_for_compile.as_deref(),
                snapshot,
                providers_root: &self.options.paths.providers_dir,
                secret: self.secret.as_str(),
                actual_controller_port: ctrl,
                actual_mixed_port: mixed,
                force_tun: self.options.force_tun,
            }) {
                Ok(c) => c,
                Err(e) => return Err(self.service_err(e.code, &e.message)),
            };
            let (config_gen_str, final_path, sha256) = self
                .runtime_store
                .prepare_generation_files(&compiled.semantic_yaml, &compiled.final_yaml)
                .map_err(|e| {
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("prepare generation: {e}"),
                    )
                })?;
            last_gen = Some(config_gen_str.clone());

            let pending = CmPending {
                operation_id: op_id.clone(),
                op_seq,
                config_generation: config_gen_str.clone(),
                previous_active: prev_active.clone(),
                config_sha256: sha256,
                profile_id: profile_id.clone(),
                source_revision: source_revision.clone(),
                settings_revision,
                core_settings_snapshot: to_cm_snapshot(snapshot),
                actual_mixed_port: mixed,
                actual_controller_port: ctrl,
                merge_hash: None,
                recovery_error: None,
            };
            if let Err(e) = self.runtime_store.begin_applying(pending) {
                return Err(
                    self.service_err(ServiceErrorCode::Internal, &format!("persist pending: {e}"))
                );
            }
            let pending_ipc = self
                .runtime_store
                .load_state()
                .ok()
                .and_then(|s| s.pending)
                .and_then(|p| to_ipc_pending(&p));
            self.publish(|st| {
                st.state = ServiceCoreState::Starting;
                st.pending = pending_ipc;
            });

            let core_gen = Uuid::new_v4();
            match self
                .spawn_and_verify(core_gen, &final_path, mixed, ctrl, snapshot)
                .await
            {
                Ok(inst) => match self.runtime_store.commit_active(&config_gen_str) {
                    Ok(committed_state) => {
                        self.install_running(inst, &committed_state);
                        return Ok((core_gen, config_gen_str));
                    }
                    Err(e) => {
                        let mut inst = inst;
                        let _ = core_manager::runtime::process::kill_and_wait_child(
                            &mut inst.child,
                            &mut inst.log_task,
                            self.options.stop_timeout,
                        )
                        .await;
                        drop(inst.job);
                        self.runtime_store
                            .unprotect_generation(&inst.config_generation);
                        last_err = Some(self.service_err(
                            ServiceErrorCode::Internal,
                            &format!("commit active state failed: {e}"),
                        ));
                        break;
                    }
                },
                Err((err, retryable_port)) => {
                    let svc_err = self.service_err(err.code, &err.message);
                    last_err = Some(svc_err);
                    if !retryable_port {
                        break;
                    }
                }
            }
        }

        if let Err(err) = self.runtime_store.finish_without_commit(
            &op_id,
            last_gen.as_deref(),
            CmOperationStatus::Failed,
            last_err.as_ref().map(|e| e.message.clone()),
        ) {
            tracing::warn!(error = %err, "failed to clear failed candidate pending state");
        }
        if let Ok(state) = self.runtime_store.load_state() {
            self.sync_runtime_state(&state);
        }
        Err(last_err.unwrap_or_else(|| {
            self.service_err(ServiceErrorCode::Internal, "candidate launch failed")
        }))
    }

    pub(super) async fn spawn_and_verify(
        &self,
        core_gen: Uuid,
        final_path: &Path,
        mixed_port: u16,
        controller_port: u16,
        expected: &CoreSettingsSnapshot,
    ) -> Result<RunningInstance, (ServiceError, bool)> {
        self.options
            .verify_runtime_core_boundary()
            .map_err(|e| {
                self.service_err(
                    ServiceErrorCode::CoreNotRunning,
                    &format!("core binary boundary verification before spawn failed: {e}"),
                )
            })
            .map_err(|e| (e, false))?;
        let core_home = &self.options.paths.core_home_dir;
        std::fs::create_dir_all(core_home).map_err(|e| {
            (
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("create core home: {e}"),
                ),
                false,
            )
        })?;

        let generations_dir = self.options.paths.runtime_dir.join("generations");
        let launch_dir = self.options.paths.runtime_dir.join("launch");
        std::fs::create_dir_all(&generations_dir)
            .and_then(|_| std::fs::create_dir_all(&launch_dir))
            .map_err(|e| {
                (
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("create generations/launch dir: {e}"),
                    ),
                    false,
                )
            })?;
        let safe_paths = format!(
            "{};{};{}",
            self.options.paths.providers_dir.display(),
            generations_dir.display(),
            launch_dir.display()
        );
        let mut cmd = core_manager::runtime::process::mihomo_command(
            &self.options.core_exe,
            core_home,
            final_path,
            std::ffi::OsStr::new(&safe_paths),
            Some(core_home),
            true,
        );
        let mut child = cmd.spawn().map_err(|e| {
            (
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("spawn core process failed: {e}"),
                ),
                false,
            )
        })?;
        let pid = child.id().unwrap_or(0);
        let job = match core_manager::runtime::process::create_kill_on_close_job() {
            Ok(j) => j,
            Err(e) => {
                let _ = core_manager::runtime::process::kill_and_wait_plain(
                    &mut child,
                    self.options.stop_timeout,
                )
                .await;
                return Err((
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("create job failed: {e}"),
                    ),
                    false,
                ));
            }
        };
        if let Err(e) = core_manager::runtime::process::assign_child_to_job(&job, &child) {
            let _ = core_manager::runtime::process::kill_and_wait_plain(
                &mut child,
                self.options.stop_timeout,
            )
            .await;
            return Err((
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("assign job failed: {e}"),
                ),
                false,
            ));
        }

        let Some((stdout, stderr)) = core_manager::runtime::process::take_stdio_pipes(&mut child)
        else {
            let _ = core_manager::runtime::process::kill_and_wait_plain(
                &mut child,
                self.options.stop_timeout,
            )
            .await;
            return Err((
                self.service_err(
                    ServiceErrorCode::Internal,
                    "missing core stdout/stderr pipes",
                ),
                false,
            ));
        };
        let log_tasks = core_manager::runtime::process::start_core_log_drain(
            stdout,
            stderr,
            self.options.paths.logs_dir.clone(),
            vec![self.secret.as_str().to_string()],
            self.options.log_max_file_bytes,
            self.options.log_max_backups,
        );
        let log_buffer = log_tasks.buffer.clone();
        {
            let mut slot = self.logs.lock().unwrap_or_else(|e| e.into_inner());
            slot.core_generation = Some(core_gen);
            slot.buffer = Some(log_buffer.clone());
        }

        let client = self
            .client_for(controller_port, core_gen)
            .map_err(|e| (e, false))?;
        let deadline = Instant::now() + self.options.startup_timeout;
        let version = loop {
            if let Ok(Some(status)) = child.try_wait() {
                let mut log_task = log_tasks.task;
                let _ = timeout(Duration::from_millis(500), &mut log_task).await;
                let summary: String = log_buffer.summary(30).chars().take(1500).collect();
                drop(job);
                let port_related =
                    core_manager::runtime::process::looks_like_bind_conflict(&summary);
                return Err((
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("core exited early ({status}); logs: {summary}"),
                    ),
                    port_related,
                ));
            }
            if let Some(v) = core_manager::runtime::process::probe_version(&client).await {
                break v.version;
            }
            if Instant::now() >= deadline {
                let mut child = child;
                let mut log_task = log_tasks.task;
                let _ = core_manager::runtime::process::kill_and_wait_child(
                    &mut child,
                    &mut log_task,
                    self.options.stop_timeout,
                )
                .await;
                let summary: String = log_buffer.summary(30).chars().take(1500).collect();
                drop(job);
                return Err((
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("core readiness probe timed out; logs: {summary}"),
                    ),
                    true,
                ));
            }
            sleep(self.options.readiness_interval).await;
        };

        if let Err(msg) = self
            .verify_runtime(
                &client,
                expected,
                mixed_port,
                self.options.force_tun,
                self.options.verify_timeout,
            )
            .await
        {
            let mut child = child;
            let mut log_task = log_tasks.task;
            let _ = core_manager::runtime::process::kill_and_wait_child(
                &mut child,
                &mut log_task,
                self.options.stop_timeout,
            )
            .await;
            drop(job);
            return Err((self.service_err(ServiceErrorCode::Internal, &msg), false));
        }

        Ok(RunningInstance {
            child,
            job,
            core_generation: core_gen,
            config_generation: final_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string(),
            pid,
            mixed_port,
            controller_port,
            version,
            log_task: log_tasks.task,
        })
    }

    pub(super) fn client_for(
        &self,
        controller_port: u16,
        core_gen: Uuid,
    ) -> Result<LocalTransport, ServiceError> {
        let url = url::Url::parse(&format!("http://127.0.0.1:{controller_port}")).map_err(|e| {
            self.service_err(
                ServiceErrorCode::Internal,
                &format!("invalid loopback URL: {e}"),
            )
        })?;
        LocalTransport::with_request_timeout(url, self.secret.as_str(), PROBE_TIMEOUT)
            .map(|t| t.with_core_generation(core_gen))
            .map_err(|e| {
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("build loopback client failed: {e}"),
                )
            })
    }

    pub(super) async fn verify_runtime(
        &self,
        client: &LocalTransport,
        expected: &CoreSettingsSnapshot,
        mixed_port: u16,
        force_tun: bool,
        verify_timeout: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + verify_timeout;
        loop {
            let detail = match client.configs().await {
                Ok(cfg) => {
                    let mode_ok = cfg.mode.eq_ignore_ascii_case(&expected.mode);
                    let mixed_ok = cfg.mixed_port == mixed_port;
                    let lan_ok = cfg.allow_lan == expected.allow_lan;
                    let tun_ok = cfg.tun.enable == force_tun;
                    if mode_ok && mixed_ok && lan_ok && tun_ok {
                        return Ok(());
                    }
                    format!(
                        "runtime mismatch (mode={}, mixed_port={}, allow_lan={}, tun={})",
                        cfg.mode, cfg.mixed_port, cfg.allow_lan, cfg.tun.enable
                    )
                }
                Err(e) => self.redacted(&format!("GET /configs failed: {e}")),
            };
            if Instant::now() >= deadline {
                return Err(format!("runtime verify timed out: {detail}"));
            }
            sleep(Duration::from_millis(150)).await;
        }
    }

    pub(super) fn install_running(&mut self, inst: RunningInstance, state: &RuntimeState) {
        self.runtime_store
            .protect_generation(&inst.config_generation);
        let core_gen = inst.core_generation;
        self.last_core_generation = Some(core_gen);
        *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = Some(RunningEndpoint {
            core_generation: core_gen,
            controller_port: inst.controller_port,
            mixed_port: inst.mixed_port,
            pid: inst.pid,
        });
        self.sync_runtime_state(state);
        let mut cfg_gen_uuid = None;
        if let Some(g) = state.active_config_generation.as_deref() {
            cfg_gen_uuid = Uuid::parse_str(g).ok();
        }
        self.publish(|st| {
            st.state = ServiceCoreState::Running;
            st.desired_running = self.desired_running;
            st.core_generation = Some(core_gen);
            st.active_config_generation = cfg_gen_uuid;
            st.pid = Some(inst.pid);
            st.actual_mixed_port = Some(inst.mixed_port);
            st.actual_controller_port = Some(inst.controller_port);
            st.version = Some(inst.version.clone());
            st.last_error = None;
        });
        self.running = Some(inst);
    }
}
