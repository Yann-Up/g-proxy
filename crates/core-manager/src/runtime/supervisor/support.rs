use super::*;
use crate::runtime::process;
use crate::supervisor::types::CounterKind;

pub(super) fn ensure_status_running_generation(
    status: &Arc<RwLock<CoreStatus>>,
    expected: Uuid,
) -> Result<(), SupervisorError> {
    let guard = status.read().unwrap_or_else(|e| e.into_inner());
    let expected_str = expected.to_string();
    match &guard.state {
        CoreState::Running { core_generation } if core_generation == &expected_str => Ok(()),
        _ => Err(SupervisorError::Unhealthy {
            detail: "core_generation changed during control request".to_string(),
        }),
    }
}

pub(super) fn persist_committed_settings_blocking(
    settings_store: &SettingsStore,
    options: &SupervisorOptions,
    snapshot: &CoreSettingsSnapshot,
    actual_mixed: u16,
    actual_ctrl: u16,
) -> Result<CoreSettingsSnapshot, SupervisorError> {
    if fault_counter_hit(options, CounterKind::MetadataWriteFailures) {
        return Err(SupervisorError::Unhealthy {
            detail: "injected metadata write failure (test fault hook)".to_string(),
        });
    }
    let mut settings = settings_store
        .load()
        .map_err(|e| SupervisorError::Runtime(e.into()))?;
    let mut applied = snapshot.clone();
    applied.mixed_port = actual_mixed;
    applied.controller_port = actual_ctrl;
    settings.apply_core_settings_snapshot(&applied);
    settings_store
        .save(&settings)
        .map_err(|e| SupervisorError::Runtime(e.into()))?;
    Ok(applied)
}

pub(super) async fn run_supervisor_blocking<F, T>(op: F) -> Result<T, SupervisorError>
where
    F: FnOnce() -> Result<T, SupervisorError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(op).await.map_err(|err| {
        tracing::warn!(error = %err, "supervisor candidate blocking task failed");
        SupervisorError::ChannelClosed
    })?
}

pub(super) async fn load_runtime_state_off(
    runtime_store: RuntimeStore,
) -> Result<crate::transaction::RuntimeState, SupervisorError> {
    run_supervisor_blocking(move || Ok(runtime_store.load_state()?)).await
}

pub(super) async fn finish_without_commit_off(
    runtime_store: RuntimeStore,
    operation_id: String,
    config_generation: Option<String>,
    status: OperationStatus,
    error: Option<String>,
) -> Result<crate::transaction::RuntimeState, SupervisorError> {
    run_supervisor_blocking(move || {
        Ok(runtime_store.finish_without_commit(
            &operation_id,
            config_generation.as_deref(),
            status,
            error,
        )?)
    })
    .await
}

pub(super) async fn set_recovery_error_off(
    runtime_store: RuntimeStore,
    config_generation: String,
    error: String,
) {
    let _ = run_supervisor_blocking(move || -> Result<(), SupervisorError> {
        let _ = runtime_store.set_recovery_error(&config_generation, &error);
        Ok(())
    })
    .await;
}

pub(super) async fn ensure_pending_recovery_error_off(runtime_store: RuntimeStore, error: String) {
    let _ = run_supervisor_blocking(move || -> Result<(), SupervisorError> {
        let _ = runtime_store.ensure_pending_recovery_error(&error);
        Ok(())
    })
    .await;
}

pub(super) enum LoopEvent {
    Command(Option<Box<ActorCommand>>),
    ChildExit(std::io::Result<std::process::ExitStatus>),
    BackoffElapsed,
    RestartCancelled,
}

pub(super) async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

pub(super) async fn token_cancelled_opt(token: Option<CancellationToken>) {
    match token {
        Some(tok) => tok.cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

pub(super) fn final_bytes_with_ports(
    committed_bytes: &[u8],
    mixed_port: u16,
    ctrl_port: u16,
    secret: &str,
) -> Result<(String, Vec<u8>), ConfigError> {
    let mut value: Value = serde_norway::from_slice(committed_bytes).map_err(|err| {
        crate::error::ParseError::InvalidYaml {
            line: err.location().map(|l| l.line()),
            column: err.location().map(|l| l.column()),
        }
    })?;
    let map = value.as_mapping_mut().ok_or(ConfigError::NotMapping {
        layer: "committed config",
    })?;
    map.insert(
        Value::String("mixed-port".into()),
        Value::Number(mixed_port.into()),
    );
    let mut semantic_map = map.clone();
    semantic_map.remove(Value::String("secret".into()));
    semantic_map.remove(Value::String("external-controller".into()));
    let semantic = serde_norway::to_string(&Value::Mapping(semantic_map)).map_err(|err| {
        crate::error::ParseError::InvalidYaml {
            line: err.location().map(|l| l.line()),
            column: err.location().map(|l| l.column()),
        }
    })?;
    let final_bytes = inject_host_runtime(&semantic, ctrl_port, secret)?;
    Ok((semantic, final_bytes))
}

pub(super) async fn kill_and_wait(
    inst: &mut RunningInstance,
    stop_timeout: Duration,
) -> Result<(), SupervisorError> {
    crate::runtime::process::kill_supervised_child(
        &mut inst.child,
        &mut inst.log_task,
        stop_timeout,
    )
    .await
    .map_err(|detail| SupervisorError::CleanupFailed { detail })
}

impl SupervisorInner {
    pub(super) async fn spawn_and_ready(
        &mut self,
        spec: &SpawnSpec<'_>,
    ) -> Result<RunningInstance, AttemptError> {
        let SpawnSpec {
            final_path,
            mixed_port,
            ctrl_port,
            expected,
            config_generation,
            core_gen,
            cancel,
        } = *spec;
        let core_data_dir = canonical_or_absolute(&self.paths.core_data_dir()).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "resolve core data dir",
                self.paths.core_data_dir(),
                e,
            ))
        })?;
        std::fs::create_dir_all(&core_data_dir).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "create core data dir",
                &core_data_dir,
                e,
            ))
        })?;
        let core_data_dir = canonical_or_absolute(&core_data_dir).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "resolve core data dir",
                &core_data_dir,
                e,
            ))
        })?;

        let job = process::create_kill_on_close_job()
            .map_err(|e| AttemptError::fatal(SupervisorError::job("create_kill_on_close", e)))?;

        process::copy_geo_bundle_files(self.options.core_path.clone(), core_data_dir.clone()).await;

        let client = LocalTransport::new(ctrl_port, self.local_secret.clone())
            .map_err(|e| AttemptError::fatal(SupervisorError::Api(e)))?
            .with_core_generation(core_gen);

        let config_path = canonical_or_absolute(final_path).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "resolve runtime config path",
                final_path,
                e,
            ))
        })?;
        let safe_paths = canonical_or_absolute(&self.paths.generations_dir()).map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "resolve SAFE_PATHS dir",
                self.paths.generations_dir(),
                e,
            ))
        })?;

        let mut cmd = process::mihomo_command(
            &self.options.core_path,
            &core_data_dir,
            &config_path,
            safe_paths.as_os_str(),
            None,
            true,
        );

        let mut child = cmd.spawn().map_err(|e| {
            AttemptError::fatal(SupervisorError::io(
                "spawn mihomo",
                &self.options.core_path,
                e,
            ))
        })?;
        let pid = child.id().unwrap_or(0);
        note_spawn_attempt(&self.options);

        let Some((stdout, stderr)) = process::take_stdio_pipes(&mut child) else {
            let _ = child.start_kill();
            let _ = timeout(self.options.stop_timeout, child.wait()).await;
            return Err(AttemptError::fatal(SupervisorError::StartupFailed {
                attempts: 1,
                detail: "mihomo stdio pipes were not piped after spawn".to_string(),
            }));
        };
        let log_tasks = process::start_core_log_drain(
            stdout,
            stderr,
            self.paths.logs_dir(),
            vec![self.local_secret.clone()],
            self.options.log_max_file_bytes,
            self.options.log_max_backups,
        );

        self.runtime_store.protect_generation(config_generation);
        let inst = RunningInstance {
            core_generation: core_gen,
            pid,
            child,
            job,
            client,
            mixed_port,
            controller_port: ctrl_port,
            config_generation: config_generation.to_string(),
            version: String::new(),
            logs: log_tasks.buffer,
            log_task: log_tasks.task,
        };

        #[cfg(windows)]
        let assign_result: std::io::Result<()> = (|| {
            if fault_counter_hit(&self.options, CounterKind::JobAssignmentFailures) {
                return Err(std::io::Error::other(
                    "injected job assignment failure (test hook)",
                ));
            }
            process::assign_child_to_job(&inst.job, &inst.child)
        })();
        #[cfg(not(windows))]
        let assign_result: std::io::Result<()> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "job assignment unsupported",
        ));

        if let Err(e) = assign_result {
            let job_err = SupervisorError::job("assign_process", e);
            let clean = self.cleanup_failed_spawn(inst).await;
            if clean {
                return Err(AttemptError {
                    retryable_port: false,
                    cancelled: false,
                    cleanup_failed: false,
                    error: job_err,
                });
            }
            // Un-waited child + Job retained in failed_cleanup; block any replacement spawn.
            return Err(AttemptError {
                retryable_port: false,
                cancelled: false,
                cleanup_failed: true,
                error: SupervisorError::Crashed {
                    detail: format!(
                        "job assignment failed and child wait unconfirmed; retained for cleanup: {job_err}"
                    ),
                },
            });
        }

        let mut inst = inst;
        let deadline = Instant::now() + self.options.startup_timeout;
        loop {
            if cancel.is_cancelled() {
                let clean = self.cleanup_failed_spawn(inst).await;
                let _ = clean;
                return Err(AttemptError {
                    retryable_port: false,
                    cancelled: true,
                    cleanup_failed: !clean,
                    error: SupervisorError::Cancelled,
                });
            }
            match inst.child.try_wait() {
                Ok(Some(exit)) => {
                    let _ = inst.child.wait().await;
                    let _ = timeout(Duration::from_millis(400), &mut inst.log_task).await;
                    let summary = inst.logs.summary(30);
                    let retryable = process::looks_like_port_conflict(&summary);
                    let detail = format!(
                        "mihomo exited during startup with {exit}: {}",
                        if summary.is_empty() {
                            "<no logs>"
                        } else {
                            &summary
                        }
                    );
                    self.runtime_store
                        .unprotect_generation(&inst.config_generation);
                    drop(inst);
                    return Err(AttemptError {
                        retryable_port: retryable,
                        cancelled: false,
                        cleanup_failed: false,
                        error: SupervisorError::StartupFailed {
                            attempts: 1,
                            detail,
                        },
                    });
                }
                Ok(None) => {}
                Err(e) => {
                    let clean = self.cleanup_failed_spawn(inst).await;
                    let _ = clean;
                    return Err(AttemptError {
                        retryable_port: false,
                        cancelled: false,
                        cleanup_failed: !clean,
                        error: SupervisorError::io(
                            "try_wait child",
                            self.options.core_path.clone(),
                            e,
                        ),
                    });
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let summary = inst.logs.summary(30);
                // Only confirmed bind/listen conflict logs trigger port retry; silent readiness
                // timeouts fail fast instead of burning 20 startup-timeout rounds.
                let retryable = process::looks_like_port_conflict(&summary);
                let clean = self.cleanup_failed_spawn(inst).await;
                return Err(AttemptError {
                    retryable_port: retryable && clean,
                    cancelled: false,
                    cleanup_failed: !clean,
                    error: SupervisorError::StartupFailed {
                        attempts: 1,
                        detail: format!(
                            "readiness timed out: {}",
                            if summary.is_empty() {
                                "<no logs>"
                            } else {
                                &summary
                            }
                        ),
                    },
                });
            }
            let probe_budget = PROBE_REQUEST_TIMEOUT.min(remaining);
            if let Ok(Some(vinfo)) =
                timeout(probe_budget, process::probe_version(&inst.client)).await
                && let Ok(Ok(configs)) = timeout(probe_budget, inst.client.configs()).await
            {
                let matches = process::runtime_config_matches(
                    &configs,
                    &expected.mode,
                    mixed_port,
                    expected.allow_lan,
                    false,
                );
                if matches && inst.child.try_wait().ok().flatten().is_none() {
                    let proxies_ok = matches!(
                        timeout(probe_budget, inst.client.proxies()).await,
                        Ok(Ok(_))
                    );
                    if proxies_ok {
                        inst.version = vinfo.version;
                        return Ok(inst);
                    }
                }
            }

            let step = self
                .options
                .readiness_interval
                .min(deadline.saturating_duration_since(Instant::now()));
            if !step.is_zero() {
                tokio::select! {
                    _ = sleep(step) => {}
                    _ = cancel.cancelled() => {}
                }
            }
        }
    }

    pub(super) async fn apply_post_commit_metadata(&mut self, meta: PostCommitMeta<'_>) {
        if self.options.metadata_host == CommittedMetadataHost::Service {
            if let Some(pw) = meta
                .prune_warning
                .as_ref()
                .map(|w| redact_for_error(w, &self.local_secret))
            {
                self.update_status(|s| {
                    s.last_error = Some(format!(
                        "configuration committed; maintenance warning: {pw}"
                    ));
                });
            }
            return;
        }
        let settings_store = self.settings_store.clone();
        let options = self.options.clone();
        let profile_hook = self.options.reconcile_profile.clone();
        let paths_for_meta_err = self.paths.clone();
        let snapshot = meta.snapshot.clone();
        let actual_mixed = meta.actual_mixed;
        let actual_ctrl = meta.actual_ctrl;
        let profile_id = meta.profile_id.map(str::to_string);
        let source_revision = meta.source_revision.map(str::to_string);

        let (settings_res, profile_res) = tokio::task::spawn_blocking(
            move || -> (Result<CoreSettingsSnapshot, SupervisorError>, Result<(), SupervisorError>) {
                let first: Result<CoreSettingsSnapshot, SupervisorError> =
                    persist_committed_settings_blocking(
                        &settings_store,
                        &options,
                        &snapshot,
                        actual_mixed,
                        actual_ctrl,
                    );
                let second = match &profile_hook {
                    Some(hook) => hook(profile_id.as_deref(), source_revision.as_deref())
                        .map(|_| ())
                        .map_err(|e| SupervisorError::Runtime(e.into())),
                    None => Ok(()),
                };
                (first, second)
            },
        )
        .await
        .unwrap_or_else(|err| {
            (
                Err(SupervisorError::Runtime(
                    crate::error::RuntimeError::Store(crate::error::StoreError::io(
                        "join post-commit metadata task",
                        paths_for_meta_err.runtime_state_json(),
                        std::io::Error::other(err.to_string()),
                    )),
                )),
                Ok(()),
            )
        });

        if let Ok(applied) = &settings_res {
            *self
                .settings_slot
                .write()
                .unwrap_or_else(|e| e.into_inner()) = applied.clone();
        }
        let first_err = settings_res.err().map(|e| e.to_string());
        let first_err = if profile_res.is_err() && first_err.is_none() {
            profile_res.err().map(|e| e.to_string())
        } else {
            first_err
        };
        let prune_clean = meta
            .prune_warning
            .as_ref()
            .map(|w| redact_for_error(w, &self.local_secret));
        let note = match (first_err, prune_clean) {
            (Some(err), Some(pw)) => {
                let clean = redact_for_error(&err, &self.local_secret);
                format!(
                    "configuration committed; metadata reconcile pending: {clean}; maintenance warning: {pw}"
                )
            }
            (Some(err), None) => {
                let clean = redact_for_error(&err, &self.local_secret);
                format!("configuration committed; metadata reconcile pending: {clean}")
            }
            (None, Some(pw)) => {
                format!("configuration committed; maintenance warning: {pw}")
            }
            (None, None) => return,
        };
        tracing::warn!(warning = %note, "post-commit warning surfaced");
        self.update_status(|s| {
            s.last_error = Some(note);
        });
    }
}
