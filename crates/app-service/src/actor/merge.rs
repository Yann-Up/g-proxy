use super::*;
use crate::merge::{
    MAX_MERGE_YAML_BYTES, MergeApplyResult, MergeDocument, MergeOpenMode, MergeOpenResult,
    MergeTarget, MergeValidationReport, MergeWriteCondition, merge_validation_limit_report,
    safe_merge_config_error,
};
use core_manager::merge::{
    ensure_merge_directory, generate_semantic_candidate_with_layers, is_merge_external_conflict,
    read_merge_file, redact_effective_config_yaml, remove_merge_file_if_exists, sha256_hex,
    write_merge_file_atomic, write_merge_file_conditional,
};
use core_manager::subscription::ParseLimits;

pub(crate) fn read_merge_text_mapped(
    paths: &AppPaths,
    target: &MergeTarget,
    secret: &str,
) -> Result<Option<String>, AppError> {
    read_merge_file(paths, target).map_err(|e| AppError::from_store(&e, secret))
}

fn invalid_merge_err(message: &str, secret: &str) -> AppError {
    AppError::with_secrets(AppErrorKind::CoreConfigRejected, message, &[secret])
}

fn merge_store_write_error(err: &StoreError, secret: &str) -> AppError {
    if is_merge_external_conflict(err) {
        AppError::new(
            AppErrorKind::MergeExternalModified,
            "merge file changed on disk before save completed; external bytes were preserved and nothing was written",
        )
    } else {
        AppError::from_store(err, secret)
    }
}

fn validation_failed_err(report: &MergeValidationReport, secret: &str) -> AppError {
    invalid_merge_err(
        report
            .error
            .as_deref()
            .unwrap_or("merge candidate failed static validation"),
        secret,
    )
}

fn ensure_target_profile(
    store: &ProfileStore,
    target: &MergeTarget,
    secret: &str,
) -> Result<(), AppError> {
    if let Some(pid) = target.profile() {
        let found = store
            .find_profile(pid)
            .map_err(|e| AppError::from_store(&e, secret))?;
        if found.is_none() {
            return Err(AppError::from_store(
                &StoreError::ProfileNotFound {
                    profile_id: pid.to_string(),
                },
                secret,
            ));
        }
    }
    Ok(())
}

pub(crate) fn build_validation_report(
    store: &ProfileStore,
    paths: &AppPaths,
    secret: &str,
    target: &MergeTarget,
    proposed_content: &str,
    settings: &CoreSettingsSnapshot,
) -> Result<MergeValidationReport, AppError> {
    if proposed_content.len() > MAX_MERGE_YAML_BYTES {
        return Ok(merge_validation_limit_report(target.clone()));
    }

    let profiles_file = store
        .load_profiles()
        .map_err(|e| AppError::from_store(&e, secret))?;
    let context_entry = match target {
        MergeTarget::Global => profiles_file
            .active_profile_id
            .as_deref()
            .and_then(|active_id| {
                profiles_file
                    .profiles
                    .iter()
                    .find(|entry| entry.id == active_id)
            }),
        MergeTarget::Profile { profile_id } => profiles_file
            .profiles
            .iter()
            .find(|entry| &entry.id == profile_id),
    };
    if let MergeTarget::Profile { profile_id } = target
        && context_entry.is_none()
    {
        return Err(AppError::from_store(
            &StoreError::ProfileNotFound {
                profile_id: profile_id.clone(),
            },
            secret,
        ));
    }

    let mut base_profile_id = None;
    let source_yaml = match context_entry {
        Some(entry) => {
            let rev = entry
                .active_revision
                .clone()
                .or_else(|| latest_revision_on_disk(paths, &entry.id));
            match rev {
                Some(rev) => {
                    let yaml = store
                        .read_source_revision(&entry.id, &rev)
                        .map_err(|e| AppError::from_store(&e, secret))?;
                    base_profile_id = Some(entry.id.clone());
                    Some(yaml)
                }
                None => None,
            }
        }
        None => None,
    };

    let global_saved = read_merge_text_mapped(paths, &MergeTarget::Global, secret)?;
    let (global_layer, profile_layer) = match target {
        MergeTarget::Global => {
            let profile_saved = match &context_entry {
                Some(entry) => read_merge_text_mapped(
                    paths,
                    &MergeTarget::Profile {
                        profile_id: entry.id.clone(),
                    },
                    secret,
                )?,
                None => None,
            };
            (Some(proposed_content.to_string()), profile_saved)
        }
        MergeTarget::Profile { .. } => (global_saved, Some(proposed_content.to_string())),
    };

    match generate_semantic_candidate_with_layers(
        source_yaml.as_deref(),
        global_layer.as_deref(),
        profile_layer.as_deref(),
        settings,
        &ParseLimits::default(),
    ) {
        Ok((semantic_yaml, notices, _)) => {
            let redacted = redact_effective_config_yaml(&semantic_yaml)
                .map_err(|err| invalid_merge_err(&err.to_string(), secret))?;
            Ok(MergeValidationReport {
                target: target.clone(),
                base_profile_id,
                valid: true,
                error: None,
                notices,
                effective_config_yaml: Some(redacted),
            })
        }
        Err(err) => Ok(MergeValidationReport {
            target: target.clone(),
            base_profile_id,
            valid: false,
            error: Some(safe_merge_config_error(&err, secret)),
            notices: Vec::new(),
            effective_config_yaml: None,
        }),
    }
}

fn merge_path_for(
    paths: &AppPaths,
    target: &MergeTarget,
    secret: &str,
) -> Result<PathBuf, AppError> {
    target
        .merge_path(paths)
        .map_err(|e| AppError::from_store(&e, secret))
}

fn file_exists_regular(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.is_file())
        .unwrap_or(false)
}

fn merge_error_after_rollback(
    original: AppError,
    rollback: Result<(), AppError>,
    secret: &str,
) -> AppError {
    match rollback {
        Ok(()) => original,
        Err(rb_err) => AppError::with_secrets(
            original.kind,
            format!(
                "{}; restoring previous merge file failed: {}",
                original.message, rb_err.message
            ),
            &[secret],
        ),
    }
}

impl ActorState {
    async fn merge_target_affects_running_core(
        &mut self,
        target: &MergeTarget,
    ) -> Result<bool, AppError> {
        let running = self
            .host
            .core
            .as_ref()
            .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
        if !running {
            return Ok(false);
        }
        match target {
            MergeTarget::Global => Ok(true),
            MergeTarget::Profile { profile_id } => {
                let file = self.load_profiles_file().await?;
                Ok(file.active_profile_id.as_deref() == Some(profile_id.as_str()))
            }
        }
    }

    pub(crate) async fn read_merge_inner(
        &mut self,
        target: &MergeTarget,
    ) -> Result<MergeDocument, AppError> {
        let store = self.storage.profile_store.clone();
        let paths = self.storage.paths.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let target_c = target.clone();
        run_blocking_io(move || {
            ensure_target_profile(&store, &target_c, &secret)?;
            let path = merge_path_for(&paths, &target_c, &secret)?;
            let directory = target_c
                .directory(&paths)
                .map_err(|e| AppError::from_store(&e, &secret))?;
            let text_opt = read_merge_text_mapped(&paths, &target_c, &secret)?;
            let exists = text_opt.is_some();
            let sha = text_opt.as_ref().map(|text| sha256_hex(text.as_bytes()));
            Ok(MergeDocument {
                target: target_c,
                path,
                directory,
                exists,
                content: text_opt.unwrap_or_default(),
                content_sha256: sha,
            })
        })
        .await
    }

    pub(crate) async fn validate_merge_inner(
        &mut self,
        target: &MergeTarget,
        content: &str,
    ) -> Result<MergeValidationReport, AppError> {
        if content.len() > MAX_MERGE_YAML_BYTES {
            return Ok(merge_validation_limit_report(target.clone()));
        }
        let settings = self
            .load_settings_from_disk()
            .await?
            .core_settings_snapshot();
        let store = self.storage.profile_store.clone();
        let paths = self.storage.paths.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let target_c = target.clone();
        let content_c = content.to_string();
        run_blocking_io(move || {
            build_validation_report(&store, &paths, &secret, &target_c, &content_c, &settings)
        })
        .await
    }

    async fn rollback_saved_merge(
        &mut self,
        target: &MergeTarget,
        previous: Option<String>,
    ) -> Result<(), AppError> {
        let rollback_paths = self.storage.paths.clone();
        let rollback_target = target.clone();
        let rollback_secret = self.storage.settings.controller_secret.clone();
        run_blocking_io(move || {
            match previous {
                Some(prev_text) => {
                    write_merge_file_atomic(&rollback_paths, &rollback_target, &prev_text)
                }
                None => remove_merge_file_if_exists(&rollback_paths, &rollback_target),
            }
            .map_err(|e| AppError::from_store(&e, &rollback_secret))
        })
        .await
    }

    pub(crate) async fn save_merge_inner(
        &mut self,
        target: &MergeTarget,
        content: &str,
        apply: bool,
        condition: MergeWriteCondition,
        op_seq: u64,
    ) -> Result<MergeApplyResult, AppError> {
        if content.len() > MAX_MERGE_YAML_BYTES {
            return Err(invalid_merge_err(
                &format!("merge input exceeds the {MAX_MERGE_YAML_BYTES}-byte limit"),
                &self.storage.settings.controller_secret,
            ));
        }
        let settings_snap = self
            .load_settings_from_disk()
            .await?
            .core_settings_snapshot();
        let store = self.storage.profile_store.clone();
        let paths = self.storage.paths.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let target_c = target.clone();
        let content_c = content.to_string();
        let settings_for_validation = settings_snap.clone();
        let secret_for_task = secret.clone();

        let (previous, report) = run_blocking_io(move || {
            let report = build_validation_report(
                &store,
                &paths,
                &secret_for_task,
                &target_c,
                &content_c,
                &settings_for_validation,
            )?;
            if !report.valid {
                return Err(validation_failed_err(&report, &secret_for_task));
            }
            let previous = read_merge_text_mapped(&paths, &target_c, &secret_for_task)?;
            let write_result = match &condition {
                MergeWriteCondition::Unconditional => {
                    write_merge_file_atomic(&paths, &target_c, &content_c)
                }
                other => write_merge_file_conditional(&paths, &target_c, &content_c, other.clone()),
            };
            write_result.map_err(|e| merge_store_write_error(&e, &secret_for_task))?;
            Ok((previous, report))
        })
        .await?;

        let mut previous = previous;
        let mut applied_to_core = false;
        let affects_running = match self.merge_target_affects_running_core(target).await {
            Ok(affects) => apply && affects,
            Err(err) => {
                let rollback = self.rollback_saved_merge(target, previous.take()).await;
                return Err(merge_error_after_rollback(err, rollback, &secret));
            }
        };
        if affects_running {
            let input = match self
                .candidate_input(
                    CandidateTarget::ActiveProfileOrBootstrap,
                    settings_snap,
                    op_seq,
                )
                .await
            {
                Ok(input) => input,
                Err(err) => {
                    let rollback = self.rollback_saved_merge(target, previous.take()).await;
                    return Err(merge_error_after_rollback(err, rollback, &secret));
                }
            };
            if let Err(failure) = self.apply_candidate_tracked(input).await {
                if failure.commit != CandidateCommitState::Rejected {
                    self.refresh_core_snapshot();
                    return Err(failure.error);
                }
                let rollback = self.rollback_saved_merge(target, previous.take()).await;
                return Err(merge_error_after_rollback(failure.error, rollback, &secret));
            }
            applied_to_core = true;
        }

        let status = self.host.core.as_ref().map(|c| c.status());
        let path = merge_path_for(&self.storage.paths, target, &secret)?;
        Ok(MergeApplyResult {
            target: target.clone(),
            path,
            content_sha256: Some(sha256_hex(content.as_bytes())),
            applied_to_core,
            active_config_generation: status
                .as_ref()
                .and_then(|s| s.active_config_generation.clone()),
            core_generation: self.current_running_gen_str(),
            validation: report,
        })
    }

    pub(crate) async fn reload_merge_inner(
        &mut self,
        target: &MergeTarget,
        op_seq: u64,
    ) -> Result<MergeApplyResult, AppError> {
        let settings_snap = self
            .load_settings_from_disk()
            .await?
            .core_settings_snapshot();
        let store = self.storage.profile_store.clone();
        let paths = self.storage.paths.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let target_c = target.clone();
        let settings_for_validation = settings_snap.clone();

        let (content_sha256, report) = run_blocking_io(move || {
            let text_opt = read_merge_text_mapped(&paths, &target_c, &secret)?;
            let sha = text_opt.as_ref().map(|text| sha256_hex(text.as_bytes()));
            let proposed = text_opt.as_deref().unwrap_or("");
            let report = build_validation_report(
                &store,
                &paths,
                &secret,
                &target_c,
                proposed,
                &settings_for_validation,
            )?;
            Ok((sha, report))
        })
        .await?;

        if !report.valid {
            return Err(validation_failed_err(
                &report,
                &self.storage.settings.controller_secret,
            ));
        }

        let mut applied_to_core = false;
        if self.merge_target_affects_running_core(target).await? {
            let input = self
                .candidate_input(
                    CandidateTarget::ActiveProfileOrBootstrap,
                    settings_snap,
                    op_seq,
                )
                .await?;
            self.apply_candidate(input).await?;
            applied_to_core = true;
        }

        let status = self.host.core.as_ref().map(|c| c.status());
        let secret = self.storage.settings.controller_secret.clone();
        let path = merge_path_for(&self.storage.paths, target, &secret)?;
        Ok(MergeApplyResult {
            target: target.clone(),
            path,
            content_sha256,
            applied_to_core,
            active_config_generation: status
                .as_ref()
                .and_then(|s| s.active_config_generation.clone()),
            core_generation: self.current_running_gen_str(),
            validation: report,
        })
    }

    pub(crate) async fn open_merge_inner(
        &mut self,
        target: &MergeTarget,
        mode: MergeOpenMode,
    ) -> Result<MergeOpenResult, AppError> {
        let store = self.storage.profile_store.clone();
        let paths = self.storage.paths.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let shell = self.platform.config_shell_backend.clone();
        let target_c = target.clone();
        run_blocking_io(move || {
            ensure_target_profile(&store, &target_c, &secret)?;
            let directory = ensure_merge_directory(&paths, &target_c)
                .map_err(|e| AppError::from_store(&e, &secret))?;
            let file_path = merge_path_for(&paths, &target_c, &secret)?;
            let exists = file_exists_regular(&file_path);
            match mode {
                MergeOpenMode::Directory => {
                    shell.open_directory(&directory).map_err(|e| {
                        AppError::from_anyhow(AppErrorKind::StorageFailed, &e, &[&secret])
                    })?;
                    Ok(MergeOpenResult {
                        target: target_c,
                        directory,
                        file_path,
                        exists,
                        launched: true,
                        editor_deferred: false,
                    })
                }
                MergeOpenMode::Editor => {
                    if shell.supports_open_file() {
                        shell.open_file(&file_path).map_err(|e| {
                            AppError::from_anyhow(AppErrorKind::StorageFailed, &e, &[&secret])
                        })?;
                        Ok(MergeOpenResult {
                            target: target_c,
                            directory,
                            file_path,
                            exists,
                            launched: true,
                            editor_deferred: false,
                        })
                    } else {
                        Ok(MergeOpenResult {
                            target: target_c,
                            directory,
                            file_path,
                            exists,
                            launched: false,
                            editor_deferred: true,
                        })
                    }
                }
            }
        })
        .await
    }
}

impl AppActorHandle {
    pub async fn read_merge(&self, target: MergeTarget) -> Result<MergeDocument, AppError> {
        self.execute_typed(AppCommand::ReadMerge { target }, |out| match out {
            CommandOutcome::MergeRead(doc) => Some(doc),
            _ => None,
        })
        .await
    }

    pub async fn validate_merge(
        &self,
        target: MergeTarget,
        content: impl Into<String>,
    ) -> Result<MergeValidationReport, AppError> {
        self.execute_typed(
            AppCommand::ValidateMerge {
                target,
                content: content.into(),
            },
            |out| match out {
                CommandOutcome::MergeValidated(report) => Some(report),
                _ => None,
            },
        )
        .await
    }

    pub async fn save_merge(
        &self,
        target: MergeTarget,
        content: impl Into<String>,
    ) -> Result<MergeApplyResult, AppError> {
        self.save_merge_with_apply(target, content, true).await
    }

    pub async fn save_merge_with_apply(
        &self,
        target: MergeTarget,
        content: impl Into<String>,
        apply: bool,
    ) -> Result<MergeApplyResult, AppError> {
        self.save_merge_with_condition(
            target,
            content.into(),
            apply,
            MergeWriteCondition::Unconditional,
        )
        .await
    }

    pub async fn save_merge_expected(
        &self,
        target: MergeTarget,
        content: impl Into<String>,
        apply: bool,
        expected_sha256: Option<String>,
    ) -> Result<MergeApplyResult, AppError> {
        let condition = match expected_sha256 {
            Some(sha) => MergeWriteCondition::ExpectedSha256(sha),
            None => MergeWriteCondition::ExpectedAbsent,
        };
        self.save_merge_with_condition(target, content.into(), apply, condition)
            .await
    }

    pub async fn create_merge_if_absent(
        &self,
        target: MergeTarget,
        content: impl Into<String>,
    ) -> Result<MergeApplyResult, AppError> {
        self.save_merge_expected(target, content, false, None).await
    }

    async fn save_merge_with_condition(
        &self,
        target: MergeTarget,
        content: String,
        apply: bool,
        condition: MergeWriteCondition,
    ) -> Result<MergeApplyResult, AppError> {
        self.execute_typed(
            AppCommand::SaveMerge {
                target,
                content,
                apply,
                condition,
            },
            |out| match out {
                CommandOutcome::MergeSaved(result) => Some(*result),
                _ => None,
            },
        )
        .await
    }

    pub async fn reload_merge(&self, target: MergeTarget) -> Result<MergeApplyResult, AppError> {
        self.execute_typed(AppCommand::ReloadMerge { target }, |out| match out {
            CommandOutcome::MergeReloaded(result) => Some(*result),
            _ => None,
        })
        .await
    }

    pub async fn open_merge_location(
        &self,
        target: MergeTarget,
        mode: MergeOpenMode,
    ) -> Result<MergeOpenResult, AppError> {
        self.execute_typed(AppCommand::OpenMerge { target, mode }, |out| match out {
            CommandOutcome::MergeLocationOpened(result) => Some(result),
            _ => None,
        })
        .await
    }

    pub async fn open_merge_directory(
        &self,
        target: MergeTarget,
    ) -> Result<MergeOpenResult, AppError> {
        self.open_merge_location(target, MergeOpenMode::Directory)
            .await
    }

    pub async fn open_merge_in_editor(
        &self,
        target: MergeTarget,
    ) -> Result<MergeOpenResult, AppError> {
        self.open_merge_location(target, MergeOpenMode::Editor)
            .await
    }
}
