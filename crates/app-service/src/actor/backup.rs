use super::*;
use crate::backup::{
    BackupExportReport, BackupImportOptions, BackupImportReport, MissingProfilePolicy,
};
use core_manager::backup::{
    self as core_backup, BackupError, BackupFile, MergeTemplateEntry, export_backup_no_clobber,
    read_import_backup_file,
};
use core_manager::merge::{
    MAX_MERGE_YAML_BYTES, MergeTarget, MergeWriteCondition,
    generate_semantic_candidate_with_layers, read_merge_file, remove_merge_file_if_exists,
    sha256_hex, write_merge_file_conditional,
};
use core_manager::settings::validate_settings_for_save;
use core_manager::subscription::ParseLimits;
use gpui_proxy_platform::hotkey::HotkeyRegistrationState;

fn map_backup_error(err: BackupError) -> AppError {
    let kind = match &err {
        BackupError::DestinationExists | BackupError::Io { .. } => AppErrorKind::StorageFailed,
        BackupError::UnsafeMergeContent { .. } | BackupError::InvalidMerge { .. } => {
            AppErrorKind::CoreConfigRejected
        }
        _ => AppErrorKind::SettingsInvalid,
    };
    AppError::new(kind, err.user_message())
}

fn merge_read_err(_secret: &str, err: StoreError) -> AppError {
    match &err {
        StoreError::ProfileNotFound { .. } | StoreError::RevisionNotFound { .. } => AppError::new(
            AppErrorKind::ProfileNotFound,
            "本地引用的订阅或源配置不存在，未修改任何文件",
        ),
        StoreError::InvalidId { .. } => AppError::new(
            AppErrorKind::SettingsInvalid,
            "备份包含无效的订阅标识，未修改任何文件",
        ),
        _ => AppError::new(
            AppErrorKind::StorageFailed,
            "读取本地设置或覆写模板失败，未修改导入之外的文件",
        ),
    }
}

struct PlannedMerge {
    target: MergeTarget,
    content: String,
    previous: Option<String>,
}

struct CommittedBackupSnapshot {
    prior_settings: AppSettings,
    new_settings_sha: String,
    prior_merges: Vec<(MergeTarget, Option<String>)>,
    written_merges: Vec<(MergeTarget, String)>,
}

fn restore_merge_lists_sync(
    paths: &AppPaths,
    prior: &[(MergeTarget, Option<String>)],
    written: &[(MergeTarget, String)],
) -> bool {
    let mut ok = true;
    for ((target, previous), (_, written_text)) in prior.iter().zip(written.iter()).rev() {
        let current_sha = read_merge_file(paths, target)
            .ok()
            .flatten()
            .map(|t| sha256_hex(t.as_bytes()));
        let expected_sha = sha256_hex(written_text.as_bytes());
        if current_sha.as_deref() != Some(expected_sha.as_str()) {
            ok = false;
            continue;
        }
        let res = match previous {
            Some(text) => write_merge_file_conditional(
                paths,
                target,
                text,
                MergeWriteCondition::ExpectedSha256(expected_sha),
            ),
            None => remove_merge_file_if_exists(paths, target),
        };
        if res.is_err() {
            ok = false;
        }
    }
    ok
}

fn restore_snapshot_sync(
    paths: &AppPaths,
    store: &SettingsStore,
    snap: &CommittedBackupSnapshot,
) -> bool {
    let mut ok = restore_merge_lists_sync(paths, &snap.prior_merges, &snap.written_merges);
    if store
        .save_conditional(&snap.prior_settings, Some(&snap.new_settings_sha))
        .is_err()
    {
        ok = false;
    }
    ok
}

fn validate_effective_candidates(
    store: &ProfileStore,
    paths: &AppPaths,
    secret: &str,
    proposed_settings: &AppSettings,
    kept_entries: &[MergeTemplateEntry],
) -> Result<Option<String>, AppError> {
    validate_settings_for_save(proposed_settings).map_err(|_| {
        AppError::new(
            AppErrorKind::SettingsInvalid,
            "导入的偏好设置未通过本地设置校验，未修改任何文件",
        )
    })?;
    let profiles_file = store
        .load_profiles()
        .map_err(|e| merge_read_err(secret, e))?;
    let imported_global = kept_entries
        .iter()
        .find(|e| matches!(e.target, MergeTarget::Global))
        .map(|e| e.content.clone());
    let current_global =
        read_merge_file(paths, &MergeTarget::Global).map_err(|e| merge_read_err(secret, e))?;
    let proposed_global = imported_global.or(current_global);

    let core_snap = proposed_settings.core_settings_snapshot();
    if profiles_file.profiles.is_empty() {
        generate_semantic_candidate_with_layers(
            None,
            proposed_global.as_deref(),
            None,
            &core_snap,
            &ParseLimits::default(),
        )
        .map_err(|_| {
            AppError::new(
                AppErrorKind::CoreConfigRejected,
                "导入后的全局候选配置未通过静态校验，未修改任何本地文件",
            )
        })?;
        return Ok(profiles_file.active_profile_id);
    }

    for entry in &profiles_file.profiles {
        let rev = entry
            .active_revision
            .clone()
            .or_else(|| latest_revision_on_disk(paths, &entry.id));
        let source_yaml = match rev {
            Some(rev) => Some(
                store
                    .read_source_revision(&entry.id, &rev)
                    .map_err(|e| merge_read_err(secret, e))?,
            ),
            None => None,
        };
        let target = MergeTarget::Profile {
            profile_id: entry.id.clone(),
        };
        let proposed_profile = match kept_entries.iter().find(|e| e.target == target) {
            Some(imported) => Some(imported.content.clone()),
            None => read_merge_file(paths, &target).map_err(|e| merge_read_err(secret, e))?,
        };
        generate_semantic_candidate_with_layers(
            source_yaml.as_deref(),
            proposed_global.as_deref(),
            proposed_profile.as_deref(),
            &core_snap,
            &ParseLimits::default(),
        )
        .map_err(|_| {
            AppError::new(
                AppErrorKind::CoreConfigRejected,
                "导入后的候选配置静态校验失败，未修改任何设置或覆写文件",
            )
        })?;
    }
    Ok(profiles_file.active_profile_id)
}

impl ActorState {
    pub(crate) async fn export_backup_inner(
        &mut self,
        path: &Path,
    ) -> Result<BackupExportReport, AppError> {
        core_backup::validate_local_backup_path_shape(path).map_err(map_backup_error)?;
        let store = self.storage.settings_store.clone();
        let profile_store = self.storage.profile_store.clone();
        let paths = self.storage.paths.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let dest = path.to_path_buf();
        run_blocking_io(move || {
            let settings = store.load().map_err(|e| merge_read_err(&secret, e))?;
            let profiles = profile_store
                .load_profiles()
                .map_err(|e| merge_read_err(&secret, e))?;
            let mut file =
                core_backup::build_export_file(&settings, &paths).map_err(map_backup_error)?;
            file.merge_templates
                .retain(|entry| match entry.target.profile() {
                    None => true,
                    Some(pid) => profiles.profiles.iter().any(|p| p.id == pid),
                });
            let template_count = file.merge_templates.len();
            let bytes_written = export_backup_no_clobber(&dest, &file).map_err(map_backup_error)?;
            Ok(BackupExportReport {
                schema_version: file.schema_version,
                bytes_written,
                template_count,
            })
        })
        .await
    }

    pub(crate) async fn import_backup_inner(
        &mut self,
        path: &Path,
        options: BackupImportOptions,
        op_seq: u64,
    ) -> Result<BackupImportReport, AppError> {
        core_backup::validate_local_backup_path_shape(path).map_err(map_backup_error)?;
        let source = path.to_path_buf();
        let file: BackupFile =
            run_blocking_io(move || read_import_backup_file(&source).map_err(map_backup_error))
                .await?;
        if file.schema_version != core_backup::BACKUP_SCHEMA_VERSION {
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "备份版本不受支持，未修改任何文件",
            ));
        }

        self.guard_no_unresolved_settings_unknown().await?;
        let current_settings = self.load_settings_from_disk().await?;
        let proposed_settings = file.preferences.apply_to(&current_settings);
        validate_settings_for_save(&proposed_settings).map_err(|_| {
            AppError::new(
                AppErrorKind::SettingsInvalid,
                "导入的偏好设置无效，未修改任何本地文件",
            )
        })?;

        let profile_store = self.storage.profile_store.clone();
        let paths = self.storage.paths.clone();
        let secret = self.storage.settings.controller_secret.clone();
        let policy = options.missing_profile_policy;
        let proposed_for_validation = proposed_settings.clone();
        let (kept_entries, skipped_templates, active_id) =
            tokio::task::spawn_blocking(move || {
                let profiles = profile_store
                    .load_profiles()
                    .map_err(|e| merge_read_err(&secret, e))?;
                let mut kept = Vec::new();
                let mut skipped = 0usize;
                for entry in &file.merge_templates {
                    if let Some(pid) = entry.target.profile()
                        && !profiles.profiles.iter().any(|p| p.id.as_str() == pid)
                    {
                        match policy {
                            MissingProfilePolicy::Reject => {
                                return Err(AppError::new(
                                    AppErrorKind::ProfileNotFound,
                                    "备份引用的订阅配置在本机不存在；默认策略拒绝导入且未创建订阅或修改文件",
                                ));
                            }
                            MissingProfilePolicy::SkipMissing => {
                                skipped += 1;
                                continue;
                            }
                        }
                    }
                    if entry.content.len() > MAX_MERGE_YAML_BYTES {
                        return Err(AppError::new(
                            AppErrorKind::SettingsInvalid,
                            "覆写模板超过单文件大小上限",
                        ));
                    }
                    kept.push(entry.clone());
                }
                let active_id = validate_effective_candidates(
                    &profile_store,
                    &paths,
                    &secret,
                    &proposed_for_validation,
                    &kept,
                )?;
                Ok((kept, skipped, active_id))
            })
            .await
            .map_err(|_| AppError::new(AppErrorKind::StorageFailed, "备份预校验任务未正常完成"))??;

        let settings_store = self.storage.settings_store.clone();
        let paths_for_commit = self.storage.paths.clone();
        let prior_for_commit = current_settings.clone();
        let proposed_for_commit = proposed_settings.clone();
        let commit_result =
            run_blocking_io(move || -> Result<CommittedBackupSnapshot, AppError> {
                let mut planned = Vec::new();
                for entry in &kept_entries {
                    let previous =
                        read_merge_file(&paths_for_commit, &entry.target).map_err(|e| {
                            AppError::from_store(&e, &prior_for_commit.controller_secret)
                        })?;
                    planned.push(PlannedMerge {
                        target: entry.target.clone(),
                        content: entry.content.clone(),
                        previous,
                    });
                }
                let prior_settings_sha = settings_store.main_sha256();
                let mut prior_merges: Vec<(MergeTarget, Option<String>)> = Vec::new();
                let mut written_merges: Vec<(MergeTarget, String)> = Vec::new();
                for item in &planned {
                    let condition = match &item.previous {
                        Some(prev) => {
                            MergeWriteCondition::ExpectedSha256(sha256_hex(prev.as_bytes()))
                        }
                        None => MergeWriteCondition::ExpectedAbsent,
                    };
                    if let Err(err) = write_merge_file_conditional(
                        &paths_for_commit,
                        &item.target,
                        &item.content,
                        condition,
                    ) {
                        let restored = restore_merge_lists_sync(
                            &paths_for_commit,
                            &prior_merges,
                            &written_merges,
                        );
                        let _ = err;
                        let msg = if restored {
                            "导入覆写模板时检测到外部修改或写入失败，已回滚本次覆写改动且设置未变更"
                        } else {
                            "导入覆写模板写入失败且部分回滚未完成，请检查本地覆写文件"
                        };
                        return Err(AppError::new(AppErrorKind::StorageFailed, msg));
                    }
                    prior_merges.push((item.target.clone(), item.previous.clone()));
                    written_merges.push((item.target.clone(), item.content.clone()));
                }
                if settings_store
                    .save_conditional(&proposed_for_commit, prior_settings_sha.as_deref())
                    .is_err()
                {
                    let restored =
                        restore_merge_lists_sync(&paths_for_commit, &prior_merges, &written_merges);
                    let msg = if restored {
                        "导入设置写入失败（可能存在外部修改），已回滚覆写文件且保留原设置"
                    } else {
                        "导入设置写入失败且覆写回滚未完成，请检查本地配置"
                    };
                    return Err(AppError::new(AppErrorKind::StorageFailed, msg));
                }
                let new_settings_sha = settings_store.main_sha256().ok_or_else(|| {
                    AppError::new(AppErrorKind::StorageFailed, "导入后设置文件状态不可读")
                })?;
                Ok(CommittedBackupSnapshot {
                    prior_settings: prior_for_commit,
                    new_settings_sha,
                    prior_merges,
                    written_merges,
                })
            })
            .await;

        let snapshot = commit_result?;
        let running = self
            .host
            .core
            .as_ref()
            .is_some_and(|c| matches!(c.status().state, CoreState::Running { .. }));
        let merge_affects_running =
            snapshot
                .written_merges
                .iter()
                .any(|(target, _)| match target {
                    MergeTarget::Global => true,
                    MergeTarget::Profile { profile_id } => {
                        active_id.as_deref() == Some(profile_id.as_str())
                    }
                });
        let core_changed = snapshot.prior_settings.core_settings_snapshot()
            != proposed_settings.core_settings_snapshot();
        let needs_core_apply = running && (core_changed || merge_affects_running);
        let mut applied_to_core = false;

        if needs_core_apply {
            let input = match self
                .candidate_input(
                    CandidateTarget::ActiveProfileOrBootstrap,
                    proposed_settings.core_settings_snapshot(),
                    op_seq,
                )
                .await
            {
                Ok(input) => input,
                Err(err) => {
                    let paths_rb = self.storage.paths.clone();
                    let store_rb = self.storage.settings_store.clone();
                    let rb_ok = tokio::task::spawn_blocking(move || {
                        restore_snapshot_sync(&paths_rb, &store_rb, &snapshot)
                    })
                    .await
                    .unwrap_or(false);
                    if let Ok(latest) = self.load_settings_from_disk().await {
                        self.storage.settings = latest;
                    }
                    self.refresh_settings_snapshot();
                    self.refresh_core_snapshot();
                    self.publish();
                    let msg = if rb_ok {
                        format!("导入候选生成失败，已恢复原设置与覆写文件：{}", err.message)
                    } else {
                        format!(
                            "导入候选生成失败且本地回滚未完成，部分导入文件可能保留：{}",
                            err.message
                        )
                    };
                    return Err(AppError::with_secrets(
                        err.kind,
                        msg,
                        &[&self.storage.settings.controller_secret],
                    ));
                }
            };
            match self.apply_candidate_tracked(input).await {
                Ok(_) => {
                    applied_to_core = true;
                    if let Ok(latest) = self.load_settings_from_disk().await {
                        self.storage.settings = latest;
                    }
                    self.refresh_settings_snapshot();
                    self.refresh_core_snapshot();
                }
                Err(failure) if failure.commit != CandidateCommitState::Rejected => {
                    if let Ok(latest) = self.load_settings_from_disk().await {
                        self.storage.settings = latest;
                    }
                    self.refresh_settings_snapshot();
                    self.refresh_core_snapshot();
                    let desired_hotkeys = self.storage.settings.global_hotkeys.clone();
                    let _ = self.apply_hotkeys_runtime(desired_hotkeys, false).await;
                    self.publish();
                    return Err(AppError::with_secrets(
                        failure.error.kind,
                        format!(
                            "备份已写入本地文件，但内核应用未完成确认；按提交后语义保留新文件且未回滚：{}",
                            failure.error.message
                        ),
                        &[&self.storage.settings.controller_secret],
                    ));
                }
                Err(failure) => {
                    let paths_rb = self.storage.paths.clone();
                    let store_rb = self.storage.settings_store.clone();
                    let rb_ok = tokio::task::spawn_blocking(move || {
                        restore_snapshot_sync(&paths_rb, &store_rb, &snapshot)
                    })
                    .await
                    .unwrap_or(false);
                    if let Ok(latest) = self.load_settings_from_disk().await {
                        self.storage.settings = latest;
                    }
                    self.refresh_settings_snapshot();
                    self.refresh_core_snapshot();
                    self.publish();
                    let msg = if rb_ok {
                        format!(
                            "内核明确拒绝导入后的候选配置，已恢复原设置与覆写文件：{}",
                            failure.error.message
                        )
                    } else {
                        format!(
                            "内核拒绝导入且本地回滚未完成，请检查本地设置：{}",
                            failure.error.message
                        )
                    };
                    return Err(AppError::with_secrets(
                        failure.error.kind,
                        msg,
                        &[&self.storage.settings.controller_secret],
                    ));
                }
            }
        }

        if let Ok(latest) = self.load_settings_from_disk().await {
            self.storage.settings = latest;
        }
        self.refresh_settings_snapshot();
        self.refresh_core_snapshot();
        if snapshot.prior_settings.system_proxy_bypass != self.storage.settings.system_proxy_bypass
        {
            self.sync_sysproxy_after_core_change().await;
        }
        let hotkey_snap = self
            .apply_hotkeys_runtime(self.storage.settings.global_hotkeys.clone(), false)
            .await?;
        let mut warnings = Vec::new();
        if skipped_templates > 0 {
            warnings.push(format!(
                "已按所选策略跳过 {skipped_templates} 个本机不存在的订阅覆写模板"
            ));
        }
        if hotkey_snap.toggle_system_proxy.state == HotkeyRegistrationState::Conflict
            || hotkey_snap.cycle_proxy_mode.state == HotkeyRegistrationState::Conflict
            || hotkey_snap.toggle_system_proxy.state == HotkeyRegistrationState::Failed
            || hotkey_snap.cycle_proxy_mode.state == HotkeyRegistrationState::Failed
        {
            warnings.push("部分全局快捷键未能注册成功，请在全局快捷键卡片查看状态".to_string());
        }
        let imported_templates = snapshot.written_merges.len();
        self.publish();
        Ok(BackupImportReport {
            schema_version: core_backup::BACKUP_SCHEMA_VERSION,
            imported_templates,
            skipped_templates,
            committed: true,
            applied_to_core,
            warnings,
        })
    }
}
