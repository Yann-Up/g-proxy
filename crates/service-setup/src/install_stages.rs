use crate::*;

pub fn commit_staged_binary(
    staged: &Path,
    target: &Path,
    install_dir: &Path,
    strict_acl: bool,
) -> Result<(), String> {
    let tmp = install_dir.join(format!(".commit-{}.tmp", Uuid::new_v4().simple()));
    let res: Result<(), String> = (|| {
        fs::copy(staged, &tmp).map_err(|e| format!("commit temp copy: {e}"))?;
        apply_binary_file_acl(&tmp, strict_acl)?;
        atomic_replace_file(&tmp, target)?;
        apply_binary_file_acl(target, strict_acl)?;
        assert_acl(
            target,
            ProtectedAclPolicy::default(),
            AclTarget::File,
            strict_acl,
        )
    })();
    // Always remove leftover .commit-*.tmp on failure (after atomic replace tmp no longer exists).
    if tmp.exists() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[allow(clippy::too_many_arguments)]
pub fn install_transaction(
    opts: &SetupOptions,
    ctx: &SetupContext<'_>,
    payload: &ResolvedPayload,
    sid: &str,
    expected_quoted: &str,
    before: &ScmSnapshot,
    before_files: &HashMap<String, FileSnapshot>,
    commit_started: &mut bool,
    stage_dir: &mut PathBuf,
    backup_dir: &mut PathBuf,
) -> Result<SetupReport, TxFailure> {
    if before.exists && before.state != Some(ServiceState::Stopped) {
        stop_service_and_wait(ctx, opts.stop_timeout_sec)
            .map_err(|e| TxFailure::new(EXIT_STOP_FAILED, e))?;
    }
    if !wait_target_core_exit(ctx, opts.stop_timeout_sec.clamp(1, 5)) {
        return Err(TxFailure::new(
            EXIT_CORE_STILL_RUNNING,
            "service mihomo.exe is still running after SCM stop; refusing to replace binaries",
        ));
    }

    for dir in [&ctx.paths.app_dir, &ctx.paths.install_dir] {
        apply_dir_acl(dir, true, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }
    if let Some(data_root) = ctx.paths.data_dir.parent() {
        apply_dir_acl(data_root, false, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }
    for dir in [
        &ctx.paths.data_dir,
        &ctx.paths.runtime_dir,
        &ctx.paths.providers_dir,
        &ctx.paths.logs_dir,
    ] {
        apply_dir_acl(dir, false, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }

    *stage_dir = ctx
        .paths
        .install_dir
        .join(format!(".staging-{}", Uuid::new_v4().simple()));
    apply_dir_acl(stage_dir, true, ctx.strict_acl)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    let staged_svc = stage_dir.join("gpui-proxy-service.exe");
    let staged_core = stage_dir.join("mihomo.exe");
    for (src, dst, sha, size) in [
        (
            &payload.service_src,
            &staged_svc,
            payload.service_sha256.as_str(),
            payload.service_size,
        ),
        (
            &payload.core_src,
            &staged_core,
            payload.core_sha256.as_str(),
            payload.core_size,
        ),
    ] {
        fs::copy(src, dst)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, format!("stage copy: {e}")))?;
        apply_binary_file_acl(dst, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
        assert_hash_and_size(dst, sha, size)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }

    let settings = ServiceConfigFile {
        version: SERVICE_CONFIG_VERSION,
        authorized_user_sid: sid.to_string(),
        service_version: payload.service_version.clone(),
        core_sha256: Some(payload.core_sha256.clone()),
    };
    let mut settings_bytes = serde_json::to_vec_pretty(&settings).map_err(|e| {
        TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, format!("serialize settings: {e}"))
    })?;
    settings_bytes.push(b'\n');
    let staged_settings = stage_dir.join("settings.json");
    write_bytes_atomic_protected(&staged_settings, &settings_bytes, false, ctx.strict_acl)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::AfterStaging) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault AfterStaging",
        ));
    }

    *backup_dir = ctx
        .paths
        .install_dir
        .join(format!(".backup-{}", Uuid::new_v4().simple()));
    apply_dir_acl(backup_dir, true, ctx.strict_acl)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    for (name, target) in [
        ("gpui-proxy-service.exe", &ctx.paths.service_exe),
        ("mihomo.exe", &ctx.paths.core_exe),
    ] {
        let info = &before_files[name];
        if info.existed {
            let bak = backup_dir.join(name);
            fs::copy(target, &bak).map_err(|e| {
                TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, format!("backup copy: {e}"))
            })?;
            assert_hash_and_size(&bak, &info.sha256, info.size)
                .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
        }
    }

    *commit_started = true;
    for (staged, target) in [
        (&staged_svc, &ctx.paths.service_exe),
        (&staged_core, &ctx.paths.core_exe),
    ] {
        commit_staged_binary(staged, target, &ctx.paths.install_dir, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }
    assert_hash_and_size(
        &ctx.paths.service_exe,
        &payload.service_sha256,
        payload.service_size,
    )
    .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    assert_hash_and_size(&ctx.paths.core_exe, &payload.core_sha256, payload.core_size)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::AfterBinaryCommit) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault AfterBinaryCommit",
        ));
    }

    write_bytes_atomic_protected(
        &ctx.paths.settings_file,
        &settings_bytes,
        false,
        ctx.strict_acl,
    )
    .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    assert_settings_file(
        &ctx.paths.settings_file,
        sid,
        &payload.service_version,
        &payload.core_sha256,
        ctx.strict_acl,
    )
    .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::AfterSettingsCommit) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault AfterSettingsCommit",
        ));
    }

    match query_service_config_opt(ctx.backend)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?
    {
        None => {
            let params = CreateServiceParams {
                service_name: SERVICE_NAME.to_string(),
                display_name: SERVICE_DISPLAY_NAME.to_string(),
                binary_path_quoted: expected_quoted.to_string(),
                start_type: ServiceStartType::Automatic.as_win32(),
            };
            match ctx.backend.create_service(&params) {
                Ok(()) => {}
                Err(1073) => {} // Already exists (race); verified below.
                Err(code) => {
                    return Err(TxFailure::new(
                        EXIT_ABORT_BEFORE_COMMIT,
                        format!("CreateServiceW failed with Win32 error {code}"),
                    ));
                }
            }
        }
        Some(cfg) if !fixed_binary_path_matches(&cfg, expected_quoted, &ctx.paths.service_exe) => {
            if matches!(opts.action, SetupAction::Repair | SetupAction::Upgrade)
                && is_unquoted_fixed_service_path(&cfg, &ctx.paths.service_exe)
            {
                ctx.set_binary_path_quoted(expected_quoted).map_err(|e| {
                    TxFailure::new(
                        EXIT_ABORT_BEFORE_COMMIT,
                        format!("repair unquoted SCM binary path failed: {e}"),
                    )
                })?;
                let after_cfg = query_service_config_opt(ctx.backend)
                    .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?
                    .ok_or_else(|| {
                        TxFailure::new(
                            EXIT_ABORT_BEFORE_COMMIT,
                            "SCM registration vanished after binary path repair".to_string(),
                        )
                    })?;
                if !fixed_binary_path_matches(&after_cfg, expected_quoted, &ctx.paths.service_exe) {
                    return Err(TxFailure::new(
                        EXIT_ABORT_BEFORE_COMMIT,
                        format!(
                            "SCM binary path still not exact quoted path after repair: '{}'",
                            after_cfg.binary_path
                        ),
                    ));
                }
            } else {
                return Err(TxFailure::new(
                    EXIT_FOREIGN_SCM,
                    format!("SCM binary path changed concurrently: {}", cfg.binary_path),
                ));
            }
        }
        Some(_) => {}
    }

    // Restore Automatic start type on pre-existing registrations too (e.g. Disabled/Manual repair).
    let cur_start_type = query_service_config_opt(ctx.backend)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?
        .map(|c| c.start_type);
    if cur_start_type != Some(ServiceStartType::Automatic.as_win32()) {
        ctx.set_service_start_type(ServiceStartType::Automatic.as_win32())
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::AfterScmRegister) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault AfterScmRegister",
        ));
    }
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::BeforeServiceStart) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault BeforeServiceStart",
        ));
    }

    start_service_and_wait(ctx, opts.start_timeout_sec)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    assert_final_service_state(ctx, expected_quoted, payload, sid)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    cleanup_temp_dir(stage_dir, &ctx.paths.install_dir);
    cleanup_temp_dir(backup_dir, &ctx.paths.install_dir);
    *stage_dir = PathBuf::new();
    *backup_dir = PathBuf::new();

    let verb_done = match opts.action {
        SetupAction::Install => "installed",
        SetupAction::Repair => "repaired",
        SetupAction::Upgrade => "upgraded",
        SetupAction::Uninstall => "updated",
    };
    let mut rep = base_report(
        opts.action,
        EXIT_OK,
        "succeeded",
        format!(
            "Service {verb_done} and verified: fixed quoted SCM path, SHA-256 and protected ACLs, settings.json and running state confirmed."
        ),
        true,
        true,
    );
    rep.value["binaryPath"] = json!(expected_quoted);
    rep.value["serviceSha256"] = json!(payload.service_sha256);
    rep.value["coreSha256"] = json!(payload.core_sha256);
    rep.value["serviceVersion"] = json!(payload.service_version);
    rep.value["aclVerified"] = json!(true);
    Ok(rep)
}
