use crate::*;

/// Executes a non-interactive service action against `ctx` and returns a `SetupReport` whose
/// `exit_code` is the exact process exit code. Never installs or touches real SCM when given an
/// isolated `ServicePaths` root and mock `ScmBackend`.
pub fn run_setup(opts: &SetupOptions, ctx: &SetupContext<'_>) -> SetupReport {
    if let Some(ref rp) = opts.result_path
        && let Err(e) = validate_result_path(rp)
    {
        return base_report(
            opts.action,
            EXIT_INVALID_ARGS,
            "failed",
            format!("invalid --result-path (nothing written): {e}"),
            false,
            false,
        );
    }
    if let Some(ref sid) = opts.authorized_user_sid
        && let Err(e) = validate_user_sid(sid)
    {
        return base_report(
            opts.action,
            EXIT_INVALID_ARGS,
            "failed",
            format!("invalid authorized_user_sid: {e}"),
            false,
            false,
        );
    }

    if ctx.strict_acl {
        for root in [&ctx.paths.program_files_root, &ctx.paths.program_data_root] {
            if let Err(e) = validate_absolute_disk_path(root) {
                return base_report(
                    opts.action,
                    EXIT_PATH_MISMATCH,
                    "failed",
                    e.to_string(),
                    false,
                    false,
                );
            }
            if is_user_writable_location(root) {
                return base_report(
                    opts.action,
                    EXIT_PATH_MISMATCH,
                    "failed",
                    format!("root is a user-writable location: {}", root.display()),
                    false,
                    false,
                );
            }
        }
    }

    // All actions (including Uninstall) run under the same fixed-root named mutex so uninstall
    // can never delete SCM, binaries or .backup dirs while an install/upgrade/rollback is active.
    let _mutex = match acquire_setup_mutex(&ctx.paths.program_files_root, ctx.lock_timeout_ms) {
        Ok(m) => m,
        Err(e) => {
            let scm = scm_snapshot(ctx.backend);
            return base_report(
                opts.action,
                EXIT_LOCK_TIMEOUT,
                "failed",
                e,
                scm.exists,
                scm.running,
            );
        }
    };

    if opts.action != SetupAction::Uninstall && ctx.paths.install_dir.is_dir() {
        for warn in cleanup_stale_install_artifacts(&ctx.paths.install_dir) {
            eprintln!("gpui-proxy-service-setup: stale cleanup warning: {warn}");
        }
    }

    if opts.action == SetupAction::Uninstall {
        return run_uninstall(opts, ctx);
    }

    let payload = match resolve_payload(opts, ctx) {
        Ok(p) => p,
        Err(e) => {
            let scm = scm_snapshot(ctx.backend);
            return base_report(
                opts.action,
                EXIT_HASH_MISMATCH,
                "failed",
                e,
                scm.exists,
                scm.running,
            );
        }
    };

    let expected_quoted = match expected_quoted_path(&ctx.paths.service_exe) {
        Ok(q) => q,
        Err(tf) => {
            let scm = scm_snapshot(ctx.backend);
            return base_report(
                opts.action,
                tf.code,
                "failed",
                tf.message,
                scm.exists,
                scm.running,
            );
        }
    };

    let before = scm_snapshot(ctx.backend);
    if let Some(ref cfg) = before.config
        && !fixed_binary_path_matches(cfg, &expected_quoted, &ctx.paths.service_exe)
        && !(matches!(opts.action, SetupAction::Repair | SetupAction::Upgrade)
            && is_unquoted_fixed_service_path(cfg, &ctx.paths.service_exe))
    {
        let mut rep = base_report(
            opts.action,
            EXIT_FOREIGN_SCM,
            "failed",
            format!(
                "existing SCM registration points to unexpected binary path '{}' (expected '{}') or non-OWN_PROCESS type; refusing to overwrite",
                cfg.binary_path, expected_quoted
            ),
            true,
            before.running,
        );
        rep.value["refusedForeignRegistration"] = json!(true);
        rep.value["binariesRemoved"] = json!(false);
        return rep;
    }

    let sid = match resolve_authorized_sid(opts, ctx) {
        Ok(s) => s,
        Err(e) => {
            return base_report(
                opts.action,
                EXIT_INVALID_ARGS,
                "failed",
                e,
                before.exists,
                before.running,
            );
        }
    };

    let mut before_files = HashMap::new();
    for (name, path) in [
        ("gpui-proxy-service.exe", &ctx.paths.service_exe),
        ("mihomo.exe", &ctx.paths.core_exe),
    ] {
        if path.is_file() {
            match file_sha_and_size(path) {
                Ok((hash, size)) => {
                    before_files.insert(
                        name.to_string(),
                        FileSnapshot {
                            existed: true,
                            sha256: hash,
                            size,
                        },
                    );
                }
                Err(e) => {
                    return base_report(
                        opts.action,
                        EXIT_ABORT_BEFORE_COMMIT,
                        "failed_no_change",
                        e,
                        before.exists,
                        before.running,
                    );
                }
            }
        } else {
            before_files.insert(name.to_string(), FileSnapshot::default());
        }
    }
    let had_before_settings = ctx.paths.settings_file.is_file();
    let before_settings_bytes = if had_before_settings {
        match fs::read(&ctx.paths.settings_file) {
            Ok(b) => Some(b),
            Err(e) => {
                return base_report(
                    opts.action,
                    EXIT_ABORT_BEFORE_COMMIT,
                    "failed_no_change",
                    format!("read existing settings.json failed: {e}"),
                    before.exists,
                    before.running,
                );
            }
        }
    } else {
        None
    };

    let mut commit_started = false;
    let mut stage_dir = PathBuf::new();
    let mut backup_dir = PathBuf::new();
    let tx_result = install_transaction(
        opts,
        ctx,
        &payload,
        &sid,
        &expected_quoted,
        &before,
        &before_files,
        &mut commit_started,
        &mut stage_dir,
        &mut backup_dir,
    );

    match tx_result {
        Ok(report) => report,
        Err(tf) if !commit_started => {
            cleanup_temp_dir(&stage_dir, &ctx.paths.install_dir);
            cleanup_temp_dir(&backup_dir, &ctx.paths.install_dir);
            let mut restart_err = None;
            if before.running {
                let cur = query_service_status_opt(ctx.backend).map(|s| s.state);
                if cur != Some(ServiceState::Running)
                    && let Err(e) = start_service_and_wait(ctx, opts.start_timeout_sec)
                {
                    restart_err = Some(e);
                }
            }
            let after = scm_snapshot(ctx.backend);
            if let Some(re) = restart_err {
                let mut rep = base_report(
                    opts.action,
                    EXIT_ABORT_RESTART_FAILED,
                    "partial",
                    format!(
                        "{}. Prior running service restart also failed: {re}",
                        tf.message
                    ),
                    after.exists,
                    after.running,
                );
                rep.value["partialInstall"] = json!(true);
                return rep;
            }
            base_report(
                opts.action,
                tf.code,
                "failed_no_change",
                tf.message,
                after.exists,
                after.running,
            )
        }
        Err(tf) => {
            let rollback_res = restore_previous_state(
                opts,
                ctx,
                &before,
                &before_files,
                before_settings_bytes.as_deref(),
                had_before_settings,
                &stage_dir,
                &backup_dir,
            );
            let after = scm_snapshot(ctx.backend);
            match rollback_res {
                Ok(()) => {
                    cleanup_temp_dir(&stage_dir, &ctx.paths.install_dir);
                    cleanup_temp_dir(&backup_dir, &ctx.paths.install_dir);
                    let mut rep = base_report(
                        opts.action,
                        EXIT_ROLLED_BACK,
                        "failed_rolled_back",
                        format!(
                            "Operation failed and prior verified state was restored (rolledBack=true). Original error: {}",
                            tf.message
                        ),
                        after.exists,
                        after.running,
                    );
                    rep.value["rolledBack"] = json!(true);
                    rep
                }
                Err(rb_err) => {
                    let mut rep = base_report(
                        opts.action,
                        EXIT_ROLLBACK_FAILED,
                        "partial",
                        format!(
                            "Operation failed and rollback was NOT fully verified. Error: {}. Rollback errors: {rb_err}",
                            tf.message
                        ),
                        after.exists,
                        after.running,
                    );
                    rep.value["partialInstall"] = json!(true);
                    rep.value["recoveryBackupDir"] = json!(backup_dir.to_string_lossy());
                    rep.value["recoveryStageDir"] = json!(stage_dir.to_string_lossy());
                    rep
                }
            }
        }
    }
}

pub fn resolve_authorized_sid_from_sources<P, E, C>(
    opts: &SetupOptions,
    persisted: P,
    explorer_owner: E,
    current_user: C,
) -> Result<String, String>
where
    P: FnOnce() -> Option<String>,
    E: FnOnce() -> Option<String>,
    C: FnOnce() -> Result<String, String>,
{
    if let Some(ref sid) = opts.authorized_user_sid {
        validate_user_sid(sid)?;
        return Ok(sid.clone());
    }
    if matches!(opts.action, SetupAction::Repair | SetupAction::Upgrade)
        && let Some(sid) = persisted()
        && validate_user_sid(&sid).is_ok()
    {
        return Ok(sid);
    }
    if let Some(sid) = explorer_owner()
        && validate_token_user_sid(&sid).is_ok()
    {
        return Ok(sid);
    }
    let current = current_user()?;
    validate_token_user_sid(&current)?;
    Ok(current)
}

pub fn resolve_authorized_sid(
    opts: &SetupOptions,
    ctx: &SetupContext<'_>,
) -> Result<String, String> {
    resolve_authorized_sid_from_sources(
        opts,
        || read_trusted_persisted_sid(ctx),
        active_console_explorer_sid,
        || {
            gpui_proxy_platform::current_user_sid()
                .map_err(|e| format!("could not resolve current user SID: {e}"))
        },
    )
}
