use crate::*;

pub fn run_uninstall(opts: &SetupOptions, ctx: &SetupContext<'_>) -> SetupReport {
    let expected_quoted = format!("\"{}\"", ctx.paths.service_exe.to_string_lossy());
    let cfg = match query_service_config_opt(ctx.backend) {
        Ok(c) => c,
        Err(e) => return base_report(opts.action, EXIT_FAILED, "failed", e, false, false),
    };

    if let Some(ref cfg) = cfg {
        let st = query_service_status_opt(ctx.backend).map(|s| s.state);
        let running = st == Some(ServiceState::Running);
        if !fixed_binary_path_matches(cfg, &expected_quoted, &ctx.paths.service_exe) {
            let mut rep = base_report(
                opts.action,
                EXIT_FOREIGN_SCM,
                "failed",
                format!(
                    "Refusing to stop or delete service: SCM binary path '{}' or type {} does not match fixed OWN_PROCESS service registration.",
                    cfg.binary_path, cfg.service_type
                ),
                true,
                running,
            );
            rep.value["refusedForeignRegistration"] = json!(true);
            rep.value["binariesRemoved"] = json!(false);
            return rep;
        }
        if st != Some(ServiceState::Stopped) {
            match ctx.backend.stop_service(SERVICE_NAME) {
                Ok(()) => {}
                Err(1062) | Err(1061) => {}
                Err(code) => {
                    return base_report(
                        opts.action,
                        EXIT_UNINSTALL_STOP_FAILED,
                        "failed",
                        format!("Service stop failed (Win32 {code}); service remains installed."),
                        true,
                        running,
                    );
                }
            }
            if stop_service_and_wait(ctx, opts.stop_timeout_sec).is_err() {
                return base_report(
                    opts.action,
                    EXIT_UNINSTALL_STOP_FAILED,
                    "failed",
                    "Timed out waiting for service stop; Core/TUN cleanup not confirmed.",
                    true,
                    true,
                );
            }
        }
        if !wait_target_core_exit(ctx, 5) {
            return base_report(
                opts.action,
                EXIT_UNINSTALL_STOP_FAILED,
                "failed",
                "Service SCM entry stopped, but service mihomo.exe is still running; TUN cleanup unconfirmed and service not removed.",
                true,
                false,
            );
        }
        match ctx.backend.delete_service(SERVICE_NAME) {
            Ok(()) => {}
            Err(1060) | Err(1072) => {}
            Err(code) => {
                let mut rep = base_report(
                    opts.action,
                    EXIT_SCM_DELETE_FAILED,
                    "uninstall_partial",
                    format!("DeleteService failed (Win32 {code}); service remains installed."),
                    true,
                    false,
                );
                rep.value["binariesRemoved"] = json!(false);
                return rep;
            }
        }
        if !wait_scm_absent(ctx.backend, opts.delete_timeout_sec) {
            let mut rep = base_report(
                opts.action,
                EXIT_SCM_DELETE_FAILED,
                "deletion_pending",
                "Service deletion is still pending in SCM. Binaries left in place; NOT reported as uninstalled.",
                true,
                false,
            );
            rep.value["deletionPending"] = json!(true);
            rep.value["binariesRemoved"] = json!(false);
            return rep;
        }
    }

    let mut binary_errors: Vec<String> = Vec::new();
    for p in [&ctx.paths.service_exe, &ctx.paths.core_exe] {
        if p.exists() {
            if let Err(e) = verify_no_reparse_points(p) {
                binary_errors.push(format!("reparse check before remove {}: {e}", p.display()));
            } else if let Err(e) = fs::remove_file(p) {
                binary_errors.push(format!("remove {}: {e}", p.display()));
            }
        }
        if p.exists() {
            binary_errors.push(format!(
                "binary {} still present after removal",
                p.display()
            ));
        }
    }
    binary_errors.extend(cleanup_stale_install_artifacts(&ctx.paths.install_dir));
    let binaries_removed =
        binary_errors.is_empty() && !ctx.paths.service_exe.exists() && !ctx.paths.core_exe.exists();

    let core_home_dir = ctx.paths.data_dir.join("core-home");
    let control_dir = ctx.paths.data_dir.join("control");
    let mut data_errors: Vec<String> = Vec::new();
    if opts.remove_service_data {
        for sub_path in [
            &ctx.paths.runtime_dir,
            &ctx.paths.providers_dir,
            &core_home_dir,
            &ctx.paths.logs_dir,
            &control_dir,
        ] {
            // Never remove outside the fixed service data root.
            if !path_is_strictly_inside(sub_path, &ctx.paths.data_dir) {
                data_errors.push(format!(
                    "refusing removal outside data_dir: {}",
                    sub_path.display()
                ));
                continue;
            }
            if sub_path.exists() {
                if let Err(e) = verify_no_reparse_points(sub_path) {
                    data_errors.push(format!(
                        "reparse check before remove {}: {e}",
                        sub_path.display()
                    ));
                } else if let Err(e) = open_pinned_directory(sub_path, 0)
                    .map_err(|e| e.to_string())
                    .and_then(|_| {
                        fs::remove_dir_all(sub_path).map_err(|e| format!("remove_dir_all: {e}"))
                    })
                {
                    data_errors.push(format!(
                        "remove directory {} failed: {e}",
                        sub_path.display()
                    ));
                }
            }
            if sub_path.exists() {
                data_errors.push(format!("directory {} still present", sub_path.display()));
            }
        }
        if ctx.paths.settings_file.exists()
            || fs::symlink_metadata(&ctx.paths.settings_file).is_ok()
        {
            match validate_settings_before_delete(&ctx.paths.settings_file, ctx.strict_acl) {
                Ok(()) => {
                    if let Err(e) = fs::remove_file(&ctx.paths.settings_file) {
                        data_errors.push(format!("remove settings.json failed: {e}"));
                    }
                }
                Err(e) => data_errors.push(format!("settings.json validation before delete: {e}")),
            }
            if ctx.paths.settings_file.exists() {
                data_errors.push("settings.json still present after removal".to_string());
            }
        }
    }

    let runtime_present = ctx.paths.runtime_dir.exists();
    let providers_present = ctx.paths.providers_dir.exists();
    let settings_present = ctx.paths.settings_file.exists();
    let logs_present = ctx.paths.logs_dir.exists();
    let core_home_present = core_home_dir.exists();
    let control_present = control_dir.exists();
    let service_data_preserved = if opts.remove_service_data {
        runtime_present
            || providers_present
            || settings_present
            || logs_present
            || core_home_present
            || control_present
    } else {
        true
    };

    let after = query_service_config_opt(ctx.backend).unwrap_or(None);
    let after_running =
        query_service_status_opt(ctx.backend).map(|s| s.state) == Some(ServiceState::Running);
    if !binary_errors.is_empty() || !data_errors.is_empty() || after.is_some() {
        let mut all_errors = binary_errors;
        all_errors.extend(data_errors);
        let msg = if !all_errors.is_empty() {
            all_errors.join("; ")
        } else {
            "Service still visible in SCM after removal.".to_string()
        };
        let mut rep = base_report(
            opts.action,
            EXIT_UNINSTALL_FILES_FAILED,
            "uninstall_partial",
            msg,
            after.is_some(),
            after_running,
        );
        rep.value["binariesRemoved"] = json!(binaries_removed);
        rep.value["serviceDataPreserved"] = json!(service_data_preserved);
        rep.value["runtimeDataPresent"] = json!(runtime_present);
        rep.value["providersDataPresent"] = json!(providers_present);
        rep.value["settingsPresent"] = json!(settings_present);
        rep.value["logsDataPresent"] = json!(logs_present);
        rep.value["coreHomeDataPresent"] = json!(core_home_present);
        rep.value["controlDataPresent"] = json!(control_present);
        return rep;
    }

    let mut rep = base_report(
        opts.action,
        EXIT_OK,
        "uninstalled",
        "Service stopped, TUN/core shutdown confirmed and SCM registration removed.",
        false,
        false,
    );
    rep.value["binariesRemoved"] = json!(true);
    rep.value["serviceDataPreserved"] = json!(service_data_preserved);
    rep.value["runtimeDataPresent"] = json!(runtime_present);
    rep.value["providersDataPresent"] = json!(providers_present);
    rep.value["settingsPresent"] = json!(settings_present);
    rep.value["logsDataPresent"] = json!(logs_present);
    rep.value["coreHomeDataPresent"] = json!(core_home_present);
    rep.value["controlDataPresent"] = json!(control_present);
    rep
}

/// Validates settings.json via a pinned handle (reparse, final path, bounded readable content and
/// ACL in strict mode) before `--remove-service-data` deletes it. Refuses links or locked/unreadable
/// files, while allowing removal when the verified file's JSON content is corrupt.
pub fn validate_settings_before_delete(path: &Path, strict_acl: bool) -> Result<(), String> {
    if path.parent().is_none() {
        return Err("settings.json is a drive root path".to_string());
    }
    verify_no_reparse_points(path).map_err(|e| format!("reparse check: {e}"))?;
    let pinned =
        open_pinned_file(path, GENERIC_READ).map_err(|e| format!("pin settings.json: {e}"))?;
    if strict_acl {
        // SAFETY: `pinned` holds a valid open file handle with READ_CONTROL for the call.
        let acl = unsafe { read_file_handle_acl(pinned.handle()) }
            .map_err(|e| format!("read pinned settings ACL: {e}"))?;
        evaluate_protected_acl(&acl, ProtectedAclPolicy::default(), AclTarget::File)
            .map_err(|e| format!("settings pinned ACL policy: {e}"))?;
    }
    let mut file = pinned.into_file();
    let mut bytes = Vec::new();
    (&mut file)
        .take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read settings.json pinned handle: {e}"))?;
    if bytes.len() > 64 * 1024 {
        return Err("settings.json exceeds 64 KiB bound".to_string());
    }
    Ok(())
}
