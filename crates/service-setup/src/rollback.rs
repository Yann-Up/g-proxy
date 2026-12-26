use crate::*;

#[allow(clippy::too_many_arguments)]
pub fn restore_previous_state(
    opts: &SetupOptions,
    ctx: &SetupContext<'_>,
    before: &ScmSnapshot,
    before_files: &HashMap<String, FileSnapshot>,
    before_settings_bytes: Option<&[u8]>,
    had_before_settings: bool,
    _stage_dir: &Path,
    backup_dir: &Path,
) -> Result<(), String> {
    let mut errors: Vec<String> = Vec::new();

    if let Ok(Some(_)) = query_service_config_opt(ctx.backend) {
        let st = query_service_status_opt(ctx.backend).map(|s| s.state);
        if st != Some(ServiceState::Stopped) {
            let _ = ctx.backend.stop_service(SERVICE_NAME);
            let _ = stop_service_and_wait(ctx, opts.stop_timeout_sec);
        }
    }

    for (name, target) in [
        ("gpui-proxy-service.exe", &ctx.paths.service_exe),
        ("mihomo.exe", &ctx.paths.core_exe),
    ] {
        let Some(info) = before_files.get(name) else {
            continue;
        };
        if info.existed {
            let tmp = ctx
                .paths
                .install_dir
                .join(format!(".restore-{}.tmp", Uuid::new_v4().simple()));
            let res = (|| -> Result<(), String> {
                let bak = backup_dir.join(name);
                assert_hash_and_size(&bak, &info.sha256, info.size)?;
                fs::copy(&bak, &tmp).map_err(|e| format!("restore copy: {e}"))?;
                apply_binary_file_acl(&tmp, ctx.strict_acl)?;
                atomic_replace_file(&tmp, target)?;
                apply_binary_file_acl(target, ctx.strict_acl)?;
                assert_hash_and_size(target, &info.sha256, info.size)
            })();
            if tmp.exists() {
                let _ = fs::remove_file(&tmp);
            }
            if let Err(e) = res {
                errors.push(format!("restore {name}: {e}"));
            }
        } else if target.exists()
            && let Err(e) = fs::remove_file(target)
        {
            errors.push(format!("remove new {name}: {e}"));
        }
    }

    match before_settings_bytes {
        Some(bytes) if had_before_settings => {
            if let Err(e) =
                write_bytes_atomic_protected(&ctx.paths.settings_file, bytes, false, ctx.strict_acl)
            {
                errors.push(format!("restore settings.json: {e}"));
            }
        }
        _ => {
            if ctx.paths.settings_file.exists()
                && let Err(e) = fs::remove_file(&ctx.paths.settings_file)
            {
                errors.push(format!("remove new settings.json: {e}"));
            }
        }
    }

    if let Some(ref before_cfg) = before.config {
        match query_service_config_opt(ctx.backend) {
            Ok(None) => {
                let params = CreateServiceParams {
                    service_name: SERVICE_NAME.to_string(),
                    display_name: before_cfg.display_name.clone(),
                    binary_path_quoted: before_cfg.binary_path.clone(),
                    start_type: before_cfg.start_type,
                };
                if let Err(code) = ctx.backend.create_service(&params)
                    && code != 1073
                {
                    errors.push(format!("restore CreateServiceW failed Win32 {code}"));
                }
            }
            Ok(Some(cur)) => {
                if cur.binary_path != before_cfg.binary_path {
                    if before_cfg.service_type != SERVICE_WIN32_OWN_PROCESS {
                        errors.push(
                            "prior SCM service_type is not OWN_PROCESS; refusing binary_path restore"
                                .to_string(),
                        );
                    } else if let Err(e) = ctx
                        .restore_binary_path_prior(&before_cfg.binary_path, &ctx.paths.service_exe)
                    {
                        errors.push(format!("restore prior binary_path failed: {e}"));
                    }
                }
                let cur_after = query_service_config_opt(ctx.backend).ok().flatten();
                let cur_binary = cur_after
                    .as_ref()
                    .map(|c| c.binary_path.as_str())
                    .unwrap_or(cur.binary_path.as_str());
                if cur_binary != before_cfg.binary_path
                    || cur.service_type != before_cfg.service_type
                {
                    errors.push("restored SCM registration differs from prior config".to_string());
                }
                if cur.start_type != before_cfg.start_type {
                    if let Err(e) = ctx.set_service_start_type(before_cfg.start_type) {
                        errors.push(format!("restore prior start_type failed: {e}"));
                    }
                    let restored_start = query_service_config_opt(ctx.backend)
                        .ok()
                        .flatten()
                        .map(|c| c.start_type);
                    if restored_start != Some(before_cfg.start_type) {
                        errors.push(format!(
                            "restored start_type mismatch (expected {}, found {restored_start:?})",
                            before_cfg.start_type
                        ));
                    }
                }
            }
            Err(e) => errors.push(format!("restore SCM query failed: {e}")),
        }
    } else {
        match ctx.backend.delete_service(SERVICE_NAME) {
            Ok(()) => {}
            Err(1060) | Err(1072) => {}
            Err(code) => errors.push(format!("rollback DeleteService failed Win32 {code}")),
        }
        if !wait_scm_absent(ctx.backend, opts.delete_timeout_sec) {
            errors.push("SCM service still present after rollback delete".to_string());
        }
    }

    if before.running {
        if let Err(e) = start_service_and_wait(ctx, opts.start_timeout_sec) {
            errors.push(format!("prior running service failed to restart: {e}"));
        }
    } else if query_service_status_opt(ctx.backend).map(|s| s.state) == Some(ServiceState::Running)
    {
        let _ = ctx.backend.stop_service(SERVICE_NAME);
        if stop_service_and_wait(ctx, opts.stop_timeout_sec).is_err() {
            errors.push("prior stopped service remained running".to_string());
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(clean_redacted(&errors.join("; ")))
    }
}
