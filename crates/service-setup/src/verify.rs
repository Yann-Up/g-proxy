use crate::*;

pub fn assert_settings_file(
    path: &Path,
    sid: &str,
    version: &str,
    core_sha: &str,
    strict_acl: bool,
) -> Result<(), String> {
    assert_acl(
        path,
        ProtectedAclPolicy::default(),
        AclTarget::File,
        strict_acl,
    )?;
    let raw = if strict_acl {
        String::from_utf8(
            read_verified_protected_file(path, ProtectedAclPolicy::default(), 64 * 1024)
                .map_err(|e| format!("read protected settings.json: {e}"))?,
        )
        .map_err(|e| format!("settings.json utf8: {e}"))?
    } else {
        fs::read_to_string(path).map_err(|e| format!("read settings.json: {e}"))?
    };
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("parse settings.json: {e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| "settings.json not object".to_string())?;
    let allowed = [
        "version",
        "authorized_user_sid",
        "service_version",
        "core_sha256",
    ];
    if obj.len() != 4 || allowed.iter().any(|k| !obj.contains_key(*k)) {
        return Err("settings.json field set mismatch".to_string());
    }
    if v.get("version").and_then(Value::as_u64) != Some(SERVICE_CONFIG_VERSION as u64)
        || v.get("authorized_user_sid").and_then(Value::as_str) != Some(sid)
        || v.get("service_version").and_then(Value::as_str) != Some(version)
        || v.get("core_sha256")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            != Some(core_sha.to_ascii_lowercase())
    {
        return Err("settings.json content mismatch".to_string());
    }
    Ok(())
}

pub fn assert_final_service_state(
    ctx: &SetupContext<'_>,
    expected_quoted: &str,
    payload: &ResolvedPayload,
    sid: &str,
) -> Result<(), String> {
    let cfg = query_service_config_opt(ctx.backend)?
        .ok_or_else(|| "final verification: service is not registered in SCM".to_string())?;
    if !fixed_binary_path_matches(&cfg, expected_quoted, &ctx.paths.service_exe) {
        return Err(format!(
            "final verification: SCM binaryPath '{}' or type {} mismatch",
            cfg.binary_path, cfg.service_type
        ));
    }
    if cfg.start_type != ServiceStartType::Automatic.as_win32() {
        return Err(format!(
            "final verification: SCM start_type {} is not Automatic",
            cfg.start_type
        ));
    }
    let st = ctx
        .backend
        .query_service_status(SERVICE_NAME)
        .map_err(|c| format!("final status query failed Win32 {c}"))?;
    if st.state != ServiceState::Running {
        return Err(format!(
            "final verification: service state {:?} not Running",
            st.state
        ));
    }
    assert_acl(
        &ctx.paths.app_dir,
        ProtectedAclPolicy::default(),
        AclTarget::Directory,
        ctx.strict_acl,
    )?;
    assert_acl(
        &ctx.paths.install_dir,
        ProtectedAclPolicy::default(),
        AclTarget::Directory,
        ctx.strict_acl,
    )?;
    assert_hash_and_size(
        &ctx.paths.service_exe,
        &payload.service_sha256,
        payload.service_size,
    )?;
    assert_hash_and_size(&ctx.paths.core_exe, &payload.core_sha256, payload.core_size)?;
    assert_settings_file(
        &ctx.paths.settings_file,
        sid,
        &payload.service_version,
        &payload.core_sha256,
        ctx.strict_acl,
    )
}
