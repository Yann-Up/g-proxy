use crate::*;

#[cfg(any(test, debug_assertions, feature = "test-faults"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupFaultPoint {
    AfterStaging,
    AfterBinaryCommit,
    AfterSettingsCommit,
    AfterScmRegister,
    BeforeServiceStart,
}

pub type CoreProcessProbe = Arc<dyn Fn(&Path) -> bool + Send + Sync>;
pub type StartTypeUpdater = Arc<dyn Fn(u32) -> Result<(), u32> + Send + Sync>;
pub type BinaryPathUpdater = Arc<dyn Fn(&str) -> Result<(), u32> + Send + Sync>;

pub struct SetupContext<'a> {
    pub paths: ServicePaths,
    pub backend: &'a dyn ScmBackend,
    pub strict_acl: bool,
    pub exe_dir: PathBuf,
    pub lock_timeout_ms: u32,
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    pub fault_point: Option<SetupFaultPoint>,
    pub core_process_running: Option<CoreProcessProbe>,
    pub update_start_type: Option<StartTypeUpdater>,
    pub update_binary_path: Option<BinaryPathUpdater>,
    pub restore_binary_path: Option<BinaryPathUpdater>,
}

impl<'a> SetupContext<'a> {
    pub fn production(paths: ServicePaths, backend: &'a dyn ScmBackend, exe_dir: PathBuf) -> Self {
        Self {
            paths,
            backend,
            strict_acl: true,
            exe_dir,
            lock_timeout_ms: 60_000,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_point: None,
            core_process_running: None,
            update_start_type: None,
            update_binary_path: None,
            restore_binary_path: None,
        }
    }

    pub fn for_test(paths: ServicePaths, backend: &'a dyn ScmBackend, exe_dir: PathBuf) -> Self {
        Self {
            paths,
            backend,
            strict_acl: false,
            exe_dir,
            lock_timeout_ms: 500,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_point: None,
            core_process_running: None,
            update_start_type: None,
            update_binary_path: None,
            restore_binary_path: None,
        }
    }

    pub fn set_service_start_type(&self, start_type: u32) -> Result<(), String> {
        if let Some(cb) = &self.update_start_type {
            cb(start_type).map_err(|code| {
                format!("update service start_type to {start_type} failed (Win32 {code})")
            })
        } else if self.strict_acl {
            win32_change_start_type(start_type).map_err(|code| {
                format!("ChangeServiceConfigW start_type={start_type} failed (Win32 {code})")
            })
        } else {
            Err("non-strict setup context has no update_start_type handler".to_string())
        }
    }

    pub fn set_binary_path_quoted(&self, binary_path_quoted: &str) -> Result<(), String> {
        if !binary_path_quoted.starts_with('"') || !binary_path_quoted.ends_with('"') {
            return Err(format!(
                "new SCM binary path must be quoted (got '{binary_path_quoted}')"
            ));
        }
        if let Some(cb) = &self.update_binary_path {
            cb(binary_path_quoted)
                .map_err(|code| format!("update SCM binary path failed (Win32 {code})"))
        } else if self.strict_acl {
            win32_change_binary_path(binary_path_quoted)
                .map_err(|code| format!("ChangeServiceConfigW binary path failed (Win32 {code})"))
        } else {
            Err("non-strict setup context has no update_binary_path handler".to_string())
        }
    }

    /// Restores the exact prior SCM binary_path captured in a verified pre-transaction snapshot.
    /// Only accepts a value that still resolves to this fixed service executable (quoted or unquoted,
    /// with no extra arguments), bypassing the NEW-registration quote guard so an original unquoted
    /// registration can be restored verbatim.
    pub fn restore_binary_path_prior(
        &self,
        prior: &str,
        expected_exe: &Path,
    ) -> Result<(), String> {
        if !is_trusted_prior_binary_value(prior, expected_exe) {
            return Err(format!(
                "refusing to restore unverified prior SCM binary path '{prior}'"
            ));
        }
        if let Some(cb) = &self.restore_binary_path {
            cb(prior).map_err(|code| format!("restore prior SCM binary path failed (Win32 {code})"))
        } else if self.strict_acl {
            win32_restore_prior_binary_path(prior).map_err(|code| {
                format!("ChangeServiceConfigW restore binary path failed (Win32 {code})")
            })
        } else {
            Err("non-strict setup context has no restore_binary_path handler".to_string())
        }
    }
}

pub fn is_trusted_prior_binary_value(value: &str, expected_exe: &Path) -> bool {
    if value.is_empty() || value.contains('\0') {
        return false;
    }
    if value.starts_with('"') {
        value
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .is_some_and(|inner| paths_lexically_equal(Path::new(inner), expected_exe))
    } else {
        !value.contains('"') && paths_lexically_equal(Path::new(value), expected_exe)
    }
}

pub fn win32_change_binary_path(binary_path_quoted: &str) -> Result<(), u32> {
    if !binary_path_quoted.starts_with('"') || !binary_path_quoted.ends_with('"') {
        return Err(87);
    }
    win32_change_binary_path_raw(binary_path_quoted)
}

pub fn win32_restore_prior_binary_path(prior: &str) -> Result<(), u32> {
    if prior.is_empty() || prior.contains(['\0', '\r', '\n']) || prior.len() > 32_768 {
        return Err(87);
    }
    // No surrounding-quote requirement here: before_cfg.binary_path may legitimately be unquoted.
    win32_change_binary_path_raw(prior)
}

pub fn win32_change_binary_path_raw(binary_path_value: &str) -> Result<(), u32> {
    let service_name_w = wide_null(SERVICE_NAME).map_err(|_| 87u32)?;
    let bin_w = wide_null(binary_path_value).map_err(|_| 87u32)?;
    // SAFETY: null database/machine names with SC_MANAGER_CONNECT open the local SCM and return an
    // owned SC_HANDLE on non-null; ScHandleGuard closes it once with CloseServiceHandle on drop.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        // SAFETY: OpenSCManagerW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: scm is a fresh non-null SC_HANDLE exclusively owned by this guard.
    let scm_guard = unsafe { ScHandleGuard::from_raw_handle(scm) };
    // SAFETY: scm_guard.as_raw() is a live borrowed SCM handle; service_name_w is NUL-terminated and
    // alive for the call; returned SC_HANDLE (if non-null) is a fresh owned service handle.
    let svc = unsafe {
        OpenServiceW(
            scm_guard.as_raw(),
            service_name_w.as_ptr(),
            SERVICE_CHANGE_CONFIG,
        )
    };
    if svc.is_null() {
        // SAFETY: OpenServiceW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: svc is a fresh non-null SC_HANDLE exclusively owned by this guard (closed once on drop).
    let svc_guard = unsafe { ScHandleGuard::from_raw_handle(svc) };
    // SAFETY: svc_guard.as_raw() is a live service handle with SERVICE_CHANGE_CONFIG access; bin_w is
    // NUL-terminated and alive for the call; other pointers use SERVICE_NO_CHANGE/null per contract.
    if unsafe {
        ChangeServiceConfigW(
            svc_guard.as_raw(),
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            bin_w.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    } == 0
    {
        // SAFETY: ChangeServiceConfigW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    Ok(())
}

pub fn win32_change_start_type(start_type: u32) -> Result<(), u32> {
    let service_name_w = wide_null(SERVICE_NAME).map_err(|_| 87u32)?;
    // SAFETY: null machine/database names with SC_MANAGER_CONNECT return a fresh owned SCM handle on
    // non-null; ownership transfers to ScHandleGuard below.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        // SAFETY: OpenSCManagerW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: scm is a fresh non-null SC_HANDLE exclusively owned by this guard.
    let scm_guard = unsafe { ScHandleGuard::from_raw_handle(scm) };
    // SAFETY: scm_guard.as_raw() is a live borrowed SCM handle; service_name_w is NUL-terminated and
    // alive for the call; returned SC_HANDLE (if non-null) is a fresh owned service handle.
    let svc = unsafe {
        OpenServiceW(
            scm_guard.as_raw(),
            service_name_w.as_ptr(),
            SERVICE_CHANGE_CONFIG,
        )
    };
    if svc.is_null() {
        // SAFETY: OpenServiceW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: svc is a fresh non-null SC_HANDLE exclusively owned by this guard (closed once on drop).
    let svc_guard = unsafe { ScHandleGuard::from_raw_handle(svc) };
    // SAFETY: svc_guard.as_raw() is a live service handle with SERVICE_CHANGE_CONFIG access; start_type
    // is a Win32 start type and null/service-no-change pointers follow ChangeServiceConfigW contract.
    if unsafe {
        ChangeServiceConfigW(
            svc_guard.as_raw(),
            SERVICE_NO_CHANGE,
            start_type,
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    } == 0
    {
        // SAFETY: ChangeServiceConfigW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    Ok(())
}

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
