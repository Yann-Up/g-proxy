use crate::*;

pub struct TxFailure {
    pub code: u32,
    pub message: String,
}

impl TxFailure {
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub struct SetupMutex {
    pub guard: HandleGuard,
    pub held: bool,
}

impl Drop for SetupMutex {
    fn drop(&mut self) {
        if self.held {
            // SAFETY: held is true only when this thread acquired ownership via WaitForSingleObject
            // (or abandoned acquisition); guard keeps the live mutex handle open until after release,
            // and HandleGuard closes the handle once after Drop returns.
            unsafe {
                let _ = ReleaseMutex(self.guard.as_raw());
            }
        }
    }
}

pub fn acquire_setup_mutex(install_dir_root: &Path, timeout_ms: u32) -> Result<SetupMutex, String> {
    let hash = gpui_proxy_platform::privilege::sha256_hex(
        install_dir_root
            .to_string_lossy()
            .to_ascii_lowercase()
            .as_bytes(),
    );
    let name = format!("Global\\gpui-proxy-service-setup-{}", &hash[..16]);
    let name_w = wide_null(&name).map_err(|e| format!("encode setup mutex name failed: {e}"))?;
    // Restrict the global setup mutex to SYSTEM and Administrators so non-admin local processes
    // cannot open, wait on or prematurely release the installer critical-section mutex.
    let sddl = format!("D:P(A;;FA;;;{SYSTEM_SID})(A;;FA;;;{ADMINISTRATORS_SID})");
    let sd = LocalSecurityDescriptor::from_sddl(&sddl)
        .map_err(|e| format!("build setup mutex SDDL failed: {e}"))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    // SAFETY: sa points to a valid LocalSecurityDescriptor SD kept alive for the CreateMutexW call
    // and name_w is NUL-terminated; returned handle (if valid) is fresh and owned by this thread.
    let handle = unsafe { CreateMutexW(&sa, 0, name_w.as_ptr()) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateMutexW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: handle is a fresh non-null, non-sentinel mutex handle exclusively owned by this guard,
    // which closes it once on drop (including all error paths below without manual CloseHandle).
    let guard = unsafe { HandleGuard::from_raw_handle(handle) };
    // SAFETY: guard holds a live mutex handle on the calling thread; WaitForSingleObject only borrows it.
    let wait = unsafe { WaitForSingleObject(guard.as_raw(), timeout_ms) };
    if wait == WAIT_OBJECT_0 || wait == 0x80 {
        Ok(SetupMutex { guard, held: true })
    } else {
        let msg = if wait == 0x102 {
            "timed out waiting for another service-setup instance to finish".to_string()
        } else {
            format!("setup mutex wait failed (status 0x{wait:x})")
        };
        Err(msg)
    }
}

pub fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    platform_atomic_replace_file(src, dst).map_err(|e| {
        format!(
            "MoveFileExW({} -> {}) failed: {e}",
            src.display(),
            dst.display()
        )
    })
}

pub fn ensure_dir_pinned_chain(dir: &Path) -> Result<(), String> {
    validate_absolute_disk_path(dir).map_err(|e| e.to_string())?;
    let chain = ancestor_paths_through(dir).map_err(|e| e.to_string())?;
    for anc in chain {
        match open_pinned_directory(&anc, 0) {
            Ok(_) => {}
            Err(PathBoundaryError::NotFound(_)) => {
                fs::create_dir(&anc)
                    .map_err(|e| format!("create single-level {}: {e}", anc.display()))?;
                open_pinned_directory(&anc, 0)
                    .map_err(|e| format!("pin new dir {}: {e}", anc.display()))?;
            }
            Err(e) => return Err(format!("pinned ancestor {}: {e}", anc.display())),
        }
    }
    Ok(())
}

pub fn write_bytes_atomic_protected(
    dst: &Path,
    bytes: &[u8],
    is_binary_acl: bool,
    strict_acl: bool,
) -> Result<(), String> {
    let dir = dst
        .parent()
        .ok_or_else(|| format!("no parent dir for {}", dst.display()))?;
    ensure_dir_pinned_chain(dir)?;
    let tmp = dir.join(format!(".tmp-{}.tmp", Uuid::new_v4().simple()));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("create temp {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("write temp {}: {e}", tmp.display()))?;
    }
    let apply = if is_binary_acl {
        apply_binary_file_acl(&tmp, strict_acl)
    } else {
        apply_runtime_file_acl(&tmp, strict_acl)
    };
    if let Err(e) = apply {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = atomic_replace_file(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if is_binary_acl {
        apply_binary_file_acl(dst, strict_acl)?;
        assert_acl(
            dst,
            ProtectedAclPolicy::default(),
            AclTarget::File,
            strict_acl,
        )?;
    } else {
        apply_runtime_file_acl(dst, strict_acl)?;
        assert_acl(
            dst,
            ProtectedAclPolicy::default(),
            AclTarget::File,
            strict_acl,
        )?;
    }
    Ok(())
}

pub fn apply_binary_file_acl(path: &Path, strict: bool) -> Result<(), String> {
    apply_acl_with_sddl(path, &service_binary_dacl_sddl(), strict, AclTarget::File)
}

pub fn apply_runtime_file_acl(path: &Path, strict: bool) -> Result<(), String> {
    apply_acl_with_sddl(path, &service_runtime_dacl_sddl(), strict, AclTarget::File)
}

pub fn apply_dir_acl(path: &Path, binary: bool, strict: bool) -> Result<(), String> {
    ensure_dir_pinned_chain(path)?;
    if !strict {
        return Ok(());
    }
    let sddl = if binary {
        service_binary_dacl_sddl()
    } else {
        service_runtime_dacl_sddl()
    };
    apply_acl_with_sddl(path, &sddl, strict, AclTarget::Directory)?;
    if let Ok(sp) = ServicePaths::discover() {
        if is_path_at_or_under(path, &sp.program_files_root) {
            validate_ancestor_chain_by_handle(
                path,
                &sp.program_files_root,
                ProtectedRootKind::ProgramFiles,
                ProtectedAclPolicy::default(),
            )
            .map_err(|e| format!("pinned ProgramFiles ancestor chain {}: {e}", path.display()))?;
        } else if is_path_at_or_under(path, &sp.program_data_root) {
            validate_ancestor_chain_by_handle(
                path,
                &sp.program_data_root,
                ProtectedRootKind::ProgramData,
                ProtectedAclPolicy::default(),
            )
            .map_err(|e| format!("pinned ProgramData ancestor chain {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

pub fn apply_acl_with_sddl(
    path: &Path,
    sddl: &str,
    strict: bool,
    target: AclTarget,
) -> Result<(), String> {
    if !strict {
        return Ok(());
    }
    // Pre-checks, SetSecurityInfo and post-check all execute against ONE pinned handle (no path TOCTOU).
    apply_protected_acl_by_handle(path, sddl, None, ProtectedAclPolicy::default(), target)
        .map_err(|e| format!("apply pinned protected DACL on {}: {e}", path.display()))
}

pub fn assert_acl(
    path: &Path,
    policy: ProtectedAclPolicy,
    target: AclTarget,
    strict: bool,
) -> Result<(), String> {
    if !strict {
        return Ok(());
    }
    let pinned = match target {
        AclTarget::Directory => open_pinned_directory(path, 0),
        AclTarget::File => open_pinned_file(path, 0),
    }
    .map_err(|e| format!("pin {} for ACL check: {e}", path.display()))?;
    // SAFETY: pinned handle is a live open file/directory handle with READ_CONTROL access.
    let snap = unsafe { read_file_handle_acl(pinned.handle()) }
        .map_err(|e| format!("read handle ACL {}: {e}", path.display()))?;
    evaluate_protected_acl(&snap, policy, target)
        .map_err(|e| format!("ACL policy {}: {e}", path.display()))
}

pub fn normalized_path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub fn path_is_strictly_inside(child: &Path, parent: &Path) -> bool {
    let c = normalized_path_key(child);
    let p = normalized_path_key(parent);
    if p.is_empty() {
        return false;
    }
    c.strip_prefix(&p)
        .is_some_and(|rest| rest.starts_with('\\') && rest.len() > 1)
}

#[derive(Clone, Default)]
pub struct FileSnapshot {
    pub existed: bool,
    pub sha256: String,
    pub size: u64,
}

pub fn clean_redacted(s: &str) -> String {
    redact_log_line(s, &[]).chars().take(1200).collect()
}

pub fn cleanup_temp_dir(path: &Path, install_dir: &Path) {
    if !path.as_os_str().is_empty() && path_is_strictly_inside(path, install_dir) && path.exists() {
        let _ = fs::remove_dir_all(path);
    }
}

pub fn cleanup_stale_install_artifacts(install_dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let Ok(entries) = fs::read_dir(install_dir) else {
        return errors;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let is_dir_temp = name.starts_with(".staging-") || name.starts_with(".backup-");
        let is_file_temp = name.starts_with(".commit-") || name.starts_with(".restore-");
        if !is_dir_temp && !is_file_temp {
            continue;
        }
        let p = entry.path();
        if !path_is_strictly_inside(&p, install_dir) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let is_reparse = fs::symlink_metadata(&p)
            .map(|m| {
                use std::os::windows::fs::MetadataExt;
                m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            })
            .unwrap_or(false);
        if is_reparse || ft.is_symlink() {
            // Never recurse through directory symlinks or junctions: remove_dir deletes the link or
            // junction reparse point itself on Windows; remove_file handles file symlinks.
            if fs::remove_dir(&p).is_err()
                && fs::remove_file(&p).is_err()
                && (fs::symlink_metadata(&p).is_ok())
            {
                errors.push(format!("remove leftover reparse point {name} failed"));
            }
        } else if ft.is_dir() && !is_file_temp {
            if let Err(e) = fs::remove_dir_all(&p) {
                errors.push(format!("remove leftover dir {name}: {e}"));
            }
        } else if (ft.is_file() || is_file_temp)
            && let Err(e) = fs::remove_file(&p)
        {
            errors.push(format!("remove leftover temp file {name}: {e}"));
        }
    }
    errors
}

pub fn read_trusted_persisted_sid(ctx: &SetupContext<'_>) -> Option<String> {
    if !ctx.paths.settings_file.is_file() {
        return None;
    }
    (|| -> Result<String, String> {
        verify_no_reparse_points(&ctx.paths.settings_file).map_err(|e| e.to_string())?;
        assert_acl(
            &ctx.paths.settings_file,
            ProtectedAclPolicy::default(),
            AclTarget::File,
            ctx.strict_acl,
        )?;
        let bytes = read_verified_protected_file(
            &ctx.paths.settings_file,
            ProtectedAclPolicy::default(),
            64 * 1024,
        )
        .map_err(|e| e.to_string())?;
        let cfg: ServiceConfigFile = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        cfg.validate()?;
        Ok(cfg.authorized_user_sid)
    })()
    .ok()
}
