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
