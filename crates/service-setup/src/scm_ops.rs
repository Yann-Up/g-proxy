use crate::*;

pub fn query_service_config_opt(
    backend: &dyn ScmBackend,
) -> Result<Option<ServiceConfigInfo>, String> {
    match backend.query_service_config(SERVICE_NAME) {
        Ok(c) => Ok(Some(c)),
        Err(1060) => Ok(None),
        Err(code) => Err(format!(
            "QueryServiceConfigW failed with Win32 error {code}"
        )),
    }
}

pub fn query_service_status_opt(backend: &dyn ScmBackend) -> Option<ServiceStatusInfo> {
    backend.query_service_status(SERVICE_NAME).ok()
}

pub fn fixed_binary_path_matches(
    cfg: &ServiceConfigInfo,
    expected_quoted: &str,
    _expected_path: &Path,
) -> bool {
    // Exact quoted binary path required; unquoted paths are vulnerable to space-in-path hijacking.
    cfg.service_type == SERVICE_WIN32_OWN_PROCESS && cfg.binary_path == expected_quoted
}

pub fn is_unquoted_fixed_service_path(cfg: &ServiceConfigInfo, expected_path: &Path) -> bool {
    let raw = cfg.binary_path.as_str();
    cfg.service_type == SERVICE_WIN32_OWN_PROCESS
        && !raw.contains('"')
        && paths_lexically_equal(Path::new(raw), expected_path)
}

pub fn expected_quoted_path(exe: &Path) -> Result<String, TxFailure> {
    quote_executable_command(exe, &[]).map_err(|e| TxFailure::new(EXIT_INVALID_ARGS, e.to_string()))
}

pub fn stop_service_and_wait(ctx: &SetupContext<'_>, timeout_sec: u64) -> Result<(), String> {
    let cfg = query_service_config_opt(ctx.backend)?;
    if cfg.is_none() {
        return Ok(());
    }
    let st = query_service_status_opt(ctx.backend).map(|s| s.state);
    if st != Some(ServiceState::Stopped) && st.is_some() {
        match ctx.backend.stop_service(SERVICE_NAME) {
            Ok(()) => {}
            Err(1062) => {}
            Err(code) => {
                return Err(format!(
                    "ControlService(STOP) failed with Win32 error {code}"
                ));
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        match ctx.backend.query_service_status(SERVICE_NAME) {
            Ok(info) if info.state == ServiceState::Stopped => return Ok(()),
            Err(1060) => return Ok(()),
            Err(_) => {}
            Ok(_) => {}
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "service did not reach Stopped within {timeout_sec}s"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn start_service_and_wait(ctx: &SetupContext<'_>, timeout_sec: u64) -> Result<(), String> {
    match ctx.backend.start_service(SERVICE_NAME) {
        Ok(()) => {}
        Err(1056) => {} // Already running
        Err(code) => return Err(format!("StartServiceW failed with Win32 error {code}")),
    }
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        if let Ok(info) = ctx.backend.query_service_status(SERVICE_NAME)
            && info.state == ServiceState::Running
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "service did not reach Running within {timeout_sec}s"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn wait_scm_absent(backend: &dyn ScmBackend, timeout_sec: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        if let Err(1060) = backend.query_service_config(SERVICE_NAME) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn target_core_running(ctx: &SetupContext<'_>) -> bool {
    if let Some(probe) = &ctx.core_process_running {
        return probe(&ctx.paths.core_exe);
    }
    is_core_process_running(&ctx.paths.core_exe)
}

pub fn wait_target_core_exit(ctx: &SetupContext<'_>, timeout_sec: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        if !target_core_running(ctx) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

pub fn is_core_process_running(expected_path: &Path) -> bool {
    // SAFETY: CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) returns a fresh owned snapshot handle or
    // INVALID_HANDLE_VALUE (checked below) that is transferred to HandleGuard once.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return false;
    }
    // SAFETY: snap is a fresh non-null, non-sentinel snapshot handle exclusively owned by this guard.
    let snap_guard = unsafe { HandleGuard::from_raw_handle(snap) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = false;
    // SAFETY: snap_guard holds a live snapshot handle and entry.dwSize is set to size_of::<PROCESSENTRY32W>();
    // entry points to writable stack storage that outlives each call.
    let mut ok = unsafe { Process32FirstW(snap_guard.as_raw(), &mut entry) };
    while ok != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        if name.eq_ignore_ascii_case("mihomo.exe") {
            // SAFETY: OpenProcess with limited query access and inherit=false returns a fresh owned
            // handle or null/INVALID (checked) whose exclusive ownership transfers to HandleGuard.
            let h =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID) };
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                // SAFETY: h is a non-null, non-sentinel owned process handle from OpenProcess above.
                let proc_guard = unsafe { HandleGuard::from_raw_handle(h) };
                if let Some(p) = query_process_image_path(proc_guard.as_raw())
                    && paths_lexically_equal(Path::new(&p), expected_path)
                {
                    found = true;
                }
            }
        }
        if found {
            break;
        }
        // SAFETY: snap_guard holds a live snapshot handle and entry retains valid dwSize each iteration.
        ok = unsafe { Process32NextW(snap_guard.as_raw(), &mut entry) };
    }
    found
}

pub(crate) fn query_process_image_path(
    process: windows_sys::Win32::Foundation::HANDLE,
) -> Option<String> {
    let mut capacity = 1024usize;
    loop {
        let mut buf = vec![0u16; capacity];
        let mut size = buf.len() as u32;
        // SAFETY: process is a live open process handle borrowed from HandleGuard and kept open by
        // the caller; buf is a valid writable u16 buffer of size units and size is a stack out-u32.
        if unsafe { QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size) } != 0 {
            return (size as usize <= buf.len())
                .then(|| String::from_utf16_lossy(&buf[..size as usize]));
        }
        if capacity >= 32 * 1024 {
            return None;
        }
        capacity *= 2;
    }
}

pub struct ScmSnapshot {
    pub config: Option<ServiceConfigInfo>,
    pub state: Option<ServiceState>,
    pub exists: bool,
    pub running: bool,
}

pub fn scm_snapshot(backend: &dyn ScmBackend) -> ScmSnapshot {
    let config = query_service_config_opt(backend).unwrap_or(None);
    let state = query_service_status_opt(backend).map(|s| s.state);
    ScmSnapshot {
        exists: config.is_some(),
        running: state == Some(ServiceState::Running),
        state,
        config,
    }
}
