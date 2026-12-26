//! Windows SCM service lifecycle for `gpui-proxy-service.exe` (design §10.4).
//!
//! This module never installs, registers, upgrades, or deletes a Windows service — installation and
//! upgrades are performed by the elevated installer (`crate::setup` / `gpui-proxy-service-setup.exe`).
//! `StartServiceCtrlDispatcherW` runs the service main callback under SCM, registers control handling
//! for STOP/SHUTDOWN, and performs a bounded graceful core/TUN stop on shutdown while preserving
//! `desired_running`. Handler callbacks only touch process-lifetime statics (no context lifetime race).

use std::io::{Seek, SeekFrom, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui_proxy_platform::privilege::acl::LocalSecurityDescriptor;
use gpui_proxy_platform::privilege::{
    AclTarget, PathBoundaryError, SERVICE_NAME, ServicePaths, ancestor_paths_through,
    evaluate_protected_acl, open_pinned_directory, paths_lexically_equal, read_file_handle_acl,
    service_runtime_dacl_sddl, validate_absolute_disk_path,
};
use gpui_proxy_platform::windows::{final_path_for_handle, wide_null};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_CALL_NOT_IMPLEMENTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    NO_ERROR,
};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, OPEN_ALWAYS,
};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, RegisterEventSourceW, ReportEventW,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};

use crate::config::HostOptions;
use crate::error::HostError;
use crate::host::ServiceHost;

const ERROR_EXCEPTION_IN_SERVICE: u32 = 1064;

static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
static STOP_TOKEN: OnceLock<Arc<CancellationToken>> = OnceLock::new();

fn process_stop_token() -> Arc<CancellationToken> {
    STOP_TOKEN
        .get_or_init(|| Arc::new(CancellationToken::new()))
        .clone()
}

fn report_status(
    handle: SERVICE_STATUS_HANDLE,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    checkpoint: u32,
    wait_hint: u32,
) {
    if handle.is_null() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current_state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint,
    };
    // SAFETY: handle is a non-null SERVICE_STATUS_HANDLE registered by this process's service main
    // and status points to an initialized stack SERVICE_STATUS valid for the synchronous call.
    let ok = unsafe { SetServiceStatus(handle, &status) };
    if ok == 0 {
        // SAFETY: SetServiceStatus just failed on this thread; GetLastError has no preconditions.
        let code = unsafe { GetLastError() };
        record_scm_error(
            "SetServiceStatus",
            &format!("failed reporting state {current_state} with Win32 error {code}"),
        );
    }
}

/// Records an SCM lifecycle failure to stderr, then to the protected service `logs/scm-error.log`
/// through a pinned handle whose reparse flags, final path, DACL and owner are verified/applied on the
/// handle BEFORE any bytes are written. Never falls back to a shared predictable temp file path;
/// if the protected log file cannot be written it reports to the Windows Event Log instead.
pub fn record_scm_error(context: &str, detail: &str) {
    let clean = service_ipc::redact::redact_log_line(detail, &[])
        .chars()
        .take(1000)
        .collect::<String>();
    eprintln!("gpui-proxy-service SCM error [{context}]: {clean}");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("epoch={ts} context={context} detail={clean}\n");
    if let Some(dir) = override_scm_error_dir() {
        let path = dir.join("scm-error.log");
        if append_scm_error_line_inner(&path, &line, false) {
            return;
        }
    } else if let Ok(sp) = ServicePaths::discover() {
        let path = sp.logs_dir.join("scm-error.log");
        if append_scm_error_line_inner(&path, &line, true) {
            return;
        }
    }
    report_scm_error_eventlog(context, &clean);
}

#[cfg(any(test, debug_assertions, feature = "test-faults"))]
fn override_scm_error_dir() -> Option<PathBuf> {
    std::env::var_os("GPUI_PROXY_SCM_ERROR_LOG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
fn override_scm_error_dir() -> Option<PathBuf> {
    None
}

pub fn append_scm_error_line(path: &Path, line: &str) -> bool {
    append_scm_error_line_inner(path, line, false)
}

/// Creates missing parent directories one level at a time only after every existing ancestor has
/// been opened and verified with a pinned handle (rejects junctions/symlinks and canonical mismatches).
fn ensure_parent_dirs_no_reparse(parent: &Path) -> bool {
    if !parent.is_absolute() || validate_absolute_disk_path(parent).is_err() {
        return false;
    }
    let Ok(chain) = ancestor_paths_through(parent) else {
        return false;
    };
    let mut pinned = Vec::new();
    for dir in chain {
        match open_pinned_directory(&dir, 0) {
            Ok(p) => pinned.push(p),
            Err(PathBoundaryError::NotFound(_)) => {
                if std::fs::create_dir(&dir).is_err() {
                    return false;
                }
                match open_pinned_directory(&dir, 0) {
                    Ok(p) => pinned.push(p),
                    Err(_) => return false,
                }
            }
            Err(_) => return false,
        }
    }
    drop(pinned);
    true
}

fn append_scm_error_line_inner(path: &Path, line: &str, strict_acl: bool) -> bool {
    if let Some(parent) = path.parent()
        && !ensure_parent_dirs_no_reparse(parent)
    {
        return false;
    }
    let Ok(wide) = wide_null(path.as_os_str()) else {
        return false;
    };
    // FILE_FLAG_OPEN_REPARSE_POINT opens any symlink/junction object itself rather than its
    // target, so a pre-planted link is detected on this exact handle and never followed.
    // WRITE_DAC | READ_CONTROL lets SetSecurityInfo/ACL checks run on the same pinned handle;
    // FILE_APPEND_DATA forces writes to append on the pinned file object.
    // SAFETY: wide is NUL-terminated and alive for the call; CreateFileW returns a fresh owned
    // handle or INVALID_HANDLE_VALUE (checked before transfer into File).
    let handle: HANDLE = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_APPEND_DATA | 0x0002_0000 | 0x0004_0000,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_ALWAYS,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    // SAFETY: GetLastError reads thread-local last-error immediately after CreateFileW and before
    // any intervening FFI call that could overwrite it.
    let open_last_err = unsafe { GetLastError() };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    let already_exists = open_last_err == ERROR_ALREADY_EXISTS;
    // SAFETY: handle is a fresh non-null, non-INVALID file handle exclusively owned by us; File
    // takes ownership once and closes it on every early return below.
    let mut file = unsafe { std::fs::File::from_raw_handle(handle) };
    let raw = file.as_raw_handle() as HANDLE;

    // SAFETY: zeroed BY_HANDLE_FILE_INFORMATION is valid output storage for GetFileInformationByHandle.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: raw is a live open file handle borrowed from file (kept alive below) and &mut info is a
    // valid writable out-pointer of the matching structure size.
    if unsafe { GetFileInformationByHandle(raw, &mut info) } == 0 {
        return false;
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return false;
    }

    // SAFETY: raw is a live open file handle owned by file and kept open across this borrow; the
    // returned string is heap-allocated and does not reference Win32 memory.
    let resolved_clean = match unsafe { final_path_for_handle(raw) } {
        Ok(resolved) => resolved,
        Err(_) => return false,
    };
    if !paths_lexically_equal(Path::new(&resolved_clean), path) {
        return false;
    }

    if strict_acl {
        if !already_exists {
            // Only apply DACL on a file we just created on this pinned handle; never mutate ACLs
            // of pre-existing files (their existing owner/DACL must pass policy below).
            let Ok(sd) = LocalSecurityDescriptor::from_sddl(&service_runtime_dacl_sddl()) else {
                return false;
            };
            let Ok(dacl) = sd.dacl_ptr() else {
                return false;
            };
            // SAFETY: raw is an open file handle with WRITE_DAC access (0x0004_0000) owned by file;
            // sd and its dacl pointer remain alive for the synchronous SetSecurityInfo call.
            let rc = unsafe {
                SetSecurityInfo(
                    raw,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    dacl,
                    ptr::null(),
                )
            };
            if rc != 0 {
                return false;
            }
        }
        // SAFETY: raw is a live open file handle with READ_CONTROL access (0x0002_0000), borrowed
        // read-only without taking ownership.
        let Ok(snapshot) = (unsafe { read_file_handle_acl(raw) }) else {
            return false;
        };
        let policy = crate::config::service_runtime_acl_policy();
        if evaluate_protected_acl(&snapshot, policy, AclTarget::File).is_err() {
            return false;
        }
    }

    if file.seek(SeekFrom::End(0)).is_err() {
        return false;
    }
    file.write_all(line.as_bytes()).is_ok()
}

fn report_scm_error_eventlog(context: &str, detail: &str) {
    let (Ok(source), Ok(context_w), Ok(detail_w)) = (
        wide_null("gpui-proxy-service"),
        wide_null(context),
        wide_null(detail),
    ) else {
        return;
    };
    // SAFETY: source, context_w and detail_w are NUL-terminated UTF-16 buffers alive for the block;
    // non-null event source handle from RegisterEventSourceW is closed once via DeregisterEventSource
    // (its matching release API, not CloseHandle) and strings points to 2 valid string pointers.
    unsafe {
        let ev = RegisterEventSourceW(ptr::null(), source.as_ptr());
        if ev.is_null() || ev == INVALID_HANDLE_VALUE {
            return;
        }
        let strings = [context_w.as_ptr(), detail_w.as_ptr()];
        let _ = ReportEventW(
            ev,
            EVENTLOG_ERROR_TYPE,
            0,
            1064,
            ptr::null_mut(),
            2,
            0,
            strings.as_ptr(),
            ptr::null(),
        );
        let _ = DeregisterEventSource(ev);
    }
}

fn handle_service_control(control: u32, stop_token: &CancellationToken) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            stop_token.cancel();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    handle_service_control(control, &process_stop_token())
}

unsafe extern "system" fn service_main_proc(
    _num_args: u32,
    _service_args: *mut windows_sys::core::PWSTR,
) {
    let stop_token = process_stop_token();
    let Ok(name_w) = wide_null(SERVICE_NAME) else {
        record_scm_error("wide_null", "service name contained an embedded NUL");
        return;
    };
    // SAFETY: name_w is NUL-terminated and alive for the call; control_handler is an extern "system"
    // fn with matching signature touching only process-lifetime statics; context pointer is null.
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(control_handler), ptr::null())
    };
    if handle.is_null() {
        // SAFETY: RegisterServiceCtrlHandlerExW just returned null on this thread; GetLastError has no preconditions.
        let code = unsafe { GetLastError() };
        record_scm_error(
            "RegisterServiceCtrlHandlerExW",
            &format!("failed with Win32 error {code}"),
        );
        return;
    }
    STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);
    report_status(handle, SERVICE_START_PENDING, 0, NO_ERROR, 1, 30_000);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .thread_name("gpui-proxy-service")
        .build();

    let exit_code = match runtime {
        Ok(rt) => rt.block_on(run_service_body(handle, &stop_token)),
        Err(e) => {
            record_scm_error("tokio-runtime", &format!("runtime init failed: {e}"));
            ERROR_EXCEPTION_IN_SERVICE
        }
    };

    report_status(handle, SERVICE_STOPPED, 0, exit_code, 0, 0);
}

async fn run_service_body(handle: SERVICE_STATUS_HANDLE, stop_token: &CancellationToken) -> u32 {
    let mut options = match HostOptions::for_installed_service() {
        Ok(o) => o,
        Err(e) => {
            record_scm_error("HostOptions::for_installed_service", &e.to_string());
            return ERROR_EXCEPTION_IN_SERVICE;
        }
    };
    options.enforce_binary_boundary = true;
    options.enforce_protected_acl = true;
    options.force_tun = true;

    report_status(handle, SERVICE_START_PENDING, 0, NO_ERROR, 2, 30_000);
    let host = match tokio::time::timeout(Duration::from_secs(20), ServiceHost::open(options)).await
    {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            record_scm_error("ServiceHost::open", &e.to_string());
            return ERROR_EXCEPTION_IN_SERVICE;
        }
        Err(_) => {
            record_scm_error(
                "ServiceHost::open",
                "timed out after 20s during service start",
            );
            return ERROR_EXCEPTION_IN_SERVICE;
        }
    };

    report_status(handle, SERVICE_START_PENDING, 0, NO_ERROR, 3, 15_000);
    let pipe = match host.start_pipe_server().await {
        Ok(p) => p,
        Err(e) => {
            record_scm_error("start_pipe_server", &e.to_string());
            let _ = host.shutdown_for_service_stop().await;
            return ERROR_EXCEPTION_IN_SERVICE;
        }
    };

    report_status(
        handle,
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        NO_ERROR,
        0,
        0,
    );

    stop_token.cancelled().await;

    report_status(handle, SERVICE_STOP_PENDING, 0, NO_ERROR, 1, 25_000);
    let mut checkpoint: u32 = 1;
    let mut stop_future = Box::pin(host.shutdown_for_service_stop());
    let result = loop {
        tokio::select! {
            res = &mut stop_future => break res,
            _ = tokio::time::sleep(Duration::from_secs(2)) => {
                checkpoint = checkpoint.saturating_add(1);
                report_status(
                    handle,
                    SERVICE_STOP_PENDING,
                    0,
                    NO_ERROR,
                    checkpoint,
                    25_000,
                );
            }
        }
    };
    pipe.shutdown().await;

    match result {
        Ok(()) => NO_ERROR,
        Err(e) => {
            record_scm_error("shutdown_for_service_stop", &e.to_string());
            let path = host.paths().logs_dir.join("scm-stop-error.log");
            let line = format!("SCM stop cleanup failed: {e}\n");
            let _ = append_scm_error_line_inner(&path, &line, true);
            ERROR_EXCEPTION_IN_SERVICE
        }
    }
}

pub fn run_scm_dispatcher() -> Result<(), HostError> {
    let mut service_name = wide_null(SERVICE_NAME)
        .map_err(|e| HostError::Scm(format!("service name wide encode failed: {e}")))?;
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: service_name.as_mut_ptr(),
            lpServiceProc: Some(service_main_proc),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: table is a stack array of SERVICE_TABLE_ENTRYW terminated by a {null, None} sentinel
    // entry; service_name is NUL-terminated and both remain alive and unmodified for the entire
    // blocking dispatcher call.
    unsafe {
        if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
            // SAFETY: StartServiceCtrlDispatcherW just failed on this thread; GetLastError is thread-local.
            let code = GetLastError();
            let detail = format!(
                "StartServiceCtrlDispatcherW failed with Win32 error {code} (1063=ERROR_FAILED_SERVICE_CONTROLLER_CONNECT not started by SCM)"
            );
            record_scm_error("StartServiceCtrlDispatcherW", &detail);
            return Err(HostError::Scm(detail));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_stop_and_shutdown_cancel_token_interrogate_ignored() {
        let token = CancellationToken::new();
        assert_eq!(
            handle_service_control(SERVICE_CONTROL_INTERROGATE, &token),
            NO_ERROR
        );
        assert!(!token.is_cancelled());
        assert_eq!(
            handle_service_control(SERVICE_CONTROL_STOP, &token),
            NO_ERROR
        );
        assert!(token.is_cancelled());

        let token2 = CancellationToken::new();
        assert_eq!(
            handle_service_control(SERVICE_CONTROL_SHUTDOWN, &token2),
            NO_ERROR
        );
        assert!(token2.is_cancelled());
        assert_eq!(
            handle_service_control(999, &token2),
            ERROR_CALL_NOT_IMPLEMENTED
        );
    }

    #[test]
    fn scm_log_rejects_preplanted_symlink_or_junction_without_touching_target() {
        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let target = real_dir.join("scm-error.log");
        std::fs::write(&target, "original-content").unwrap();

        let link = tmp.path().join("file-link");
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            assert!(!append_scm_error_line(&link, "injected line\n"));
            assert!(!append_scm_error_line_inner(&link, "injected line\n", true));
        }
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "original-content"
        );

        // Directory junctions are NTFS reparse points creatable without symlink privilege.
        let junction = tmp.path().join("junction-dir");
        let out = std::process::Command::new("cmd.exe")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&real_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("run mklink /J");
        assert!(out.success(), "junction creation failed: {out}");
        let via_junction = junction.join("scm-error.log");
        assert!(!append_scm_error_line(&via_junction, "junction escape\n"));
        assert!(!append_scm_error_line_inner(
            &via_junction,
            "junction escape\n",
            true
        ));
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "original-content"
        );
    }

    #[test]
    fn scm_log_rejects_directory_collision_and_untrusted_owner_strict_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let collision = tmp.path().join("scm-error.log");
        std::fs::create_dir_all(&collision).unwrap();
        assert!(!append_scm_error_line(&collision, "should not write\n"));
        assert!(collision.is_dir());

        // Pre-existing user-owned file: strict policy rejects owner without mutating its DACL or bytes.
        let existing = tmp.path().join("existing.log");
        std::fs::write(&existing, b"prior-bytes").unwrap();
        let before_acl = gpui_proxy_platform::privilege::read_path_acl(&existing).unwrap();
        assert!(!append_scm_error_line_inner(
            &existing,
            "must not be written\n",
            true
        ));
        let after_acl = gpui_proxy_platform::privilege::read_path_acl(&existing).unwrap();
        assert_eq!(before_acl.entries.len(), after_acl.entries.len());
        assert!(!before_acl.dacl_protected && !after_acl.dacl_protected);
        assert_eq!(std::fs::read(&existing).unwrap(), b"prior-bytes");

        // Non-strict handle path writes regular files cleanly and verifies final handle path.
        let plain = tmp.path().join("plain.log");
        assert!(append_scm_error_line_inner(&plain, "ok line\n", false));
        assert_eq!(std::fs::read_to_string(&plain).unwrap(), "ok line\n");
    }
}
