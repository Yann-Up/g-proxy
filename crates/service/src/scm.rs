//! Windows SCM service lifecycle for `gpui-proxy-service.exe` (design §10.4).
//!
//! This module never installs, registers, upgrades, or deletes a Windows service — installation and
//! upgrades are performed exclusively by the elevated installer (`platform::privilege` SCM wrappers).
//! `StartServiceCtrlDispatcherW` runs the service main callback under SCM, registers control handling
//! for STOP/SHUTDOWN, and performs a bounded graceful core/TUN stop on shutdown while preserving
//! `desired_running`. Handler callbacks only touch process-lifetime statics (no context lifetime race).

use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use gpui_proxy_platform::privilege::SERVICE_NAME;
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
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

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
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
    unsafe {
        let _ = SetServiceStatus(handle, &status);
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
    let name_w = wide_null(SERVICE_NAME);
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(control_handler), ptr::null())
    };
    if handle.is_null() {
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
        Err(_) => ERROR_EXCEPTION_IN_SERVICE,
    };

    report_status(handle, SERVICE_STOPPED, 0, exit_code, 0, 0);
}

async fn run_service_body(handle: SERVICE_STATUS_HANDLE, stop_token: &CancellationToken) -> u32 {
    let mut options = match HostOptions::for_installed_service() {
        Ok(o) => o,
        Err(e) => {
            tracing::error!("service options failed: {e}");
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
        _ => return ERROR_EXCEPTION_IN_SERVICE,
    };

    report_status(handle, SERVICE_START_PENDING, 0, NO_ERROR, 3, 15_000);
    let pipe = match host.start_pipe_server().await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("failed to start secured service pipe: {e}");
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
    let result = host.shutdown_for_service_stop().await;
    pipe.shutdown().await;

    match result {
        Ok(()) => NO_ERROR,
        Err(e) => {
            tracing::error!("graceful core/TUN stop on SCM shutdown failed: {e}");
            if let Err(io_err) = std::fs::write(
                host.paths().logs_dir.join("scm-stop-error.log"),
                format!("SCM stop cleanup failed: {e}\n"),
            ) {
                tracing::error!("could not record SCM stop cleanup failure: {io_err}");
            }
            ERROR_EXCEPTION_IN_SERVICE
        }
    }
}

pub fn run_scm_dispatcher() -> Result<(), HostError> {
    let mut service_name = wide_null(SERVICE_NAME);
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
    unsafe {
        if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
            return Err(HostError::Scm(
                "StartServiceCtrlDispatcherW failed (not started by SCM or dispatcher error)"
                    .to_string(),
            ));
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
}
