use std::fmt;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_TIMEOUT, GetLastError, HWND, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    SE_ERR_ACCESSDENIED, SE_ERR_FNF, SE_ERR_NOASSOC, SE_ERR_OOM, SE_ERR_PNF,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use super::path::{validate_absolute_disk_path, verify_no_reparse_points};
use crate::windows::{HandleGuard, wide_null};

pub const DEFAULT_ELEVATION_TIMEOUT: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationError {
    InvalidTarget(&'static str),
    InvalidArgument(&'static str),
    UserCancelled,
    Failed { shell_error: u32, os_error: u32 },
}

/// Error for [`elevate_runas_and_wait`]. Kept separate from legacy [`ElevationError`] so existing
/// callers that exhaustively match the 4-variant enum keep compiling unchanged until WP-07B migrates
/// them; provides a distinct [`ElevateAndWaitError::TimedOut`] variant instead of encoding timeout as
/// an `os_error = ERROR_TIMEOUT` code inside `Failed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevateAndWaitError {
    InvalidTarget(&'static str),
    InvalidArgument(&'static str),
    UserCancelled,
    Failed { shell_error: u32, os_error: u32 },
    TimedOut,
}

impl From<ElevationError> for ElevateAndWaitError {
    fn from(err: ElevationError) -> Self {
        match err {
            ElevationError::InvalidTarget(r) => Self::InvalidTarget(r),
            ElevationError::InvalidArgument(r) => Self::InvalidArgument(r),
            ElevationError::UserCancelled => Self::UserCancelled,
            ElevationError::Failed {
                shell_error,
                os_error,
            } => Self::Failed {
                shell_error,
                os_error,
            },
        }
    }
}

impl From<ElevateAndWaitError> for ElevationError {
    fn from(err: ElevateAndWaitError) -> Self {
        match err {
            ElevateAndWaitError::InvalidTarget(r) => Self::InvalidTarget(r),
            ElevateAndWaitError::InvalidArgument(r) => Self::InvalidArgument(r),
            ElevateAndWaitError::UserCancelled => Self::UserCancelled,
            ElevateAndWaitError::Failed {
                shell_error,
                os_error,
            } => Self::Failed {
                shell_error,
                os_error,
            },
            ElevateAndWaitError::TimedOut => Self::Failed {
                shell_error: 0,
                os_error: ERROR_TIMEOUT,
            },
        }
    }
}

impl fmt::Display for ElevateAndWaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget(reason) => write!(f, "invalid elevation target: {reason}"),
            Self::InvalidArgument(reason) => write!(f, "invalid elevation argument: {reason}"),
            Self::UserCancelled => write!(f, "user cancelled the UAC elevation prompt"),
            Self::Failed {
                shell_error,
                os_error,
            } => write!(
                f,
                "ShellExecuteW runas failed (SE_ERR={shell_error}, os_error={os_error})"
            ),
            Self::TimedOut => write!(f, "elevated process timed out before exiting"),
        }
    }
}

impl std::error::Error for ElevateAndWaitError {}

impl ElevateAndWaitError {
    pub fn is_user_cancel(&self) -> bool {
        matches!(self, Self::UserCancelled)
    }
}

impl fmt::Display for ElevationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget(reason) => write!(f, "invalid elevation target: {reason}"),
            Self::InvalidArgument(reason) => write!(f, "invalid elevation argument: {reason}"),
            Self::UserCancelled => write!(f, "user cancelled the UAC elevation prompt"),
            Self::Failed {
                shell_error,
                os_error,
            } => write!(
                f,
                "ShellExecuteW runas failed (SE_ERR={shell_error}, os_error={os_error})"
            ),
        }
    }
}

impl std::error::Error for ElevationError {}

/// Pure ShellExecute return classifier. With the `"runas"` verb ShellExecute reports UAC consent
/// cancellation as SE_ERR_ACCESSDENIED (5) and sets last-error to ERROR_CANCELLED (1223) on cancel.
pub fn classify_shell_execute_result(
    hinst_value: isize,
    last_error: u32,
) -> Result<(), ElevationError> {
    if hinst_value > 32 {
        return Ok(());
    }
    if hinst_value == SE_ERR_ACCESSDENIED as isize || last_error == ERROR_CANCELLED {
        return Err(ElevationError::UserCancelled);
    }
    Err(ElevationError::Failed {
        shell_error: if (0..=32).contains(&hinst_value) {
            hinst_value as u32
        } else {
            0
        },
        os_error: last_error,
    })
}

/// Quotes a single argument following CommandLineToArgvW / MSVCRT rules.
pub fn quote_windows_arg(arg: &str) -> Result<String, ElevationError> {
    crate::command_line::quote_windows_arg_inner(arg, false, false)
        .map_err(ElevationError::InvalidArgument)
}

pub fn quote_windows_args<'a, I>(args: I) -> Result<String, ElevationError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut parts = Vec::new();
    for arg in args {
        parts.push(quote_windows_arg(arg)?);
    }
    Ok(parts.join(" "))
}

/// Produces a quoted absolute executable path plus quoted parameters suitable for SCM `binPath`
/// or an elevated command line. The executable path itself is always wrapped in quotes.
pub fn quote_executable_command(exe: &Path, args: &[String]) -> Result<String, ElevationError> {
    let raw = exe.to_str().ok_or(ElevationError::InvalidTarget(
        "executable path is not UTF-8",
    ))?;
    if raw.contains('"') {
        return Err(ElevationError::InvalidTarget(
            "executable path contains a quote",
        ));
    }
    validate_absolute_disk_path(exe).map_err(|_| {
        ElevationError::InvalidTarget("executable must be an absolute local drive path")
    })?;
    let quoted_params = quote_windows_args(args.iter().map(String::as_str))?;
    let mut command = format!("\"{raw}\"");
    if !quoted_params.is_empty() {
        command.push(' ');
        command.push_str(&quoted_params);
    }
    Ok(command)
}

pub fn elevate_runas(exe: &Path, args: &[String]) -> Result<(), ElevationError> {
    // SAFETY: hwnd NULL (no parent window); performs real UAC elevation only when caller opts in.
    unsafe { elevate_runas_with(exe, args, None, ptr::null_mut()) }
}

/// # Safety
/// `hwnd` must be a valid window handle or NULL. Performs real UAC elevation; never call in tests
/// with an existing executable. Runs synchronously on the calling thread.
pub unsafe fn elevate_runas_with(
    exe: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    hwnd: HWND,
) -> Result<(), ElevationError> {
    let (file_w, params_w, params_empty, dir_w) = build_runas_strings(exe, args, working_dir)?;
    let verb_w = wide_null("runas").map_err(|_| ElevationError::InvalidArgument("verb NUL"))?;
    // SAFETY: all wide strings are NUL-terminated and outlive the call; hwnd was supplied by caller
    // as a valid HWND or NULL. ShellExecuteW return code is checked against 32 and last error.
    unsafe {
        let result = ShellExecuteW(
            hwnd,
            verb_w.as_ptr(),
            file_w.as_ptr(),
            if params_empty {
                ptr::null()
            } else {
                params_w.as_ptr()
            },
            dir_w.as_ref().map_or(ptr::null(), |w| w.as_ptr()),
            SW_SHOWNORMAL,
        );
        let last_error = GetLastError();
        classify_shell_execute_result(result as isize, last_error)
    }
}

/// Launches `exe` with the `"runas"` verb via `ShellExecuteExW` (`SEE_MASK_NOCLOSEPROCESS`), waits
/// for the elevated child to exit and returns its exit code.
///
/// Performs `validate_absolute_disk_path` and `verify_no_reparse_points` preflight checks (plus
/// embedded-NUL argument rejection) before invoking UAC. Rejects reparse-point targets and reports
/// timeout as the distinct [`ElevateAndWaitError::TimedOut`] without killing the elevated process.
///
/// This function blocks the calling thread for up to `timeout`; async/UI callers must run it on a
/// blocking worker thread or `tokio::task::spawn_blocking`, never on a UI or executor thread.
pub fn elevate_runas_and_wait(
    exe: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    parent_hwnd: Option<HWND>,
    timeout: Duration,
) -> Result<u32, ElevateAndWaitError> {
    let (file_w, params_w, params_empty, dir_w) =
        build_runas_strings(exe, args, working_dir).map_err(ElevateAndWaitError::from)?;
    verify_no_reparse_points(exe).map_err(|_| {
        ElevateAndWaitError::InvalidTarget("executable failed reparse/path verification")
    })?;
    if !exe.is_file() {
        return Err(ElevateAndWaitError::InvalidTarget(
            "executable file does not exist",
        ));
    }
    if let Some(dir) = working_dir {
        verify_no_reparse_points(dir).map_err(|_| {
            ElevateAndWaitError::InvalidTarget("working directory failed reparse verification")
        })?;
    }

    let verb_w =
        wide_null("runas").map_err(|_| ElevateAndWaitError::InvalidArgument("verb NUL"))?;
    // SAFETY: zeroed SHELLEXECUTEINFOW is valid for ShellExecuteExW once cbSize is set; all string
    // buffers stay alive for the entire call and process handle is wrapped in RAII immediately below.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.hwnd = parent_hwnd.unwrap_or(ptr::null_mut());
    info.lpVerb = verb_w.as_ptr();
    info.lpFile = file_w.as_ptr();
    info.lpParameters = if params_empty {
        ptr::null()
    } else {
        params_w.as_ptr()
    };
    info.lpDirectory = dir_w.as_ref().map_or(ptr::null(), |w| w.as_ptr());
    info.nShow = SW_SHOWNORMAL;

    // SAFETY: info.cbSize, pointers and fMask are initialized as required by ShellExecuteExW.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        // SAFETY: GetLastError has no preconditions and is read immediately after ShellExecuteExW failed.
        let os_error = unsafe { GetLastError() };
        let hinst = info.hInstApp as isize;
        if os_error == ERROR_CANCELLED || hinst == SE_ERR_ACCESSDENIED as isize {
            return Err(ElevateAndWaitError::UserCancelled);
        }
        return Err(ElevateAndWaitError::Failed {
            shell_error: if (0..=32).contains(&hinst) {
                hinst as u32
            } else {
                0
            },
            os_error,
        });
    }
    if info.hProcess.is_null() {
        return Err(ElevateAndWaitError::Failed {
            shell_error: 0,
            os_error: 0,
        });
    }
    // SAFETY: ShellExecuteExW succeeded with SEE_MASK_NOCLOSEPROCESS and non-null hProcess; fresh process handle owned exclusively by guard.
    let process = unsafe { HandleGuard::from_raw_handle(info.hProcess) };

    let started = Instant::now();
    loop {
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Err(ElevateAndWaitError::TimedOut);
        }
        let remaining_ms = timeout.saturating_sub(elapsed).as_millis();
        let slice_ms = remaining_ms.min(1000).clamp(1, u32::MAX as u128) as u32;
        // SAFETY: process handle is valid and owned by HandleGuard; WaitForSingleObject only borrows it.
        let rc = unsafe { WaitForSingleObject(process.as_raw(), slice_ms) };
        if rc == WAIT_OBJECT_0 {
            let mut exit_code = 0u32;
            // SAFETY: process handle is signaled and valid; exit_code is a valid writable stack u32.
            if unsafe { GetExitCodeProcess(process.as_raw(), &mut exit_code) } != 0 {
                return Ok(exit_code);
            }
            // SAFETY: GetLastError has no preconditions and follows GetExitCodeProcess failure.
            // SAFETY: GetLastError has no preconditions and follows the failed Win32 call above.
            let os_error = unsafe { GetLastError() };
            return Err(ElevateAndWaitError::Failed {
                shell_error: 0,
                os_error,
            });
        }
        if rc != WAIT_TIMEOUT {
            // SAFETY: GetLastError has no preconditions and follows WaitForSingleObject failure.
            // SAFETY: GetLastError has no preconditions and follows the failed Win32 call above.
            let os_error = unsafe { GetLastError() };
            return Err(ElevateAndWaitError::Failed {
                shell_error: 0,
                os_error,
            });
        }
    }
}

type RunasStrings = (Vec<u16>, Vec<u16>, bool, Option<Vec<u16>>);

fn build_runas_strings(
    exe: &Path,
    args: &[String],
    working_dir: Option<&Path>,
) -> Result<RunasStrings, ElevationError> {
    let raw = exe.to_str().ok_or(ElevationError::InvalidTarget(
        "executable path is not UTF-8",
    ))?;
    if raw.contains('\0') || raw.contains('"') {
        return Err(ElevationError::InvalidTarget(
            "executable path contains NUL or quote",
        ));
    }
    validate_absolute_disk_path(exe).map_err(|_| {
        ElevationError::InvalidTarget("executable must be an absolute local drive path")
    })?;
    let file_w =
        wide_null(raw).map_err(|_| ElevationError::InvalidTarget("executable path NUL"))?;

    let params = quote_windows_args(args.iter().map(String::as_str))?;
    let params_w =
        wide_null(&params).map_err(|_| ElevationError::InvalidArgument("parameters NUL"))?;
    let dir_w = match working_dir {
        Some(dir) => {
            validate_absolute_disk_path(dir).map_err(|_| {
                ElevationError::InvalidTarget("working directory must be absolute drive path")
            })?;
            Some(
                wide_null(dir.as_os_str())
                    .map_err(|_| ElevationError::InvalidTarget("working directory contains NUL"))?,
            )
        }
        None => None,
    };
    Ok((file_w, params_w, params.is_empty(), dir_w))
}

pub fn is_elevation_user_cancel(err: &ElevationError) -> bool {
    matches!(err, ElevationError::UserCancelled)
}

pub fn shell_error_description(code: u32) -> &'static str {
    match code {
        SE_ERR_FNF => "file not found",
        SE_ERR_PNF => "path not found",
        SE_ERR_ACCESSDENIED => "access denied or cancelled",
        SE_ERR_OOM => "out of memory",
        SE_ERR_NOASSOC => "no file association",
        _ => "other ShellExecute error",
    }
}
