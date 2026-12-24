use std::fmt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_CANCELLED, HWND};
use windows_sys::Win32::UI::Shell::{
    SE_ERR_ACCESSDENIED, SE_ERR_FNF, SE_ERR_NOASSOC, SE_ERR_OOM, SE_ERR_PNF, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use super::path::validate_absolute_disk_path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationError {
    InvalidTarget(&'static str),
    InvalidArgument(&'static str),
    UserCancelled,
    Failed { shell_error: u32, os_error: u32 },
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

/// Pure ShellExecuteW return classifier. With the `"runas"` verb ShellExecuteW reports UAC consent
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
    if arg.contains('\0') {
        return Err(ElevationError::InvalidArgument(
            "argument contains NUL byte",
        ));
    }
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return Ok(arg.to_string());
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
        }
        backslashes = 0;
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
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
    unsafe { elevate_runas_with(exe, args, None, ptr::null_mut()) }
}

/// # Safety
/// `hwnd` must be a valid window handle or NULL. Performs real UAC elevation; never call in tests
/// with an existing executable.
pub unsafe fn elevate_runas_with(
    exe: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    hwnd: HWND,
) -> Result<(), ElevationError> {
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
    let file_w = super::acl::wide_null(raw);

    let params = quote_windows_args(args.iter().map(String::as_str))?;
    let params_w = super::acl::wide_null(&params);
    let verb_w = super::acl::wide_null("runas");
    let dir_w = match working_dir {
        Some(dir) => {
            validate_absolute_disk_path(dir).map_err(|_| {
                ElevationError::InvalidTarget("working directory must be absolute drive path")
            })?;
            let s = dir
                .to_str()
                .ok_or(ElevationError::InvalidTarget("working directory not UTF-8"))?;
            if s.contains('\0') {
                return Err(ElevationError::InvalidTarget(
                    "working directory contains NUL",
                ));
            }
            Some(super::acl::wide_null(s))
        }
        None => None,
    };

    unsafe {
        let result = ShellExecuteW(
            hwnd,
            verb_w.as_ptr(),
            file_w.as_ptr(),
            if params.is_empty() {
                ptr::null()
            } else {
                params_w.as_ptr()
            },
            dir_w.as_ref().map_or(ptr::null(), |w| w.as_ptr()),
            SW_SHOWNORMAL,
        );
        let last_error = windows_sys::Win32::Foundation::GetLastError();
        classify_shell_execute_result(result as isize, last_error)
    }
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
