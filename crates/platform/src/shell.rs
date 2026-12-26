//! Safe shell operations for opening local directories.

use std::path::Path;

use anyhow::{Result, bail};

#[cfg(windows)]
pub fn open_directory(path: &Path) -> Result<()> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use crate::windows::wide_null;

    if path.as_os_str().is_empty() {
        bail!("directory path must not be empty");
    }
    if !path.is_dir() {
        bail!("path is not an existing directory: {}", path.display());
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let dir_w = wide_null(absolute.as_os_str())?;
    let verb_w = wide_null("open")?;
    // SAFETY: dir_w and verb_w are NUL-terminated and alive for the call; verb is "open" (no runas),
    // and path was verified to be an existing directory so ShellExecuteW cannot launch a binary.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            dir_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    let value = result as isize;
    if value <= 32 {
        let err = std::io::Error::last_os_error();
        bail!(
            "ShellExecuteW open directory failed (SE_ERR={}, os_error={})",
            value,
            err.raw_os_error().unwrap_or(0)
        );
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn open_directory(_path: &Path) -> Result<()> {
    bail!("opening directories in the system file manager is only supported on Windows")
}
