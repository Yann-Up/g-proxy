use std::io;
use std::path::Path;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, VOLUME_NAME_DOS,
};

use super::handle::is_valid_handle;
use super::string::wide_null;

const INITIAL_PATH_BUFFER_UNITS: usize = 1024;
const MAX_PATH_BUFFER_UNITS: usize = 32 * 1024;

/// Resolves the normalized DOS path for an open file/directory handle, growing the buffer until it
/// fits. Strips the `\\?\` verbatim prefix and converts `\\?\UNC\server\share` to `\\server\share`.
///
/// # Safety
/// `handle` must be a valid open file/directory handle (non-NULL, non-INVALID_HANDLE_VALUE) that
/// stays open for the duration of this call. The handle is only borrowed: ownership is NOT taken
/// and it is never closed by this function.
pub unsafe fn final_path_for_handle(handle: HANDLE) -> io::Result<String> {
    if !is_valid_handle(handle) {
        return Err(io::Error::from_raw_os_error(6));
    }
    let mut capacity = INITIAL_PATH_BUFFER_UNITS;
    loop {
        let mut buf = vec![0u16; capacity];
        // SAFETY: caller guarantees handle is a live open handle; buf has capacity u16 units for the call.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                capacity as u32,
                VOLUME_NAME_DOS | FILE_NAME_NORMALIZED,
            )
        };
        if len == 0 {
            // SAFETY: GetLastError has no preconditions and is called immediately after the failing API.
            return Err(io::Error::last_os_error());
        }
        let written = len as usize;
        if written < capacity {
            let slice = &buf[..written];
            if slice.contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "final path contained an embedded NUL",
                ));
            }
            let text = String::from_utf16(slice)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "final path not UTF-16"))?;
            if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
                return Ok(format!(r"\\{unc}"));
            }
            if let Some(stripped) = text.strip_prefix(r"\\?\") {
                return Ok(stripped.to_string());
            }
            return Ok(text);
        }
        if capacity >= MAX_PATH_BUFFER_UNITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "final path exceeds 32768 UTF-16 units",
            ));
        }
        capacity = written
            .saturating_add(16)
            .min(MAX_PATH_BUFFER_UNITS)
            .max(capacity * 2);
    }
}

/// Atomically replaces `dst` with `src` on the same volume using `MoveFileExW` with write-through.
/// Both paths must contain no embedded NUL (checked before calling Win32).
pub fn atomic_replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    let src_w = wide_null(src.as_os_str())?;
    let dst_w = wide_null(dst.as_os_str())?;
    // SAFETY: src_w and dst_w are NUL-terminated and alive for the call; MoveFileExW replaces atomically.
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
