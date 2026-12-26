use std::io;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegOpenKeyExW, RegQueryInfoKeyW,
    RegQueryValueExW, RegSetValueExW,
};

use crate::windows::wide_null;

pub(crate) const MAX_REGISTRY_SZ_BYTES: u32 = 64 * 1024;

fn reg_error(context: &str, code: WIN32_ERROR) -> anyhow::Error {
    anyhow::Error::new(io::Error::from_raw_os_error(code as i32)).context(context.to_string())
}

pub(crate) struct RegKey(HKEY);

impl RegKey {
    pub(crate) fn as_raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: key handle was opened/created by this guard and is closed once here.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

pub(crate) fn open_hkcu(subkey: &str, access: REG_SAM_FLAGS) -> Result<Option<RegKey>> {
    let subkey_w = wide_null(subkey)?;
    // SAFETY: subkey_w is NUL-terminated and alive for the call; handle out param is initialized by Win32.
    unsafe {
        let mut handle: HKEY = std::ptr::null_mut();
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, access, &mut handle);
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS || handle.is_null() {
            return Err(reg_error("RegOpenKeyExW failed", rc));
        }
        Ok(Some(RegKey(handle)))
    }
}

pub(crate) fn open_or_create_hkcu(subkey: &str, access: REG_SAM_FLAGS) -> Result<RegKey> {
    let subkey_w = wide_null(subkey)?;
    // SAFETY: subkey_w is NUL-terminated and alive for the call; out params are valid stack locations.
    unsafe {
        let mut handle: HKEY = std::ptr::null_mut();
        let rc = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            access,
            std::ptr::null(),
            &mut handle,
            std::ptr::null_mut(),
        );
        if rc != ERROR_SUCCESS || handle.is_null() {
            return Err(reg_error("RegCreateKeyExW failed", rc));
        }
        Ok(RegKey(handle))
    }
}

pub(crate) fn read_sz_value(hkey: HKEY, name: &str) -> Result<Option<(u32, String)>> {
    let name_w = wide_null(name)?;
    // SAFETY: hkey is a valid open registry key; all pointer buffers are sized to their passed lengths.
    unsafe {
        for _ in 0..3 {
            let mut reg_type: u32 = 0;
            let mut byte_len: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut byte_len,
            );
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if rc != ERROR_SUCCESS {
                return Err(reg_error("RegQueryValueExW size query failed", rc));
            }
            if byte_len > MAX_REGISTRY_SZ_BYTES {
                bail!("registry string value exceeds {MAX_REGISTRY_SZ_BYTES} bytes");
            }
            if !byte_len.is_multiple_of(2) {
                bail!("registry value byte length is not valid UTF-16");
            }

            let mut buffer = vec![0u8; byte_len.max(2) as usize];
            let mut actual_len = buffer.len() as u32;
            let rc = RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buffer.as_mut_ptr(),
                &mut actual_len,
            );
            if rc == ERROR_MORE_DATA {
                continue;
            }
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if rc != ERROR_SUCCESS {
                return Err(reg_error("RegQueryValueExW failed", rc));
            }
            if !actual_len.is_multiple_of(2) || actual_len > buffer.len() as u32 {
                bail!("registry value returned invalid UTF-16 byte length");
            }

            let units: Vec<u16> = buffer[..actual_len as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            let without_nul = units
                .iter()
                .rposition(|unit| *unit != 0)
                .map_or(&units[0..0], |last| &units[..=last]);
            let text = String::from_utf16(without_nul)
                .context("registry REG_SZ value is not valid UTF-16")?;
            return Ok(Some((reg_type, text)));
        }
        bail!("registry value kept changing size while being read");
    }
}

pub(crate) fn write_sz_value(hkey: HKEY, name: &str, value: &str) -> Result<()> {
    write_typed_string_value(hkey, name, REG_SZ, value)
}

/// Writes a string value with an explicit Win32 registry type (`REG_SZ`, `REG_EXPAND_SZ`, etc.),
/// encoding `value` as NUL-terminated UTF-16 while preserving `reg_type` verbatim.
pub(crate) fn write_typed_string_value(
    hkey: HKEY,
    name: &str,
    reg_type: u32,
    value: &str,
) -> Result<()> {
    let name_w = wide_null(name)?;
    let value_w = wide_null(value)?;
    let byte_len = value_w
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|len| u32::try_from(len).ok())
        .context("registry value is too large")?;
    // SAFETY: name_w and value_w are NUL-terminated and alive for the call; byte_len matches value_w bytes.
    unsafe {
        let rc = RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            reg_type,
            value_w.as_ptr().cast::<u8>(),
            byte_len,
        );
        if rc != ERROR_SUCCESS {
            return Err(reg_error("RegSetValueExW failed", rc));
        }
        Ok(())
    }
}

pub(crate) fn delete_value(hkey: HKEY, name: &str) -> Result<()> {
    let name_w = wide_null(name)?;
    // SAFETY: hkey is valid and name_w is NUL-terminated and alive for the call.
    unsafe {
        let rc = RegDeleteValueW(hkey, name_w.as_ptr());
        if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(reg_error("RegDeleteValueW failed", rc))
        }
    }
}

pub(crate) fn delete_hkcu_key_if_empty(subkey: &str) -> Result<()> {
    const ERROR_DIR_NOT_EMPTY: u32 = 145;
    const ERROR_ACCESS_DENIED: u32 = 5;
    let subkey_w = wide_null(subkey)?;
    let Some(key) = open_hkcu(subkey, KEY_QUERY_VALUE)? else {
        return Ok(());
    };
    // SAFETY: key handle is valid; pointers for out params point to valid stack variables or null per API contract.
    unsafe {
        let mut subkey_count = 0u32;
        let mut value_count = 0u32;
        let rc = RegQueryInfoKeyW(
            key.as_raw(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut subkey_count,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut value_count,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        if rc != ERROR_SUCCESS {
            return Err(reg_error("RegQueryInfoKeyW failed", rc));
        }
        drop(key);
        if subkey_count != 0 || value_count != 0 {
            return Ok(());
        }

        let rc = RegDeleteKeyW(HKEY_CURRENT_USER, subkey_w.as_ptr());
        if rc == ERROR_SUCCESS
            || rc == ERROR_FILE_NOT_FOUND
            || rc == ERROR_DIR_NOT_EMPTY
            || rc == ERROR_ACCESS_DENIED
        {
            Ok(())
        } else {
            Err(reg_error("RegDeleteKeyW failed", rc))
        }
    }
}
