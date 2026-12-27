use std::io;
use std::ptr;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ,
    REG_QWORD, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegDeleteValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};

use super::{ProxyBackend, ProxyField, ProxySnapshot, RawRegistryValue, RegistryValue};
use crate::windows::wide_null;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyKey {
    Enable,
    Server,
    Override,
}

impl ProxyKey {
    fn value_name(self) -> &'static str {
        match self {
            Self::Enable => "ProxyEnable",
            Self::Server => "ProxyServer",
            Self::Override => "ProxyOverride",
        }
    }
}

impl ProxyField {
    pub(super) fn value_name(self) -> &'static str {
        match self {
            ProxyField::Enable => "ProxyEnable",
            ProxyField::Server => "ProxyServer",
            ProxyField::Bypass => "ProxyOverride",
        }
    }
}

impl From<ProxyField> for ProxyKey {
    fn from(field: ProxyField) -> Self {
        match field {
            ProxyField::Enable => Self::Enable,
            ProxyField::Server => Self::Server,
            ProxyField::Bypass => Self::Override,
        }
    }
}

const INTERNET_SETTINGS_SUBKEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
const MAX_REGISTRY_VALUE_BYTES: u32 = 16 * 1024 * 1024;

#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsSystemProxy;

impl WindowsSystemProxy {
    pub const fn new() -> Self {
        Self
    }

    pub fn read_current() -> Result<ProxySnapshot> {
        let mut backend = Self;
        backend.read_snapshot()
    }
}

impl ProxyBackend for WindowsSystemProxy {
    fn read_snapshot(&mut self) -> Result<ProxySnapshot> {
        let key = open_internet_settings(KEY_READ)?;
        Ok(ProxySnapshot {
            proxy_enable: query_value(&key, ProxyKey::Enable)?,
            proxy_server: query_value(&key, ProxyKey::Server)?,
            proxy_override: query_value(&key, ProxyKey::Override)?,
        })
    }

    fn write_value(&mut self, key: ProxyField, value: &Option<RegistryValue>) -> Result<()> {
        let key = ProxyKey::from(key);
        let handle = open_internet_settings(KEY_SET_VALUE)?;
        let name = wide_null(key.value_name())?;
        match value {
            None => {
                // SAFETY: registry key handle is open with KEY_SET_VALUE access and name is NUL-terminated and alive.
                let status = unsafe { RegDeleteValueW(handle.0, name.as_ptr()) };
                if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
                    return Err(io::Error::from_raw_os_error(status as i32)).with_context(|| {
                        format!("RegDeleteValueW failed for {}", key.value_name())
                    });
                }
                Ok(())
            }
            Some(value) => {
                let (reg_type, bytes) = encode_value(value);
                let len = u32::try_from(bytes.len())
                    .context("encoded registry value exceeds u32 length")?;
                let data_ptr = if bytes.is_empty() {
                    ptr::null()
                } else {
                    bytes.as_ptr()
                };
                let status =
                    // SAFETY: registry key handle is open with KEY_SET_VALUE access and name/data buffers are alive for the call.
                    unsafe { RegSetValueExW(handle.0, name.as_ptr(), 0, reg_type, data_ptr, len) };
                if status != ERROR_SUCCESS {
                    return Err(io::Error::from_raw_os_error(status as i32)).with_context(|| {
                        format!("RegSetValueExW failed for {}", key.value_name())
                    });
                }
                Ok(())
            }
        }
    }

    fn refresh(&mut self) -> Result<()> {
        refresh_wininet()
    }
}

pub fn refresh_wininet() -> Result<()> {
    // SAFETY: WinINet refresh call passes null/default context handles and no caller-owned buffer.
    let changed_ok = unsafe {
        InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            ptr::null(),
            0,
        )
    };
    let changed_error = (changed_ok == 0).then(io::Error::last_os_error);

    let refresh_ok =
        // SAFETY: WinINet refresh call passes null/default context handles and no caller-owned buffer.
        unsafe { InternetSetOptionW(ptr::null(), INTERNET_OPTION_REFRESH, ptr::null(), 0) };
    let refresh_error = (refresh_ok == 0).then(io::Error::last_os_error);

    match (changed_error, refresh_error) {
        (None, None) => Ok(()),
        (Some(err), None) => {
            Err(err).context("InternetSetOptionW(INTERNET_OPTION_SETTINGS_CHANGED) failed")
        }
        (None, Some(err)) => Err(err).context("InternetSetOptionW(INTERNET_OPTION_REFRESH) failed"),
        (Some(changed_err), Some(refresh_err)) => Err(anyhow::anyhow!(
            "InternetSetOptionW SETTINGS_CHANGED failed: {changed_err}; REFRESH failed: {refresh_err}"
        )),
    }
}

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 is a live open registry key handle (HKEY) opened by RegOpenKeyExW and owned exclusively by this RegKey guard;
            // Drop closes it exactly once with RegCloseKey and never uses the handle afterwards.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn open_internet_settings(access: REG_SAM_FLAGS) -> Result<RegKey> {
    let subkey = wide_null(INTERNET_SETTINGS_SUBKEY)?;
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: subkey is NUL-terminated and alive for RegOpenKeyExW; HKEY_CURRENT_USER is a predefined root handle and &mut raw is
    // a valid stack HKEY out-pointer; on success raw is non-null and wrapped in RegKey (closed once by RegCloseKey on drop).
    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut raw) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32))
            .context("RegOpenKeyExW(HKCU\\...\\Internet Settings) failed");
    }
    if raw.is_null() {
        bail!("RegOpenKeyExW returned success with a null HKEY");
    }
    Ok(RegKey(raw))
}

fn query_value(key: &RegKey, proxy_key: ProxyKey) -> Result<Option<RegistryValue>> {
    let name = wide_null(proxy_key.value_name())?;
    for _ in 0..8 {
        let mut reg_type: REG_VALUE_TYPE = 0;
        let mut size: u32 = 0;
        // SAFETY: key.0 is a live HKEY borrowed from `key` guard (open with KEY_READ) and name is NUL-terminated and alive; &mut reg_type
        // and &mut size are valid stack u32 slots and lpData is null on this size-only RegQueryValueExW query.
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                ptr::null(),
                &mut reg_type,
                ptr::null_mut(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32)).with_context(|| {
                format!(
                    "RegQueryValueExW size query failed for {}",
                    proxy_key.value_name()
                )
            });
        }
        if size > MAX_REGISTRY_VALUE_BYTES {
            bail!(
                "registry value {} exceeds maximum snapshot size",
                proxy_key.value_name()
            );
        }

        let mut buffer = vec![0u8; size as usize];
        let mut actual = size;
        let data_ptr = if buffer.is_empty() {
            ptr::null_mut()
        } else {
            buffer.as_mut_ptr()
        };
        // SAFETY: key.0 is a live HKEY borrowed from `key` guard and name is NUL-terminated and alive; `buffer` is a live Vec<u8> of `size`
        // bytes and `actual` is initialized to buffer capacity with data_ptr pointing into buffer (or null if size is 0) for RegQueryValueExW.
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                ptr::null(),
                &mut reg_type,
                data_ptr,
                &mut actual,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status == ERROR_MORE_DATA {
            continue;
        }
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32)).with_context(|| {
                format!("RegQueryValueExW failed for {}", proxy_key.value_name())
            });
        }
        if actual > size {
            continue;
        }
        buffer.truncate(actual as usize);
        return Ok(Some(decode_value(reg_type, &buffer)));
    }
    bail!(
        "registry value {} size kept changing during snapshot read",
        proxy_key.value_name()
    )
}

pub(super) fn decode_value(reg_type: REG_VALUE_TYPE, bytes: &[u8]) -> RegistryValue {
    match reg_type {
        REG_DWORD if bytes.len() == 4 => {
            let arr: [u8; 4] = bytes.try_into().expect("length checked");
            RegistryValue::Dword(u32::from_le_bytes(arr))
        }
        REG_QWORD if bytes.len() == 8 => {
            let arr: [u8; 8] = bytes.try_into().expect("length checked");
            RegistryValue::Qword(u64::from_le_bytes(arr))
        }
        REG_SZ | REG_EXPAND_SZ
            if bytes.len() >= 2 && bytes.len().is_multiple_of(2) && bytes.ends_with(&[0, 0]) =>
        {
            let mut units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            units.pop();
            match String::from_utf16(&units) {
                Ok(text) => {
                    if reg_type == REG_SZ {
                        RegistryValue::RegSz(text)
                    } else {
                        RegistryValue::ExpandSz(text)
                    }
                }
                Err(_) => raw_value(reg_type, bytes),
            }
        }
        REG_BINARY => RegistryValue::Binary(bytes.to_vec()),
        _ => raw_value(reg_type, bytes),
    }
}

fn raw_value(reg_type: u32, bytes: &[u8]) -> RegistryValue {
    RegistryValue::Raw(RawRegistryValue {
        kind: crate::autolaunch::windows::kind_from_reg_type(reg_type),
        bytes: bytes.to_vec(),
    })
}

pub(super) fn encode_value(value: &RegistryValue) -> (REG_VALUE_TYPE, Vec<u8>) {
    match value {
        RegistryValue::Dword(v) => (REG_DWORD, v.to_le_bytes().to_vec()),
        RegistryValue::RegSz(text) => (REG_SZ, utf16_le_bytes(text)),
        RegistryValue::ExpandSz(text) => (REG_EXPAND_SZ, utf16_le_bytes(text)),
        RegistryValue::Qword(v) => (REG_QWORD, v.to_le_bytes().to_vec()),
        RegistryValue::Binary(bytes) => (REG_BINARY, bytes.clone()),
        RegistryValue::Raw(raw) => (
            crate::autolaunch::windows::reg_type_from_kind(raw.kind),
            raw.bytes.clone(),
        ),
    }
}

fn utf16_le_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((text.len() + 1) * 2);
    for unit in text.encode_utf16().chain(std::iter::once(0)) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}
