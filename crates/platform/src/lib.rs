use std::ffi::c_void;
use std::io;
use std::ptr;

use anyhow::{Context, bail};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PWSTR;

pub mod autolaunch;
pub mod deeplink;
pub mod privilege;
pub mod single_instance;
pub mod sysproxy;
mod win_reg;

pub use single_instance::{InstanceStatus, SingleInstanceGuard, acquire_single_instance};

struct TokenHandle(HANDLE);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn current_user_sid() -> anyhow::Result<String> {
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error()).context("OpenProcessToken failed");
        }
        if token.is_null() {
            bail!("OpenProcessToken succeeded with a null token handle");
        }
        let token = TokenHandle(token);

        let mut needed = 0u32;
        let _ = GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed);
        const MAX_TOKEN_INFO_BYTES: usize = 1024 * 1024;
        if (needed as usize) < size_of::<TOKEN_USER>() || (needed as usize) > MAX_TOKEN_INFO_BYTES {
            return Err(io::Error::last_os_error())
                .context("GetTokenInformation size query returned out-of-bounds size");
        }

        let word_size = size_of::<usize>();
        let capacity_bytes = (needed as usize).div_ceil(word_size) * word_size;
        let mut buffer = vec![0usize; capacity_bytes / word_size];
        let mut returned = 0u32;
        if GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            capacity_bytes as u32,
            &mut returned,
        ) == 0
        {
            return Err(io::Error::last_os_error()).context("GetTokenInformation failed");
        }
        if (returned as usize) < size_of::<TOKEN_USER>() || (returned as usize) > capacity_bytes {
            bail!("GetTokenInformation returned invalid byte count {returned}");
        }

        let sid: windows_sys::Win32::Security::PSID = ptr::read(
            (buffer.as_ptr() as *const u8)
                .add(std::mem::offset_of!(TOKEN_USER, User.Sid))
                .cast::<windows_sys::Win32::Security::PSID>(),
        );
        if sid.is_null()
            || windows_sys::Win32::Security::IsValidSid(sid) == 0
            || windows_sys::Win32::Security::GetLengthSid(sid) == 0
        {
            bail!("token user SID is null or invalid");
        }
        let sid_len =
            crate::privilege::acl::validated_sid_length(sid).context("token user SID invalid")?;
        let buf_start = buffer.as_ptr() as usize;
        let buf_end = buf_start + (returned as usize).min(capacity_bytes);
        let sid_start = sid as usize;
        if sid_start < buf_start || sid_start > buf_end || sid_len > buf_end - sid_start {
            bail!("token user SID lies outside token information buffer");
        }

        let mut sid_string: PWSTR = ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut sid_string) == 0 {
            return Err(io::Error::last_os_error()).context("ConvertSidToStringSidW failed");
        }
        if sid_string.is_null() {
            bail!("ConvertSidToStringSidW returned a null string");
        }

        let converted = wide_to_string(sid_string, 256);
        let _ = LocalFree(sid_string.cast::<c_void>());
        converted
    }
}

unsafe fn wide_to_string(ptr: PWSTR, max_units: usize) -> anyhow::Result<String> {
    if ptr.is_null() {
        bail!("wide string pointer is null");
    }
    let mut len = 0usize;
    while len < max_units && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    if len == max_units {
        bail!("wide string is not NUL-terminated within {max_units} units");
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16(slice).context("SID string is not valid UTF-16")
}
