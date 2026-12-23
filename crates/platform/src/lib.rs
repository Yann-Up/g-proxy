use std::ffi::c_void;
use std::io;
use std::ptr;

use anyhow::{Context, bail};
use single_instance::SingleInstance;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PWSTR;

pub mod sysproxy;

pub struct SingleInstanceGuard {
    _instance: SingleInstance,
}

pub enum InstanceStatus {
    Primary(SingleInstanceGuard),
    AlreadyRunning,
}

pub fn acquire_single_instance() -> anyhow::Result<InstanceStatus> {
    let sid = current_user_sid()?;
    let instance = SingleInstance::new(&format!("gpui-proxy-{sid}"))
        .context("failed to create single-instance mutex")?;
    if instance.is_single() {
        Ok(InstanceStatus::Primary(SingleInstanceGuard {
            _instance: instance,
        }))
    } else {
        Ok(InstanceStatus::AlreadyRunning)
    }
}

struct TokenHandle(HANDLE);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn current_user_sid() -> anyhow::Result<String> {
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
        if needed == 0 {
            return Err(io::Error::last_os_error())
                .context("GetTokenInformation size query failed");
        }

        let word_size = size_of::<usize>();
        let mut buffer = vec![0usize; (needed as usize).div_ceil(word_size)];
        if GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            (buffer.len() * word_size) as u32,
            &mut needed,
        ) == 0
        {
            return Err(io::Error::last_os_error()).context("GetTokenInformation failed");
        }

        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if sid.is_null() {
            bail!("token user SID is null");
        }

        let mut sid_string: PWSTR = ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut sid_string) == 0 {
            return Err(io::Error::last_os_error()).context("ConvertSidToStringSidW failed");
        }
        if sid_string.is_null() {
            bail!("ConvertSidToStringSidW returned a null string");
        }

        let converted = wide_to_string(sid_string);
        let _ = LocalFree(sid_string.cast::<c_void>());
        converted
    }
}

unsafe fn wide_to_string(ptr: PWSTR) -> anyhow::Result<String> {
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16(slice).context("SID string is not valid UTF-16")
}
