use std::ffi::c_void;
use std::io;
use std::ptr;

use anyhow::{Context, bail};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PWSTR;

pub mod autolaunch;
pub mod command_line;
pub mod deeplink;
pub mod privilege;
pub mod shell;
pub mod single_instance;
pub mod sysproxy;
mod win_reg;
#[cfg(windows)]
pub mod windows;

pub use single_instance::{InstanceStatus, SingleInstanceGuard, acquire_single_instance};

/// Platform-native mihomo core binary file name.
pub const CORE_BINARY_NAME: &str = if cfg!(windows) {
    "mihomo.exe"
} else {
    "mihomo"
};

/// Platform-native desktop application binary file name.
pub const APP_BINARY_NAME: &str = if cfg!(windows) {
    "gpui-proxy.exe"
} else {
    "gpui-proxy"
};

#[cfg(windows)]
pub fn default_proxy_backend() -> Box<dyn sysproxy::ProxyBackend + Send> {
    Box::new(sysproxy::WindowsSystemProxy::new())
}

#[cfg(windows)]
pub fn default_auto_launch_backend() -> Box<dyn autolaunch::AutoLaunchBackend + Send> {
    Box::new(autolaunch::WindowsAutoLaunchBackend)
}

#[cfg(windows)]
pub fn default_deep_link_backend() -> Box<dyn deeplink::DeepLinkBackend + Send> {
    Box::new(deeplink::WindowsDeepLinkBackend)
}

#[cfg(windows)]
pub fn default_service_manager() -> std::sync::Arc<dyn privilege::service::PrivilegedServiceManager>
{
    std::sync::Arc::new(privilege::service::WindowsScmBackend)
}

/// Default per-user application data directory (`%APPDATA%\gpui-proxy` on Windows), used when the
/// caller has not set an explicit home override such as `GPUI_PROXY_HOME`.
pub fn default_app_data_dir() -> std::path::PathBuf {
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|s| !s.is_empty()) {
        return std::path::PathBuf::from(appdata).join("gpui-proxy");
    }
    std::path::PathBuf::from("data")
}

pub fn current_user_sid() -> anyhow::Result<String> {
    // SAFETY: Win32 token APIs are called with valid pointers; token handle and SID string are wrapped
    // in RAII guards immediately after successful acquisition and freed exactly once.
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error()).context("OpenProcessToken failed");
        }
        if token.is_null() {
            bail!("OpenProcessToken succeeded with a null token handle");
        }
        // SAFETY: OpenProcessToken/ConvertSidToStringSidW succeeded; returned handle/allocation is fresh and exclusively owned by this guard.
        let token = crate::windows::HandleGuard::from_raw_handle(token);

        let mut needed = 0u32;
        let _ = GetTokenInformation(token.as_raw(), TokenUser, ptr::null_mut(), 0, &mut needed);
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
            token.as_raw(),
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

        // SAFETY: OpenProcessToken/ConvertSidToStringSidW succeeded; returned handle/allocation is fresh and exclusively owned by this guard.
        let sid_text_guard =
            crate::windows::LocalFreeGuard::from_raw_handle(sid_string.cast::<c_void>());
        wide_to_string(sid_text_guard.as_ptr::<u16>(), 256)
    }
}

unsafe fn wide_to_string(ptr: PWSTR, max_units: usize) -> anyhow::Result<String> {
    if ptr.is_null() {
        bail!("wide string pointer is null");
    }
    let mut len = 0usize;
    while len < max_units {
        // SAFETY: caller guarantees ptr points to a readable NUL-terminated buffer of up to max_units
        // units; loop stops before reading past max_units or an observed NUL terminator.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    if len == max_units {
        bail!("wide string is not NUL-terminated within {max_units} units");
    }
    // SAFETY: validated len < max_units units are readable and non-NUL-terminated only at index len.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16(slice).context("SID string is not valid UTF-16")
}
