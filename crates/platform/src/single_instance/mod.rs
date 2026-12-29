mod pipe_io;
#[cfg(test)]
mod tests;
mod validate;
mod windows;

use crate::deeplink::{
    DeepLinkError, parse_clash_deep_link, redacted_url_summary, validate_subscription_url,
};
use crate::windows::HandleGuard;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::fmt;
use std::ptr;
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
    GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetTokenInformation,
    IsValidAcl, IsValidSid, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeInfo,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};

pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_PIPE_INSTANCES: u32 = 4;
pub const PIPE_PREFIX: &str = r"\\.\pipe\";
pub const PIPE_BASENAME_PREFIX: &str = "gpui-proxy-ui-";
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct SingleInstanceGuard {
    _instance: ::single_instance::SingleInstance,
}

pub enum InstanceStatus {
    Primary(SingleInstanceGuard),
    AlreadyRunning,
}

pub fn acquire_single_instance() -> anyhow::Result<InstanceStatus> {
    acquire_single_instance_named(None)
}

pub fn validate_instance_namespace(namespace: &str) -> Result<(), String> {
    if namespace.is_empty()
        || namespace.len() > 32
        || !namespace
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || !namespace.as_bytes()[0].is_ascii_alphanumeric()
    {
        return Err(
            "instance namespace must be 1-32 ASCII letters/digits/-/_ and start alphanumeric"
                .into(),
        );
    }
    Ok(())
}

pub fn acquire_single_instance_named(namespace: Option<&str>) -> anyhow::Result<InstanceStatus> {
    if let Some(ns) = namespace {
        validate_instance_namespace(ns).map_err(anyhow::Error::msg)?;
    }
    let sid = crate::current_user_sid()?;
    let mutex_name = match namespace {
        Some(ns) => format!("gpui-proxy-{ns}-{sid}"),
        None => format!("gpui-proxy-{sid}"),
    };
    let instance = ::single_instance::SingleInstance::new(&mutex_name)
        .context("failed to create single-instance mutex")?;
    if instance.is_single() {
        Ok(InstanceStatus::Primary(SingleInstanceGuard {
            _instance: instance,
        }))
    } else {
        Ok(InstanceStatus::AlreadyRunning)
    }
}

pub fn instance_pipe_name_for_namespace(namespace: Option<&str>) -> anyhow::Result<String> {
    match namespace {
        None => current_user_pipe_name(),
        Some(ns) => {
            validate_instance_namespace(ns).map_err(anyhow::Error::msg)?;
            let sid = crate::current_user_sid()?;
            let name = format!("{PIPE_PREFIX}{PIPE_BASENAME_PREFIX}{ns}-{sid}");
            validate_pipe_name(&name).map_err(anyhow::Error::from)?;
            Ok(name)
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum InstanceCommand {
    ImportUrl { url: String },
    ShowWindow,
    Exit,
}

impl fmt::Debug for InstanceCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImportUrl { url } => f
                .debug_struct("ImportUrl")
                .field("url_summary", &redacted_url_summary(url))
                .field("url_len", &url.len())
                .finish(),
            Self::ShowWindow => f.write_str("ShowWindow"),
            Self::Exit => f.write_str("Exit"),
        }
    }
}

impl InstanceCommand {
    pub fn import_url(url: &str) -> Result<Self, DeepLinkError> {
        validate_subscription_url(url)?;
        Ok(Self::ImportUrl {
            url: url.to_string(),
        })
    }

    pub fn from_clash_deep_link(raw: &str) -> Result<Self, DeepLinkError> {
        let url = parse_clash_deep_link(raw)?;
        Self::import_url(&url)
    }

    pub fn validate(&self) -> Result<(), DeepLinkError> {
        match self {
            Self::ImportUrl { url } => validate_subscription_url(url),
            Self::ShowWindow | Self::Exit => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    InvalidPipeName(&'static str),
    InvalidSid(&'static str),
    FrameEmpty,
    FrameTooLarge { size: u32, limit: usize },
    MalformedFrame(&'static str),
    InvalidCommand(DeepLinkError),
    AccessDenied,
    Timeout(&'static str),
    Stopped,
    ClientDisconnected,
    ServerUnavailable,
    Security(&'static str),
    Os { operation: &'static str, code: u32 },
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPipeName(reason) => write!(f, "invalid pipe name: {reason}"),
            Self::InvalidSid(reason) => write!(f, "invalid SID string: {reason}"),
            Self::FrameEmpty => write!(f, "IPC frame is empty"),
            Self::FrameTooLarge { size, limit } => {
                write!(f, "IPC frame of {size} bytes exceeds {limit} byte limit")
            }
            Self::MalformedFrame(reason) => write!(f, "malformed IPC frame: {reason}"),
            Self::InvalidCommand(err) => write!(f, "rejected IPC command: {err}"),
            Self::AccessDenied => write!(f, "client failed SID or access-control verification"),
            Self::Timeout(op) => write!(f, "timed out during {op}"),
            Self::Stopped => write!(f, "server operation cancelled"),
            Self::ClientDisconnected => write!(f, "client disconnected before completing frame"),
            Self::ServerUnavailable => write!(f, "primary instance pipe is not available"),
            Self::Security(reason) => write!(f, "pipe security descriptor error: {reason}"),
            Self::Os { operation, code } => {
                write!(f, "{operation} failed with Windows error {code}")
            }
        }
    }
}

impl std::error::Error for IpcError {}

impl From<DeepLinkError> for IpcError {
    fn from(value: DeepLinkError) -> Self {
        Self::InvalidCommand(value)
    }
}

pub use pipe_io::{ClientVerifier, SameUserClientVerifier};
pub use validate::{
    current_user_pipe_name, decode_frame_payload, encode_frame, is_valid_sid_string,
    pipe_name_for_sid, pipe_security_sddl, validate_pipe_name,
};
pub use windows::{
    ClientOptions, CommandServerHandle, InstanceServer, PipeSecurityReport, ServerOptions,
    forward_deep_link_to_primary, send_command, spawn_command_listener,
};
