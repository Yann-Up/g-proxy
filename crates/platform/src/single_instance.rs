//! Per-user single-instance mutex and bounded named-pipe command forwarding.
//! The pipe grants only the current user's SID, rejects remote clients, enforces 64 KiB
//! frames and per-operation timeouts, and never downloads or applies profiles itself.

use std::ffi::c_void;
use std::fmt;
use std::ptr;
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::{Deserialize, Serialize};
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

use crate::deeplink::{
    DeepLinkError, parse_clash_deep_link, redacted_url_summary, validate_subscription_url,
};

pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_PIPE_INSTANCES: u32 = 4;
pub const PIPE_PREFIX: &str = r"\\.\pipe\";
pub const PIPE_BASENAME_PREFIX: &str = "gpui-proxy-ui-";
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

pub struct SingleInstanceGuard {
    _instance: ::single_instance::SingleInstance,
}

pub enum InstanceStatus {
    Primary(SingleInstanceGuard),
    AlreadyRunning,
}

pub fn acquire_single_instance() -> anyhow::Result<InstanceStatus> {
    let sid = crate::current_user_sid()?;
    let instance = ::single_instance::SingleInstance::new(&format!("gpui-proxy-{sid}"))
        .context("failed to create single-instance mutex")?;
    if instance.is_single() {
        Ok(InstanceStatus::Primary(SingleInstanceGuard {
            _instance: instance,
        }))
    } else {
        Ok(InstanceStatus::AlreadyRunning)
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

pub fn is_valid_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-") else {
        return false;
    };
    rest.split('-')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && sid.len() <= 128
}

pub fn pipe_name_for_sid(sid: &str) -> Result<String, IpcError> {
    if !is_valid_sid_string(sid) {
        return Err(IpcError::InvalidSid("expected numeric S-1-... format"));
    }
    Ok(format!("{PIPE_PREFIX}{PIPE_BASENAME_PREFIX}{sid}"))
}

pub fn current_user_pipe_name() -> anyhow::Result<String> {
    pipe_name_for_sid(&crate::current_user_sid()?).map_err(anyhow::Error::from)
}

pub fn validate_pipe_name(name: &str) -> Result<(), IpcError> {
    let Some(suffix) = name.strip_prefix(PIPE_PREFIX) else {
        return Err(IpcError::InvalidPipeName(
            "pipe name must start with \\\\.\\pipe\\ (local machine only)",
        ));
    };
    if suffix.is_empty() || name.len() > 200 {
        return Err(IpcError::InvalidPipeName("pipe suffix empty or too long"));
    }
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(IpcError::InvalidPipeName(
            "pipe suffix may only contain ASCII letters, digits, '-', '_' and '.'",
        ));
    }
    Ok(())
}

pub fn pipe_security_sddl(sid: &str) -> Result<String, IpcError> {
    if !is_valid_sid_string(sid) {
        return Err(IpcError::InvalidSid("expected numeric S-1-... format"));
    }
    Ok(format!("D:P(A;;GA;;;{sid})"))
}

fn decode_length_prefix(prefix: &[u8]) -> Result<usize, IpcError> {
    if prefix.len() != 4 {
        return Err(IpcError::MalformedFrame("length prefix must be 4 bytes"));
    }
    let raw = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
    if raw == 0 {
        return Err(IpcError::FrameEmpty);
    }
    if raw as u64 > MAX_FRAME_BYTES as u64 {
        return Err(IpcError::FrameTooLarge {
            size: raw,
            limit: MAX_FRAME_BYTES,
        });
    }
    Ok(raw as usize)
}

pub fn encode_frame(command: &InstanceCommand) -> Result<Vec<u8>, IpcError> {
    command.validate()?;
    let payload = serde_json::to_vec(command)
        .map_err(|_| IpcError::MalformedFrame("failed to serialize command"))?;
    if payload.is_empty() {
        return Err(IpcError::FrameEmpty);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            size: u32::try_from(payload.len()).unwrap_or(u32::MAX),
            limit: MAX_FRAME_BYTES,
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_frame_payload(payload: &[u8]) -> Result<InstanceCommand, IpcError> {
    if payload.is_empty() {
        return Err(IpcError::FrameEmpty);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            size: u32::try_from(payload.len()).unwrap_or(u32::MAX),
            limit: MAX_FRAME_BYTES,
        });
    }
    let command: InstanceCommand = serde_json::from_slice(payload)
        .map_err(|_| IpcError::MalformedFrame("JSON schema mismatch"))?;
    command.validate()?;
    Ok(command)
}

use crate::windows::HandleGuard;

struct LocalSd(PSECURITY_DESCRIPTOR);

impl Drop for LocalSd {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 is non-null and is a security descriptor allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
            // (a LocalAlloc-family allocation); this LocalSd guard owns it exclusively and releases it once with LocalFree.
            unsafe {
                let _ = LocalFree(self.0.cast::<c_void>());
            }
        }
    }
}

fn last_error() -> u32 {
    // SAFETY: GetLastError has no preconditions and only reads thread-local last-error state.
    unsafe { GetLastError() }
}

fn build_security_descriptor(sddl: &str) -> Result<LocalSd, IpcError> {
    let sddl_w =
        crate::windows::wide_null(sddl).map_err(|_| IpcError::Security("SDDL contains NUL"))?;
    // SAFETY: sddl_w is NUL-terminated and alive for ConvertStringSecurityDescriptorToSecurityDescriptorW; &mut sd is a valid
    // stack out-pointer receiving a fresh LocalAlloc-family security descriptor (PSECURITY_DESCRIPTOR, not a kernel HANDLE);
    // on success ownership transfers into LocalSd whose Drop calls LocalFree once; null out-size argument is documented optional.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION,
            &mut sd,
            ptr::null_mut(),
        ) == 0
            || sd.is_null()
        {
            return Err(IpcError::Os {
                operation: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                code: last_error(),
            });
        }
        Ok(LocalSd(sd))
    }
}

fn create_manual_reset_event() -> Result<HandleGuard, IpcError> {
    // SAFETY: CreateEventW with null security attributes and null name creates a fresh unnamed manual-reset kernel event; returned
    // non-null handle is wrapped in HandleGuard inside this block (closed once with CloseHandle), and null/INVALID failure is rejected.
    unsafe {
        let handle = CreateEventW(ptr::null(), 1, 0, ptr::null());
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(IpcError::Os {
                operation: "CreateEventW",
                code: last_error(),
            });
        }
        Ok(HandleGuard::from_raw_handle(handle))
    }
}

fn deadline_ms(deadline: Instant) -> u32 {
    let now = Instant::now();
    if now >= deadline {
        return 0;
    }
    let ms = deadline
        .saturating_duration_since(now)
        .as_millis()
        .min((u32::MAX - 1) as u128) as u32;
    ms.max(1)
}

fn reap_cancelled_overlapped(handle: HANDLE, ovl: &mut OVERLAPPED) {
    // SAFETY: handle is a valid overlapped pipe handle kept open by caller; ovl points to the caller live OVERLAPPED for this I/O;
    // CancelIoEx cancels and GetOverlappedResult(handle, ovl, &mut transferred, 1) drains with a valid stack u32 and waits for completion.
    unsafe {
        let _ = CancelIoEx(handle, ovl);
        let mut transferred = 0u32;
        let _ = GetOverlappedResult(handle, ovl, &mut transferred, 1);
    }
}

fn wait_for_overlapped(
    handle: HANDLE,
    ovl: &mut OVERLAPPED,
    event: HANDLE,
    deadline: Instant,
    stop_event: Option<HANDLE>,
    op: &'static str,
) -> Result<u32, IpcError> {
    let handles = [event, stop_event.unwrap_or(event)];
    let count = if stop_event.is_some() { 2 } else { 1 };
    let timeout_ms = deadline_ms(deadline);
    // SAFETY: handles is a stack array of `count` (1 or 2) valid event kernel handles alive for WaitForMultipleObjects; ovl and
    // &mut transferred are valid live pointers for GetOverlappedResult on `handle` (an open overlapped pipe handle owned by caller).
    unsafe {
        let rc = WaitForMultipleObjects(count, handles.as_ptr(), 0, timeout_ms);
        match rc {
            WAIT_OBJECT_0 => {
                let mut transferred = 0u32;
                if GetOverlappedResult(handle, ovl, &mut transferred, 0) == 0 {
                    let code = last_error();
                    if code == ERROR_BROKEN_PIPE
                        || code == ERROR_NO_DATA
                        || code == ERROR_PIPE_NOT_CONNECTED
                    {
                        return Err(IpcError::ClientDisconnected);
                    }
                    if code == ERROR_OPERATION_ABORTED {
                        return Err(IpcError::Stopped);
                    }
                    return Err(IpcError::Os {
                        operation: op,
                        code,
                    });
                }
                Ok(transferred)
            }
            rc if rc == WAIT_OBJECT_0 + 1 => {
                reap_cancelled_overlapped(handle, ovl);
                Err(IpcError::Stopped)
            }
            WAIT_TIMEOUT => {
                reap_cancelled_overlapped(handle, ovl);
                Err(IpcError::Timeout(op))
            }
            _ => {
                let code = if rc == WAIT_FAILED { last_error() } else { 0 };
                reap_cancelled_overlapped(handle, ovl);
                Err(IpcError::Os {
                    operation: "WaitForMultipleObjects",
                    code,
                })
            }
        }
    }
}

fn overlapped_read_exact(
    handle: HANDLE,
    mut buf: &mut [u8],
    deadline: Instant,
    stop_event: Option<HANDLE>,
) -> Result<(), IpcError> {
    while !buf.is_empty() {
        let event = create_manual_reset_event()?;
        let mut ovl = OVERLAPPED {
            hEvent: event.as_raw(),
            ..Default::default()
        };
        // SAFETY: handle is a valid open overlapped pipe handle borrowed from caller; buf.as_mut_ptr() has capacity >= requested read
        // length and `buf` outlives I/O completion via reap/wait; &mut ovl is a live stack OVERLAPPED with hEvent from live event guard
        // and lpNumberOfBytesRead is null as required for overlapped ReadFile.
        let ok = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(u32::MAX),
                ptr::null_mut(),
                &mut ovl,
            )
        };
        let read = if ok != 0 {
            let mut transferred = 0u32;
            // SAFETY: handle is a valid open overlapped pipe handle, &ovl is the live OVERLAPPED of the preceding overlapped I/O on this frame,
            // and &mut transferred points to a valid stack u32; all outlive GetOverlappedResult.
            let got = unsafe { GetOverlappedResult(handle, &ovl, &mut transferred, 0) };
            if got == 0 {
                let code = last_error();
                if code == ERROR_BROKEN_PIPE
                    || code == ERROR_NO_DATA
                    || code == ERROR_PIPE_NOT_CONNECTED
                {
                    return Err(IpcError::ClientDisconnected);
                }
                return Err(IpcError::Os {
                    operation: "ReadFile",
                    code,
                });
            }
            transferred as usize
        } else {
            let code = last_error();
            if code == ERROR_IO_PENDING {
                wait_for_overlapped(
                    handle,
                    &mut ovl,
                    event.as_raw(),
                    deadline,
                    stop_event,
                    "ReadFile",
                )? as usize
            } else if code == ERROR_BROKEN_PIPE
                || code == ERROR_NO_DATA
                || code == ERROR_PIPE_NOT_CONNECTED
            {
                return Err(IpcError::ClientDisconnected);
            } else if code == ERROR_OPERATION_ABORTED {
                return Err(IpcError::Stopped);
            } else {
                return Err(IpcError::Os {
                    operation: "ReadFile",
                    code,
                });
            }
        };
        if read == 0 || read > buf.len() {
            return Err(IpcError::ClientDisconnected);
        }
        buf = &mut buf[read..];
    }
    Ok(())
}

fn overlapped_write_all(handle: HANDLE, mut buf: &[u8], timeout: Duration) -> Result<(), IpcError> {
    let deadline = Instant::now() + timeout;
    while !buf.is_empty() {
        let event = create_manual_reset_event()?;
        let mut ovl = OVERLAPPED {
            hEvent: event.as_raw(),
            ..Default::default()
        };
        // SAFETY: handle is a valid open overlapped pipe handle borrowed from caller; buf.as_ptr() is readable for requested length and
        // `buf` outlives completion via reap/wait; &mut ovl is a live stack OVERLAPPED with valid hEvent and null byte-written pointer.
        let ok = unsafe {
            WriteFile(
                handle,
                buf.as_ptr(),
                u32::try_from(buf.len()).unwrap_or(u32::MAX),
                ptr::null_mut(),
                &mut ovl,
            )
        };
        let written = if ok != 0 {
            let mut transferred = 0u32;
            // SAFETY: handle is a valid overlapped file/pipe handle; ovl and transferred point to live stack variables.
            let got = unsafe { GetOverlappedResult(handle, &ovl, &mut transferred, 0) };
            if got == 0 {
                let code = last_error();
                if code == ERROR_BROKEN_PIPE
                    || code == ERROR_NO_DATA
                    || code == ERROR_PIPE_NOT_CONNECTED
                {
                    return Err(IpcError::ClientDisconnected);
                }
                return Err(IpcError::Os {
                    operation: "WriteFile",
                    code,
                });
            }
            transferred as usize
        } else {
            let code = last_error();
            if code == ERROR_IO_PENDING {
                wait_for_overlapped(
                    handle,
                    &mut ovl,
                    event.as_raw(),
                    deadline,
                    None,
                    "WriteFile",
                )? as usize
            } else if code == ERROR_BROKEN_PIPE
                || code == ERROR_NO_DATA
                || code == ERROR_PIPE_NOT_CONNECTED
            {
                return Err(IpcError::ClientDisconnected);
            } else {
                return Err(IpcError::Os {
                    operation: "WriteFile",
                    code,
                });
            }
        };
        if written == 0 {
            return Err(IpcError::ClientDisconnected);
        }
        buf = &buf[written..];
    }
    Ok(())
}

fn connect_pipe_overlapped(
    handle: HANDLE,
    deadline: Instant,
    stop_event: Option<HANDLE>,
) -> Result<(), IpcError> {
    let event = create_manual_reset_event()?;
    let mut ovl = OVERLAPPED {
        hEvent: event.as_raw(),
        ..Default::default()
    };
    // SAFETY: handle is a valid named-pipe server handle borrowed from caller; &mut ovl is a live stack OVERLAPPED with hEvent from
    // live `event` HandleGuard (both outlive wait_for_overlapped inside this block); ConnectNamedPipe borrows both and GetLastError
    // reads thread-local last-error on failure.
    unsafe {
        let ok = ConnectNamedPipe(handle, &mut ovl);
        if ok != 0 {
            return Ok(());
        }
        let code = GetLastError();
        if code == ERROR_PIPE_CONNECTED {
            return Ok(());
        }
        if code == ERROR_NO_DATA {
            return Ok(());
        }
        if code != ERROR_IO_PENDING {
            return Err(IpcError::Os {
                operation: "ConnectNamedPipe",
                code,
            });
        }
        wait_for_overlapped(
            handle,
            &mut ovl,
            event.as_raw(),
            deadline,
            stop_event,
            "ConnectNamedPipe",
        )?;
        Ok(())
    }
}

fn token_user_sid_bytes(token: HANDLE) -> Result<Vec<u8>, IpcError> {
    const MAX_TOKEN_INFO_BYTES: usize = 1024 * 1024;
    // SAFETY: token handle is valid and buffer pointer/capacity describe a live allocated buffer.
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        let min_needed = size_of::<TOKEN_USER>();
        if (needed as usize) < min_needed || (needed as usize) > MAX_TOKEN_INFO_BYTES {
            return Err(IpcError::Security("token user info size out of bounds"));
        }
        let word_size = size_of::<usize>();
        let capacity_bytes = (needed as usize).div_ceil(word_size) * word_size;
        let mut buffer = vec![0usize; capacity_bytes / word_size];
        let mut returned = 0u32;
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            capacity_bytes as u32,
            &mut returned,
        ) == 0
        {
            return Err(IpcError::Os {
                operation: "GetTokenInformation",
                code: last_error(),
            });
        }
        if (returned as usize) < min_needed || (returned as usize) > capacity_bytes {
            return Err(IpcError::Security(
                "token user info returned length invalid",
            ));
        }
        let sid: PSID = ptr::read(
            (buffer.as_ptr() as *const u8)
                .add(std::mem::offset_of!(TOKEN_USER, User.Sid))
                .cast::<PSID>(),
        );
        if sid.is_null() || IsValidSid(sid) == 0 {
            return Err(IpcError::Security("token SID is invalid"));
        }
        let len = crate::privilege::acl::validated_sid_length(sid)
            .map_err(|_| IpcError::Security("token SID length invalid"))?;
        let buf_start = buffer.as_ptr() as usize;
        let buf_end = buf_start + (returned as usize).min(capacity_bytes);
        let sid_start = sid as usize;
        if sid_start < buf_start || sid_start > buf_end || len > buf_end - sid_start {
            return Err(IpcError::Security("token SID extends outside token buffer"));
        }
        Ok(std::slice::from_raw_parts(sid.cast::<u8>(), len).to_vec())
    }
}

fn handle_token_user_sid_bytes(handle: HANDLE) -> Result<Vec<u8>, IpcError> {
    // SAFETY: `handle` is a valid process handle borrowed from caller and kept open for OpenProcessToken; &mut token is a valid stack
    // out-pointer receiving a fresh owned token handle wrapped immediately in HandleGuard (closed once with CloseHandle).
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(handle, TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return Err(IpcError::Os {
                operation: "OpenProcessToken",
                code: last_error(),
            });
        }
        let token_guard = HandleGuard::from_raw_handle(token);
        token_user_sid_bytes(token_guard.as_raw())
    }
}

pub trait ClientVerifier: Send + Sync {
    /// # Safety
    /// `pipe` must be a valid handle to a connected named-pipe instance.
    unsafe fn verify_client(&self, pipe: HANDLE) -> Result<(), IpcError>;
}

pub struct SameUserClientVerifier {
    expected_sid_bytes: Vec<u8>,
}

impl SameUserClientVerifier {
    pub fn new() -> Result<Self, IpcError> {
        // SAFETY: GetCurrentProcess returns a process pseudo-handle constant with no ownership or memory preconditions.
        let expected_sid_bytes = handle_token_user_sid_bytes(unsafe { GetCurrentProcess() })?;
        Ok(Self { expected_sid_bytes })
    }
}

impl ClientVerifier for SameUserClientVerifier {
    unsafe fn verify_client(&self, pipe: HANDLE) -> Result<(), IpcError> {
        // SAFETY: `pipe` is a valid connected pipe handle per this function's # Safety contract, borrowed from
        // caller and kept open for GetNamedPipeClientProcessId, which writes only to live stack `client_pid`
        // (&mut u32). OpenProcess uses that plain u32 PID and PROCESS_QUERY_LIMITED_INFORMATION and returns a
        // fresh owned kernel process handle (not a pseudo-handle); `process_guard` (HandleGuard) takes exclusive
        // ownership of `process`, keeps it open for the borrowed helper call handle_token_user_sid_bytes, and
        // closes it once via CloseHandle on scope exit. The helper only borrows the process handle and manages
        // its own token handle ownership and lifetime internally.
        unsafe {
            let mut client_pid = 0u32;
            if GetNamedPipeClientProcessId(pipe, &mut client_pid) == 0 || client_pid == 0 {
                return Err(IpcError::AccessDenied);
            }
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid);
            if process.is_null() || process == INVALID_HANDLE_VALUE {
                return Err(IpcError::AccessDenied);
            }
            let process_guard = HandleGuard::from_raw_handle(process);
            let client_sid = match handle_token_user_sid_bytes(process_guard.as_raw()) {
                Ok(sid) => sid,
                Err(_) => return Err(IpcError::AccessDenied),
            };
            if client_sid != self.expected_sid_bytes {
                return Err(IpcError::AccessDenied);
            }
            Ok(())
        }
    }
}

struct PipeHandle(HandleGuard);

fn create_pipe_instance(
    name_wide: &[u16],
    max_instances: u32,
    sddl: &str,
    first_instance: bool,
) -> Result<PipeHandle, IpcError> {
    if !(2..=MAX_PIPE_INSTANCES).contains(&max_instances) {
        return Err(IpcError::InvalidPipeName(
            "max_instances must be between 2 and 4",
        ));
    }
    let sd = build_security_descriptor(sddl)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: name_wide is NUL-terminated and alive for CreateNamedPipeW; &sa is a live stack SECURITY_ATTRIBUTES pointing to the
    // security descriptor owned by live `sd` LocalSd guard (LocalFree on drop, not CloseHandle) with bInheritHandle=0; returned
    // non-null pipe handle is a kernel handle owned immediately by HandleGuard inside PipeHandle.
    unsafe {
        let handle = CreateNamedPipeW(
            name_wide.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            max_instances,
            4096,
            (MAX_FRAME_BYTES + 4) as u32,
            DEFAULT_IO_TIMEOUT.as_millis() as u32,
            &sa,
        );
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(IpcError::Os {
                operation: "CreateNamedPipeW",
                code: last_error(),
            });
        }
        let guard = HandleGuard::from_raw_handle(handle);
        Ok(PipeHandle(guard))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeSecurityReport {
    pub mode_flags: u32,
    pub ace_count: usize,
    pub only_allows_user: bool,
    pub rejects_remote_clients: bool,
}

#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub pipe_name: String,
    pub io_timeout: Duration,
    pub max_instances: u32,
}

impl ServerOptions {
    pub fn for_current_user() -> anyhow::Result<Self> {
        let pipe_name = current_user_pipe_name()?;
        Ok(Self {
            pipe_name,
            io_timeout: DEFAULT_IO_TIMEOUT,
            max_instances: MAX_PIPE_INSTANCES,
        })
    }

    pub fn named(pipe_name: &str) -> Result<Self, IpcError> {
        validate_pipe_name(pipe_name)?;
        Ok(Self {
            pipe_name: pipe_name.to_string(),
            io_timeout: DEFAULT_IO_TIMEOUT,
            max_instances: MAX_PIPE_INSTANCES,
        })
    }

    pub fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }
}

pub struct InstanceServer {
    pipe_name: String,
    name_wide: Vec<u16>,
    max_instances: u32,
    sddl: String,
    pipe: PipeHandle,
    verifier: Arc<dyn ClientVerifier>,
}

impl InstanceServer {
    pub fn bind(options: ServerOptions) -> Result<Self, IpcError> {
        let verifier = Arc::new(SameUserClientVerifier::new()?);
        Self::bind_with_verifier(options, verifier)
    }

    pub fn bind_with_verifier(
        options: ServerOptions,
        verifier: Arc<dyn ClientVerifier>,
    ) -> Result<Self, IpcError> {
        validate_pipe_name(&options.pipe_name)?;
        let sid = crate::current_user_sid()
            .map_err(|_| IpcError::Security("failed to read current user SID"))?;
        let sddl = pipe_security_sddl(&sid)?;
        let name_wide = crate::windows::wide_null(&options.pipe_name)
            .map_err(|_| IpcError::InvalidPipeName("pipe name contains NUL"))?;
        let pipe = create_pipe_instance(&name_wide, options.max_instances, &sddl, true)?;
        Ok(Self {
            pipe_name: options.pipe_name,
            name_wide,
            max_instances: options.max_instances,
            sddl,
            pipe,
            verifier,
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    fn current_pipe(&self) -> HANDLE {
        self.pipe.0.as_raw()
    }

    fn replace_pipe(&mut self) -> Result<(), IpcError> {
        let fresh = create_pipe_instance(&self.name_wide, self.max_instances, &self.sddl, false)?;
        self.pipe = fresh;
        Ok(())
    }

    pub fn accept_command(&mut self, timeout: Duration) -> Result<InstanceCommand, IpcError> {
        self.accept_command_inner(timeout, None)
    }

    fn accept_command_inner(
        &mut self,
        timeout: Duration,
        stop_event: Option<HANDLE>,
    ) -> Result<InstanceCommand, IpcError> {
        let deadline = Instant::now() + timeout;
        let handle = self.current_pipe();
        if let Err(err) = connect_pipe_overlapped(handle, deadline, stop_event) {
            let _ = self.replace_pipe();
            return Err(err);
        }

        let result = self.handle_connected(handle, deadline, stop_event);
        let next_pipe =
            create_pipe_instance(&self.name_wide, self.max_instances, &self.sddl, false);
        if let Ok(next) = next_pipe {
            self.pipe = next;
        }
        result
    }

    fn handle_connected(
        &self,
        handle: HANDLE,
        deadline: Instant,
        stop_event: Option<HANDLE>,
    ) -> Result<InstanceCommand, IpcError> {
        // SAFETY: handle is a valid connected pipe instance handle kept open by `self` for the call; ClientVerifier::verify_client
        // safety contract requires exactly a valid connected pipe handle and implementations borrow it without closing.
        unsafe { self.verifier.verify_client(handle)? };
        let mut prefix = [0u8; 4];
        overlapped_read_exact(handle, &mut prefix, deadline, stop_event)?;
        let len = decode_length_prefix(&prefix)?;
        let mut payload = vec![0u8; len];
        overlapped_read_exact(handle, &mut payload, deadline, stop_event)?;
        decode_frame_payload(&payload)
    }

    pub fn check_security(&self) -> Result<PipeSecurityReport, IpcError> {
        let handle = self.current_pipe();
        let mut mode_flags = 0u32;
        // SAFETY: handle is a valid open pipe handle owned by `self.pipe` HandleGuard and alive for the block; &mut mode_flags is a stack
        // u32 for GetNamedPipeInfo; GetSecurityInfo writes &mut dacl/&mut sd_out stack slots returning a fresh LocalAlloc descriptor
        // wrapped in `LocalSd` (LocalFree on drop, keeping dacl valid); GetAce/IsValidAcl/validated_sid_length read only bounds-checked ACE
        // slices inside live SD, GetCurrentProcess returns a borrowed pseudo-handle used only for token query (never closed).
        unsafe {
            if GetNamedPipeInfo(
                handle,
                &mut mode_flags,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
            {
                return Err(IpcError::Os {
                    operation: "GetNamedPipeInfo",
                    code: last_error(),
                });
            }

            let mut dacl: *mut ACL = ptr::null_mut();
            let mut sd_out: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let rc = GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd_out,
            );
            if rc != 0 || sd_out.is_null() {
                return Err(IpcError::Os {
                    operation: "GetSecurityInfo",
                    code: rc,
                });
            }
            let _sd_guard = LocalSd(sd_out);
            if dacl.is_null() || IsValidAcl(dacl) == 0 {
                return Err(IpcError::Security("pipe has a null or invalid DACL"));
            }
            let ace_count = (*dacl).AceCount as usize;
            let expected = handle_token_user_sid_bytes(GetCurrentProcess())?;
            let mut only_allows_user = ace_count == 1;
            for i in 0..ace_count {
                let mut ace_ptr: *mut c_void = ptr::null_mut();
                if GetAce(dacl, i as u32, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                    return Err(IpcError::Security("pipe DACL ACE unreadable"));
                }
                let header = ptr::read_unaligned(ace_ptr.cast::<ACE_HEADER>());
                let ace_size = usize::from(header.AceSize);
                let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                if header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace_size < sid_offset {
                    only_allows_user = false;
                    continue;
                }
                let sid_ptr = ace_ptr.cast::<u8>().add(sid_offset) as PSID;
                let Ok(len) = crate::privilege::acl::validated_sid_length(sid_ptr) else {
                    return Err(IpcError::Security("pipe DACL ACE has invalid SID"));
                };
                if sid_offset + len > ace_size {
                    return Err(IpcError::Security("pipe DACL ACE SID exceeds AceSize"));
                }
                let sid_bytes = std::slice::from_raw_parts(sid_ptr.cast::<u8>(), len);
                if sid_bytes != expected.as_slice() {
                    only_allows_user = false;
                }
            }

            Ok(PipeSecurityReport {
                mode_flags,
                ace_count,
                only_allows_user,
                rejects_remote_clients: mode_flags & PIPE_REJECT_REMOTE_CLIENTS != 0,
            })
        }
    }
}

fn open_client_pipe(
    name: &str,
    access: u32,
    connect_timeout: Duration,
) -> Result<HandleGuard, IpcError> {
    validate_pipe_name(name)?;
    let name_w = crate::windows::wide_null(name)
        .map_err(|_| IpcError::InvalidPipeName("pipe name contains NUL"))?;
    let deadline = Instant::now() + connect_timeout;
    loop {
        // SAFETY: name_w is NUL-terminated and alive for CreateFileW on every retry; null security attributes/template handle are valid;
        // a non-null/non-INVALID `raw` handle is a fresh pipe client handle exclusively transferred into HandleGuard (CloseHandle on drop),
        // while failure codes use thread-local GetLastError before retry/timeout.
        unsafe {
            let raw = CreateFileW(
                name_w.as_ptr(),
                access,
                0,
                ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            );
            if !raw.is_null() && raw != INVALID_HANDLE_VALUE {
                return Ok(HandleGuard::from_raw_handle(raw));
            }
            let code = GetLastError();
            match code {
                ERROR_ACCESS_DENIED => return Err(IpcError::AccessDenied),
                ERROR_PIPE_BUSY => {
                    let remaining = deadline_ms(deadline);
                    if remaining == 0 {
                        return Err(IpcError::ServerUnavailable);
                    }
                    let wait_ms = remaining.clamp(1, 200);
                    let _ = WaitNamedPipeW(name_w.as_ptr(), wait_ms);
                }
                ERROR_FILE_NOT_FOUND => {
                    let remaining = deadline_ms(deadline);
                    if remaining == 0 {
                        return Err(IpcError::ServerUnavailable);
                    }
                    let sleep_ms = remaining.clamp(1, 20) as u64;
                    thread::sleep(Duration::from_millis(sleep_ms));
                }
                other => {
                    return Err(IpcError::Os {
                        operation: "CreateFileW",
                        code: other,
                    });
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub pipe_name: String,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
}

impl ClientOptions {
    pub fn for_current_user() -> anyhow::Result<Self> {
        Ok(Self {
            pipe_name: current_user_pipe_name()?,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
        })
    }

    pub fn named(pipe_name: &str) -> Result<Self, IpcError> {
        validate_pipe_name(pipe_name)?;
        Ok(Self {
            pipe_name: pipe_name.to_string(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
        })
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, io_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.io_timeout = io_timeout;
        self
    }
}

fn wait_for_pipe_close(handle: HANDLE, timeout: Duration) -> Result<(), IpcError> {
    let deadline = Instant::now() + timeout;
    let event = create_manual_reset_event()?;
    let mut ovl = OVERLAPPED {
        hEvent: event.as_raw(),
        ..Default::default()
    };
    let mut byte = [0u8; 1];
    // SAFETY: handle is a valid open overlapped pipe handle borrowed from caller; `byte` is a live 1-byte stack buffer matching read
    // size, &mut ovl is a live stack OVERLAPPED with hEvent from live `event` guard and null byte-read pointer per overlapped contract.
    unsafe {
        let ok = ReadFile(handle, byte.as_mut_ptr(), 1, ptr::null_mut(), &mut ovl);
        if ok != 0 {
            return Err(IpcError::MalformedFrame(
                "unexpected response byte from server",
            ));
        }
        let code = GetLastError();
        if code == ERROR_BROKEN_PIPE || code == ERROR_PIPE_NOT_CONNECTED || code == ERROR_NO_DATA {
            return Ok(());
        }
        if code != ERROR_IO_PENDING {
            return Err(IpcError::Os {
                operation: "ReadFile(pipe close)",
                code,
            });
        }
        match wait_for_overlapped(
            handle,
            &mut ovl,
            event.as_raw(),
            deadline,
            None,
            "client ack",
        ) {
            Ok(_) => Err(IpcError::MalformedFrame("unexpected response from server")),
            Err(IpcError::ClientDisconnected) => Ok(()),
            Err(other) => Err(other),
        }
    }
}

/// Sends one validated frame to the primary instance and waits until the primary closes
/// the connection (which happens after the frame has been read and validated).
pub fn send_command(command: &InstanceCommand, options: &ClientOptions) -> Result<(), IpcError> {
    let frame = encode_frame(command)?;
    let pipe = open_client_pipe(
        &options.pipe_name,
        GENERIC_WRITE | GENERIC_READ,
        options.connect_timeout,
    )?;
    overlapped_write_all(pipe.as_raw(), &frame, options.io_timeout)?;
    wait_for_pipe_close(pipe.as_raw(), options.io_timeout)
}

pub fn forward_deep_link_to_primary(
    raw_deep_link: &str,
    options: &ClientOptions,
) -> Result<(), IpcError> {
    let command = InstanceCommand::from_clash_deep_link(raw_deep_link)?;
    send_command(&command, options)
}

pub struct CommandServerHandle {
    stop_event: HandleGuard,
    join: Option<JoinHandle<()>>,
}

impl CommandServerHandle {
    pub fn stop(mut self) {
        self.shutdown_and_join();
    }

    fn shutdown_and_join(&mut self) {
        // SAFETY: event handle is a valid open manual-reset event owned by the caller.
        unsafe {
            let _ = SetEvent(self.stop_event.as_raw());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for CommandServerHandle {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

pub fn spawn_command_listener(
    options: ServerOptions,
    command_tx: mpsc::SyncSender<InstanceCommand>,
) -> Result<CommandServerHandle, IpcError> {
    let accept_timeout = options.io_timeout.max(Duration::from_millis(500));
    let mut server = InstanceServer::bind(options)?;
    let stop_event = create_manual_reset_event()?;
    let stop_raw = stop_event.as_raw() as usize;
    let join = thread::Builder::new()
        .name("gpui-proxy-ui-pipe".to_string())
        .spawn(move || {
            let stop_handle = stop_raw as HANDLE;
            loop {
                // SAFETY: handle is a valid kernel object handle; wait only borrows it without taking ownership.
                let signaled = unsafe { WaitForSingleObject(stop_handle, 0) };
                if signaled == WAIT_OBJECT_0 {
                    break;
                }
                let result = server.accept_command_inner(accept_timeout, Some(stop_handle));
                match result {
                    Ok(command) => match command_tx.try_send(command) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(_)) => {}
                        Err(mpsc::TrySendError::Disconnected(_)) => break,
                    },
                    Err(IpcError::Stopped) => break,
                    Err(IpcError::Timeout(_)) => continue,
                    Err(_) => continue,
                }
            }
        })
        .map_err(|_| IpcError::Os {
            operation: "thread spawn",
            code: 0,
        })?;

    Ok(CommandServerHandle {
        stop_event,
        join: Some(join),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use super::*;

    static PIPE_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn test_pipe_name(tag: &str) -> String {
        let n = PIPE_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!(
            r"{PIPE_PREFIX}{PIPE_BASENAME_PREFIX}test-{tag}-{}-{n}",
            std::process::id()
        )
    }

    struct ToggleVerifier {
        allow: AtomicBool,
    }

    impl ClientVerifier for ToggleVerifier {
        unsafe fn verify_client(&self, _pipe: HANDLE) -> Result<(), IpcError> {
            if self.allow.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(IpcError::AccessDenied)
            }
        }
    }

    #[test]
    fn frame_codec_boundaries_and_strict_json_schema() {
        let cmd = InstanceCommand::import_url("https://sub.example.invalid/feed?token=dummy-token")
            .unwrap();
        let encoded = encode_frame(&cmd).unwrap();
        let len = u32::from_le_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]) as usize;
        assert_eq!(len, encoded.len() - 4);
        assert_eq!(decode_frame_payload(&encoded[4..]).unwrap(), cmd);

        let exit_json = serde_json::to_vec(&InstanceCommand::Exit).unwrap();
        assert_eq!(exit_json, br#"{"type":"exit"}"#.to_vec());
        assert_eq!(
            decode_frame_payload(&exit_json).unwrap(),
            InstanceCommand::Exit
        );
        assert_eq!(InstanceCommand::Exit.validate(), Ok(()));
        assert_eq!(format!("{:?}", InstanceCommand::Exit), "Exit");
        let exit_frame = encode_frame(&InstanceCommand::Exit).unwrap();
        assert_eq!(
            decode_frame_payload(&exit_frame[4..]).unwrap(),
            InstanceCommand::Exit
        );
        assert!(decode_frame_payload(br#"{"type":"exit2"}"#).is_err());

        let base = serde_json::to_vec(&InstanceCommand::ShowWindow).unwrap();
        let mut exact_max = base.clone();
        exact_max.resize(MAX_FRAME_BYTES, b' ');
        assert_eq!(
            decode_frame_payload(&exact_max).unwrap(),
            InstanceCommand::ShowWindow
        );
        let mut over_max = exact_max.clone();
        over_max.push(b' ');
        assert!(matches!(
            decode_frame_payload(&over_max),
            Err(IpcError::FrameTooLarge {
                limit: MAX_FRAME_BYTES,
                ..
            })
        ));
        assert_eq!(decode_frame_payload(&[]), Err(IpcError::FrameEmpty));
        assert_eq!(
            decode_length_prefix(&u32::MAX.to_le_bytes()),
            Err(IpcError::FrameTooLarge {
                size: u32::MAX,
                limit: MAX_FRAME_BYTES
            })
        );
        assert_eq!(
            decode_length_prefix(&((MAX_FRAME_BYTES + 1) as u32).to_le_bytes()),
            Err(IpcError::FrameTooLarge {
                size: (MAX_FRAME_BYTES + 1) as u32,
                limit: MAX_FRAME_BYTES
            })
        );
        assert_eq!(
            decode_length_prefix(&0u32.to_le_bytes()),
            Err(IpcError::FrameEmpty)
        );

        for bad_json in [
            br#"{"type":"import_url","url":"https://example.invalid","extra":1}"#.to_vec(),
            br#"{"type":"unknown"}"#.to_vec(),
            br#"{"type":"import_url"}"#.to_vec(),
            br#"{"type":"import_url","url":42}"#.to_vec(),
            br#"{"type":"show_window"}{"type":"show_window"}"#.to_vec(),
            br#"["import_url"]"#.to_vec(),
            vec![0xff, 0xfe, 0xfd],
        ] {
            assert!(
                matches!(
                    decode_frame_payload(&bad_json),
                    Err(IpcError::MalformedFrame(_))
                ),
                "expected malformed for {:?}",
                String::from_utf8_lossy(&bad_json)
            );
        }
    }

    #[test]
    fn command_url_validation_blocks_bad_schemes_credentials_and_length() {
        for bad_url in [
            "file:///C:/boot.ini",
            "ftp://example.invalid/feed",
            "http://user:pw@example.invalid/feed",
            "https://example.invalid/bad space",
        ] {
            let raw = format!(
                r#"{{"type":"import_url","url":{}}}"#,
                serde_json::to_string(bad_url).unwrap()
            );
            assert!(
                matches!(
                    decode_frame_payload(raw.as_bytes()),
                    Err(IpcError::InvalidCommand(_))
                ),
                "expected invalid command for {bad_url}"
            );
        }

        let long_url = format!("https://example.invalid/{}", "x".repeat(5000));
        assert!(matches!(
            decode_frame_payload(
                format!(r#"{{"type":"import_url","url":"{long_url}"}}"#).as_bytes()
            ),
            Err(IpcError::InvalidCommand(DeepLinkError::UrlTooLong { .. }))
        ));

        let dbg = format!(
            "{:?}",
            InstanceCommand::import_url("https://sub.example.invalid/path?token=supersecretvalue")
                .unwrap()
        );
        assert!(dbg.contains("example.invalid"));
        assert!(
            !dbg.contains("supersecretvalue"),
            "Debug must redact subscription secrets: {dbg}"
        );
    }

    #[test]
    fn pipe_names_sddl_and_remote_paths_are_strictly_validated() {
        let sid = "S-1-5-21-100000-200000-300000-1001";
        assert_eq!(
            pipe_name_for_sid(sid).unwrap(),
            format!(r"\\.\pipe\gpui-proxy-ui-{sid}")
        );
        assert_eq!(
            pipe_security_sddl(sid).unwrap(),
            format!("D:P(A;;GA;;;{sid})")
        );
        for bad_sid in [
            "",
            "S-1-x",
            "S-1-5;drop",
            "S-1-5\\evil",
            "everyone",
            "S-1-5\n",
        ] {
            assert!(
                pipe_name_for_sid(bad_sid).is_err(),
                "accepted bad SID {bad_sid:?}"
            );
            assert!(pipe_security_sddl(bad_sid).is_err());
        }

        assert!(validate_pipe_name(&format!(r"\\.\pipe\gpui-proxy-ui-{sid}")).is_ok());
        assert!(validate_pipe_name(r"\\127.0.0.1\pipe\gpui-proxy-ui-x").is_err());
        assert!(validate_pipe_name(r"\\remotehost\pipe\gpui-proxy-ui-x").is_err());
        assert!(validate_pipe_name(r"\\.\pipe\sub\gpui-proxy-ui-x").is_err());
        assert!(validate_pipe_name(r"\\.\pipe\").is_err());

        let sid_now = crate::current_user_sid().unwrap();
        assert_eq!(
            current_user_pipe_name().unwrap(),
            format!(r"\\.\pipe\gpui-proxy-ui-{sid_now}")
        );
    }

    #[test]
    fn pipe_acl_only_grants_current_user_and_rejects_remote_clients() {
        let name = test_pipe_name("acl");
        let mut server = InstanceServer::bind(ServerOptions::named(&name).unwrap()).unwrap();
        let report = server.check_security().unwrap();
        assert_eq!(report.ace_count, 1);
        assert!(report.only_allows_user);
        assert!(report.rejects_remote_clients);

        let handle = thread::spawn(move || server.accept_command(Duration::from_secs(3)));
        let client_opts = ClientOptions::named(&name).unwrap();
        send_command(&InstanceCommand::ShowWindow, &client_opts).unwrap();
        assert_eq!(handle.join().unwrap().unwrap(), InstanceCommand::ShowWindow);
    }

    #[test]
    fn listener_forwards_commands_and_deep_links_without_side_effects() {
        let name = test_pipe_name("fwd");
        let (tx, rx) = mpsc::sync_channel(16);
        let handle = spawn_command_listener(ServerOptions::named(&name).unwrap(), tx).unwrap();

        let opts = ClientOptions::named(&name).unwrap();
        send_command(&InstanceCommand::ShowWindow, &opts).unwrap();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(3)).unwrap(),
            InstanceCommand::ShowWindow
        );

        let url = "https://feed.example.invalid/sub?token=only-test";
        forward_deep_link_to_primary(
            "clash://install-config?url=https%3A%2F%2Ffeed.example.invalid%2Fsub%3Ftoken%3Donly-test",
            &opts,
        )
        .unwrap();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(3)).unwrap(),
            InstanceCommand::ImportUrl {
                url: url.to_string()
            }
        );

        assert_eq!(
            rx.recv_timeout(Duration::from_millis(150)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        handle.stop();
    }

    #[test]
    fn unauthorized_client_sid_is_rejected_before_frame_read() {
        let name = test_pipe_name("deny");
        let verifier = Arc::new(ToggleVerifier {
            allow: AtomicBool::new(false),
        });
        let mut server = InstanceServer::bind_with_verifier(
            ServerOptions::named(&name).unwrap(),
            verifier.clone(),
        )
        .unwrap();

        let worker = thread::spawn(move || {
            let first = server.accept_command(Duration::from_secs(3));
            verifier.allow.store(true, Ordering::SeqCst);
            let second = server.accept_command(Duration::from_secs(3));
            (first, second)
        });

        {
            let raw_client =
                open_client_pipe(&name, GENERIC_WRITE | GENERIC_READ, Duration::from_secs(2))
                    .unwrap();
            let oversized_header = (MAX_FRAME_BYTES + 100) as u32;
            let _ = overlapped_write_all(
                raw_client.as_raw(),
                &oversized_header.to_le_bytes(),
                Duration::from_secs(1),
            );
            let _ = wait_for_pipe_close(raw_client.as_raw(), Duration::from_secs(2));
        }

        let opts = ClientOptions::named(&name)
            .unwrap()
            .with_timeouts(Duration::from_secs(3), Duration::from_secs(3));
        let valid = InstanceCommand::import_url("https://ok.example.invalid/feed").unwrap();
        send_command(&valid, &opts).unwrap();

        let (first, second) = worker.join().unwrap();
        assert_eq!(first, Err(IpcError::AccessDenied));
        assert_eq!(second, Ok(valid));
    }

    #[test]
    fn server_recovers_from_malformed_oversized_closed_and_stalled_clients() {
        let name = test_pipe_name("recover");
        let mut server = InstanceServer::bind(ServerOptions::named(&name).unwrap()).unwrap();

        let bad_json = br#"{"type":"bogus"}"#.to_vec();
        let bad_field = br#"{"type":"import_url","url":"https://example.invalid","x":1}"#.to_vec();
        let bad_scheme = br#"{"type":"import_url","url":"file:///C:/Windows/win.ini"}"#.to_vec();
        let long_url = format!("https://example.invalid/{}", "z".repeat(4200));
        let long_url_json = format!(r#"{{"type":"import_url","url":"{long_url}"}}"#).into_bytes();

        let worker = thread::spawn(move || {
            let mut outcomes = Vec::new();
            for _ in 0..9 {
                outcomes.push(server.accept_command(Duration::from_millis(600)));
            }
            outcomes
        });

        let raw_exchange = |frame: &[u8]| {
            let client =
                open_client_pipe(&name, GENERIC_WRITE | GENERIC_READ, Duration::from_secs(2))
                    .unwrap();
            let _ = overlapped_write_all(client.as_raw(), frame, Duration::from_secs(1));
            let _ = wait_for_pipe_close(client.as_raw(), Duration::from_secs(2));
        };
        let raw_send = |payload: &[u8]| {
            let mut frame = Vec::with_capacity(4 + payload.len());
            frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            frame.extend_from_slice(payload);
            raw_exchange(&frame);
        };

        raw_send(&bad_json);
        raw_send(&bad_field);
        raw_send(&bad_scheme);
        raw_send(&long_url_json);
        raw_exchange(&((MAX_FRAME_BYTES + 1) as u32).to_le_bytes());
        raw_exchange(&0u32.to_le_bytes());
        {
            let _client =
                open_client_pipe(&name, GENERIC_WRITE | GENERIC_READ, Duration::from_secs(2))
                    .unwrap();
        }
        {
            let client =
                open_client_pipe(&name, GENERIC_WRITE | GENERIC_READ, Duration::from_secs(2))
                    .unwrap();
            let _ = overlapped_write_all(client.as_raw(), &[0x20, 0x00], Duration::from_secs(1));
            let _ = wait_for_pipe_close(client.as_raw(), Duration::from_secs(2));
        }

        let valid_cmd =
            InstanceCommand::import_url("https://after-recovery.example.invalid/sub").unwrap();
        let opts = ClientOptions::named(&name).unwrap();
        send_command(&valid_cmd, &opts).unwrap();

        let outcomes = worker.join().unwrap();
        assert!(matches!(outcomes[0], Err(IpcError::MalformedFrame(_))));
        assert!(matches!(outcomes[1], Err(IpcError::MalformedFrame(_))));
        assert!(matches!(outcomes[2], Err(IpcError::InvalidCommand(_))));
        assert!(matches!(outcomes[3], Err(IpcError::InvalidCommand(_))));
        assert!(matches!(outcomes[4], Err(IpcError::FrameTooLarge { .. })));
        assert!(matches!(outcomes[5], Err(IpcError::FrameEmpty)));
        assert!(outcomes[6].is_err());
        assert!(
            matches!(outcomes[7], Err(IpcError::Timeout(_))),
            "outcomes={outcomes:?}"
        );
        assert_eq!(outcomes[8], Ok(valid_cmd));
    }

    #[test]
    fn client_fails_bounded_when_no_primary_pipe_exists() {
        let name = test_pipe_name("absent");
        let opts = ClientOptions::named(&name)
            .unwrap()
            .with_timeouts(Duration::from_millis(200), Duration::from_millis(200));
        let start = Instant::now();
        assert_eq!(
            send_command(&InstanceCommand::ShowWindow, &opts),
            Err(IpcError::ServerUnavailable)
        );
        assert!(start.elapsed() < Duration::from_secs(2));

        assert_eq!(
            forward_deep_link_to_primary(
                "clash://install-config?url=file%3A%2F%2F%2FC%3A%2Fboot.ini",
                &opts
            ),
            Err(IpcError::InvalidCommand(DeepLinkError::UnsupportedScheme))
        );
    }
}
