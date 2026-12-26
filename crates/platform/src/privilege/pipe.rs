use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::ptr;
#[cfg(feature = "async-pipe")]
use std::time::Duration;

use std::os::windows::io::{AsRawHandle, IntoRawHandle};

use windows_sys::Win32::Foundation::{
    ERROR_PIPE_BUSY, GENERIC_ALL, GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_CREATE_PIPE_INSTANCE, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    READ_CONTROL, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeInfo, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};

use super::acl::{
    ACE_TYPE_ACCESS_ALLOWED, ADMINISTRATORS_SID, AclSnapshot, LocalSecurityDescriptor,
    SecurityDescriptorError, is_strict_sid_string, is_trusted_write_sid, read_handle_acl,
};
use crate::single_instance::validate_pipe_name;
use crate::windows::{HandleGuard, wide_null};

pub const SERVICE_PIPE_NAME: &str = r"\\.\pipe\gpui-proxy-service";
const SERVICE_PIPE_MAX_FRAME_BUFFER: u32 = 64 * 1024 + 16;

pub const PIPE_USER_REQUIRED_ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA;

/// Least-privilege pipe client rights for the authorized non-admin user: read/write data and
/// attributes plus `READ_CONTROL`/`SYNCHRONIZE`. Explicitly excludes `FILE_CREATE_PIPE_INSTANCE`
/// (0x4, aliased by `FILE_APPEND_DATA` in `GENERIC_WRITE`), `WRITE_DAC`, `WRITE_OWNER` and `GA`.
pub const AUTHORIZED_USER_PIPE_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

/// Rights that must never appear on an ordinary authorized user's pipe ACE.
pub const FORBIDDEN_USER_PIPE_RIGHTS: u32 =
    FILE_CREATE_PIPE_INSTANCE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeSecurityError {
    InvalidSid,
    InvalidPipeName(&'static str),
    InvalidOptions(&'static str),
    DaclMissing,
    DaclNotProtected,
    RemoteClientsNotRejected,
    UntrustedOwner { owner_sid: Option<String> },
    ExcessiveUserAccess { access_mask: u32 },
    InsufficientUserAccess { access_mask: u32 },
    UnauthorizedPrincipal { sid: String },
    UnexpectedAllowAceType(u8),
    MissingRequiredPrincipal(&'static str),
    SecurityDescriptor(SecurityDescriptorError),
    Os { operation: &'static str, code: u32 },
    Win32 { operation: &'static str, code: u32 },
}

impl fmt::Display for PipeSecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSid => write!(f, "invalid authorized user SID string"),
            Self::InvalidPipeName(reason) => write!(f, "invalid pipe name: {reason}"),
            Self::InvalidOptions(reason) => write!(f, "invalid pipe options: {reason}"),
            Self::DaclMissing => write!(f, "pipe DACL is missing or NULL"),
            Self::DaclNotProtected => write!(f, "pipe DACL is not protected from inheritance"),
            Self::RemoteClientsNotRejected => {
                write!(f, "pipe does not set PIPE_REJECT_REMOTE_CLIENTS")
            }
            Self::UntrustedOwner { owner_sid } => {
                write!(
                    f,
                    "pipe owner {owner_sid:?} is not SYSTEM or Administrators"
                )
            }
            Self::ExcessiveUserAccess { access_mask } => write!(
                f,
                "authorized user pipe ACE mask 0x{access_mask:08x} exceeds minimal read/write rights"
            ),
            Self::InsufficientUserAccess { access_mask } => write!(
                f,
                "authorized user pipe ACE mask 0x{access_mask:08x} lacks read/write data rights"
            ),
            Self::UnauthorizedPrincipal { sid } => {
                write!(f, "pipe DACL grants access to unauthorized SID {sid}")
            }
            Self::UnexpectedAllowAceType(t) => {
                write!(f, "unexpected allow ACE type {t} in pipe DACL")
            }
            Self::MissingRequiredPrincipal(sid) => {
                write!(f, "pipe DACL does not grant required principal {sid}")
            }
            Self::SecurityDescriptor(err) => write!(f, "security descriptor error: {err}"),
            Self::Os { operation, code } => write!(f, "{operation} failed with OS error {code}"),
            Self::Win32 { operation, code } => {
                write!(f, "{operation} failed with Win32 error {code}")
            }
        }
    }
}

impl std::error::Error for PipeSecurityError {}

impl From<SecurityDescriptorError> for PipeSecurityError {
    fn from(value: SecurityDescriptorError) -> Self {
        Self::SecurityDescriptor(value)
    }
}

/// Protected DACL granting full control to Administrators and minimal read/write access to the
/// authorized interactive user SID. `P` blocks inheritance of broader parent/kernel ACEs.
pub fn service_pipe_sddl(authorized_user_sid: &str) -> Result<String, PipeSecurityError> {
    if !is_strict_sid_string(authorized_user_sid) {
        return Err(PipeSecurityError::InvalidSid);
    }
    Ok(format!(
        "D:P(A;;GA;;;{ADMINISTRATORS_SID})(A;;0x{AUTHORIZED_USER_PIPE_ACCESS:X};;;{authorized_user_sid})"
    ))
}

/// Owns a security descriptor whose `SECURITY_ATTRIBUTES` stays valid for the descriptor lifetime.
pub struct ServicePipeSecurity {
    descriptor: LocalSecurityDescriptor,
    pub sddl: String,
}

impl ServicePipeSecurity {
    pub fn new(authorized_user_sid: &str) -> Result<Self, PipeSecurityError> {
        let sddl = service_pipe_sddl(authorized_user_sid)?;
        let descriptor = LocalSecurityDescriptor::from_sddl(&sddl)?;
        Ok(Self { descriptor, sddl })
    }

    pub fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor.as_ptr(),
            bInheritHandle: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePipeSecurityReport {
    pub protected_dacl: bool,
    pub rejects_remote_clients: bool,
    pub granted_sids: Vec<String>,
    pub allow_ace_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServicePipeSecurityPolicy {
    /// Production SYSTEM pipes must be owned by SYSTEM or Administrators. Non-elevated unit tests
    /// that create their own pipes may relax only this owner check while keeping DACL checks strict.
    pub require_trusted_owner: bool,
}

impl Default for ServicePipeSecurityPolicy {
    fn default() -> Self {
        Self {
            require_trusted_owner: true,
        }
    }
}

/// Pure verification over an ACL snapshot and `GetNamedPipeInfo` mode flags, enforcing strict
/// SYSTEM/Administrators ownership and minimal user read/write rights.
pub fn evaluate_service_pipe_security(
    snapshot: &AclSnapshot,
    pipe_mode_flags: u32,
    authorized_user_sid: &str,
) -> Result<ServicePipeSecurityReport, PipeSecurityError> {
    evaluate_service_pipe_security_with_policy(
        snapshot,
        pipe_mode_flags,
        authorized_user_sid,
        &ServicePipeSecurityPolicy::default(),
    )
}

pub fn evaluate_service_pipe_security_with_policy(
    snapshot: &AclSnapshot,
    pipe_mode_flags: u32,
    authorized_user_sid: &str,
    policy: &ServicePipeSecurityPolicy,
) -> Result<ServicePipeSecurityReport, PipeSecurityError> {
    if pipe_mode_flags & PIPE_REJECT_REMOTE_CLIENTS == 0 {
        return Err(PipeSecurityError::RemoteClientsNotRejected);
    }
    if !snapshot.dacl_present {
        return Err(PipeSecurityError::DaclMissing);
    }
    if !snapshot.dacl_protected {
        return Err(PipeSecurityError::DaclNotProtected);
    }
    if !is_strict_sid_string(authorized_user_sid) {
        return Err(PipeSecurityError::InvalidSid);
    }
    if policy.require_trusted_owner {
        match snapshot.owner_sid.as_deref() {
            Some(owner) if is_trusted_write_sid(owner) => {}
            other => {
                return Err(PipeSecurityError::UntrustedOwner {
                    owner_sid: other.map(str::to_string),
                });
            }
        }
    }

    let mut granted = BTreeSet::new();
    let mut allow_ace_count = 0usize;
    for ace in &snapshot.entries {
        if ace.is_deny() || ace.access_mask == 0 {
            continue;
        }
        if ace.ace_type != ACE_TYPE_ACCESS_ALLOWED {
            // Audit/alarm/mandatory-label ACEs never grant access.
            if !matches!(
                ace.ace_type,
                2 | 3 | 7 | 8 | 13 | 14 | 15 | 16 | 17 | 18 | 19
            ) {
                return Err(PipeSecurityError::UnexpectedAllowAceType(ace.ace_type));
            }
            continue;
        }
        let is_admin = ace.sid.eq_ignore_ascii_case(ADMINISTRATORS_SID);
        let is_user = !is_admin && ace.sid.eq_ignore_ascii_case(authorized_user_sid);
        if is_user {
            if ace.access_mask & FORBIDDEN_USER_PIPE_RIGHTS != 0
                || ace.access_mask & !AUTHORIZED_USER_PIPE_ACCESS != 0
            {
                return Err(PipeSecurityError::ExcessiveUserAccess {
                    access_mask: ace.access_mask,
                });
            }
            if ace.access_mask & PIPE_USER_REQUIRED_ACCESS != PIPE_USER_REQUIRED_ACCESS {
                return Err(PipeSecurityError::InsufficientUserAccess {
                    access_mask: ace.access_mask,
                });
            }
        } else if !is_admin {
            return Err(PipeSecurityError::UnauthorizedPrincipal {
                sid: ace.sid.clone(),
            });
        }
        if is_user || is_admin {
            if is_admin {
                granted.insert(ADMINISTRATORS_SID.to_string());
            } else {
                granted.insert(authorized_user_sid.to_string());
            }
            allow_ace_count += 1;
        }
    }

    let has_admin = granted
        .iter()
        .any(|s| s.eq_ignore_ascii_case(ADMINISTRATORS_SID));
    let has_user = granted
        .iter()
        .any(|s| s.eq_ignore_ascii_case(authorized_user_sid))
        || (has_admin && authorized_user_sid.eq_ignore_ascii_case(ADMINISTRATORS_SID));
    if !has_admin {
        return Err(PipeSecurityError::MissingRequiredPrincipal(
            ADMINISTRATORS_SID,
        ));
    }
    if !has_user {
        return Err(PipeSecurityError::MissingRequiredPrincipal(
            "authorized user SID",
        ));
    }

    Ok(ServicePipeSecurityReport {
        protected_dacl: true,
        rejects_remote_clients: true,
        granted_sids: granted.into_iter().collect(),
        allow_ace_count,
    })
}

/// Named-pipe server creation options. Layout is unchanged for source compatibility with existing
/// callers; whether to pass `FILE_FLAG_FIRST_PIPE_INSTANCE` is chosen by the entry point used
/// (`create_first_service_pipe_server` vs `create_service_pipe_server`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServicePipeOptions {
    pub max_instances: u32,
    pub io_timeout_ms: u32,
    pub overlapped: bool,
}

impl Default for ServicePipeOptions {
    fn default() -> Self {
        Self {
            max_instances: 4,
            io_timeout_ms: 5_000,
            overlapped: true,
        }
    }
}

pub struct ServicePipeServer {
    handle: HandleGuard,
    pipe_name: String,
    pub sddl: String,
}

impl ServicePipeServer {
    /// Borrows the server pipe handle (valid only while this `ServicePipeServer` is alive). Ownership
    /// stays with the server; never close this handle or wrap it in an owning guard. Use
    /// `into_raw_handle` (consuming `self`) to take ownership.
    pub fn handle(&self) -> HANDLE {
        self.handle.as_raw()
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Transfers ownership of the underlying server handle to the caller without closing or
    /// duplicating it (caller closes or passes it to an owning wrapper such as `NamedPipeServer`).
    pub fn into_raw_handle(self) -> HANDLE {
        self.handle.into_raw()
    }
}

impl std::os::windows::io::AsRawHandle for ServicePipeServer {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.handle.as_raw()
    }
}

impl std::os::windows::io::IntoRawHandle for ServicePipeServer {
    fn into_raw_handle(self) -> std::os::windows::io::RawHandle {
        self.handle.into_raw()
    }
}

/// Creates a local named-pipe server instance with a protected DACL (authorized SID + Administrators)
/// and `PIPE_REJECT_REMOTE_CLIENTS` always enabled.
pub fn create_service_pipe_server(
    pipe_name: &str,
    authorized_user_sid: &str,
    options: &ServicePipeOptions,
) -> Result<ServicePipeServer, PipeSecurityError> {
    let sddl = service_pipe_sddl(authorized_user_sid)?;
    create_pipe_with_sddl_inner(pipe_name, &sddl, options, false)
}

/// Creates the very first server instance of a service pipe, always forcing
/// `FILE_FLAG_FIRST_PIPE_INSTANCE` so an already-squatted pipe name fails creation.
pub fn create_first_service_pipe_server(
    pipe_name: &str,
    authorized_user_sid: &str,
    options: &ServicePipeOptions,
) -> Result<ServicePipeServer, PipeSecurityError> {
    let sddl = service_pipe_sddl(authorized_user_sid)?;
    create_pipe_with_sddl_inner(pipe_name, &sddl, options, true)
}

/// Creates a subsequent local named-pipe server instance with a caller-supplied SDDL that must
/// contain an explicit protected DACL; `PIPE_REJECT_REMOTE_CLIENTS` is always enabled.
/// Intended for non-elevated unit tests whose server process must create multiple instances on a
/// pipe it owns (production service code uses `create_service_pipe_server`).
pub fn create_service_pipe_server_with_sddl(
    pipe_name: &str,
    sddl: &str,
    options: &ServicePipeOptions,
) -> Result<ServicePipeServer, PipeSecurityError> {
    create_pipe_with_sddl_inner(pipe_name, sddl, options, false)
}

/// Creates the first server instance of a pipe name with a caller-supplied SDDL and forces
/// `FILE_FLAG_FIRST_PIPE_INSTANCE`. Used by non-elevated unit tests with a test-only SDDL.
pub fn create_first_service_pipe_server_with_sddl(
    pipe_name: &str,
    sddl: &str,
    options: &ServicePipeOptions,
) -> Result<ServicePipeServer, PipeSecurityError> {
    create_pipe_with_sddl_inner(pipe_name, sddl, options, true)
}

fn create_pipe_with_sddl_inner(
    pipe_name: &str,
    sddl: &str,
    options: &ServicePipeOptions,
    first_instance: bool,
) -> Result<ServicePipeServer, PipeSecurityError> {
    validate_pipe_name(pipe_name).map_err(|err| {
        PipeSecurityError::InvalidPipeName(match err {
            crate::single_instance::IpcError::InvalidPipeName(reason) => reason,
            _ => "invalid pipe name",
        })
    })?;
    if !(1..=255).contains(&options.max_instances) {
        return Err(PipeSecurityError::InvalidOptions(
            "max_instances must be between 1 and 255",
        ));
    }
    let descriptor = LocalSecurityDescriptor::from_sddl(sddl)?;
    let snap = descriptor.snapshot()?;
    if !snap.dacl_present || !snap.dacl_protected {
        return Err(PipeSecurityError::DaclNotProtected);
    }
    let sddl_owned = sddl.to_string();
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if options.overlapped {
        open_mode |= FILE_FLAG_OVERLAPPED;
    }
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let name_w = wide_null(pipe_name)
        .map_err(|_| PipeSecurityError::InvalidPipeName("pipe name contains NUL"))?;
    // SAFETY: name_w is NUL-terminated and alive for CreateNamedPipeW; &sa points to a stack SECURITY_ATTRIBUTES whose
    // lpSecurityDescriptor belongs to live `descriptor` LocalSecurityDescriptor guard (alive for the entire call); returned
    // non-null handle is a fresh owned pipe handle moved immediately into HandleGuard (closed once on drop) inside ServicePipeServer.
    unsafe {
        let handle = CreateNamedPipeW(
            name_w.as_ptr(),
            open_mode,
            pipe_mode,
            options.max_instances,
            SERVICE_PIPE_MAX_FRAME_BUFFER,
            SERVICE_PIPE_MAX_FRAME_BUFFER,
            options.io_timeout_ms,
            &sa,
        );
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(PipeSecurityError::Os {
                operation: "CreateNamedPipeW",
                code: GetLastError(),
            });
        }
        Ok(ServicePipeServer {
            handle: HandleGuard::from_raw_handle(handle),
            pipe_name: pipe_name.to_string(),
            sddl: sddl_owned,
        })
    }
}

/// Owned client handle to a named pipe opened with `FILE_FLAG_OVERLAPPED`. Drop closes the handle
/// once via `HandleGuard`; `into_raw_handle` transfers ownership without leaking or duplicating it.
pub struct OverlappedPipeHandle(HandleGuard);

impl OverlappedPipeHandle {
    pub fn as_raw_handle(&self) -> HANDLE {
        self.0.as_raw()
    }

    pub fn into_file(self) -> std::fs::File {
        use std::os::windows::io::FromRawHandle;
        // SAFETY: raw handle came from into_raw (ownership moved out of guard) and is valid; File takes sole ownership.
        unsafe { std::fs::File::from_raw_handle(self.0.into_raw()) }
    }

    /// Wraps the overlapped pipe handle in Tokio's `NamedPipeClient`. Must be called from within a
    /// Tokio runtime context with IO enabled. If no runtime context is active, returns `Err` without
    /// panicking (and `self` closes the handle on drop). Once `from_raw_handle` is invoked, Tokio's
    /// mio wrapper owns and closes the handle on both `Ok`, `Err` and unwind paths.
    #[cfg(feature = "async-pipe")]
    pub fn into_tokio_client(self) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(io::Error::other(
                "into_tokio_client requires an active Tokio runtime context",
            ));
        }
        let raw = self.0.into_raw();
        // SAFETY: handle was opened with FILE_FLAG_OVERLAPPED; ownership moved to mio NamedPipe inside
        // from_raw_handle, which closes it on drop (Err or unwind) and transfers to Tokio on Ok.
        unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw) }
    }
}

impl std::fmt::Debug for OverlappedPipeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverlappedPipeHandle")
            .field("handle", &self.as_raw_handle())
            .finish()
    }
}

/// Borrows the underlying handle value only; ownership stays with `OverlappedPipeHandle` and it is
/// closed when the wrapper drops. Use `IntoRawHandle` to transfer ownership.
impl AsRawHandle for OverlappedPipeHandle {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.0.as_raw()
    }
}

impl IntoRawHandle for OverlappedPipeHandle {
    fn into_raw_handle(self) -> std::os::windows::io::RawHandle {
        self.0.into_raw()
    }
}

impl From<OverlappedPipeHandle> for std::fs::File {
    fn from(value: OverlappedPipeHandle) -> Self {
        value.into_file()
    }
}

#[cfg(feature = "async-pipe")]
impl TryFrom<OverlappedPipeHandle> for tokio::net::windows::named_pipe::NamedPipeClient {
    type Error = io::Error;

    fn try_from(value: OverlappedPipeHandle) -> Result<Self, Self::Error> {
        value.into_tokio_client()
    }
}

/// Opens a local named pipe client with explicit service pipe access rights
/// (`AUTHORIZED_USER_PIPE_ACCESS` = `0x0012_0083`: read/write data, read attributes, `READ_CONTROL`,
/// `SYNCHRONIZE`, avoiding `GENERIC_WRITE`/`FILE_CREATE_PIPE_INSTANCE`), exclusive share mode (`0`),
/// and `SECURITY_IDENTIFICATION` quality of service (never impersonation-level delegation).
pub fn open_service_pipe_client(
    pipe_name: &str,
) -> Result<OverlappedPipeHandle, PipeSecurityError> {
    open_service_pipe_client_io(pipe_name).map_err(|err| {
        if err.kind() == io::ErrorKind::InvalidInput {
            PipeSecurityError::InvalidPipeName("invalid pipe name")
        } else {
            PipeSecurityError::Os {
                operation: "CreateFileW(pipe client)",
                code: err.raw_os_error().unwrap_or(0) as u32,
            }
        }
    })
}

/// Low-level `io::Result` variant of `open_service_pipe_client` suitable for retry loops and
/// `spawn_blocking` adapters that inspect `raw_os_error()` / `ErrorKind`.
pub fn open_service_pipe_client_io(pipe_name: &str) -> io::Result<OverlappedPipeHandle> {
    validate_pipe_name(pipe_name).map_err(|err| {
        let reason = match err {
            crate::single_instance::IpcError::InvalidPipeName(reason) => reason,
            _ => "invalid pipe name",
        };
        io::Error::new(io::ErrorKind::InvalidInput, reason)
    })?;
    let name_w = wide_null(pipe_name)?;
    // SAFETY: name_w is NUL-terminated and alive for CreateFileW; null security attributes and null template handle are valid;
    // returned non-null `raw` is a fresh client pipe handle exclusively owned by HandleGuard (wrapped in OverlappedPipeHandle,
    // closed once with CloseHandle on drop), and GetLastError on failure reads thread-local last-error.
    unsafe {
        let raw = CreateFileW(
            name_w.as_ptr(),
            AUTHORIZED_USER_PIPE_ACCESS,
            0,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        );
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::from_raw_os_error(GetLastError() as i32));
        }
        Ok(OverlappedPipeHandle(HandleGuard::from_raw_handle(raw)))
    }
}

/// Returns true for transient pipe-busy / instance-not-ready open errors worth retrying.
pub fn is_retryable_pipe_client_open_error(err: &io::Error) -> bool {
    const ERROR_SEM_TIMEOUT: i32 = 121;
    matches!(
        err.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::TimedOut
    ) || matches!(
        err.raw_os_error(),
        Some(code) if code == ERROR_PIPE_BUSY as i32 || code == 2 || code == ERROR_SEM_TIMEOUT
    )
}

/// Async-safe named pipe client connect primitive: performs each blocking `CreateFileW` on
/// `spawn_blocking` and sleeps via `tokio::time::sleep` between retries (never blocks an executor
/// thread). Returns the open `OverlappedPipeHandle` (convert with `into_tokio_client` or `IntoRawHandle`).
#[cfg(feature = "async-pipe")]
pub async fn connect_service_pipe_client(
    pipe_name: &str,
    timeout: Duration,
) -> io::Result<OverlappedPipeHandle> {
    validate_pipe_name(pipe_name).map_err(|err| {
        let reason = match err {
            crate::single_instance::IpcError::InvalidPipeName(reason) => reason,
            _ => "invalid pipe name",
        };
        io::Error::new(io::ErrorKind::InvalidInput, reason)
    })?;
    let deadline = tokio::time::Instant::now() + timeout;
    let owned_name = pipe_name.to_string();
    loop {
        let attempt_name = owned_name.clone();
        let attempt =
            tokio::task::spawn_blocking(move || open_service_pipe_client_io(&attempt_name))
                .await
                .map_err(|_| io::Error::other("pipe open worker task failed"))?;
        match attempt {
            Ok(handle) => return Ok(handle),
            Err(err) => {
                let now = tokio::time::Instant::now();
                if !is_retryable_pipe_client_open_error(&err) || now >= deadline {
                    return Err(err);
                }
                let remaining = deadline - now;
                let delay = Duration::from_millis(25).min(remaining);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

/// Async-safe connect + Tokio `NamedPipeClient` wrapper for direct injection into connectors.
#[cfg(feature = "async-pipe")]
pub async fn connect_service_pipe_client_tokio(
    pipe_name: &str,
    timeout: Duration,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    connect_service_pipe_client(pipe_name, timeout)
        .await?
        .into_tokio_client()
}

/// Inspects a live pipe server handle for protected DACL, allowed principals, minimal user rights,
/// trusted owner and remote rejection.
///
/// # Safety
/// `pipe_handle` must be a valid open handle to a named pipe server instance.
pub unsafe fn inspect_service_pipe_security(
    pipe_handle: HANDLE,
    authorized_user_sid: &str,
) -> Result<ServicePipeSecurityReport, PipeSecurityError> {
    // SAFETY: pipe_handle is a valid open pipe handle per caller # Safety contract; inspect_service_pipe_security_with_policy
    // only borrows it read-only and never closes it.
    unsafe {
        inspect_service_pipe_security_with_policy(
            pipe_handle,
            authorized_user_sid,
            &ServicePipeSecurityPolicy::default(),
        )
    }
}

/// # Safety
/// `pipe_handle` must be a valid open handle to a named pipe server instance.
pub unsafe fn inspect_service_pipe_security_with_policy(
    pipe_handle: HANDLE,
    authorized_user_sid: &str,
    policy: &ServicePipeSecurityPolicy,
) -> Result<ServicePipeSecurityReport, PipeSecurityError> {
    if pipe_handle.is_null() || pipe_handle == INVALID_HANDLE_VALUE {
        return Err(PipeSecurityError::Os {
            operation: "GetNamedPipeInfo",
            code: 6,
        });
    }
    // SAFETY: pipe_handle was checked non-null/non-INVALID above and is borrowed from caller (alive for block); &mut flags is a
    // valid stack u32 for GetNamedPipeInfo (other out pointers null per optional args); read_handle_acl borrows the handle read-only.
    unsafe {
        let mut flags = 0u32;
        let ok = GetNamedPipeInfo(
            pipe_handle,
            &mut flags,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        if ok == 0 {
            return Err(PipeSecurityError::Os {
                operation: "GetNamedPipeInfo",
                code: GetLastError(),
            });
        }
        let snapshot = read_handle_acl(pipe_handle)?;
        evaluate_service_pipe_security_with_policy(&snapshot, flags, authorized_user_sid, policy)
    }
}
