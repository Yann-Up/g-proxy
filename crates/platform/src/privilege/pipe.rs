use std::collections::BTreeSet;
use std::fmt;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeInfo, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};

use super::acl::{
    ACE_TYPE_ACCESS_ALLOWED, ADMINISTRATORS_SID, AclSnapshot, LocalSecurityDescriptor,
    SecurityDescriptorError, is_strict_sid_string, read_handle_acl, wide_null,
};
use crate::single_instance::validate_pipe_name;

pub const SERVICE_PIPE_NAME: &str = r"\\.\pipe\gpui-proxy-service";
const SERVICE_PIPE_MAX_FRAME_BUFFER: u32 = 64 * 1024 + 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeSecurityError {
    InvalidSid,
    InvalidPipeName(&'static str),
    InvalidOptions(&'static str),
    DaclMissing,
    DaclNotProtected,
    RemoteClientsNotRejected,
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

/// Protected DACL granting access only to the authorized interactive user SID and Administrators.
/// `P` (protected) blocks inheritance of broader parent/kernel ACEs.
pub fn service_pipe_sddl(authorized_user_sid: &str) -> Result<String, PipeSecurityError> {
    if !is_strict_sid_string(authorized_user_sid) {
        return Err(PipeSecurityError::InvalidSid);
    }
    Ok(format!(
        "D:P(A;;GA;;;{ADMINISTRATORS_SID})(A;;GA;;;{authorized_user_sid})"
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

/// Pure verification over an ACL snapshot and `GetNamedPipeInfo` mode flags.
pub fn evaluate_service_pipe_security(
    snapshot: &AclSnapshot,
    pipe_mode_flags: u32,
    authorized_user_sid: &str,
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
        let is_user = ace.sid.eq_ignore_ascii_case(authorized_user_sid);
        let is_admin = ace.sid.eq_ignore_ascii_case(ADMINISTRATORS_SID);
        if !is_user && !is_admin {
            return Err(PipeSecurityError::UnauthorizedPrincipal {
                sid: ace.sid.clone(),
            });
        }
        granted.insert(ace.sid.clone());
        allow_ace_count += 1;
    }

    let has_admin = granted
        .iter()
        .any(|s| s.eq_ignore_ascii_case(ADMINISTRATORS_SID));
    let has_user = granted
        .iter()
        .any(|s| s.eq_ignore_ascii_case(authorized_user_sid));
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
    handle: HANDLE,
    pipe_name: String,
    pub sddl: String,
}

unsafe impl Send for ServicePipeServer {}

impl ServicePipeServer {
    pub fn handle(&self) -> HANDLE {
        self.handle
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }
}

impl Drop for ServicePipeServer {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Creates a local named-pipe server instance with a protected DACL (authorized SID + Administrators)
/// and `PIPE_REJECT_REMOTE_CLIENTS` always enabled.
pub fn create_service_pipe_server(
    pipe_name: &str,
    authorized_user_sid: &str,
    options: &ServicePipeOptions,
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
    let security = ServicePipeSecurity::new(authorized_user_sid)?;
    let sa = security.security_attributes();
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if options.overlapped {
        open_mode |= FILE_FLAG_OVERLAPPED;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let name_w = wide_null(pipe_name);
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
            handle,
            pipe_name: pipe_name.to_string(),
            sddl: security.sddl,
        })
    }
}

/// Inspects a live pipe server handle for protected DACL, allowed principals and remote rejection.
///
/// # Safety
/// `pipe_handle` must be a valid open handle to a named pipe server instance.
pub unsafe fn inspect_service_pipe_security(
    pipe_handle: HANDLE,
    authorized_user_sid: &str,
) -> Result<ServicePipeSecurityReport, PipeSecurityError> {
    if pipe_handle.is_null() || pipe_handle == INVALID_HANDLE_VALUE {
        return Err(PipeSecurityError::Os {
            operation: "GetNamedPipeInfo",
            code: 6,
        });
    }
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
        evaluate_service_pipe_security(&snapshot, flags, authorized_user_sid)
    }
}
