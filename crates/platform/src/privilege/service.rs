use std::fmt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, ERROR_SERVICE_MARKED_FOR_DELETE,
    ERROR_SERVICE_NOT_ACTIVE, GetLastError,
};
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
    SERVICE_ERROR_NORMAL, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::Services::{
    SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_STOPPED,
};

use super::path::{PathBoundaryError, ServiceBinaryKind, ServicePaths, validate_service_binary};
use crate::windows::{ScHandleGuard, wide_null};

pub const SERVICE_NAME: &str = "gpui-proxy-service";
pub const SERVICE_DISPLAY_NAME: &str = "gpui-proxy TUN Service";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStartType {
    Automatic,
    Manual,
}

impl ServiceStartType {
    pub fn as_win32(self) -> u32 {
        match self {
            Self::Automatic => SERVICE_AUTO_START,
            Self::Manual => SERVICE_DEMAND_START,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    Other(u32),
}

impl ServiceState {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            SERVICE_STOPPED => Self::Stopped,
            SERVICE_START_PENDING => Self::StartPending,
            SERVICE_STOP_PENDING => Self::StopPending,
            SERVICE_RUNNING => Self::Running,
            SERVICE_CONTINUE_PENDING => Self::ContinuePending,
            SERVICE_PAUSE_PENDING => Self::PausePending,
            SERVICE_PAUSED => Self::Paused,
            other => Self::Other(other),
        }
    }

    pub fn is_running(self) -> bool {
        self == Self::Running
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceStatusInfo {
    pub state: ServiceState,
    pub process_id: u32,
    pub win32_exit_code: u32,
    pub service_specific_exit_code: u32,
    pub controls_accepted: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallOutcome {
    Installed,
    AlreadyInstalled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartOutcome {
    Started,
    AlreadyRunning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    StopRequested,
    AlreadyStopped,
}

/// Result of an uninstall request. `DeleteService` marks the SCM entry for deletion; it is removed
/// only once the service is stopped and all open handles are closed. `Removed` is returned only when
/// a post-delete status query confirms the entry is already gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallOutcome {
    Removed,
    DeletionPending {
        state: Option<ServiceState>,
        process_id: u32,
    },
    NotInstalled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    InvalidServiceName(&'static str),
    InvalidDisplayName(&'static str),
    InvalidServiceConfig(&'static str),
    RegistrationMismatch { expected: String, actual: String },
    PathDiscovery(PathBoundaryError),
    BinaryRejected(PathBoundaryError),
    Elevation(ElevationErrorAlias),
    NotInstalled,
    CannotAcceptControl,
    Os { operation: &'static str, code: u32 },
}

type ElevationErrorAlias = super::elevation::ElevationError;

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidServiceName(r) => write!(f, "invalid service name: {r}"),
            Self::InvalidDisplayName(r) => write!(f, "invalid service display name: {r}"),
            Self::InvalidServiceConfig(r) => write!(f, "invalid SCM service config: {r}"),
            Self::RegistrationMismatch { expected, actual } => write!(
                f,
                "registered service binary path mismatch: expected {expected}, found {actual}"
            ),
            Self::PathDiscovery(e) => write!(f, "protected path discovery failed: {e}"),
            Self::BinaryRejected(e) => write!(f, "service executable rejected: {e}"),
            Self::Elevation(e) => write!(f, "command line quoting failed: {e}"),
            Self::NotInstalled => write!(f, "service is not installed"),
            Self::CannotAcceptControl => write!(f, "service cannot accept a control right now"),
            Self::Os { operation, code } => {
                write!(f, "{operation} failed with Win32 error {code}")
            }
        }
    }
}

impl std::error::Error for ServiceError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstallRequest {
    pub service_name: String,
    pub display_name: String,
    pub exe: PathBuf,
    pub expected_sha256: String,
    pub arguments: Vec<String>,
    pub start_type: ServiceStartType,
}

impl ServiceInstallRequest {
    pub fn fixed(exe: PathBuf, expected_sha256: impl Into<String>) -> Self {
        Self {
            service_name: SERVICE_NAME.to_string(),
            display_name: SERVICE_DISPLAY_NAME.to_string(),
            exe,
            expected_sha256: expected_sha256.into(),
            arguments: Vec::new(),
            start_type: ServiceStartType::Automatic,
        }
    }
}

pub fn validate_service_name(name: &str) -> Result<(), ServiceError> {
    if name.is_empty() || name.len() > 256 {
        return Err(ServiceError::InvalidServiceName(
            "empty or longer than 256 chars",
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ServiceError::InvalidServiceName(
            "only ASCII letters, digits, '-', '_' and '.' are allowed",
        ));
    }
    Ok(())
}

pub trait ServiceBinaryVerifier {
    fn verify_service_executable(&self, exe: &Path) -> Result<(), PathBoundaryError>;
}

pub struct ProtectedBinaryVerifier {
    pub paths: ServicePaths,
    pub expected_sha256: String,
}

impl ServiceBinaryVerifier for ProtectedBinaryVerifier {
    fn verify_service_executable(&self, exe: &Path) -> Result<(), PathBoundaryError> {
        validate_service_binary(
            &self.paths,
            ServiceBinaryKind::ServiceExecutable,
            exe,
            &self.expected_sha256,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateServiceParams {
    pub service_name: String,
    pub display_name: String,
    pub binary_path_quoted: String,
    pub start_type: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfigInfo {
    pub binary_path: String,
    pub service_type: u32,
    pub start_type: u32,
    pub display_name: String,
}

/// Fixed target identity (executable, arguments and expected SHA-256) that an SCM registration must
/// match before it may be reported installed or started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceTargetSpec {
    pub exe: PathBuf,
    pub arguments: Vec<String>,
    pub expected_sha256: String,
}

impl ServiceTargetSpec {
    pub fn new(exe: PathBuf, expected_sha256: impl Into<String>) -> Self {
        Self {
            exe,
            arguments: Vec::new(),
            expected_sha256: expected_sha256.into(),
        }
    }

    pub fn expected_bin_path_quoted(&self) -> Result<String, ServiceError> {
        super::elevation::quote_executable_command(&self.exe, &self.arguments)
            .map_err(ServiceError::Elevation)
    }
}

impl From<&ServiceInstallRequest> for ServiceTargetSpec {
    fn from(request: &ServiceInstallRequest) -> Self {
        Self {
            exe: request.exe.clone(),
            arguments: request.arguments.clone(),
            expected_sha256: request.expected_sha256.clone(),
        }
    }
}

/// SCM seam: production uses WindowsScmBackend; tests inject recording/mock backends so no real
/// service is ever installed, started, stopped or deleted.
pub trait ScmBackend {
    fn create_service(&self, params: &CreateServiceParams) -> Result<(), u32>;
    fn query_service_config(&self, service_name: &str) -> Result<ServiceConfigInfo, u32>;
    fn start_service(&self, service_name: &str) -> Result<(), u32>;
    fn stop_service(&self, service_name: &str) -> Result<(), u32>;
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatusInfo, u32>;
    fn delete_service(&self, service_name: &str) -> Result<(), u32>;
    /// Changes only the service start type via `ChangeServiceConfigW`. Default returns
    /// `ERROR_CALL_NOT_IMPLEMENTED` (120) so existing test backends remain source compatible.
    fn set_service_start_type(&self, service_name: &str, start_type: u32) -> Result<(), u32> {
        let _ = (service_name, start_type);
        Err(120)
    }
}

pub struct WindowsScmBackend;

fn open_sc_manager(access: u32) -> Result<ScHandleGuard, u32> {
    // SAFETY: OpenSCManagerW called with null computer/database names opens local SCM by value and returns a fresh SCM handle on
    // success (non-null) whose exclusive ownership moves immediately into ScHandleGuard (closed once by CloseServiceHandle on drop);
    // on null failure GetLastError reads thread-local last-error.
    unsafe {
        let handle = OpenSCManagerW(ptr::null(), ptr::null(), access);
        if handle.is_null() {
            return Err(GetLastError());
        }
        Ok(ScHandleGuard::from_raw_handle(handle))
    }
}

fn open_service(
    manager: &ScHandleGuard,
    service_name: &str,
    access: u32,
) -> Result<ScHandleGuard, u32> {
    let name_w = wide_null(service_name).map_err(|_| 87u32)?;
    // SAFETY: manager.as_raw() is a borrowed live SC_MANAGER handle owned by `manager` ScHandleGuard and kept open for the call;
    // name_w is NUL-terminated and alive for OpenServiceW; returned non-null handle is a fresh owned SC_HANDLE transferred
    // exclusively to ScHandleGuard (closed once on drop), with GetLastError read on thread on failure.
    unsafe {
        let handle = OpenServiceW(manager.as_raw(), name_w.as_ptr(), access);
        if handle.is_null() {
            return Err(GetLastError());
        }
        Ok(ScHandleGuard::from_raw_handle(handle))
    }
}

impl ScmBackend for WindowsScmBackend {
    fn create_service(&self, params: &CreateServiceParams) -> Result<(), u32> {
        let scm = open_sc_manager(SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT)?;
        let name_w = wide_null(&params.service_name).map_err(|_| 87u32)?;
        let display_w = wide_null(&params.display_name).map_err(|_| 87u32)?;
        let bin_w = wide_null(&params.binary_path_quoted).map_err(|_| 87u32)?;
        // SAFETY: scm.as_raw() is a borrowed live SC_MANAGER handle owned by `scm` guard; name_w, display_w and bin_w are NUL-terminated
        // and alive for CreateServiceW; null optional dependency/account/password out-pointers and null tag pointer follow CreateServiceW
        // optional pointer contract; returned non-null SC_HANDLE is wrapped in ScHandleGuard and dropped once via CloseServiceHandle.
        unsafe {
            let handle = CreateServiceW(
                scm.as_raw(),
                name_w.as_ptr(),
                display_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                params.start_type,
                SERVICE_ERROR_NORMAL,
                bin_w.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            );
            if handle.is_null() {
                return Err(GetLastError());
            }
            drop(ScHandleGuard::from_raw_handle(handle));
            Ok(())
        }
    }

    fn query_service_config(&self, service_name: &str) -> Result<ServiceConfigInfo, u32> {
        const MAX_SERVICE_CONFIG_BYTES: usize = 16 * 1024 * 1024;
        const ERROR_INVALID_DATA_CODE: u32 = 13;
        const _: () =
            assert!(std::mem::align_of::<QUERY_SERVICE_CONFIGW>() <= std::mem::align_of::<usize>());
        let scm = open_sc_manager(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, service_name, SERVICE_QUERY_CONFIG)?;
        // SAFETY: service.as_raw() is a borrowed live SC_HANDLE with SERVICE_QUERY_CONFIG owned by `service` guard for the block;
        // QueryServiceConfigW size probe passes null buffer and valid &mut needed; subsequent reads pass a live usize-backed buffer
        // aligned for QUERY_SERVICE_CONFIGW and capacity <= 16 MiB, and strings are read only within [buf_start, valid_bytes).
        unsafe {
            let mut needed = 0u32;
            let first = QueryServiceConfigW(service.as_raw(), ptr::null_mut(), 0, &mut needed);
            if first == 0 {
                let code = GetLastError();
                if code != ERROR_INSUFFICIENT_BUFFER
                    || needed == 0
                    || (needed as usize) > MAX_SERVICE_CONFIG_BYTES
                {
                    return Err(code);
                }
            }
            let initial_bytes = (needed.max(1024) as usize)
                .max(size_of::<QUERY_SERVICE_CONFIGW>())
                .min(MAX_SERVICE_CONFIG_BYTES);
            let word_size = size_of::<usize>();
            let mut buf = vec![0usize; initial_bytes.div_ceil(word_size)];
            let valid_bytes = loop {
                let byte_capacity = buf.len() * word_size;
                let mut required = 0u32;
                let ok = QueryServiceConfigW(
                    service.as_raw(),
                    buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
                    byte_capacity as u32,
                    &mut required,
                );
                if ok != 0 {
                    let valid = if required == 0 {
                        byte_capacity
                    } else {
                        (required as usize).min(byte_capacity)
                    };
                    if valid < size_of::<QUERY_SERVICE_CONFIGW>() {
                        return Err(ERROR_INVALID_DATA_CODE);
                    }
                    break valid;
                }
                let code = GetLastError();
                let required_usize = required as usize;
                if code == ERROR_INSUFFICIENT_BUFFER
                    && required_usize > byte_capacity
                    && required_usize <= MAX_SERVICE_CONFIG_BYTES
                {
                    buf.resize(required_usize.div_ceil(word_size), 0);
                    continue;
                }
                return Err(code);
            };
            let raw = ptr::read(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>());
            let buf_start = buf.as_ptr() as usize;
            let buf_end = buf_start + valid_bytes;
            Ok(ServiceConfigInfo {
                binary_path: bounded_wide_in_buffer(raw.lpBinaryPathName, buf_start, buf_end)
                    .ok_or(ERROR_INVALID_DATA_CODE)?,
                service_type: raw.dwServiceType,
                start_type: raw.dwStartType,
                display_name: bounded_wide_in_buffer(raw.lpDisplayName, buf_start, buf_end)
                    .unwrap_or_default(),
            })
        }
    }

    fn start_service(&self, service_name: &str) -> Result<(), u32> {
        let scm = open_sc_manager(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, service_name, SERVICE_START | SERVICE_QUERY_STATUS)?;
        // SAFETY: service.as_raw() is a borrowed live SC_HANDLE with SERVICE_START access owned by `service` guard; StartServiceW
        // receives dwNumServiceArgs=0 and null lpServiceArgVectors (documented valid when argument count is zero) and only borrows handle.
        unsafe {
            if StartServiceW(service.as_raw(), 0, ptr::null()) == 0 {
                return Err(GetLastError());
            }
        }
        Ok(())
    }

    fn stop_service(&self, service_name: &str) -> Result<(), u32> {
        let scm = open_sc_manager(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, service_name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
        // SAFETY: service.as_raw() is a borrowed live SC_HANDLE with SERVICE_STOP access owned by `service` guard; ControlService
        // receives SERVICE_CONTROL_STOP and &mut status pointing to a live stack SERVICE_STATUS zeroed for the call.
        unsafe {
            let mut status = std::mem::zeroed();
            if ControlService(service.as_raw(), SERVICE_CONTROL_STOP, &mut status) == 0 {
                return Err(GetLastError());
            }
        }
        Ok(())
    }

    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatusInfo, u32> {
        let scm = open_sc_manager(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, service_name, SERVICE_QUERY_STATUS)?;
        // SAFETY: service.as_raw() is a borrowed live SC_HANDLE with SERVICE_QUERY_STATUS owned by `service` guard; QueryServiceStatusEx
        // writes at most size_of::<SERVICE_STATUS_PROCESS>() bytes into live stack `raw` and writes byte count to &mut needed.
        unsafe {
            let mut raw: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut needed = 0u32;
            if QueryServiceStatusEx(
                service.as_raw(),
                SC_STATUS_PROCESS_INFO,
                (&mut raw as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            ) == 0
            {
                return Err(GetLastError());
            }
            if (needed as usize) < size_of::<SERVICE_STATUS_PROCESS>() {
                return Err(13);
            }
            Ok(ServiceStatusInfo {
                state: ServiceState::from_raw(raw.dwCurrentState),
                process_id: raw.dwProcessId,
                win32_exit_code: raw.dwWin32ExitCode,
                service_specific_exit_code: raw.dwServiceSpecificExitCode,
                controls_accepted: raw.dwControlsAccepted,
            })
        }
    }

    fn delete_service(&self, service_name: &str) -> Result<(), u32> {
        let scm = open_sc_manager(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, service_name, DELETE)?;
        // SAFETY: service handle is valid and open with DELETE access; DeleteService borrows it.
        unsafe {
            if DeleteService(service.as_raw()) == 0 {
                return Err(GetLastError());
            }
        }
        Ok(())
    }

    fn set_service_start_type(&self, service_name: &str, start_type: u32) -> Result<(), u32> {
        const ERROR_INVALID_PARAMETER_CODE: u32 = 87;
        if service_name.is_empty() || start_type == SERVICE_NO_CHANGE {
            return Err(ERROR_INVALID_PARAMETER_CODE);
        }
        let scm = open_sc_manager(SC_MANAGER_CONNECT)?;
        let name_w = wide_null(service_name).map_err(|_| ERROR_INVALID_PARAMETER_CODE)?;
        // SAFETY: scm.as_raw() is a borrowed live SC_HANDLE (SC_MANAGER_CONNECT) owned by `scm` guard; name_w is NUL-terminated and alive
        // for OpenServiceW. On success OpenServiceW returns a fresh, exclusively owned SC_HANDLE transferred immediately to
        // ScHandleGuard::from_raw_handle (closed once on drop via CloseServiceHandle). The borrowed `service.as_raw()` handle passed to
        // ChangeServiceConfigW is kept open and alive by that guard; SERVICE_NO_CHANGE and null optional string/dependency/tag arguments
        // are documented by ChangeServiceConfigW for parameters not modified (only dwStartType changes).
        unsafe {
            let handle = OpenServiceW(scm.as_raw(), name_w.as_ptr(), SERVICE_CHANGE_CONFIG);
            if handle.is_null() {
                return Err(GetLastError());
            }
            let service = ScHandleGuard::from_raw_handle(handle);
            if ChangeServiceConfigW(
                service.as_raw(),
                SERVICE_NO_CHANGE,
                start_type,
                SERVICE_NO_CHANGE,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            ) == 0
            {
                return Err(GetLastError());
            }
            Ok(())
        }
    }
}

/// High-level, object-safe privileged service operations for `app-service` and the setup helper.
/// All methods validate the service name and surface typed [`ServiceError`] values.
pub trait PrivilegedServiceManager: Send + Sync {
    fn query_status(&self, service_name: &str) -> Result<Option<ServiceStatusInfo>, ServiceError>;
    fn query_config(&self, service_name: &str) -> Result<Option<ServiceConfigInfo>, ServiceError>;
    fn start_service(&self, service_name: &str) -> Result<StartOutcome, ServiceError>;
    fn stop_service(&self, service_name: &str) -> Result<StopOutcome, ServiceError>;
    fn change_service_start_type(
        &self,
        service_name: &str,
        start_type: ServiceStartType,
    ) -> Result<(), ServiceError>;
}

impl<T: ScmBackend + Send + Sync> PrivilegedServiceManager for T {
    fn query_status(&self, service_name: &str) -> Result<Option<ServiceStatusInfo>, ServiceError> {
        validate_service_name(service_name)?;
        match self.query_service_status(service_name) {
            Ok(info) => Ok(Some(info)),
            Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => Ok(None),
            Err(code) => Err(ServiceError::Os {
                operation: "QueryServiceStatusEx",
                code,
            }),
        }
    }

    fn query_config(&self, service_name: &str) -> Result<Option<ServiceConfigInfo>, ServiceError> {
        validate_service_name(service_name)?;
        match self.query_service_config(service_name) {
            Ok(config) => Ok(Some(config)),
            Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => Ok(None),
            Err(code) => Err(ServiceError::Os {
                operation: "QueryServiceConfigW",
                code,
            }),
        }
    }

    fn start_service(&self, service_name: &str) -> Result<StartOutcome, ServiceError> {
        validate_service_name(service_name)?;
        match self.start_service(service_name) {
            Ok(()) => Ok(StartOutcome::Started),
            Err(code) if code == ERROR_SERVICE_ALREADY_RUNNING => Ok(StartOutcome::AlreadyRunning),
            Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => Err(ServiceError::NotInstalled),
            Err(code) => Err(ServiceError::Os {
                operation: "StartServiceW",
                code,
            }),
        }
    }

    fn stop_service(&self, service_name: &str) -> Result<StopOutcome, ServiceError> {
        stop_service_with(self, service_name)
    }

    fn change_service_start_type(
        &self,
        service_name: &str,
        start_type: ServiceStartType,
    ) -> Result<(), ServiceError> {
        change_service_start_type_with(self, service_name, start_type)
    }
}

/// Changes a service's start type on the live Windows SCM backend.
pub fn change_service_start_type(
    service_name: &str,
    start_type: ServiceStartType,
) -> Result<(), ServiceError> {
    change_service_start_type_with(&WindowsScmBackend, service_name, start_type)
}

pub fn change_service_start_type_with<B: ScmBackend + ?Sized>(
    backend: &B,
    service_name: &str,
    start_type: ServiceStartType,
) -> Result<(), ServiceError> {
    validate_service_name(service_name)?;
    match backend.set_service_start_type(service_name, start_type.as_win32()) {
        Ok(()) => Ok(()),
        Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => Err(ServiceError::NotInstalled),
        Err(code) => Err(ServiceError::Os {
            operation: "ChangeServiceConfigW(start_type)",
            code,
        }),
    }
}

fn bounded_wide_in_buffer(ptr: *const u16, buf_start: usize, buf_end: usize) -> Option<String> {
    let addr = ptr as usize;
    if ptr.is_null()
        || !addr.is_multiple_of(std::mem::align_of::<u16>())
        || addr < buf_start
        || addr >= buf_end
    {
        return None;
    }
    let max_units = ((buf_end - addr) / size_of::<u16>()).min(32768);
    let mut units = Vec::with_capacity(max_units.min(256));
    for i in 0..max_units {
        // SAFETY: addr (ptr) was checked non-null, 2-byte aligned and in [buf_start, buf_end); max_units = min((buf_end-addr)/2, 32768)
        // bounds every i in 0..max_units so ptr.add(i) is within the live buf allocation and u16-aligned for read().
        let unit = unsafe { ptr.add(i).read() };
        if unit == 0 {
            return String::from_utf16(&units).ok();
        }
        units.push(unit);
    }
    None
}

/// Verifies that an existing SCM registration points to the exact fixed quoted binary path (and
/// OWN_PROCESS type) and that its executable still passes path/ACL/reparse/SHA-256 verification.
pub fn verify_registered_service_with<B: ScmBackend + ?Sized, V: ServiceBinaryVerifier + ?Sized>(
    backend: &B,
    verifier: &V,
    service_name: &str,
    target: &ServiceTargetSpec,
) -> Result<(), ServiceError> {
    validate_service_name(service_name)?;
    let expected_quoted = target.expected_bin_path_quoted()?;
    let config = match backend.query_service_config(service_name) {
        Ok(config) => config,
        Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => {
            return Err(ServiceError::NotInstalled);
        }
        Err(code) => {
            return Err(ServiceError::Os {
                operation: "QueryServiceConfigW",
                code,
            });
        }
    };
    if config.service_type != SERVICE_WIN32_OWN_PROCESS {
        return Err(ServiceError::InvalidServiceConfig(
            "registered service is not SERVICE_WIN32_OWN_PROCESS",
        ));
    }
    if config.binary_path != expected_quoted {
        return Err(ServiceError::RegistrationMismatch {
            expected: expected_quoted,
            actual: config.binary_path,
        });
    }
    verifier
        .verify_service_executable(&target.exe)
        .map_err(ServiceError::BinaryRejected)
}

pub fn install_service_with<B: ScmBackend + ?Sized, V: ServiceBinaryVerifier + ?Sized>(
    backend: &B,
    verifier: &V,
    request: &ServiceInstallRequest,
) -> Result<InstallOutcome, ServiceError> {
    validate_service_name(&request.service_name)?;
    if request.display_name.is_empty() || request.display_name.contains('\0') {
        return Err(ServiceError::InvalidDisplayName("empty or contains NUL"));
    }
    verifier
        .verify_service_executable(&request.exe)
        .map_err(ServiceError::BinaryRejected)?;
    let target = ServiceTargetSpec::from(request);
    let binary_path_quoted = target.expected_bin_path_quoted()?;
    let params = CreateServiceParams {
        service_name: request.service_name.clone(),
        display_name: request.display_name.clone(),
        binary_path_quoted,
        start_type: request.start_type.as_win32(),
    };
    match backend.create_service(&params) {
        Ok(()) => {
            verify_registered_service_with(backend, verifier, &request.service_name, &target)?;
            Ok(InstallOutcome::Installed)
        }
        Err(code) if code == ERROR_SERVICE_EXISTS => {
            verify_registered_service_with(backend, verifier, &request.service_name, &target)?;
            Ok(InstallOutcome::AlreadyInstalled)
        }
        Err(code) => Err(ServiceError::Os {
            operation: "CreateServiceW",
            code,
        }),
    }
}

pub fn start_service_with<B: ScmBackend + ?Sized, V: ServiceBinaryVerifier + ?Sized>(
    backend: &B,
    verifier: &V,
    service_name: &str,
    target: &ServiceTargetSpec,
) -> Result<StartOutcome, ServiceError> {
    // Must pass config identity and binary/hash verification before StartServiceW can be called.
    verify_registered_service_with(backend, verifier, service_name, target)?;
    match backend.start_service(service_name) {
        Ok(()) => Ok(StartOutcome::Started),
        Err(code) if code == ERROR_SERVICE_ALREADY_RUNNING => Ok(StartOutcome::AlreadyRunning),
        Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => Err(ServiceError::NotInstalled),
        Err(code) => Err(ServiceError::Os {
            operation: "StartServiceW",
            code,
        }),
    }
}

pub fn stop_service_with<B: ScmBackend + ?Sized>(
    backend: &B,
    service_name: &str,
) -> Result<StopOutcome, ServiceError> {
    validate_service_name(service_name)?;
    match backend.stop_service(service_name) {
        Ok(()) => Ok(StopOutcome::StopRequested),
        Err(code) if code == ERROR_SERVICE_NOT_ACTIVE => Ok(StopOutcome::AlreadyStopped),
        Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => Err(ServiceError::NotInstalled),
        Err(code) if code == ERROR_SERVICE_CANNOT_ACCEPT_CTRL => {
            Err(ServiceError::CannotAcceptControl)
        }
        Err(code) => Err(ServiceError::Os {
            operation: "ControlService(STOP)",
            code,
        }),
    }
}

pub fn query_service_status_with<B: ScmBackend + ?Sized>(
    backend: &B,
    service_name: &str,
) -> Result<Option<ServiceStatusInfo>, ServiceError> {
    validate_service_name(service_name)?;
    match backend.query_service_status(service_name) {
        Ok(info) => Ok(Some(info)),
        Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => Ok(None),
        Err(code) => Err(ServiceError::Os {
            operation: "QueryServiceStatusEx",
            code,
        }),
    }
}

pub fn uninstall_service_with<B: ScmBackend + ?Sized>(
    backend: &B,
    service_name: &str,
) -> Result<UninstallOutcome, ServiceError> {
    validate_service_name(service_name)?;
    match backend.delete_service(service_name) {
        Ok(()) => {}
        Err(code) if code == ERROR_SERVICE_MARKED_FOR_DELETE => {}
        Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => {
            return Ok(UninstallOutcome::NotInstalled);
        }
        Err(code) => {
            return Err(ServiceError::Os {
                operation: "DeleteService",
                code,
            });
        }
    }

    // DeleteService marks for deletion; removal completes only once stopped and handles closed.
    // Never report completion unless a subsequent status query proves the entry is gone.
    match backend.query_service_status(service_name) {
        Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => Ok(UninstallOutcome::Removed),
        Ok(info) => Ok(UninstallOutcome::DeletionPending {
            state: Some(info.state),
            process_id: info.process_id,
        }),
        Err(_) => Ok(UninstallOutcome::DeletionPending {
            state: None,
            process_id: 0,
        }),
    }
}

pub fn install_service(request: &ServiceInstallRequest) -> Result<InstallOutcome, ServiceError> {
    let paths = ServicePaths::discover().map_err(ServiceError::PathDiscovery)?;
    let verifier = ProtectedBinaryVerifier {
        paths,
        expected_sha256: request.expected_sha256.clone(),
    };
    install_service_with(&WindowsScmBackend, &verifier, request)
}

pub fn start_service(expected_sha256: &str) -> Result<StartOutcome, ServiceError> {
    let paths = ServicePaths::discover().map_err(ServiceError::PathDiscovery)?;
    let target = ServiceTargetSpec::new(paths.service_exe, expected_sha256);
    start_service_target(&target)
}

pub fn start_service_target(target: &ServiceTargetSpec) -> Result<StartOutcome, ServiceError> {
    let paths = ServicePaths::discover().map_err(ServiceError::PathDiscovery)?;
    let verifier = ProtectedBinaryVerifier {
        paths,
        expected_sha256: target.expected_sha256.clone(),
    };
    start_service_with(&WindowsScmBackend, &verifier, SERVICE_NAME, target)
}

pub fn stop_service() -> Result<StopOutcome, ServiceError> {
    stop_service_with(&WindowsScmBackend, SERVICE_NAME)
}

pub fn service_status() -> Result<Option<ServiceStatusInfo>, ServiceError> {
    query_service_status_with(&WindowsScmBackend, SERVICE_NAME)
}

pub fn uninstall_service() -> Result<UninstallOutcome, ServiceError> {
    uninstall_service_with(&WindowsScmBackend, SERVICE_NAME)
}
