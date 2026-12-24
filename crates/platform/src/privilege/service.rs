use std::fmt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_EXISTS, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, GetLastError,
};
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_STOP,
    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::Services::{
    SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_STOPPED,
};

use super::path::{PathBoundaryError, ServiceBinaryKind, ServicePaths, validate_service_binary};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallOutcome {
    Uninstalled,
    MarkedForDeletion,
    NotInstalled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    InvalidServiceName(&'static str),
    InvalidDisplayName(&'static str),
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

/// SCM seam: production uses WindowsScmBackend; tests inject recording/mock backends so no real
/// service is ever installed, started, stopped or deleted.
pub trait ScmBackend {
    fn create_service(&self, params: &CreateServiceParams) -> Result<(), u32>;
    fn start_service(&self, service_name: &str) -> Result<(), u32>;
    fn stop_service(&self, service_name: &str) -> Result<(), u32>;
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatusInfo, u32>;
    fn delete_service(&self, service_name: &str) -> Result<(), u32>;
}

pub struct WindowsScmBackend;

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn open_sc_manager(access: u32) -> Result<ScHandleGuard, u32> {
    unsafe {
        let handle = OpenSCManagerW(ptr::null(), ptr::null(), access);
        if handle.is_null() {
            return Err(GetLastError());
        }
        Ok(ScHandleGuard(handle))
    }
}

fn open_service(
    manager: &ScHandleGuard,
    service_name: &str,
    access: u32,
) -> Result<ScHandleGuard, u32> {
    let name_w = super::acl::wide_null(service_name);
    unsafe {
        let handle = OpenServiceW(manager.0, name_w.as_ptr(), access);
        if handle.is_null() {
            return Err(GetLastError());
        }
        Ok(ScHandleGuard(handle))
    }
}

impl ScmBackend for WindowsScmBackend {
    fn create_service(&self, params: &CreateServiceParams) -> Result<(), u32> {
        let scm = open_sc_manager(SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT)?;
        let name_w = super::acl::wide_null(&params.service_name);
        let display_w = super::acl::wide_null(&params.display_name);
        let bin_w = super::acl::wide_null(&params.binary_path_quoted);
        unsafe {
            let handle = CreateServiceW(
                scm.0,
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
            drop(ScHandleGuard(handle));
            Ok(())
        }
    }

    fn start_service(&self, service_name: &str) -> Result<(), u32> {
        let scm = open_sc_manager(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, service_name, SERVICE_START | SERVICE_QUERY_STATUS)?;
        unsafe {
            if StartServiceW(service.0, 0, ptr::null()) == 0 {
                return Err(GetLastError());
            }
        }
        Ok(())
    }

    fn stop_service(&self, service_name: &str) -> Result<(), u32> {
        let scm = open_sc_manager(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, service_name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
        unsafe {
            let mut status = std::mem::zeroed();
            if ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) == 0 {
                return Err(GetLastError());
            }
        }
        Ok(())
    }

    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatusInfo, u32> {
        let scm = open_sc_manager(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, service_name, SERVICE_QUERY_STATUS)?;
        unsafe {
            let mut raw: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut needed = 0u32;
            if QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&mut raw as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            ) == 0
            {
                return Err(GetLastError());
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
        unsafe {
            if DeleteService(service.0) == 0 {
                return Err(GetLastError());
            }
        }
        Ok(())
    }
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
    let binary_path_quoted =
        super::elevation::quote_executable_command(&request.exe, &request.arguments)
            .map_err(ServiceError::Elevation)?;
    let params = CreateServiceParams {
        service_name: request.service_name.clone(),
        display_name: request.display_name.clone(),
        binary_path_quoted,
        start_type: request.start_type.as_win32(),
    };
    match backend.create_service(&params) {
        Ok(()) => Ok(InstallOutcome::Installed),
        Err(code) if code == ERROR_SERVICE_EXISTS => Ok(InstallOutcome::AlreadyInstalled),
        Err(code) => Err(ServiceError::Os {
            operation: "CreateServiceW",
            code,
        }),
    }
}

pub fn start_service_with<B: ScmBackend + ?Sized>(
    backend: &B,
    service_name: &str,
) -> Result<StartOutcome, ServiceError> {
    validate_service_name(service_name)?;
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
        Ok(()) => Ok(UninstallOutcome::Uninstalled),
        Err(code) if code == ERROR_SERVICE_MARKED_FOR_DELETE => {
            Ok(UninstallOutcome::MarkedForDeletion)
        }
        Err(code) if code == ERROR_SERVICE_DOES_NOT_EXIST => Ok(UninstallOutcome::NotInstalled),
        Err(code) => Err(ServiceError::Os {
            operation: "DeleteService",
            code,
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

pub fn start_service() -> Result<StartOutcome, ServiceError> {
    start_service_with(&WindowsScmBackend, SERVICE_NAME)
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
