mod pinned;
mod validate;

use super::acl::{
    AclSnapshot, AclTarget, LocalSecurityDescriptor, ProtectedAclPolicy, SecurityDescriptorError,
    apply_file_handle_dacl, apply_file_handle_owner_and_dacl, evaluate_os_ancestor_acl,
    evaluate_program_data_root_acl, evaluate_protected_acl, is_strict_sid_string,
    read_file_handle_acl,
};
use crate::windows::{HandleGuard, is_valid_handle, wide_null};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::{GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW,
    GetFileInformationByHandle, GetFileSizeEx, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
    READ_CONTROL, ReadFile, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath,
};
use windows_sys::core::{GUID, PWSTR};

pub const SERVICE_PRODUCT_DIR: &str = "gpui-proxy";
pub const SERVICE_SUBDIR: &str = "service";
pub const SERVICE_EXE_FILE: &str = "gpui-proxy-service.exe";
pub const CORE_EXE_FILE: &str = "mihomo.exe";

pub use pinned::{
    PinnedFile, apply_protected_acl_by_handle, open_pinned_directory, open_pinned_file,
    read_verified_protected_file, validate_ancestor_chain_by_handle,
    validate_protected_directory_acl, validate_service_binary,
};
pub use validate::{
    ProtectedRootKind, ancestor_paths_through, evaluate_ancestor_chain,
    evaluate_ancestor_chain_with_policy, is_user_writable_location, is_valid_sha256_hex,
    paths_lexically_equal, sha256_file, sha256_hex, validate_absolute_disk_path,
    verify_no_reparse_points, verify_sha256_hex,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePaths {
    pub program_files_root: PathBuf,
    pub program_data_root: PathBuf,
    pub app_dir: PathBuf,
    pub install_dir: PathBuf,
    pub service_exe: PathBuf,
    pub core_exe: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub providers_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub settings_file: PathBuf,
}

impl ServicePaths {
    pub fn from_roots(
        program_files: &Path,
        program_data: &Path,
    ) -> Result<Self, PathBoundaryError> {
        validate_absolute_disk_path(program_files)?;
        validate_absolute_disk_path(program_data)?;
        let app_dir = program_files.join(SERVICE_PRODUCT_DIR);
        let install_dir = app_dir.join(SERVICE_SUBDIR);
        let data_root = program_data.join(SERVICE_PRODUCT_DIR);
        let data_dir = data_root.join(SERVICE_SUBDIR);
        Ok(Self {
            service_exe: install_dir.join(SERVICE_EXE_FILE),
            core_exe: install_dir.join(CORE_EXE_FILE),
            runtime_dir: data_dir.join("runtime"),
            providers_dir: data_dir.join("providers"),
            logs_dir: data_dir.join("logs"),
            settings_file: data_dir.join("settings.json"),
            program_files_root: program_files.to_path_buf(),
            program_data_root: program_data.to_path_buf(),
            app_dir,
            install_dir,
            data_dir,
        })
    }

    /// Discovers `%ProgramFiles%` and `%ProgramData%` via `SHGetKnownFolderPath` so untrusted
    /// process environment variables cannot redirect privileged service paths.
    pub fn discover() -> Result<Self, PathBoundaryError> {
        let pf = known_folder_path(&FOLDERID_ProgramFiles)?;
        let pd = known_folder_path(&FOLDERID_ProgramData)?;
        Self::from_roots(&pf, &pd)
    }
}

fn known_folder_path(rfid: &GUID) -> Result<PathBuf, PathBoundaryError> {
    struct CoTaskMemPath(PWSTR);
    impl Drop for CoTaskMemPath {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: pointer was allocated by SHGetKnownFolderPath and is owned solely by this guard (freed once).
                unsafe { CoTaskMemFree(self.0 as *const std::ffi::c_void) };
            }
        }
    }
    // SAFETY: known folder GUID pointer is static and out slot is a valid stack pointer wrapped in RAII CoTaskMem guard.
    unsafe {
        let mut raw: PWSTR = ptr::null_mut();
        let hr = SHGetKnownFolderPath(rfid, 0, ptr::null_mut(), &mut raw);
        if hr < 0 || raw.is_null() {
            return Err(PathBoundaryError::Io {
                operation: "SHGetKnownFolderPath",
                code: hr as u32,
            });
        }
        let guard = CoTaskMemPath(raw);
        let mut units = Vec::with_capacity(260);
        let mut len = 0usize;
        while len < 32768 {
            let unit = *guard.0.add(len);
            if unit == 0 {
                break;
            }
            units.push(unit);
            len += 1;
        }
        if len == 32768 {
            return Err(PathBoundaryError::Io {
                operation: "SHGetKnownFolderPath(length)",
                code: 122,
            });
        }
        let text = String::from_utf16(&units).map_err(|_| PathBoundaryError::NonUtf8Path)?;
        let path = PathBuf::from(text);
        validate_absolute_disk_path(&path)?;
        Ok(path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceBinaryKind {
    ServiceExecutable,
    CoreExecutable,
}

impl ServiceBinaryKind {
    pub fn file_name(self) -> &'static str {
        match self {
            Self::ServiceExecutable => SERVICE_EXE_FILE,
            Self::CoreExecutable => CORE_EXE_FILE,
        }
    }

    pub fn expected_path(self, paths: &ServicePaths) -> PathBuf {
        paths.install_dir.join(self.file_name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathBoundaryError {
    NotAbsoluteDiskPath(String),
    UnsafePathSegment(String),
    NonUtf8Path,
    PathMismatch {
        expected: PathBuf,
        actual: PathBuf,
    },
    UserWritableLocation(PathBuf),
    ReparsePoint(PathBuf),
    CanonicalPathMismatch {
        expected: PathBuf,
        resolved: String,
    },
    ReplacedDuringValidation(PathBuf),
    NotFound(PathBuf),
    InvalidHashFormat,
    HashMismatch {
        expected: String,
        actual: String,
    },
    FileTooLarge {
        path: PathBuf,
        size: u64,
        limit: usize,
    },
    OutsideTrustedRoot {
        path: PathBuf,
        root: PathBuf,
    },
    Io {
        operation: &'static str,
        code: u32,
    },
    Acl(SecurityDescriptorError),
    AclViolation(super::acl::AclViolation),
}

impl fmt::Display for PathBoundaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsoluteDiskPath(p) => write!(f, "not an absolute local drive path: {p}"),
            Self::UnsafePathSegment(seg) => write!(f, "unsafe path segment: {seg}"),
            Self::NonUtf8Path => write!(f, "path is not valid UTF-8"),
            Self::PathMismatch { expected, actual } => write!(
                f,
                "path {} does not match fixed service path {}",
                actual.display(),
                expected.display()
            ),
            Self::UserWritableLocation(p) => {
                write!(f, "path is under a user-writable root: {}", p.display())
            }
            Self::ReparsePoint(p) => write!(f, "reparse point is not allowed: {}", p.display()),
            Self::CanonicalPathMismatch { expected, resolved } => write!(
                f,
                "resolved path {resolved} differs from expected {}",
                expected.display()
            ),
            Self::ReplacedDuringValidation(p) => {
                write!(f, "path was replaced during validation: {}", p.display())
            }
            Self::NotFound(p) => write!(f, "path component does not exist: {}", p.display()),
            Self::InvalidHashFormat => write!(f, "expected SHA-256 must be 64 hex characters"),
            Self::HashMismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
            }
            Self::FileTooLarge { path, size, limit } => write!(
                f,
                "file {} size {size} exceeds maximum {limit} bytes",
                path.display()
            ),
            Self::OutsideTrustedRoot { path, root } => write!(
                f,
                "path {} is outside trusted root {}",
                path.display(),
                root.display()
            ),
            Self::Io { operation, code } => write!(f, "{operation} failed with OS error {code}"),
            Self::Acl(err) => write!(f, "ACL read failed: {err}"),
            Self::AclViolation(err) => write!(f, "ACL rejected: {err}"),
        }
    }
}

impl std::error::Error for PathBoundaryError {}

impl From<SecurityDescriptorError> for PathBoundaryError {
    fn from(value: SecurityDescriptorError) -> Self {
        Self::Acl(value)
    }
}

impl From<super::acl::AclViolation> for PathBoundaryError {
    fn from(value: super::acl::AclViolation) -> Self {
        Self::AclViolation(value)
    }
}
