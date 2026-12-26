use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr;

use sha2::{Digest, Sha256};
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

use crate::windows::{HandleGuard, is_valid_handle, wide_null};

use super::acl::{
    AclSnapshot, AclTarget, LocalSecurityDescriptor, ProtectedAclPolicy, SecurityDescriptorError,
    apply_file_handle_dacl, apply_file_handle_owner_and_dacl, evaluate_os_ancestor_acl,
    evaluate_program_data_root_acl, evaluate_protected_acl, is_strict_sid_string,
    read_file_handle_acl,
};

pub const SERVICE_PRODUCT_DIR: &str = "gpui-proxy";
pub const SERVICE_SUBDIR: &str = "service";
pub const SERVICE_EXE_FILE: &str = "gpui-proxy-service.exe";
pub const CORE_EXE_FILE: &str = "mihomo.exe";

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

/// Lexical validation: drive-letter absolute path, backslash/redundant separator normalization,
/// no `..`/`.` segments, no trailing dots/spaces, no ADS colons or quotes, no UNC/device prefixes.
pub fn validate_absolute_disk_path(path: &Path) -> Result<(), PathBoundaryError> {
    let raw = path.to_str().ok_or(PathBoundaryError::NonUtf8Path)?;
    if raw.contains('\0') || raw.len() < 3 {
        return Err(PathBoundaryError::NotAbsoluteDiskPath(raw.to_string()));
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err(PathBoundaryError::NotAbsoluteDiskPath(raw.to_string()));
    }
    if !matches!(
        path.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::Disk(_))
    ) {
        return Err(PathBoundaryError::NotAbsoluteDiskPath(raw.to_string()));
    }
    let rest = &raw[3..];
    if rest.is_empty() {
        return Ok(());
    }
    for segment in rest.split(['\\', '/']) {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.ends_with('.')
            || segment.ends_with(' ')
            || segment.contains([':', '"', '*', '<', '>', '|'])
            || segment.chars().any(|c| c.is_control())
        {
            return Err(PathBoundaryError::UnsafePathSegment(segment.to_string()));
        }
    }
    Ok(())
}

fn normalized_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub fn paths_lexically_equal(a: &Path, b: &Path) -> bool {
    normalized_key(a) == normalized_key(b)
}

pub fn is_user_writable_location(path: &Path) -> bool {
    let key = normalized_key(path);
    ["APPDATA", "LOCALAPPDATA", "USERPROFILE", "TEMP", "TMP"]
        .into_iter()
        .filter_map(std::env::var_os)
        .filter_map(|v| v.into_string().ok())
        .any(|root| {
            let root_key = normalized_key(Path::new(&root));
            !root_key.is_empty()
                && (key == root_key
                    || key
                        .strip_prefix(&root_key)
                        .is_some_and(|rest| rest.starts_with('\\')))
        })
}

pub fn verify_no_reparse_points(path: &Path) -> Result<(), PathBoundaryError> {
    validate_absolute_disk_path(path)?;
    let raw = path.to_string_lossy().replace('/', "\\");
    let drive_root = PathBuf::from(&raw[..3]);
    check_reparse_attr(&drive_root)?;
    let rest = &raw[3..];
    let mut current = drive_root;
    if !rest.is_empty() {
        for segment in rest.split('\\') {
            current.push(segment);
            check_reparse_attr(&current)?;
        }
    }
    verify_final_handle_path(path)
}

fn path_wide_null(path: &Path) -> Result<Vec<u16>, PathBoundaryError> {
    wide_null(path.as_os_str())
        .map_err(|_| PathBoundaryError::UnsafePathSegment("path contains NUL".to_string()))
}

fn check_reparse_attr(path: &Path) -> Result<(), PathBoundaryError> {
    let wide = path_wide_null(path)?;
    // SAFETY: wide is NUL-terminated and alive for the call; GetFileAttributesW is read-only.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(PathBoundaryError::NotFound(path.to_path_buf()));
    }
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(PathBoundaryError::ReparsePoint(path.to_path_buf()));
    }
    Ok(())
}

fn verify_final_handle_path(path: &Path) -> Result<(), PathBoundaryError> {
    let wide = path_wide_null(path)?;
    // SAFETY: wide is NUL-terminated and alive for the call; handle wrapped in HandleGuard immediately.
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        );
        if !is_valid_handle(handle) {
            return Err(PathBoundaryError::Io {
                operation: "CreateFileW(attributes)",
                code: GetLastError(),
            });
        }
        // SAFETY: CreateFileW returned a valid open file handle not owned elsewhere; ownership transferred immediately to HandleGuard.
        let guard = HandleGuard::from_raw_handle(handle);
        let resolved = final_path_for_handle(guard.as_raw())?;
        if !paths_lexically_equal(Path::new(&resolved), path) {
            return Err(PathBoundaryError::CanonicalPathMismatch {
                expected: path.to_path_buf(),
                resolved,
            });
        }
        Ok(())
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

pub fn sha256_file(path: &Path) -> Result<String, PathBoundaryError> {
    let mut file = File::open(path).map_err(|err| PathBoundaryError::Io {
        operation: "File::open",
        code: err.raw_os_error().unwrap_or(0) as u32,
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| PathBoundaryError::Io {
                operation: "File::read",
                code: err.raw_os_error().unwrap_or(0) as u32,
            })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

pub fn verify_sha256_hex(path: &Path, expected_hex: &str) -> Result<(), PathBoundaryError> {
    if !is_valid_sha256_hex(expected_hex) {
        return Err(PathBoundaryError::InvalidHashFormat);
    }
    let actual = sha256_file(path)?;
    if actual.eq_ignore_ascii_case(expected_hex) {
        Ok(())
    } else {
        Err(PathBoundaryError::HashMismatch {
            expected: expected_hex.to_ascii_lowercase(),
            actual,
        })
    }
}

pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn validate_protected_directory_acl(
    dir: &Path,
    policy: ProtectedAclPolicy,
) -> Result<(), PathBoundaryError> {
    let pinned = open_pinned_handle(dir, 0, true)?;
    // SAFETY: handle comes from a live pinned File/handle guard with READ_CONTROL access and stays open for the call.
    let snapshot = unsafe { read_file_handle_acl(pinned.handle()) }?;
    evaluate_protected_acl(&snapshot, policy, AclTarget::Directory)?;
    Ok(())
}

/// Lists every ancestor directory from the drive root (`C:\`) through `install_dir` inclusive.
pub fn ancestor_paths_through(install_dir: &Path) -> Result<Vec<PathBuf>, PathBoundaryError> {
    validate_absolute_disk_path(install_dir)?;
    let raw = install_dir.to_string_lossy().replace('/', "\\");
    let mut out = vec![PathBuf::from(&raw[..3])];
    let mut current = PathBuf::from(&raw[..3]);
    if raw.len() > 3 {
        for segment in raw[3..].split('\\') {
            current.push(segment);
            out.push(current.clone());
        }
    }
    Ok(out)
}

fn is_strictly_under(path: &Path, root: &Path) -> bool {
    let p = normalized_key(path);
    let r = normalized_key(root);
    !r.is_empty() && p.len() > r.len() && p.starts_with(&r) && p.as_bytes()[r.len()] == b'\\'
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedRootKind {
    ProgramFiles,
    ProgramData,
}

/// Pure ancestor ACL policy: `program_files_root` itself and its parents use the OS-root policy,
/// while every directory strictly below `program_files_root` through `install_dir` must satisfy
/// the strict service-directory policy (admin/SYSTEM owner, protected DACL, no untrusted writers).
pub fn evaluate_ancestor_chain(
    chain: &[(PathBuf, AclSnapshot)],
    program_files_root: &Path,
) -> Result<(), PathBoundaryError> {
    evaluate_ancestor_chain_with_policy(
        chain,
        program_files_root,
        ProtectedRootKind::ProgramFiles,
        ProtectedAclPolicy::default(),
    )
}

pub fn evaluate_ancestor_chain_with_policy(
    chain: &[(PathBuf, AclSnapshot)],
    trusted_root: &Path,
    root_kind: ProtectedRootKind,
    dir_policy: ProtectedAclPolicy,
) -> Result<(), PathBoundaryError> {
    for (dir, snapshot) in chain {
        if is_strictly_under(dir, trusted_root) {
            evaluate_protected_acl(snapshot, dir_policy, AclTarget::Directory)?;
        } else if root_kind == ProtectedRootKind::ProgramData
            && paths_lexically_equal(dir, trusted_root)
        {
            evaluate_program_data_root_acl(snapshot)?;
        } else {
            evaluate_os_ancestor_acl(snapshot)?;
        }
    }
    Ok(())
}

fn final_path_for_handle(handle: HANDLE) -> Result<String, PathBoundaryError> {
    // SAFETY: internal callers pass handles from live File/HandleGuard owners still alive for the call.
    unsafe { crate::windows::final_path_for_handle(handle) }.map_err(|err| PathBoundaryError::Io {
        operation: "GetFinalPathNameByHandleW",
        code: err.raw_os_error().unwrap_or(0) as u32,
    })
}
/// A file or directory object pinned open on one kernel handle with reparse and canonical-path
/// checks already applied. All ACL/security operations use this exact handle, avoiding path TOCTOU.
pub struct PinnedFile {
    file: File,
    info: BY_HANDLE_FILE_INFORMATION,
}

impl PinnedFile {
    pub fn handle(&self) -> HANDLE {
        self.file.as_raw_handle()
    }

    pub fn as_file(&self) -> &File {
        &self.file
    }

    pub fn into_file(self) -> File {
        self.file
    }
}

impl std::os::windows::io::AsRawHandle for PinnedFile {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.file.as_raw_handle()
    }
}

pub fn open_pinned_directory(
    path: &Path,
    desired_access: u32,
) -> Result<PinnedFile, PathBoundaryError> {
    open_pinned_handle(path, desired_access, true)
}

pub fn open_pinned_file(path: &Path, desired_access: u32) -> Result<PinnedFile, PathBoundaryError> {
    open_pinned_handle(path, desired_access, false)
}

/// Opens and pins the object itself with `FILE_FLAG_OPEN_REPARSE_POINT` so the reparse check, ACL,
/// final path and (for binaries) content hash all refer to one file object.
fn open_pinned_handle(
    path: &Path,
    desired_access: u32,
    expect_directory: bool,
) -> Result<PinnedFile, PathBoundaryError> {
    validate_absolute_disk_path(path)?;
    let wide = path_wide_null(path)?;
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
    if expect_directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    }
    // SAFETY: wide is NUL-terminated and alive for CreateFileW; null security attributes and null template handle are valid
    // inputs; on success `raw` is a fresh non-null file/directory handle owned exclusively via File::from_raw_handle (closed once
    // when `file` drops); GetFileInformationByHandle writes into stack `info` and final_path_for_handle only borrows the open handle.
    unsafe {
        let raw = CreateFileW(
            wide.as_ptr(),
            desired_access | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null_mut(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        );
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            let code = GetLastError();
            return Err(if code == 2 || code == 3 {
                PathBoundaryError::NotFound(path.to_path_buf())
            } else {
                PathBoundaryError::Io {
                    operation: "CreateFileW(pinned)",
                    code,
                }
            });
        }
        let file = File::from_raw_handle(raw);
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(file.as_raw_handle(), &mut info) == 0 {
            return Err(PathBoundaryError::Io {
                operation: "GetFileInformationByHandle",
                code: GetLastError(),
            });
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(PathBoundaryError::ReparsePoint(path.to_path_buf()));
        }
        let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if is_dir != expect_directory {
            return Err(PathBoundaryError::Io {
                operation: "pinned object type mismatch",
                code: 267,
            });
        }
        let handle = file.as_raw_handle();
        let resolved = final_path_for_handle(handle)?;
        if resolved.starts_with(r"\\?\UNC") || !paths_lexically_equal(Path::new(&resolved), path) {
            return Err(PathBoundaryError::CanonicalPathMismatch {
                expected: path.to_path_buf(),
                resolved,
            });
        }
        Ok(PinnedFile { file, info })
    }
}

/// Verifies every ancestor directory from drive root through `target_dir` using pinned handles:
/// reparse and canonical-path checks per handle, OS/ProgramData root policy on ancestors up to
/// `trusted_root`, and strict protected DACL/owner policy below `trusted_root`. All handles stay
/// pinned until checks complete and `target_dir` identity is re-confirmed.
pub fn validate_ancestor_chain_by_handle(
    target_dir: &Path,
    trusted_root: &Path,
    root_kind: ProtectedRootKind,
    policy: ProtectedAclPolicy,
) -> Result<(), PathBoundaryError> {
    validate_absolute_disk_path(target_dir)?;
    validate_absolute_disk_path(trusted_root)?;
    if !paths_lexically_equal(target_dir, trusted_root)
        && !is_strictly_under(target_dir, trusted_root)
    {
        return Err(PathBoundaryError::OutsideTrustedRoot {
            path: target_dir.to_path_buf(),
            root: trusted_root.to_path_buf(),
        });
    }

    let mut pinned_dirs: Vec<PinnedFile> = Vec::new();
    let mut chain: Vec<(PathBuf, AclSnapshot)> = Vec::new();
    for dir in ancestor_paths_through(target_dir)? {
        let pinned = open_pinned_handle(&dir, 0, true)?;
        // SAFETY: pinned.handle() is a borrowed handle from live `pinned` File (retained in `pinned_dirs`) with READ_CONTROL access;
        // read_file_handle_acl borrows the handle read-only and manages returned security info via its own LocalFreeGuard.
        let snapshot = unsafe { read_file_handle_acl(pinned.handle()) }?;
        chain.push((dir, snapshot));
        pinned_dirs.push(pinned);
    }
    evaluate_ancestor_chain_with_policy(&chain, trusted_root, root_kind, policy)?;

    if let Some(last) = pinned_dirs.last() {
        let reopen = open_pinned_handle(target_dir, FILE_READ_ATTRIBUTES, true)?;
        if !same_file_identity(&last.info, &reopen.info) {
            return Err(PathBoundaryError::ReplacedDuringValidation(
                target_dir.to_path_buf(),
            ));
        }
    }
    Ok(())
}

/// Sets a protected DACL (and optionally owner SID) on a pinned handle and re-verifies the ACL from
/// the same handle with `policy`. Candidate SDDL and expected owner are parsed and pre-checked
/// against `policy` before any `SetSecurityInfo` call so invalid inputs cause zero modification.
/// Requires `WRITE_DAC` (and `WRITE_OWNER` when setting `owner_sid`).
pub fn apply_protected_acl_by_handle(
    path: &Path,
    dacl_sddl: &str,
    owner_sid: Option<&str>,
    policy: ProtectedAclPolicy,
    target: AclTarget,
) -> Result<(), PathBoundaryError> {
    if let Some(owner) = owner_sid
        && !is_strict_sid_string(owner)
    {
        return Err(PathBoundaryError::Acl(SecurityDescriptorError::InvalidSid));
    }
    let candidate_sd = LocalSecurityDescriptor::from_sddl(dacl_sddl)?;
    let mut candidate_snapshot = candidate_sd.snapshot()?;
    if candidate_sd.dacl_ptr().is_err() {
        candidate_snapshot.dacl_present = false;
    }

    let mut access = WRITE_DAC;
    if owner_sid.is_some() {
        access |= WRITE_OWNER;
    }
    let pinned = open_pinned_handle(path, access, target == AclTarget::Directory)?;

    // Pre-check before any SetSecurityInfo: use the candidate DACL with the exact owner that
    // SetSecurityInfo will leave behind (explicit owner_sid, or unchanged current handle owner).
    // SAFETY: handle comes from a live pinned File/handle guard with READ_CONTROL access and stays open for the call.
    let current_snapshot = unsafe { read_file_handle_acl(pinned.handle()) }?;
    candidate_snapshot.owner_sid = match owner_sid {
        Some(owner) => Some(owner.to_string()),
        None => current_snapshot.owner_sid.clone(),
    };
    evaluate_protected_acl(&candidate_snapshot, policy, target)?;

    // SAFETY: pinned.handle() is a live handle owned by `pinned` File with WRITE_DAC (and WRITE_OWNER when owner_sid is Some) access;
    // owner and dacl_sddl are valid Rust &str values alive for the duration of apply_file_handle_* which copies them into wide buffers.
    unsafe {
        match owner_sid {
            Some(owner) => {
                apply_file_handle_owner_and_dacl(pinned.handle(), owner, dacl_sddl)?;
            }
            None => {
                apply_file_handle_dacl(pinned.handle(), dacl_sddl)?;
            }
        }
    }
    // SAFETY: pinned.handle() borrows the handle of live `pinned` File (still open, opened with READ_CONTROL) for read_file_handle_acl.
    let snapshot = unsafe { read_file_handle_acl(pinned.handle()) }?;
    evaluate_protected_acl(&snapshot, policy, target)?;
    Ok(())
}

/// Reads a protected file from a single pinned handle only after verifying its reparse attribute,
/// canonical path and owner/DACL on that handle. Bounded to `max_bytes`.
pub fn read_verified_protected_file(
    path: &Path,
    policy: ProtectedAclPolicy,
    max_bytes: usize,
) -> Result<Vec<u8>, PathBoundaryError> {
    let pinned = open_pinned_handle(path, GENERIC_READ, false)?;
    // SAFETY: pinned.handle() borrows the handle of live `pinned` File (still open, opened with READ_CONTROL) for read_file_handle_acl.
    let acl = unsafe { read_file_handle_acl(pinned.handle()) }?;
    evaluate_protected_acl(&acl, policy, AclTarget::File)?;

    // SAFETY: pinned.handle() is a live file handle owned by `pinned` opened with GENERIC_READ and without FILE_FLAG_OVERLAPPED (so
    // null lpOverlapped is valid); &mut size and &mut read point to valid stack variables; chunk is a 64 KiB stack array alive for
    // the whole loop and ReadFile writes at most chunk.len() bytes into it.
    unsafe {
        let mut size: i64 = 0;
        if GetFileSizeEx(pinned.handle(), &mut size) == 0 {
            return Err(PathBoundaryError::Io {
                operation: "GetFileSizeEx",
                code: GetLastError(),
            });
        }
        if size < 0 || (size as u64) > max_bytes as u64 {
            return Err(PathBoundaryError::FileTooLarge {
                path: path.to_path_buf(),
                size: if size < 0 { u64::MAX } else { size as u64 },
                limit: max_bytes,
            });
        }

        let mut out = Vec::with_capacity((size as usize).min(max_bytes));
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let mut read = 0u32;
            if ReadFile(
                pinned.handle(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                &mut read,
                ptr::null_mut(),
            ) == 0
            {
                return Err(PathBoundaryError::Io {
                    operation: "ReadFile(verified)",
                    code: GetLastError(),
                });
            }
            if read == 0 {
                break;
            }
            if out.len().saturating_add(read as usize) > max_bytes {
                return Err(PathBoundaryError::FileTooLarge {
                    path: path.to_path_buf(),
                    size: out.len() as u64 + read as u64,
                    limit: max_bytes,
                });
            }
            out.extend_from_slice(&chunk[..read as usize]);
        }
        Ok(out)
    }
}

fn sha256_pinned_handle(handle: HANDLE) -> Result<String, PathBoundaryError> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let mut read = 0u32;
        // SAFETY: handle is a valid pinned file handle; buffer is writable for its full length and alive for the call.
        let ok = unsafe {
            ReadFile(
                handle,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(PathBoundaryError::Io {
                operation: "ReadFile(pinned)",
                // SAFETY: GetLastError has no preconditions and only reads thread-local last-error state.
                code: unsafe { GetLastError() },
            });
        }
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read as usize]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn same_file_identity(a: &BY_HANDLE_FILE_INFORMATION, b: &BY_HANDLE_FILE_INFORMATION) -> bool {
    a.dwVolumeSerialNumber == b.dwVolumeSerialNumber
        && a.nFileIndexHigh == b.nFileIndexHigh
        && a.nFileIndexLow == b.nFileIndexLow
}

/// End-to-end check for a fixed protected service binary: fixed ProgramFiles path, no user-writable
/// location, no reparse points, validated owner/DACL on every ancestor from drive root through
/// `install_dir`, handle-bound ACL and SHA-256 on one pinned file handle, and a final handle identity
/// re-open confirming the path still resolves to the same file object.
pub fn validate_service_binary(
    paths: &ServicePaths,
    kind: ServiceBinaryKind,
    candidate: &Path,
    expected_sha256: &str,
) -> Result<(), PathBoundaryError> {
    if !is_valid_sha256_hex(expected_sha256) {
        return Err(PathBoundaryError::InvalidHashFormat);
    }
    validate_absolute_disk_path(candidate)?;
    let expected = kind.expected_path(paths);
    if !paths_lexically_equal(candidate, &expected) {
        return Err(PathBoundaryError::PathMismatch {
            expected,
            actual: candidate.to_path_buf(),
        });
    }
    verify_no_reparse_points(candidate)?;
    if is_user_writable_location(candidate) {
        return Err(PathBoundaryError::UserWritableLocation(
            candidate.to_path_buf(),
        ));
    }

    let mut pinned_dirs = Vec::new();
    let mut chain = Vec::new();
    for dir in ancestor_paths_through(&paths.install_dir)? {
        let pinned = open_pinned_handle(&dir, 0, true)?;
        // SAFETY: handle comes from a live pinned File/handle guard with READ_CONTROL access and stays open for the call.
        let snapshot = unsafe { read_file_handle_acl(pinned.handle()) }?;
        chain.push((dir, snapshot));
        pinned_dirs.push(pinned);
    }
    evaluate_ancestor_chain(&chain, &paths.program_files_root)?;

    let pinned_file = open_pinned_handle(candidate, GENERIC_READ, false)?;
    // SAFETY: handle comes from a live pinned File/handle guard with READ_CONTROL access and stays open for the call.
    let file_acl = unsafe { read_file_handle_acl(pinned_file.handle()) }?;
    evaluate_protected_acl(&file_acl, ProtectedAclPolicy::default(), AclTarget::File)?;
    let actual_hash = sha256_pinned_handle(pinned_file.handle())?;
    if !actual_hash.eq_ignore_ascii_case(expected_sha256) {
        return Err(PathBoundaryError::HashMismatch {
            expected: expected_sha256.to_ascii_lowercase(),
            actual: actual_hash,
        });
    }

    // Final binding revalidation: re-resolve the path now and require identical volume/file index.
    let reopen = open_pinned_handle(candidate, FILE_READ_ATTRIBUTES, false)?;
    if !same_file_identity(&pinned_file.info, &reopen.info) {
        return Err(PathBoundaryError::ReplacedDuringValidation(
            candidate.to_path_buf(),
        ));
    }
    drop(reopen);
    drop(pinned_file);
    drop(pinned_dirs);
    Ok(())
}
