use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GetLastError, HANDLE};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALGORITHM, BCryptCloseAlgorithmProvider,
    BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData,
    BCryptOpenAlgorithmProvider,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileAttributesW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, READ_CONTROL, ReadFile, VOLUME_NAME_DOS,
};

use super::acl::{
    AclSnapshot, AclTarget, ProtectedAclPolicy, SecurityDescriptorError, evaluate_os_ancestor_acl,
    evaluate_protected_acl, read_file_handle_acl, read_path_acl,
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

    pub fn discover() -> Result<Self, PathBoundaryError> {
        let pf = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let pd = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Self::from_roots(&pf, &pd)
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
    PathMismatch { expected: PathBuf, actual: PathBuf },
    UserWritableLocation(PathBuf),
    ReparsePoint(PathBuf),
    CanonicalPathMismatch { expected: PathBuf, resolved: String },
    ReplacedDuringValidation(PathBuf),
    NotFound(PathBuf),
    InvalidHashFormat,
    HashMismatch { expected: String, actual: String },
    Io { operation: &'static str, code: u32 },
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

fn check_reparse_attr(path: &Path) -> Result<(), PathBoundaryError> {
    let wide = super::acl::wide_null(&path.to_string_lossy());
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
    let wide = super::acl::wide_null(&path.to_string_lossy());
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
        if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(PathBoundaryError::Io {
                operation: "CreateFileW(attributes)",
                code: GetLastError(),
            });
        }
        let guard = FileHandleGuard(handle);
        let mut buf = vec![0u16; 1024];
        let len = GetFinalPathNameByHandleW(
            guard.0,
            buf.as_mut_ptr(),
            buf.len() as u32,
            VOLUME_NAME_DOS | FILE_NAME_NORMALIZED,
        );
        if len == 0 || (len as usize) >= buf.len() {
            return Err(PathBoundaryError::Io {
                operation: "GetFinalPathNameByHandleW",
                code: GetLastError(),
            });
        }
        let resolved = String::from_utf16_lossy(&buf[..len as usize]);
        let stripped = resolved
            .strip_prefix(r"\\?\")
            .unwrap_or(&resolved)
            .to_string();
        if stripped.starts_with(r"\\?\UNC") || !paths_lexically_equal(Path::new(&stripped), path) {
            return Err(PathBoundaryError::CanonicalPathMismatch {
                expected: path.to_path_buf(),
                resolved,
            });
        }
        Ok(())
    }
}

struct FileHandleGuard(HANDLE);

impl Drop for FileHandleGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct CngAlgHandle(BCRYPT_ALG_HANDLE);

impl Drop for CngAlgHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = BCryptCloseAlgorithmProvider(self.0, 0);
        }
    }
}

struct CngHashHandle(BCRYPT_HASH_HANDLE);

impl Drop for CngHashHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = BCryptDestroyHash(self.0);
        }
    }
}

struct CngSha256 {
    _alg: CngAlgHandle,
    hash: CngHashHandle,
}

impl CngSha256 {
    fn new() -> Result<Self, PathBoundaryError> {
        unsafe {
            let mut alg = ptr::null_mut();
            let status =
                BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, ptr::null(), 0);
            if status != 0 || alg.is_null() {
                return Err(PathBoundaryError::Io {
                    operation: "BCryptOpenAlgorithmProvider(SHA256)",
                    code: status as u32,
                });
            }
            let alg_guard = CngAlgHandle(alg);
            let mut hash = ptr::null_mut();
            let status = BCryptCreateHash(
                alg_guard.0,
                &mut hash,
                ptr::null_mut(),
                0,
                ptr::null(),
                0,
                0,
            );
            if status != 0 || hash.is_null() {
                return Err(PathBoundaryError::Io {
                    operation: "BCryptCreateHash",
                    code: status as u32,
                });
            }
            Ok(Self {
                _alg: alg_guard,
                hash: CngHashHandle(hash),
            })
        }
    }

    fn update(&mut self, data: &[u8]) -> Result<(), PathBoundaryError> {
        if data.is_empty() {
            return Ok(());
        }
        let len = u32::try_from(data.len()).map_err(|_| PathBoundaryError::Io {
            operation: "BCryptHashData",
            code: 87,
        })?;
        let status = unsafe { BCryptHashData(self.hash.0, data.as_ptr(), len, 0) };
        if status != 0 {
            return Err(PathBoundaryError::Io {
                operation: "BCryptHashData",
                code: status as u32,
            });
        }
        Ok(())
    }

    fn finish(self) -> Result<[u8; 32], PathBoundaryError> {
        let mut out = [0u8; 32];
        let status =
            unsafe { BCryptFinishHash(self.hash.0, out.as_mut_ptr(), out.len() as u32, 0) };
        if status != 0 {
            return Err(PathBoundaryError::Io {
                operation: "BCryptFinishHash",
                code: status as u32,
            });
        }
        Ok(out)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = CngSha256::new().expect("BCrypt SHA256 provider available");
    hasher.update(bytes).expect("BCryptHashData");
    hex_lower(&hasher.finish().expect("BCryptFinishHash"))
}

pub fn sha256_file(path: &Path) -> Result<String, PathBoundaryError> {
    let mut file = File::open(path).map_err(|err| PathBoundaryError::Io {
        operation: "File::open",
        code: err.raw_os_error().unwrap_or(0) as u32,
    })?;
    let mut hasher = CngSha256::new()?;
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
        hasher.update(&buffer[..read])?;
    }
    Ok(hex_lower(&hasher.finish()?))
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
    validate_absolute_disk_path(dir)?;
    let snapshot = read_path_acl(dir)?;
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

/// Pure ancestor ACL policy: `program_files_root` itself and its parents use the OS-root policy,
/// while every directory strictly below `program_files_root` through `install_dir` must satisfy
/// the strict service-directory policy (admin/SYSTEM owner, protected DACL, no untrusted writers).
pub fn evaluate_ancestor_chain(
    chain: &[(PathBuf, AclSnapshot)],
    program_files_root: &Path,
) -> Result<(), PathBoundaryError> {
    for (dir, snapshot) in chain {
        if is_strictly_under(dir, program_files_root) {
            evaluate_protected_acl(
                snapshot,
                ProtectedAclPolicy::default(),
                AclTarget::Directory,
            )?;
        } else {
            evaluate_os_ancestor_acl(snapshot)?;
        }
    }
    Ok(())
}

fn final_path_for_handle(handle: HANDLE) -> Result<String, PathBoundaryError> {
    unsafe {
        let mut buf = vec![0u16; 1024];
        let len = GetFinalPathNameByHandleW(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            VOLUME_NAME_DOS | FILE_NAME_NORMALIZED,
        );
        if len == 0 || (len as usize) >= buf.len() {
            return Err(PathBoundaryError::Io {
                operation: "GetFinalPathNameByHandleW",
                code: GetLastError(),
            });
        }
        let resolved = String::from_utf16_lossy(&buf[..len as usize]);
        Ok(resolved
            .strip_prefix(r"\\?\")
            .unwrap_or(&resolved)
            .to_string())
    }
}

/// Opens and pins the object itself with `FILE_FLAG_OPEN_REPARSE_POINT` so the reparse check, ACL,
/// final path and (for binaries) content hash all refer to one file object.
fn open_pinned_handle(
    path: &Path,
    desired_access: u32,
    expect_directory: bool,
) -> Result<(FileHandleGuard, BY_HANDLE_FILE_INFORMATION), PathBoundaryError> {
    let wide = super::acl::wide_null(&path.to_string_lossy());
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
    if expect_directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    }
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
        if raw.is_null() || raw == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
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
        let guard = FileHandleGuard(raw);
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(guard.0, &mut info) == 0 {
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
        let resolved = final_path_for_handle(guard.0)?;
        if resolved.starts_with(r"\\?\UNC") || !paths_lexically_equal(Path::new(&resolved), path) {
            return Err(PathBoundaryError::CanonicalPathMismatch {
                expected: path.to_path_buf(),
                resolved,
            });
        }
        Ok((guard, info))
    }
}

fn sha256_pinned_handle(handle: HANDLE) -> Result<String, PathBoundaryError> {
    let mut hasher = CngSha256::new()?;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let mut read = 0u32;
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
                code: unsafe { GetLastError() },
            });
        }
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read as usize])?;
    }
    Ok(hex_lower(&hasher.finish()?))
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
        let (guard, _) = open_pinned_handle(&dir, 0, true)?;
        let snapshot = unsafe { read_file_handle_acl(guard.0) }?;
        chain.push((dir, snapshot));
        pinned_dirs.push(guard);
    }
    evaluate_ancestor_chain(&chain, &paths.program_files_root)?;

    let (file_guard, pinned_info) = open_pinned_handle(candidate, GENERIC_READ, false)?;
    let file_acl = unsafe { read_file_handle_acl(file_guard.0) }?;
    evaluate_protected_acl(&file_acl, ProtectedAclPolicy::default(), AclTarget::File)?;
    let actual_hash = sha256_pinned_handle(file_guard.0)?;
    if !actual_hash.eq_ignore_ascii_case(expected_sha256) {
        return Err(PathBoundaryError::HashMismatch {
            expected: expected_sha256.to_ascii_lowercase(),
            actual: actual_hash,
        });
    }

    // Final binding revalidation: re-resolve the path now and require identical volume/file index.
    let (_reopen_guard, reopen_info) = open_pinned_handle(candidate, FILE_READ_ATTRIBUTES, false)?;
    if !same_file_identity(&pinned_info, &reopen_info) {
        return Err(PathBoundaryError::ReplacedDuringValidation(
            candidate.to_path_buf(),
        ));
    }
    drop(file_guard);
    drop(pinned_dirs);
    Ok(())
}
