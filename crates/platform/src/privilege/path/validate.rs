use super::pinned::*;
use super::*;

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

pub(super) fn normalized_key(path: &Path) -> String {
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

pub(super) fn path_wide_null(path: &Path) -> Result<Vec<u16>, PathBoundaryError> {
    wide_null(path.as_os_str())
        .map_err(|_| PathBoundaryError::UnsafePathSegment("path contains NUL".to_string()))
}

pub(super) fn check_reparse_attr(path: &Path) -> Result<(), PathBoundaryError> {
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

pub(super) fn verify_final_handle_path(path: &Path) -> Result<(), PathBoundaryError> {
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

pub(super) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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

pub(super) fn is_strictly_under(path: &Path, root: &Path) -> bool {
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
