use super::validate::*;
use super::*;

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

pub(super) fn final_path_for_handle(handle: HANDLE) -> Result<String, PathBoundaryError> {
    // SAFETY: internal callers pass handles from live File/HandleGuard owners still alive for the call.
    unsafe { crate::windows::final_path_for_handle(handle) }.map_err(|err| PathBoundaryError::Io {
        operation: "GetFinalPathNameByHandleW",
        code: err.raw_os_error().unwrap_or(0) as u32,
    })
}

/// A file or directory object pinned open on one kernel handle with reparse and canonical-path
/// checks already applied. All ACL/security operations use this exact handle, avoiding path TOCTOU.
pub struct PinnedFile {
    pub(super) file: File,
    pub(super) info: BY_HANDLE_FILE_INFORMATION,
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
pub(super) fn open_pinned_handle(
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

pub(super) fn sha256_pinned_handle(handle: HANDLE) -> Result<String, PathBoundaryError> {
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

pub(super) fn same_file_identity(
    a: &BY_HANDLE_FILE_INFORMATION,
    b: &BY_HANDLE_FILE_INFORMATION,
) -> bool {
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
