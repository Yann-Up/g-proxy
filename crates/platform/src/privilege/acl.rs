use std::ffi::c_void;
use std::fmt;
use std::path::Path;
use std::ptr;

use crate::windows::LocalFreeGuard;
use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    SE_OBJECT_TYPE, SetNamedSecurityInfoW, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetLengthSid,
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    IsValidAcl, IsValidSecurityDescriptor, IsValidSid, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PRESENT,
    SE_DACL_PROTECTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
};

pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
pub const SYSTEM_SID: &str = "S-1-5-18";
pub const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
pub const CREATOR_OWNER_SID: &str = "S-1-3-0";

pub const ACE_TYPE_ACCESS_ALLOWED: u8 = 0;
pub const ACE_TYPE_ACCESS_DENIED: u8 = 1;
const ACE_FLAG_INHERIT_ONLY: u8 = 8;

/// File/directory rights that let a principal alter, replace, delete, or re-ACL protected binaries.
pub const WRITE_ACCESS_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_DELETE_CHILD
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AceEntry {
    pub sid: String,
    pub access_mask: u32,
    pub ace_type: u8,
    pub ace_flags: u8,
}

impl AceEntry {
    pub fn allowed(sid: &str, access_mask: u32) -> Self {
        Self {
            sid: sid.to_string(),
            access_mask,
            ace_type: ACE_TYPE_ACCESS_ALLOWED,
            ace_flags: 0,
        }
    }

    pub fn is_deny(&self) -> bool {
        matches!(self.ace_type, 1 | 6 | 10 | 12)
    }

    pub fn grants_write(&self) -> bool {
        !self.is_deny() && self.access_mask & WRITE_ACCESS_MASK != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclSnapshot {
    pub owner_sid: Option<String>,
    pub dacl_present: bool,
    pub dacl_protected: bool,
    pub dacl_defaulted: bool,
    pub entries: Vec<AceEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclTarget {
    Directory,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedAclPolicy {
    pub require_admin_owner: bool,
    pub require_protected_dacl: bool,
}

impl Default for ProtectedAclPolicy {
    fn default() -> Self {
        Self {
            require_admin_owner: true,
            require_protected_dacl: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclViolation {
    OwnerMissing,
    UntrustedOwner { owner_sid: String },
    DaclMissingOrNull,
    DaclNotProtected,
    UntrustedWriteAce { sid: String, access_mask: u32 },
    UnsupportedAllowAce { ace_type: u8, access_mask: u32 },
    UnknownAceType { ace_type: u8 },
}

impl fmt::Display for AclViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnerMissing => write!(f, "security descriptor has no owner"),
            Self::UntrustedOwner { owner_sid } => {
                write!(f, "owner {owner_sid} is not Administrators or SYSTEM")
            }
            Self::DaclMissingOrNull => write!(f, "DACL is missing or NULL (world-writable)"),
            Self::DaclNotProtected => {
                write!(f, "DACL inherits uncontrolled parent ACEs (not protected)")
            }
            Self::UntrustedWriteAce { sid, access_mask } => write!(
                f,
                "principal {sid} is granted write-capable access (mask 0x{access_mask:08x})"
            ),
            Self::UnsupportedAllowAce {
                ace_type,
                access_mask,
            } => write!(
                f,
                "allow ACE type {ace_type} with write mask 0x{access_mask:08x} cannot be verified safely"
            ),
            Self::UnknownAceType { ace_type } => {
                write!(f, "unknown ACE type {ace_type} cannot be verified safely")
            }
        }
    }
}

impl std::error::Error for AclViolation {}

pub fn is_trusted_write_sid(sid: &str) -> bool {
    sid.eq_ignore_ascii_case(ADMINISTRATORS_SID) || sid.eq_ignore_ascii_case(SYSTEM_SID)
}

/// SACL/audit/alarm/mandatory-label ACE types that never grant object access and are safe to skip
/// in DACL write checks (`2|3|7|8|13..=19`, matching the pipe security policy).
pub fn is_non_dacl_audit_ace_type(ace_type: u8) -> bool {
    matches!(ace_type, 2 | 3 | 7 | 8 | 13..=19)
}

fn is_supported_dacl_ace_type(ace_type: u8) -> bool {
    matches!(ace_type, 0 | 1 | 4 | 5 | 6 | 9 | 10 | 11 | 12)
}

/// Only explicitly recognized DACL and SACL/audit ACE types may appear in a protected ACL; any
/// unknown ACE type fails closed before allow/deny or write-mask filtering.
pub fn is_whitelisted_ace_type(ace_type: u8) -> bool {
    is_supported_dacl_ace_type(ace_type) || is_non_dacl_audit_ace_type(ace_type)
}

/// Strict numeric SID form `S-1-<authority>-<subauth>...` with u32 subauthorities, safe for SDDL.
pub fn is_strict_sid_string(sid: &str) -> bool {
    if sid.len() > 128 {
        return false;
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let Some(authority) = parts.next() else {
        return false;
    };
    if authority.is_empty() || !authority.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let subauths: Vec<&str> = parts.collect();
    if subauths.is_empty() {
        return false;
    }
    subauths.iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
            && part.parse::<u32>().is_ok()
    })
}

/// Pure policy check: only Administrators/SYSTEM may be granted write-capable rights (and own the object).
pub fn evaluate_protected_acl(
    snapshot: &AclSnapshot,
    policy: ProtectedAclPolicy,
    target: AclTarget,
) -> Result<(), AclViolation> {
    if policy.require_admin_owner {
        match snapshot.owner_sid.as_deref() {
            Some(owner) if is_trusted_write_sid(owner) => {}
            Some(owner) => {
                return Err(AclViolation::UntrustedOwner {
                    owner_sid: owner.to_string(),
                });
            }
            None => return Err(AclViolation::OwnerMissing),
        }
    }
    if !snapshot.dacl_present {
        return Err(AclViolation::DaclMissingOrNull);
    }
    if policy.require_protected_dacl && !snapshot.dacl_protected {
        return Err(AclViolation::DaclNotProtected);
    }
    for ace in &snapshot.entries {
        if !is_whitelisted_ace_type(ace.ace_type) {
            return Err(AclViolation::UnknownAceType {
                ace_type: ace.ace_type,
            });
        }
        if ace.is_deny() || is_non_dacl_audit_ace_type(ace.ace_type) {
            continue;
        }
        if ace.access_mask & WRITE_ACCESS_MASK == 0 {
            continue;
        }
        if !matches!(ace.ace_type, 0 | 4 | 5 | 9 | 11) {
            continue;
        }
        if ace.ace_type != ACE_TYPE_ACCESS_ALLOWED {
            return Err(AclViolation::UnsupportedAllowAce {
                ace_type: ace.ace_type,
                access_mask: ace.access_mask,
            });
        }
        if target == AclTarget::File && ace.ace_flags & ACE_FLAG_INHERIT_ONLY != 0 {
            continue;
        }
        if !is_trusted_write_sid(&ace.sid) {
            return Err(AclViolation::UntrustedWriteAce {
                sid: ace.sid.clone(),
                access_mask: ace.access_mask,
            });
        }
    }
    Ok(())
}

/// Rights that let a principal on an OS root directory delete/rename a protected subtree or take
/// over its ACL. `FILE_APPEND_DATA` alone (default on `C:\` for Authenticated Users) only creates a
/// new sibling subdirectory and cannot replace an existing protected directory.
pub const ANCESTOR_UNSAFE_MASK: u32 = FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | FILE_WRITE_DATA
    | GENERIC_WRITE
    | GENERIC_ALL;

pub fn is_trusted_os_root_owner(sid: &str) -> bool {
    is_trusted_write_sid(sid) || sid.eq_ignore_ascii_case(TRUSTED_INSTALLER_SID)
}

/// Policy for OS root ancestors from drive root through `program_files_root` (e.g. `C:\` and
/// `C:\Program Files`). Stock Windows roots are owned by TrustedInstaller and carry OS-specific ACEs
/// such as `C:\` Authenticated Users `AD` (add subdirectory) and `C:\Program Files` CREATOR OWNER
/// inheritance templates. Those cannot replace a child subtree whose owner and DACL are verified
/// strictly by `evaluate_protected_acl`; this policy still rejects user owners, NULL DACLs, and any
/// non-system grant of delete-child, delete-on-directory, generic-write or ACL/owner-write rights.
pub fn evaluate_os_ancestor_acl(snapshot: &AclSnapshot) -> Result<(), AclViolation> {
    match snapshot.owner_sid.as_deref() {
        Some(owner) if is_trusted_os_root_owner(owner) => {}
        Some(owner) => {
            return Err(AclViolation::UntrustedOwner {
                owner_sid: owner.to_string(),
            });
        }
        None => return Err(AclViolation::OwnerMissing),
    }
    if !snapshot.dacl_present {
        return Err(AclViolation::DaclMissingOrNull);
    }
    for ace in &snapshot.entries {
        if !is_whitelisted_ace_type(ace.ace_type) {
            return Err(AclViolation::UnknownAceType {
                ace_type: ace.ace_type,
            });
        }
        if ace.is_deny()
            || is_non_dacl_audit_ace_type(ace.ace_type)
            || ace.access_mask & ANCESTOR_UNSAFE_MASK == 0
        {
            continue;
        }
        if !matches!(ace.ace_type, 0 | 4 | 5 | 9 | 11) {
            continue;
        }
        if ace.ace_flags & ACE_FLAG_INHERIT_ONLY != 0 {
            continue;
        }
        if ace.ace_type != ACE_TYPE_ACCESS_ALLOWED {
            return Err(AclViolation::UnsupportedAllowAce {
                ace_type: ace.ace_type,
                access_mask: ace.access_mask,
            });
        }
        if ace.sid.eq_ignore_ascii_case(CREATOR_OWNER_SID) || is_trusted_os_root_owner(&ace.sid) {
            continue;
        }
        return Err(AclViolation::UntrustedWriteAce {
            sid: ace.sid.clone(),
            access_mask: ace.access_mask,
        });
    }
    Ok(())
}

/// Rights on the ProgramData root itself that allow deleting/replacing its protected child subtree
/// or altering its ACL/owner. `FILE_WRITE_DATA`/`FILE_APPEND_DATA` (add file/subdirectory, granted to
/// Users on stock `C:\ProgramData`) are allowed here because every directory strictly below
/// `program_data_root` is separately verified with strict admin/SYSTEM owner and protected DACL.
pub const PROGRAM_DATA_ROOT_UNSAFE_MASK: u32 =
    FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

pub fn evaluate_program_data_root_acl(snapshot: &AclSnapshot) -> Result<(), AclViolation> {
    match snapshot.owner_sid.as_deref() {
        Some(owner) if is_trusted_os_root_owner(owner) => {}
        Some(owner) => {
            return Err(AclViolation::UntrustedOwner {
                owner_sid: owner.to_string(),
            });
        }
        None => return Err(AclViolation::OwnerMissing),
    }
    if !snapshot.dacl_present {
        return Err(AclViolation::DaclMissingOrNull);
    }
    for ace in &snapshot.entries {
        if !is_whitelisted_ace_type(ace.ace_type) {
            return Err(AclViolation::UnknownAceType {
                ace_type: ace.ace_type,
            });
        }
        if ace.is_deny()
            || is_non_dacl_audit_ace_type(ace.ace_type)
            || ace.access_mask & PROGRAM_DATA_ROOT_UNSAFE_MASK == 0
            || ace.ace_flags & ACE_FLAG_INHERIT_ONLY != 0
        {
            continue;
        }
        if !matches!(ace.ace_type, 0 | 4 | 5 | 9 | 11) {
            continue;
        }
        if ace.ace_type != ACE_TYPE_ACCESS_ALLOWED {
            return Err(AclViolation::UnsupportedAllowAce {
                ace_type: ace.ace_type,
                access_mask: ace.access_mask,
            });
        }
        if is_trusted_os_root_owner(&ace.sid) {
            continue;
        }
        return Err(AclViolation::UntrustedWriteAce {
            sid: ace.sid.clone(),
            access_mask: ace.access_mask,
        });
    }
    Ok(())
}

/// Protected DACL for service/core binaries and their install directory: Administrators and SYSTEM
/// have full control; builtin users receive read and execute (FRFX -> 0x1200A9) with no write bits.
pub fn service_binary_dacl_sddl() -> String {
    format!("D:P(A;OICI;FA;;;{SYSTEM_SID})(A;OICI;FA;;;{ADMINISTRATORS_SID})(A;;FRFX;;;BU)")
}

/// Protected DACL for ProgramData service settings/runtime: Administrators and SYSTEM only,
/// so ordinary users cannot read or replace secrets or configuration.
pub fn service_runtime_dacl_sddl() -> String {
    format!("D:P(A;OICI;FA;;;{SYSTEM_SID})(A;OICI;FA;;;{ADMINISTRATORS_SID})")
}

pub const MIN_SID_BYTES: usize = 8;
pub const MAX_SID_SUBAUTHORITIES: usize = 15;
pub const MAX_SID_BYTES: usize = MIN_SID_BYTES + 4 * MAX_SID_SUBAUTHORITIES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityDescriptorError {
    Os { operation: &'static str, code: u32 },
    Win32 { operation: &'static str, code: u32 },
    InvalidSid,
    InvalidAcl,
    InvalidAce,
    InvalidDescriptor,
    NullDescriptor,
}

impl fmt::Display for SecurityDescriptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Os { operation, code } => {
                write!(f, "{operation} failed with OS error {code}")
            }
            Self::Win32 { operation, code } => {
                write!(f, "{operation} failed with Win32 error {code}")
            }
            Self::InvalidSid => write!(f, "invalid SID in security descriptor"),
            Self::InvalidAcl => write!(f, "invalid ACL structure"),
            Self::InvalidAce => write!(f, "ACE size or SID bounds exceed ACE buffer"),
            Self::InvalidDescriptor => write!(f, "invalid security descriptor structure"),
            Self::NullDescriptor => write!(f, "null security descriptor"),
        }
    }
}

impl std::error::Error for SecurityDescriptorError {}

pub struct LocalSecurityDescriptor(LocalFreeGuard);

impl LocalSecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> Result<Self, SecurityDescriptorError> {
        if sddl.contains('\0') {
            return Err(SecurityDescriptorError::Win32 {
                operation: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                code: 87,
            });
        }
        let sddl_w = wide_null(sddl)?;
        // SAFETY: sddl_w is NUL-terminated and alive for ConvertStringSecurityDescriptorToSecurityDescriptorW;
        // &mut sd is a valid stack out-pointer receiving a fresh LocalAlloc-family security descriptor on success
        // (wrapped in LocalFreeGuard and freed with LocalFree), and GetLastError reads thread-local last-error on failure.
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
                return Err(SecurityDescriptorError::Os {
                    operation: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                    code: windows_sys::Win32::Foundation::GetLastError(),
                });
            }
            Ok(Self(LocalFreeGuard::from_raw_handle(sd)))
        }
    }

    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0.as_raw()
    }

    pub fn snapshot(&self) -> Result<AclSnapshot, SecurityDescriptorError> {
        // SAFETY: self.0 holds a valid security descriptor owned by LocalFreeGuard.
        unsafe { snapshot_from_security_descriptor(self.0.as_raw()) }
    }

    pub fn dacl_ptr(&self) -> Result<*mut ACL, SecurityDescriptorError> {
        // SAFETY: self.0.as_raw() is a live security descriptor owned by the self.0 LocalFreeGuard and kept alive
        // for GetSecurityDescriptorDacl; &mut present, &mut dacl and &mut defaulted are valid stack out-pointers.
        unsafe {
            let mut present = 0;
            let mut dacl: *mut ACL = ptr::null_mut();
            let mut defaulted = 0;
            if GetSecurityDescriptorDacl(self.0.as_raw(), &mut present, &mut dacl, &mut defaulted)
                == 0
                || present == 0
                || dacl.is_null()
            {
                return Err(SecurityDescriptorError::NullDescriptor);
            }
            Ok(dacl)
        }
    }
}

fn valid_handle(handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

/// Applies a protected DACL directly to a pinned file/directory handle (no path lookup TOCTOU).
///
/// # Safety
/// `handle` must be a valid open file/directory object handle with `WRITE_DAC` access, alive for
/// the duration of the call.
pub unsafe fn apply_file_handle_dacl(
    handle: HANDLE,
    dacl_sddl: &str,
) -> Result<(), SecurityDescriptorError> {
    if !valid_handle(handle) {
        return Err(SecurityDescriptorError::Win32 {
            operation: "SetSecurityInfo",
            code: 6,
        });
    }
    let sd = LocalSecurityDescriptor::from_sddl(dacl_sddl)?;
    let dacl = sd.dacl_ptr()?;
    // SAFETY: handle is a valid open file handle with WRITE_DAC access per function contract and valid_handle check;
    // dacl points inside the live `sd` LocalSecurityDescriptor guard (alive across SetSecurityInfo), and owner/group/sacl
    // pointers are null (not requested in security info mask).
    unsafe {
        let rc = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        );
        if rc != 0 {
            return Err(SecurityDescriptorError::Win32 {
                operation: "SetSecurityInfo",
                code: rc,
            });
        }
    }
    Ok(())
}

/// Applies owner SID and protected DACL directly to a pinned file/directory handle.
/// Setting a non-self owner requires the caller token to hold `SeRestorePrivilege` (elevated).
///
/// # Safety
/// `handle` must be a valid open file/directory object handle with `WRITE_DAC` (and `WRITE_OWNER`
/// when setting owner) access, alive for the duration of the call.
pub unsafe fn apply_file_handle_owner_and_dacl(
    handle: HANDLE,
    owner_sid: &str,
    dacl_sddl: &str,
) -> Result<(), SecurityDescriptorError> {
    if !valid_handle(handle) {
        return Err(SecurityDescriptorError::Win32 {
            operation: "SetSecurityInfo",
            code: 6,
        });
    }
    if !is_strict_sid_string(owner_sid) || owner_sid.contains('\0') {
        return Err(SecurityDescriptorError::InvalidSid);
    }
    let owner_w = wide_null(owner_sid)?;
    let mut owner: PSID = ptr::null_mut();
    // SAFETY: owner_w is NUL-terminated and alive for ConvertStringSidToSidW; &mut owner is a valid stack PSID out-pointer
    // receiving a fresh LocalAlloc SID on success; GetLastError reads thread-local last-error on failure.
    unsafe {
        if ConvertStringSidToSidW(owner_w.as_ptr(), &mut owner) == 0 || owner.is_null() {
            return Err(SecurityDescriptorError::Os {
                operation: "ConvertStringSidToSidW",
                code: windows_sys::Win32::Foundation::GetLastError(),
            });
        }
    }
    // SAFETY: ConvertStringSidToSidW above just produced a non-null `owner` LocalAlloc SID owned by no one else;
    // exclusive ownership transfers to LocalFreeGuard which frees it once with LocalFree on drop.
    let owner_guard = unsafe { LocalFreeGuard::from_raw_handle(owner) };
    let sd = LocalSecurityDescriptor::from_sddl(dacl_sddl)?;
    let dacl = sd.dacl_ptr()?;
    // SAFETY: handle is a valid open file handle with WRITE_DAC and WRITE_OWNER access (owner_sid validated strict SID);
    // owner_guard.as_raw() is a live SID owned by `owner_guard` and dacl points into live `sd` LocalSecurityDescriptor;
    // both guards outlive SetSecurityInfo and sacl/group pointers are null per flags.
    unsafe {
        let rc = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            owner_guard.as_raw(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        );
        if rc != 0 {
            return Err(SecurityDescriptorError::Win32 {
                operation: "SetSecurityInfo",
                code: rc,
            });
        }
    }
    Ok(())
}

/// Applies a protected DACL to an existing object. Intended for the elevated installer/service
/// only; tests never point this at host directories or other users' objects.
pub fn apply_protected_dacl(
    object_name: &Path,
    object_type: SE_OBJECT_TYPE,
    dacl_sddl: &str,
) -> Result<(), SecurityDescriptorError> {
    let sd = LocalSecurityDescriptor::from_sddl(dacl_sddl)?;
    let dacl = sd.dacl_ptr()?;
    let name_w = wide_null(&object_name.to_string_lossy())?;
    // SAFETY: name_w is NUL-terminated and alive for SetNamedSecurityInfoW; dacl points into the live `sd`
    // LocalSecurityDescriptor guard which outlives the call; object_type matches the caller-supplied object type.
    unsafe {
        let rc = SetNamedSecurityInfoW(
            name_w.as_ptr(),
            object_type,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        );
        if rc != 0 {
            return Err(SecurityDescriptorError::Win32 {
                operation: "SetNamedSecurityInfoW",
                code: rc,
            });
        }
    }
    Ok(())
}

pub fn read_path_acl(path: &Path) -> Result<AclSnapshot, SecurityDescriptorError> {
    let path_w = wide_null(&path.to_string_lossy())?;
    read_named_acl(&path_w, SE_FILE_OBJECT)
}

/// # Safety
/// `handle` must be a valid open kernel object handle supporting `GetSecurityInfo`.
pub unsafe fn read_handle_acl(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<AclSnapshot, SecurityDescriptorError> {
    // SAFETY: handle is a valid open kernel object handle per caller # Safety contract; read_security_info_for_handle
    // borrows it read-only and wraps/frees the returned security descriptor internally.
    unsafe { read_security_info_for_handle(handle, SE_KERNEL_OBJECT) }
}

/// Reads a file/directory ACL from a pinned handle (opened with `READ_CONTROL`) so the checked DACL
/// belongs to the exact object whose contents are hashed.
///
/// # Safety
/// `handle` must be a valid open file or directory handle with `READ_CONTROL` access.
pub unsafe fn read_file_handle_acl(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<AclSnapshot, SecurityDescriptorError> {
    // SAFETY: handle is a valid open file/directory handle with READ_CONTROL access per caller # Safety contract;
    // read_security_info_for_handle borrows it read-only and wraps/frees the returned security descriptor internally.
    unsafe { read_security_info_for_handle(handle, SE_FILE_OBJECT) }
}

unsafe fn read_security_info_for_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
    object_type: SE_OBJECT_TYPE,
) -> Result<AclSnapshot, SecurityDescriptorError> {
    // SAFETY: handle is a valid open handle borrowed from caller and alive for the call; &mut owner, &mut dacl and &mut sd
    // are valid stack out-pointers for GetSecurityInfo; returned sd is a fresh LocalAlloc security descriptor moved into
    // LocalFreeGuard (LocalFree on drop) and stays alive during snapshot_from_security_descriptor(guard.as_raw()).
    unsafe {
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = GetSecurityInfo(
            handle,
            object_type,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 {
            return Err(SecurityDescriptorError::Win32 {
                operation: "GetSecurityInfo",
                code: rc,
            });
        }
        let guard = LocalFreeGuard::from_raw_handle(sd);
        snapshot_from_security_descriptor(guard.as_raw())
    }
}

fn read_named_acl(
    name_w: &[u16],
    object_type: SE_OBJECT_TYPE,
) -> Result<AclSnapshot, SecurityDescriptorError> {
    // SAFETY: name_w is a valid NUL-terminated string alive for GetNamedSecurityInfoW; &mut owner, &mut dacl and &mut sd
    // are valid stack out-pointers; on rc==0 `sd` is a fresh LocalAlloc descriptor owned solely by `guard` (LocalFreeGuard)
    // and remains alive throughout snapshot_from_security_descriptor(guard.as_raw()).
    unsafe {
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            name_w.as_ptr(),
            object_type,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 {
            return Err(SecurityDescriptorError::Win32 {
                operation: "GetNamedSecurityInfoW",
                code: rc,
            });
        }
        let guard = LocalFreeGuard::from_raw_handle(sd);
        snapshot_from_security_descriptor(guard.as_raw())
    }
}

/// Validates SID header via `IsValidSid` and returns its byte length, bounded by Windows
/// `SID_MAX_SUB_AUTHORITIES` (15) so callers can check the byte range against their buffer.
///
/// # Safety
/// `sid` must point to at least a readable 8-byte SID header (or be a valid PSID).
pub unsafe fn validated_sid_length(sid: PSID) -> Result<usize, SecurityDescriptorError> {
    // SAFETY: caller guarantees `sid` points to a readable SID header; IsValidSid checks validity before GetLengthSid
    // reads sub-authority count, and IsValidSid/GetLengthSid only read the borrowed SID pointer.
    unsafe {
        if sid.is_null() || IsValidSid(sid) == 0 {
            return Err(SecurityDescriptorError::InvalidSid);
        }
        let count = sid.cast::<u8>().add(1).read() as usize;
        if count > MAX_SID_SUBAUTHORITIES {
            return Err(SecurityDescriptorError::InvalidSid);
        }
        let expected = MIN_SID_BYTES + 4 * count;
        let reported = GetLengthSid(sid) as usize;
        if reported != expected || !(MIN_SID_BYTES..=MAX_SID_BYTES).contains(&reported) {
            return Err(SecurityDescriptorError::InvalidSid);
        }
        Ok(reported)
    }
}

/// # Safety
/// `sd` must point to a readable Windows security descriptor that remains alive for the call.
pub unsafe fn snapshot_from_security_descriptor(
    sd: PSECURITY_DESCRIPTOR,
) -> Result<AclSnapshot, SecurityDescriptorError> {
    if sd.is_null() {
        return Err(SecurityDescriptorError::NullDescriptor);
    }
    // SAFETY: caller guarantees `sd` is a readable security descriptor alive for the whole block; IsValidSecurityDescriptor
    // and IsValidAcl/IsValidSid gate structure parsing; GetSecurityDescriptorControl/Owner/Dacl and GetAce write only to valid
    // stack out-pointers and return interior pointers into the live `sd` buffer, never closed or freed here.
    unsafe {
        if IsValidSecurityDescriptor(sd) == 0 {
            return Err(SecurityDescriptorError::InvalidDescriptor);
        }
        let mut control: u16 = 0;
        let mut revision = 0u32;
        if GetSecurityDescriptorControl(sd, &mut control, &mut revision) == 0 {
            return Err(SecurityDescriptorError::Os {
                operation: "GetSecurityDescriptorControl",
                code: windows_sys::Win32::Foundation::GetLastError(),
            });
        }

        let mut owner_sid: PSID = ptr::null_mut();
        let mut owner_defaulted = 0;
        let mut owner_string = None;
        if GetSecurityDescriptorOwner(sd, &mut owner_sid, &mut owner_defaulted) != 0
            && !owner_sid.is_null()
        {
            owner_string = Some(sid_to_string(owner_sid)?);
        }

        let mut present = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut defaulted = 0;
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 {
            return Err(SecurityDescriptorError::Os {
                operation: "GetSecurityDescriptorDacl",
                code: windows_sys::Win32::Foundation::GetLastError(),
            });
        }
        let dacl_present = present != 0 && control & SE_DACL_PRESENT != 0 && !dacl.is_null();
        let mut entries = Vec::new();
        if dacl_present {
            if IsValidAcl(dacl) == 0 {
                return Err(SecurityDescriptorError::InvalidAcl);
            }
            let count = (*dacl).AceCount;
            for index in 0..count {
                let mut ace_ptr: *mut c_void = ptr::null_mut();
                if GetAce(dacl, u32::from(index), &mut ace_ptr) == 0 || ace_ptr.is_null() {
                    return Err(SecurityDescriptorError::Os {
                        operation: "GetAce",
                        code: windows_sys::Win32::Foundation::GetLastError(),
                    });
                }
                let header = ptr::read_unaligned(ace_ptr.cast::<ACE_HEADER>());
                let ace_size = usize::from(header.AceSize);
                if ace_size < 8 {
                    return Err(SecurityDescriptorError::InvalidAce);
                }
                let ace_type = header.AceType;
                let ace_flags = header.AceFlags;
                let access_mask = ptr::read_unaligned(ace_ptr.cast::<u8>().add(4).cast::<u32>());
                let sid = match ace_type {
                    0 | 1 => {
                        let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                        let sid_ptr = ace_ptr.cast::<u8>().add(sid_offset).cast::<c_void>() as PSID;
                        let sid_len = validated_sid_length(sid_ptr)?;
                        if sid_offset + sid_len > ace_size {
                            return Err(SecurityDescriptorError::InvalidAce);
                        }
                        sid_to_string(sid_ptr)?
                    }
                    _ => format!("<non-standard-ace-{ace_type}>"),
                };
                entries.push(AceEntry {
                    sid,
                    access_mask,
                    ace_type,
                    ace_flags,
                });
            }
        }

        Ok(AclSnapshot {
            owner_sid: owner_string,
            dacl_present,
            dacl_protected: control & SE_DACL_PROTECTED != 0,
            dacl_defaulted: defaulted != 0,
            entries,
        })
    }
}

/// # Safety
/// `sid` must be a valid, readable SID pointer containing at least `GetLengthSid(sid)` bytes.
pub unsafe fn sid_to_string(sid: PSID) -> Result<String, SecurityDescriptorError> {
    // SAFETY: sid readability is validated by validated_sid_length before ConvertSidToStringSidW; &mut out is a valid stack
    // out-pointer receiving a fresh LocalAlloc wide string wrapped in LocalFreeGuard (freed once on scope exit); bounded loop
    // and slice::from_raw_parts read at most 256 readable units stopping at NUL.
    unsafe {
        validated_sid_length(sid)?;
        let mut out: *mut u16 = ptr::null_mut();
        if windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(sid, &mut out) == 0
            || out.is_null()
        {
            return Err(SecurityDescriptorError::Os {
                operation: "ConvertSidToStringSidW",
                code: windows_sys::Win32::Foundation::GetLastError(),
            });
        }
        // out is a fresh ConvertSidToStringSidW LocalAlloc string allocation owned exclusively by this LocalFreeGuard.
        let guard = LocalFreeGuard::from_raw_handle(out.cast::<c_void>());
        let slice_ptr = guard.as_ptr::<u16>();
        let mut len = 0usize;
        while len < 256 && *slice_ptr.add(len) != 0 {
            len += 1;
        }
        if len >= 256 {
            Err(SecurityDescriptorError::InvalidSid)
        } else {
            String::from_utf16(std::slice::from_raw_parts(slice_ptr, len))
                .map_err(|_| SecurityDescriptorError::InvalidSid)
        }
    }
}

pub(crate) fn wide_null(value: &str) -> Result<Vec<u16>, SecurityDescriptorError> {
    crate::windows::wide_null(value).map_err(|_| SecurityDescriptorError::Win32 {
        operation: "wide_null",
        code: 87,
    })
}
