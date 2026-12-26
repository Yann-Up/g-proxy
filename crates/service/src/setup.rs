//! Native installer engine for `gpui-proxy-service-setup.exe` (`Install` / `Repair` / `Upgrade` /
//! `Uninstall`). Designed for non-interactive script invocation with deterministic CLI verbs,
//! documented exit codes, `SERVICE_SETUP_RESULT <json>` stdout output and optional `result_path`
//! JSON persistence. Never pops MessageBoxes.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_proxy_platform::privilege::acl::LocalSecurityDescriptor;
use gpui_proxy_platform::privilege::{
    ADMINISTRATORS_SID, AclTarget, CreateServiceParams, PathBoundaryError, ProtectedAclPolicy,
    ProtectedRootKind, SERVICE_DISPLAY_NAME, SERVICE_NAME, SYSTEM_SID, ScmBackend,
    ServiceConfigInfo, ServicePaths, ServiceStartType, ServiceState, ServiceStatusInfo,
    ancestor_paths_through, apply_protected_acl_by_handle, evaluate_protected_acl,
    is_strict_sid_string, is_user_writable_location, is_valid_sha256_hex, open_pinned_directory,
    open_pinned_file, paths_lexically_equal, quote_executable_command, quote_windows_args,
    read_file_handle_acl, read_verified_protected_file, service_binary_dacl_sddl,
    service_runtime_dacl_sddl, sha256_file, validate_absolute_disk_path,
    validate_ancestor_chain_by_handle, verify_no_reparse_points,
};
use gpui_proxy_platform::windows::{
    HandleGuard, LocalFreeGuard, ScHandleGuard,
    atomic_replace_file as platform_atomic_replace_file, final_path_for_handle, wide_null,
};
use serde::Deserialize;
use serde_json::{Value, json};
use service_ipc::redact::redact_log_line;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Security::{
    GetLengthSid, GetSidIdentifierAuthority, GetSidSubAuthority, GetSidSubAuthorityCount,
    GetTokenInformation, IsValidSid, LookupAccountSidW, PSID, SID_NAME_USE, SidTypeUser,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    GetFileAttributesW, GetFileInformationByHandle, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG,
    SERVICE_NO_CHANGE, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, ReleaseMutex,
    WaitForSingleObject,
};

use crate::config::{SERVICE_CONFIG_VERSION, ServiceConfigFile};

pub const EXIT_OK: u32 = 0;
pub const EXIT_FAILED: u32 = 1;
pub const EXIT_HASH_MISMATCH: u32 = 20;
pub const EXIT_FOREIGN_SCM: u32 = 21;
pub const EXIT_PATH_MISMATCH: u32 = 22;
pub const EXIT_LOCK_TIMEOUT: u32 = 24;
pub const EXIT_STOP_FAILED: u32 = 30;
pub const EXIT_CORE_STILL_RUNNING: u32 = 31;
pub const EXIT_ABORT_BEFORE_COMMIT: u32 = 40;
pub const EXIT_ROLLED_BACK: u32 = 41;
pub const EXIT_ROLLBACK_FAILED: u32 = 42;
pub const EXIT_ABORT_RESTART_FAILED: u32 = 43;
pub const EXIT_UNINSTALL_STOP_FAILED: u32 = 50;
pub const EXIT_SCM_DELETE_FAILED: u32 = 53;
pub const EXIT_UNINSTALL_FILES_FAILED: u32 = 54;
pub const EXIT_INVALID_ARGS: u32 = 64;
pub const EXIT_NOT_ELEVATED: u32 = 70;
pub const EXIT_ELEVATION_LAUNCH_FAILED: u32 = 71;
pub const EXIT_UAC_CANCELLED: u32 = 1223;

pub const SETUP_USAGE: &str = "\
usage: gpui-proxy-service-setup.exe <--install-service|--repair-service|--upgrade-service|--uninstall-service> [options]
  or:  gpui-proxy-service-setup.exe --action <Install|Repair|Upgrade|Uninstall> [options]
options:
  --payload-dir <dir>           Directory containing gpui-proxy-service.exe (and mihomo.exe)
  --manifest-path <file>        service-manifest.json path (verified by SHA-256 and size when present)
  --core-source-dir <dir>       Additional directory searched for mihomo.exe
  --authorized-user-sid <sid>   Resolvable user-account SID for pipe ACL (LookupAccountSidW SidTypeUser verified)
  --result-path <file>          Write compact JSON result to this file as well as stdout
  --stop-timeout-sec <1..300>   SCM stop timeout (default 45)
  --start-timeout-sec <1..300>  SCM start timeout (default 45)
  --delete-timeout-sec <1..120> SCM delete timeout (default 20)
  --remove-service-data         Uninstall: also remove runtime/providers and settings.json
  --elevate                     Self-elevate via UAC runas if not already elevated (default: exit 70)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupAction {
    Install,
    Repair,
    Upgrade,
    Uninstall,
}

impl SetupAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Install => "Install",
            Self::Repair => "Repair",
            Self::Upgrade => "Upgrade",
            Self::Uninstall => "Uninstall",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupOptions {
    pub action: SetupAction,
    pub payload_dir: Option<PathBuf>,
    pub manifest_path: Option<PathBuf>,
    pub core_source_dir: Option<PathBuf>,
    pub authorized_user_sid: Option<String>,
    pub result_path: Option<PathBuf>,
    pub remove_service_data: bool,
    pub elevate: bool,
    pub stop_timeout_sec: u64,
    pub start_timeout_sec: u64,
    pub delete_timeout_sec: u64,
}

pub fn parse_setup_args(args: &[String]) -> Result<SetupOptions, String> {
    let mut action: Option<SetupAction> = None;
    let mut payload_dir = None;
    let mut manifest_path = None;
    let mut core_source_dir = None;
    let mut authorized_user_sid = None;
    let mut result_path = None;
    let mut remove_service_data = false;
    let mut elevate = false;
    let mut stop_timeout_sec = 45u64;
    let mut start_timeout_sec = 45u64;
    let mut delete_timeout_sec = 20u64;

    let set_action = |slot: &mut Option<SetupAction>, a: SetupAction| -> Result<(), String> {
        if let Some(prev) = slot
            && *prev != a
        {
            return Err("multiple conflicting service actions requested".to_string());
        }
        *slot = Some(a);
        Ok(())
    };

    let mut i = 0usize;
    while i < args.len() {
        let raw = &args[i];
        if raw == "--help" || raw == "-h" {
            return Err(SETUP_USAGE.to_string());
        }
        let (flag, inline_val): (&str, Option<&str>) = match raw.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (raw.as_str(), None),
        };
        let mut value_for = |name: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                if v.is_empty() {
                    return Err(format!("{name} requires a non-empty value"));
                }
                return Ok(v.to_string());
            }
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("{name} requires a value"))?;
            if v.starts_with("--") {
                return Err(format!("{name} requires a value, got flag {v}"));
            }
            i += 1;
            Ok(v.clone())
        };
        match flag {
            "--install-service" => {
                if inline_val.is_some() {
                    return Err("--install-service takes no value".to_string());
                }
                set_action(&mut action, SetupAction::Install)?;
                i += 1;
            }
            "--repair-service" => {
                if inline_val.is_some() {
                    return Err("--repair-service takes no value".to_string());
                }
                set_action(&mut action, SetupAction::Repair)?;
                i += 1;
            }
            "--upgrade-service" => {
                if inline_val.is_some() {
                    return Err("--upgrade-service takes no value".to_string());
                }
                set_action(&mut action, SetupAction::Upgrade)?;
                i += 1;
            }
            "--uninstall-service" => {
                if inline_val.is_some() {
                    return Err("--uninstall-service takes no value".to_string());
                }
                set_action(&mut action, SetupAction::Uninstall)?;
                i += 1;
            }
            "--action" => {
                let v = value_for("--action")?;
                let a = match v.to_ascii_lowercase().as_str() {
                    "install" => SetupAction::Install,
                    "repair" => SetupAction::Repair,
                    "upgrade" => SetupAction::Upgrade,
                    "uninstall" => SetupAction::Uninstall,
                    _ => return Err(format!("invalid --action '{v}'")),
                };
                set_action(&mut action, a)?;
                i += 1;
            }
            "--payload-dir" => {
                payload_dir = Some(PathBuf::from(value_for("--payload-dir")?));
                i += 1;
            }
            "--manifest-path" => {
                manifest_path = Some(PathBuf::from(value_for("--manifest-path")?));
                i += 1;
            }
            "--core-source-dir" => {
                core_source_dir = Some(PathBuf::from(value_for("--core-source-dir")?));
                i += 1;
            }
            "--authorized-user-sid" => {
                authorized_user_sid = Some(value_for("--authorized-user-sid")?);
                i += 1;
            }
            "--result-path" => {
                result_path = Some(PathBuf::from(value_for("--result-path")?));
                i += 1;
            }
            "--remove-service-data" => {
                if inline_val.is_some() {
                    return Err("--remove-service-data takes no value".to_string());
                }
                remove_service_data = true;
                i += 1;
            }
            "--elevate" => {
                if inline_val.is_some() {
                    return Err("--elevate takes no value".to_string());
                }
                elevate = true;
                i += 1;
            }
            "--stop-timeout-sec" => {
                stop_timeout_sec = parse_range_u64(&value_for("--stop-timeout-sec")?, 1, 300)?;
                i += 1;
            }
            "--start-timeout-sec" => {
                start_timeout_sec = parse_range_u64(&value_for("--start-timeout-sec")?, 1, 300)?;
                i += 1;
            }
            "--delete-timeout-sec" => {
                delete_timeout_sec = parse_range_u64(&value_for("--delete-timeout-sec")?, 1, 120)?;
                i += 1;
            }
            _ => return Err(format!("unsupported setup argument '{raw}'\n{SETUP_USAGE}")),
        }
    }

    if let Some(ref rp) = result_path {
        validate_result_path(rp).map_err(|e| format!("invalid --result-path: {e}"))?;
    }
    let action = action.ok_or_else(|| {
        format!("exactly one action verb is required (--install-service, --repair-service, --upgrade-service, --uninstall-service)\n{SETUP_USAGE}")
    })?;
    if let Some(ref sid) = authorized_user_sid {
        validate_user_sid(sid)
            .map_err(|e| format!("--authorized-user-sid is not a valid user SID: {e}"))?;
    }
    Ok(SetupOptions {
        action,
        payload_dir,
        manifest_path,
        core_source_dir,
        authorized_user_sid,
        result_path,
        remove_service_data,
        elevate,
        stop_timeout_sec,
        start_timeout_sec,
        delete_timeout_sec,
    })
}

fn parse_range_u64(raw: &str, min: u64, max: u64) -> Result<u64, String> {
    let v: u64 = raw
        .parse()
        .map_err(|_| format!("expected integer in {min}..={max}, got '{raw}'"))?;
    if !(min..=max).contains(&v) {
        return Err(format!("value {v} outside {min}..={max}"));
    }
    Ok(v)
}

fn psid_to_string(sid: PSID) -> Result<String, String> {
    if sid.is_null() {
        return Err("SID pointer is null".to_string());
    }
    let mut wide: windows_sys::core::PWSTR = ptr::null_mut();
    // SAFETY: sid is non-null and wide points to a valid out-slot for the LocalAlloc'd SID string.
    if unsafe { ConvertSidToStringSidW(sid, &mut wide) } == 0 || wide.is_null() {
        return Err("ConvertSidToStringSidW failed".to_string());
    }
    // SAFETY: ConvertSidToStringSidW succeeded and returned a fresh LocalAlloc UTF-16 string pointer
    // in wide; LocalFreeGuard owns it exclusively and frees it once with LocalFree on scope exit.
    let _guard = unsafe { LocalFreeGuard::from_raw_handle(wide.cast()) };
    let mut len = 0usize;
    while len < 256 {
        // SAFETY: wide points into a NUL-terminated string buffer bounded to at most 256 units.
        if unsafe { *wide.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    if len == 256 {
        return Err("converted SID string exceeded 256 UTF-16 units".to_string());
    }
    // SAFETY: the bounded scan above confirmed len readable UTF-16 units before the NUL terminator.
    let units = unsafe { std::slice::from_raw_parts(wide, len) };
    String::from_utf16(units).map_err(|_| "SID string is not valid UTF-16".to_string())
}

fn sid_structure(psid: PSID) -> Result<(u64, Vec<u32>), String> {
    if psid.is_null() {
        return Err("SID pointer is null".to_string());
    }
    // SAFETY: psid is non-null; IsValidSid and GetLengthSid verify structure before any sub-authority pointer dereference, and each returned pointer is null-checked before reading.
    unsafe {
        if IsValidSid(psid) == 0 || GetLengthSid(psid) == 0 {
            return Err("SID failed IsValidSid or has zero length".to_string());
        }
        let auth_ptr = GetSidIdentifierAuthority(psid);
        if auth_ptr.is_null() {
            return Err("GetSidIdentifierAuthority returned null".to_string());
        }
        let mut authority = 0u64;
        for b in (*auth_ptr).Value {
            authority = (authority << 8) | u64::from(b);
        }
        let count_ptr = GetSidSubAuthorityCount(psid);
        if count_ptr.is_null() {
            return Err("GetSidSubAuthorityCount returned null".to_string());
        }
        let count = usize::from(*count_ptr);
        if count > 15 {
            return Err(format!(
                "SID sub-authority count {count} exceeds Windows maximum 15"
            ));
        }
        let mut subs = Vec::with_capacity(count);
        for i in 0..count {
            let sub_ptr = GetSidSubAuthority(psid, i as u32);
            if sub_ptr.is_null() {
                return Err(format!("GetSidSubAuthority({i}) returned null"));
            }
            subs.push(*sub_ptr);
        }
        Ok((authority, subs))
    }
}

/// Validates an explicit/persisted string SID using positive account evidence: strict format,
/// ConvertStringSidToSidW, IsValidSid and LookupAccountSidW == SidTypeUser. Any lookup failure
/// (including ERROR_NONE_MAPPED) fails closed; cached accounts resolvable by LSA are accepted.
pub fn validate_user_sid(sid: &str) -> Result<(), String> {
    if !is_strict_sid_string(sid) {
        return Err("SID must be a non-empty strict numeric S-1-... string".to_string());
    }
    let wide = wide_null(sid).map_err(|e| format!("encode SID as UTF-16 failed: {e}"))?;
    let mut psid: PSID = ptr::null_mut();
    // SAFETY: wide is a NUL-terminated UTF-16 string and &mut psid is a valid out-pointer for the allocated binary SID.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) } == 0 || psid.is_null() {
        return Err(format!("ConvertStringSidToSidW failed for SID '{sid}'"));
    }
    // SAFETY: ConvertStringSidToSidW returned a fresh LocalAlloc binary SID in non-null psid owned
    // solely by this guard until LocalFree on drop; borrowed by sid_structure below.
    let _guard = unsafe { LocalFreeGuard::from_raw_handle(psid) };
    let _ = sid_structure(psid)?;

    let mut name_cap = 256usize;
    let mut domain_cap = 256usize;
    for _ in 0..2 {
        let mut name_buf = vec![0u16; name_cap];
        let mut domain_buf = vec![0u16; domain_cap];
        let mut cch_name = name_buf.len() as u32;
        let mut cch_domain = domain_buf.len() as u32;
        let mut use_type: SID_NAME_USE = 0;
        // SAFETY: psid is a valid binary SID owned by _guard; buffers and their length pointers match allocated capacities.
        let ok = unsafe {
            LookupAccountSidW(
                ptr::null(),
                psid,
                name_buf.as_mut_ptr(),
                &mut cch_name,
                domain_buf.as_mut_ptr(),
                &mut cch_domain,
                &mut use_type,
            )
        };
        if ok != 0 {
            if use_type == SidTypeUser {
                return Ok(());
            }
            return Err(format!(
                "SID '{sid}' resolves to account type {use_type}, not a user account (SidTypeUser required)"
            ));
        }
        // SAFETY: GetLastError reads the thread-local error code immediately after LookupAccountSidW failed.
        let err = unsafe { GetLastError() };
        if err == 122 {
            name_cap = (cch_name as usize).saturating_add(2).min(65_536);
            domain_cap = (cch_domain as usize).saturating_add(2).min(65_536);
            continue;
        }
        return Err(format!(
            "LookupAccountSidW failed for SID '{sid}' (Win32 {err}); refusing unverified SID without SidTypeUser evidence"
        ));
    }
    Err(format!(
        "SID '{sid}' lookup failed due to insufficient buffer size"
    ))
}

/// Validates a SID string read from a real Windows access token's TokenUser for offline token
/// sources only (explorer.exe owner or current process token). Never use for explicit or persisted
/// string inputs. Rejects SYSTEM/service/group/well-known SIDs and non-user SID shapes.
pub fn validate_token_user_sid(sid: &str) -> Result<(), String> {
    if !is_strict_sid_string(sid) {
        return Err("token SID must be a non-empty strict numeric S-1-... string".to_string());
    }
    let wide = wide_null(sid).map_err(|e| format!("encode token SID as UTF-16 failed: {e}"))?;
    let mut psid: PSID = ptr::null_mut();
    // SAFETY: wide is a NUL-terminated UTF-16 string and &mut psid is a valid out-pointer for the allocated binary SID.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) } == 0 || psid.is_null() {
        return Err(format!(
            "ConvertStringSidToSidW failed for token SID '{sid}'"
        ));
    }
    // SAFETY: ConvertStringSidToSidW returned a fresh LocalAlloc binary SID in non-null psid owned
    // solely by this guard until LocalFree on drop; borrowed by sid_structure below.
    let _guard = unsafe { LocalFreeGuard::from_raw_handle(psid) };
    let (authority, subs) = sid_structure(psid)?;

    let is_user_token_shape = match authority {
        5 => subs.len() == 5 && subs[0] == 21 && subs[4] >= 500 && !(512..=553).contains(&subs[4]),
        12 => subs.len() == 5 && subs[0] == 1,
        _ => false,
    };
    if is_user_token_shape {
        Ok(())
    } else {
        Err(format!(
            "token SID '{sid}' is not a user-account shape (authority {authority}, non-user/well-known/service/group rejected)"
        ))
    }
}

fn process_token_user_sid(pid: u32) -> Option<String> {
    // SAFETY: OpenProcess with limited query access and inherit=false returns an owned handle or sentinel.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() || process == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: process is a fresh non-null, non-sentinel process handle exclusively owned by this guard.
    let process_guard = unsafe { HandleGuard::from_raw_handle(process) };
    let mut token = ptr::null_mut();
    // SAFETY: process_guard.as_raw() is a live process handle and &mut token receives an owned token handle.
    if unsafe { OpenProcessToken(process_guard.as_raw(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return None;
    }
    // SAFETY: OpenProcessToken succeeded with non-null token; token is a fresh kernel token handle
    // exclusively transferred to this guard and closed once via CloseHandle on drop.
    let token_guard = unsafe { HandleGuard::from_raw_handle(token) };

    let mut needed = 0u32;
    // SAFETY: documented GetTokenInformation size query with null buffer and zero buffer length on a live token handle.
    unsafe {
        let _ = GetTokenInformation(
            token_guard.as_raw(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if (needed as usize) < size_of::<TOKEN_USER>() || needed > 1024 * 1024 {
        return None;
    }
    let word_size = size_of::<usize>();
    let capacity_bytes = (needed as usize).div_ceil(word_size) * word_size;
    let mut buffer = vec![0usize; capacity_bytes / word_size];
    let mut returned = 0u32;
    // SAFETY: buffer has capacity_bytes bytes and usize word alignment sufficient for TOKEN_USER;
    // token_guard.as_raw() is a live borrowed token handle kept open for the call.
    if unsafe {
        GetTokenInformation(
            token_guard.as_raw(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            capacity_bytes as u32,
            &mut returned,
        )
    } == 0
    {
        return None;
    }
    if (returned as usize) < size_of::<TOKEN_USER>() || (returned as usize) > capacity_bytes {
        return None;
    }
    // SAFETY: returned byte count covers the TOKEN_USER header and buffer is aligned for PSID pointer reads.
    let sid = unsafe {
        ptr::read(
            (buffer.as_ptr() as *const u8)
                .add(std::mem::offset_of!(TOKEN_USER, User.Sid))
                .cast::<PSID>(),
        )
    };
    psid_to_string(sid).ok()
}

fn active_console_explorer_sid() -> Option<String> {
    // SAFETY: WTSGetActiveConsoleSessionId takes no arguments and returns a DWORD session id or 0xFFFFFFFF.
    let active_session = unsafe { WTSGetActiveConsoleSessionId() };
    if active_session == u32::MAX {
        return None;
    }
    // SAFETY: CreateToolhelp32Snapshot with TH32CS_SNAPPROCESS returns an owned snapshot handle.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: snap is a fresh non-null, non-sentinel snapshot handle exclusively owned by this guard.
    let snap_guard = unsafe { HandleGuard::from_raw_handle(snap) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: snap_guard.as_raw() is a live snapshot handle and entry.dwSize is initialized to size_of::<PROCESSENTRY32W>().
    let mut ok = unsafe { Process32FirstW(snap_guard.as_raw(), &mut entry) };
    while ok != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        if String::from_utf16_lossy(&entry.szExeFile[..len]).eq_ignore_ascii_case("explorer.exe") {
            let mut session_id = u32::MAX;
            // SAFETY: entry.th32ProcessID is a snapshot process id and &mut session_id is a valid out-pointer.
            if unsafe { ProcessIdToSessionId(entry.th32ProcessID, &mut session_id) } != 0
                && session_id == active_session
                && let Some(sid_str) = process_token_user_sid(entry.th32ProcessID)
                && validate_token_user_sid(&sid_str).is_ok()
            {
                return Some(sid_str);
            }
        }
        // SAFETY: snap_guard.as_raw() is a live snapshot handle and entry retains its valid dwSize across iterations.
        ok = unsafe { Process32NextW(snap_guard.as_raw(), &mut entry) };
    }
    None
}

pub fn is_process_elevated() -> bool {
    let mut token = ptr::null_mut();
    // SAFETY: GetCurrentProcess() is a process pseudo-handle borrowed only for OpenProcessToken; on
    // success token receives a fresh owned access-token handle (null checked).
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return false;
    }
    // SAFETY: token is a non-null owned token handle from OpenProcessToken, exclusively transferred
    // to this guard and closed once with CloseHandle on scope exit (no manual CloseHandle needed).
    let token_guard = unsafe { HandleGuard::from_raw_handle(token) };
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    // SAFETY: token_guard.as_raw() is a live token handle kept open by token_guard; elevation and len
    // point to stack storage of size_of::<TOKEN_ELEVATION>() bytes matching the buffer length passed.
    let ok = unsafe {
        GetTokenInformation(
            token_guard.as_raw(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    ok != 0 && elevation.TokenIsElevated != 0
}

/// Runs `gpui-proxy-service-setup.exe` self-elevation via ShellExecuteExW `runas` and waits for the
/// elevated child, returning its exact exit code (1223 when the user cancels UAC). Only called from
/// the binary when `--elevate` is explicitly requested and the current process is not elevated.
pub fn elevate_self_and_wait(args: &[String]) -> u32 {
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };

    let exe = match std::env::current_exe() {
        Ok(p) => clean_verbatim(p),
        Err(_) => return EXIT_ELEVATION_LAUNCH_FAILED,
    };
    // Strip --elevate before reentry so the elevated child never re-triggers a UAC loop.
    let reentry_args = strip_elevate_args(args);
    let params = match quote_windows_args(reentry_args.iter().map(String::as_str)) {
        Ok(s) => s,
        Err(_) => return EXIT_INVALID_ARGS,
    };
    let (Ok(exe_w), Ok(params_w), Ok(verb_w)) = (
        wide_null(exe.as_os_str()),
        wide_null(&params),
        wide_null("runas"),
    ) else {
        return EXIT_ELEVATION_LAUNCH_FAILED;
    };

    // SAFETY: `info` is valid writable stack storage for ShellExecuteExW input/output fields; it is
    // zeroed with cbSize and input fields initialized to pointers to live NUL-terminated buffers
    // below that outlive the synchronous call while ShellExecuteExW writes hInstApp/hProcess etc.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb_w.as_ptr();
    info.lpFile = exe_w.as_ptr();
    info.lpParameters = if params.is_empty() {
        ptr::null()
    } else {
        params_w.as_ptr()
    };
    info.nShow = 1; // SW_SHOWNORMAL
    // SAFETY: info is initialized as above with buffers outliving the synchronous call; SEE_MASK_NOCLOSEPROCESS
    // guarantees hProcess is returned as an owned handle on success (wrapped in HandleGuard below).
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: ShellExecuteExW just failed on this thread; GetLastError reads thread-local error.
        let code = unsafe { GetLastError() };
        return shell_execute_launch_error_code(code);
    }
    if info.hProcess.is_null() || info.hProcess == INVALID_HANDLE_VALUE {
        return EXIT_ELEVATION_LAUNCH_FAILED;
    }
    // SAFETY: ShellExecuteExW succeeded with SEE_MASK_NOCLOSEPROCESS and a non-null/non-sentinel
    // hProcess; exclusive ownership transfers to this guard (closed once on drop).
    let process_guard = unsafe { HandleGuard::from_raw_handle(info.hProcess) };
    // SAFETY: process_guard holds a live process handle with SYNCHRONIZE|QUERY_LIMITED rights from
    // ShellExecuteExW; WaitForSingleObject borrows it and exit_code is a valid stack u32 out-pointer.
    let waited = unsafe { WaitForSingleObject(process_guard.as_raw(), u32::MAX) };
    let mut exit_code: u32 = EXIT_FAILED;
    // SAFETY: process_guard.as_raw() is a live process handle and exit_code is a writable stack u32.
    let got = unsafe { GetExitCodeProcess(process_guard.as_raw(), &mut exit_code) } != 0;
    if waited != WAIT_OBJECT_0 || !got {
        EXIT_FAILED
    } else {
        exit_code
    }
}

fn clean_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        p
    }
}

#[cfg(any(test, debug_assertions, feature = "test-faults"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupFaultPoint {
    AfterStaging,
    AfterBinaryCommit,
    AfterSettingsCommit,
    AfterScmRegister,
    BeforeServiceStart,
}

pub type CoreProcessProbe = Arc<dyn Fn(&Path) -> bool + Send + Sync>;
pub type StartTypeUpdater = Arc<dyn Fn(u32) -> Result<(), u32> + Send + Sync>;
pub type BinaryPathUpdater = Arc<dyn Fn(&str) -> Result<(), u32> + Send + Sync>;

pub struct SetupContext<'a> {
    pub paths: ServicePaths,
    pub backend: &'a dyn ScmBackend,
    pub strict_acl: bool,
    pub exe_dir: PathBuf,
    pub lock_timeout_ms: u32,
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    pub fault_point: Option<SetupFaultPoint>,
    pub core_process_running: Option<CoreProcessProbe>,
    pub update_start_type: Option<StartTypeUpdater>,
    pub update_binary_path: Option<BinaryPathUpdater>,
    pub restore_binary_path: Option<BinaryPathUpdater>,
}

impl<'a> SetupContext<'a> {
    pub fn production(paths: ServicePaths, backend: &'a dyn ScmBackend, exe_dir: PathBuf) -> Self {
        Self {
            paths,
            backend,
            strict_acl: true,
            exe_dir,
            lock_timeout_ms: 60_000,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_point: None,
            core_process_running: None,
            update_start_type: None,
            update_binary_path: None,
            restore_binary_path: None,
        }
    }

    pub fn for_test(paths: ServicePaths, backend: &'a dyn ScmBackend, exe_dir: PathBuf) -> Self {
        Self {
            paths,
            backend,
            strict_acl: false,
            exe_dir,
            lock_timeout_ms: 500,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_point: None,
            core_process_running: None,
            update_start_type: None,
            update_binary_path: None,
            restore_binary_path: None,
        }
    }

    fn set_service_start_type(&self, start_type: u32) -> Result<(), String> {
        if let Some(cb) = &self.update_start_type {
            cb(start_type).map_err(|code| {
                format!("update service start_type to {start_type} failed (Win32 {code})")
            })
        } else if self.strict_acl {
            win32_change_start_type(start_type).map_err(|code| {
                format!("ChangeServiceConfigW start_type={start_type} failed (Win32 {code})")
            })
        } else {
            Err("non-strict setup context has no update_start_type handler".to_string())
        }
    }

    fn set_binary_path_quoted(&self, binary_path_quoted: &str) -> Result<(), String> {
        if !binary_path_quoted.starts_with('"') || !binary_path_quoted.ends_with('"') {
            return Err(format!(
                "new SCM binary path must be quoted (got '{binary_path_quoted}')"
            ));
        }
        if let Some(cb) = &self.update_binary_path {
            cb(binary_path_quoted)
                .map_err(|code| format!("update SCM binary path failed (Win32 {code})"))
        } else if self.strict_acl {
            win32_change_binary_path(binary_path_quoted)
                .map_err(|code| format!("ChangeServiceConfigW binary path failed (Win32 {code})"))
        } else {
            Err("non-strict setup context has no update_binary_path handler".to_string())
        }
    }

    /// Restores the exact prior SCM binary_path captured in a verified pre-transaction snapshot.
    /// Only accepts a value that still resolves to this fixed service executable (quoted or unquoted,
    /// with no extra arguments), bypassing the NEW-registration quote guard so an original unquoted
    /// registration can be restored verbatim.
    fn restore_binary_path_prior(&self, prior: &str, expected_exe: &Path) -> Result<(), String> {
        if !is_trusted_prior_binary_value(prior, expected_exe) {
            return Err(format!(
                "refusing to restore unverified prior SCM binary path '{prior}'"
            ));
        }
        if let Some(cb) = &self.restore_binary_path {
            cb(prior).map_err(|code| format!("restore prior SCM binary path failed (Win32 {code})"))
        } else if self.strict_acl {
            win32_restore_prior_binary_path(prior).map_err(|code| {
                format!("ChangeServiceConfigW restore binary path failed (Win32 {code})")
            })
        } else {
            Err("non-strict setup context has no restore_binary_path handler".to_string())
        }
    }
}

fn is_trusted_prior_binary_value(value: &str, expected_exe: &Path) -> bool {
    if value.is_empty() || value.contains('\0') {
        return false;
    }
    if value.starts_with('"') {
        value
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .is_some_and(|inner| paths_lexically_equal(Path::new(inner), expected_exe))
    } else {
        !value.contains('"') && paths_lexically_equal(Path::new(value), expected_exe)
    }
}

fn win32_change_binary_path(binary_path_quoted: &str) -> Result<(), u32> {
    if !binary_path_quoted.starts_with('"') || !binary_path_quoted.ends_with('"') {
        return Err(87);
    }
    win32_change_binary_path_raw(binary_path_quoted)
}

fn win32_restore_prior_binary_path(prior: &str) -> Result<(), u32> {
    if prior.is_empty() || prior.contains(['\0', '\r', '\n']) || prior.len() > 32_768 {
        return Err(87);
    }
    // No surrounding-quote requirement here: before_cfg.binary_path may legitimately be unquoted.
    win32_change_binary_path_raw(prior)
}

fn win32_change_binary_path_raw(binary_path_value: &str) -> Result<(), u32> {
    let service_name_w = wide_null(SERVICE_NAME).map_err(|_| 87u32)?;
    let bin_w = wide_null(binary_path_value).map_err(|_| 87u32)?;
    // SAFETY: null database/machine names with SC_MANAGER_CONNECT open the local SCM and return an
    // owned SC_HANDLE on non-null; ScHandleGuard closes it once with CloseServiceHandle on drop.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        // SAFETY: OpenSCManagerW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: scm is a fresh non-null SC_HANDLE exclusively owned by this guard.
    let scm_guard = unsafe { ScHandleGuard::from_raw_handle(scm) };
    // SAFETY: scm_guard.as_raw() is a live borrowed SCM handle; service_name_w is NUL-terminated and
    // alive for the call; returned SC_HANDLE (if non-null) is a fresh owned service handle.
    let svc = unsafe {
        OpenServiceW(
            scm_guard.as_raw(),
            service_name_w.as_ptr(),
            SERVICE_CHANGE_CONFIG,
        )
    };
    if svc.is_null() {
        // SAFETY: OpenServiceW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: svc is a fresh non-null SC_HANDLE exclusively owned by this guard (closed once on drop).
    let svc_guard = unsafe { ScHandleGuard::from_raw_handle(svc) };
    // SAFETY: svc_guard.as_raw() is a live service handle with SERVICE_CHANGE_CONFIG access; bin_w is
    // NUL-terminated and alive for the call; other pointers use SERVICE_NO_CHANGE/null per contract.
    if unsafe {
        ChangeServiceConfigW(
            svc_guard.as_raw(),
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            bin_w.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    } == 0
    {
        // SAFETY: ChangeServiceConfigW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    Ok(())
}

fn win32_change_start_type(start_type: u32) -> Result<(), u32> {
    let service_name_w = wide_null(SERVICE_NAME).map_err(|_| 87u32)?;
    // SAFETY: null machine/database names with SC_MANAGER_CONNECT return a fresh owned SCM handle on
    // non-null; ownership transfers to ScHandleGuard below.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        // SAFETY: OpenSCManagerW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: scm is a fresh non-null SC_HANDLE exclusively owned by this guard.
    let scm_guard = unsafe { ScHandleGuard::from_raw_handle(scm) };
    // SAFETY: scm_guard.as_raw() is a live borrowed SCM handle; service_name_w is NUL-terminated and
    // alive for the call; returned SC_HANDLE (if non-null) is a fresh owned service handle.
    let svc = unsafe {
        OpenServiceW(
            scm_guard.as_raw(),
            service_name_w.as_ptr(),
            SERVICE_CHANGE_CONFIG,
        )
    };
    if svc.is_null() {
        // SAFETY: OpenServiceW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: svc is a fresh non-null SC_HANDLE exclusively owned by this guard (closed once on drop).
    let svc_guard = unsafe { ScHandleGuard::from_raw_handle(svc) };
    // SAFETY: svc_guard.as_raw() is a live service handle with SERVICE_CHANGE_CONFIG access; start_type
    // is a Win32 start type and null/service-no-change pointers follow ChangeServiceConfigW contract.
    if unsafe {
        ChangeServiceConfigW(
            svc_guard.as_raw(),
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
        )
    } == 0
    {
        // SAFETY: ChangeServiceConfigW just failed on this thread; GetLastError is thread-local.
        return Err(unsafe { GetLastError() });
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct SetupReport {
    pub exit_code: u32,
    pub value: Value,
}

impl SetupReport {
    pub fn json_compact(&self) -> String {
        serde_json::to_string(&self.value)
            .unwrap_or_else(|_| "{\"status\":\"serialization_error\"}".to_string())
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.value.get(key).and_then(Value::as_str)
    }
}

fn strip_elevate_args(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|a| a.as_str() != "--elevate" && !a.starts_with("--elevate="))
        .cloned()
        .collect()
}

fn shell_execute_launch_error_code(code: u32) -> u32 {
    // ERROR_ACCESS_DENIED (5) is an access/policy denial, NOT user cancellation; only
    // ERROR_CANCELLED (1223) reports the UAC-cancelled exit code.
    if code == ERROR_CANCELLED {
        EXIT_UAC_CANCELLED
    } else {
        EXIT_ELEVATION_LAUNCH_FAILED
    }
}

fn is_path_at_or_under(path: &Path, root: &Path) -> bool {
    let p = normalized_path_key(path);
    let r = normalized_path_key(root);
    (!r.is_empty() && p == r) || path_is_strictly_inside(path, root)
}

/// Validates `--result-path` without writing anything: absolute local disk path, outside Windows,
/// Program Files and service protected roots, non-reparse target and reparse-free existing ancestors.
pub fn validate_result_path(path: &Path) -> Result<(), String> {
    validate_absolute_disk_path(path).map_err(|e| e.to_string())?;
    if path.parent().is_none() {
        return Err("result path cannot be a drive root".to_string());
    }
    let sp =
        ServicePaths::discover().map_err(|e| format!("discover protected roots failed: {e}"))?;
    if is_path_at_or_under(path, &sp.program_files_root) {
        return Err(format!(
            "result path must not be inside Program Files root {}",
            sp.program_files_root.display()
        ));
    }
    if let Some(pf_parent) = sp.program_files_root.parent() {
        let pf_x86 = pf_parent.join("Program Files (x86)");
        if is_path_at_or_under(path, &pf_x86) {
            return Err("result path must not be inside Program Files (x86)".to_string());
        }
    }
    let service_data_root = sp
        .program_data_root
        .join(gpui_proxy_platform::privilege::SERVICE_PRODUCT_DIR);
    if is_path_at_or_under(path, &service_data_root)
        || is_path_at_or_under(path, &sp.program_data_root)
    {
        return Err(format!(
            "result path must not be inside protected service/ProgramData root {}",
            service_data_root.display()
        ));
    }
    if let Some(drive_root) = sp.program_data_root.parent() {
        let windows_dir = drive_root.join("Windows");
        if is_path_at_or_under(path, &windows_dir) {
            return Err(format!(
                "result path must not be inside Windows directory {}",
                windows_dir.display()
            ));
        }
    }

    let wide = wide_null(path.as_os_str())
        .map_err(|e| format!("result path contains embedded NUL: {e}"))?;
    // SAFETY: wide is a valid NUL-terminated path string; GetFileAttributesW never follows symlinks
    // to write and only returns metadata attributes.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs != INVALID_FILE_ATTRIBUTES {
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("result path itself is a reparse point".to_string());
        }
        if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err("result path is an existing directory".to_string());
        }
    }

    let parent = path
        .parent()
        .ok_or_else(|| "result path has no parent directory".to_string())?;
    let chain = ancestor_paths_through(parent).map_err(|e| e.to_string())?;
    for anc in &chain {
        match open_pinned_directory(anc, 0) {
            Ok(_) => {}
            Err(PathBoundaryError::NotFound(_)) => continue,
            Err(e) => {
                return Err(format!(
                    "result path ancestor {} failed pinned reparse/path check: {e}",
                    anc.display()
                ));
            }
        }
    }
    Ok(())
}

/// RAII cleanup for a same-directory result temp file: removes the temp path on any failure
/// before atomic replacement, while never touching the destination file.
struct ResultTempCleanup {
    path: PathBuf,
    active: bool,
}

impl Drop for ResultTempCleanup {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultWriteStage {
    OpenedTemp,
    WroteTemp,
    SyncedTemp,
    BeforeReplace,
}

fn verify_result_handle(
    path: &Path,
    handle: std::os::windows::io::RawHandle,
) -> Result<(), String> {
    // SAFETY: zeroed BY_HANDLE_FILE_INFORMATION is valid output storage once filled by Win32.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: handle is a live, open file handle owned by the caller and kept open across this call;
    // info points to writable stack storage of matching size. Ownership is not taken.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(format!(
            "GetFileInformationByHandle failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err("result handle is a reparse point or directory".to_string());
    }
    // SAFETY: handle is a live open file handle owned by the caller and kept open for this call;
    // final_path_for_handle only borrows it and returns an owned normalized DOS path string.
    let clean = unsafe { final_path_for_handle(handle) }
        .map_err(|e| format!("GetFinalPathNameByHandleW failed for result handle: {e}"))?;
    if clean.starts_with(r"\\") || !paths_lexically_equal(Path::new(&clean), path) {
        return Err(format!("result handle final path mismatch: {clean}"));
    }
    Ok(())
}

/// Writes result JSON through an exclusive, same-directory pinned temp file, flushes/syncs and
/// verifies content/size/final path on pinned handles, then atomically replaces the destination and
/// re-verifies the final non-reparse object. Any failure before atomic replace preserves the prior
/// destination bytes intact and deletes the temp file (no partial/destructive overwrite).
pub fn write_result_json_pinned(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_result_json_inner(path, bytes, |_, _| Ok(()))
}

fn write_result_json_inner<F>(path: &Path, bytes: &[u8], mut on_stage: F) -> Result<(), String>
where
    F: FnMut(ResultWriteStage, &Path) -> Result<(), String>,
{
    validate_result_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| "result path has no parent directory".to_string())?;
    let chain = ancestor_paths_through(parent).map_err(|e| e.to_string())?;
    let mut pinned_dirs = Vec::new();
    for anc in &chain {
        match open_pinned_directory(anc, 0) {
            Ok(p) => pinned_dirs.push(p),
            Err(PathBoundaryError::NotFound(_)) => {
                fs::create_dir(anc)
                    .map_err(|e| format!("create single-level dir {}: {e}", anc.display()))?;
                let p = open_pinned_directory(anc, 0)
                    .map_err(|e| format!("pin newly created dir {}: {e}", anc.display()))?;
                pinned_dirs.push(p);
            }
            Err(e) => return Err(format!("pin parent {}: {e}", anc.display())),
        }
    }

    let tmp_path = parent.join(format!(".result-tmp-{}.tmp", Uuid::new_v4().simple()));
    // Declared before `file` so drop order closes the File handle before removing the temp path.
    let mut tmp_guard = ResultTempCleanup {
        path: tmp_path.clone(),
        active: true,
    };

    let wide_tmp = wide_null(tmp_path.as_os_str())
        .map_err(|e| format!("result temp path contains embedded NUL: {e}"))?;
    // SAFETY: wide_tmp is NUL-terminated; CREATE_NEW with FILE_FLAG_OPEN_REPARSE_POINT atomically
    // creates a brand-new regular file and fails if any object/link already exists. Sharing excludes
    // FILE_SHARE_WRITE and FILE_SHARE_DELETE so no other writer can modify or delete temp in flight.
    // File takes single RAII ownership of the returned handle.
    let raw = unsafe {
        CreateFileW(
            wide_tmp.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ,
            ptr::null(),
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateFileW(result temp) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: raw is a non-null, non-sentinel owned handle transferred exactly once to File.
    let mut file = unsafe { std::fs::File::from_raw_handle(raw) };
    verify_result_handle(&tmp_path, file.as_raw_handle())?;
    on_stage(ResultWriteStage::OpenedTemp, &tmp_path)?;

    file.write_all(bytes)
        .map_err(|e| format!("write result temp: {e}"))?;
    on_stage(ResultWriteStage::WroteTemp, &tmp_path)?;

    file.flush()
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("flush/sync result temp: {e}"))?;
    on_stage(ResultWriteStage::SyncedTemp, &tmp_path)?;

    // Verify size, non-reparse attributes and final path on the exact pinned write handle, then read
    // back through that same handle to confirm the synced content matches byte-for-byte.
    verify_result_handle(&tmp_path, file.as_raw_handle())?;
    let expected_len = u64::try_from(bytes.len()).map_err(|e| e.to_string())?;
    let actual_len = file
        .metadata()
        .map_err(|e| format!("stat result temp handle: {e}"))?
        .len();
    if actual_len != expected_len {
        return Err(format!(
            "result temp size mismatch after sync: expected {expected_len}, got {actual_len}"
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek result temp: {e}"))?;
    let mut read_back = Vec::with_capacity(bytes.len());
    file.read_to_end(&mut read_back)
        .map_err(|e| format!("read back result temp: {e}"))?;
    if read_back != bytes {
        return Err("result temp content mismatch after sync".to_string());
    }
    drop(file);

    on_stage(ResultWriteStage::BeforeReplace, &tmp_path)?;
    atomic_replace_file(&tmp_path, path)?;
    tmp_guard.active = false;

    // Re-open final destination through a pinned FILE_FLAG_OPEN_REPARSE_POINT handle (never follows
    // links) and verify handle final path and exact bytes of the replaced object.
    let final_pinned = open_pinned_file(path, GENERIC_READ)
        .map_err(|e| format!("pin replaced result file: {e}"))?;
    let mut final_file = final_pinned.into_file();
    verify_result_handle(path, final_file.as_raw_handle())?;
    let mut final_bytes = Vec::with_capacity(bytes.len());
    final_file
        .read_to_end(&mut final_bytes)
        .map_err(|e| format!("read back replaced result file: {e}"))?;
    if final_bytes != bytes {
        return Err("replaced result file content mismatch".to_string());
    }
    drop(pinned_dirs);
    Ok(())
}

pub fn emit_report(report: &SetupReport, result_path: Option<&Path>) {
    let json_text = report.json_compact();
    if let Some(p) = result_path
        && let Err(e) = write_result_json_pinned(p, json_text.as_bytes())
    {
        eprintln!(
            "gpui-proxy-service-setup: failed writing result file {}: {e}",
            p.display()
        );
    }
    println!("SERVICE_SETUP_RESULT {json_text}");
    let _ = std::io::stdout().flush();
}

fn base_report(
    action: SetupAction,
    exit_code: u32,
    status: &str,
    message: impl Into<String>,
    service_installed: bool,
    service_running: bool,
) -> SetupReport {
    let value = json!({
        "action": action.as_str(),
        "status": status,
        "exitCode": exit_code,
        "message": message.into(),
        "serviceInstalled": service_installed,
        "serviceRunning": service_running,
        "rolledBack": false,
        "partialInstall": false,
        "userDataPreserved": true,
        "serviceDataPreserved": true,
    });
    SetupReport { exit_code, value }
}

struct TxFailure {
    code: u32,
    message: String,
}

impl TxFailure {
    fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ManifestFileEntry {
    sha256: String,
    size: u64,
}

#[derive(Debug, Deserialize)]
struct ServiceManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "serviceVersion")]
    service_version: String,
    #[serde(rename = "pinnedCoreSha256", default)]
    pinned_core_sha256: Option<String>,
    files: HashMap<String, ManifestFileEntry>,
}

struct ResolvedPayload {
    service_src: PathBuf,
    core_src: PathBuf,
    service_sha256: String,
    core_sha256: String,
    service_size: u64,
    core_size: u64,
    service_version: String,
}

fn file_sha_and_size(path: &Path) -> Result<(String, u64), String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    verify_no_reparse_points(path).map_err(|e| format!("reparse check {}: {e}", path.display()))?;
    let hash = sha256_file(path).map_err(|e| format!("sha256 {}: {e}", path.display()))?;
    Ok((hash.to_ascii_lowercase(), meta.len()))
}

fn assert_hash_and_size(path: &Path, expected_sha: &str, expected_size: u64) -> Result<(), String> {
    let (actual, size) = file_sha_and_size(path)?;
    if size != expected_size {
        return Err(format!(
            "size mismatch for {}: expected {expected_size}, got {size}",
            path.display()
        ));
    }
    if !actual.eq_ignore_ascii_case(expected_sha) {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {expected_sha}, got {actual}",
            path.display()
        ));
    }
    Ok(())
}

fn resolve_payload(opts: &SetupOptions, ctx: &SetupContext<'_>) -> Result<ResolvedPayload, String> {
    let mut payload_dirs = Vec::new();
    if let Some(pd) = &opts.payload_dir {
        payload_dirs.push(pd.clone());
    }
    payload_dirs.push(ctx.exe_dir.clone());

    let manifest_path = if let Some(mp) = &opts.manifest_path {
        Some(mp.clone())
    } else {
        payload_dirs
            .iter()
            .map(|d| d.join("service-manifest.json"))
            .find(|p| p.is_file())
    };

    let mut service_candidates = Vec::new();
    for d in &payload_dirs {
        service_candidates.push(d.join("gpui-proxy-service.exe"));
    }
    service_candidates.dedup();
    let service_src = service_candidates
        .iter()
        .find(|p| p.is_file())
        .cloned()
        .ok_or_else(|| {
            format!(
                "gpui-proxy-service.exe not found in payload candidates: {:?}",
                payload_dirs
            )
        })?;

    let mut core_candidates = Vec::new();
    for d in &payload_dirs {
        core_candidates.push(d.join("mihomo.exe"));
    }
    if let Some(csd) = &opts.core_source_dir {
        core_candidates.push(csd.join("mihomo.exe"));
        if let Some(parent) = csd.parent() {
            core_candidates.push(parent.join("mihomo.exe"));
        }
    }
    for d in &payload_dirs {
        core_candidates.push(d.join("resources").join("core").join("mihomo.exe"));
    }
    if let Some(parent) = ctx.exe_dir.parent() {
        core_candidates.push(parent.join("resources").join("core").join("mihomo.exe"));
    }
    core_candidates.dedup();

    if let Some(mpath) = manifest_path {
        if !mpath.is_file() {
            return Err(format!("service manifest not found: {}", mpath.display()));
        }
        let bytes =
            fs::read(&mpath).map_err(|e| format!("read manifest {}: {e}", mpath.display()))?;
        let m: ServiceManifest = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse service manifest failed: {e}"))?;
        if m.schema_version != 1 {
            return Err(format!(
                "unsupported service manifest schemaVersion {}",
                m.schema_version
            ));
        }
        if m.service_version.trim().is_empty() {
            return Err("manifest serviceVersion is empty".to_string());
        }
        let svc_entry = m
            .files
            .get("gpui-proxy-service.exe")
            .ok_or_else(|| "manifest files missing gpui-proxy-service.exe".to_string())?;
        let core_entry = m
            .files
            .get("mihomo.exe")
            .ok_or_else(|| "manifest files missing mihomo.exe".to_string())?;
        let svc_sha = svc_entry.sha256.to_ascii_lowercase();
        let core_sha = core_entry.sha256.to_ascii_lowercase();
        if !is_valid_sha256_hex(&svc_sha) || !is_valid_sha256_hex(&core_sha) {
            return Err("manifest binary sha256 format invalid".to_string());
        }
        if let Some(pin) = m.pinned_core_sha256.as_deref()
            && pin.to_ascii_lowercase() != core_sha
        {
            return Err("manifest mihomo.exe sha256 differs from pinnedCoreSha256".to_string());
        }
        if svc_entry.size == 0 || core_entry.size == 0 {
            return Err("manifest binary sizes must be positive".to_string());
        }

        assert_hash_and_size(&service_src, &svc_sha, svc_entry.size)?;
        let mut core_notes = Vec::new();
        let mut core_src = None;
        for cand in &core_candidates {
            if !cand.is_file() {
                continue;
            }
            match assert_hash_and_size(cand, &core_sha, core_entry.size) {
                Ok(()) => {
                    core_src = Some(cand.clone());
                    break;
                }
                Err(e) => core_notes.push(format!("{}: {e}", cand.display())),
            }
        }
        let core_src = core_src.ok_or_else(|| {
            format!(
                "no verified mihomo.exe matching manifest found ({})",
                core_notes.join("; ")
            )
        })?;
        Ok(ResolvedPayload {
            service_src,
            core_src,
            service_sha256: svc_sha,
            core_sha256: core_sha,
            service_size: svc_entry.size,
            core_size: core_entry.size,
            service_version: m.service_version,
        })
    } else {
        let (svc_sha, svc_size) = file_sha_and_size(&service_src)?;
        let core_src = core_candidates
            .into_iter()
            .find(|p| p.is_file())
            .ok_or_else(|| "mihomo.exe not found in payload/core-source candidates".to_string())?;
        let (core_sha, core_size) = file_sha_and_size(&core_src)?;
        Ok(ResolvedPayload {
            service_src,
            core_src,
            service_sha256: svc_sha,
            core_sha256: core_sha,
            service_size: svc_size,
            core_size,
            service_version: env!("CARGO_PKG_VERSION").to_string(),
        })
    }
}

struct SetupMutex {
    guard: HandleGuard,
    held: bool,
}

impl Drop for SetupMutex {
    fn drop(&mut self) {
        if self.held {
            // SAFETY: held is true only when this thread acquired ownership via WaitForSingleObject
            // (or abandoned acquisition); guard keeps the live mutex handle open until after release,
            // and HandleGuard closes the handle once after Drop returns.
            unsafe {
                let _ = ReleaseMutex(self.guard.as_raw());
            }
        }
    }
}

fn acquire_setup_mutex(install_dir_root: &Path, timeout_ms: u32) -> Result<SetupMutex, String> {
    let hash = gpui_proxy_platform::privilege::sha256_hex(
        install_dir_root
            .to_string_lossy()
            .to_ascii_lowercase()
            .as_bytes(),
    );
    let name = format!("Global\\gpui-proxy-service-setup-{}", &hash[..16]);
    let name_w = wide_null(&name).map_err(|e| format!("encode setup mutex name failed: {e}"))?;
    // Restrict the global setup mutex to SYSTEM and Administrators so non-admin local processes
    // cannot open, wait on or prematurely release the installer critical-section mutex.
    let sddl = format!("D:P(A;;FA;;;{SYSTEM_SID})(A;;FA;;;{ADMINISTRATORS_SID})");
    let sd = LocalSecurityDescriptor::from_sddl(&sddl)
        .map_err(|e| format!("build setup mutex SDDL failed: {e}"))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    // SAFETY: sa points to a valid LocalSecurityDescriptor SD kept alive for the CreateMutexW call
    // and name_w is NUL-terminated; returned handle (if valid) is fresh and owned by this thread.
    let handle = unsafe { CreateMutexW(&sa, 0, name_w.as_ptr()) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateMutexW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: handle is a fresh non-null, non-sentinel mutex handle exclusively owned by this guard,
    // which closes it once on drop (including all error paths below without manual CloseHandle).
    let guard = unsafe { HandleGuard::from_raw_handle(handle) };
    // SAFETY: guard holds a live mutex handle on the calling thread; WaitForSingleObject only borrows it.
    let wait = unsafe { WaitForSingleObject(guard.as_raw(), timeout_ms) };
    if wait == WAIT_OBJECT_0 || wait == 0x80 {
        Ok(SetupMutex { guard, held: true })
    } else {
        let msg = if wait == 0x102 {
            "timed out waiting for another service-setup instance to finish".to_string()
        } else {
            format!("setup mutex wait failed (status 0x{wait:x})")
        };
        Err(msg)
    }
}

fn query_service_config_opt(backend: &dyn ScmBackend) -> Result<Option<ServiceConfigInfo>, String> {
    match backend.query_service_config(SERVICE_NAME) {
        Ok(c) => Ok(Some(c)),
        Err(1060) => Ok(None),
        Err(code) => Err(format!(
            "QueryServiceConfigW failed with Win32 error {code}"
        )),
    }
}

fn query_service_status_opt(backend: &dyn ScmBackend) -> Option<ServiceStatusInfo> {
    backend.query_service_status(SERVICE_NAME).ok()
}

fn fixed_binary_path_matches(
    cfg: &ServiceConfigInfo,
    expected_quoted: &str,
    _expected_path: &Path,
) -> bool {
    // Exact quoted binary path required; unquoted paths are vulnerable to space-in-path hijacking.
    cfg.service_type == SERVICE_WIN32_OWN_PROCESS && cfg.binary_path == expected_quoted
}

fn is_unquoted_fixed_service_path(cfg: &ServiceConfigInfo, expected_path: &Path) -> bool {
    let raw = cfg.binary_path.as_str();
    cfg.service_type == SERVICE_WIN32_OWN_PROCESS
        && !raw.contains('"')
        && paths_lexically_equal(Path::new(raw), expected_path)
}

fn expected_quoted_path(exe: &Path) -> Result<String, TxFailure> {
    quote_executable_command(exe, &[]).map_err(|e| TxFailure::new(EXIT_INVALID_ARGS, e.to_string()))
}

fn stop_service_and_wait(ctx: &SetupContext<'_>, timeout_sec: u64) -> Result<(), String> {
    let cfg = query_service_config_opt(ctx.backend)?;
    if cfg.is_none() {
        return Ok(());
    }
    let st = query_service_status_opt(ctx.backend).map(|s| s.state);
    if st != Some(ServiceState::Stopped) && st.is_some() {
        match ctx.backend.stop_service(SERVICE_NAME) {
            Ok(()) => {}
            Err(1062) => {}
            Err(code) => {
                return Err(format!(
                    "ControlService(STOP) failed with Win32 error {code}"
                ));
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        match ctx.backend.query_service_status(SERVICE_NAME) {
            Ok(info) if info.state == ServiceState::Stopped => return Ok(()),
            Err(1060) => return Ok(()),
            Err(_) => {}
            Ok(_) => {}
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "service did not reach Stopped within {timeout_sec}s"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn start_service_and_wait(ctx: &SetupContext<'_>, timeout_sec: u64) -> Result<(), String> {
    match ctx.backend.start_service(SERVICE_NAME) {
        Ok(()) => {}
        Err(1056) => {} // Already running
        Err(code) => return Err(format!("StartServiceW failed with Win32 error {code}")),
    }
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        if let Ok(info) = ctx.backend.query_service_status(SERVICE_NAME)
            && info.state == ServiceState::Running
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "service did not reach Running within {timeout_sec}s"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_scm_absent(backend: &dyn ScmBackend, timeout_sec: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        if let Err(1060) = backend.query_service_config(SERVICE_NAME) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn target_core_running(ctx: &SetupContext<'_>) -> bool {
    if let Some(probe) = &ctx.core_process_running {
        return probe(&ctx.paths.core_exe);
    }
    is_core_process_running(&ctx.paths.core_exe)
}

fn wait_target_core_exit(ctx: &SetupContext<'_>, timeout_sec: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        if !target_core_running(ctx) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn is_core_process_running(expected_path: &Path) -> bool {
    // SAFETY: CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) returns a fresh owned snapshot handle or
    // INVALID_HANDLE_VALUE (checked below) that is transferred to HandleGuard once.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return false;
    }
    // SAFETY: snap is a fresh non-null, non-sentinel snapshot handle exclusively owned by this guard.
    let snap_guard = unsafe { HandleGuard::from_raw_handle(snap) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = false;
    // SAFETY: snap_guard holds a live snapshot handle and entry.dwSize is set to size_of::<PROCESSENTRY32W>();
    // entry points to writable stack storage that outlives each call.
    let mut ok = unsafe { Process32FirstW(snap_guard.as_raw(), &mut entry) };
    while ok != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        if name.eq_ignore_ascii_case("mihomo.exe") {
            // SAFETY: OpenProcess with limited query access and inherit=false returns a fresh owned
            // handle or null/INVALID (checked) whose exclusive ownership transfers to HandleGuard.
            let h =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID) };
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                // SAFETY: h is a non-null, non-sentinel owned process handle from OpenProcess above.
                let proc_guard = unsafe { HandleGuard::from_raw_handle(h) };
                if let Some(p) = query_process_image_path(proc_guard.as_raw())
                    && paths_lexically_equal(Path::new(&p), expected_path)
                {
                    found = true;
                }
            }
        }
        if found {
            break;
        }
        // SAFETY: snap_guard holds a live snapshot handle and entry retains valid dwSize each iteration.
        ok = unsafe { Process32NextW(snap_guard.as_raw(), &mut entry) };
    }
    found
}

fn query_process_image_path(process: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    let mut capacity = 1024usize;
    loop {
        let mut buf = vec![0u16; capacity];
        let mut size = buf.len() as u32;
        // SAFETY: process is a live open process handle borrowed from HandleGuard and kept open by
        // the caller; buf is a valid writable u16 buffer of size units and size is a stack out-u32.
        if unsafe { QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size) } != 0 {
            return (size as usize <= buf.len())
                .then(|| String::from_utf16_lossy(&buf[..size as usize]));
        }
        if capacity >= 32 * 1024 {
            return None;
        }
        capacity *= 2;
    }
}

fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    platform_atomic_replace_file(src, dst).map_err(|e| {
        format!(
            "MoveFileExW({} -> {}) failed: {e}",
            src.display(),
            dst.display()
        )
    })
}

fn ensure_dir_pinned_chain(dir: &Path) -> Result<(), String> {
    validate_absolute_disk_path(dir).map_err(|e| e.to_string())?;
    let chain = ancestor_paths_through(dir).map_err(|e| e.to_string())?;
    for anc in chain {
        match open_pinned_directory(&anc, 0) {
            Ok(_) => {}
            Err(PathBoundaryError::NotFound(_)) => {
                fs::create_dir(&anc)
                    .map_err(|e| format!("create single-level {}: {e}", anc.display()))?;
                open_pinned_directory(&anc, 0)
                    .map_err(|e| format!("pin new dir {}: {e}", anc.display()))?;
            }
            Err(e) => return Err(format!("pinned ancestor {}: {e}", anc.display())),
        }
    }
    Ok(())
}

fn write_bytes_atomic_protected(
    dst: &Path,
    bytes: &[u8],
    is_binary_acl: bool,
    strict_acl: bool,
) -> Result<(), String> {
    let dir = dst
        .parent()
        .ok_or_else(|| format!("no parent dir for {}", dst.display()))?;
    ensure_dir_pinned_chain(dir)?;
    let tmp = dir.join(format!(".tmp-{}.tmp", Uuid::new_v4().simple()));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("create temp {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("write temp {}: {e}", tmp.display()))?;
    }
    let apply = if is_binary_acl {
        apply_binary_file_acl(&tmp, strict_acl)
    } else {
        apply_runtime_file_acl(&tmp, strict_acl)
    };
    if let Err(e) = apply {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = atomic_replace_file(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if is_binary_acl {
        apply_binary_file_acl(dst, strict_acl)?;
        assert_acl(
            dst,
            ProtectedAclPolicy::default(),
            AclTarget::File,
            strict_acl,
        )?;
    } else {
        apply_runtime_file_acl(dst, strict_acl)?;
        assert_acl(
            dst,
            ProtectedAclPolicy::default(),
            AclTarget::File,
            strict_acl,
        )?;
    }
    Ok(())
}

fn apply_binary_file_acl(path: &Path, strict: bool) -> Result<(), String> {
    apply_acl_with_sddl(path, &service_binary_dacl_sddl(), strict, AclTarget::File)
}

fn apply_runtime_file_acl(path: &Path, strict: bool) -> Result<(), String> {
    apply_acl_with_sddl(path, &service_runtime_dacl_sddl(), strict, AclTarget::File)
}

fn apply_dir_acl(path: &Path, binary: bool, strict: bool) -> Result<(), String> {
    ensure_dir_pinned_chain(path)?;
    if !strict {
        return Ok(());
    }
    let sddl = if binary {
        service_binary_dacl_sddl()
    } else {
        service_runtime_dacl_sddl()
    };
    apply_acl_with_sddl(path, &sddl, strict, AclTarget::Directory)?;
    if let Ok(sp) = ServicePaths::discover() {
        if is_path_at_or_under(path, &sp.program_files_root) {
            validate_ancestor_chain_by_handle(
                path,
                &sp.program_files_root,
                ProtectedRootKind::ProgramFiles,
                ProtectedAclPolicy::default(),
            )
            .map_err(|e| format!("pinned ProgramFiles ancestor chain {}: {e}", path.display()))?;
        } else if is_path_at_or_under(path, &sp.program_data_root) {
            validate_ancestor_chain_by_handle(
                path,
                &sp.program_data_root,
                ProtectedRootKind::ProgramData,
                ProtectedAclPolicy::default(),
            )
            .map_err(|e| format!("pinned ProgramData ancestor chain {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

fn apply_acl_with_sddl(
    path: &Path,
    sddl: &str,
    strict: bool,
    target: AclTarget,
) -> Result<(), String> {
    if !strict {
        return Ok(());
    }
    // Pre-checks, SetSecurityInfo and post-check all execute against ONE pinned handle (no path TOCTOU).
    apply_protected_acl_by_handle(path, sddl, None, ProtectedAclPolicy::default(), target)
        .map_err(|e| format!("apply pinned protected DACL on {}: {e}", path.display()))
}

fn assert_acl(
    path: &Path,
    policy: ProtectedAclPolicy,
    target: AclTarget,
    strict: bool,
) -> Result<(), String> {
    if !strict {
        return Ok(());
    }
    let pinned = match target {
        AclTarget::Directory => open_pinned_directory(path, 0),
        AclTarget::File => open_pinned_file(path, 0),
    }
    .map_err(|e| format!("pin {} for ACL check: {e}", path.display()))?;
    // SAFETY: pinned handle is a live open file/directory handle with READ_CONTROL access.
    let snap = unsafe { read_file_handle_acl(pinned.handle()) }
        .map_err(|e| format!("read handle ACL {}: {e}", path.display()))?;
    evaluate_protected_acl(&snap, policy, target)
        .map_err(|e| format!("ACL policy {}: {e}", path.display()))
}

fn normalized_path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn path_is_strictly_inside(child: &Path, parent: &Path) -> bool {
    let c = normalized_path_key(child);
    let p = normalized_path_key(parent);
    if p.is_empty() {
        return false;
    }
    c.strip_prefix(&p)
        .is_some_and(|rest| rest.starts_with('\\') && rest.len() > 1)
}

#[derive(Clone, Default)]
struct FileSnapshot {
    existed: bool,
    sha256: String,
    size: u64,
}

struct ScmSnapshot {
    config: Option<ServiceConfigInfo>,
    state: Option<ServiceState>,
    exists: bool,
    running: bool,
}

fn scm_snapshot(backend: &dyn ScmBackend) -> ScmSnapshot {
    let config = query_service_config_opt(backend).unwrap_or(None);
    let state = query_service_status_opt(backend).map(|s| s.state);
    ScmSnapshot {
        exists: config.is_some(),
        running: state == Some(ServiceState::Running),
        state,
        config,
    }
}

fn clean_redacted(s: &str) -> String {
    redact_log_line(s, &[]).chars().take(1200).collect()
}

/// Executes a non-interactive service action against `ctx` and returns a `SetupReport` whose
/// `exit_code` is the exact process exit code. Never installs or touches real SCM when given an
/// isolated `ServicePaths` root and mock `ScmBackend`.
pub fn run_setup(opts: &SetupOptions, ctx: &SetupContext<'_>) -> SetupReport {
    if let Some(ref rp) = opts.result_path
        && let Err(e) = validate_result_path(rp)
    {
        return base_report(
            opts.action,
            EXIT_INVALID_ARGS,
            "failed",
            format!("invalid --result-path (nothing written): {e}"),
            false,
            false,
        );
    }
    if let Some(ref sid) = opts.authorized_user_sid
        && let Err(e) = validate_user_sid(sid)
    {
        return base_report(
            opts.action,
            EXIT_INVALID_ARGS,
            "failed",
            format!("invalid authorized_user_sid: {e}"),
            false,
            false,
        );
    }

    if ctx.strict_acl {
        for root in [&ctx.paths.program_files_root, &ctx.paths.program_data_root] {
            if let Err(e) = validate_absolute_disk_path(root) {
                return base_report(
                    opts.action,
                    EXIT_PATH_MISMATCH,
                    "failed",
                    e.to_string(),
                    false,
                    false,
                );
            }
            if is_user_writable_location(root) {
                return base_report(
                    opts.action,
                    EXIT_PATH_MISMATCH,
                    "failed",
                    format!("root is a user-writable location: {}", root.display()),
                    false,
                    false,
                );
            }
        }
    }

    // All actions (including Uninstall) run under the same fixed-root named mutex so uninstall
    // can never delete SCM, binaries or .backup dirs while an install/upgrade/rollback is active.
    let _mutex = match acquire_setup_mutex(&ctx.paths.program_files_root, ctx.lock_timeout_ms) {
        Ok(m) => m,
        Err(e) => {
            let scm = scm_snapshot(ctx.backend);
            return base_report(
                opts.action,
                EXIT_LOCK_TIMEOUT,
                "failed",
                e,
                scm.exists,
                scm.running,
            );
        }
    };

    if opts.action != SetupAction::Uninstall && ctx.paths.install_dir.is_dir() {
        for warn in cleanup_stale_install_artifacts(&ctx.paths.install_dir) {
            eprintln!("gpui-proxy-service-setup: stale cleanup warning: {warn}");
        }
    }

    if opts.action == SetupAction::Uninstall {
        return run_uninstall(opts, ctx);
    }

    let payload = match resolve_payload(opts, ctx) {
        Ok(p) => p,
        Err(e) => {
            let scm = scm_snapshot(ctx.backend);
            return base_report(
                opts.action,
                EXIT_HASH_MISMATCH,
                "failed",
                e,
                scm.exists,
                scm.running,
            );
        }
    };

    let expected_quoted = match expected_quoted_path(&ctx.paths.service_exe) {
        Ok(q) => q,
        Err(tf) => {
            let scm = scm_snapshot(ctx.backend);
            return base_report(
                opts.action,
                tf.code,
                "failed",
                tf.message,
                scm.exists,
                scm.running,
            );
        }
    };

    let before = scm_snapshot(ctx.backend);
    if let Some(ref cfg) = before.config
        && !fixed_binary_path_matches(cfg, &expected_quoted, &ctx.paths.service_exe)
        && !(matches!(opts.action, SetupAction::Repair | SetupAction::Upgrade)
            && is_unquoted_fixed_service_path(cfg, &ctx.paths.service_exe))
    {
        let mut rep = base_report(
            opts.action,
            EXIT_FOREIGN_SCM,
            "failed",
            format!(
                "existing SCM registration points to unexpected binary path '{}' (expected '{}') or non-OWN_PROCESS type; refusing to overwrite",
                cfg.binary_path, expected_quoted
            ),
            true,
            before.running,
        );
        rep.value["refusedForeignRegistration"] = json!(true);
        rep.value["binariesRemoved"] = json!(false);
        return rep;
    }

    let sid = match resolve_authorized_sid(opts, ctx) {
        Ok(s) => s,
        Err(e) => {
            return base_report(
                opts.action,
                EXIT_INVALID_ARGS,
                "failed",
                e,
                before.exists,
                before.running,
            );
        }
    };

    let mut before_files = HashMap::new();
    for (name, path) in [
        ("gpui-proxy-service.exe", &ctx.paths.service_exe),
        ("mihomo.exe", &ctx.paths.core_exe),
    ] {
        if path.is_file() {
            match file_sha_and_size(path) {
                Ok((hash, size)) => {
                    before_files.insert(
                        name.to_string(),
                        FileSnapshot {
                            existed: true,
                            sha256: hash,
                            size,
                        },
                    );
                }
                Err(e) => {
                    return base_report(
                        opts.action,
                        EXIT_ABORT_BEFORE_COMMIT,
                        "failed_no_change",
                        e,
                        before.exists,
                        before.running,
                    );
                }
            }
        } else {
            before_files.insert(name.to_string(), FileSnapshot::default());
        }
    }
    let had_before_settings = ctx.paths.settings_file.is_file();
    let before_settings_bytes = if had_before_settings {
        match fs::read(&ctx.paths.settings_file) {
            Ok(b) => Some(b),
            Err(e) => {
                return base_report(
                    opts.action,
                    EXIT_ABORT_BEFORE_COMMIT,
                    "failed_no_change",
                    format!("read existing settings.json failed: {e}"),
                    before.exists,
                    before.running,
                );
            }
        }
    } else {
        None
    };

    let mut commit_started = false;
    let mut stage_dir = PathBuf::new();
    let mut backup_dir = PathBuf::new();
    let tx_result = install_transaction(
        opts,
        ctx,
        &payload,
        &sid,
        &expected_quoted,
        &before,
        &before_files,
        &mut commit_started,
        &mut stage_dir,
        &mut backup_dir,
    );

    match tx_result {
        Ok(report) => report,
        Err(tf) if !commit_started => {
            cleanup_temp_dir(&stage_dir, &ctx.paths.install_dir);
            cleanup_temp_dir(&backup_dir, &ctx.paths.install_dir);
            let mut restart_err = None;
            if before.running {
                let cur = query_service_status_opt(ctx.backend).map(|s| s.state);
                if cur != Some(ServiceState::Running)
                    && let Err(e) = start_service_and_wait(ctx, opts.start_timeout_sec)
                {
                    restart_err = Some(e);
                }
            }
            let after = scm_snapshot(ctx.backend);
            if let Some(re) = restart_err {
                let mut rep = base_report(
                    opts.action,
                    EXIT_ABORT_RESTART_FAILED,
                    "partial",
                    format!(
                        "{}. Prior running service restart also failed: {re}",
                        tf.message
                    ),
                    after.exists,
                    after.running,
                );
                rep.value["partialInstall"] = json!(true);
                return rep;
            }
            base_report(
                opts.action,
                tf.code,
                "failed_no_change",
                tf.message,
                after.exists,
                after.running,
            )
        }
        Err(tf) => {
            let rollback_res = restore_previous_state(
                opts,
                ctx,
                &before,
                &before_files,
                before_settings_bytes.as_deref(),
                had_before_settings,
                &stage_dir,
                &backup_dir,
            );
            let after = scm_snapshot(ctx.backend);
            match rollback_res {
                Ok(()) => {
                    cleanup_temp_dir(&stage_dir, &ctx.paths.install_dir);
                    cleanup_temp_dir(&backup_dir, &ctx.paths.install_dir);
                    let mut rep = base_report(
                        opts.action,
                        EXIT_ROLLED_BACK,
                        "failed_rolled_back",
                        format!(
                            "Operation failed and prior verified state was restored (rolledBack=true). Original error: {}",
                            tf.message
                        ),
                        after.exists,
                        after.running,
                    );
                    rep.value["rolledBack"] = json!(true);
                    rep
                }
                Err(rb_err) => {
                    let mut rep = base_report(
                        opts.action,
                        EXIT_ROLLBACK_FAILED,
                        "partial",
                        format!(
                            "Operation failed and rollback was NOT fully verified. Error: {}. Rollback errors: {rb_err}",
                            tf.message
                        ),
                        after.exists,
                        after.running,
                    );
                    rep.value["partialInstall"] = json!(true);
                    rep.value["recoveryBackupDir"] = json!(backup_dir.to_string_lossy());
                    rep.value["recoveryStageDir"] = json!(stage_dir.to_string_lossy());
                    rep
                }
            }
        }
    }
}

fn cleanup_temp_dir(path: &Path, install_dir: &Path) {
    if !path.as_os_str().is_empty() && path_is_strictly_inside(path, install_dir) && path.exists() {
        let _ = fs::remove_dir_all(path);
    }
}

fn commit_staged_binary(
    staged: &Path,
    target: &Path,
    install_dir: &Path,
    strict_acl: bool,
) -> Result<(), String> {
    let tmp = install_dir.join(format!(".commit-{}.tmp", Uuid::new_v4().simple()));
    let res: Result<(), String> = (|| {
        fs::copy(staged, &tmp).map_err(|e| format!("commit temp copy: {e}"))?;
        apply_binary_file_acl(&tmp, strict_acl)?;
        atomic_replace_file(&tmp, target)?;
        apply_binary_file_acl(target, strict_acl)?;
        assert_acl(
            target,
            ProtectedAclPolicy::default(),
            AclTarget::File,
            strict_acl,
        )
    })();
    // Always remove leftover .commit-*.tmp on failure (after atomic replace tmp no longer exists).
    if tmp.exists() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn cleanup_stale_install_artifacts(install_dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let Ok(entries) = fs::read_dir(install_dir) else {
        return errors;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let is_dir_temp = name.starts_with(".staging-") || name.starts_with(".backup-");
        let is_file_temp = name.starts_with(".commit-") || name.starts_with(".restore-");
        if !is_dir_temp && !is_file_temp {
            continue;
        }
        let p = entry.path();
        if !path_is_strictly_inside(&p, install_dir) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let is_reparse = fs::symlink_metadata(&p)
            .map(|m| {
                use std::os::windows::fs::MetadataExt;
                m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            })
            .unwrap_or(false);
        if is_reparse || ft.is_symlink() {
            // Never recurse through directory symlinks or junctions: remove_dir deletes the link or
            // junction reparse point itself on Windows; remove_file handles file symlinks.
            if fs::remove_dir(&p).is_err()
                && fs::remove_file(&p).is_err()
                && (fs::symlink_metadata(&p).is_ok())
            {
                errors.push(format!("remove leftover reparse point {name} failed"));
            }
        } else if ft.is_dir() && !is_file_temp {
            if let Err(e) = fs::remove_dir_all(&p) {
                errors.push(format!("remove leftover dir {name}: {e}"));
            }
        } else if (ft.is_file() || is_file_temp)
            && let Err(e) = fs::remove_file(&p)
        {
            errors.push(format!("remove leftover temp file {name}: {e}"));
        }
    }
    errors
}

fn read_trusted_persisted_sid(ctx: &SetupContext<'_>) -> Option<String> {
    if !ctx.paths.settings_file.is_file() {
        return None;
    }
    (|| -> Result<String, String> {
        verify_no_reparse_points(&ctx.paths.settings_file).map_err(|e| e.to_string())?;
        assert_acl(
            &ctx.paths.settings_file,
            ProtectedAclPolicy::default(),
            AclTarget::File,
            ctx.strict_acl,
        )?;
        let cfg = ServiceConfigFile::load(&ctx.paths.settings_file).map_err(|e| e.to_string())?;
        Ok(cfg.authorized_user_sid)
    })()
    .ok()
}

pub fn resolve_authorized_sid_from_sources<P, E, C>(
    opts: &SetupOptions,
    persisted: P,
    explorer_owner: E,
    current_user: C,
) -> Result<String, String>
where
    P: FnOnce() -> Option<String>,
    E: FnOnce() -> Option<String>,
    C: FnOnce() -> Result<String, String>,
{
    if let Some(ref sid) = opts.authorized_user_sid {
        validate_user_sid(sid)?;
        return Ok(sid.clone());
    }
    if matches!(opts.action, SetupAction::Repair | SetupAction::Upgrade)
        && let Some(sid) = persisted()
        && validate_user_sid(&sid).is_ok()
    {
        return Ok(sid);
    }
    if let Some(sid) = explorer_owner()
        && validate_token_user_sid(&sid).is_ok()
    {
        return Ok(sid);
    }
    let current = current_user()?;
    validate_token_user_sid(&current)?;
    Ok(current)
}

fn resolve_authorized_sid(opts: &SetupOptions, ctx: &SetupContext<'_>) -> Result<String, String> {
    resolve_authorized_sid_from_sources(
        opts,
        || read_trusted_persisted_sid(ctx),
        active_console_explorer_sid,
        || {
            gpui_proxy_platform::current_user_sid()
                .map_err(|e| format!("could not resolve current user SID: {e}"))
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn install_transaction(
    opts: &SetupOptions,
    ctx: &SetupContext<'_>,
    payload: &ResolvedPayload,
    sid: &str,
    expected_quoted: &str,
    before: &ScmSnapshot,
    before_files: &HashMap<String, FileSnapshot>,
    commit_started: &mut bool,
    stage_dir: &mut PathBuf,
    backup_dir: &mut PathBuf,
) -> Result<SetupReport, TxFailure> {
    if before.exists && before.state != Some(ServiceState::Stopped) {
        stop_service_and_wait(ctx, opts.stop_timeout_sec)
            .map_err(|e| TxFailure::new(EXIT_STOP_FAILED, e))?;
    }
    if !wait_target_core_exit(ctx, opts.stop_timeout_sec.clamp(1, 5)) {
        return Err(TxFailure::new(
            EXIT_CORE_STILL_RUNNING,
            "service mihomo.exe is still running after SCM stop; refusing to replace binaries",
        ));
    }

    for dir in [&ctx.paths.app_dir, &ctx.paths.install_dir] {
        apply_dir_acl(dir, true, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }
    if let Some(data_root) = ctx.paths.data_dir.parent() {
        apply_dir_acl(data_root, false, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }
    for dir in [
        &ctx.paths.data_dir,
        &ctx.paths.runtime_dir,
        &ctx.paths.providers_dir,
        &ctx.paths.logs_dir,
    ] {
        apply_dir_acl(dir, false, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }

    *stage_dir = ctx
        .paths
        .install_dir
        .join(format!(".staging-{}", Uuid::new_v4().simple()));
    apply_dir_acl(stage_dir, true, ctx.strict_acl)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    let staged_svc = stage_dir.join("gpui-proxy-service.exe");
    let staged_core = stage_dir.join("mihomo.exe");
    for (src, dst, sha, size) in [
        (
            &payload.service_src,
            &staged_svc,
            payload.service_sha256.as_str(),
            payload.service_size,
        ),
        (
            &payload.core_src,
            &staged_core,
            payload.core_sha256.as_str(),
            payload.core_size,
        ),
    ] {
        fs::copy(src, dst)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, format!("stage copy: {e}")))?;
        apply_binary_file_acl(dst, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
        assert_hash_and_size(dst, sha, size)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }

    let settings = ServiceConfigFile {
        version: SERVICE_CONFIG_VERSION,
        authorized_user_sid: sid.to_string(),
        service_version: payload.service_version.clone(),
        core_sha256: Some(payload.core_sha256.clone()),
    };
    let mut settings_bytes = serde_json::to_vec_pretty(&settings).map_err(|e| {
        TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, format!("serialize settings: {e}"))
    })?;
    settings_bytes.push(b'\n');
    let staged_settings = stage_dir.join("settings.json");
    write_bytes_atomic_protected(&staged_settings, &settings_bytes, false, ctx.strict_acl)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::AfterStaging) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault AfterStaging",
        ));
    }

    *backup_dir = ctx
        .paths
        .install_dir
        .join(format!(".backup-{}", Uuid::new_v4().simple()));
    apply_dir_acl(backup_dir, true, ctx.strict_acl)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    for (name, target) in [
        ("gpui-proxy-service.exe", &ctx.paths.service_exe),
        ("mihomo.exe", &ctx.paths.core_exe),
    ] {
        let info = &before_files[name];
        if info.existed {
            let bak = backup_dir.join(name);
            fs::copy(target, &bak).map_err(|e| {
                TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, format!("backup copy: {e}"))
            })?;
            assert_hash_and_size(&bak, &info.sha256, info.size)
                .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
        }
    }

    *commit_started = true;
    for (staged, target) in [
        (&staged_svc, &ctx.paths.service_exe),
        (&staged_core, &ctx.paths.core_exe),
    ] {
        commit_staged_binary(staged, target, &ctx.paths.install_dir, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }
    assert_hash_and_size(
        &ctx.paths.service_exe,
        &payload.service_sha256,
        payload.service_size,
    )
    .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    assert_hash_and_size(&ctx.paths.core_exe, &payload.core_sha256, payload.core_size)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::AfterBinaryCommit) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault AfterBinaryCommit",
        ));
    }

    write_bytes_atomic_protected(
        &ctx.paths.settings_file,
        &settings_bytes,
        false,
        ctx.strict_acl,
    )
    .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    assert_settings_file(
        &ctx.paths.settings_file,
        sid,
        &payload.service_version,
        &payload.core_sha256,
        ctx.strict_acl,
    )
    .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::AfterSettingsCommit) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault AfterSettingsCommit",
        ));
    }

    match query_service_config_opt(ctx.backend)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?
    {
        None => {
            let params = CreateServiceParams {
                service_name: SERVICE_NAME.to_string(),
                display_name: SERVICE_DISPLAY_NAME.to_string(),
                binary_path_quoted: expected_quoted.to_string(),
                start_type: ServiceStartType::Automatic.as_win32(),
            };
            match ctx.backend.create_service(&params) {
                Ok(()) => {}
                Err(1073) => {} // Already exists (race); verified below.
                Err(code) => {
                    return Err(TxFailure::new(
                        EXIT_ABORT_BEFORE_COMMIT,
                        format!("CreateServiceW failed with Win32 error {code}"),
                    ));
                }
            }
        }
        Some(cfg) if !fixed_binary_path_matches(&cfg, expected_quoted, &ctx.paths.service_exe) => {
            if matches!(opts.action, SetupAction::Repair | SetupAction::Upgrade)
                && is_unquoted_fixed_service_path(&cfg, &ctx.paths.service_exe)
            {
                ctx.set_binary_path_quoted(expected_quoted).map_err(|e| {
                    TxFailure::new(
                        EXIT_ABORT_BEFORE_COMMIT,
                        format!("repair unquoted SCM binary path failed: {e}"),
                    )
                })?;
                let after_cfg = query_service_config_opt(ctx.backend)
                    .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?
                    .ok_or_else(|| {
                        TxFailure::new(
                            EXIT_ABORT_BEFORE_COMMIT,
                            "SCM registration vanished after binary path repair".to_string(),
                        )
                    })?;
                if !fixed_binary_path_matches(&after_cfg, expected_quoted, &ctx.paths.service_exe) {
                    return Err(TxFailure::new(
                        EXIT_ABORT_BEFORE_COMMIT,
                        format!(
                            "SCM binary path still not exact quoted path after repair: '{}'",
                            after_cfg.binary_path
                        ),
                    ));
                }
            } else {
                return Err(TxFailure::new(
                    EXIT_FOREIGN_SCM,
                    format!("SCM binary path changed concurrently: {}", cfg.binary_path),
                ));
            }
        }
        Some(_) => {}
    }

    // Restore Automatic start type on pre-existing registrations too (e.g. Disabled/Manual repair).
    let cur_start_type = query_service_config_opt(ctx.backend)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?
        .map(|c| c.start_type);
    if cur_start_type != Some(ServiceStartType::Automatic.as_win32()) {
        ctx.set_service_start_type(ServiceStartType::Automatic.as_win32())
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
    }

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::AfterScmRegister) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault AfterScmRegister",
        ));
    }
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ctx.fault_point == Some(SetupFaultPoint::BeforeServiceStart) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault BeforeServiceStart",
        ));
    }

    start_service_and_wait(ctx, opts.start_timeout_sec)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    assert_final_service_state(ctx, expected_quoted, payload, sid)
        .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;

    cleanup_temp_dir(stage_dir, &ctx.paths.install_dir);
    cleanup_temp_dir(backup_dir, &ctx.paths.install_dir);
    *stage_dir = PathBuf::new();
    *backup_dir = PathBuf::new();

    let verb_done = match opts.action {
        SetupAction::Install => "installed",
        SetupAction::Repair => "repaired",
        SetupAction::Upgrade => "upgraded",
        SetupAction::Uninstall => "updated",
    };
    let mut rep = base_report(
        opts.action,
        EXIT_OK,
        "succeeded",
        format!(
            "Service {verb_done} and verified: fixed quoted SCM path, SHA-256 and protected ACLs, settings.json and running state confirmed."
        ),
        true,
        true,
    );
    rep.value["binaryPath"] = json!(expected_quoted);
    rep.value["serviceSha256"] = json!(payload.service_sha256);
    rep.value["coreSha256"] = json!(payload.core_sha256);
    rep.value["serviceVersion"] = json!(payload.service_version);
    rep.value["aclVerified"] = json!(true);
    Ok(rep)
}

fn assert_settings_file(
    path: &Path,
    sid: &str,
    version: &str,
    core_sha: &str,
    strict_acl: bool,
) -> Result<(), String> {
    assert_acl(
        path,
        ProtectedAclPolicy::default(),
        AclTarget::File,
        strict_acl,
    )?;
    let raw = if strict_acl {
        String::from_utf8(
            read_verified_protected_file(path, ProtectedAclPolicy::default(), 64 * 1024)
                .map_err(|e| format!("read protected settings.json: {e}"))?,
        )
        .map_err(|e| format!("settings.json utf8: {e}"))?
    } else {
        fs::read_to_string(path).map_err(|e| format!("read settings.json: {e}"))?
    };
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("parse settings.json: {e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| "settings.json not object".to_string())?;
    let allowed = [
        "version",
        "authorized_user_sid",
        "service_version",
        "core_sha256",
    ];
    if obj.len() != 4 || allowed.iter().any(|k| !obj.contains_key(*k)) {
        return Err("settings.json field set mismatch".to_string());
    }
    if v.get("version").and_then(Value::as_u64) != Some(SERVICE_CONFIG_VERSION as u64)
        || v.get("authorized_user_sid").and_then(Value::as_str) != Some(sid)
        || v.get("service_version").and_then(Value::as_str) != Some(version)
        || v.get("core_sha256")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            != Some(core_sha.to_ascii_lowercase())
    {
        return Err("settings.json content mismatch".to_string());
    }
    Ok(())
}

fn assert_final_service_state(
    ctx: &SetupContext<'_>,
    expected_quoted: &str,
    payload: &ResolvedPayload,
    sid: &str,
) -> Result<(), String> {
    let cfg = query_service_config_opt(ctx.backend)?
        .ok_or_else(|| "final verification: service is not registered in SCM".to_string())?;
    if !fixed_binary_path_matches(&cfg, expected_quoted, &ctx.paths.service_exe) {
        return Err(format!(
            "final verification: SCM binaryPath '{}' or type {} mismatch",
            cfg.binary_path, cfg.service_type
        ));
    }
    if cfg.start_type != ServiceStartType::Automatic.as_win32() {
        return Err(format!(
            "final verification: SCM start_type {} is not Automatic",
            cfg.start_type
        ));
    }
    let st = ctx
        .backend
        .query_service_status(SERVICE_NAME)
        .map_err(|c| format!("final status query failed Win32 {c}"))?;
    if st.state != ServiceState::Running {
        return Err(format!(
            "final verification: service state {:?} not Running",
            st.state
        ));
    }
    assert_acl(
        &ctx.paths.app_dir,
        ProtectedAclPolicy::default(),
        AclTarget::Directory,
        ctx.strict_acl,
    )?;
    assert_acl(
        &ctx.paths.install_dir,
        ProtectedAclPolicy::default(),
        AclTarget::Directory,
        ctx.strict_acl,
    )?;
    assert_hash_and_size(
        &ctx.paths.service_exe,
        &payload.service_sha256,
        payload.service_size,
    )?;
    assert_hash_and_size(&ctx.paths.core_exe, &payload.core_sha256, payload.core_size)?;
    assert_settings_file(
        &ctx.paths.settings_file,
        sid,
        &payload.service_version,
        &payload.core_sha256,
        ctx.strict_acl,
    )
}

#[allow(clippy::too_many_arguments)]
fn restore_previous_state(
    opts: &SetupOptions,
    ctx: &SetupContext<'_>,
    before: &ScmSnapshot,
    before_files: &HashMap<String, FileSnapshot>,
    before_settings_bytes: Option<&[u8]>,
    had_before_settings: bool,
    _stage_dir: &Path,
    backup_dir: &Path,
) -> Result<(), String> {
    let mut errors: Vec<String> = Vec::new();

    if let Ok(Some(_)) = query_service_config_opt(ctx.backend) {
        let st = query_service_status_opt(ctx.backend).map(|s| s.state);
        if st != Some(ServiceState::Stopped) {
            let _ = ctx.backend.stop_service(SERVICE_NAME);
            let _ = stop_service_and_wait(ctx, opts.stop_timeout_sec);
        }
    }

    for (name, target) in [
        ("gpui-proxy-service.exe", &ctx.paths.service_exe),
        ("mihomo.exe", &ctx.paths.core_exe),
    ] {
        let Some(info) = before_files.get(name) else {
            continue;
        };
        if info.existed {
            let tmp = ctx
                .paths
                .install_dir
                .join(format!(".restore-{}.tmp", Uuid::new_v4().simple()));
            let res = (|| -> Result<(), String> {
                let bak = backup_dir.join(name);
                assert_hash_and_size(&bak, &info.sha256, info.size)?;
                fs::copy(&bak, &tmp).map_err(|e| format!("restore copy: {e}"))?;
                apply_binary_file_acl(&tmp, ctx.strict_acl)?;
                atomic_replace_file(&tmp, target)?;
                apply_binary_file_acl(target, ctx.strict_acl)?;
                assert_hash_and_size(target, &info.sha256, info.size)
            })();
            if tmp.exists() {
                let _ = fs::remove_file(&tmp);
            }
            if let Err(e) = res {
                errors.push(format!("restore {name}: {e}"));
            }
        } else if target.exists()
            && let Err(e) = fs::remove_file(target)
        {
            errors.push(format!("remove new {name}: {e}"));
        }
    }

    match before_settings_bytes {
        Some(bytes) if had_before_settings => {
            if let Err(e) =
                write_bytes_atomic_protected(&ctx.paths.settings_file, bytes, false, ctx.strict_acl)
            {
                errors.push(format!("restore settings.json: {e}"));
            }
        }
        _ => {
            if ctx.paths.settings_file.exists()
                && let Err(e) = fs::remove_file(&ctx.paths.settings_file)
            {
                errors.push(format!("remove new settings.json: {e}"));
            }
        }
    }

    if let Some(ref before_cfg) = before.config {
        match query_service_config_opt(ctx.backend) {
            Ok(None) => {
                let params = CreateServiceParams {
                    service_name: SERVICE_NAME.to_string(),
                    display_name: before_cfg.display_name.clone(),
                    binary_path_quoted: before_cfg.binary_path.clone(),
                    start_type: before_cfg.start_type,
                };
                if let Err(code) = ctx.backend.create_service(&params)
                    && code != 1073
                {
                    errors.push(format!("restore CreateServiceW failed Win32 {code}"));
                }
            }
            Ok(Some(cur)) => {
                if cur.binary_path != before_cfg.binary_path {
                    if before_cfg.service_type != SERVICE_WIN32_OWN_PROCESS {
                        errors.push(
                            "prior SCM service_type is not OWN_PROCESS; refusing binary_path restore"
                                .to_string(),
                        );
                    } else if let Err(e) = ctx
                        .restore_binary_path_prior(&before_cfg.binary_path, &ctx.paths.service_exe)
                    {
                        errors.push(format!("restore prior binary_path failed: {e}"));
                    }
                }
                let cur_after = query_service_config_opt(ctx.backend).ok().flatten();
                let cur_binary = cur_after
                    .as_ref()
                    .map(|c| c.binary_path.as_str())
                    .unwrap_or(cur.binary_path.as_str());
                if cur_binary != before_cfg.binary_path
                    || cur.service_type != before_cfg.service_type
                {
                    errors.push("restored SCM registration differs from prior config".to_string());
                }
                if cur.start_type != before_cfg.start_type {
                    if let Err(e) = ctx.set_service_start_type(before_cfg.start_type) {
                        errors.push(format!("restore prior start_type failed: {e}"));
                    }
                    let restored_start = query_service_config_opt(ctx.backend)
                        .ok()
                        .flatten()
                        .map(|c| c.start_type);
                    if restored_start != Some(before_cfg.start_type) {
                        errors.push(format!(
                            "restored start_type mismatch (expected {}, found {restored_start:?})",
                            before_cfg.start_type
                        ));
                    }
                }
            }
            Err(e) => errors.push(format!("restore SCM query failed: {e}")),
        }
    } else {
        match ctx.backend.delete_service(SERVICE_NAME) {
            Ok(()) => {}
            Err(1060) | Err(1072) => {}
            Err(code) => errors.push(format!("rollback DeleteService failed Win32 {code}")),
        }
        if !wait_scm_absent(ctx.backend, opts.delete_timeout_sec) {
            errors.push("SCM service still present after rollback delete".to_string());
        }
    }

    if before.running {
        if let Err(e) = start_service_and_wait(ctx, opts.start_timeout_sec) {
            errors.push(format!("prior running service failed to restart: {e}"));
        }
    } else if query_service_status_opt(ctx.backend).map(|s| s.state) == Some(ServiceState::Running)
    {
        let _ = ctx.backend.stop_service(SERVICE_NAME);
        if stop_service_and_wait(ctx, opts.stop_timeout_sec).is_err() {
            errors.push("prior stopped service remained running".to_string());
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(clean_redacted(&errors.join("; ")))
    }
}

fn run_uninstall(opts: &SetupOptions, ctx: &SetupContext<'_>) -> SetupReport {
    let expected_quoted = format!("\"{}\"", ctx.paths.service_exe.to_string_lossy());
    let cfg = match query_service_config_opt(ctx.backend) {
        Ok(c) => c,
        Err(e) => return base_report(opts.action, EXIT_FAILED, "failed", e, false, false),
    };

    if let Some(ref cfg) = cfg {
        let st = query_service_status_opt(ctx.backend).map(|s| s.state);
        let running = st == Some(ServiceState::Running);
        if !fixed_binary_path_matches(cfg, &expected_quoted, &ctx.paths.service_exe) {
            let mut rep = base_report(
                opts.action,
                EXIT_FOREIGN_SCM,
                "failed",
                format!(
                    "Refusing to stop or delete service: SCM binary path '{}' or type {} does not match fixed OWN_PROCESS service registration.",
                    cfg.binary_path, cfg.service_type
                ),
                true,
                running,
            );
            rep.value["refusedForeignRegistration"] = json!(true);
            rep.value["binariesRemoved"] = json!(false);
            return rep;
        }
        if st != Some(ServiceState::Stopped) {
            match ctx.backend.stop_service(SERVICE_NAME) {
                Ok(()) => {}
                Err(1062) | Err(1061) => {}
                Err(code) => {
                    return base_report(
                        opts.action,
                        EXIT_UNINSTALL_STOP_FAILED,
                        "failed",
                        format!("Service stop failed (Win32 {code}); service remains installed."),
                        true,
                        running,
                    );
                }
            }
            if stop_service_and_wait(ctx, opts.stop_timeout_sec).is_err() {
                return base_report(
                    opts.action,
                    EXIT_UNINSTALL_STOP_FAILED,
                    "failed",
                    "Timed out waiting for service stop; Core/TUN cleanup not confirmed.",
                    true,
                    true,
                );
            }
        }
        if !wait_target_core_exit(ctx, 5) {
            return base_report(
                opts.action,
                EXIT_UNINSTALL_STOP_FAILED,
                "failed",
                "Service SCM entry stopped, but service mihomo.exe is still running; TUN cleanup unconfirmed and service not removed.",
                true,
                false,
            );
        }
        match ctx.backend.delete_service(SERVICE_NAME) {
            Ok(()) => {}
            Err(1060) | Err(1072) => {}
            Err(code) => {
                let mut rep = base_report(
                    opts.action,
                    EXIT_SCM_DELETE_FAILED,
                    "uninstall_partial",
                    format!("DeleteService failed (Win32 {code}); service remains installed."),
                    true,
                    false,
                );
                rep.value["binariesRemoved"] = json!(false);
                return rep;
            }
        }
        if !wait_scm_absent(ctx.backend, opts.delete_timeout_sec) {
            let mut rep = base_report(
                opts.action,
                EXIT_SCM_DELETE_FAILED,
                "deletion_pending",
                "Service deletion is still pending in SCM. Binaries left in place; NOT reported as uninstalled.",
                true,
                false,
            );
            rep.value["deletionPending"] = json!(true);
            rep.value["binariesRemoved"] = json!(false);
            return rep;
        }
    }

    let mut binary_errors: Vec<String> = Vec::new();
    for p in [&ctx.paths.service_exe, &ctx.paths.core_exe] {
        if p.exists() {
            if let Err(e) = verify_no_reparse_points(p) {
                binary_errors.push(format!("reparse check before remove {}: {e}", p.display()));
            } else if let Err(e) = fs::remove_file(p) {
                binary_errors.push(format!("remove {}: {e}", p.display()));
            }
        }
        if p.exists() {
            binary_errors.push(format!(
                "binary {} still present after removal",
                p.display()
            ));
        }
    }
    binary_errors.extend(cleanup_stale_install_artifacts(&ctx.paths.install_dir));
    let binaries_removed =
        binary_errors.is_empty() && !ctx.paths.service_exe.exists() && !ctx.paths.core_exe.exists();

    let core_home_dir = ctx.paths.data_dir.join("core-home");
    let control_dir = ctx.paths.data_dir.join("control");
    let mut data_errors: Vec<String> = Vec::new();
    if opts.remove_service_data {
        for sub_path in [
            &ctx.paths.runtime_dir,
            &ctx.paths.providers_dir,
            &core_home_dir,
            &ctx.paths.logs_dir,
            &control_dir,
        ] {
            // Never remove outside the fixed service data root.
            if !path_is_strictly_inside(sub_path, &ctx.paths.data_dir) {
                data_errors.push(format!(
                    "refusing removal outside data_dir: {}",
                    sub_path.display()
                ));
                continue;
            }
            if sub_path.exists() {
                if let Err(e) = verify_no_reparse_points(sub_path) {
                    data_errors.push(format!(
                        "reparse check before remove {}: {e}",
                        sub_path.display()
                    ));
                } else if let Err(e) = open_pinned_directory(sub_path, 0)
                    .map_err(|e| e.to_string())
                    .and_then(|_| {
                        fs::remove_dir_all(sub_path).map_err(|e| format!("remove_dir_all: {e}"))
                    })
                {
                    data_errors.push(format!(
                        "remove directory {} failed: {e}",
                        sub_path.display()
                    ));
                }
            }
            if sub_path.exists() {
                data_errors.push(format!("directory {} still present", sub_path.display()));
            }
        }
        if ctx.paths.settings_file.exists()
            || fs::symlink_metadata(&ctx.paths.settings_file).is_ok()
        {
            match validate_settings_before_delete(&ctx.paths.settings_file, ctx.strict_acl) {
                Ok(()) => {
                    if let Err(e) = fs::remove_file(&ctx.paths.settings_file) {
                        data_errors.push(format!("remove settings.json failed: {e}"));
                    }
                }
                Err(e) => data_errors.push(format!("settings.json validation before delete: {e}")),
            }
            if ctx.paths.settings_file.exists() {
                data_errors.push("settings.json still present after removal".to_string());
            }
        }
    }

    let runtime_present = ctx.paths.runtime_dir.exists();
    let providers_present = ctx.paths.providers_dir.exists();
    let settings_present = ctx.paths.settings_file.exists();
    let logs_present = ctx.paths.logs_dir.exists();
    let core_home_present = core_home_dir.exists();
    let control_present = control_dir.exists();
    let service_data_preserved = if opts.remove_service_data {
        runtime_present
            || providers_present
            || settings_present
            || logs_present
            || core_home_present
            || control_present
    } else {
        true
    };

    let after = query_service_config_opt(ctx.backend).unwrap_or(None);
    let after_running =
        query_service_status_opt(ctx.backend).map(|s| s.state) == Some(ServiceState::Running);
    if !binary_errors.is_empty() || !data_errors.is_empty() || after.is_some() {
        let mut all_errors = binary_errors;
        all_errors.extend(data_errors);
        let msg = if !all_errors.is_empty() {
            all_errors.join("; ")
        } else {
            "Service still visible in SCM after removal.".to_string()
        };
        let mut rep = base_report(
            opts.action,
            EXIT_UNINSTALL_FILES_FAILED,
            "uninstall_partial",
            msg,
            after.is_some(),
            after_running,
        );
        rep.value["binariesRemoved"] = json!(binaries_removed);
        rep.value["serviceDataPreserved"] = json!(service_data_preserved);
        rep.value["runtimeDataPresent"] = json!(runtime_present);
        rep.value["providersDataPresent"] = json!(providers_present);
        rep.value["settingsPresent"] = json!(settings_present);
        rep.value["logsDataPresent"] = json!(logs_present);
        rep.value["coreHomeDataPresent"] = json!(core_home_present);
        rep.value["controlDataPresent"] = json!(control_present);
        return rep;
    }

    let mut rep = base_report(
        opts.action,
        EXIT_OK,
        "uninstalled",
        "Service stopped, TUN/core shutdown confirmed and SCM registration removed.",
        false,
        false,
    );
    rep.value["binariesRemoved"] = json!(true);
    rep.value["serviceDataPreserved"] = json!(service_data_preserved);
    rep.value["runtimeDataPresent"] = json!(runtime_present);
    rep.value["providersDataPresent"] = json!(providers_present);
    rep.value["settingsPresent"] = json!(settings_present);
    rep.value["logsDataPresent"] = json!(logs_present);
    rep.value["coreHomeDataPresent"] = json!(core_home_present);
    rep.value["controlDataPresent"] = json!(control_present);
    rep
}

/// Validates settings.json via a pinned handle (reparse, final path, bounded readable content and
/// ACL in strict mode) before `--remove-service-data` deletes it. Refuses links or locked/unreadable
/// files, while allowing removal when the verified file's JSON content is corrupt.
fn validate_settings_before_delete(path: &Path, strict_acl: bool) -> Result<(), String> {
    if path.parent().is_none() {
        return Err("settings.json is a drive root path".to_string());
    }
    verify_no_reparse_points(path).map_err(|e| format!("reparse check: {e}"))?;
    let pinned =
        open_pinned_file(path, GENERIC_READ).map_err(|e| format!("pin settings.json: {e}"))?;
    if strict_acl {
        // SAFETY: `pinned` holds a valid open file handle with READ_CONTROL for the call.
        let acl = unsafe { read_file_handle_acl(pinned.handle()) }
            .map_err(|e| format!("read pinned settings ACL: {e}"))?;
        evaluate_protected_acl(&acl, ProtectedAclPolicy::default(), AclTarget::File)
            .map_err(|e| format!("settings pinned ACL policy: {e}"))?;
    }
    let mut file = pinned.into_file();
    let mut bytes = Vec::new();
    (&mut file)
        .take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read settings.json pinned handle: {e}"))?;
    if bytes.len() > 64 * 1024 {
        return Err("settings.json exceeds 64 KiB bound".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevation_error_codes_distinguish_access_denied_from_uac_cancel() {
        assert_eq!(
            shell_execute_launch_error_code(ERROR_CANCELLED),
            EXIT_UAC_CANCELLED
        );
        assert_eq!(shell_execute_launch_error_code(1223), EXIT_UAC_CANCELLED);
        assert_eq!(
            shell_execute_launch_error_code(5),
            EXIT_ELEVATION_LAUNCH_FAILED
        );
        assert_eq!(
            shell_execute_launch_error_code(2),
            EXIT_ELEVATION_LAUNCH_FAILED
        );
    }

    #[test]
    fn self_elevation_reentry_strips_elevate_flag() {
        let args = vec![
            "--install-service".to_string(),
            "--elevate".to_string(),
            "--result-path".to_string(),
            r"C:\safe\result.json".to_string(),
            "--elevate=true".to_string(),
        ];
        let stripped = strip_elevate_args(&args);
        assert_eq!(
            stripped,
            vec![
                "--install-service".to_string(),
                "--result-path".to_string(),
                r"C:\safe\result.json".to_string(),
            ]
        );
        let joined = quote_windows_args(stripped.iter().map(String::as_str)).unwrap();
        assert!(!joined.contains("--elevate"));
    }
}

#[cfg(test)]
mod r2_tests {
    use super::*;

    #[test]
    fn containment_normalizes_forward_slash_case_and_prefix_similar_siblings() {
        let win = Path::new(r"C:\Windows");
        assert!(path_is_strictly_inside(
            Path::new("C:/Windows/System32/x.json"),
            win
        ));
        assert!(path_is_strictly_inside(
            Path::new("c:/wInDoWs//sYsTeM32/sub\\x.json"),
            Path::new("c:/WINDOWS")
        ));
        assert!(is_path_at_or_under(Path::new("C:/Windows"), win));
        assert!(!path_is_strictly_inside(Path::new("C:/Windows"), win));

        // Prefix-similar directory names and legal sibling directories must NOT match.
        assert!(!path_is_strictly_inside(
            Path::new(r"C:\WindowsExtra\result.json"),
            win
        ));
        assert!(!path_is_strictly_inside(
            Path::new("C:/Windows-Backup/result.json"),
            win
        ));
        assert!(!is_path_at_or_under(
            Path::new("C:/Program Files Backup/result.json"),
            Path::new(r"C:\Program Files")
        ));

        let pd = Path::new(r"C:\ProgramData\gpui-proxy");
        assert!(is_path_at_or_under(
            Path::new("c:/programdata/GPUI-PROXY/service/out.json"),
            pd
        ));
        assert!(!is_path_at_or_under(
            Path::new("c:/programdata/gpui-proxy-other/out.json"),
            pd
        ));
    }

    #[test]
    fn trusted_prior_binary_value_guard_only_accepts_fixed_service_path() {
        let exe = Path::new(r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe");
        assert!(is_trusted_prior_binary_value(
            r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe",
            exe
        ));
        assert!(is_trusted_prior_binary_value(
            r#""C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe""#,
            exe
        ));
        assert!(!is_trusted_prior_binary_value(r"C:\evil\other.exe", exe));
        assert!(!is_trusted_prior_binary_value(
            r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe --extra-arg",
            exe
        ));
        assert!(!is_trusted_prior_binary_value("", exe));
        assert!(!is_trusted_prior_binary_value(
            r"C:\Program Files\gpui-proxy\service\other.exe",
            exe
        ));
    }

    #[test]
    fn result_atomic_overwrite_blocks_temp_writer_and_preserves_prior_on_all_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("result.json");
        let prior_bytes = b"{\"prior\":\"intact-report\"}";
        fs::write(&dst, prior_bytes).unwrap();
        let new_bytes = b"{\"next\":\"complete-new-report-body\"}";

        // Concurrent writer must NOT be able to open the in-flight temp file for writing, and a
        // concurrent writer touching destination during temp staging still ends up atomically
        // replaced by our complete report (never a mixed or partially written file).
        let seen_tmp = std::cell::RefCell::new(PathBuf::new());
        write_result_json_inner(&dst, new_bytes, |stage, tmp_path| {
            if stage == ResultWriteStage::OpenedTemp {
                *seen_tmp.borrow_mut() = tmp_path.to_path_buf();
                let open_write = fs::OpenOptions::new().write(true).open(tmp_path);
                assert!(
                    open_write.is_err(),
                    "in-flight result temp must deny shared write opens"
                );
                // Simulate a concurrent writer modifying destination mid-staging.
                fs::write(&dst, b"{\"concurrent\":\"partial\"}").unwrap();
                assert_eq!(
                    fs::read(&dst).unwrap(),
                    b"{\"concurrent\":\"partial\"}",
                    "prior/old report is untouched until atomic replace"
                );
            }
            Ok(())
        })
        .expect("atomic result write succeeds");
        assert_eq!(fs::read(&dst).unwrap(), new_bytes);
        assert!(
            !seen_tmp.borrow().is_file(),
            "temp file must be gone after atomic replace"
        );
        let names: Vec<String> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["result.json".to_string()]);

        // Failure injection at open/write/sync/before-replace boundaries must preserve the exact
        // prior report bytes and leave zero temporary files behind.
        for fail_at in [
            ResultWriteStage::OpenedTemp,
            ResultWriteStage::WroteTemp,
            ResultWriteStage::SyncedTemp,
            ResultWriteStage::BeforeReplace,
        ] {
            let dst2 = tmp.path().join(format!("result-{fail_at:?}.json"));
            fs::write(&dst2, prior_bytes).unwrap();
            let err = write_result_json_inner(&dst2, new_bytes, |stage, _tmp| {
                if stage == fail_at {
                    return Err(format!("injected failure at {stage:?}"));
                }
                Ok(())
            })
            .unwrap_err();
            assert!(
                err.contains(&format!("injected failure at {fail_at:?}")),
                "expected failure at exact stage {fail_at:?}, got: {err}"
            );
            assert_eq!(
                fs::read(&dst2).unwrap(),
                prior_bytes,
                "prior report must stay byte-identical on {fail_at:?} failure"
            );
            let parent_entries: Vec<String> = fs::read_dir(tmp.path())
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with(".result-tmp-"))
                .collect();
            assert!(
                parent_entries.is_empty(),
                "temp leftovers after {fail_at:?} failure: {parent_entries:?}"
            );
        }
    }
}

#[cfg(test)]
mod wave1_fixup_tests {
    use super::*;

    #[test]
    fn corrupt_but_pinned_and_reparse_clean_settings_allowed_for_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let settings = tmp.path().join("settings.json");
        fs::write(&settings, b"{not-valid-json-corrupt").unwrap();
        assert!(validate_settings_before_delete(&settings, false).is_ok());
        fs::write(&settings, vec![b'x'; 65 * 1024]).unwrap();
        assert!(validate_settings_before_delete(&settings, false).is_err());
        fs::write(&settings, b"{also-corrupt").unwrap();
        assert!(validate_settings_before_delete(&settings, false).is_ok());

        let target = tmp.path().join("other.json");
        fs::write(&target, b"{}").unwrap();
        let link = tmp.path().join("link-settings.json");
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            assert!(validate_settings_before_delete(&link, false).is_err());
            assert!(target.exists());
        }
    }

    #[test]
    fn stale_staging_junction_removed_with_remove_dir_without_touching_target() {
        let tmp = tempfile::tempdir().unwrap();
        let install = tmp.path().join("install");
        let target = tmp.path().join("target-dir");
        fs::create_dir_all(&install).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keep.txt"), b"important").unwrap();

        let junction = install.join(".staging-junction");
        let out = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(out.status.success());

        let errors = cleanup_stale_install_artifacts(&install);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(fs::symlink_metadata(&junction).is_err());
        assert_eq!(fs::read(target.join("keep.txt")).unwrap(), b"important");
    }
}
