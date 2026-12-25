//! Native installer engine for `gpui-proxy-service-setup.exe` (`Install` / `Repair` / `Upgrade` /
//! `Uninstall`). Designed for non-interactive script invocation with deterministic CLI verbs,
//! documented exit codes, `SERVICE_SETUP_RESULT <json>` stdout output and optional `result_path`
//! JSON persistence. Never pops MessageBoxes.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_proxy_platform::privilege::{
    AclTarget, CreateServiceParams, ProtectedAclPolicy, SERVICE_DISPLAY_NAME, SERVICE_NAME,
    ScmBackend, ServiceConfigInfo, ServicePaths, ServiceStartType, ServiceState, ServiceStatusInfo,
    apply_protected_dacl, evaluate_protected_acl, is_strict_sid_string, is_user_writable_location,
    is_valid_sha256_hex, paths_lexically_equal, quote_executable_command, quote_windows_args,
    read_path_acl, service_binary_dacl_sddl, service_runtime_dacl_sddl, sha256_file,
    validate_absolute_disk_path, verify_no_reparse_points,
};
use serde::Deserialize;
use serde_json::{Value, json};
use service_ipc::redact::redact_log_line;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{
    GetLengthSid, GetSidIdentifierAuthority, GetSidSubAuthority, GetSidSubAuthorityCount,
    GetTokenInformation, IsValidSid, LookupAccountSidW, PSID, SID_NAME_USE, SidTypeUser,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_NO_CHANGE, SERVICE_WIN32_OWN_PROCESS,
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

struct OwnedHandle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: self.0 is a non-null, non-sentinel kernel handle owned by this guard and closed once here.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct LocalFreeGuard(*mut std::ffi::c_void);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 was allocated by a LocalAlloc-compatible Win32 API and is freed once here.
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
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
    let _guard = LocalFreeGuard(wide.cast::<std::ffi::c_void>());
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
    let wide = wide_null(sid);
    let mut psid: PSID = ptr::null_mut();
    // SAFETY: wide is a NUL-terminated UTF-16 string and &mut psid is a valid out-pointer for the allocated binary SID.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) } == 0 || psid.is_null() {
        return Err(format!("ConvertStringSidToSidW failed for SID '{sid}'"));
    }
    let _guard = LocalFreeGuard(psid);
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
    let wide = wide_null(sid);
    let mut psid: PSID = ptr::null_mut();
    // SAFETY: wide is a NUL-terminated UTF-16 string and &mut psid is a valid out-pointer for the allocated binary SID.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) } == 0 || psid.is_null() {
        return Err(format!(
            "ConvertStringSidToSidW failed for token SID '{sid}'"
        ));
    }
    let _guard = LocalFreeGuard(psid);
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
    // SAFETY: OpenProcess with limited query access and inherit=false returns an owned handle managed by OwnedHandle.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() || process == INVALID_HANDLE_VALUE {
        return None;
    }
    let process_guard = OwnedHandle(process);
    let mut token = ptr::null_mut();
    // SAFETY: process_guard.0 is a live process handle and &mut token receives an owned token handle managed by OwnedHandle.
    if unsafe { OpenProcessToken(process_guard.0, TOKEN_QUERY, &mut token) } == 0 || token.is_null()
    {
        return None;
    }
    let token_guard = OwnedHandle(token);

    let mut needed = 0u32;
    // SAFETY: documented GetTokenInformation size query with null buffer and zero buffer length.
    unsafe {
        let _ = GetTokenInformation(token_guard.0, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if (needed as usize) < size_of::<TOKEN_USER>() || needed > 1024 * 1024 {
        return None;
    }
    let word_size = size_of::<usize>();
    let capacity_bytes = (needed as usize).div_ceil(word_size) * word_size;
    let mut buffer = vec![0usize; capacity_bytes / word_size];
    let mut returned = 0u32;
    // SAFETY: buffer has capacity_bytes bytes and usize word alignment sufficient for TOKEN_USER.
    if unsafe {
        GetTokenInformation(
            token_guard.0,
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
    // SAFETY: CreateToolhelp32Snapshot with TH32CS_SNAPPROCESS returns an owned snapshot handle managed by OwnedHandle.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return None;
    }
    let snap_guard = OwnedHandle(snap);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: snap_guard.0 is a live snapshot handle and entry.dwSize is initialized to size_of::<PROCESSENTRY32W>().
    let mut ok = unsafe { Process32FirstW(snap_guard.0, &mut entry) };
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
        // SAFETY: snap_guard.0 is a live snapshot handle and entry retains its valid dwSize across iterations.
        ok = unsafe { Process32NextW(snap_guard.0, &mut entry) };
    }
    None
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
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
    let params = match quote_windows_args(args.iter().map(String::as_str)) {
        Ok(s) => s,
        Err(_) => return EXIT_INVALID_ARGS,
    };
    let exe_w = wide_null(&exe.to_string_lossy());
    let params_w = wide_null(&params);
    let verb_w = wide_null("runas");

    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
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
        if ShellExecuteExW(&mut info) == 0 {
            let code = GetLastError();
            return if code == 1223 || code == 5 {
                EXIT_UAC_CANCELLED
            } else {
                EXIT_ELEVATION_LAUNCH_FAILED
            };
        }
        if info.hProcess.is_null() || info.hProcess == INVALID_HANDLE_VALUE {
            return EXIT_ELEVATION_LAUNCH_FAILED;
        }
        let waited = WaitForSingleObject(info.hProcess, u32::MAX);
        let mut exit_code: u32 = EXIT_FAILED;
        let got = GetExitCodeProcess(info.hProcess, &mut exit_code) != 0;
        CloseHandle(info.hProcess);
        if waited != WAIT_OBJECT_0 || !got {
            EXIT_FAILED
        } else {
            exit_code
        }
    }
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn clean_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        p
    }
}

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

pub struct SetupContext<'a> {
    pub paths: ServicePaths,
    pub backend: &'a dyn ScmBackend,
    pub strict_acl: bool,
    pub exe_dir: PathBuf,
    pub lock_timeout_ms: u32,
    pub fault_point: Option<SetupFaultPoint>,
    pub core_process_running: Option<CoreProcessProbe>,
    pub update_start_type: Option<StartTypeUpdater>,
}

impl<'a> SetupContext<'a> {
    pub fn production(paths: ServicePaths, backend: &'a dyn ScmBackend, exe_dir: PathBuf) -> Self {
        Self {
            paths,
            backend,
            strict_acl: true,
            exe_dir,
            lock_timeout_ms: 60_000,
            fault_point: None,
            core_process_running: None,
            update_start_type: None,
        }
    }

    pub fn for_test(paths: ServicePaths, backend: &'a dyn ScmBackend, exe_dir: PathBuf) -> Self {
        Self {
            paths,
            backend,
            strict_acl: false,
            exe_dir,
            lock_timeout_ms: 500,
            fault_point: None,
            core_process_running: None,
            update_start_type: None,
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
}

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn win32_change_start_type(start_type: u32) -> Result<(), u32> {
    let service_name_w = wide_null(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(GetLastError());
        }
        let scm_guard = ScHandleGuard(scm);
        let svc = OpenServiceW(scm_guard.0, service_name_w.as_ptr(), SERVICE_CHANGE_CONFIG);
        if svc.is_null() {
            return Err(GetLastError());
        }
        let svc_guard = ScHandleGuard(svc);
        if ChangeServiceConfigW(
            svc_guard.0,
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

pub fn emit_report(report: &SetupReport, result_path: Option<&Path>) {
    let json_text = report.json_compact();
    if let Some(p) = result_path {
        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = fs::write(p, &json_text) {
            eprintln!(
                "gpui-proxy-service-setup: failed writing result file {}: {e}",
                p.display()
            );
        }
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
    handle: *mut std::ffi::c_void,
    held: bool,
}

impl Drop for SetupMutex {
    fn drop(&mut self) {
        unsafe {
            if self.held {
                let _ = ReleaseMutex(self.handle);
            }
            CloseHandle(self.handle);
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
    let name_w = wide_null(&name);
    unsafe {
        let handle = CreateMutexW(ptr::null(), 0, name_w.as_ptr());
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "CreateMutexW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let wait = WaitForSingleObject(handle, timeout_ms);
        if wait == WAIT_OBJECT_0 || wait == 0x80 {
            Ok(SetupMutex { handle, held: true })
        } else {
            let msg = if wait == 0x102 {
                "timed out waiting for another service-setup instance to finish".to_string()
            } else {
                format!("setup mutex wait failed (status 0x{wait:x})")
            };
            CloseHandle(handle);
            Err(msg)
        }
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
    expected_path: &Path,
) -> bool {
    let expected_raw = expected_path.to_string_lossy();
    cfg.service_type == SERVICE_WIN32_OWN_PROCESS
        && (cfg.binary_path.eq_ignore_ascii_case(expected_quoted)
            || cfg.binary_path.eq_ignore_ascii_case(&expected_raw))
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
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = false;
        let mut ok = Process32FirstW(snap, &mut entry);
        while ok != 0 {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            if name.eq_ignore_ascii_case("mihomo.exe") {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                if !h.is_null() && h != INVALID_HANDLE_VALUE {
                    let mut buf = vec![0u16; 1024];
                    let mut size = buf.len() as u32;
                    if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size) != 0 {
                        let p = String::from_utf16_lossy(&buf[..size as usize]);
                        if paths_lexically_equal(Path::new(&p), expected_path) {
                            found = true;
                        }
                    }
                    CloseHandle(h);
                }
            }
            if found {
                break;
            }
            ok = Process32NextW(snap, &mut entry);
        }
        CloseHandle(snap);
        found
    }
}

fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    let src_w = wide_null(&src.to_string_lossy());
    let dst_w = wide_null(&dst.to_string_lossy());
    unsafe {
        if MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ) == 0
        {
            Err(format!(
                "MoveFileExW({} -> {}) failed: {}",
                src.display(),
                dst.display(),
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    }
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
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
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
    fs::create_dir_all(path).map_err(|e| format!("create directory {}: {e}", path.display()))?;
    if !strict {
        return Ok(());
    }
    verify_no_reparse_points(path).map_err(|e| format!("reparse {}: {e}", path.display()))?;
    let sddl = if binary {
        service_binary_dacl_sddl()
    } else {
        service_runtime_dacl_sddl()
    };
    apply_acl_with_sddl(path, &sddl, strict, AclTarget::Directory)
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
    apply_protected_dacl(
        path,
        windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT,
        sddl,
    )
    .map_err(|e| format!("apply protected DACL on {}: {e}", path.display()))?;
    assert_acl(path, ProtectedAclPolicy::default(), target, strict)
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
    let snap = read_path_acl(path).map_err(|e| format!("read ACL {}: {e}", path.display()))?;
    evaluate_protected_acl(&snap, policy, target)
        .map_err(|e| format!("ACL policy {}: {e}", path.display()))
}

fn path_is_strictly_inside(child: &Path, parent: &Path) -> bool {
    let c = child.to_string_lossy().to_ascii_lowercase();
    let p = parent.to_string_lossy().to_ascii_lowercase();
    let p_trim = p.trim_end_matches('\\');
    let prefix = format!("{p_trim}\\");
    c.starts_with(&prefix) && c.len() > prefix.len()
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
        let tmp = ctx
            .paths
            .install_dir
            .join(format!(".commit-{}.tmp", Uuid::new_v4().simple()));
        fs::copy(staged, &tmp).map_err(|e| {
            TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, format!("commit temp copy: {e}"))
        })?;
        apply_binary_file_acl(&tmp, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
        atomic_replace_file(&tmp, target)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
        apply_binary_file_acl(target, ctx.strict_acl)
            .map_err(|e| TxFailure::new(EXIT_ABORT_BEFORE_COMMIT, e))?;
        assert_acl(
            target,
            ProtectedAclPolicy::default(),
            AclTarget::File,
            ctx.strict_acl,
        )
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
            return Err(TxFailure::new(
                EXIT_FOREIGN_SCM,
                format!("SCM binary path changed concurrently: {}", cfg.binary_path),
            ));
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

    if ctx.fault_point == Some(SetupFaultPoint::AfterScmRegister) {
        return Err(TxFailure::new(
            EXIT_ABORT_BEFORE_COMMIT,
            "injected fault AfterScmRegister",
        ));
    }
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
    let raw = fs::read_to_string(path).map_err(|e| format!("read settings.json: {e}"))?;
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
            let res = (|| -> Result<(), String> {
                let bak = backup_dir.join(name);
                assert_hash_and_size(&bak, &info.sha256, info.size)?;
                let tmp = ctx
                    .paths
                    .install_dir
                    .join(format!(".restore-{}.tmp", Uuid::new_v4().simple()));
                fs::copy(&bak, &tmp).map_err(|e| format!("restore copy: {e}"))?;
                apply_binary_file_acl(&tmp, ctx.strict_acl)?;
                atomic_replace_file(&tmp, target)?;
                apply_binary_file_acl(target, ctx.strict_acl)?;
                assert_hash_and_size(target, &info.sha256, info.size)
            })();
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
                if cur.binary_path != before_cfg.binary_path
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
    if let Ok(entries) = fs::read_dir(&ctx.paths.install_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(".staging-") || name.starts_with(".backup-") {
                let p = entry.path();
                if path_is_strictly_inside(&p, &ctx.paths.install_dir)
                    && let Err(e) = fs::remove_dir_all(&p)
                {
                    binary_errors.push(format!("remove leftover {}: {e}", p.display()));
                }
            }
        }
    }
    let binaries_removed =
        binary_errors.is_empty() && !ctx.paths.service_exe.exists() && !ctx.paths.core_exe.exists();

    let mut data_errors: Vec<String> = Vec::new();
    if opts.remove_service_data {
        for sub_path in [&ctx.paths.runtime_dir, &ctx.paths.providers_dir] {
            if sub_path.exists() {
                if let Err(e) = verify_no_reparse_points(sub_path) {
                    data_errors.push(format!(
                        "reparse check before remove {}: {e}",
                        sub_path.display()
                    ));
                } else if let Err(e) = fs::remove_dir_all(sub_path) {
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
        if ctx.paths.settings_file.exists() {
            if let Err(e) = fs::remove_file(&ctx.paths.settings_file) {
                data_errors.push(format!("remove settings.json failed: {e}"));
            }
            if ctx.paths.settings_file.exists() {
                data_errors.push("settings.json still present after removal".to_string());
            }
        }
    }

    let runtime_present = ctx.paths.runtime_dir.exists();
    let providers_present = ctx.paths.providers_dir.exists();
    let settings_present = ctx.paths.settings_file.exists();
    let service_data_preserved = if opts.remove_service_data {
        runtime_present || providers_present || settings_present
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
    rep
}
