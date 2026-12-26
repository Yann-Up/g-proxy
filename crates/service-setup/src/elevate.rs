use crate::*;

pub(crate) fn psid_to_string(sid: PSID) -> Result<String, String> {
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

pub(crate) fn sid_structure(psid: PSID) -> Result<(u64, Vec<u32>), String> {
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

pub fn process_token_user_sid(pid: u32) -> Option<String> {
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

pub fn active_console_explorer_sid() -> Option<String> {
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

pub fn clean_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        p
    }
}

pub fn strip_elevate_args(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|a| a.as_str() != "--elevate" && !a.starts_with("--elevate="))
        .cloned()
        .collect()
}

pub fn shell_execute_launch_error_code(code: u32) -> u32 {
    // ERROR_ACCESS_DENIED (5) is an access/policy denial, NOT user cancellation; only
    // ERROR_CANCELLED (1223) reports the UAC-cancelled exit code.
    if code == ERROR_CANCELLED {
        EXIT_UAC_CANCELLED
    } else {
        EXIT_ELEVATION_LAUNCH_FAILED
    }
}
