use super::*;

pub fn evaluate_client_access(
    client_sid: &str,
    is_admin_member: bool,
    authorized_sid: &str,
) -> bool {
    if !gpui_proxy_platform::privilege::is_strict_sid_string(client_sid) {
        return false;
    }
    client_sid.eq_ignore_ascii_case(authorized_sid)
        || client_sid.eq_ignore_ascii_case(SYSTEM_SID)
        || is_admin_member
}

pub(super) fn verify_pipe_client_sid(
    pipe: windows_sys::Win32::Foundation::HANDLE,
    authorized_sid: &str,
) -> bool {
    match query_pipe_client_principal(pipe) {
        Ok((sid, is_admin)) => evaluate_client_access(&sid, is_admin, authorized_sid),
        Err(e) => {
            tracing::warn!(error = %e, "pipe client principal query failed; rejecting client");
            false
        }
    }
}

pub(super) struct RevertToSelfGuard {
    pub(super) active: bool,
}

impl RevertToSelfGuard {
    fn finish(mut self) -> Result<(), String> {
        // SAFETY: RevertToSelf affects only the current thread's impersonation token.
        let ok = unsafe { RevertToSelf() };
        if ok == 0 {
            // SAFETY: GetLastError reads thread-local last-error immediately after failure.
            let code = unsafe { GetLastError() };
            // Keep `active = true` so Drop retries RevertToSelf and aborts if it still fails.
            return Err(format!("RevertToSelf failed with OS error {code}"));
        }
        self.active = false;
        Ok(())
    }
}

impl Drop for RevertToSelfGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: RevertToSelf affects only the current thread's impersonation token.
            if unsafe { RevertToSelf() } == 0 {
                // SAFETY: GetLastError reads thread-local last-error immediately after failure.
                let code = unsafe { GetLastError() };
                tracing::error!(
                    code = code,
                    "RevertToSelf failed during pipe client auth cleanup; aborting process"
                );
                // Never let a Tokio worker continue running with a client token impersonated.
                std::process::abort();
            }
        }
    }
}

pub(super) fn group_grants_enabled_admin(attributes: u32) -> bool {
    (attributes & SE_GROUP_ENABLED) != 0 && (attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0
}

pub(super) fn aligned_token_buffer(byte_len: usize) -> Result<(Vec<usize>, usize), String> {
    if byte_len == 0 || byte_len > MAX_TOKEN_INFO_BYTES {
        return Err(format!(
            "token info size {byte_len} outside 1..={MAX_TOKEN_INFO_BYTES}"
        ));
    }
    let word_size = size_of::<usize>();
    let capacity_bytes = byte_len.div_ceil(word_size).saturating_mul(word_size);
    if capacity_bytes > MAX_TOKEN_INFO_BYTES {
        return Err("aligned token info capacity exceeds MAX_TOKEN_INFO_BYTES".to_string());
    }
    Ok((vec![0usize; capacity_bytes / word_size], capacity_bytes))
}

/// Verifies `sid` points to a DWORD-aligned, fully in-bounds SID inside `[buf_start, buf_end)` before
/// any sub-authority or string serialization read, returning its validated byte length.
pub(super) fn sid_len_in_buffer(
    sid: PSID,
    buf_start: usize,
    buf_end: usize,
) -> Result<usize, String> {
    if sid.is_null() {
        return Err("SID pointer is null".to_string());
    }
    let addr = sid as usize;
    if addr < buf_start
        || addr >= buf_end
        || !addr.is_multiple_of(4)
        || buf_end - addr < MIN_SID_BYTES
    {
        return Err("SID header pointer outside token buffer bounds".to_string());
    }
    // SAFETY: sid is non-null, 4-byte aligned and at least MIN_SID_BYTES (8) inside the readable buffer.
    let len = unsafe { validated_sid_length(sid) }.map_err(|e| e.to_string())?;
    if len < MIN_SID_BYTES || addr.checked_add(len).is_none_or(|end| end > buf_end) {
        return Err("SID byte range exceeds token buffer".to_string());
    }
    Ok(len)
}

pub(super) fn token_user_sid(token: HANDLE) -> Result<String, String> {
    let mut needed: u32 = 0;
    // SAFETY: documented size query with null buffer and zero buffer length on a caller-supplied live
    // token handle; &mut needed is a valid writable u32 out-pointer.
    let _ = unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if (needed as usize) < size_of::<TOKEN_USER>() {
        return Err("GetTokenInformation(TokenUser) size query failed".to_string());
    }
    let (mut buf, capacity_bytes) = aligned_token_buffer(needed as usize)?;
    let mut returned: u32 = 0;
    // SAFETY: token is a live token handle borrowed for this call; Vec<usize> guarantees pointer-size
    // alignment and capacity_bytes matches the allocated byte length; &mut returned is valid.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            capacity_bytes as u32,
            &mut returned,
        )
    } == 0
    {
        // SAFETY: GetTokenInformation just failed on this thread; GetLastError is thread-local.
        let code = unsafe { GetLastError() };
        return Err(format!("GetTokenInformation TokenUser failed: {code}"));
    }
    if (returned as usize) < size_of::<TOKEN_USER>() || returned as usize > capacity_bytes {
        return Err("GetTokenInformation TokenUser returned inconsistent length".to_string());
    }
    // SAFETY: returned >= size_of::<TOKEN_USER>() and <= capacity_bytes, so the header read is fully
    // inside the initialized portion of the allocated buffer.
    let token_user = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + returned as usize;
    sid_len_in_buffer(token_user.User.Sid, buf_start, buf_end)?;
    // SAFETY: full SID byte range verified inside [buf_start, buf_end) and SID length validated above.
    unsafe { sid_to_string(token_user.User.Sid) }.map_err(|e| e.to_string())
}

pub(super) fn token_groups_have_enabled_admin(token: HANDLE) -> Result<bool, String> {
    let mut needed: u32 = 0;
    // SAFETY: documented size query with null buffer and zero buffer length on a caller-supplied live
    // token handle; &mut needed is a valid writable u32 out-pointer.
    let _ = unsafe { GetTokenInformation(token, TokenGroups, ptr::null_mut(), 0, &mut needed) };
    let header_size = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    if (needed as usize) < header_size || needed == 0 {
        return Ok(false);
    }
    let (mut buf, capacity_bytes) = aligned_token_buffer(needed as usize)?;
    let mut returned: u32 = 0;
    // SAFETY: token is a live token handle borrowed for this call; Vec<usize> guarantees pointer-size
    // alignment and capacity_bytes matches the allocated byte length; &mut returned is valid.
    if unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            buf.as_mut_ptr().cast(),
            capacity_bytes as u32,
            &mut returned,
        )
    } == 0
    {
        // SAFETY: GetTokenInformation just failed on this thread; GetLastError is thread-local.
        let code = unsafe { GetLastError() };
        return Err(format!("GetTokenInformation TokenGroups failed: {code}"));
    }
    if (returned as usize) < header_size || returned as usize > capacity_bytes {
        return Err("TokenGroups returned byte count outside buffer capacity".to_string());
    }
    let valid_bytes = returned as usize;
    // SAFETY: valid_bytes >= header_size >= size_of::<u32>() covers the GroupCount prefix and buf is
    // pointer-size aligned for unaligned u32 read.
    let count = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
    let stride = size_of::<SID_AND_ATTRIBUTES>();
    let total_bytes = header_size
        .checked_add(
            count
                .checked_mul(stride)
                .ok_or_else(|| "TokenGroups count overflows byte range".to_string())?,
        )
        .ok_or_else(|| "TokenGroups byte range overflow".to_string())?;
    if total_bytes > valid_bytes {
        return Err("TokenGroups buffer length inconsistent with GroupCount".to_string());
    }
    let buf_bytes = buf.as_ptr().cast::<u8>();
    let buf_start = buf_bytes as usize;
    let buf_end = buf_start + valid_bytes;
    for i in 0..count {
        // Byte offset computed on *const u8 so .add() advances in BYTES, not usize elements.
        // SAFETY: total_bytes <= valid_bytes so each SID_AND_ATTRIBUTES entry is in bounds of the
        // allocated buffer and read via read_unaligned into an owned value.
        let entry: SID_AND_ATTRIBUTES =
            unsafe { ptr::read_unaligned(buf_bytes.add(header_size + i * stride).cast()) };
        if !group_grants_enabled_admin(entry.Attributes) || entry.Sid.is_null() {
            continue;
        }
        // Require each SID to live in the variable SID tail after the Groups array and to be
        // fully inside the returned byte count before validating or converting it.
        let sid_addr = entry.Sid as usize;
        if sid_addr < buf_start + total_bytes {
            continue;
        }
        if sid_len_in_buffer(entry.Sid, buf_start, buf_end).is_err() {
            continue;
        }
        // SAFETY: full SID byte range verified inside [buf_start, buf_end) and length validated above.
        if let Ok(s) = unsafe { sid_to_string(entry.Sid) }
            && s.eq_ignore_ascii_case(gpui_proxy_platform::privilege::ADMINISTRATORS_SID)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn check_token_membership_admin(token: HANDLE) -> Result<bool, String> {
    let admin_str = gpui_proxy_platform::privilege::ADMINISTRATORS_SID;
    let wide = wide_null(admin_str).map_err(|e| format!("encode admin SID failed: {e}"))?;
    let mut psid: PSID = ptr::null_mut();
    // SAFETY: wide is a NUL-terminated UTF-16 string alive for the call and &mut psid is a valid
    // out-pointer receiving a fresh LocalAlloc binary SID on success (checked non-null below).
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) } == 0 || psid.is_null() {
        // SAFETY: ConvertStringSidToSidW just failed on this thread; GetLastError is thread-local.
        let code = unsafe { GetLastError() };
        return Err(format!("ConvertStringSidToSidW(admin) failed: {code}"));
    }
    // SAFETY: psid is a non-null LocalAlloc binary SID allocation owned exclusively by this guard
    // and freed once with LocalFree on drop; psid remains valid while borrowed below.
    let _guard = unsafe { LocalFreeGuard::from_raw_handle(psid) };
    let mut member: i32 = 0;
    // SAFETY: token is a caller-supplied live access token handle, psid is a valid SID kept alive by
    // _guard, and member is a valid stack BOOL out-pointer.
    let ok = unsafe { CheckTokenMembership(token, psid, &mut member) };
    if ok == 0 {
        // SAFETY: CheckTokenMembership just failed on this thread; GetLastError is thread-local.
        let code = unsafe { GetLastError() };
        return Err(format!("CheckTokenMembership failed: {code}"));
    }
    Ok(member != 0)
}

pub(super) fn query_pipe_client_principal(pipe: HANDLE) -> Result<(String, bool), String> {
    if pipe.is_null() || pipe == INVALID_HANDLE_VALUE {
        return Err("invalid pipe handle".to_string());
    }
    // SAFETY: pipe is checked non-null/non-INVALID and borrowed from caller (kept open for this call);
    // ImpersonateNamedPipeClient impersonates the connected client's token on this thread only.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        // SAFETY: ImpersonateNamedPipeClient just failed on this thread; GetLastError is thread-local.
        let code = unsafe { GetLastError() };
        return Err(format!(
            "ImpersonateNamedPipeClient failed with OS error {code}"
        ));
    }
    let revert_guard = RevertToSelfGuard { active: true };
    let token_result = (|| -> Result<(String, bool), String> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentThread() is a borrowed thread pseudo-handle; OpenThreadToken writes an
        // owned token handle into token on success (null checked below) and closes nothing else.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 0, &mut token) } == 0
            || token.is_null()
        {
            // SAFETY: OpenThreadToken just failed on this thread; GetLastError is thread-local.
            let code = unsafe { GetLastError() };
            return Err(format!("OpenThreadToken failed with OS error {code}"));
        }
        // SAFETY: OpenThreadToken succeeded with a fresh owned token handle in non-null token;
        // exclusive ownership transfers to this HandleGuard (closed once on drop).
        let token_guard = unsafe { HandleGuard::from_raw_handle(token) };
        let sid = token_user_sid(token_guard.as_raw())?;
        let groups_admin = token_groups_have_enabled_admin(token_guard.as_raw())?;
        // CheckTokenMembership enforces enabled-group semantics itself; combine it with
        // the explicit SE_GROUP_ENABLED / deny-only check so neither path can grant a
        // disabled or deny-only Administrators SID. Some identification-level tokens
        // reject CheckTokenMembership; the explicit TokenGroups check still governs.
        let ctm_admin = check_token_membership_admin(token_guard.as_raw());
        let is_admin = match ctm_admin {
            Ok(ctm) => ctm && groups_admin,
            Err(e) => {
                tracing::debug!(error = %e, "CheckTokenMembership unavailable; using token group check");
                groups_admin
            }
        };
        Ok((sid, is_admin))
    })();
    revert_guard.finish()?;
    token_result
}
