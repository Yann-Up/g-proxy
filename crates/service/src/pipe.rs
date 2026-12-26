use std::os::windows::io::AsRawHandle;
use std::pin::Pin;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use gpui_proxy_platform::privilege::acl::{MIN_SID_BYTES, sid_to_string, validated_sid_length};
use gpui_proxy_platform::privilege::{
    PipeSecurityError, SYSTEM_SID, ServicePipeOptions, ServicePipeServer,
    create_first_service_pipe_server, create_first_service_pipe_server_with_sddl,
    create_service_pipe_server, create_service_pipe_server_with_sddl,
    inspect_service_pipe_security, read_handle_acl,
};
use gpui_proxy_platform::windows::{HandleGuard, LocalFreeGuard, wide_null};
use service_ipc::{
    FrameError, ResponseEnvelope, ServerFrame, ServiceCommand, ServiceError, ServiceErrorCode,
    ServiceRequest, StreamEndReason, write_server_frame,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CheckTokenMembership, GetTokenInformation, PSID, RevertToSelf, SID_AND_ATTRIBUTES,
    TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenUser,
};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use crate::config::HostOptions;
use crate::error::HostError;
use crate::host::{ConnectionContext, ServiceHost};

const OUTBOUND_CHANNEL_CAPACITY: usize = 512;
const OVERLOAD_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const SE_GROUP_ENABLED: u32 = 0x0000_0004;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;
const ACCEPT_BACKOFF_INIT: Duration = Duration::from_millis(25);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(2);
// 4-byte frame length prefix plus 160 bytes of JSON head: canonical request_id string is fully
// inside this window for canonical prefixes (request_id string token itself is capped at 128 bytes).
const PREFIX_CAPTURE_BYTES: usize = 4 + 192;
const MAX_TOKEN_INFO_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct PipeServerConfig {
    pub pipe_name: String,
    pub authorized_user_sid: String,
    pub max_clients: usize,
    pub io_timeout_ms: u32,
    pub read_idle_timeout: Duration,
    pub write_timeout: Duration,
}

impl PipeServerConfig {
    pub fn from_host_options(options: &HostOptions) -> Self {
        Self {
            pipe_name: options.pipe_name.clone(),
            authorized_user_sid: options.authorized_user_sid.clone(),
            max_clients: options.max_clients,
            io_timeout_ms: 5_000,
            read_idle_timeout: options.read_idle_timeout,
            write_timeout: options.write_timeout,
        }
    }

    pub fn validate(&self) -> Result<(), HostError> {
        if !(1..=32).contains(&self.max_clients) {
            return Err(HostError::InvalidConfig(
                "pipe max_clients must be in 1..=32".to_string(),
            ));
        }
        if !gpui_proxy_platform::privilege::is_strict_sid_string(&self.authorized_user_sid) {
            return Err(HostError::InvalidConfig(
                "invalid authorized pipe SID".to_string(),
            ));
        }
        Ok(())
    }
}

pub struct PipeServerHandle {
    pipe_name: String,
    authorized_user_sid: String,
    shutdown: CancellationToken,
    accept_task: Mutex<Option<JoinHandle<()>>>,
}

impl PipeServerHandle {
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    pub fn authorized_sid(&self) -> &str {
        &self.authorized_user_sid
    }

    pub async fn shutdown(&self) {
        self.shutdown.cancel();
        let handle = self
            .accept_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(task) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
    }
}

impl Drop for PipeServerHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl ServiceHost {
    pub async fn start_pipe_server(&self) -> Result<PipeServerHandle, HostError> {
        let cfg = PipeServerConfig::from_host_options(self.options());
        start_pipe_server_with_config(self.clone(), cfg).await
    }

    pub async fn start_named_pipe_server(
        &self,
        pipe_name: &str,
        max_clients: usize,
    ) -> Result<PipeServerHandle, HostError> {
        let mut cfg = PipeServerConfig::from_host_options(self.options());
        cfg.pipe_name = pipe_name.to_string();
        cfg.max_clients = max_clients;
        start_pipe_server_with_config(self.clone(), cfg).await
    }
}

pub async fn start_pipe_server(
    host: ServiceHost,
    pipe_name: &str,
    authorized_user_sid: &str,
    max_clients: usize,
) -> Result<PipeServerHandle, HostError> {
    let mut cfg = PipeServerConfig::from_host_options(host.options());
    cfg.pipe_name = pipe_name.to_string();
    cfg.authorized_user_sid = authorized_user_sid.to_string();
    cfg.max_clients = max_clients;
    start_pipe_server_with_config(host, cfg).await
}

async fn start_pipe_server_with_config(
    host: ServiceHost,
    cfg: PipeServerConfig,
) -> Result<PipeServerHandle, HostError> {
    cfg.validate()?;
    let enforce_acl = host.options().enforce_protected_acl;
    let platform_opts = pipe_options(&cfg);
    let first = create_pipe_instance(
        &cfg.pipe_name,
        &cfg.authorized_user_sid,
        &platform_opts,
        enforce_acl,
        true,
    )
    .map_err(map_pipe_sec_err)?;
    // SAFETY: first.handle() is a valid open pipe server handle alive for the call.
    unsafe { inspect_pipe_instance(first.handle(), &cfg.authorized_user_sid, enforce_acl) }
        .map_err(HostError::PipeSecurity)?;
    let first_tokio = into_tokio_pipe(first)?;

    let shutdown = CancellationToken::new();

    let accept_sid = cfg.authorized_user_sid.clone();
    let accept_pipe_name = cfg.pipe_name.clone();
    let accept_host = host.clone();
    let max_instances = (cfg.max_clients + 4).min(255) as u32;
    let semaphore = Arc::new(Semaphore::new(cfg.max_clients));
    let shutdown_for_task = shutdown.clone();

    let out_name = cfg.pipe_name.clone();
    let out_sid = cfg.authorized_user_sid.clone();
    let task = tokio::spawn(async move {
        let mut slot: Option<NamedPipeServer> = Some(first_tokio);
        let mut backoff = ACCEPT_BACKOFF_INIT;
        loop {
            let Some(active) = slot.take() else {
                break;
            };
            if shutdown_for_task.is_cancelled() {
                drop(active);
                break;
            }

            let connect_res = tokio::select! {
                _ = shutdown_for_task.cancelled() => {
                    drop(active);
                    break;
                }
                res = active.connect() => res,
            };

            match connect_res {
                Ok(()) => {
                    backoff = ACCEPT_BACKOFF_INIT;
                    // Dispatch accepted client immediately so replacement instance creation or
                    // backoff sleeps never starve an already connected client.
                    match semaphore.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let host_c = accept_host.clone();
                            let cfg_c = cfg.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                run_client_connection(host_c, active, cfg_c).await;
                            });
                        }
                        Err(_) => {
                            let wt = cfg.write_timeout;
                            tokio::spawn(reject_overloaded_client(active, wt));
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "service pipe connect failed; dropping failed instance");
                    drop(active);
                    if sleep_or_shutdown(&shutdown_for_task, backoff).await {
                        break;
                    }
                    backoff = next_backoff(backoff);
                }
            }

            // Create replacement pipe instance only AFTER listener.connect() completed.
            loop {
                if shutdown_for_task.is_cancelled() {
                    break;
                }
                let next_platform = match create_pipe_instance(
                    &accept_pipe_name,
                    &accept_sid,
                    &ServicePipeOptions {
                        max_instances,
                        ..pipe_options(&cfg)
                    },
                    enforce_acl,
                    false,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to create next service pipe instance");
                        if sleep_or_shutdown(&shutdown_for_task, backoff).await {
                            break;
                        }
                        backoff = next_backoff(backoff);
                        continue;
                    }
                };
                // SAFETY: `next_platform.handle()` is a valid open pipe server handle owned by
                // `next_platform`, which stays alive for the duration of this call.
                if let Err(e) = unsafe {
                    inspect_pipe_instance(next_platform.handle(), &accept_sid, enforce_acl)
                } {
                    tracing::warn!(
                        error = %e,
                        "created service pipe instance failed security inspection; dropping"
                    );
                    drop(next_platform);
                    if sleep_or_shutdown(&shutdown_for_task, backoff).await {
                        break;
                    }
                    backoff = next_backoff(backoff);
                    continue;
                }
                match into_tokio_pipe(next_platform) {
                    Ok(next_tokio) => {
                        slot = Some(next_tokio);
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to wrap pipe handle for tokio");
                        if sleep_or_shutdown(&shutdown_for_task, backoff).await {
                            break;
                        }
                        backoff = next_backoff(backoff);
                    }
                }
            }
        }
        drop(slot);
    });

    Ok(PipeServerHandle {
        pipe_name: out_name,
        authorized_user_sid: out_sid,
        shutdown,
        accept_task: Mutex::new(Some(task)),
    })
}

fn pipe_options(cfg: &PipeServerConfig) -> ServicePipeOptions {
    ServicePipeOptions {
        max_instances: (cfg.max_clients + 4).min(255) as u32,
        io_timeout_ms: cfg.io_timeout_ms,
        overlapped: true,
    }
}

fn test_pipe_sddl(sid: &str) -> String {
    format!(
        "D:P(A;;GA;;;{sid})(A;;GA;;;{})",
        gpui_proxy_platform::privilege::ADMINISTRATORS_SID
    )
}

fn create_pipe_instance(
    pipe_name: &str,
    sid: &str,
    opts: &ServicePipeOptions,
    enforce_acl: bool,
    is_first: bool,
) -> Result<ServicePipeServer, PipeSecurityError> {
    if enforce_acl {
        if is_first {
            create_first_service_pipe_server(pipe_name, sid, opts)
        } else {
            create_service_pipe_server(pipe_name, sid, opts)
        }
    } else {
        // Non-elevated test processes lack the kernel privilege to create sibling pipe instances
        // when the first instance DACL omits FILE_CREATE_PIPE_INSTANCE from the creator's ACE.
        let sddl = test_pipe_sddl(sid);
        if is_first {
            create_first_service_pipe_server_with_sddl(pipe_name, &sddl, opts)
        } else {
            create_service_pipe_server_with_sddl(pipe_name, &sddl, opts)
        }
    }
}

/// Inspects a named pipe server handle's security descriptor and ACL principal allowlist.
///
/// # Safety
/// `handle` must be a valid, open pipe server handle that remains open for the entire call. The
/// function does not take ownership of `handle` and only queries its security descriptor.
unsafe fn inspect_pipe_instance(
    handle: HANDLE,
    sid: &str,
    enforce_acl: bool,
) -> Result<(), String> {
    if enforce_acl {
        // SAFETY: caller guarantees `handle` is a valid open pipe server handle for the call.
        return unsafe { inspect_service_pipe_security(handle, sid) }
            .map(|_| ())
            .map_err(|e| e.to_string());
    }
    // SAFETY: caller guarantees `handle` is a valid open pipe handle with READ_CONTROL access.
    let snap = unsafe { read_handle_acl(handle) }.map_err(|e| e.to_string())?;
    if !snap.dacl_present || !snap.dacl_protected {
        return Err("test pipe DACL missing or not protected".to_string());
    }
    for ace in &snap.entries {
        if ace.is_deny() || ace.access_mask == 0 {
            continue;
        }
        let allowed = ace.sid.eq_ignore_ascii_case(sid)
            || ace
                .sid
                .eq_ignore_ascii_case(gpui_proxy_platform::privilege::ADMINISTRATORS_SID);
        if !allowed {
            return Err(format!("test pipe grants unexpected principal {}", ace.sid));
        }
    }
    Ok(())
}

async fn sleep_or_shutdown(shutdown: &CancellationToken, dur: Duration) -> bool {
    tokio::select! {
        _ = shutdown.cancelled() => true,
        _ = tokio::time::sleep(dur) => false,
    }
}

fn next_backoff(current: Duration) -> Duration {
    (current.saturating_mul(2)).min(ACCEPT_BACKOFF_MAX)
}

fn map_pipe_sec_err(err: PipeSecurityError) -> HostError {
    HostError::PipeSecurity(err.to_string())
}

fn into_tokio_pipe(p: ServicePipeServer) -> Result<NamedPipeServer, HostError> {
    // Transfer the exact overlapped pipe instance handle out of ServicePipeServer without closing or
    // duplicating it; p's other fields (name/SDDL strings) drop normally afterwards.
    let raw = p.into_raw_handle();
    // SAFETY: raw is the live overlapped pipe server handle moved out of ServicePipeServer::into_raw_handle
    // with exclusive ownership; NamedPipeServer::from_raw_handle takes ownership on Ok and its internal
    // RAII wrapper closes raw on Err before returning, so raw is never closed manually here.
    unsafe { NamedPipeServer::from_raw_handle(raw) }
        .map_err(|e| HostError::PipeIo(format!("wrap pipe handle in tokio: {e}")))
}

async fn reject_overloaded_client(mut pipe: NamedPipeServer, write_timeout: Duration) {
    let env = ResponseEnvelope::err(
        None,
        ServiceError::new(ServiceErrorCode::Overloaded, "maximum pipe clients reached"),
    );
    let _ = tokio::time::timeout(
        OVERLOAD_WRITE_TIMEOUT.min(write_timeout),
        service_ipc::write_response(&mut pipe, &env, OVERLOAD_WRITE_TIMEOUT),
    )
    .await;
}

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

fn verify_pipe_client_sid(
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

struct RevertToSelfGuard {
    active: bool,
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

fn group_grants_enabled_admin(attributes: u32) -> bool {
    (attributes & SE_GROUP_ENABLED) != 0 && (attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0
}

fn aligned_token_buffer(byte_len: usize) -> Result<(Vec<usize>, usize), String> {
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
fn sid_len_in_buffer(sid: PSID, buf_start: usize, buf_end: usize) -> Result<usize, String> {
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

fn token_user_sid(token: HANDLE) -> Result<String, String> {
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

fn token_groups_have_enabled_admin(token: HANDLE) -> Result<bool, String> {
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

fn check_token_membership_admin(token: HANDLE) -> Result<bool, String> {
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

fn query_pipe_client_principal(pipe: HANDLE) -> Result<(String, bool), String> {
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

async fn run_client_connection(host: ServiceHost, pipe: NamedPipeServer, cfg: PipeServerConfig) {
    let pipe_handle = pipe.as_raw_handle() as usize;
    let authorized_sid = cfg.authorized_user_sid.clone();
    run_client_connection_with_verifier(host, pipe, cfg, move || {
        verify_pipe_client_sid(
            pipe_handle as windows_sys::Win32::Foundation::HANDLE,
            &authorized_sid,
        )
    })
    .await;
}

async fn run_client_connection_with_verifier<F>(
    host: ServiceHost,
    pipe: NamedPipeServer,
    cfg: PipeServerConfig,
    verify_client: F,
) where
    F: Fn() -> bool + Send + 'static,
{
    let conn_id = Uuid::new_v4();
    let conn_cancel = CancellationToken::new();
    let service_cancel = host.service_cancel_token();
    let streams = host.streams_handle();
    let (read_half, mut write_half) = tokio::io::split(pipe);

    let (out_tx, mut out_rx) = mpsc::channel::<ServerFrame>(OUTBOUND_CHANNEL_CAPACITY);
    let writer_cancel = conn_cancel.clone();
    let write_timeout = cfg.write_timeout;
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if write_server_frame(&mut write_half, &frame, write_timeout)
                .await
                .is_err()
            {
                break;
            }
        }
        writer_cancel.cancel();
    });

    let conn_ctx = ConnectionContext {
        conn_id,
        out_tx: out_tx.clone(),
        conn_cancel: conn_cancel.clone(),
    };
    let mut reader = read_half;
    let mut client_verified = false;

    loop {
        tokio::select! {
            _ = conn_cancel.cancelled() => break,
            _ = service_cancel.cancelled() => break,
            read_res = read_client_frame(
                &mut reader,
                cfg.read_idle_timeout,
                &mut client_verified,
                &verify_client,
            ) => {
                let Some((read_res, json_head)) = read_res else {
                    // Unauthorized client: disconnect immediately after the 4-byte prefix,
                    // before allocating or parsing the declared body.
                    break;
                };
                match read_res {
                    Ok(request) => {
                        if matches!(request.command, ServiceCommand::SubscribeEvents(_)) {
                            let (resp, prepared) =
                                host.prepare_pipe_subscribe(&request, &conn_ctx).await;
                            if !queue_out(&out_tx, ServerFrame::Response(resp), cfg.write_timeout).await {
                                break;
                            }
                            if let Some(p) = prepared {
                                p.activate(out_tx.clone());
                            }
                        } else {
                            let resp = host.handle_pipe_request(request, &conn_ctx).await;
                            if !queue_out(&out_tx, ServerFrame::Response(resp), cfg.write_timeout).await {
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        if is_peer_disconnect(&e) {
                            break;
                        }
                        // RequestValidation and full-body InvalidSchema (line >= 1) occur after
                        // read_request consumed the exact bounded frame, so stream alignment is
                        // preserved; answered once with no second JSON parse. Framing/probe errors
                        // (oversize prefix, non-canonical prefix, early duplicate keys, malformed
                        // UTF-8/JSON, timeout) close the pipe after one best-effort error envelope.
                        let close_conn = should_close_after_frame_error(&e);
                        let env = ResponseEnvelope {
                            request_id: request_id_from_json_head(&json_head),
                            operation_id: None,
                            op_seq: None,
                            result: None,
                            error: Some(frame_to_service_error(&e)),
                        };
                        let sent =
                            queue_out(&out_tx, ServerFrame::Response(env), cfg.write_timeout).await;
                        if close_conn || !sent {
                            break;
                        }
                    }
                }
            }
        }
    }

    streams.close_connection(conn_id, StreamEndReason::Disconnected);
    drop(conn_ctx);
    drop(out_tx);
    conn_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), writer_task).await;
}

async fn queue_out(
    tx: &mpsc::Sender<ServerFrame>,
    frame: ServerFrame,
    timeout_dur: Duration,
) -> bool {
    tokio::time::timeout(timeout_dur, tx.send(frame))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

fn is_peer_disconnect(err: &FrameError) -> bool {
    match err {
        FrameError::Disconnected | FrameError::TruncatedFrame => true,
        FrameError::Io { kind, .. } => matches!(
            kind,
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::NotConnected
        ),
        _ => false,
    }
}

struct PrefixCapture<'a, R> {
    inner: &'a mut R,
    bytes: Vec<u8>,
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixCapture<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let filled = &buf.filled()[before..];
            let room = PREFIX_CAPTURE_BYTES.saturating_sub(self.bytes.len());
            if room > 0 {
                let n = room.min(filled.len());
                self.bytes.extend_from_slice(&filled[..n]);
            }
        }
        res
    }
}

struct PrefixedReader<'a, R> {
    prefix: &'a [u8],
    pos: usize,
    inner: &'a mut R,
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// Reads exactly the 4-byte frame length prefix first, verifies the pipe client SID before any
/// payload allocation or JSON parsing, then replays the prefix into the canonical bounded reader.
/// Returns `None` only when an unverified client fails SID authorization (caller must close pipe).
async fn read_client_frame<R: AsyncRead + Unpin, F: Fn() -> bool>(
    reader: &mut R,
    idle_timeout: Duration,
    client_verified: &mut bool,
    verify_client: &F,
) -> Option<(Result<ServiceRequest, FrameError>, Vec<u8>)> {
    let mut prefix = [0u8; 4];
    let prefix_res = tokio::time::timeout(idle_timeout, async {
        let mut first = [0u8; 1];
        loop {
            match reader.read(&mut first).await {
                Ok(0) => return Err(FrameError::Disconnected),
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(FrameError::Io {
                        operation: "read",
                        kind: e.kind(),
                    });
                }
            }
        }
        prefix[0] = first[0];
        reader.read_exact(&mut prefix[1..]).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                FrameError::TruncatedFrame
            } else {
                FrameError::Io {
                    operation: "read_prefix",
                    kind: e.kind(),
                }
            }
        })?;
        Ok(())
    })
    .await
    .unwrap_or(Err(FrameError::Timeout("read_frame")));

    if let Err(e) = prefix_res {
        return Some((Err(e), Vec::new()));
    }

    if !*client_verified {
        // Synchronous impersonation check: never .await while impersonating a client token.
        if !verify_client() {
            tracing::warn!("pipe client failed SID authorization after 4-byte frame prefix");
            return None;
        }
        *client_verified = true;
    }

    let mut prefixed = PrefixedReader {
        prefix: &prefix,
        pos: 0,
        inner: reader,
    };
    let mut cap = PrefixCapture {
        inner: &mut prefixed,
        bytes: Vec::with_capacity(PREFIX_CAPTURE_BYTES),
    };
    let res = service_ipc::read_request(&mut cap, idle_timeout).await;
    let captured = cap.bytes;
    let head = captured.get(4..).unwrap_or(&[]).to_vec();
    Some((res, head))
}

#[cfg(test)]
async fn read_pipe_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    idle_timeout: Duration,
) -> (Result<ServiceRequest, FrameError>, Vec<u8>) {
    let mut already_verified = true;
    read_client_frame(reader, idle_timeout, &mut already_verified, &|| true)
        .await
        .unwrap_or_else(|| (Err(FrameError::Disconnected), Vec::new()))
}

fn request_id_from_json_head(head: &[u8]) -> Option<Uuid> {
    let needle = b"\"request_id\"";
    let limit = head.len().min(48);
    let pos = if limit >= needle.len() {
        head[..limit]
            .windows(needle.len())
            .position(|w| w == needle)?
    } else {
        return None;
    };
    let mut i = pos + needle.len();
    let skip_ws = |i: &mut usize| {
        while *i < head.len() && matches!(head[*i], b' ' | b'\t' | b'\r' | b'\n') {
            *i += 1;
        }
    };
    skip_ws(&mut i);
    if head.get(i) != Some(&b':') {
        return None;
    }
    i += 1;
    skip_ws(&mut i);
    if head.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    let start = i;
    while i < head.len() && head[i] != b'"' {
        if head[i] == b'\\' || head[i] < 0x20 || i - start >= 64 {
            return None;
        }
        i += 1;
    }
    if head.get(i) != Some(&b'"') {
        return None;
    }
    let s = std::str::from_utf8(&head[start..i]).ok()?;
    Uuid::parse_str(s).ok()
}

fn should_close_after_frame_error(err: &FrameError) -> bool {
    match err {
        FrameError::RequestValidation(_) => false,
        // Full-body serde schema errors carry 1-based line numbers and are produced only after
        // read_request has read the full declared payload. `line: 0` is early probe duplicate-key
        // rejection, which aborts while the unread body is still in the pipe -> close to avoid desync.
        FrameError::InvalidSchema { line, .. } => *line == 0,
        _ => true,
    }
}

fn frame_to_service_error(err: &FrameError) -> ServiceError {
    match err {
        FrameError::RequestValidation(e) => e.clone(),
        FrameError::FrameTooLarge { .. } => {
            ServiceError::new(ServiceErrorCode::FrameTooLarge, err.to_string())
        }
        FrameError::Timeout(_) => ServiceError::new(ServiceErrorCode::Timeout, err.to_string()),
        _ => ServiceError::new(ServiceErrorCode::InvalidRequest, err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use service_ipc::{MAX_CONFIG_FRAME_BYTES, MAX_NORMAL_FRAME_BYTES};
    use tokio::io::{AsyncWriteExt, duplex};

    #[test]
    fn group_attribute_check_requires_enabled_and_rejects_deny_only() {
        assert!(group_grants_enabled_admin(SE_GROUP_ENABLED));
        assert!(!group_grants_enabled_admin(0));
        assert!(!group_grants_enabled_admin(SE_GROUP_USE_FOR_DENY_ONLY));
        assert!(!group_grants_enabled_admin(
            SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY
        ));
        assert!(group_grants_enabled_admin(0x8000_0000 | SE_GROUP_ENABLED));
    }

    #[test]
    fn request_id_head_extraction_and_close_policy() {
        let id = Uuid::new_v4();
        let s = format!(r#"{{"request_id":"{id}","type":"status"}}"#);
        assert_eq!(request_id_from_json_head(s.as_bytes()), Some(id));
        let s2 = format!("  {{ \"request_id\" : \"{id}\" , \"type\" : \"status\" }}");
        assert_eq!(request_id_from_json_head(s2.as_bytes()), Some(id));
        assert_eq!(
            request_id_from_json_head(br#"{"request_id":"bad-uuid","type":"status"}"#),
            None
        );
        assert_eq!(
            request_id_from_json_head(
                br#"{"request_id":"00000000-0000-4000-8000-000000000001\"x","type":"status"}"#
            ),
            None
        );

        assert!(!should_close_after_frame_error(
            &FrameError::RequestValidation(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "bad param"
            ))
        ));
        assert!(!should_close_after_frame_error(
            &FrameError::InvalidSchema { line: 1, column: 1 }
        ));
        assert!(should_close_after_frame_error(&FrameError::InvalidSchema {
            line: 0,
            column: 0
        }));
        assert!(should_close_after_frame_error(&FrameError::FrameTooLarge {
            size: 100_000_000,
            limit: 65_536
        }));
        assert!(should_close_after_frame_error(
            &FrameError::NonCanonicalFieldOrder("bad order")
        ));
    }

    #[tokio::test]
    async fn read_pipe_request_rejects_oversize_normal_on_prefix_without_body_read() {
        let (mut client, mut server) = duplex(64 * 1024);
        let declared = 8 * 1024 * 1024u32;
        client.write_all(&declared.to_le_bytes()).await.unwrap();
        let head =
            br#"{"request_id":"00000000-0000-4000-8000-000000000001","type":"status","x":"aaaa"#;
        client.write_all(head).await.unwrap();
        client.flush().await.unwrap();

        let start = std::time::Instant::now();
        let (res, head_bytes) = read_pipe_request(&mut server, Duration::from_secs(3)).await;
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "must not wait for body"
        );
        match res {
            Err(FrameError::FrameTooLarge { size, limit }) => {
                assert_eq!(size, declared as usize);
                assert_eq!(limit, MAX_NORMAL_FRAME_BYTES);
            }
            other => panic!("expected FrameTooLarge, got {other:?}"),
        }
        assert!(should_close_after_frame_error(&res.unwrap_err()));
        assert_eq!(
            request_id_from_json_head(&head_bytes),
            Some(Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap())
        );
    }

    #[tokio::test]
    async fn read_pipe_request_rejects_over_32mib_on_length_prefix_only() {
        let (mut client, mut server) = duplex(1024);
        let declared = (MAX_CONFIG_FRAME_BYTES as u32) + 1;
        client.write_all(&declared.to_le_bytes()).await.unwrap();
        let start = std::time::Instant::now();
        let (res, _) = read_pipe_request(&mut server, Duration::from_secs(2)).await;
        assert!(start.elapsed() < Duration::from_millis(500));
        assert!(matches!(
            res,
            Err(FrameError::FrameTooLarge {
                limit: MAX_CONFIG_FRAME_BYTES,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn read_pipe_request_validation_error_correlates_id_and_small_chinese_ok() {
        let id = Uuid::new_v4();
        let raw = format!(
            r#"{{"request_id":"{id}","type":"get_log_tail","core_generation":"{}","max_lines":0}}"#,
            Uuid::new_v4()
        );
        let mut framed = (raw.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(raw.as_bytes());
        let (mut client, mut server) = duplex(64 * 1024);
        client.write_all(&framed).await.unwrap();
        let (res, head) = read_pipe_request(&mut server, Duration::from_secs(2)).await;
        assert!(matches!(
            res,
            Err(FrameError::RequestValidation(_) | FrameError::InvalidSchema { .. })
        ));
        assert_eq!(request_id_from_json_head(&head), Some(id));
        assert!(!should_close_after_frame_error(&res.unwrap_err()));

        let id2 = Uuid::new_v4();
        let yaml = "proxies: [{name: 香港节点, type: DIRECT}]\nproxy-groups: [{name: 策略, type: select, proxies: [香港节点]}]\nrules: [MATCH,策略]\n";
        let mut req = ServiceRequest::new(ServiceCommand::ApplyConfig(
            service_ipc::ApplyConfigCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 1,
                expected_core_generation: Uuid::new_v4(),
                semantic_yaml: yaml.to_string(),
                profile_id: None,
                source_revision: None,
                settings_revision: 1,
                core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
                    mixed_port: 7890,
                    controller_port: 19090,
                    allow_lan: false,
                    mode: "rule".into(),
                    log_level: "info".into(),
                },
            },
        ));
        req.request_id = id2;
        let frame = service_ipc::encode_request_frame(&req).unwrap();
        let (mut client2, mut server2) = duplex(64 * 1024);
        client2.write_all(&frame).await.unwrap();
        let (res2, _) = read_pipe_request(&mut server2, Duration::from_secs(2)).await;
        let got = res2.expect("small chinese config accepted");
        match got.command {
            ServiceCommand::ApplyConfig(c) => assert_eq!(c.semantic_yaml, yaml),
            other => panic!("unexpected command {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pipe_impersonation_reads_client_sid_and_reverts_before_return() {
        use std::os::windows::io::IntoRawHandle;
        let sid = gpui_proxy_platform::current_user_sid().unwrap();
        let pipe_name = format!(
            r"\\.\pipe\gpui-proxy-m27-auth-test-{}",
            Uuid::new_v4().simple()
        );
        let server = create_service_pipe_server(
            &pipe_name,
            &sid,
            &ServicePipeOptions {
                max_instances: 4,
                io_timeout_ms: 5000,
                overlapped: true,
            },
        )
        .unwrap();
        let tokio_server = into_tokio_pipe(server).unwrap();

        let file_client = gpui_proxy_platform::privilege::open_service_pipe_client(&pipe_name)
            .expect("open_service_pipe_client with minimal 0x3 rights");
        let raw_client = file_client.into_raw_handle();
        // SAFETY: raw_client is an owned overlapped pipe client handle from into_raw_handle (no other
        // owner); NamedPipeClient takes sole ownership of closing it once.
        let client_pipe = unsafe {
            tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw_client)
        }
        .expect("wrap client handle in tokio");

        tokio::time::timeout(Duration::from_secs(3), tokio_server.connect())
            .await
            .expect("connect completes")
            .expect("pipe connect ok");

        let (client_sid, _is_admin) = query_pipe_client_principal(tokio_server.as_raw_handle())
            .expect("query client principal via impersonation");
        assert_eq!(client_sid, sid);

        // Must have reverted to process token before returning (thread no longer impersonating).
        let mut t: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentThread() is a borrowed thread pseudo-handle; &mut t is a valid stack
        // out-pointer. Since RevertToSelf already ran, call must fail with ERROR_NO_TOKEN and leave
        // t unset (no handle ownership created or leaked); if unexpected success occurred, assert fails.
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 0, &mut t) };
        assert_eq!(opened, 0, "thread token still present after RevertToSelf");
        drop(client_pipe);
        drop(tokio_server);
    }

    #[tokio::test]
    async fn early_probe_duplicate_key_closes_connection_after_error() {
        let id = Uuid::new_v4();
        let raw = format!(
            r#"{{"request_id":"{id}","type":"status","dup":1,"dup":2,"filler":"{}"}}"#,
            "x".repeat(4000)
        );
        let mut frame = (raw.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(raw.as_bytes());
        let (mut client, mut server) = duplex(64 * 1024);
        client.write_all(&frame).await.unwrap();
        let (res, head) = read_pipe_request(&mut server, Duration::from_secs(2)).await;
        let err = res.expect_err("duplicate early key must be rejected");
        assert!(matches!(err, FrameError::InvalidSchema { line: 0, .. }));
        assert!(should_close_after_frame_error(&err));
        assert_eq!(request_id_from_json_head(&head), Some(id));
    }

    #[tokio::test]
    async fn large_chinese_config_crossing_1kib_probe_reads_via_bounded_request() {
        let id = Uuid::new_v4();
        let mut proxies = String::from(
            "proxies:
",
        );
        for i in 0..40 {
            proxies.push_str(&format!(
                "  - {{name: \"香港-节点-{i}-多字节中文填充标签\", type: ss, server: 127.0.0.1, port: 8388, cipher: aes-128-gcm, password: pw}}
"
            ));
        }
        let yaml = format!(
            "{proxies}proxy-groups:
  - {{name: \"主力中文策略组\", type: select, proxies: [DIRECT]}}
rules:
  - MATCH,主力中文策略组
"
        );
        assert!(yaml.len() > 2048);
        let mut req = ServiceRequest::new(ServiceCommand::ApplyConfig(
            service_ipc::ApplyConfigCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 7,
                expected_core_generation: Uuid::new_v4(),
                semantic_yaml: yaml.clone(),
                profile_id: None,
                source_revision: None,
                settings_revision: 3,
                core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
                    mixed_port: 7890,
                    controller_port: 19090,
                    allow_lan: false,
                    mode: "rule".into(),
                    log_level: "info".into(),
                },
            },
        ));
        req.request_id = id;
        let frame = service_ipc::encode_request_frame(&req).unwrap();
        let (mut client, mut server) = duplex(64 * 1024);
        client.write_all(&frame).await.unwrap();
        let (res, _) = read_pipe_request(&mut server, Duration::from_secs(2)).await;
        let got = res.expect("large Chinese apply_config must pass UTF-8-safe prefix probe");
        match got.command {
            ServiceCommand::ApplyConfig(c) => assert_eq!(c.semantic_yaml, yaml),
            other => panic!("unexpected command {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_pipe_rejects_oversize_normal_frame_closes_conn_and_stays_healthy() {
        use service_ipc::ServiceResult;
        use std::os::windows::io::IntoRawHandle;
        let tmp = tempfile::tempdir().unwrap();
        let core_exe = std::env::current_exe().unwrap();
        let sid = gpui_proxy_platform::current_user_sid().unwrap();
        let pipe_name = format!(
            r"\\.\pipe\gpui-proxy-m27-oversize-{}",
            Uuid::new_v4().simple()
        );
        let opts = crate::config::HostOptions::for_testing(tmp.path(), core_exe, &pipe_name, sid);
        let host = crate::host::ServiceHost::open(opts).await.unwrap();
        let pipe = host.start_named_pipe_server(&pipe_name, 2).await.unwrap();

        let open_client = || {
            let f = gpui_proxy_platform::privilege::open_service_pipe_client(&pipe_name).unwrap();
            let raw = f.into_raw_handle();
            // SAFETY: raw is an owned pipe client handle moved out via into_raw_handle; exclusive
            // ownership transfers to NamedPipeClient which closes it once on drop or construction failure.
            unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw) }
                .unwrap()
        };

        let mut c1 = open_client();
        let rid = Uuid::new_v4();
        let head = format!(r#"{{"request_id":"{rid}","type":"status","pad":""#);
        let declared: u32 = 2 * 1024 * 1024;
        let mut partial = declared.to_le_bytes().to_vec();
        partial.extend_from_slice(head.as_bytes());
        tokio::io::AsyncWriteExt::write_all(&mut c1, &partial)
            .await
            .unwrap();

        // Server rejects on tiny prefix probe (does not wait for 2 MiB body) and closes pipe.
        let mut buf = [0u8; 256];
        let got_err_frame = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match service_ipc::read_response(&mut c1, Duration::from_secs(2)).await {
                    Ok(env) => {
                        if env.error.as_ref().map(|e| e.code)
                            == Some(ServiceErrorCode::FrameTooLarge)
                        {
                            break true;
                        }
                    }
                    Err(_) => {
                        break false;
                    }
                }
            }
        })
        .await
        .unwrap_or(false);
        let mut saw_close_or_err = false;
        let eof_check = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::io::AsyncReadExt::read(&mut c1, &mut buf),
        )
        .await;
        match eof_check {
            Ok(Ok(0)) | Ok(Err(_)) => saw_close_or_err = true,
            Ok(Ok(_)) => {}
            Err(_) => {}
        }
        assert!(
            got_err_frame || saw_close_or_err,
            "oversize client must get error or closed pipe"
        );
        drop(c1);

        // Server accept loop remains healthy for subsequent authorized clients.
        let mut c2 = open_client();
        let req = ServiceRequest::new(ServiceCommand::Status { operation_id: None });
        service_ipc::write_request(&mut c2, &req, Duration::from_secs(3))
            .await
            .unwrap();
        let resp = service_ipc::read_response(&mut c2, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            resp.error.is_none(),
            "follow-up status failed: {:?}",
            resp.error
        );
        assert!(matches!(resp.result, Some(ServiceResult::Status(_))));
        drop(c2);

        pipe.shutdown().await;
        host.shutdown_for_service_stop().await.unwrap();
    }
}

#[cfg(test)]
mod wp05_tests {
    use super::*;
    use std::os::windows::io::IntoRawHandle;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn unauthorized_client_rejected_right_after_4_byte_prefix_without_body_read() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let declared: u32 = service_ipc::MAX_CONFIG_FRAME_BYTES as u32; // 32 MiB
        client.write_all(&declared.to_le_bytes()).await.unwrap();
        client.flush().await.unwrap();

        let mut verified = false;
        let verify_calls = std::sync::atomic::AtomicUsize::new(0);
        let verify = || {
            verify_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            false
        };
        let start = std::time::Instant::now();
        let out =
            read_client_frame(&mut server, Duration::from_secs(2), &mut verified, &verify).await;
        assert!(out.is_none(), "unauthorized client must be rejected");
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "must not await 32 MiB body"
        );
        assert_eq!(verify_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!verified, "client must not be marked verified");
        drop(server);
        let mut rest = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut rest)
            .await
            .expect("client eof after drop");
        assert!(rest.is_empty(), "no error frame needed before close");
    }

    #[tokio::test]
    async fn authorized_client_frame_replays_prefix_and_decodes_body() {
        let req = ServiceRequest::new(ServiceCommand::Status { operation_id: None });
        let frame = service_ipc::encode_request_frame(&req).unwrap();
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(&frame).await.unwrap();

        let mut verified = false;
        let out = read_client_frame(&mut server, Duration::from_secs(2), &mut verified, &|| true)
            .await
            .expect("authorized client frame read");
        assert!(verified);
        let got = out.0.expect("valid status request after prefix replay");
        assert_eq!(got.request_id, req.request_id);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_named_pipe_unauthorized_client_disconnected_at_4_byte_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let core_exe = std::env::current_exe().unwrap();
        let sid = gpui_proxy_platform::current_user_sid().unwrap();
        let pipe_name = format!(
            r"\\.\pipe\gpui-proxy-wp05-unauth-{}",
            Uuid::new_v4().simple()
        );
        let opts = crate::config::HostOptions::for_testing(tmp.path(), core_exe, &pipe_name, &sid);
        let host = crate::host::ServiceHost::open(opts).await.unwrap();

        let platform_server = create_service_pipe_server(
            &pipe_name,
            &sid,
            &ServicePipeOptions {
                max_instances: 4,
                io_timeout_ms: 5000,
                overlapped: true,
            },
        )
        .unwrap();
        let server_pipe = into_tokio_pipe(platform_server).unwrap();

        let file_client = gpui_proxy_platform::privilege::open_service_pipe_client(&pipe_name)
            .expect("open client pipe");
        let raw_client = file_client.into_raw_handle();
        // SAFETY: raw_client is an owned pipe client handle moved out via into_raw_handle; NamedPipeClient
        // becomes sole owner and closes it once (never manually closed here).
        let mut client_pipe = unsafe {
            tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw_client)
        }
        .unwrap();

        tokio::time::timeout(Duration::from_secs(3), server_pipe.connect())
            .await
            .expect("connect timeout")
            .expect("pipe connect ok");

        let cfg = PipeServerConfig::from_host_options(host.options());
        let task = tokio::spawn(run_client_connection_with_verifier(
            host.clone(),
            server_pipe,
            cfg,
            || false,
        ));

        let declared: u32 = service_ipc::MAX_CONFIG_FRAME_BYTES as u32;
        client_pipe
            .write_all(&declared.to_le_bytes())
            .await
            .expect("write 4-byte prefix");

        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("connection handler must exit promptly after 4-byte prefix")
            .expect("task join ok");

        let mut buf = [0u8; 64];
        let read_after_close = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut client_pipe, &mut buf),
        )
        .await;
        match read_after_close {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!("expected closed pipe EOF/err, got {other:?}"),
        }

        drop(client_pipe);
        host.shutdown_for_service_stop().await.unwrap();
    }

    #[test]
    fn aligned_token_info_queries_on_current_process_token() {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: opens current process token with TOKEN_QUERY; handle owned and closed by HandleGuard.
        let ok = unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                TOKEN_QUERY,
                &mut token,
            )
        };
        assert_ne!(ok, 0, "OpenProcessToken must succeed on current process");
        assert!(!token.is_null());
        // SAFETY: token is a fresh non-null token handle from OpenProcessToken above, exclusively
        // transferred to this HandleGuard (closed once via CloseHandle on drop).
        let guard = unsafe { HandleGuard::from_raw_handle(token) };
        let sid = token_user_sid(guard.as_raw()).expect("token_user_sid via aligned Vec<usize>");
        let expected = gpui_proxy_platform::current_user_sid().unwrap();
        assert_eq!(sid.to_ascii_lowercase(), expected.to_ascii_lowercase());
        let _admin = token_groups_have_enabled_admin(guard.as_raw())
            .expect("token_groups_have_enabled_admin via aligned Vec<usize>");
    }
}
