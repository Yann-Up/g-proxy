mod auth;
mod connection;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wp05_tests;

use crate::config::HostOptions;
use crate::error::HostError;
use crate::host::{ConnectionContext, ServiceHost};
use crate::pipe::connection::into_tokio_pipe;
use crate::pipe::connection::next_backoff;
use crate::pipe::connection::reject_overloaded_client;
use crate::pipe::connection::run_client_connection;
use crate::pipe::connection::sleep_or_shutdown;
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
use std::os::windows::io::AsRawHandle;
use std::pin::Pin;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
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

pub use auth::evaluate_client_access;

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

fn map_pipe_sec_err(err: PipeSecurityError) -> HostError {
    HostError::PipeSecurity(err.to_string())
}
#[cfg(test)]
mod uwp_tests;
