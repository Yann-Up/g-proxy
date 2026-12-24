use std::os::windows::io::AsRawHandle;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gpui_proxy_platform::privilege::{
    PipeSecurityError, SYSTEM_SID, ServicePipeOptions, ServicePipeServer,
    create_service_pipe_server, inspect_service_pipe_security,
};
use service_ipc::{
    FrameError, ResponseEnvelope, ServerFrame, ServiceCommand, ServiceError, ServiceErrorCode,
    StreamEndReason, write_server_frame,
};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSID, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
    TokenGroups, TokenUser,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::config::HostOptions;
use crate::error::HostError;
use crate::host::{ConnectionContext, ServiceHost};

const OUTBOUND_CHANNEL_CAPACITY: usize = 512;
const OVERLOAD_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;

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
    let platform_opts = pipe_options(&cfg);
    let first =
        create_service_pipe_server(&cfg.pipe_name, &cfg.authorized_user_sid, &platform_opts)
            .map_err(map_pipe_sec_err)?;
    unsafe {
        inspect_service_pipe_security(first.handle(), &cfg.authorized_user_sid)
            .map_err(map_pipe_sec_err)?;
    }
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
        let mut listener: NamedPipeServer = first_tokio;
        loop {
            if shutdown_for_task.is_cancelled() {
                drop(listener);
                break;
            }
            let next_platform = match create_service_pipe_server(
                &accept_pipe_name,
                &accept_sid,
                &ServicePipeOptions {
                    max_instances,
                    ..pipe_options(&cfg)
                },
            ) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to create next service pipe instance");
                    tokio::select! {
                        _ = shutdown_for_task.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                    }
                }
            };
            if unsafe { inspect_service_pipe_security(next_platform.handle(), &accept_sid) }
                .is_err()
            {
                drop(next_platform);
                tokio::select! {
                    _ = shutdown_for_task.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                }
            }
            let next_tokio = match into_tokio_pipe(next_platform) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to wrap pipe handle for tokio");
                    continue;
                }
            };

            tokio::select! {
                _ = shutdown_for_task.cancelled() => {
                    drop(listener);
                    drop(next_tokio);
                    break;
                }
                res = listener.connect() => {
                    match res {
                        Ok(()) => {
                            let connected = listener;
                            listener = next_tokio;
                            if !verify_pipe_client_sid(connected.as_raw_handle(), &accept_sid) {
                                drop(connected);
                                continue;
                            }
                            match semaphore.clone().try_acquire_owned() {
                                Ok(permit) => {
                                    let host_c = accept_host.clone();
                                    let cfg_c = cfg.clone();
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        run_client_connection(host_c, connected, cfg_c).await;
                                    });
                                }
                                Err(_) => {
                                    let wt = cfg.write_timeout;
                                    tokio::spawn(reject_overloaded_client(connected, wt));
                                }
                            }
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "service pipe connect failed; rotating instance");
                            drop(listener);
                            listener = next_tokio;
                            tokio::select! {
                                _ = shutdown_for_task.cancelled() => break,
                                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                            }
                        }
                    }
                }
            }
        }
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

fn map_pipe_sec_err(err: PipeSecurityError) -> HostError {
    HostError::PipeSecurity(err.to_string())
}

fn into_tokio_pipe(p: ServicePipeServer) -> Result<NamedPipeServer, HostError> {
    let handle = p.handle();
    let tokio_pipe = unsafe { NamedPipeServer::from_raw_handle(handle) }
        .map_err(|e| HostError::PipeIo(format!("wrap pipe handle in tokio: {e}")))?;
    std::mem::forget(p);
    Ok(tokio_pipe)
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

fn query_pipe_client_principal(pipe: HANDLE) -> Result<(String, bool), String> {
    if pipe.is_null() || pipe == INVALID_HANDLE_VALUE {
        return Err("invalid pipe handle".to_string());
    }
    unsafe {
        let mut pid: u32 = 0;
        if GetNamedPipeClientProcessId(pipe, &mut pid) == 0 || pid == 0 {
            return Err("GetNamedPipeClientProcessId failed".to_string());
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() || process == INVALID_HANDLE_VALUE {
            return Err("OpenProcess(client) failed".to_string());
        }
        let proc_guard = HandleGuard(process);
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(proc_guard.0, TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return Err("OpenProcessToken failed".to_string());
        }
        let token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err("GetTokenInformation(TokenUser) size query failed".to_string());
        }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        ) == 0
        {
            return Err("GetTokenInformation TokenUser failed".to_string());
        }
        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let sid = sid_to_string(token_user.User.Sid)?;

        let mut groups_needed: u32 = 0;
        let _ = GetTokenInformation(token, TokenGroups, ptr::null_mut(), 0, &mut groups_needed);
        let mut is_admin = false;
        if groups_needed as usize >= size_of::<TOKEN_GROUPS>() {
            let mut gbuf = vec![0u8; groups_needed as usize];
            if GetTokenInformation(
                token,
                TokenGroups,
                gbuf.as_mut_ptr() as *mut _,
                groups_needed,
                &mut groups_needed,
            ) != 0
            {
                let groups_ptr = gbuf.as_ptr() as *const TOKEN_GROUPS;
                let count = (*groups_ptr).GroupCount as usize;
                let first_group = ptr::addr_of!((*groups_ptr).Groups) as *const SID_AND_ATTRIBUTES;
                for i in 0..count {
                    let tg = &*first_group.add(i);
                    if (tg.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) != 0 {
                        continue;
                    }
                    if sid_to_string(tg.Sid)
                        .map(|s| {
                            s.eq_ignore_ascii_case(
                                gpui_proxy_platform::privilege::ADMINISTRATORS_SID,
                            )
                        })
                        .unwrap_or(false)
                    {
                        is_admin = true;
                        break;
                    }
                }
            }
        }
        let _ = token_guard;
        Ok((sid, is_admin))
    }
}

fn sid_to_string(sid: PSID) -> Result<String, String> {
    unsafe {
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        let mut sid_str: windows_sys::core::PWSTR = ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut sid_str) == 0 || sid_str.is_null() {
            return Err("ConvertSidToStringSidW failed".to_string());
        }
        let mut len = 0usize;
        while *sid_str.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sid_str, len);
        let s = String::from_utf16_lossy(slice);
        let _ = LocalFree(sid_str as *mut _);
        Ok(s)
    }
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

async fn run_client_connection(host: ServiceHost, pipe: NamedPipeServer, cfg: PipeServerConfig) {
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

    loop {
        tokio::select! {
            _ = conn_cancel.cancelled() => break,
            _ = service_cancel.cancelled() => break,
            res = read_aligned_frame(&mut reader, cfg.read_idle_timeout) => {
                match res {
                    Ok(payload) => match service_ipc::decode_request_payload(&payload) {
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
                        Err(frame_err) => {
                            let (req_id, svc_err) = refine_payload_error(&payload, &frame_err);
                            let env = ResponseEnvelope {
                                request_id: req_id,
                                operation_id: None,
                                op_seq: None,
                                result: None,
                                error: Some(svc_err),
                            };
                            if !queue_out(&out_tx, ServerFrame::Response(env), cfg.write_timeout).await {
                                break;
                            }
                        }
                    },
                    Err(e) => {
                        if is_peer_disconnect(&e) {
                            break;
                        }
                        let svc_err = frame_to_service_error(&e);
                        let env = ResponseEnvelope {
                            request_id: None,
                            operation_id: None,
                            op_seq: None,
                            result: None,
                            error: Some(svc_err),
                        };
                        let _ = queue_out(&out_tx, ServerFrame::Response(env), cfg.write_timeout).await;
                        break;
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

async fn read_aligned_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    idle_timeout: Duration,
) -> Result<Vec<u8>, FrameError> {
    use service_ipc::{LENGTH_PREFIX_BYTES, MAX_CONFIG_FRAME_BYTES, decode_length_prefix};
    use tokio::io::AsyncReadExt;
    let op = async {
        let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
        reader.read_exact(&mut prefix).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                FrameError::Disconnected
            } else {
                FrameError::Io {
                    operation: "read_prefix",
                    kind: e.kind(),
                }
            }
        })?;
        let len = decode_length_prefix(&prefix, MAX_CONFIG_FRAME_BYTES)?;
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                FrameError::TruncatedFrame
            } else {
                FrameError::Io {
                    operation: "read_payload",
                    kind: e.kind(),
                }
            }
        })?;
        Ok(payload)
    };
    tokio::time::timeout(idle_timeout, op)
        .await
        .unwrap_or(Err(FrameError::Timeout("read_frame")))
}

fn refine_payload_error(payload: &[u8], frame_err: &FrameError) -> (Option<Uuid>, ServiceError) {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload)
        && let serde_json::Value::Object(mut obj) = value
    {
        let request_id = obj
            .get("request_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok());
        obj.remove("request_id");
        if let Ok(cmd) = serde_json::from_value::<ServiceCommand>(serde_json::Value::Object(obj)) {
            if let Err(svc_err) = cmd.validate() {
                return (request_id, svc_err);
            }
            return (request_id, frame_to_service_error(frame_err));
        }
        return (request_id, frame_to_service_error(frame_err));
    }
    (None, frame_to_service_error(frame_err))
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
