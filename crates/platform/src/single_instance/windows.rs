use super::pipe_io::*;
use super::validate::*;
use super::*;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
use crate::windows::HandleGuard;

impl Drop for LocalSd {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 is non-null and is a security descriptor allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
            // (a LocalAlloc-family allocation); this LocalSd guard owns it exclusively and releases it once with LocalFree.
            unsafe {
                let _ = LocalFree(self.0.cast::<c_void>());
            }
        }
    }
}

pub(super) fn create_pipe_instance(
    name_wide: &[u16],
    max_instances: u32,
    sddl: &str,
    first_instance: bool,
) -> Result<PipeHandle, IpcError> {
    if !(2..=MAX_PIPE_INSTANCES).contains(&max_instances) {
        return Err(IpcError::InvalidPipeName(
            "max_instances must be between 2 and 4",
        ));
    }
    let sd = build_security_descriptor(sddl)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: name_wide is NUL-terminated and alive for CreateNamedPipeW; &sa is a live stack SECURITY_ATTRIBUTES pointing to the
    // security descriptor owned by live `sd` LocalSd guard (LocalFree on drop, not CloseHandle) with bInheritHandle=0; returned
    // non-null pipe handle is a kernel handle owned immediately by HandleGuard inside PipeHandle.
    unsafe {
        let handle = CreateNamedPipeW(
            name_wide.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            max_instances,
            4096,
            (MAX_FRAME_BYTES + 4) as u32,
            DEFAULT_IO_TIMEOUT.as_millis() as u32,
            &sa,
        );
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(IpcError::Os {
                operation: "CreateNamedPipeW",
                code: last_error(),
            });
        }
        let guard = HandleGuard::from_raw_handle(handle);
        Ok(PipeHandle(guard))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeSecurityReport {
    pub mode_flags: u32,
    pub ace_count: usize,
    pub only_allows_user: bool,
    pub rejects_remote_clients: bool,
}

#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub pipe_name: String,
    pub io_timeout: Duration,
    pub max_instances: u32,
}

impl ServerOptions {
    pub fn for_current_user() -> anyhow::Result<Self> {
        let pipe_name = current_user_pipe_name()?;
        Ok(Self {
            pipe_name,
            io_timeout: DEFAULT_IO_TIMEOUT,
            max_instances: MAX_PIPE_INSTANCES,
        })
    }

    pub fn named(pipe_name: &str) -> Result<Self, IpcError> {
        validate_pipe_name(pipe_name)?;
        Ok(Self {
            pipe_name: pipe_name.to_string(),
            io_timeout: DEFAULT_IO_TIMEOUT,
            max_instances: MAX_PIPE_INSTANCES,
        })
    }

    pub fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }
}

pub struct InstanceServer {
    pub(super) pipe_name: String,
    pub(super) name_wide: Vec<u16>,
    pub(super) max_instances: u32,
    pub(super) sddl: String,
    pub(super) pipe: PipeHandle,
    pub(super) verifier: Arc<dyn ClientVerifier>,
}

impl InstanceServer {
    pub fn bind(options: ServerOptions) -> Result<Self, IpcError> {
        let verifier = Arc::new(SameUserClientVerifier::new()?);
        Self::bind_with_verifier(options, verifier)
    }

    pub fn bind_with_verifier(
        options: ServerOptions,
        verifier: Arc<dyn ClientVerifier>,
    ) -> Result<Self, IpcError> {
        validate_pipe_name(&options.pipe_name)?;
        let sid = crate::current_user_sid()
            .map_err(|_| IpcError::Security("failed to read current user SID"))?;
        let sddl = pipe_security_sddl(&sid)?;
        let name_wide = crate::windows::wide_null(&options.pipe_name)
            .map_err(|_| IpcError::InvalidPipeName("pipe name contains NUL"))?;
        let pipe = create_pipe_instance(&name_wide, options.max_instances, &sddl, true)?;
        Ok(Self {
            pipe_name: options.pipe_name,
            name_wide,
            max_instances: options.max_instances,
            sddl,
            pipe,
            verifier,
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    pub(super) fn current_pipe(&self) -> HANDLE {
        self.pipe.0.as_raw()
    }

    pub(super) fn replace_pipe(&mut self) -> Result<(), IpcError> {
        let fresh = create_pipe_instance(&self.name_wide, self.max_instances, &self.sddl, false)?;
        self.pipe = fresh;
        Ok(())
    }

    pub fn accept_command(&mut self, timeout: Duration) -> Result<InstanceCommand, IpcError> {
        self.accept_command_inner(timeout, None)
    }

    pub(super) fn accept_command_inner(
        &mut self,
        timeout: Duration,
        stop_event: Option<HANDLE>,
    ) -> Result<InstanceCommand, IpcError> {
        let deadline = Instant::now() + timeout;
        let handle = self.current_pipe();
        if let Err(err) = connect_pipe_overlapped(handle, deadline, stop_event) {
            let _ = self.replace_pipe();
            return Err(err);
        }

        let result = self.handle_connected(handle, deadline, stop_event);
        let next_pipe =
            create_pipe_instance(&self.name_wide, self.max_instances, &self.sddl, false);
        if let Ok(next) = next_pipe {
            self.pipe = next;
        }
        result
    }

    pub(super) fn handle_connected(
        &self,
        handle: HANDLE,
        deadline: Instant,
        stop_event: Option<HANDLE>,
    ) -> Result<InstanceCommand, IpcError> {
        // SAFETY: handle is a valid connected pipe instance handle kept open by `self` for the call; ClientVerifier::verify_client
        // safety contract requires exactly a valid connected pipe handle and implementations borrow it without closing.
        unsafe { self.verifier.verify_client(handle)? };
        let mut prefix = [0u8; 4];
        overlapped_read_exact(handle, &mut prefix, deadline, stop_event)?;
        let len = decode_length_prefix(&prefix)?;
        let mut payload = vec![0u8; len];
        overlapped_read_exact(handle, &mut payload, deadline, stop_event)?;
        decode_frame_payload(&payload)
    }

    pub fn check_security(&self) -> Result<PipeSecurityReport, IpcError> {
        let handle = self.current_pipe();
        let mut mode_flags = 0u32;
        // SAFETY: handle is a valid open pipe handle owned by `self.pipe` HandleGuard and alive for the block; &mut mode_flags is a stack
        // u32 for GetNamedPipeInfo; GetSecurityInfo writes &mut dacl/&mut sd_out stack slots returning a fresh LocalAlloc descriptor
        // wrapped in `LocalSd` (LocalFree on drop, keeping dacl valid); GetAce/IsValidAcl/validated_sid_length read only bounds-checked ACE
        // slices inside live SD, GetCurrentProcess returns a borrowed pseudo-handle used only for token query (never closed).
        unsafe {
            if GetNamedPipeInfo(
                handle,
                &mut mode_flags,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
            {
                return Err(IpcError::Os {
                    operation: "GetNamedPipeInfo",
                    code: last_error(),
                });
            }

            let mut dacl: *mut ACL = ptr::null_mut();
            let mut sd_out: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let rc = GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd_out,
            );
            if rc != 0 || sd_out.is_null() {
                return Err(IpcError::Os {
                    operation: "GetSecurityInfo",
                    code: rc,
                });
            }
            let _sd_guard = LocalSd(sd_out);
            if dacl.is_null() || IsValidAcl(dacl) == 0 {
                return Err(IpcError::Security("pipe has a null or invalid DACL"));
            }
            let ace_count = (*dacl).AceCount as usize;
            let expected = handle_token_user_sid_bytes(GetCurrentProcess())?;
            let mut only_allows_user = ace_count == 1;
            for i in 0..ace_count {
                let mut ace_ptr: *mut c_void = ptr::null_mut();
                if GetAce(dacl, i as u32, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                    return Err(IpcError::Security("pipe DACL ACE unreadable"));
                }
                let header = ptr::read_unaligned(ace_ptr.cast::<ACE_HEADER>());
                let ace_size = usize::from(header.AceSize);
                let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                if header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace_size < sid_offset {
                    only_allows_user = false;
                    continue;
                }
                let sid_ptr = ace_ptr.cast::<u8>().add(sid_offset) as PSID;
                let Ok(len) = crate::privilege::acl::validated_sid_length(sid_ptr) else {
                    return Err(IpcError::Security("pipe DACL ACE has invalid SID"));
                };
                if sid_offset + len > ace_size {
                    return Err(IpcError::Security("pipe DACL ACE SID exceeds AceSize"));
                }
                let sid_bytes = std::slice::from_raw_parts(sid_ptr.cast::<u8>(), len);
                if sid_bytes != expected.as_slice() {
                    only_allows_user = false;
                }
            }

            Ok(PipeSecurityReport {
                mode_flags,
                ace_count,
                only_allows_user,
                rejects_remote_clients: mode_flags & PIPE_REJECT_REMOTE_CLIENTS != 0,
            })
        }
    }
}

pub(super) fn open_client_pipe(
    name: &str,
    access: u32,
    connect_timeout: Duration,
) -> Result<HandleGuard, IpcError> {
    validate_pipe_name(name)?;
    let name_w = crate::windows::wide_null(name)
        .map_err(|_| IpcError::InvalidPipeName("pipe name contains NUL"))?;
    let deadline = Instant::now() + connect_timeout;
    loop {
        // SAFETY: name_w is NUL-terminated and alive for CreateFileW on every retry; null security attributes/template handle are valid;
        // a non-null/non-INVALID `raw` handle is a fresh pipe client handle exclusively transferred into HandleGuard (CloseHandle on drop),
        // while failure codes use thread-local GetLastError before retry/timeout.
        unsafe {
            let raw = CreateFileW(
                name_w.as_ptr(),
                access,
                0,
                ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            );
            if !raw.is_null() && raw != INVALID_HANDLE_VALUE {
                return Ok(HandleGuard::from_raw_handle(raw));
            }
            let code = GetLastError();
            match code {
                ERROR_ACCESS_DENIED => return Err(IpcError::AccessDenied),
                ERROR_PIPE_BUSY => {
                    let remaining = deadline_ms(deadline);
                    if remaining == 0 {
                        return Err(IpcError::ServerUnavailable);
                    }
                    let wait_ms = remaining.clamp(1, 200);
                    let _ = WaitNamedPipeW(name_w.as_ptr(), wait_ms);
                }
                ERROR_FILE_NOT_FOUND => {
                    let remaining = deadline_ms(deadline);
                    if remaining == 0 {
                        return Err(IpcError::ServerUnavailable);
                    }
                    let sleep_ms = remaining.clamp(1, 20) as u64;
                    thread::sleep(Duration::from_millis(sleep_ms));
                }
                other => {
                    return Err(IpcError::Os {
                        operation: "CreateFileW",
                        code: other,
                    });
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub pipe_name: String,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
}

impl ClientOptions {
    pub fn for_current_user() -> anyhow::Result<Self> {
        Ok(Self {
            pipe_name: current_user_pipe_name()?,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
        })
    }

    pub fn named(pipe_name: &str) -> Result<Self, IpcError> {
        validate_pipe_name(pipe_name)?;
        Ok(Self {
            pipe_name: pipe_name.to_string(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
        })
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, io_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.io_timeout = io_timeout;
        self
    }
}

/// Sends one validated frame to the primary instance and waits until the primary closes
/// the connection (which happens after the frame has been read and validated).
pub fn send_command(command: &InstanceCommand, options: &ClientOptions) -> Result<(), IpcError> {
    let frame = encode_frame(command)?;
    let pipe = open_client_pipe(
        &options.pipe_name,
        GENERIC_WRITE | GENERIC_READ,
        options.connect_timeout,
    )?;
    overlapped_write_all(pipe.as_raw(), &frame, options.io_timeout)?;
    wait_for_pipe_close(pipe.as_raw(), options.io_timeout)
}

pub fn forward_deep_link_to_primary(
    raw_deep_link: &str,
    options: &ClientOptions,
) -> Result<(), IpcError> {
    let command = InstanceCommand::from_clash_deep_link(raw_deep_link)?;
    send_command(&command, options)
}

pub struct CommandServerHandle {
    pub(super) stop_event: HandleGuard,
    pub(super) join: Option<JoinHandle<()>>,
}

impl CommandServerHandle {
    pub fn stop(mut self) {
        self.shutdown_and_join();
    }

    pub(super) fn shutdown_and_join(&mut self) {
        // SAFETY: event handle is a valid open manual-reset event owned by the caller.
        unsafe {
            let _ = SetEvent(self.stop_event.as_raw());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for CommandServerHandle {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

pub fn spawn_command_listener(
    options: ServerOptions,
    command_tx: mpsc::SyncSender<InstanceCommand>,
) -> Result<CommandServerHandle, IpcError> {
    let accept_timeout = options.io_timeout.max(Duration::from_millis(500));
    let mut server = InstanceServer::bind(options)?;
    let stop_event = create_manual_reset_event()?;
    let stop_raw = stop_event.as_raw() as usize;
    let join = thread::Builder::new()
        .name("gpui-proxy-ui-pipe".to_string())
        .spawn(move || {
            let stop_handle = stop_raw as HANDLE;
            loop {
                // SAFETY: handle is a valid kernel object handle; wait only borrows it without taking ownership.
                let signaled = unsafe { WaitForSingleObject(stop_handle, 0) };
                if signaled == WAIT_OBJECT_0 {
                    break;
                }
                let result = server.accept_command_inner(accept_timeout, Some(stop_handle));
                match result {
                    Ok(command) => match command_tx.try_send(command) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(_)) => {}
                        Err(mpsc::TrySendError::Disconnected(_)) => break,
                    },
                    Err(IpcError::Stopped) => break,
                    Err(IpcError::Timeout(_)) => continue,
                    Err(_) => continue,
                }
            }
        })
        .map_err(|_| IpcError::Os {
            operation: "thread spawn",
            code: 0,
        })?;

    Ok(CommandServerHandle {
        stop_event,
        join: Some(join),
    })
}
