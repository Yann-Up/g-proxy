use super::*;

pub(super) struct LocalSd(pub(super) PSECURITY_DESCRIPTOR);

pub(super) fn last_error() -> u32 {
    // SAFETY: GetLastError has no preconditions and only reads thread-local last-error state.
    unsafe { GetLastError() }
}

pub(super) fn build_security_descriptor(sddl: &str) -> Result<LocalSd, IpcError> {
    let sddl_w =
        crate::windows::wide_null(sddl).map_err(|_| IpcError::Security("SDDL contains NUL"))?;
    // SAFETY: sddl_w is NUL-terminated and alive for ConvertStringSecurityDescriptorToSecurityDescriptorW; &mut sd is a valid
    // stack out-pointer receiving a fresh LocalAlloc-family security descriptor (PSECURITY_DESCRIPTOR, not a kernel HANDLE);
    // on success ownership transfers into LocalSd whose Drop calls LocalFree once; null out-size argument is documented optional.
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
            return Err(IpcError::Os {
                operation: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                code: last_error(),
            });
        }
        Ok(LocalSd(sd))
    }
}

pub(super) fn create_manual_reset_event() -> Result<HandleGuard, IpcError> {
    // SAFETY: CreateEventW with null security attributes and null name creates a fresh unnamed manual-reset kernel event; returned
    // non-null handle is wrapped in HandleGuard inside this block (closed once with CloseHandle), and null/INVALID failure is rejected.
    unsafe {
        let handle = CreateEventW(ptr::null(), 1, 0, ptr::null());
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(IpcError::Os {
                operation: "CreateEventW",
                code: last_error(),
            });
        }
        Ok(HandleGuard::from_raw_handle(handle))
    }
}

pub(super) fn deadline_ms(deadline: Instant) -> u32 {
    let now = Instant::now();
    if now >= deadline {
        return 0;
    }
    let ms = deadline
        .saturating_duration_since(now)
        .as_millis()
        .min((u32::MAX - 1) as u128) as u32;
    ms.max(1)
}

pub(super) fn reap_cancelled_overlapped(handle: HANDLE, ovl: &mut OVERLAPPED) {
    // SAFETY: handle is a valid overlapped pipe handle kept open by caller; ovl points to the caller live OVERLAPPED for this I/O;
    // CancelIoEx cancels and GetOverlappedResult(handle, ovl, &mut transferred, 1) drains with a valid stack u32 and waits for completion.
    unsafe {
        let _ = CancelIoEx(handle, ovl);
        let mut transferred = 0u32;
        let _ = GetOverlappedResult(handle, ovl, &mut transferred, 1);
    }
}

pub(super) fn wait_for_overlapped(
    handle: HANDLE,
    ovl: &mut OVERLAPPED,
    event: HANDLE,
    deadline: Instant,
    stop_event: Option<HANDLE>,
    op: &'static str,
) -> Result<u32, IpcError> {
    let handles = [event, stop_event.unwrap_or(event)];
    let count = if stop_event.is_some() { 2 } else { 1 };
    let timeout_ms = deadline_ms(deadline);
    // SAFETY: handles is a stack array of `count` (1 or 2) valid event kernel handles alive for WaitForMultipleObjects; ovl and
    // &mut transferred are valid live pointers for GetOverlappedResult on `handle` (an open overlapped pipe handle owned by caller).
    unsafe {
        let rc = WaitForMultipleObjects(count, handles.as_ptr(), 0, timeout_ms);
        match rc {
            WAIT_OBJECT_0 => {
                let mut transferred = 0u32;
                if GetOverlappedResult(handle, ovl, &mut transferred, 0) == 0 {
                    let code = last_error();
                    if code == ERROR_BROKEN_PIPE
                        || code == ERROR_NO_DATA
                        || code == ERROR_PIPE_NOT_CONNECTED
                    {
                        return Err(IpcError::ClientDisconnected);
                    }
                    if code == ERROR_OPERATION_ABORTED {
                        return Err(IpcError::Stopped);
                    }
                    return Err(IpcError::Os {
                        operation: op,
                        code,
                    });
                }
                Ok(transferred)
            }
            rc if rc == WAIT_OBJECT_0 + 1 => {
                reap_cancelled_overlapped(handle, ovl);
                Err(IpcError::Stopped)
            }
            WAIT_TIMEOUT => {
                reap_cancelled_overlapped(handle, ovl);
                Err(IpcError::Timeout(op))
            }
            _ => {
                let code = if rc == WAIT_FAILED { last_error() } else { 0 };
                reap_cancelled_overlapped(handle, ovl);
                Err(IpcError::Os {
                    operation: "WaitForMultipleObjects",
                    code,
                })
            }
        }
    }
}

pub(super) fn overlapped_read_exact(
    handle: HANDLE,
    mut buf: &mut [u8],
    deadline: Instant,
    stop_event: Option<HANDLE>,
) -> Result<(), IpcError> {
    while !buf.is_empty() {
        let event = create_manual_reset_event()?;
        let mut ovl = OVERLAPPED {
            hEvent: event.as_raw(),
            ..Default::default()
        };
        // SAFETY: handle is a valid open overlapped pipe handle borrowed from caller; buf.as_mut_ptr() has capacity >= requested read
        // length and `buf` outlives I/O completion via reap/wait; &mut ovl is a live stack OVERLAPPED with hEvent from live event guard
        // and lpNumberOfBytesRead is null as required for overlapped ReadFile.
        let ok = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(u32::MAX),
                ptr::null_mut(),
                &mut ovl,
            )
        };
        let read = if ok != 0 {
            let mut transferred = 0u32;
            // SAFETY: handle is a valid open overlapped pipe handle, &ovl is the live OVERLAPPED of the preceding overlapped I/O on this frame,
            // and &mut transferred points to a valid stack u32; all outlive GetOverlappedResult.
            let got = unsafe { GetOverlappedResult(handle, &ovl, &mut transferred, 0) };
            if got == 0 {
                let code = last_error();
                if code == ERROR_BROKEN_PIPE
                    || code == ERROR_NO_DATA
                    || code == ERROR_PIPE_NOT_CONNECTED
                {
                    return Err(IpcError::ClientDisconnected);
                }
                return Err(IpcError::Os {
                    operation: "ReadFile",
                    code,
                });
            }
            transferred as usize
        } else {
            let code = last_error();
            if code == ERROR_IO_PENDING {
                wait_for_overlapped(
                    handle,
                    &mut ovl,
                    event.as_raw(),
                    deadline,
                    stop_event,
                    "ReadFile",
                )? as usize
            } else if code == ERROR_BROKEN_PIPE
                || code == ERROR_NO_DATA
                || code == ERROR_PIPE_NOT_CONNECTED
            {
                return Err(IpcError::ClientDisconnected);
            } else if code == ERROR_OPERATION_ABORTED {
                return Err(IpcError::Stopped);
            } else {
                return Err(IpcError::Os {
                    operation: "ReadFile",
                    code,
                });
            }
        };
        if read == 0 || read > buf.len() {
            return Err(IpcError::ClientDisconnected);
        }
        buf = &mut buf[read..];
    }
    Ok(())
}

pub(super) fn overlapped_write_all(
    handle: HANDLE,
    mut buf: &[u8],
    timeout: Duration,
) -> Result<(), IpcError> {
    let deadline = Instant::now() + timeout;
    while !buf.is_empty() {
        let event = create_manual_reset_event()?;
        let mut ovl = OVERLAPPED {
            hEvent: event.as_raw(),
            ..Default::default()
        };
        // SAFETY: handle is a valid open overlapped pipe handle borrowed from caller; buf.as_ptr() is readable for requested length and
        // `buf` outlives completion via reap/wait; &mut ovl is a live stack OVERLAPPED with valid hEvent and null byte-written pointer.
        let ok = unsafe {
            WriteFile(
                handle,
                buf.as_ptr(),
                u32::try_from(buf.len()).unwrap_or(u32::MAX),
                ptr::null_mut(),
                &mut ovl,
            )
        };
        let written = if ok != 0 {
            let mut transferred = 0u32;
            // SAFETY: handle is a valid overlapped file/pipe handle; ovl and transferred point to live stack variables.
            let got = unsafe { GetOverlappedResult(handle, &ovl, &mut transferred, 0) };
            if got == 0 {
                let code = last_error();
                if code == ERROR_BROKEN_PIPE
                    || code == ERROR_NO_DATA
                    || code == ERROR_PIPE_NOT_CONNECTED
                {
                    return Err(IpcError::ClientDisconnected);
                }
                return Err(IpcError::Os {
                    operation: "WriteFile",
                    code,
                });
            }
            transferred as usize
        } else {
            let code = last_error();
            if code == ERROR_IO_PENDING {
                wait_for_overlapped(
                    handle,
                    &mut ovl,
                    event.as_raw(),
                    deadline,
                    None,
                    "WriteFile",
                )? as usize
            } else if code == ERROR_BROKEN_PIPE
                || code == ERROR_NO_DATA
                || code == ERROR_PIPE_NOT_CONNECTED
            {
                return Err(IpcError::ClientDisconnected);
            } else {
                return Err(IpcError::Os {
                    operation: "WriteFile",
                    code,
                });
            }
        };
        if written == 0 {
            return Err(IpcError::ClientDisconnected);
        }
        buf = &buf[written..];
    }
    Ok(())
}

pub(super) fn connect_pipe_overlapped(
    handle: HANDLE,
    deadline: Instant,
    stop_event: Option<HANDLE>,
) -> Result<(), IpcError> {
    let event = create_manual_reset_event()?;
    let mut ovl = OVERLAPPED {
        hEvent: event.as_raw(),
        ..Default::default()
    };
    // SAFETY: handle is a valid named-pipe server handle borrowed from caller; &mut ovl is a live stack OVERLAPPED with hEvent from
    // live `event` HandleGuard (both outlive wait_for_overlapped inside this block); ConnectNamedPipe borrows both and GetLastError
    // reads thread-local last-error on failure.
    unsafe {
        let ok = ConnectNamedPipe(handle, &mut ovl);
        if ok != 0 {
            return Ok(());
        }
        let code = GetLastError();
        if code == ERROR_PIPE_CONNECTED {
            return Ok(());
        }
        if code == ERROR_NO_DATA {
            return Ok(());
        }
        if code != ERROR_IO_PENDING {
            return Err(IpcError::Os {
                operation: "ConnectNamedPipe",
                code,
            });
        }
        wait_for_overlapped(
            handle,
            &mut ovl,
            event.as_raw(),
            deadline,
            stop_event,
            "ConnectNamedPipe",
        )?;
        Ok(())
    }
}

pub(super) fn token_user_sid_bytes(token: HANDLE) -> Result<Vec<u8>, IpcError> {
    const MAX_TOKEN_INFO_BYTES: usize = 1024 * 1024;
    // SAFETY: token handle is valid and buffer pointer/capacity describe a live allocated buffer.
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        let min_needed = size_of::<TOKEN_USER>();
        if (needed as usize) < min_needed || (needed as usize) > MAX_TOKEN_INFO_BYTES {
            return Err(IpcError::Security("token user info size out of bounds"));
        }
        let word_size = size_of::<usize>();
        let capacity_bytes = (needed as usize).div_ceil(word_size) * word_size;
        let mut buffer = vec![0usize; capacity_bytes / word_size];
        let mut returned = 0u32;
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            capacity_bytes as u32,
            &mut returned,
        ) == 0
        {
            return Err(IpcError::Os {
                operation: "GetTokenInformation",
                code: last_error(),
            });
        }
        if (returned as usize) < min_needed || (returned as usize) > capacity_bytes {
            return Err(IpcError::Security(
                "token user info returned length invalid",
            ));
        }
        let sid: PSID = ptr::read(
            (buffer.as_ptr() as *const u8)
                .add(std::mem::offset_of!(TOKEN_USER, User.Sid))
                .cast::<PSID>(),
        );
        if sid.is_null() || IsValidSid(sid) == 0 {
            return Err(IpcError::Security("token SID is invalid"));
        }
        let len = crate::privilege::acl::validated_sid_length(sid)
            .map_err(|_| IpcError::Security("token SID length invalid"))?;
        let buf_start = buffer.as_ptr() as usize;
        let buf_end = buf_start + (returned as usize).min(capacity_bytes);
        let sid_start = sid as usize;
        if sid_start < buf_start || sid_start > buf_end || len > buf_end - sid_start {
            return Err(IpcError::Security("token SID extends outside token buffer"));
        }
        Ok(std::slice::from_raw_parts(sid.cast::<u8>(), len).to_vec())
    }
}

pub(super) fn handle_token_user_sid_bytes(handle: HANDLE) -> Result<Vec<u8>, IpcError> {
    // SAFETY: `handle` is a valid process handle borrowed from caller and kept open for OpenProcessToken; &mut token is a valid stack
    // out-pointer receiving a fresh owned token handle wrapped immediately in HandleGuard (closed once with CloseHandle).
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(handle, TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return Err(IpcError::Os {
                operation: "OpenProcessToken",
                code: last_error(),
            });
        }
        let token_guard = HandleGuard::from_raw_handle(token);
        token_user_sid_bytes(token_guard.as_raw())
    }
}

pub trait ClientVerifier: Send + Sync {
    /// # Safety
    /// `pipe` must be a valid handle to a connected named-pipe instance.
    unsafe fn verify_client(&self, pipe: HANDLE) -> Result<(), IpcError>;
}

pub struct SameUserClientVerifier {
    pub(super) expected_sid_bytes: Vec<u8>,
}

impl SameUserClientVerifier {
    pub fn new() -> Result<Self, IpcError> {
        // SAFETY: GetCurrentProcess returns a process pseudo-handle constant with no ownership or memory preconditions.
        let expected_sid_bytes = handle_token_user_sid_bytes(unsafe { GetCurrentProcess() })?;
        Ok(Self { expected_sid_bytes })
    }
}

impl ClientVerifier for SameUserClientVerifier {
    unsafe fn verify_client(&self, pipe: HANDLE) -> Result<(), IpcError> {
        // SAFETY: `pipe` is a valid connected pipe handle per this function's # Safety contract, borrowed from
        // caller and kept open for GetNamedPipeClientProcessId, which writes only to live stack `client_pid`
        // (&mut u32). OpenProcess uses that plain u32 PID and PROCESS_QUERY_LIMITED_INFORMATION and returns a
        // fresh owned kernel process handle (not a pseudo-handle); `process_guard` (HandleGuard) takes exclusive
        // ownership of `process`, keeps it open for the borrowed helper call handle_token_user_sid_bytes, and
        // closes it once via CloseHandle on scope exit. The helper only borrows the process handle and manages
        // its own token handle ownership and lifetime internally.
        unsafe {
            let mut client_pid = 0u32;
            if GetNamedPipeClientProcessId(pipe, &mut client_pid) == 0 || client_pid == 0 {
                return Err(IpcError::AccessDenied);
            }
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid);
            if process.is_null() || process == INVALID_HANDLE_VALUE {
                return Err(IpcError::AccessDenied);
            }
            let process_guard = HandleGuard::from_raw_handle(process);
            let client_sid = match handle_token_user_sid_bytes(process_guard.as_raw()) {
                Ok(sid) => sid,
                Err(_) => return Err(IpcError::AccessDenied),
            };
            if client_sid != self.expected_sid_bytes {
                return Err(IpcError::AccessDenied);
            }
            Ok(())
        }
    }
}

pub(super) struct PipeHandle(pub(super) HandleGuard);

pub(super) fn wait_for_pipe_close(handle: HANDLE, timeout: Duration) -> Result<(), IpcError> {
    let deadline = Instant::now() + timeout;
    let event = create_manual_reset_event()?;
    let mut ovl = OVERLAPPED {
        hEvent: event.as_raw(),
        ..Default::default()
    };
    let mut byte = [0u8; 1];
    // SAFETY: handle is a valid open overlapped pipe handle borrowed from caller; `byte` is a live 1-byte stack buffer matching read
    // size, &mut ovl is a live stack OVERLAPPED with hEvent from live `event` guard and null byte-read pointer per overlapped contract.
    unsafe {
        let ok = ReadFile(handle, byte.as_mut_ptr(), 1, ptr::null_mut(), &mut ovl);
        if ok != 0 {
            return Err(IpcError::MalformedFrame(
                "unexpected response byte from server",
            ));
        }
        let code = GetLastError();
        if code == ERROR_BROKEN_PIPE || code == ERROR_PIPE_NOT_CONNECTED || code == ERROR_NO_DATA {
            return Ok(());
        }
        if code != ERROR_IO_PENDING {
            return Err(IpcError::Os {
                operation: "ReadFile(pipe close)",
                code,
            });
        }
        match wait_for_overlapped(
            handle,
            &mut ovl,
            event.as_raw(),
            deadline,
            None,
            "client ack",
        ) {
            Ok(_) => Err(IpcError::MalformedFrame("unexpected response from server")),
            Err(IpcError::ClientDisconnected) => Ok(()),
            Err(other) => Err(other),
        }
    }
}
