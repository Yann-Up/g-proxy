use super::*;
use crate::pipe::auth::verify_pipe_client_sid;

pub(super) async fn sleep_or_shutdown(shutdown: &CancellationToken, dur: Duration) -> bool {
    tokio::select! {
        _ = shutdown.cancelled() => true,
        _ = tokio::time::sleep(dur) => false,
    }
}

pub(super) fn next_backoff(current: Duration) -> Duration {
    (current.saturating_mul(2)).min(ACCEPT_BACKOFF_MAX)
}

pub(super) fn into_tokio_pipe(p: ServicePipeServer) -> Result<NamedPipeServer, HostError> {
    // Transfer the exact overlapped pipe instance handle out of ServicePipeServer without closing or
    // duplicating it; p's other fields (name/SDDL strings) drop normally afterwards.
    let raw = p.into_raw_handle();
    // SAFETY: raw is the live overlapped pipe server handle moved out of ServicePipeServer::into_raw_handle
    // with exclusive ownership; NamedPipeServer::from_raw_handle takes ownership on Ok and its internal
    // RAII wrapper closes raw on Err before returning, so raw is never closed manually here.
    unsafe { NamedPipeServer::from_raw_handle(raw) }
        .map_err(|e| HostError::PipeIo(format!("wrap pipe handle in tokio: {e}")))
}

pub(super) async fn reject_overloaded_client(mut pipe: NamedPipeServer, write_timeout: Duration) {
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

pub(super) async fn run_client_connection(
    host: ServiceHost,
    pipe: NamedPipeServer,
    cfg: PipeServerConfig,
) {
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

pub(super) async fn run_client_connection_with_verifier<F>(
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

pub(super) async fn queue_out(
    tx: &mpsc::Sender<ServerFrame>,
    frame: ServerFrame,
    timeout_dur: Duration,
) -> bool {
    tokio::time::timeout(timeout_dur, tx.send(frame))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

pub(super) fn is_peer_disconnect(err: &FrameError) -> bool {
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

pub(super) struct PrefixCapture<'a, R> {
    pub(super) inner: &'a mut R,
    pub(super) bytes: Vec<u8>,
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

pub(super) struct PrefixedReader<'a, R> {
    pub(super) prefix: &'a [u8],
    pub(super) pos: usize,
    pub(super) inner: &'a mut R,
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
pub(super) async fn read_client_frame<R: AsyncRead + Unpin, F: Fn() -> bool>(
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
pub(super) async fn read_pipe_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    idle_timeout: Duration,
) -> (Result<ServiceRequest, FrameError>, Vec<u8>) {
    let mut already_verified = true;
    read_client_frame(reader, idle_timeout, &mut already_verified, &|| true)
        .await
        .unwrap_or_else(|| (Err(FrameError::Disconnected), Vec::new()))
}

pub(super) fn request_id_from_json_head(head: &[u8]) -> Option<Uuid> {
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

pub(super) fn should_close_after_frame_error(err: &FrameError) -> bool {
    match err {
        FrameError::RequestValidation(_) => false,
        // Full-body serde schema errors carry 1-based line numbers and are produced only after
        // read_request has read the full declared payload. `line: 0` is early probe duplicate-key
        // rejection, which aborts while the unread body is still in the pipe -> close to avoid desync.
        FrameError::InvalidSchema { line, .. } => *line == 0,
        _ => true,
    }
}

pub(super) fn frame_to_service_error(err: &FrameError) -> ServiceError {
    match err {
        FrameError::RequestValidation(e) => e.clone(),
        FrameError::FrameTooLarge { .. } => {
            ServiceError::new(ServiceErrorCode::FrameTooLarge, err.to_string())
        }
        FrameError::Timeout(_) => ServiceError::new(ServiceErrorCode::Timeout, err.to_string()),
        _ => ServiceError::new(ServiceErrorCode::InvalidRequest, err.to_string()),
    }
}
