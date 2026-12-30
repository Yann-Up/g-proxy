use super::*;
use crate::transport::limits::delay_ipc_timeout;

pub(super) struct PendingEntry {
    pub(super) tx: oneshot::Sender<ResponseEnvelope>,
}

pub(super) struct StreamRoute {
    pub(super) core_generation: Uuid,
    pub(super) kind: EventStreamKind,
    pub(super) tx: async_channel::Sender<ServiceEvent>,
    pub(super) rx: async_channel::Receiver<ServiceEvent>,
    pub(super) dropped: Arc<AtomicU64>,
    pub(super) invalid_frames: Arc<AtomicU64>,
}

pub(super) struct RouteTable {
    pub(super) streams: HashMap<Uuid, StreamRoute>,
    pub(super) unmatched: VecDeque<EventEnvelope>,
}

pub(super) struct Connection {
    pub(super) writer: AsyncMutex<PipeWriter>,
    pub(super) cancel: CancellationToken,
    pub(super) closed: AtomicBool,
    pub(super) pending: Mutex<HashMap<Uuid, PendingEntry>>,
    pub(super) routes: Mutex<RouteTable>,
    pub(super) max_pending: usize,
}

impl Connection {
    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub(super) fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.cancel.cancel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let routes: Vec<StreamRoute> = {
            let mut table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            table.streams.drain().map(|(_, r)| r).collect()
        };
        for route in routes {
            let _ = route.tx.try_send(ServiceEvent::StreamEnded {
                reason: StreamEndReason::Disconnected,
            });
            route.tx.close();
        }
    }

    pub(super) fn dispatch_response(&self, env: ResponseEnvelope) {
        let Some(request_id) = env.request_id else {
            self.close();
            return;
        };
        let entry = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&request_id);
        if let Some(entry) = entry {
            let _ = entry.tx.send(env);
        }
    }

    pub(super) fn dispatch_event(&self, env: EventEnvelope) {
        let mut table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(route) = table.streams.get(&env.stream_id) {
            push_route_event(route, env);
            return;
        }
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        if table.unmatched.len() >= MAX_UNMATCHED_EVENTS {
            table.unmatched.pop_front();
        }
        table.unmatched.push_back(env);
    }

    pub(super) fn add_route(&self, stream_id: Uuid, route: StreamRoute) {
        let mut table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        let mut buffered = Vec::new();
        table.unmatched.retain(|ev| {
            if ev.stream_id == stream_id {
                buffered.push(ev.clone());
                false
            } else {
                true
            }
        });
        for ev in buffered {
            push_route_event(&route, ev);
        }
        if self.closed.load(Ordering::SeqCst) {
            route.tx.close();
        } else {
            table.streams.insert(stream_id, route);
        }
    }

    pub(super) fn remove_route(&self, stream_id: Uuid) {
        let mut table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(route) = table.streams.remove(&stream_id) {
            route.tx.close();
        }
        table.unmatched.retain(|ev| ev.stream_id != stream_id);
    }
}

pub(super) fn push_route_event(route: &StreamRoute, env: EventEnvelope) {
    if env.core_generation != route.core_generation
        || env.event.stream_kind().is_some_and(|k| k != route.kind)
    {
        bump(&route.invalid_frames, 1);
        return;
    }
    let mut item = env.event;
    for _ in 0..4 {
        match route.tx.try_send(item) {
            Ok(()) => return,
            Err(async_channel::TrySendError::Full(returned)) => {
                item = returned;
                match route.rx.try_recv() {
                    Ok(_) => bump(&route.dropped, 1),
                    Err(async_channel::TryRecvError::Empty) => continue,
                    Err(async_channel::TryRecvError::Closed) => return,
                }
            }
            Err(async_channel::TrySendError::Closed(_)) => return,
        }
    }
    if route.rx.try_recv().is_ok() {
        bump(&route.dropped, 1);
    }
    let _ = route.tx.try_send(item);
}

pub(super) async fn reader_loop(
    mut reader: PipeReader,
    conn: Arc<Connection>,
    read_idle_timeout: Duration,
) {
    loop {
        if conn.is_closed() {
            break;
        }
        tokio::select! {
            biased;
            _ = conn.cancel.cancelled() => break,
            res = service_ipc::read_server_frame(&mut reader, read_idle_timeout) => {
                match res {
                    Ok(ServerFrame::Response(env)) => conn.dispatch_response(env),
                    Ok(ServerFrame::Event(ev)) => conn.dispatch_event(ev),
                    Err(_) => {
                        conn.close();
                        break;
                    }
                }
            }
        }
    }
    conn.close();
}

impl ServiceTransport {
    pub(super) async fn open_pipe_stream(&self) -> Result<(PipeReader, PipeWriter), ApiError> {
        let deadline = tokio::time::Instant::now() + self.inner.options.connect_timeout;
        let name = &self.inner.options.pipe_name;
        loop {
            match self.inner.connector.connect(name.as_str()).await {
                Ok(stream) => {
                    let (r, w) = tokio::io::split(stream);
                    let r: PipeReader = Box::new(r);
                    let w: PipeWriter = Box::new(w);
                    return Ok((r, w));
                }
                Err(e) if is_retryable_pipe_open(&e) && tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => {
                    let kind = e.kind();
                    return Err(ApiError::new(ApiErrorKind::Transport {
                        detail: format!(
                            "failed to open service pipe {} ({kind:?}, os={:?})",
                            self.inner.options.pipe_name,
                            e.raw_os_error()
                        ),
                    }));
                }
            }
        }
    }

    pub(super) async fn get_connection(
        &self,
        broken: Option<&Arc<Connection>>,
    ) -> Result<Arc<Connection>, ApiError> {
        {
            let slot = self.inner.conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = slot.as_ref()
                && !c.is_closed()
                && broken.map(|b| !Arc::ptr_eq(b, c)).unwrap_or(true)
            {
                return Ok(c.clone());
            }
        }
        let _guard = tokio::time::timeout(
            self.inner.options.connect_timeout,
            self.inner.connect_lock.lock(),
        )
        .await
        .map_err(|_| ApiError::new(ApiErrorKind::Timeout))?;
        {
            let slot = self.inner.conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = slot.as_ref()
                && !c.is_closed()
                && broken.map(|b| !Arc::ptr_eq(b, c)).unwrap_or(true)
            {
                return Ok(c.clone());
            }
        }
        let (reader, writer) =
            tokio::time::timeout(self.inner.options.connect_timeout, self.open_pipe_stream())
                .await
                .map_err(|_| ApiError::new(ApiErrorKind::Timeout))??;
        let conn = Arc::new(Connection {
            writer: AsyncMutex::new(writer),
            cancel: CancellationToken::new(),
            closed: AtomicBool::new(false),
            pending: Mutex::new(HashMap::new()),
            routes: Mutex::new(RouteTable {
                streams: HashMap::new(),
                unmatched: VecDeque::new(),
            }),
            max_pending: self.inner.options.max_pending_requests,
        });
        let reader_conn = conn.clone();
        tokio::spawn(reader_loop(
            reader,
            reader_conn,
            self.inner.options.read_idle_timeout,
        ));
        let old = {
            let mut slot = self.inner.conn.lock().unwrap_or_else(|e| e.into_inner());
            slot.replace(conn.clone())
        };
        if let Some(old) = old
            && !Arc::ptr_eq(&old, &conn)
            && !old.is_closed()
        {
            old.close();
        }
        Ok(conn)
    }

    pub(super) fn tag(&self, err: ApiError, generation: Option<Uuid>) -> ApiError {
        if err.core_generation.is_some() {
            return err;
        }
        match generation.or_else(|| self.core_generation()) {
            Some(g) => err.with_core_generation(g),
            None => err,
        }
    }

    pub(super) fn map_service_error(
        &self,
        err: ServiceError,
        generation: Option<Uuid>,
        request: Option<&ServiceCommand>,
    ) -> ApiError {
        let code = err.code;
        let current_cache = self.core_generation();
        let status_gen = err.status.as_ref().and_then(|s| s.core_generation);
        if code == ServiceErrorCode::CoreGenerationMismatch
            && let Some(new_gen) = status_gen
        {
            let mut cache = self
                .inner
                .core_generation
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if cache.is_some() {
                *cache = Some(new_gen);
            }
        }
        let tag_gen = generation.or(current_cache).or(status_gen);
        let api = if code == ServiceErrorCode::Timeout {
            ApiError::new(ApiErrorKind::Timeout)
        } else if code == ServiceErrorCode::FrameTooLarge {
            ApiError::new(ApiErrorKind::ResponseTooLarge {
                limit: frame_too_large_limit(&err, request),
            })
        } else {
            ApiError::new(ApiErrorKind::Service {
                code,
                message: redact_text(&err.message, &[], 512),
            })
        };
        match tag_gen {
            Some(g) => api.with_core_generation(g),
            None => api,
        }
    }

    pub(super) fn invalid_response(
        &self,
        detail: impl Into<String>,
        generation: Option<Uuid>,
    ) -> ApiError {
        self.tag(
            ApiError::new(ApiErrorKind::InvalidResponse {
                detail: detail.into(),
            }),
            generation,
        )
    }

    pub(super) async fn roundtrip_on_conn(
        &self,
        conn: &Arc<Connection>,
        command: &ServiceCommand,
        timeout_dur: Duration,
        explicit_op_seq: Option<u64>,
    ) -> Result<ResponseEnvelope, RtError> {
        if conn.is_closed() {
            return Err(RtError::Disconnected);
        }
        let mut req = ServiceRequest::new(command.clone());
        let mut writer_guard =
            tokio::time::timeout(self.inner.options.io_timeout, conn.writer.lock())
                .await
                .map_err(|_| RtError::Timeout)?;
        if let Some(seq_ref) = command_seq_mut(&mut req.command) {
            let seq = match explicit_op_seq.filter(|s| *s != 0) {
                Some(seq) => {
                    self.bump_op_watermark(seq);
                    seq
                }
                None => self
                    .inner
                    .next_op_seq
                    .fetch_add(1, Ordering::Relaxed)
                    .max(1),
            };
            *seq_ref = seq;
        }
        req.validate().map_err(RtError::Service)?;
        let encoded = service_ipc::encode_request_frame(&req).map_err(|e| match e {
            service_ipc::FrameError::RequestValidation(se) => RtError::Service(se),
            other => RtError::Api(frame_error_to_api(&other)),
        })?;

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = conn.pending.lock().unwrap_or_else(|e| e.into_inner());
            if conn.is_closed() {
                return Err(RtError::Disconnected);
            }
            if pending.len() >= conn.max_pending {
                return Err(RtError::Api(self.tag(
                    ApiError::new(ApiErrorKind::Service {
                        code: ServiceErrorCode::Overloaded,
                        message: "too many in-flight service IPC requests".to_string(),
                    }),
                    None,
                )));
            }
            pending.insert(req.request_id, PendingEntry { tx });
        }

        let write_result = tokio::select! {
            _ = conn.cancel.cancelled() => Err(RtError::Disconnected),
            r = tokio::time::timeout(self.inner.options.io_timeout, async {
                writer_guard.write_all(&encoded).await.map_err(|_| ())?;
                writer_guard.flush().await.map_err(|_| ())
            }) => match r {
                Ok(Ok(())) => Ok(()),
                _ => Err(RtError::Disconnected),
            },
        };
        drop(writer_guard);
        if let Err(err) = write_result {
            conn.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&req.request_id);
            conn.close();
            return Err(err);
        }

        match tokio::time::timeout(timeout_dur, rx).await {
            Ok(Ok(env)) => {
                if (env.operation_id.is_some() && env.operation_id != req.operation_id())
                    || (env.op_seq.is_some() && env.op_seq != req.op_seq())
                {
                    conn.close();
                    return Err(RtError::Protocol);
                }
                Ok(env)
            }
            Ok(Err(_)) => Err(RtError::Disconnected),
            Err(_) => {
                conn.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&req.request_id);
                Err(RtError::Timeout)
            }
        }
    }

    pub(super) async fn execute_query(
        &self,
        command: ServiceCommand,
        timeout_dur: Duration,
    ) -> Result<ServiceResult, ApiError> {
        let mut broken: Option<Arc<Connection>> = None;
        let mut last_timeout = true;
        for attempt in 0..2 {
            let conn = self
                .get_connection(broken.as_ref())
                .await
                .map_err(|e| self.tag(e, None))?;
            match self
                .roundtrip_on_conn(&conn, &command, timeout_dur, None)
                .await
            {
                Ok(env) => {
                    return env
                        .into_result()
                        .map_err(|e| self.map_service_error(e, None, Some(&command)));
                }
                Err(RtError::Service(e)) => {
                    return Err(self.map_service_error(e, None, Some(&command)));
                }
                Err(RtError::Api(e)) => return Err(self.tag(e, None)),
                Err(RtError::Timeout) => {
                    last_timeout = true;
                    broken = None;
                }
                Err(RtError::Disconnected | RtError::Protocol) => {
                    last_timeout = false;
                    conn.close();
                    broken = Some(conn);
                }
            }
            if attempt == 0 {
                tokio::time::sleep(RECONNECT_RETRY_INTERVAL).await;
            }
        }
        Err(self.tag(
            if last_timeout {
                ApiError::new(ApiErrorKind::Timeout)
            } else {
                ApiError::new(ApiErrorKind::Transport {
                    detail: "service IPC query failed after pipe disconnect".to_string(),
                })
            },
            None,
        ))
    }

    pub async fn stop_core(&self) -> Result<(), ApiError> {
        let res = self
            .execute_tracked(
                ServiceCommand::StopCore {
                    operation_id: Uuid::new_v4(),
                    op_seq: 0,
                },
                self.inner.options.request_timeout,
            )
            .await?;
        match res {
            ServiceResult::StopCore => {
                self.set_core_generation(None);
                Ok(())
            }
            _ => Err(self.invalid_response("expected stop_core result", None)),
        }
    }

    pub async fn get_log_tail(&self, max_lines: u32) -> Result<LogTailResult, ApiError> {
        let core_gen = self.resolve_core_generation().await?;
        self.get_log_tail_for(core_gen, max_lines).await
    }

    pub async fn get_log_tail_for(
        &self,
        core_generation: Uuid,
        max_lines: u32,
    ) -> Result<LogTailResult, ApiError> {
        let cmd = GetLogTailCommand {
            core_generation,
            max_lines,
        };
        cmd.validate()
            .map_err(|e| self.map_service_error(e, Some(core_generation), None))?;
        let res = self
            .execute_query(
                ServiceCommand::GetLogTail(cmd),
                self.inner.options.request_timeout,
            )
            .await
            .map_err(|e| self.tag(e, Some(core_generation)))?;
        match res {
            ServiceResult::GetLogTail(tail)
                if tail.core_generation == core_generation
                    && tail.lines.len() <= MAX_LOG_TAIL_LINES =>
            {
                Ok(tail)
            }
            ServiceResult::GetLogTail(tail) if tail.core_generation != core_generation => Err(self
                .tag(
                    ApiError::new(ApiErrorKind::Service {
                        code: ServiceErrorCode::CoreGenerationMismatch,
                        message: "log tail returned a different core_generation".to_string(),
                    }),
                    Some(core_generation),
                )),
            _ => Err(self.invalid_response("invalid get_log_tail result", Some(core_generation))),
        }
    }

    pub async fn proxy_provider_healthcheck(&self, name: &str) -> Result<(), ApiError> {
        let path = rest::proxy_provider_healthcheck_path(name).map_err(|e| self.tag(e, None))?;
        self.core_status_call(CoreMethod::Get, path, None).await
    }

    pub async fn node_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<u32, ApiError> {
        self.node_delay_with_expected(name, test_url, timeout_ms, None)
            .await
    }

    pub async fn node_delay_with_expected(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> Result<u32, ApiError> {
        let path = rest::node_delay_path(name).map_err(|e| self.tag(e, None))?;
        let query = rest::delay_query_with_expected(test_url, timeout_ms, expected);
        let timeout = delay_ipc_timeout(timeout_ms, self.inner.options.request_timeout);
        let parsed: DelayResponse = self
            .core_json(CoreMethod::Get, path, &query, None, Some(timeout))
            .await?;
        Ok(parsed.delay)
    }
}

pub(super) fn result_matches_command(command: &ServiceCommand, result: &ServiceResult) -> bool {
    matches!(
        (command, result),
        (ServiceCommand::StartCore(_), ServiceResult::StartCore(_))
            | (
                ServiceCommand::ApplyConfig(_),
                ServiceResult::ApplyConfig(_)
            )
            | (ServiceCommand::StopCore { .. }, ServiceResult::StopCore)
            | (
                ServiceCommand::RestartCore { .. },
                ServiceResult::RestartCore
            )
            | (ServiceCommand::Status { .. }, ServiceResult::Status(_))
            | (
                ServiceCommand::OperationStatus { .. },
                ServiceResult::OperationStatus(_)
            )
            | (
                ServiceCommand::CoreRequest(_),
                ServiceResult::CoreRequest(_)
            )
            | (
                ServiceCommand::SubscribeEvents(_),
                ServiceResult::SubscribeEvents(_)
            )
            | (
                ServiceCommand::UnsubscribeEvents(_),
                ServiceResult::UnsubscribeEvents(_)
            )
            | (ServiceCommand::GetLogTail(_), ServiceResult::GetLogTail(_))
            | (
                ServiceCommand::ApplyGeoUpdate(_),
                ServiceResult::ApplyGeoUpdate(_)
            )
            | (
                ServiceCommand::GetGeoStatus {},
                ServiceResult::GetGeoStatus(_)
            )
    )
}

pub(super) fn command_seq_mut(command: &mut ServiceCommand) -> Option<&mut u64> {
    match command {
        ServiceCommand::StartCore(c) => Some(&mut c.op_seq),
        ServiceCommand::ApplyConfig(c) => Some(&mut c.op_seq),
        ServiceCommand::StopCore { op_seq, .. } | ServiceCommand::RestartCore { op_seq, .. } => {
            Some(op_seq)
        }
        ServiceCommand::ApplyGeoUpdate(c) => Some(&mut c.op_seq),
        ServiceCommand::CoreRequest(c) => Some(&mut c.op_seq),
        ServiceCommand::SubscribeEvents(c) => Some(&mut c.op_seq),
        ServiceCommand::UnsubscribeEvents(c) => Some(&mut c.op_seq),
        _ => None,
    }
}

pub(super) fn is_retryable_pipe_open(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::TimedOut
    ) || err.raw_os_error() == Some(ERROR_PIPE_BUSY)
}

pub(super) fn frame_error_to_api(err: &service_ipc::FrameError) -> ApiError {
    match err {
        service_ipc::FrameError::FrameTooLarge { limit, .. } => {
            ApiError::new(ApiErrorKind::ResponseTooLarge { limit: *limit })
        }
        service_ipc::FrameError::Timeout(_) => ApiError::new(ApiErrorKind::Timeout),
        service_ipc::FrameError::RequestValidation(se) => ApiError::new(ApiErrorKind::Service {
            code: se.code,
            message: redact_text(&se.message, &[], 512),
        }),
        _ => ApiError::new(ApiErrorKind::Transport {
            detail: redact_text(&err.to_string(), &[], 256),
        }),
    }
}
