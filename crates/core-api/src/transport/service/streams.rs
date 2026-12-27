use super::*;
use crate::transport::service::connection::Connection;
use crate::transport::service::connection::StreamRoute;
use crate::transport::service::reconcile::ReconcileOutcome;

pub(super) fn new_route_channel(
    kind: EventStreamKind,
) -> (
    async_channel::Sender<ServiceEvent>,
    async_channel::Receiver<ServiceEvent>,
) {
    let cap = match kind {
        EventStreamKind::Traffic | EventStreamKind::Memory => 16,
        EventStreamKind::Logs => 256,
    };
    async_channel::bounded(cap)
}

pub(super) fn sub_matches_spec(
    sub: &SubscribeEventsResult,
    kind: EventStreamKind,
    level: Option<service_ipc::LogLevel>,
    core_generation: Uuid,
) -> bool {
    sub.core_generation == core_generation
        && sub.streams.len() == 1
        && sub.streams[0].kind == kind
        && sub.streams[0].level == level
}

pub(super) enum SubStep {
    Done(Result<(Arc<Connection>, SubscribeEventsResult), ApiError>),
    Retry(Option<Arc<Connection>>),
}

pub(super) enum StreamSessionEnd {
    Cancelled,
    Ended(StreamEndReason),
    Disconnected,
    ReadTimeout,
}

pub(super) fn is_non_retryable_stream_reconnect_error(err: &ApiError) -> bool {
    matches!(
        err.service_code(),
        Some(
            ServiceErrorCode::InvalidRequest
                | ServiceErrorCode::InvalidStream
                | ServiceErrorCode::RouteDenied
                | ServiceErrorCode::MethodDenied
                | ServiceErrorCode::CoreGenerationMismatch
        )
    ) || matches!(
        err.kind,
        ApiErrorKind::InvalidConfiguration { .. } | ApiErrorKind::InvalidPathEncoding
    ) || matches!(
        &err.kind,
        ApiErrorKind::Transport { detail } if detail.contains("PermissionDenied")
    )
}

pub(super) struct IpcStreamTask<T, F> {
    pub(super) transport: ServiceTransport,
    pub(super) kind: EventStreamKind,
    pub(super) level: Option<service_ipc::LogLevel>,
    pub(super) generation: Uuid,
    pub(super) options: StreamOptions,
    pub(super) cancel: CancellationToken,
    pub(super) out_tx: async_channel::Sender<GenerationEvent<T>>,
    pub(super) out_rx: async_channel::Receiver<GenerationEvent<T>>,
    pub(super) status_tx: watch::Sender<StreamStatus>,
    pub(super) dropped: Arc<AtomicU64>,
    pub(super) invalid_frames: Arc<AtomicU64>,
    pub(super) conn: Arc<Connection>,
    pub(super) stream_id: Uuid,
    pub(super) route_rx: async_channel::Receiver<ServiceEvent>,
    pub(super) map_fn: F,
}

pub(super) async fn run_ipc_stream<T, F>(mut task: IpcStreamTask<T, F>)
where
    T: Send + 'static,
    F: Fn(&ServiceEvent) -> Option<T> + Send + 'static,
{
    let mut attempt = 0u32;
    let mut session_started = tokio::time::Instant::now();
    'outer: loop {
        let end = loop {
            let read_next = async {
                match task.options.read_timeout {
                    Some(d) => tokio::time::timeout(d, task.route_rx.recv()).await,
                    None => Ok(task.route_rx.recv().await),
                }
            };
            tokio::select! {
                biased;
                _ = task.cancel.cancelled() => break StreamSessionEnd::Cancelled,
                next = read_next => match next {
                    Ok(Ok(ServiceEvent::StreamEnded { reason })) => break StreamSessionEnd::Ended(reason),
                    Ok(Ok(ev)) => {
                        if let Some(payload) = (task.map_fn)(&ev) {
                            if !send_bounded(
                                &task.out_tx,
                                &task.out_rx,
                                GenerationEvent {
                                    core_generation: task.generation,
                                    payload,
                                },
                                &task.dropped,
                            ) {
                                break StreamSessionEnd::Cancelled;
                            }
                        } else {
                            bump(&task.invalid_frames, 1);
                        }
                    }
                    Ok(Err(_)) => break StreamSessionEnd::Disconnected,
                    Err(_) => break StreamSessionEnd::ReadTimeout,
                }
            }
        };

        task.conn.remove_route(task.stream_id);
        let timed_out = matches!(end, StreamSessionEnd::ReadTimeout);
        let reason = match end {
            StreamSessionEnd::Cancelled => {
                if !task
                    .transport
                    .confirmed_unsubscribe(&task.conn, task.stream_id)
                    .await
                {
                    task.conn.close();
                }
                let st = if task.cancel.is_cancelled() {
                    StreamStatus::Cancelled
                } else {
                    StreamStatus::Closed { error: None }
                };
                let _ = task.status_tx.send_replace(st);
                return;
            }
            StreamSessionEnd::Ended(reason) => reason,
            StreamSessionEnd::Disconnected | StreamSessionEnd::ReadTimeout => {
                StreamEndReason::Disconnected
            }
        };

        let failure = if timed_out {
            ApiError::new(ApiErrorKind::Timeout).with_core_generation(task.generation)
        } else {
            ApiError::new(ApiErrorKind::Transport {
                detail: format!("service event stream ended ({reason:?})"),
            })
            .with_core_generation(task.generation)
        };

        if matches!(
            reason,
            StreamEndReason::Unsubscribed
                | StreamEndReason::CoreGenerationChanged
                | StreamEndReason::CoreStopped
                | StreamEndReason::ServiceStopping
        ) {
            if task.cancel.is_cancelled() {
                let _ = task.status_tx.send_replace(StreamStatus::Cancelled);
            } else {
                let _ = task.status_tx.send_replace(StreamStatus::Closed {
                    error: Some(failure),
                });
            }
            return;
        }

        if !task
            .transport
            .confirmed_unsubscribe(&task.conn, task.stream_id)
            .await
        {
            // read_timeout or stream failure left server cleanup unconfirmed: close the pipe so
            // neither this stream nor status()/subscribe_one() reuses a connection that may still
            // carry the old subscription, forcing server-side connection cleanup.
            task.conn.close();
        }

        if session_started.elapsed() >= RECONNECT_RESET_AFTER {
            attempt = 0;
        }
        let mut last_error = failure;
        loop {
            attempt = attempt.saturating_add(1);
            if let Some(max) = task.options.reconnect.max_attempts
                && attempt > max
            {
                let _ = task.status_tx.send_replace(StreamStatus::Closed {
                    error: Some(last_error),
                });
                return;
            }
            let retry_in = task.options.reconnect.backoff_for_attempt(attempt);
            let _ = task.status_tx.send_replace(StreamStatus::Reconnecting {
                attempt,
                retry_in,
                error: last_error.clone(),
            });
            tokio::select! {
                biased;
                _ = task.cancel.cancelled() => {
                    let _ = task.status_tx.send_replace(StreamStatus::Cancelled);
                    return;
                }
                _ = tokio::time::sleep(retry_in) => {}
            }

            let st = match task.transport.status().await {
                Ok(st) => st,
                Err(err) => {
                    if is_non_retryable_stream_reconnect_error(&err) {
                        let _ = task
                            .status_tx
                            .send_replace(StreamStatus::Closed { error: Some(err) });
                        return;
                    }
                    last_error = err;
                    continue;
                }
            };
            if st.core_generation != Some(task.generation) || st.state != ServiceCoreState::Running
            {
                let _ = task.status_tx.send_replace(StreamStatus::Closed {
                    error: Some(last_error),
                });
                return;
            }
            match task
                .transport
                .subscribe_one(task.kind, task.level, task.generation)
                .await
            {
                Ok((new_conn, sub)) => {
                    let new_stream_id = sub.streams[0].stream_id;
                    let (route_tx, route_rx) = new_route_channel(task.kind);
                    new_conn.add_route(
                        new_stream_id,
                        StreamRoute {
                            core_generation: task.generation,
                            kind: task.kind,
                            tx: route_tx,
                            rx: route_rx.clone(),
                            dropped: task.dropped.clone(),
                            invalid_frames: task.invalid_frames.clone(),
                        },
                    );
                    task.conn = new_conn;
                    task.stream_id = new_stream_id;
                    task.route_rx = route_rx;
                    session_started = tokio::time::Instant::now();
                    let _ = task.status_tx.send_replace(StreamStatus::Connected);
                    continue 'outer;
                }
                Err(err) => {
                    if is_non_retryable_stream_reconnect_error(&err) {
                        let _ = task
                            .status_tx
                            .send_replace(StreamStatus::Closed { error: Some(err) });
                        return;
                    }
                    last_error = err;
                }
            }
        }
    }
}

pub(super) fn to_ipc_log_level(level: LogLevel) -> service_ipc::LogLevel {
    match level {
        LogLevel::Debug => service_ipc::LogLevel::Debug,
        LogLevel::Info => service_ipc::LogLevel::Info,
        LogLevel::Warning => service_ipc::LogLevel::Warning,
        LogLevel::Error => service_ipc::LogLevel::Error,
        LogLevel::Silent => service_ipc::LogLevel::Silent,
    }
}

pub(super) fn from_ipc_log_level(level: service_ipc::LogLevel) -> LogLevel {
    match level {
        service_ipc::LogLevel::Debug => LogLevel::Debug,
        service_ipc::LogLevel::Info => LogLevel::Info,
        service_ipc::LogLevel::Warning => LogLevel::Warning,
        service_ipc::LogLevel::Error => LogLevel::Error,
        service_ipc::LogLevel::Silent => LogLevel::Silent,
    }
}

impl ServiceTransport {
    pub(super) async fn subscribe_one(
        &self,
        kind: EventStreamKind,
        level: Option<service_ipc::LogLevel>,
        core_generation: Uuid,
    ) -> Result<(Arc<Connection>, SubscribeEventsResult), ApiError> {
        let mut broken: Option<Arc<Connection>> = None;
        for attempt in 0..2 {
            let conn = self.get_connection(broken.as_ref()).await?;
            let cmd = SubscribeEventsCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 0,
                core_generation,
                streams: vec![EventStreamSpec { kind, level }],
            };
            cmd.validate()
                .map_err(|e| self.map_service_error(e, Some(core_generation), None))?;
            let sub_op_id = cmd.operation_id;
            let service_cmd = ServiceCommand::SubscribeEvents(cmd);
            let timeout_err =
                || self.tag(ApiError::new(ApiErrorKind::Timeout), Some(core_generation));
            let round = self
                .roundtrip_on_conn(
                    &conn,
                    &service_cmd,
                    self.inner.options.request_timeout,
                    None,
                )
                .await;

            let step: SubStep = match round {
                Ok(env) => match env.into_result() {
                    Ok(ServiceResult::SubscribeEvents(sub))
                        if sub_matches_spec(&sub, kind, level, core_generation) =>
                    {
                        SubStep::Done(Ok((conn, sub)))
                    }
                    Ok(ServiceResult::SubscribeEvents(sub)) => {
                        let mut confirmed = true;
                        for st in &sub.streams {
                            if !self.confirmed_unsubscribe(&conn, st.stream_id).await {
                                confirmed = false;
                            }
                        }
                        if !confirmed {
                            conn.close();
                        }
                        SubStep::Done(Err(self.invalid_response(
                            "subscribe_events result did not match requested stream spec",
                            Some(core_generation),
                        )))
                    }
                    Ok(ServiceResult::OperationStatus(_)) => {
                        let outcome = self.reconcile_bounded(sub_op_id).await;
                        self.decide_sub_reconcile(
                            outcome,
                            conn,
                            kind,
                            level,
                            core_generation,
                            attempt,
                        )
                        .await
                    }
                    Ok(_) => {
                        conn.close();
                        if attempt == 0 {
                            SubStep::Retry(Some(conn))
                        } else {
                            SubStep::Done(Err(timeout_err()))
                        }
                    }
                    Err(e) => {
                        if e.code == ServiceErrorCode::StaleOperation {
                            if let Some(st) = &e.status {
                                self.bump_op_watermark(st.highest_received_op_seq);
                            }
                            if attempt == 0 {
                                SubStep::Retry(if conn.is_closed() { Some(conn) } else { None })
                            } else {
                                SubStep::Done(Err(self.map_service_error(
                                    e,
                                    Some(core_generation),
                                    Some(&service_cmd),
                                )))
                            }
                        } else {
                            SubStep::Done(Err(self.map_service_error(
                                e,
                                Some(core_generation),
                                Some(&service_cmd),
                            )))
                        }
                    }
                },
                Err(RtError::Service(e)) => SubStep::Done(Err(self.map_service_error(
                    e,
                    Some(core_generation),
                    Some(&service_cmd),
                ))),
                Err(RtError::Api(e)) => SubStep::Done(Err(self.tag(e, Some(core_generation)))),
                Err(RtError::Timeout) => {
                    if conn.is_closed() {
                        if attempt == 0 {
                            SubStep::Retry(Some(conn))
                        } else {
                            SubStep::Done(Err(timeout_err()))
                        }
                    } else {
                        let outcome = self.reconcile_bounded(sub_op_id).await;
                        self.decide_sub_reconcile(
                            outcome,
                            conn,
                            kind,
                            level,
                            core_generation,
                            attempt,
                        )
                        .await
                    }
                }
                Err(RtError::Disconnected | RtError::Protocol) => {
                    conn.close();
                    if attempt == 0 {
                        SubStep::Retry(Some(conn))
                    } else {
                        SubStep::Done(Err(timeout_err()))
                    }
                }
            };

            match step {
                SubStep::Done(res) => return res,
                SubStep::Retry(next_broken) => {
                    broken = next_broken;
                    continue;
                }
            }
        }
        Err(self.tag(ApiError::new(ApiErrorKind::Timeout), Some(core_generation)))
    }

    pub(super) async fn decide_sub_reconcile(
        &self,
        outcome: ReconcileOutcome,
        conn: Arc<Connection>,
        kind: EventStreamKind,
        level: Option<service_ipc::LogLevel>,
        core_generation: Uuid,
        attempt: u32,
    ) -> SubStep {
        let timeout_err = || self.tag(ApiError::new(ApiErrorKind::Timeout), Some(core_generation));
        match outcome {
            ReconcileOutcome::Resolved(Ok(ServiceResult::SubscribeEvents(sub)))
                if sub_matches_spec(&sub, kind, level, core_generation) && !conn.is_closed() =>
            {
                // Adopt the original committed subscription on the pipe it was activated on.
                SubStep::Done(Ok((conn, sub)))
            }
            ReconcileOutcome::Resolved(Ok(ServiceResult::SubscribeEvents(sub))) => {
                let mut confirmed = !conn.is_closed();
                if conn.is_closed() {
                    return if attempt == 0 {
                        SubStep::Retry(Some(conn))
                    } else {
                        SubStep::Done(Err(timeout_err()))
                    };
                }
                for st in &sub.streams {
                    if !self.confirmed_unsubscribe(&conn, st.stream_id).await {
                        confirmed = false;
                    }
                }
                if confirmed {
                    SubStep::Done(Err(self.invalid_response(
                        "timed-out subscribe_events completed with unexpected stream spec",
                        Some(core_generation),
                    )))
                } else if attempt == 0 {
                    // Unconfirmed cleanup on a live pipe: close pipe so server connection cleanup
                    // removes every stream bound to it before retrying on a fresh pipe.
                    conn.close();
                    SubStep::Retry(Some(conn))
                } else {
                    conn.close();
                    SubStep::Done(Err(timeout_err()))
                }
            }
            ReconcileOutcome::Resolved(Err(err)) => SubStep::Done(Err(err)),
            ReconcileOutcome::NotFound {
                highest_received_op_seq,
            } => {
                self.bump_op_watermark(highest_received_op_seq);
                // Confirmed original operation was never admitted, so retrying cannot duplicate it.
                if attempt == 0 {
                    SubStep::Retry(if conn.is_closed() { Some(conn) } else { None })
                } else {
                    SubStep::Done(Err(timeout_err()))
                }
            }
            ReconcileOutcome::Resolved(Ok(_)) | ReconcileOutcome::Exhausted => {
                // Inconclusive outcome: never retry on the still-open pipe. Close it so the server
                // tears down any stream that later finishes activating for this connection.
                conn.close();
                if attempt == 0 {
                    SubStep::Retry(Some(conn))
                } else {
                    SubStep::Done(Err(timeout_err()))
                }
            }
        }
    }

    pub(super) async fn confirmed_unsubscribe(
        &self,
        conn: &Arc<Connection>,
        stream_id: Uuid,
    ) -> bool {
        conn.remove_route(stream_id);
        if conn.is_closed() {
            return false;
        }
        let cmd = UnsubscribeEventsCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 0,
            stream_id,
        };
        match self
            .roundtrip_on_conn(
                conn,
                &ServiceCommand::UnsubscribeEvents(cmd),
                UNSUBSCRIBE_TIMEOUT,
                None,
            )
            .await
        {
            Ok(env) => matches!(
                env.into_result(),
                Ok(ServiceResult::UnsubscribeEvents(r)) if r.stream_id == stream_id
            ),
            Err(_) => false,
        }
    }

    pub(super) async fn start_ipc_stream<T, F>(
        &self,
        kind: EventStreamKind,
        level: Option<service_ipc::LogLevel>,
        options: StreamOptions,
        map_fn: F,
    ) -> Result<RealtimeStream<T>, ApiError>
    where
        T: Send + 'static,
        F: Fn(&ServiceEvent) -> Option<T> + Send + 'static,
    {
        let core_gen = self.resolve_core_generation().await?;
        let options = options.normalized();
        let cancel = match &options.cancellation {
            Some(parent) => parent.child_token(),
            None => CancellationToken::new(),
        };
        let (conn, sub) = self.subscribe_one(kind, level, core_gen).await?;
        let stream_id = sub.streams[0].stream_id;

        let capacity = if kind == EventStreamKind::Logs {
            options.channel_capacity
        } else {
            1
        };
        let (out_tx, out_rx) = async_channel::bounded(capacity);
        let handle_rx = out_rx.clone();
        let (status_tx, status_rx) = watch::channel(StreamStatus::Connected);
        let dropped = Arc::new(AtomicU64::new(0));
        let invalid_frames = Arc::new(AtomicU64::new(0));

        let (route_tx, route_rx) = new_route_channel(kind);
        conn.add_route(
            stream_id,
            StreamRoute {
                core_generation: core_gen,
                kind,
                tx: route_tx,
                rx: route_rx.clone(),
                dropped: dropped.clone(),
                invalid_frames: invalid_frames.clone(),
            },
        );

        tokio::spawn(run_ipc_stream(IpcStreamTask {
            transport: self.clone(),
            kind,
            level,
            generation: core_gen,
            options,
            cancel: cancel.clone(),
            out_tx,
            out_rx,
            status_tx,
            dropped: dropped.clone(),
            invalid_frames: invalid_frames.clone(),
            conn,
            stream_id,
            route_rx,
            map_fn,
        }));

        Ok(RealtimeStream {
            core_generation: core_gen,
            receiver: handle_rx,
            status: status_rx,
            cancel,
            dropped,
            invalid_frames,
        })
    }
}
