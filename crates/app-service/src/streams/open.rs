use super::*;

impl StreamsRuntime {
    pub fn prepare_open(
        &mut self,
        kind: StreamKind,
        transport: RealtimeTransport,
        mut opts: StreamOptions,
        log_level: Option<LogLevel>,
    ) -> Result<PreparedOpen, AppError> {
        let transport_gen = transport.core_generation().ok_or_else(|| {
            AppError::new(
                AppErrorKind::CoreNotRunning,
                "stream transport core generation is unavailable",
            )
        })?;
        let gen_str = transport_gen.to_string();
        let i = idx(kind);
        let epoch = self.invalidate_session(kind);
        self.enabled[i] = true;
        self.last_auto_start_gen[i] = Some(gen_str.clone());
        if kind == StreamKind::Logs {
            self.log_level = log_level;
        }

        let cancel = CancellationToken::new();
        opts.cancellation = Some(cancel.child_token());
        opts.channel_capacity = opts.channel_capacity.clamp(1, 4096);

        let connecting = StreamStateSummary {
            enabled: true,
            status: StreamConnectionStatus::Connecting,
            core_generation: Some(gen_str.clone()),
            dropped_frames: 0,
            invalid_frames: 0,
        };
        self.set_summary(kind, connecting);
        self.clear_data_snapshot(
            kind,
            Some(gen_str.clone()),
            StreamConnectionStatus::Connecting,
        );

        Ok(PreparedOpen {
            kind,
            epoch,
            transport,
            transport_gen,
            opts,
            log_level,
            gen_str,
            cancel,
        })
    }

    pub fn install_opened_source(
        &mut self,
        meta: OpenedSessionMeta,
        source: StreamSource,
        secret: &str,
    ) -> StreamStateSummary {
        let OpenedSessionMeta {
            kind,
            epoch,
            transport_gen,
            gen_str,
            log_level,
            cancel,
        } = meta;
        let i = idx(kind);
        let initial_status = map_stream_status(source_status(&source), secret);
        let summary = StreamStateSummary {
            enabled: true,
            status: initial_status,
            core_generation: Some(gen_str.clone()),
            dropped_frames: 0,
            invalid_frames: 0,
        };
        self.set_summary(kind, summary.clone());

        let common = PumpCommon {
            kind,
            epoch,
            epoch_gate: Arc::clone(&self.epoch_gate),
            gen_uuid: transport_gen,
            gen_str: gen_str.clone(),
            cancel: cancel.clone(),
            notice_tx: self.notice_tx.clone(),
            notice_rx: self.notice_rx.clone(),
            secret: secret.to_string(),
        };
        let traffic_tx = self.traffic_tx.clone();
        let memory_tx = self.memory_tx.clone();
        let logs_tx = self.logs_tx.clone();
        let log_buffer = Arc::clone(&self.log_buffer);
        let flush_interval = self.log_flush_interval;

        let join = match source {
            StreamSource::Traffic(stream) => {
                tokio::spawn(run_traffic_pump(stream, traffic_tx, common))
            }
            StreamSource::Memory(stream) => {
                tokio::spawn(run_memory_pump(stream, memory_tx, common))
            }
            StreamSource::Logs(stream) => tokio::spawn(run_logs_pump(
                stream,
                logs_tx,
                log_buffer,
                flush_interval,
                common,
            )),
        };

        self.active[i] = Some(ActiveStream {
            generation: gen_str,
            epoch,
            cancel,
            join,
            log_level,
        });
        summary
    }

    pub fn record_open_error(
        &mut self,
        kind: StreamKind,
        gen_str: String,
        err: core_api::ApiError,
        secret: &str,
    ) -> StreamStateSummary {
        let msg = redact_text(&err.to_string(), &[secret]);
        let summary = StreamStateSummary {
            enabled: true,
            status: StreamConnectionStatus::Closed {
                error: Some(msg.clone()),
            },
            core_generation: Some(gen_str),
            dropped_frames: 0,
            invalid_frames: 0,
        };
        self.set_summary(kind, summary.clone());
        self.clear_data_snapshot(
            kind,
            summary.core_generation.clone(),
            summary.status.clone(),
        );
        summary
    }

    pub fn begin_manual_open(
        &mut self,
        kind: StreamKind,
        transport: RealtimeTransport,
        opts: StreamOptions,
        log_level: Option<LogLevel>,
    ) -> Result<ManualOpenRequest, AppError> {
        let prepared = self.prepare_open(kind, transport, opts, log_level)?;
        let expected_level = if kind == StreamKind::Logs {
            prepared.log_level
        } else {
            None
        };
        Ok(ManualOpenRequest {
            kind,
            epoch: prepared.epoch,
            transport_gen: prepared.transport_gen,
            gen_str: prepared.gen_str.clone(),
            log_level: expected_level,
            cancel: prepared.cancel.clone(),
            prepared,
        })
    }

    pub fn complete_manual_open(
        &mut self,
        request: &ManualOpenRequest,
        opened: Result<StreamSource, core_api::ApiError>,
        secret: &str,
    ) -> (Result<StreamStateSummary, AppError>, bool) {
        let i = idx(request.kind);
        if self.epochs[i] != request.epoch || !self.enabled[i] {
            request.cancel.cancel();
            return (Ok(self.summary(request.kind)), false);
        }
        match opened {
            Ok(source) => {
                let summary = self.install_opened_source(
                    OpenedSessionMeta {
                        kind: request.kind,
                        epoch: request.epoch,
                        transport_gen: request.transport_gen,
                        gen_str: request.gen_str.clone(),
                        log_level: request.log_level,
                        cancel: request.cancel.clone(),
                    },
                    source,
                    secret,
                );
                (Ok(summary), true)
            }
            Err(err) => {
                let msg = redact_text(&err.to_string(), &[secret]);
                self.record_open_error(request.kind, request.gen_str.clone(), err, secret);
                (
                    Err(AppError::with_secrets(
                        AppErrorKind::StreamFailed,
                        format!("failed to open {} stream: {msg}", request.kind.as_str()),
                        &[secret],
                    )),
                    true,
                )
            }
        }
    }

    #[cfg(test)]
    pub async fn start_kind(
        &mut self,
        kind: StreamKind,
        transport: impl Into<RealtimeTransport>,
        opts: StreamOptions,
        secret: &str,
        log_level: Option<LogLevel>,
        force_new: bool,
    ) -> Result<StreamStateSummary, AppError> {
        let transport = transport.into();
        let transport_gen = transport.core_generation().ok_or_else(|| {
            AppError::new(
                AppErrorKind::CoreNotRunning,
                "stream transport core generation is unavailable",
            )
        })?;
        let gen_str = transport_gen.to_string();
        let i = idx(kind);
        let expected_level = if kind == StreamKind::Logs {
            log_level
        } else {
            None
        };
        if !force_new
            && let Some(active) = self.active[i].as_ref()
            && active.generation == gen_str
            && active.log_level == expected_level
            && !active.join.is_finished()
            && !matches!(
                self.summaries.get(kind).status,
                StreamConnectionStatus::Closed { .. }
            )
        {
            return Ok(self.summary(kind));
        }

        let prepared = self.prepare_open(kind, transport, opts, log_level)?;
        let opened = open_stream_source(&prepared).await;
        if self.epochs[i] != prepared.epoch || !self.enabled[i] {
            prepared.cancel.cancel();
            return Ok(self.summary(kind));
        }
        match opened {
            Ok(source) => Ok(self.install_opened_source(
                OpenedSessionMeta {
                    kind,
                    epoch: prepared.epoch,
                    transport_gen: prepared.transport_gen,
                    gen_str: prepared.gen_str,
                    log_level: expected_level,
                    cancel: prepared.cancel,
                },
                source,
                secret,
            )),
            Err(err) => {
                let msg = redact_text(&err.to_string(), &[secret]);
                self.record_open_error(kind, prepared.gen_str, err, secret);
                Err(AppError::with_secrets(
                    AppErrorKind::StreamFailed,
                    format!("failed to open {} stream: {msg}", kind.as_str()),
                    &[secret],
                ))
            }
        }
    }

    pub fn complete_open(&mut self, finished: OpenFinished, secret: &str) -> bool {
        let i = idx(finished.kind);
        if self.pending_opens[i]
            .as_ref()
            .is_some_and(|p| p.epoch == finished.epoch)
        {
            self.pending_opens[i] = None;
        }
        if self.epochs[i] != finished.epoch || !self.enabled[i] {
            finished.cancel.cancel();
            return false;
        }
        let previous = self.summary(finished.kind);
        match finished.result {
            Ok(source) => {
                self.install_opened_source(
                    OpenedSessionMeta {
                        kind: finished.kind,
                        epoch: finished.epoch,
                        transport_gen: finished.transport_gen,
                        gen_str: finished.generation,
                        log_level: finished.log_level,
                        cancel: finished.cancel,
                    },
                    source,
                    secret,
                );
            }
            Err(err) => {
                self.record_open_error(finished.kind, finished.generation, err, secret);
            }
        }
        self.summary(finished.kind) != previous
    }

    pub fn reconcile_with_core(
        &mut self,
        running: Option<(Uuid, String)>,
        transport: Option<RealtimeTransport>,
        opts: StreamOptions,
    ) {
        for kind in StreamKind::ALL {
            let i = idx(kind);
            let active_matches = self.active[i].as_ref().is_some_and(|active| {
                Some(active.generation.as_str()) == running.as_ref().map(|(_, s)| s.as_str())
                    && !active.join.is_finished()
            });
            let pending_matches = self.pending_opens[i].as_ref().is_some_and(|p| {
                self.enabled[i]
                    && p.epoch == self.epochs[i]
                    && running.as_ref().is_some_and(|(_, s)| p.generation == *s)
            });
            if active_matches || pending_matches {
                continue;
            }

            if self.active[i].is_some() || self.pending_opens[i].is_some() {
                self.invalidate_session(kind);
                let enabled = self.enabled[i];
                let already_attempted_for_current_gen = running.as_ref().is_some_and(|(_, g)| {
                    self.last_auto_start_gen[i].as_deref() == Some(g.as_str())
                });
                if !already_attempted_for_current_gen || !enabled {
                    let status = if enabled {
                        StreamConnectionStatus::WaitingForCore
                    } else {
                        StreamConnectionStatus::Disabled
                    };
                    self.set_summary(
                        kind,
                        StreamStateSummary {
                            enabled,
                            status: status.clone(),
                            core_generation: None,
                            dropped_frames: 0,
                            invalid_frames: 0,
                        },
                    );
                    self.clear_data_snapshot(kind, None, status);
                }
            }

            if !self.enabled[i] {
                if !matches!(
                    self.summaries.get(kind).status,
                    StreamConnectionStatus::Disabled
                ) {
                    self.mark_waiting_for_core(kind);
                }
                continue;
            }
            match &running {
                None => self.mark_waiting_for_core(kind),
                Some((_gen_uuid, gen_str)) => {
                    if self.last_auto_start_gen[i].as_deref() == Some(gen_str.as_str()) {
                        continue;
                    }
                    if let Some(transport_ref) = transport.as_ref() {
                        let log_level = if kind == StreamKind::Logs {
                            self.log_level
                        } else {
                            None
                        };
                        let prepared =
                            self.prepare_open(kind, transport_ref.clone(), opts.clone(), log_level);
                        let Ok(prepared) = prepared else {
                            self.mark_waiting_for_core(kind);
                            continue;
                        };
                        let epoch = prepared.epoch;
                        let generation = prepared.gen_str.clone();
                        let open_tx = self.open_tx.clone();
                        let open_rx = self.open_rx.clone();
                        let epoch_gate = Arc::clone(&self.epoch_gate);
                        let join = tokio::spawn(async move {
                            let transport_gen = prepared.transport_gen;
                            let result = open_stream_source(&prepared).await;
                            send_open_finished(
                                &open_tx,
                                &open_rx,
                                &epoch_gate,
                                OpenFinished {
                                    kind: prepared.kind,
                                    epoch: prepared.epoch,
                                    generation: prepared.gen_str,
                                    transport_gen,
                                    log_level: prepared.log_level,
                                    cancel: prepared.cancel,
                                    result,
                                },
                            )
                            .await;
                        });
                        self.pending_opens[i] = Some(PendingOpen {
                            epoch,
                            generation,
                            join,
                        });
                    } else {
                        self.mark_waiting_for_core(kind);
                    }
                }
            }
        }
    }
}
