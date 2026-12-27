use super::*;

pub fn open_epoch_is_current(gate: &Arc<Mutex<[u64; 3]>>, kind: StreamKind, epoch: u64) -> bool {
    gate.lock().unwrap_or_else(|p| p.into_inner())[idx(kind)] == epoch
}

pub async fn send_open_finished(
    tx: &async_channel::Sender<OpenFinished>,
    rx: &async_channel::Receiver<OpenFinished>,
    epoch_gate: &Arc<Mutex<[u64; 3]>>,
    item: OpenFinished,
) {
    if !open_epoch_is_current(epoch_gate, item.kind, item.epoch) {
        item.cancel.cancel();
        return;
    }
    let item = match tx.try_send(item) {
        Ok(()) => return,
        Err(async_channel::TrySendError::Full(item)) => item,
        Err(async_channel::TrySendError::Closed(item)) => {
            item.cancel.cancel();
            return;
        }
    };

    let mut kept: Vec<OpenFinished> = Vec::new();
    for _ in 0..64 {
        match rx.try_recv() {
            Ok(queued) => {
                if open_epoch_is_current(epoch_gate, queued.kind, queued.epoch) {
                    kept.push(queued);
                } else {
                    queued.cancel.cancel();
                }
            }
            Err(_) => break,
        }
    }
    kept.push(item);

    let mut queue: VecDeque<OpenFinished> = VecDeque::from(kept);
    while let Some(mut open) = queue.pop_front() {
        loop {
            if !open_epoch_is_current(epoch_gate, open.kind, open.epoch) {
                open.cancel.cancel();
                break;
            }
            match tx.try_send(open) {
                Ok(()) => break,
                Err(async_channel::TrySendError::Full(back)) => {
                    open = back;
                    tokio::task::yield_now().await;
                }
                Err(async_channel::TrySendError::Closed(back)) => {
                    back.cancel.cancel();
                    for rest in queue {
                        rest.cancel.cancel();
                    }
                    return;
                }
            }
        }
    }
}

pub async fn open_stream_source(
    prepared: &PreparedOpen,
) -> Result<StreamSource, core_api::ApiError> {
    match prepared.kind {
        StreamKind::Traffic => prepared
            .transport
            .traffic_stream_with_options(prepared.opts.clone())
            .await
            .map(StreamSource::Traffic),
        StreamKind::Memory => prepared
            .transport
            .memory_stream_with_options(prepared.opts.clone())
            .await
            .map(StreamSource::Memory),
        StreamKind::Logs => prepared
            .transport
            .logs_stream_with_options(prepared.log_level, prepared.opts.clone())
            .await
            .map(StreamSource::Logs),
    }
}

pub enum StreamSource {
    Traffic(RealtimeStream<TrafficSample>),
    Memory(RealtimeStream<MemorySample>),
    Logs(RealtimeStream<core_api::LogEntry>),
}

pub fn source_status(source: &StreamSource) -> StreamStatus {
    match source {
        StreamSource::Traffic(s) => s.status(),
        StreamSource::Memory(s) => s.status(),
        StreamSource::Logs(s) => s.status(),
    }
}

pub fn map_stream_status(status: StreamStatus, secret: &str) -> StreamConnectionStatus {
    match status {
        StreamStatus::Connected => StreamConnectionStatus::Connected,
        StreamStatus::Reconnecting { attempt, error, .. } => StreamConnectionStatus::Reconnecting {
            attempt,
            error: Some(redact_text(&error.to_string(), &[secret])),
        },
        StreamStatus::Closed { error } => StreamConnectionStatus::Closed {
            error: error.map(|e| redact_text(&e.to_string(), &[secret])),
        },
        StreamStatus::Cancelled => StreamConnectionStatus::Cancelled,
    }
}

pub fn emit_notice_if_current(
    gate: &Arc<Mutex<[u64; 3]>>,
    kind: StreamKind,
    epoch: u64,
    tx: &async_channel::Sender<StreamNotice>,
    rx: &async_channel::Receiver<StreamNotice>,
    mut notice: StreamNotice,
) -> bool {
    let guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard[idx(kind)] != epoch {
        return false;
    }
    for _ in 0..4 {
        match tx.try_send(notice) {
            Ok(()) => return true,
            Err(async_channel::TrySendError::Full(returned)) => {
                notice = returned;
                let _ = rx.try_recv();
            }
            Err(async_channel::TrySendError::Closed(_)) => return false,
        }
    }
    false
}

pub struct PumpCommon {
    pub kind: StreamKind,
    pub epoch: u64,
    pub epoch_gate: Arc<Mutex<[u64; 3]>>,
    pub gen_uuid: Uuid,
    pub gen_str: String,
    pub cancel: CancellationToken,
    pub notice_tx: async_channel::Sender<StreamNotice>,
    pub notice_rx: async_channel::Receiver<StreamNotice>,
    pub secret: String,
}

pub async fn run_traffic_pump(
    stream: RealtimeStream<TrafficSample>,
    tx: watch::Sender<TrafficSnapshot>,
    common: PumpCommon,
) {
    let PumpCommon {
        kind,
        epoch,
        epoch_gate,
        gen_uuid,
        gen_str,
        cancel,
        notice_tx,
        notice_rx,
        secret,
    } = common;
    let mut status_rx = stream.watch_status();
    let mut snap = TrafficSnapshot {
        epoch,
        core_generation: Some(gen_str),
        status: map_stream_status(stream.status(), &secret),
        ..TrafficSnapshot::default()
    };
    let mut samples: VecDeque<(f64, f64)> = VecDeque::with_capacity(TRAFFIC_SAMPLE_CAPACITY);
    let mut last_summary: Option<StreamStateSummary> = None;

    let push_summary = |snap: &TrafficSnapshot, last: &mut Option<StreamStateSummary>| {
        let summary = StreamStateSummary {
            enabled: true,
            status: snap.status.clone(),
            core_generation: snap.core_generation.clone(),
            dropped_frames: snap.dropped_samples,
            invalid_frames: snap.invalid_frames,
        };
        if last.as_ref() != Some(&summary) {
            *last = Some(summary.clone());
            emit_notice_if_current(
                &epoch_gate,
                kind,
                epoch,
                &notice_tx,
                &notice_rx,
                StreamNotice {
                    kind,
                    epoch,
                    summary,
                },
            );
        }
    };

    publish_if_current(&epoch_gate, kind, epoch, &tx, snap.clone());
    push_summary(&snap, &mut last_summary);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            changed = status_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let next = map_stream_status(status_rx.borrow().clone(), &secret);
                if snap.status != next {
                    snap.status = next;
                    snap.dropped_samples = stream.dropped_count();
                    snap.invalid_frames = stream.invalid_frame_count();
                    publish_if_current(&epoch_gate, kind, epoch, &tx, snap.clone());
                    push_summary(&snap, &mut last_summary);
                }
                if matches!(
                    snap.status,
                    StreamConnectionStatus::Closed { .. } | StreamConnectionStatus::Cancelled
                ) {
                    break;
                }
            }
            event = stream.recv() => {
                let Some(event) = event else {
                    snap.status = map_stream_status(stream.status(), &secret);
                    snap.dropped_samples = stream.dropped_count();
                    snap.invalid_frames = stream.invalid_frame_count();
                    publish_if_current(&epoch_gate, kind, epoch, &tx, snap.clone());
                    push_summary(&snap, &mut last_summary);
                    break;
                };
                if event.core_generation != gen_uuid || cancel.is_cancelled() {
                    continue;
                }
                if samples.len() >= TRAFFIC_SAMPLE_CAPACITY {
                    samples.pop_front();
                }
                samples.push_back((event.payload.up as f64, event.payload.down as f64));
                snap.samples.clear();
                snap.samples.extend(samples.iter().copied());
                snap.up = event.payload.up;
                snap.down = event.payload.down;
                snap.total_samples = snap.total_samples.saturating_add(1);
                snap.dropped_samples = stream.dropped_count();
                snap.invalid_frames = stream.invalid_frame_count();
                publish_if_current(&epoch_gate, kind, epoch, &tx, snap.clone());
                push_summary(&snap, &mut last_summary);
            }
        }
    }
}

pub async fn run_memory_pump(
    stream: RealtimeStream<MemorySample>,
    tx: watch::Sender<MemorySnapshot>,
    common: PumpCommon,
) {
    let PumpCommon {
        kind,
        epoch,
        epoch_gate,
        gen_uuid,
        gen_str,
        cancel,
        notice_tx,
        notice_rx,
        secret,
    } = common;
    let mut status_rx = stream.watch_status();
    let mut snap = MemorySnapshot {
        epoch,
        core_generation: Some(gen_str),
        status: map_stream_status(stream.status(), &secret),
        ..MemorySnapshot::default()
    };
    let mut last_summary: Option<StreamStateSummary> = None;

    let push_summary = |snap: &MemorySnapshot, last: &mut Option<StreamStateSummary>| {
        let summary = StreamStateSummary {
            enabled: true,
            status: snap.status.clone(),
            core_generation: snap.core_generation.clone(),
            dropped_frames: snap.dropped_samples,
            invalid_frames: snap.invalid_frames,
        };
        if last.as_ref() != Some(&summary) {
            *last = Some(summary.clone());
            emit_notice_if_current(
                &epoch_gate,
                kind,
                epoch,
                &notice_tx,
                &notice_rx,
                StreamNotice {
                    kind,
                    epoch,
                    summary,
                },
            );
        }
    };

    publish_if_current(&epoch_gate, kind, epoch, &tx, snap.clone());
    push_summary(&snap, &mut last_summary);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            changed = status_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let next = map_stream_status(status_rx.borrow().clone(), &secret);
                if snap.status != next {
                    snap.status = next;
                    snap.dropped_samples = stream.dropped_count();
                    snap.invalid_frames = stream.invalid_frame_count();
                    publish_if_current(&epoch_gate, kind, epoch, &tx, snap.clone());
                    push_summary(&snap, &mut last_summary);
                }
                if matches!(
                    snap.status,
                    StreamConnectionStatus::Closed { .. } | StreamConnectionStatus::Cancelled
                ) {
                    break;
                }
            }
            event = stream.recv() => {
                let Some(event) = event else {
                    snap.status = map_stream_status(stream.status(), &secret);
                    snap.dropped_samples = stream.dropped_count();
                    snap.invalid_frames = stream.invalid_frame_count();
                    publish_if_current(&epoch_gate, kind, epoch, &tx, snap.clone());
                    push_summary(&snap, &mut last_summary);
                    break;
                };
                if event.core_generation != gen_uuid || cancel.is_cancelled() {
                    continue;
                }
                snap.in_use = event.payload.in_use;
                snap.oslimit = event.payload.oslimit;
                snap.total_samples = snap.total_samples.saturating_add(1);
                snap.dropped_samples = stream.dropped_count();
                snap.invalid_frames = stream.invalid_frame_count();
                publish_if_current(&epoch_gate, kind, epoch, &tx, snap.clone());
                push_summary(&snap, &mut last_summary);
            }
        }
    }
}

pub type LogFlushKey = (u64, u64, u64, StreamConnectionStatus);

pub fn log_flush_is_dirty(
    last: Option<&LogFlushKey>,
    revision: u64,
    dropped: u64,
    invalid: u64,
    status: &StreamConnectionStatus,
) -> bool {
    match last {
        None => true,
        Some((last_rev, last_dropped, last_invalid, last_status)) => {
            *last_rev != revision
                || *last_dropped != dropped
                || *last_invalid != invalid
                || last_status != status
        }
    }
}

pub async fn run_logs_pump(
    stream: RealtimeStream<core_api::LogEntry>,
    tx: watch::Sender<LogSnapshot>,
    log_buffer: Arc<Mutex<LogBuffer>>,
    flush_interval: Duration,
    common: PumpCommon,
) {
    let PumpCommon {
        kind,
        epoch,
        epoch_gate,
        gen_uuid,
        gen_str,
        cancel,
        notice_tx,
        notice_rx,
        secret,
    } = common;
    let mut status_rx = stream.watch_status();
    let mut flush = tokio::time::interval(flush_interval);
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut status = map_stream_status(stream.status(), &secret);
    let mut last_flushed: Option<LogFlushKey> = None;
    let mut last_summary: Option<StreamStateSummary> = None;

    let mut flush_now = |status: &StreamConnectionStatus| {
        let dropped = stream.dropped_count();
        let invalid = stream.invalid_frame_count();
        let (entries, evicted, received) = {
            let buf = log_buffer.lock().unwrap_or_else(|p| p.into_inner());
            if !log_flush_is_dirty(
                last_flushed.as_ref(),
                buf.revision,
                dropped,
                invalid,
                status,
            ) {
                return;
            }
            last_flushed = Some((buf.revision, dropped, invalid, status.clone()));
            (
                buf.entries.iter().cloned().collect::<Vec<LogLine>>(),
                buf.evicted_oldest,
                buf.received_total,
            )
        };
        let snap = LogSnapshot {
            epoch,
            core_generation: Some(gen_str.clone()),
            status: status.clone(),
            entries,
            capacity: MAX_LOG_ENTRIES,
            evicted_oldest: evicted,
            dropped_frames: dropped,
            invalid_frames: invalid,
            received_total: received,
        };
        let summary = StreamStateSummary {
            enabled: true,
            status: status.clone(),
            core_generation: snap.core_generation.clone(),
            dropped_frames: dropped,
            invalid_frames: invalid,
        };
        publish_if_current(&epoch_gate, kind, epoch, &tx, snap);
        if last_summary.as_ref() != Some(&summary) {
            last_summary = Some(summary.clone());
            emit_notice_if_current(
                &epoch_gate,
                kind,
                epoch,
                &notice_tx,
                &notice_rx,
                StreamNotice {
                    kind,
                    epoch,
                    summary,
                },
            );
        }
    };

    let push_batch = |first: core_api::LogEntry| {
        let mut guard = log_buffer.lock().unwrap_or_else(|p| p.into_inner());
        let mut queue: VecDeque<core_api::LogEntry> = VecDeque::with_capacity(64);
        queue.push_back(first);
        while queue.len() < 256 {
            match stream.try_recv() {
                Ok(event) if event.core_generation == gen_uuid => {
                    queue.push_back(event.payload);
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        for entry in queue {
            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);
            guard.received_total = guard.received_total.saturating_add(1);
            guard.entries.push_back(LogLine {
                seq,
                log_type: entry.log_type,
                payload: entry.payload,
            });
            while guard.entries.len() > MAX_LOG_ENTRIES {
                guard.entries.pop_front();
                guard.evicted_oldest = guard.evicted_oldest.saturating_add(1);
            }
        }
        guard.revision = guard.revision.saturating_add(1);
    };

    flush_now(&status);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            changed = status_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let next = map_stream_status(status_rx.borrow().clone(), &secret);
                status = next;
                flush_now(&status);
                if matches!(
                    status,
                    StreamConnectionStatus::Closed { .. } | StreamConnectionStatus::Cancelled
                ) {
                    return;
                }
            }
            _ = flush.tick() => {
                flush_now(&status);
            }
            event = stream.recv() => {
                let Some(event) = event else {
                    status = map_stream_status(stream.status(), &secret);
                    flush_now(&status);
                    return;
                };
                if event.core_generation != gen_uuid || cancel.is_cancelled() {
                    continue;
                }
                push_batch(event.payload);
            }
        }
    }
    flush_now(&status);
}
