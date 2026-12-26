use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::backend::RealtimeTransport;
use core_api::{
    CancellationToken, LogLevel, MemorySample, RealtimeStream, StreamOptions, StreamStatus,
    TrafficSample,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::{AppError, AppErrorKind};
use crate::redact::redact_text;
use crate::snapshot::{
    LogLine, LogSnapshot, MAX_LOG_ENTRIES, MemorySnapshot, StreamConnectionStatus, StreamKind,
    StreamStateSummary, StreamsSnapshot, TRAFFIC_SAMPLE_CAPACITY, TrafficSnapshot,
};

#[derive(Clone)]
pub(crate) struct StreamNotice {
    pub kind: StreamKind,
    pub epoch: u64,
    pub summary: StreamStateSummary,
}

pub(crate) struct StreamBusReceivers {
    pub traffic: watch::Receiver<TrafficSnapshot>,
    pub memory: watch::Receiver<MemorySnapshot>,
    pub logs: watch::Receiver<LogSnapshot>,
    pub notices: async_channel::Receiver<StreamNotice>,
}

struct ActiveStream {
    generation: String,
    epoch: u64,
    cancel: CancellationToken,
    join: JoinHandle<()>,
    #[cfg_attr(not(test), allow(dead_code))]
    log_level: Option<LogLevel>,
}

struct OpenedSessionMeta {
    kind: StreamKind,
    epoch: u64,
    transport_gen: Uuid,
    gen_str: String,
    log_level: Option<LogLevel>,
    cancel: CancellationToken,
}

struct PendingOpen {
    epoch: u64,
    generation: String,
    join: JoinHandle<()>,
}

struct PreparedOpen {
    kind: StreamKind,
    epoch: u64,
    transport: RealtimeTransport,
    transport_gen: Uuid,
    opts: StreamOptions,
    log_level: Option<LogLevel>,
    gen_str: String,
    cancel: CancellationToken,
}

pub(crate) struct OpenFinished {
    pub(crate) kind: StreamKind,
    epoch: u64,
    generation: String,
    transport_gen: Uuid,
    log_level: Option<LogLevel>,
    cancel: CancellationToken,
    result: Result<StreamSource, core_api::ApiError>,
}

pub(crate) struct ManualOpenRequest {
    pub kind: StreamKind,
    pub epoch: u64,
    pub transport_gen: Uuid,
    pub gen_str: String,
    pub log_level: Option<LogLevel>,
    pub cancel: CancellationToken,
    prepared: PreparedOpen,
}

impl ManualOpenRequest {
    pub async fn run(&self) -> Result<StreamSource, core_api::ApiError> {
        open_stream_source(&self.prepared).await
    }
}

#[derive(Default)]
struct LogBuffer {
    entries: VecDeque<LogLine>,
    next_seq: u64,
    received_total: u64,
    evicted_oldest: u64,
    revision: u64,
}

pub(crate) struct StreamsRuntime {
    enabled: [bool; 3],
    log_level: Option<LogLevel>,
    log_flush_interval: Duration,
    last_auto_start_gen: [Option<String>; 3],
    active: [Option<ActiveStream>; 3],
    pending_opens: [Option<PendingOpen>; 3],
    open_tx: async_channel::Sender<OpenFinished>,
    open_rx: async_channel::Receiver<OpenFinished>,
    next_epoch: u64,
    epochs: [u64; 3],
    epoch_gate: Arc<Mutex<[u64; 3]>>,
    summaries: StreamsSnapshot,
    traffic_tx: watch::Sender<TrafficSnapshot>,
    memory_tx: watch::Sender<MemorySnapshot>,
    logs_tx: watch::Sender<LogSnapshot>,
    notice_tx: async_channel::Sender<StreamNotice>,
    notice_rx: async_channel::Receiver<StreamNotice>,
    log_buffer: Arc<Mutex<LogBuffer>>,
}

fn idx(kind: StreamKind) -> usize {
    match kind {
        StreamKind::Traffic => 0,
        StreamKind::Memory => 1,
        StreamKind::Logs => 2,
    }
}

fn publish_if_current<T: Clone>(
    gate: &Arc<Mutex<[u64; 3]>>,
    kind: StreamKind,
    epoch: u64,
    tx: &watch::Sender<T>,
    value: T,
) {
    let guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard[idx(kind)] == epoch {
        tx.send_replace(value);
    }
}

impl StreamsRuntime {
    pub fn new(log_flush_interval: Duration) -> (Self, StreamBusReceivers) {
        let (traffic_tx, traffic_rx) = watch::channel(TrafficSnapshot::default());
        let (memory_tx, memory_rx) = watch::channel(MemorySnapshot::default());
        let (logs_tx, logs_rx) = watch::channel(LogSnapshot::default());
        let (notice_tx, notice_rx) = async_channel::bounded(64);
        let (open_tx, open_rx) = async_channel::bounded(16);
        let runtime = Self {
            enabled: [false; 3],
            log_level: None,
            log_flush_interval: log_flush_interval.max(Duration::from_millis(10)),
            last_auto_start_gen: [None, None, None],
            active: [None, None, None],
            pending_opens: [None, None, None],
            open_tx,
            open_rx,
            next_epoch: 1,
            epochs: [0; 3],
            epoch_gate: Arc::new(Mutex::new([0; 3])),
            summaries: StreamsSnapshot::default(),
            traffic_tx,
            memory_tx,
            logs_tx,
            notice_tx,
            notice_rx: notice_rx.clone(),
            log_buffer: Arc::new(Mutex::new(LogBuffer::default())),
        };
        (
            runtime,
            StreamBusReceivers {
                traffic: traffic_rx,
                memory: memory_rx,
                logs: logs_rx,
                notices: notice_rx,
            },
        )
    }

    pub fn summary(&self, kind: StreamKind) -> StreamStateSummary {
        self.summaries.get(kind).clone()
    }

    pub fn active_count(&self) -> usize {
        self.active.iter().filter(|entry| entry.is_some()).count()
    }

    fn set_summary(&mut self, kind: StreamKind, summary: StreamStateSummary) {
        *self.summaries.get_mut(kind) = summary;
    }

    pub fn open_done_receiver(&self) -> async_channel::Receiver<OpenFinished> {
        self.open_rx.clone()
    }

    fn stop_active(&mut self, kind: StreamKind) {
        if let Some(entry) = self.active[idx(kind)].take() {
            entry.cancel.cancel();
            entry.join.abort();
        }
        if let Some(pending) = self.pending_opens[idx(kind)].take() {
            pending.join.abort();
        }
    }

    fn drop_stale_notices(&mut self) {
        let mut kept: Vec<StreamNotice> = Vec::with_capacity(16);
        for _ in 0..128 {
            match self.notice_rx.try_recv() {
                Ok(notice) => {
                    if notice.epoch == self.epochs[idx(notice.kind)] {
                        kept.push(notice);
                    }
                }
                Err(_) => break,
            }
        }
        for notice in kept {
            if let Err(async_channel::TrySendError::Full(notice)) = self.notice_tx.try_send(notice)
            {
                let _ = notice;
                break;
            }
        }
    }

    fn invalidate_session(&mut self, kind: StreamKind) -> u64 {
        self.stop_active(kind);
        self.next_epoch = self.next_epoch.saturating_add(1);
        let epoch = self.next_epoch;
        let i = idx(kind);
        self.epochs[i] = epoch;
        self.epoch_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())[i] = epoch;
        self.drop_stale_notices();
        epoch
    }

    fn clear_data_snapshot(
        &self,
        kind: StreamKind,
        gen_id: Option<String>,
        status: StreamConnectionStatus,
    ) {
        let epoch = self.epochs[idx(kind)];
        match kind {
            StreamKind::Traffic => {
                let mut snap = self.traffic_tx.borrow().clone();
                snap.epoch = epoch;
                snap.core_generation = gen_id;
                snap.status = status;
                snap.samples.clear();
                snap.up = 0;
                snap.down = 0;
                publish_if_current(&self.epoch_gate, kind, epoch, &self.traffic_tx, snap);
            }
            StreamKind::Memory => {
                let mut snap = self.memory_tx.borrow().clone();
                snap.epoch = epoch;
                snap.core_generation = gen_id;
                snap.status = status;
                snap.in_use = 0;
                snap.oslimit = 0;
                publish_if_current(&self.epoch_gate, kind, epoch, &self.memory_tx, snap);
            }
            StreamKind::Logs => {
                let mut snap = self.logs_tx.borrow().clone();
                snap.epoch = epoch;
                snap.core_generation = gen_id;
                snap.status = status;
                publish_if_current(&self.epoch_gate, kind, epoch, &self.logs_tx, snap);
            }
        }
    }

    pub fn enabled_config(&self) -> ([bool; 3], Option<LogLevel>) {
        (self.enabled, self.log_level)
    }

    pub fn restore_enabled_config(&mut self, enabled: [bool; 3], log_level: Option<LogLevel>) {
        self.enabled = enabled;
        self.log_level = log_level;
        self.last_auto_start_gen = [None, None, None];
    }

    pub fn enable_waiting(&mut self, kind: StreamKind, log_level: Option<LogLevel>) {
        if kind == StreamKind::Logs {
            self.log_level = log_level;
        }
        self.enabled[idx(kind)] = true;
        self.mark_waiting_for_core(kind);
        self.last_auto_start_gen[idx(kind)] = None;
    }

    pub fn set_enabled_off(&mut self, kind: StreamKind) {
        let i = idx(kind);
        self.enabled[i] = false;
        self.last_auto_start_gen[i] = None;
        self.invalidate_session(kind);
        let summary = StreamStateSummary {
            enabled: false,
            status: StreamConnectionStatus::Disabled,
            core_generation: None,
            dropped_frames: 0,
            invalid_frames: 0,
        };
        self.set_summary(kind, summary);
        self.clear_data_snapshot(kind, None, StreamConnectionStatus::Disabled);
    }

    pub fn mark_waiting_for_core(&mut self, kind: StreamKind) {
        let i = idx(kind);
        self.invalidate_session(kind);
        let enabled = self.enabled[i];
        let status = if enabled {
            StreamConnectionStatus::WaitingForCore
        } else {
            StreamConnectionStatus::Disabled
        };
        let summary = StreamStateSummary {
            enabled,
            status: status.clone(),
            core_generation: None,
            dropped_frames: 0,
            invalid_frames: 0,
        };
        self.set_summary(kind, summary);
        self.clear_data_snapshot(kind, None, status);
    }

    fn prepare_open(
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

    fn install_opened_source(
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

    fn record_open_error(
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

    pub(crate) fn begin_manual_open(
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

    pub(crate) fn complete_manual_open(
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

    pub fn clear_logs(&mut self) {
        {
            let mut buf = self
                .log_buffer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            buf.entries.clear();
            buf.revision = buf.revision.saturating_add(1);
        }
        let summary = self.summary(StreamKind::Logs);
        let mut snap = self.logs_tx.borrow().clone();
        snap.epoch = self.epochs[idx(StreamKind::Logs)];
        snap.entries.clear();
        snap.status = summary.status;
        publish_if_current(
            &self.epoch_gate,
            StreamKind::Logs,
            self.epochs[idx(StreamKind::Logs)],
            &self.logs_tx,
            snap,
        );
    }

    pub fn apply_notice(&mut self, notice: StreamNotice) -> bool {
        let i = idx(notice.kind);
        if notice.epoch != self.epochs[i] {
            return false;
        }
        if notice.summary.enabled {
            if !self.enabled[i] {
                return false;
            }
            let session_matches = self.active[i].as_ref().is_some_and(|active| {
                active.epoch == notice.epoch
                    && notice.summary.core_generation.as_deref() == Some(active.generation.as_str())
            });
            if !session_matches {
                return false;
            }
        } else if !matches!(
            notice.summary.status,
            StreamConnectionStatus::Disabled | StreamConnectionStatus::Cancelled
        ) {
            return false;
        }

        if notice.summary != *self.summaries.get(notice.kind) {
            self.set_summary(notice.kind, notice.summary);
            return true;
        }
        false
    }

    pub fn stop_all(&mut self, status: StreamConnectionStatus) {
        self.enabled = [false; 3];
        self.last_auto_start_gen = [None, None, None];
        for kind in StreamKind::ALL {
            self.invalidate_session(kind);
            let summary = StreamStateSummary {
                enabled: false,
                status: status.clone(),
                core_generation: None,
                dropped_frames: 0,
                invalid_frames: 0,
            };
            self.set_summary(kind, summary);
            self.clear_data_snapshot(kind, None, status.clone());
        }
    }

    #[cfg(test)]
    pub(crate) fn push_test_notice(&self, notice: StreamNotice) {
        let _ = self.notice_tx.try_send(notice);
    }

    #[cfg(test)]
    pub(crate) fn current_epoch_for_test(&self, kind: StreamKind) -> u64 {
        self.epochs[idx(kind)]
    }

    #[cfg(test)]
    pub(crate) fn pending_notice_count_for_test(&self) -> usize {
        self.notice_rx.len()
    }

    #[cfg(test)]
    pub(crate) fn take_next_notice_for_test(&self) -> Option<StreamNotice> {
        self.notice_rx.try_recv().ok()
    }

    #[cfg(test)]
    pub(crate) fn traffic_snapshot_for_test(&self) -> TrafficSnapshot {
        self.traffic_tx.borrow().clone()
    }
}

impl Drop for StreamsRuntime {
    fn drop(&mut self) {
        for entry in self.active.iter_mut().flatten() {
            entry.cancel.cancel();
            entry.join.abort();
        }
        for pending in self.pending_opens.iter_mut().flatten() {
            pending.join.abort();
        }
    }
}

fn open_epoch_is_current(gate: &Arc<Mutex<[u64; 3]>>, kind: StreamKind, epoch: u64) -> bool {
    gate.lock().unwrap_or_else(|p| p.into_inner())[idx(kind)] == epoch
}

async fn send_open_finished(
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

async fn open_stream_source(prepared: &PreparedOpen) -> Result<StreamSource, core_api::ApiError> {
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

pub(crate) enum StreamSource {
    Traffic(RealtimeStream<TrafficSample>),
    Memory(RealtimeStream<MemorySample>),
    Logs(RealtimeStream<core_api::LogEntry>),
}

fn source_status(source: &StreamSource) -> StreamStatus {
    match source {
        StreamSource::Traffic(s) => s.status(),
        StreamSource::Memory(s) => s.status(),
        StreamSource::Logs(s) => s.status(),
    }
}

fn map_stream_status(status: StreamStatus, secret: &str) -> StreamConnectionStatus {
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

fn emit_notice_if_current(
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

struct PumpCommon {
    kind: StreamKind,
    epoch: u64,
    epoch_gate: Arc<Mutex<[u64; 3]>>,
    gen_uuid: Uuid,
    gen_str: String,
    cancel: CancellationToken,
    notice_tx: async_channel::Sender<StreamNotice>,
    notice_rx: async_channel::Receiver<StreamNotice>,
    secret: String,
}

async fn run_traffic_pump(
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

async fn run_memory_pump(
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

type LogFlushKey = (u64, u64, u64, StreamConnectionStatus);

fn log_flush_is_dirty(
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

async fn run_logs_pump(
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

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(epoch: u64, attempt: u32) -> StreamNotice {
        StreamNotice {
            kind: StreamKind::Traffic,
            epoch,
            summary: StreamStateSummary {
                enabled: true,
                status: StreamConnectionStatus::Reconnecting {
                    attempt: (attempt % 100) + 1,
                    error: None,
                },
                core_generation: None,
                dropped_frames: 0,
                invalid_frames: 0,
            },
        }
    }

    #[test]
    fn stale_epoch_notice_emission_is_rejected_after_stop() {
        let (mut rt, _bus) = StreamsRuntime::new(Duration::from_millis(40));
        let stale_epoch = rt.current_epoch_for_test(StreamKind::Traffic);
        assert!(emit_notice_if_current(
            &rt.epoch_gate,
            StreamKind::Traffic,
            stale_epoch,
            &rt.notice_tx,
            &rt.notice_rx,
            notice(stale_epoch, 1),
        ));

        rt.set_enabled_off(StreamKind::Traffic);
        assert_eq!(rt.pending_notice_count_for_test(), 0);
        assert!(!emit_notice_if_current(
            &rt.epoch_gate,
            StreamKind::Traffic,
            stale_epoch,
            &rt.notice_tx,
            &rt.notice_rx,
            notice(stale_epoch, 2),
        ));
        assert_eq!(rt.pending_notice_count_for_test(), 0);
        assert_eq!(
            rt.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Disabled
        );

        let current_epoch = rt.current_epoch_for_test(StreamKind::Traffic);
        assert_ne!(stale_epoch, current_epoch);
        assert!(emit_notice_if_current(
            &rt.epoch_gate,
            StreamKind::Traffic,
            current_epoch,
            &rt.notice_tx,
            &rt.notice_rx,
            notice(current_epoch, 3),
        ));
        assert_eq!(rt.pending_notice_count_for_test(), 1);
    }

    #[test]
    fn concurrent_stale_pump_cannot_enqueue_after_stop_returns() {
        for _ in 0..25 {
            let (mut rt, _bus) = StreamsRuntime::new(Duration::from_millis(40));
            let stale_epoch = rt.current_epoch_for_test(StreamKind::Traffic);
            let gate = Arc::clone(&rt.epoch_gate);
            let tx = rt.notice_tx.clone();
            let rx = rt.notice_rx.clone();

            let pump = std::thread::spawn(move || {
                for attempt in 0..2_000u32 {
                    emit_notice_if_current(
                        &gate,
                        StreamKind::Traffic,
                        stale_epoch,
                        &tx,
                        &rx,
                        notice(stale_epoch, attempt),
                    );
                }
            });

            for _ in 0..100_000 {
                if !rt.notice_rx.is_empty() {
                    break;
                }
                std::thread::yield_now();
            }
            rt.set_enabled_off(StreamKind::Traffic);
            assert_eq!(rt.pending_notice_count_for_test(), 0);
            pump.join().unwrap();
            assert_eq!(rt.pending_notice_count_for_test(), 0);
            assert_eq!(
                rt.summary(StreamKind::Traffic).status,
                StreamConnectionStatus::Disabled
            );
        }
    }
}

#[cfg(test)]
mod wp06_stream_tests {
    use super::*;
    use crate::snapshot::StreamConnectionStatus;

    fn status_heap_parts(status: &StreamConnectionStatus) -> (usize, usize, usize) {
        match status {
            StreamConnectionStatus::Reconnecting {
                error: Some(text), ..
            } => (text.as_ptr() as usize, text.capacity(), text.len()),
            other => panic!("expected reconnecting status with error, got {other:?}"),
        }
    }

    #[test]
    fn log_flush_borrowed_dirty_compare_is_zero_allocation() {
        let long_error = || "ws reconnect error detail with heap text ".repeat(512);
        let last: LogFlushKey = (
            11,
            4,
            2,
            StreamConnectionStatus::Reconnecting {
                attempt: 3,
                error: Some(long_error()),
            },
        );
        let same_status = StreamConnectionStatus::Reconnecting {
            attempt: 3,
            error: Some(long_error()),
        };
        let changed_status = StreamConnectionStatus::Reconnecting {
            attempt: 4,
            error: Some("different error".to_string()),
        };

        // Compare by borrowed content across distinct heap buffers, and prove the hot-path check
        // never mutates or reallocates the caller's buffers (pointer/capacity identity unchanged).
        let equal_content_other_heap = StreamConnectionStatus::Reconnecting {
            attempt: 3,
            error: Some(long_error()),
        };
        assert_ne!(
            status_heap_parts(&last.3).0,
            status_heap_parts(&equal_content_other_heap).0
        );
        assert!(!log_flush_is_dirty(
            Some(&last),
            11,
            4,
            2,
            &equal_content_other_heap
        ));

        let before_last = status_heap_parts(&last.3);
        let before_same = status_heap_parts(&same_status);
        for _ in 0..10_000 {
            assert!(!log_flush_is_dirty(Some(&last), 11, 4, 2, &same_status));
            assert!(log_flush_is_dirty(Some(&last), 12, 4, 2, &same_status));
            assert!(log_flush_is_dirty(Some(&last), 11, 5, 2, &same_status));
            assert!(log_flush_is_dirty(Some(&last), 11, 4, 3, &same_status));
            assert!(log_flush_is_dirty(Some(&last), 11, 4, 2, &changed_status));
            assert!(!log_flush_is_dirty(
                Some(&last),
                11,
                4,
                2,
                &equal_content_other_heap
            ));
        }
        assert_eq!(status_heap_parts(&last.3), before_last);
        assert_eq!(status_heap_parts(&same_status), before_same);
        assert!(log_flush_is_dirty(None, 11, 4, 2, &same_status));
    }

    fn err_open(kind: StreamKind, epoch: u64, cancel: CancellationToken) -> OpenFinished {
        OpenFinished {
            kind,
            epoch,
            generation: format!("g-{epoch}"),
            transport_gen: Uuid::new_v4(),
            log_level: None,
            cancel,
            result: Err(core_api::ApiError::new(core_api::ApiErrorKind::Timeout)),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn open_queue_overflow_drops_only_stale_and_preserves_live_pending() {
        let (mut rt, _bus) = StreamsRuntime::new(Duration::from_millis(40));
        rt.epochs = [100, 200, 300];
        *rt.epoch_gate.lock().unwrap() = [100, 200, 300];
        rt.enabled = [true, true, true];

        let mem_token = CancellationToken::new();
        rt.open_tx
            .try_send(err_open(StreamKind::Memory, 200, mem_token.clone()))
            .unwrap();
        let mut stale_tokens = Vec::new();
        let kinds = [StreamKind::Traffic, StreamKind::Memory, StreamKind::Logs];
        for i in 0..15u64 {
            let kind = kinds[(i as usize) % 3];
            let token = CancellationToken::new();
            stale_tokens.push(token.clone());
            rt.open_tx
                .try_send(err_open(kind, 9_000 + i, token))
                .unwrap();
        }
        assert_eq!(rt.open_rx.len(), 16);
        rt.pending_opens[1] = Some(PendingOpen {
            epoch: 200,
            generation: "g-mem".to_string(),
            join: tokio::spawn(async {}),
        });
        rt.last_auto_start_gen[1] = Some("g-mem".to_string());

        rt.pending_opens[0] = Some(PendingOpen {
            epoch: 100,
            generation: "g-traffic".to_string(),
            join: tokio::spawn(async {}),
        });
        rt.last_auto_start_gen[0] = Some("g-traffic".to_string());

        // Stale completion offered to producer side is cancelled immediately without enqueueing.
        let stale_extra = CancellationToken::new();
        send_open_finished(
            &rt.open_tx,
            &rt.open_rx,
            &rt.epoch_gate,
            err_open(StreamKind::Traffic, 55, stale_extra.clone()),
        )
        .await;
        assert!(stale_extra.is_cancelled());
        assert_eq!(rt.open_rx.len(), 16);

        let traffic_token = CancellationToken::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            send_open_finished(
                &rt.open_tx,
                &rt.open_rx,
                &rt.epoch_gate,
                err_open(StreamKind::Traffic, 100, traffic_token.clone()),
            ),
        )
        .await
        .expect("overflow send must not block");

        assert_eq!(rt.open_rx.len(), 2, "only current completions remain");
        assert!(
            !mem_token.is_cancelled(),
            "live Memory completion preserved"
        );
        assert!(
            !traffic_token.is_cancelled(),
            "new Traffic completion preserved"
        );
        assert!(stale_tokens.iter().all(CancellationToken::is_cancelled));

        let mut handled = 0;
        while let Ok(open) = rt.open_rx.try_recv() {
            if rt.complete_open(open, "secret") {
                handled += 1;
            }
        }
        assert_eq!(handled, 2);
        assert!(rt.pending_opens.iter().all(Option::is_none));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn automatic_streams_start_after_sixteen_stale_completions_backlog() {
        let secret = "wp06-overflow-secret";
        let ws = crate::tests_p2::WsTestServer::spawn(secret, false).await;
        let (mut rt, _bus) = StreamsRuntime::new(Duration::from_millis(40));
        rt.enable_waiting(StreamKind::Traffic, None);
        rt.enable_waiting(StreamKind::Memory, None);

        let mut stale_tokens = Vec::new();
        let kinds = [StreamKind::Traffic, StreamKind::Memory, StreamKind::Logs];
        for i in 0..16u64 {
            let token = CancellationToken::new();
            stale_tokens.push(token.clone());
            rt.open_tx
                .try_send(err_open(kinds[(i as usize) % 3], 9_000 + i, token))
                .unwrap();
        }
        assert_eq!(rt.open_rx.len(), 16);

        let gen_uuid = Uuid::new_v4();
        let gen_str = gen_uuid.to_string();
        let transport = RealtimeTransport::Local(
            core_api::LocalTransport::new(ws.port, secret)
                .unwrap()
                .with_core_generation(gen_uuid),
        );
        rt.reconcile_with_core(
            Some((gen_uuid, gen_str.clone())),
            Some(transport),
            StreamOptions::default(),
        );

        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                if rt.active_count() == 2 && rt.pending_opens.iter().all(Option::is_none) {
                    break;
                }
                match tokio::time::timeout(Duration::from_secs(3), rt.open_rx.recv()).await {
                    Ok(Ok(open)) => {
                        rt.complete_open(open, secret);
                    }
                    _ => panic!("open completion missing or blocked during overflow recovery"),
                }
            }
        })
        .await
        .expect("automatic streams recover after >16 stale completion backlog");

        assert_eq!(rt.active_count(), 2);
        for kind in [StreamKind::Traffic, StreamKind::Memory] {
            let summary = rt.summary(kind);
            assert_eq!(summary.status, StreamConnectionStatus::Connected);
            assert_eq!(summary.core_generation.as_deref(), Some(gen_str.as_str()));
        }
        assert!(stale_tokens.iter().all(CancellationToken::is_cancelled));
        assert!(!ws.conns_for("/traffic").is_empty());
        assert!(!ws.conns_for("/memory").is_empty());
        rt.stop_all(StreamConnectionStatus::Cancelled);
    }
}
