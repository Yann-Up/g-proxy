use super::*;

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

    pub fn set_summary(&mut self, kind: StreamKind, summary: StreamStateSummary) {
        *self.summaries.get_mut(kind) = summary;
    }

    pub fn open_done_receiver(&self) -> async_channel::Receiver<OpenFinished> {
        self.open_rx.clone()
    }

    pub fn stop_active(&mut self, kind: StreamKind) {
        if let Some(entry) = self.active[idx(kind)].take() {
            entry.cancel.cancel();
            entry.join.abort();
        }
        if let Some(pending) = self.pending_opens[idx(kind)].take() {
            pending.join.abort();
        }
    }

    pub fn drop_stale_notices(&mut self) {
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

    pub fn invalidate_session(&mut self, kind: StreamKind) -> u64 {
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

    pub fn clear_data_snapshot(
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
    pub fn push_test_notice(&self, notice: StreamNotice) {
        let _ = self.notice_tx.try_send(notice);
    }

    #[cfg(test)]
    pub fn current_epoch_for_test(&self, kind: StreamKind) -> u64 {
        self.epochs[idx(kind)]
    }

    #[cfg(test)]
    pub fn pending_notice_count_for_test(&self) -> usize {
        self.notice_rx.len()
    }

    #[cfg(test)]
    pub fn take_next_notice_for_test(&self) -> Option<StreamNotice> {
        self.notice_rx.try_recv().ok()
    }

    #[cfg(test)]
    pub fn traffic_snapshot_for_test(&self) -> TrafficSnapshot {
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
