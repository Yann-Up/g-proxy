//! Per-stream bounded event buffering: traffic/memory keep only the newest frame, logs keep a
//! bounded queue dropping the oldest frame on overflow while accumulating a drop counter.

use std::collections::VecDeque;

use crate::types::{EventStreamKind, ServiceEvent, StreamEndReason};

pub const DEFAULT_LOG_STREAM_CAPACITY: usize = 256;
pub const MAX_LOG_STREAM_CAPACITY: usize = 4096;

#[derive(Debug, Clone)]
pub struct EventStreamBuffer {
    kind: EventStreamKind,
    capacity: usize,
    items: VecDeque<ServiceEvent>,
    dropped_oldest: u64,
    closed_reason: Option<StreamEndReason>,
}

impl EventStreamBuffer {
    pub fn new(kind: EventStreamKind, log_capacity: usize) -> Self {
        let capacity = match kind {
            EventStreamKind::Traffic | EventStreamKind::Memory => 1,
            EventStreamKind::Logs => log_capacity.clamp(1, MAX_LOG_STREAM_CAPACITY),
        };
        Self {
            kind,
            capacity,
            items: VecDeque::new(),
            dropped_oldest: 0,
            closed_reason: None,
        }
    }

    pub fn for_kind(kind: EventStreamKind) -> Self {
        Self::new(kind, DEFAULT_LOG_STREAM_CAPACITY)
    }

    pub fn kind(&self) -> EventStreamKind {
        self.kind
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn dropped_oldest(&self) -> u64 {
        self.dropped_oldest
    }

    pub fn closed_reason(&self) -> Option<StreamEndReason> {
        self.closed_reason
    }

    pub fn push(&mut self, event: ServiceEvent) -> bool {
        if self.closed_reason.is_some() {
            return false;
        }
        if event.stream_kind() != Some(self.kind) {
            return false;
        }
        if self.kind != EventStreamKind::Logs {
            if !self.items.is_empty() {
                self.items.clear();
                self.dropped_oldest = self.dropped_oldest.saturating_add(1);
            }
            self.items.push_back(event);
            return true;
        }
        while self.items.len() >= self.capacity {
            if self.items.pop_front().is_none() {
                break;
            }
            self.dropped_oldest = self.dropped_oldest.saturating_add(1);
        }
        self.items.push_back(event);
        true
    }

    pub fn pop(&mut self) -> Option<ServiceEvent> {
        self.items.pop_front()
    }

    pub fn pop_latest(&mut self) -> Option<ServiceEvent> {
        if self.kind == EventStreamKind::Logs {
            self.items.pop_back()
        } else {
            let latest = self.items.pop_back();
            self.items.clear();
            latest
        }
    }

    pub fn close(&mut self, reason: StreamEndReason) {
        if self.closed_reason.is_none() {
            self.closed_reason = Some(reason);
        }
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn end_event(&self) -> Option<ServiceEvent> {
        self.closed_reason
            .map(|reason| ServiceEvent::StreamEnded { reason })
    }
}
