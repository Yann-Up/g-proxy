pub const MAX_LOG_ENTRIES: usize = 2000;

pub const TRAFFIC_SAMPLE_CAPACITY: usize = 60;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VisibilitySnapshot {
    pub connections_page_visible: bool,
    pub window_visible: bool,
    pub connection_polling: bool,
    pub polls_completed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamKind {
    Traffic,
    Memory,
    Logs,
}

impl StreamKind {
    pub const ALL: [Self; 3] = [Self::Traffic, Self::Memory, Self::Logs];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Traffic => "traffic",
            Self::Memory => "memory",
            Self::Logs => "logs",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StreamConnectionStatus {
    #[default]
    Disabled,
    WaitingForCore,
    Connecting,
    Connected,
    Reconnecting {
        attempt: u32,
        error: Option<String>,
    },
    Closed {
        error: Option<String>,
    },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamStateSummary {
    pub enabled: bool,
    pub status: StreamConnectionStatus,
    pub core_generation: Option<String>,
    pub dropped_frames: u64,
    pub invalid_frames: u64,
}

impl Default for StreamStateSummary {
    fn default() -> Self {
        Self {
            enabled: false,
            status: StreamConnectionStatus::Disabled,
            core_generation: None,
            dropped_frames: 0,
            invalid_frames: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamsSnapshot {
    pub traffic: StreamStateSummary,
    pub memory: StreamStateSummary,
    pub logs: StreamStateSummary,
}

impl StreamsSnapshot {
    pub fn get(&self, kind: StreamKind) -> &StreamStateSummary {
        match kind {
            StreamKind::Traffic => &self.traffic,
            StreamKind::Memory => &self.memory,
            StreamKind::Logs => &self.logs,
        }
    }

    pub fn get_mut(&mut self, kind: StreamKind) -> &mut StreamStateSummary {
        match kind {
            StreamKind::Traffic => &mut self.traffic,
            StreamKind::Memory => &mut self.memory,
            StreamKind::Logs => &mut self.logs,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TrafficSnapshot {
    pub epoch: u64,
    pub core_generation: Option<String>,
    pub status: StreamConnectionStatus,
    pub samples: Vec<(f64, f64)>,
    pub up: u64,
    pub down: u64,
    pub dropped_samples: u64,
    pub invalid_frames: u64,
    pub total_samples: u64,
}

impl Default for TrafficSnapshot {
    fn default() -> Self {
        Self {
            epoch: 0,
            core_generation: None,
            status: StreamConnectionStatus::Disabled,
            samples: Vec::new(),
            up: 0,
            down: 0,
            dropped_samples: 0,
            invalid_frames: 0,
            total_samples: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemorySnapshot {
    pub epoch: u64,
    pub core_generation: Option<String>,
    pub status: StreamConnectionStatus,
    pub in_use: u64,
    pub oslimit: u64,
    pub dropped_samples: u64,
    pub invalid_frames: u64,
    pub total_samples: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub seq: u64,
    pub log_type: String,
    pub payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSnapshot {
    pub epoch: u64,
    pub core_generation: Option<String>,
    pub status: StreamConnectionStatus,
    pub entries: Vec<LogLine>,
    pub capacity: usize,
    pub evicted_oldest: u64,
    pub dropped_frames: u64,
    pub invalid_frames: u64,
    pub received_total: u64,
}

impl Default for LogSnapshot {
    fn default() -> Self {
        Self {
            epoch: 0,
            core_generation: None,
            status: StreamConnectionStatus::Disabled,
            entries: Vec::new(),
            capacity: MAX_LOG_ENTRIES,
            evicted_oldest: 0,
            dropped_frames: 0,
            invalid_frames: 0,
            received_total: 0,
        }
    }
}

impl LogSnapshot {
    pub fn total_dropped(&self) -> u64 {
        self.evicted_oldest.saturating_add(self.dropped_frames)
    }
}
