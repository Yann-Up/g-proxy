use super::*;

#[derive(Clone)]
pub struct StreamNotice {
    pub kind: StreamKind,
    pub epoch: u64,
    pub summary: StreamStateSummary,
}

pub struct StreamBusReceivers {
    pub traffic: watch::Receiver<TrafficSnapshot>,
    pub memory: watch::Receiver<MemorySnapshot>,
    pub logs: watch::Receiver<LogSnapshot>,
    pub notices: async_channel::Receiver<StreamNotice>,
}

pub struct ActiveStream {
    pub generation: String,
    pub epoch: u64,
    pub cancel: CancellationToken,
    pub join: JoinHandle<()>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub log_level: Option<LogLevel>,
}

pub struct OpenedSessionMeta {
    pub kind: StreamKind,
    pub epoch: u64,
    pub transport_gen: Uuid,
    pub gen_str: String,
    pub log_level: Option<LogLevel>,
    pub cancel: CancellationToken,
}

pub struct PendingOpen {
    pub epoch: u64,
    pub generation: String,
    pub join: JoinHandle<()>,
}

pub struct PreparedOpen {
    pub kind: StreamKind,
    pub epoch: u64,
    pub transport: RealtimeTransport,
    pub transport_gen: Uuid,
    pub opts: StreamOptions,
    pub log_level: Option<LogLevel>,
    pub gen_str: String,
    pub cancel: CancellationToken,
}

pub struct OpenFinished {
    pub(crate) kind: StreamKind,
    pub epoch: u64,
    pub generation: String,
    pub transport_gen: Uuid,
    pub log_level: Option<LogLevel>,
    pub cancel: CancellationToken,
    pub result: Result<StreamSource, core_api::ApiError>,
}

pub struct ManualOpenRequest {
    pub kind: StreamKind,
    pub epoch: u64,
    pub transport_gen: Uuid,
    pub gen_str: String,
    pub log_level: Option<LogLevel>,
    pub cancel: CancellationToken,
    pub prepared: PreparedOpen,
}

impl ManualOpenRequest {
    pub async fn run(&self) -> Result<StreamSource, core_api::ApiError> {
        open_stream_source(&self.prepared).await
    }
}

#[derive(Default)]
pub struct LogBuffer {
    pub entries: VecDeque<LogLine>,
    pub next_seq: u64,
    pub received_total: u64,
    pub evicted_oldest: u64,
    pub revision: u64,
}

pub struct StreamsRuntime {
    pub enabled: [bool; 3],
    pub log_level: Option<LogLevel>,
    pub log_flush_interval: Duration,
    pub last_auto_start_gen: [Option<String>; 3],
    pub active: [Option<ActiveStream>; 3],
    pub pending_opens: [Option<PendingOpen>; 3],
    pub open_tx: async_channel::Sender<OpenFinished>,
    pub open_rx: async_channel::Receiver<OpenFinished>,
    pub next_epoch: u64,
    pub epochs: [u64; 3],
    pub epoch_gate: Arc<Mutex<[u64; 3]>>,
    pub summaries: StreamsSnapshot,
    pub traffic_tx: watch::Sender<TrafficSnapshot>,
    pub memory_tx: watch::Sender<MemorySnapshot>,
    pub logs_tx: watch::Sender<LogSnapshot>,
    pub notice_tx: async_channel::Sender<StreamNotice>,
    pub notice_rx: async_channel::Receiver<StreamNotice>,
    pub log_buffer: Arc<Mutex<LogBuffer>>,
}

pub fn idx(kind: StreamKind) -> usize {
    match kind {
        StreamKind::Traffic => 0,
        StreamKind::Memory => 1,
        StreamKind::Logs => 2,
    }
}

pub fn publish_if_current<T: Clone>(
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
