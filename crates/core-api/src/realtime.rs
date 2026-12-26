use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::watch;
use tokio_tungstenite::MaybeTlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
pub use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{ApiError, ApiErrorKind, bounded_summary, redact_text};
use crate::rest;
use crate::transport::local::LocalTransport;
use crate::types::{GenerationEvent, LogEntry, LogLevel, MemorySample, TrafficSample};

pub const DEFAULT_MAX_WS_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_WS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_LOG_CHANNEL_CAPACITY: usize = 256;
pub const MAX_CHANNEL_CAPACITY: usize = 4096;
pub const MAX_LOG_PAYLOAD_CHARS: usize = 16 * 1024;
const MAX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const RECONNECT_RESET_AFTER: Duration = Duration::from_secs(30);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_attempts: Option<u32>,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_backoff: INITIAL_BACKOFF,
            max_backoff: MAX_BACKOFF,
            max_attempts: None,
        }
    }
}

impl ReconnectPolicy {
    pub fn new(initial_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            initial_backoff,
            max_backoff,
            max_attempts: None,
        }
        .normalized()
    }

    pub fn with_max_attempts(mut self, max_attempts: Option<u32>) -> Self {
        self.max_attempts = max_attempts.map(|n| n.max(1));
        self
    }

    pub fn backoff_for_attempt(&self, attempt: u32) -> Duration {
        let policy = self.clone().normalized();
        let shift = attempt.saturating_sub(1).min(10);
        let factor = 1u128 << shift;
        let millis = (policy.initial_backoff.as_millis().saturating_mul(factor))
            .min(policy.max_backoff.as_millis());
        Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX))
    }

    fn normalized(self) -> Self {
        let initial = self
            .initial_backoff
            .clamp(Duration::from_secs(1), Duration::from_secs(10));
        let max = self
            .max_backoff
            .max(initial)
            .clamp(Duration::from_secs(1), Duration::from_secs(10));
        Self {
            initial_backoff: initial,
            max_backoff: max,
            max_attempts: self.max_attempts.map(|n| n.max(1)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StreamOptions {
    pub max_message_bytes: usize,
    pub handshake_timeout: Duration,
    pub read_timeout: Option<Duration>,
    pub reconnect: ReconnectPolicy,
    pub channel_capacity: usize,
    pub cancellation: Option<CancellationToken>,
}

impl Default for StreamOptions {
    fn default() -> Self {
        Self {
            max_message_bytes: DEFAULT_MAX_WS_MESSAGE_BYTES,
            handshake_timeout: Duration::from_secs(5),
            read_timeout: None,
            reconnect: ReconnectPolicy::default(),
            channel_capacity: DEFAULT_LOG_CHANNEL_CAPACITY,
            cancellation: None,
        }
    }
}

impl StreamOptions {
    pub fn with_max_message_bytes(mut self, max_bytes: usize) -> Self {
        self.max_message_bytes = max_bytes;
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    pub fn with_read_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.read_timeout = timeout;
        self
    }

    pub fn with_reconnect_policy(mut self, reconnect: ReconnectPolicy) -> Self {
        self.reconnect = reconnect;
        self
    }

    pub fn with_channel_capacity(mut self, capacity: usize) -> Self {
        self.channel_capacity = capacity;
        self
    }

    pub fn with_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    pub(crate) fn normalized(self) -> Self {
        let handshake_timeout = if self.handshake_timeout.is_zero() {
            Duration::from_millis(1)
        } else {
            self.handshake_timeout.min(MAX_HANDSHAKE_TIMEOUT)
        };
        let read_timeout = self.read_timeout.map(|d| d.max(Duration::from_millis(1)));
        Self {
            max_message_bytes: self.max_message_bytes.clamp(16, MAX_WS_MESSAGE_BYTES),
            handshake_timeout,
            read_timeout,
            reconnect: self.reconnect.normalized(),
            channel_capacity: self.channel_capacity.clamp(1, MAX_CHANNEL_CAPACITY),
            cancellation: self.cancellation,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamStatus {
    Connected,
    Reconnecting {
        attempt: u32,
        retry_in: Duration,
        error: ApiError,
    },
    Closed {
        error: Option<ApiError>,
    },
    Cancelled,
}

pub struct RealtimeStream<T> {
    pub(crate) core_generation: Uuid,
    pub(crate) receiver: async_channel::Receiver<GenerationEvent<T>>,
    pub(crate) status: watch::Receiver<StreamStatus>,
    pub(crate) cancel: CancellationToken,
    pub(crate) dropped: Arc<AtomicU64>,
    pub(crate) invalid_frames: Arc<AtomicU64>,
}

impl<T> fmt::Debug for RealtimeStream<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealtimeStream")
            .field("core_generation", &self.core_generation)
            .field("status", &self.status.borrow())
            .field("dropped_count", &self.dropped_count())
            .field("invalid_frame_count", &self.invalid_frame_count())
            .finish()
    }
}

impl<T> RealtimeStream<T> {
    pub fn core_generation(&self) -> Uuid {
        self.core_generation
    }

    pub fn receiver(&self) -> async_channel::Receiver<GenerationEvent<T>> {
        self.receiver.clone()
    }

    pub fn try_recv(&self) -> Result<GenerationEvent<T>, async_channel::TryRecvError> {
        loop {
            let event = self.receiver.try_recv()?;
            if event.core_generation == self.core_generation {
                return Ok(event);
            }
        }
    }

    pub async fn recv(&self) -> Option<GenerationEvent<T>> {
        loop {
            let event = self.receiver.recv().await.ok()?;
            if event.core_generation == self.core_generation {
                return Some(event);
            }
        }
    }

    /// Returns `None` immediately if `current_core_generation` does not match this stream's
    /// generation; otherwise awaits the next event for this stream.
    pub async fn recv_for(&self, current_core_generation: Uuid) -> Option<GenerationEvent<T>> {
        if current_core_generation != self.core_generation {
            return None;
        }
        self.recv().await
    }

    pub fn status(&self) -> StreamStatus {
        self.status.borrow().clone()
    }

    pub fn watch_status(&self) -> watch::Receiver<StreamStatus> {
        self.status.clone()
    }

    /// Messages evicted before delivery: for logs this is queue overflow loss; for latest-only
    /// traffic/memory streams this is the count of superseded samples replaced in the slot.
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Atomically reads and resets the dropped/replaced counter for periodic UI batching.
    pub fn take_dropped_count(&self) -> u64 {
        self.dropped.swap(0, Ordering::Relaxed)
    }

    pub fn invalid_frame_count(&self) -> u64 {
        self.invalid_frames.load(Ordering::Relaxed)
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn belongs_to(&self, core_generation: Uuid) -> bool {
        self.core_generation == core_generation
    }

    /// Cancels this stream only when `obsolete_generation` is its own core generation.
    pub fn cancel_for_generation(&self, obsolete_generation: Uuid) -> bool {
        if self.core_generation == obsolete_generation {
            self.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }
}

impl<T> Drop for RealtimeStream<T> {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

type WsStreamType = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
type Decoder<T> = Arc<dyn Fn(&[u8]) -> Result<Option<T>, ()> + Send + Sync>;

impl LocalTransport {
    pub async fn traffic_stream(&self) -> Result<RealtimeStream<TrafficSample>, ApiError> {
        self.traffic_stream_with_options(StreamOptions::default())
            .await
    }

    pub async fn traffic_stream_with_options(
        &self,
        options: StreamOptions,
    ) -> Result<RealtimeStream<TrafficSample>, ApiError> {
        self.start_stream(&rest::traffic_path(), "", options, true, |bytes| {
            serde_json::from_slice::<TrafficSample>(bytes)
                .map(Some)
                .map_err(|_| ())
        })
        .await
    }

    pub async fn memory_stream(&self) -> Result<RealtimeStream<MemorySample>, ApiError> {
        self.memory_stream_with_options(StreamOptions::default())
            .await
    }

    pub async fn memory_stream_with_options(
        &self,
        options: StreamOptions,
    ) -> Result<RealtimeStream<MemorySample>, ApiError> {
        self.start_stream(&rest::memory_path(), "", options, true, |bytes| {
            serde_json::from_slice::<MemorySample>(bytes)
                .map(Some)
                .map_err(|_| ())
        })
        .await
    }

    pub async fn logs_stream(&self, level: LogLevel) -> Result<RealtimeStream<LogEntry>, ApiError> {
        self.logs_stream_with_options(Some(level), StreamOptions::default())
            .await
    }

    pub async fn logs_stream_with_options(
        &self,
        level: Option<LogLevel>,
        options: StreamOptions,
    ) -> Result<RealtimeStream<LogEntry>, ApiError> {
        let secret = self.secret.clone();
        self.start_stream(
            &rest::logs_path(),
            &rest::logs_query(level),
            options,
            false,
            move |bytes| {
                serde_json::from_slice::<LogEntry>(bytes)
                    .map(|entry| {
                        let payload =
                            redact_text(&entry.payload, &[secret.as_str()], MAX_LOG_PAYLOAD_CHARS);
                        Some(
                            LogEntry {
                                log_type: entry.log_type,
                                payload,
                            }
                            .bounded(MAX_LOG_PAYLOAD_CHARS),
                        )
                    })
                    .map_err(|_| ())
            },
        )
        .await
    }

    async fn start_stream<T, F>(
        &self,
        path: &str,
        query: &str,
        options: StreamOptions,
        latest_only: bool,
        decode: F,
    ) -> Result<RealtimeStream<T>, ApiError>
    where
        T: Send + 'static,
        F: Fn(&[u8]) -> Result<Option<T>, ()> + Send + Sync + 'static,
    {
        let ws_url = rest::websocket_url(&self.base_url, path, query)
            .map_err(|e| e.with_core_generation(self.core_generation))?;
        let options = options.normalized();
        let cancel = match &options.cancellation {
            Some(parent) => parent.child_token(),
            None => CancellationToken::new(),
        };
        let ws = connect_socket(
            &ws_url,
            &self.secret,
            &options,
            &cancel,
            self.core_generation,
        )
        .await?;

        let capacity = if latest_only {
            1
        } else {
            options.channel_capacity
        };
        let (tx, rx) = async_channel::bounded(capacity);
        let handle_rx = rx.clone();
        let (status_tx, status_rx) = watch::channel(StreamStatus::Connected);
        let dropped = Arc::new(AtomicU64::new(0));
        let invalid_frames = Arc::new(AtomicU64::new(0));

        let task_cancel = cancel.clone();
        let task_dropped = Arc::clone(&dropped);
        let task_invalid = Arc::clone(&invalid_frames);
        let secret = self.secret.clone();
        let generation = self.core_generation;
        let decoder: Decoder<T> = Arc::new(decode);
        tokio::spawn(async move {
            run_stream(StreamTask {
                ws,
                ws_url,
                secret,
                generation,
                options,
                cancel: task_cancel,
                tx,
                rx,
                status_tx,
                dropped: task_dropped,
                invalid_frames: task_invalid,
                decoder,
            })
            .await;
        });

        Ok(RealtimeStream {
            core_generation: generation,
            receiver: handle_rx,
            status: status_rx,
            cancel,
            dropped,
            invalid_frames,
        })
    }
}

struct StreamTask<T> {
    ws: WsStreamType,
    ws_url: url::Url,
    secret: String,
    generation: Uuid,
    options: StreamOptions,
    cancel: CancellationToken,
    tx: async_channel::Sender<GenerationEvent<T>>,
    rx: async_channel::Receiver<GenerationEvent<T>>,
    status_tx: watch::Sender<StreamStatus>,
    dropped: Arc<AtomicU64>,
    invalid_frames: Arc<AtomicU64>,
    decoder: Decoder<T>,
}

async fn run_stream<T: Send + 'static>(mut task: StreamTask<T>) {
    let mut attempt = 0u32;
    let mut session_started = tokio::time::Instant::now();
    loop {
        let mut prompt_reconnect = false;
        let failure = 'read: loop {
            let next = tokio::select! {
                biased;
                _ = task.cancel.cancelled() => {
                    let _ = task.status_tx.send_replace(StreamStatus::Cancelled);
                    return;
                }
                next = read_frame(&mut task.ws, task.options.read_timeout) => next,
            };
            match next {
                Ok(Some(Ok(Message::Text(text)))) => {
                    if !dispatch_bytes(&task, text.as_bytes()) {
                        let _ = task.status_tx.send_replace(StreamStatus::Cancelled);
                        return;
                    }
                }
                Ok(Some(Ok(Message::Binary(bytes)))) => {
                    if !dispatch_bytes(&task, bytes.as_ref()) {
                        let _ = task.status_tx.send_replace(StreamStatus::Cancelled);
                        return;
                    }
                }
                Ok(Some(Ok(Message::Close(_)))) => {
                    prompt_reconnect = true;
                    break 'read closed_error(task.generation);
                }
                Ok(Some(Ok(_))) => {}
                Ok(Some(Err(err))) => {
                    break 'read map_ws_error(
                        err,
                        &task.secret,
                        task.options.max_message_bytes,
                        task.generation,
                    );
                }
                Ok(None) => break 'read closed_error(task.generation),
                Err(()) => {
                    break 'read ApiError::new(ApiErrorKind::Timeout)
                        .with_core_generation(task.generation);
                }
            }
        };

        if task.cancel.is_cancelled() {
            let _ = task.status_tx.send_replace(StreamStatus::Cancelled);
            return;
        }

        let mut failure = failure;
        if prompt_reconnect {
            let _ = tokio::time::timeout(
                Duration::from_millis(200),
                futures_util::SinkExt::close(&mut task.ws),
            )
            .await;
        }
        if session_started.elapsed() >= RECONNECT_RESET_AFTER {
            attempt = 0;
        }
        loop {
            attempt = attempt.saturating_add(1);
            if let Some(max) = task.options.reconnect.max_attempts
                && attempt > max
            {
                let _ = task.status_tx.send_replace(StreamStatus::Closed {
                    error: Some(failure.clone()),
                });
                return;
            }
            let retry_in = if prompt_reconnect {
                Duration::ZERO
            } else {
                task.options.reconnect.backoff_for_attempt(attempt)
            };
            let _ = task.status_tx.send_replace(StreamStatus::Reconnecting {
                attempt,
                retry_in,
                error: failure.clone(),
            });
            if !retry_in.is_zero() {
                tokio::select! {
                    biased;
                    _ = task.cancel.cancelled() => {
                        let _ = task.status_tx.send_replace(StreamStatus::Cancelled);
                        return;
                    }
                    _ = tokio::time::sleep(retry_in) => {}
                }
            }
            prompt_reconnect = false;
            match connect_socket(
                &task.ws_url,
                &task.secret,
                &task.options,
                &task.cancel,
                task.generation,
            )
            .await
            {
                Ok(next_ws) => {
                    task.ws = next_ws;
                    session_started = tokio::time::Instant::now();
                    let _ = task.status_tx.send_replace(StreamStatus::Connected);
                    break;
                }
                Err(err) => failure = err,
            }
        }
    }
}

async fn read_frame(
    ws: &mut WsStreamType,
    timeout_duration: Option<Duration>,
) -> Result<Option<Result<Message, WsError>>, ()> {
    match timeout_duration {
        Some(duration) => tokio::time::timeout(duration, ws.next())
            .await
            .map_err(|_| ()),
        None => Ok(ws.next().await),
    }
}

fn dispatch_bytes<T>(task: &StreamTask<T>, bytes: &[u8]) -> bool {
    if bytes.len() > task.options.max_message_bytes {
        bump(&task.invalid_frames, 1);
        return true;
    }
    match (task.decoder)(bytes) {
        Ok(Some(payload)) => send_bounded(
            &task.tx,
            &task.rx,
            GenerationEvent {
                core_generation: task.generation,
                payload,
            },
            &task.dropped,
        ),
        Ok(None) => true,
        Err(()) => {
            bump(&task.invalid_frames, 1);
            true
        }
    }
}

pub(crate) fn send_bounded<T>(
    tx: &async_channel::Sender<GenerationEvent<T>>,
    rx: &async_channel::Receiver<GenerationEvent<T>>,
    mut item: GenerationEvent<T>,
    dropped: &AtomicU64,
) -> bool {
    for _ in 0..4 {
        match tx.try_send(item) {
            Ok(()) => return true,
            Err(async_channel::TrySendError::Full(returned)) => {
                item = returned;
                match rx.try_recv() {
                    Ok(_) => bump(dropped, 1),
                    Err(async_channel::TryRecvError::Empty) => continue,
                    Err(async_channel::TryRecvError::Closed) => return false,
                }
            }
            Err(async_channel::TrySendError::Closed(_)) => return false,
        }
    }
    match rx.try_recv() {
        Ok(_) => bump(dropped, 1),
        Err(async_channel::TryRecvError::Empty) => {}
        Err(async_channel::TryRecvError::Closed) => return false,
    }
    match tx.try_send(item) {
        Ok(()) => true,
        Err(async_channel::TrySendError::Full(_)) => {
            bump(dropped, 1);
            true
        }
        Err(async_channel::TrySendError::Closed(_)) => false,
    }
}

pub(crate) fn bump(counter: &AtomicU64, amount: u64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(amount))
    });
}

fn cancelled_error(generation: Uuid) -> ApiError {
    ApiError::new(ApiErrorKind::Transport {
        detail: "websocket connection cancelled".to_string(),
    })
    .with_core_generation(generation)
}

fn closed_error(generation: Uuid) -> ApiError {
    ApiError::new(ApiErrorKind::Transport {
        detail: "websocket connection closed".to_string(),
    })
    .with_core_generation(generation)
}

async fn connect_socket(
    ws_url: &url::Url,
    secret: &str,
    options: &StreamOptions,
    cancel: &CancellationToken,
    generation: Uuid,
) -> Result<WsStreamType, ApiError> {
    if cancel.is_cancelled() {
        return Err(cancelled_error(generation));
    }
    let mut request = ws_url.as_str().into_client_request().map_err(|_| {
        ApiError::new(ApiErrorKind::InvalidControllerUrl).with_core_generation(generation)
    })?;
    let mut auth = HeaderValue::from_str(&format!("Bearer {secret}")).map_err(|_| {
        ApiError::new(ApiErrorKind::InvalidControllerUrl).with_core_generation(generation)
    })?;
    auth.set_sensitive(true);
    request.headers_mut().insert(AUTHORIZATION, auth);

    let ws_config = WebSocketConfig::default()
        .read_buffer_size(16 * 1024)
        .write_buffer_size(4 * 1024)
        .max_write_buffer_size(64 * 1024)
        .max_message_size(Some(options.max_message_bytes))
        .max_frame_size(Some(options.max_message_bytes));

    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(cancelled_error(generation)),
        result = tokio::time::timeout(
            options.handshake_timeout,
            connect_async_with_config(request, Some(ws_config), true),
        ) => {
            match result {
                Ok(Ok((ws, _))) => Ok(ws),
                Ok(Err(err)) => Err(map_ws_error(err, secret, options.max_message_bytes, generation)),
                Err(_) => Err(ApiError::new(ApiErrorKind::Timeout).with_core_generation(generation)),
            }
        }
    }
}

fn map_ws_error(err: WsError, secret: &str, limit: usize, generation: Uuid) -> ApiError {
    let kind = match err {
        WsError::Http(resp) => {
            let status = resp.status().as_u16();
            let message = resp
                .body()
                .as_ref()
                .and_then(|body| {
                    if body.is_empty() {
                        None
                    } else {
                        Some(bounded_summary(body, 256, &[secret]))
                    }
                })
                .or_else(|| Some(format!("websocket upgrade rejected with HTTP {status}")));
            ApiErrorKind::HttpStatus { status, message }
        }
        WsError::Capacity(_) => ApiErrorKind::ResponseTooLarge { limit },
        WsError::Io(io_err) if io_err.kind() == std::io::ErrorKind::TimedOut => {
            ApiErrorKind::Timeout
        }
        WsError::Url(_) => ApiErrorKind::Transport {
            detail: "websocket endpoint could not be reached".to_string(),
        },
        other => ApiErrorKind::Transport {
            detail: bounded_summary(other.to_string().as_bytes(), 256, &[secret]),
        },
    };
    ApiError::new(kind).with_core_generation(generation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::SinkExt;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_frame_triggers_immediate_reconnect_without_backoff_sleep() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (conn_tx, mut conn_rx) = tokio::sync::mpsc::unbounded_channel::<u32>();

        let server_task = tokio::spawn(async move {
            for id in 0..2u32 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_tx = conn_tx.clone();
                tokio::spawn(async move {
                    let ws = accept_hdr_async(stream, |req: &tokio_tungstenite::tungstenite::handshake::server::Request, resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        assert!(req.headers().get(AUTHORIZATION).is_some());
                        Ok(resp)
                    })
                    .await
                    .unwrap();
                    let _ = conn_tx.send(id);
                    let (mut write, _read) = ws.split();
                    if id == 0 {
                        write.send(Message::Close(None)).await.ok();
                        // Keep socket briefly alive like a server completing close handshake.
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                    } else {
                        write
                            .send(Message::Text(r#"{"up":7,"down":9}"#.into()))
                            .await
                            .unwrap();
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                });
            }
        });

        let base_url = url::Url::parse(&format!("http://{addr}/")).unwrap();
        let transport = LocalTransport::with_base_url(base_url, "test-secret").unwrap();
        let started = tokio::time::Instant::now();
        let stream = transport.traffic_stream().await.unwrap();

        let first_conn = tokio::time::timeout(Duration::from_secs(2), conn_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first_conn, 0);

        let sample = tokio::time::timeout(Duration::from_secs(1), stream.recv())
            .await
            .expect("Close frame must reconnect promptly, not hang in read or wait 1s+ backoff")
            .expect("stream item after Close reconnect");
        assert_eq!(sample.payload.up, 7);
        assert!(started.elapsed() < Duration::from_secs(1));
        let second_conn = tokio::time::timeout(Duration::from_secs(1), conn_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second_conn, 1);

        drop(stream);
        server_task.abort();
    }
}
