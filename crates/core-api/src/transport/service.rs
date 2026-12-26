use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::Value;
use service_ipc::types::MAX_LOG_TAIL_LINES;
use service_ipc::{
    ApplyConfigCommand, ApplyConfigResult, CoreMethod, CoreRequestCommand, CoreResponseResult,
    EventEnvelope, EventStreamKind, EventStreamSpec, GetLogTailCommand, LogTailResult,
    OperationState, OperationStatusReport, ResponseEnvelope, ServerFrame, ServiceCommand,
    ServiceCoreState, ServiceError, ServiceErrorCode, ServiceEvent, ServiceRequest, ServiceResult,
    ServiceStatus, StartCoreCommand, StartCoreResult, StreamEndReason, SubscribeEventsCommand,
    SubscribeEventsResult, UnsubscribeEventsCommand,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::Transport;
use crate::error::{ApiError, ApiErrorKind, bounded_summary, json_decode_detail, redact_text};
use crate::realtime::{
    RECONNECT_RESET_AFTER, RealtimeStream, StreamOptions, StreamStatus, bump, send_bounded,
};
use crate::rest;
use crate::types::{
    ConnectionsResponse, DelayResponse, GenerationEvent, LogEntry, LogLevel, MemorySample,
    ProxiesResponse, ProxyProvidersResponse, RulesResponse, RuntimeConfigs, SelectProxyRequest,
    TrafficSample, VersionInfo,
};

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_RECONCILE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_MAX_PENDING: usize = 256;
const MAX_MAX_PENDING: usize = 4096;
const MAX_UNMATCHED_EVENTS: usize = 64;
const RECONCILE_POLL_INTERVAL: Duration = Duration::from_millis(50);
const RECONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(50);
const UNSUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const GROUP_DELAY_IPC_MARGIN: Duration = Duration::from_secs(15);
pub(crate) const MAX_IPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_LOG_PAYLOAD_CHARS: usize = 16 * 1024;
const MAX_ERROR_MESSAGE_CHARS: usize = 256;
const MAX_RULES: usize = 65_536;
const MAX_CONNECTIONS: usize = 16_384;
const MAX_PROXY_PROVIDERS: usize = 4_096;
const MAX_PROVIDER_PROXIES: usize = 65_536;
const MAX_JOURNALED_RETRIES: u32 = 1;
const MAX_STALE_OP_RETRIES: u32 = 3;
const ERROR_PIPE_BUSY: i32 = 231;

type PipeReader = Box<dyn AsyncRead + Send + Unpin>;
type PipeWriter = Box<dyn AsyncWrite + Send + Unpin>;

/// Duplex byte stream returned by an [`IpcConnector`].
pub trait IpcPipeStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> IpcPipeStream for T {}

/// Boxed future returned by [`IpcConnector::connect`].
pub type IpcConnectFut<'a> =
    std::pin::Pin<Box<dyn Future<Output = std::io::Result<Box<dyn IpcPipeStream>>> + Send + 'a>>;

/// Pluggable named-pipe connection seam so `ServiceTransport` owns no Win32 open/handle code.
pub trait IpcConnector: Send + Sync {
    fn connect<'a>(&'a self, pipe_name: &'a str) -> IpcConnectFut<'a>;
}

/// Default production connector: blocking open runs on `spawn_blocking` via the platform pipe
/// primitive, and raw-handle ownership conversion into Tokio stays inside `crates/platform`.
#[derive(Debug, Default)]
pub struct PlatformIpcConnector;

impl IpcConnector for PlatformIpcConnector {
    fn connect<'a>(&'a self, pipe_name: &'a str) -> IpcConnectFut<'a> {
        let owned_name = pipe_name.to_string();
        Box::pin(async move {
            let handle = tokio::task::spawn_blocking(move || {
                gpui_proxy_platform::privilege::open_service_pipe_client_io(&owned_name)
            })
            .await
            .map_err(|err| {
                std::io::Error::other(format!("pipe open worker task failed: {err}"))
            })??;
            let client = handle.into_tokio_client()?;
            Ok(Box::new(client) as Box<dyn IpcPipeStream>)
        })
    }
}

#[derive(Debug, Clone)]
pub struct ServiceTransportOptions {
    pub pipe_name: String,
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub reconcile_timeout: Duration,
    pub io_timeout: Duration,
    pub read_idle_timeout: Duration,
    pub max_pending_requests: usize,
}

impl Default for ServiceTransportOptions {
    fn default() -> Self {
        Self {
            pipe_name: service_ipc::SERVICE_PIPE_NAME.to_string(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            reconcile_timeout: DEFAULT_RECONCILE_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
            read_idle_timeout: DEFAULT_READ_IDLE_TIMEOUT,
            max_pending_requests: DEFAULT_MAX_PENDING,
        }
    }
}

impl ServiceTransportOptions {
    fn validate(&self) -> Result<(), ApiError> {
        if !self.pipe_name.starts_with(r"\\.\pipe\") || self.pipe_name.len() <= 9 {
            return Err(invalid_config(
                "pipe_name must be a \\\\.\\pipe\\<name> path",
            ));
        }
        if self.pipe_name.contains('\0') {
            return Err(invalid_config("pipe_name must not contain NUL bytes"));
        }
        for (name, d) in [
            ("request_timeout", self.request_timeout),
            ("connect_timeout", self.connect_timeout),
            ("reconcile_timeout", self.reconcile_timeout),
            ("io_timeout", self.io_timeout),
            ("read_idle_timeout", self.read_idle_timeout),
        ] {
            if d.is_zero() || d > Duration::from_secs(600) {
                return Err(invalid_config(format!("{name} must be in 1ms..=600s")));
            }
        }
        if self.max_pending_requests == 0 || self.max_pending_requests > MAX_MAX_PENDING {
            return Err(invalid_config(format!(
                "max_pending_requests must be in 1..={MAX_MAX_PENDING}"
            )));
        }
        Ok(())
    }
}

fn invalid_config(detail: impl Into<String>) -> ApiError {
    ApiError::new(ApiErrorKind::InvalidConfiguration {
        detail: detail.into(),
    })
}

struct PendingEntry {
    tx: oneshot::Sender<ResponseEnvelope>,
}

struct StreamRoute {
    core_generation: Uuid,
    kind: EventStreamKind,
    tx: async_channel::Sender<ServiceEvent>,
    rx: async_channel::Receiver<ServiceEvent>,
    dropped: Arc<AtomicU64>,
    invalid_frames: Arc<AtomicU64>,
}

struct RouteTable {
    streams: HashMap<Uuid, StreamRoute>,
    unmatched: VecDeque<EventEnvelope>,
}

struct Connection {
    writer: AsyncMutex<PipeWriter>,
    cancel: CancellationToken,
    closed: AtomicBool,
    pending: Mutex<HashMap<Uuid, PendingEntry>>,
    routes: Mutex<RouteTable>,
    max_pending: usize,
}

impl Connection {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn close(&self) {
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

    fn dispatch_response(&self, env: ResponseEnvelope) {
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

    fn dispatch_event(&self, env: EventEnvelope) {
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

    fn add_route(&self, stream_id: Uuid, route: StreamRoute) {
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

    fn remove_route(&self, stream_id: Uuid) {
        let mut table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(route) = table.streams.remove(&stream_id) {
            route.tx.close();
        }
        table.unmatched.retain(|ev| ev.stream_id != stream_id);
    }
}

fn push_route_event(route: &StreamRoute, env: EventEnvelope) {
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

async fn reader_loop(mut reader: PipeReader, conn: Arc<Connection>, read_idle_timeout: Duration) {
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

#[derive(Debug)]
enum RtError {
    Timeout,
    Disconnected,
    Protocol,
    Service(ServiceError),
    Api(ApiError),
}

enum ReconcileOutcome {
    Resolved(Result<ServiceResult, ApiError>),
    NotFound { highest_received_op_seq: u64 },
    Exhausted,
}

pub struct ServiceTransport {
    inner: Arc<ServiceInner>,
}

struct ServiceInner {
    options: ServiceTransportOptions,
    connector: Arc<dyn IpcConnector>,
    core_generation: RwLock<Option<Uuid>>,
    next_op_seq: AtomicU64,
    conn: Mutex<Option<Arc<Connection>>>,
    connect_lock: AsyncMutex<()>,
}

impl Clone for ServiceTransport {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl fmt::Debug for ServiceTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceTransport")
            .field("pipe_name", &self.inner.options.pipe_name)
            .field("core_generation", &self.core_generation())
            .field("request_timeout", &self.inner.options.request_timeout)
            .finish()
    }
}

impl Drop for ServiceInner {
    fn drop(&mut self) {
        if let Ok(slot) = self.conn.get_mut()
            && let Some(conn) = slot.take()
        {
            conn.close();
        }
    }
}

impl ServiceTransport {
    pub async fn connect() -> Result<Self, ApiError> {
        Self::connect_pipe(service_ipc::SERVICE_PIPE_NAME).await
    }

    pub async fn connect_pipe(pipe_name: impl Into<String>) -> Result<Self, ApiError> {
        let options = ServiceTransportOptions {
            pipe_name: pipe_name.into(),
            ..ServiceTransportOptions::default()
        };
        Self::connect_with_options(options).await
    }

    pub async fn connect_with_options(options: ServiceTransportOptions) -> Result<Self, ApiError> {
        let transport = Self::with_options(options)?;
        transport.get_connection(None).await?;
        Ok(transport)
    }

    pub fn with_options(options: ServiceTransportOptions) -> Result<Self, ApiError> {
        Self::with_connector(options, Arc::new(PlatformIpcConnector))
    }

    pub fn with_connector(
        options: ServiceTransportOptions,
        connector: Arc<dyn IpcConnector>,
    ) -> Result<Self, ApiError> {
        options.validate()?;
        Ok(Self {
            inner: Arc::new(ServiceInner {
                options,
                connector,
                core_generation: RwLock::new(None),
                next_op_seq: AtomicU64::new(1),
                conn: Mutex::new(None),
                connect_lock: AsyncMutex::new(()),
            }),
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.inner.options.pipe_name
    }

    pub fn request_timeout(&self) -> Duration {
        self.inner.options.request_timeout
    }

    pub fn core_generation(&self) -> Option<Uuid> {
        *self
            .inner
            .core_generation
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_core_generation(&self, generation: Option<Uuid>) {
        *self
            .inner
            .core_generation
            .write()
            .unwrap_or_else(|e| e.into_inner()) = generation;
    }

    pub fn with_core_generation(self, generation: Uuid) -> Self {
        self.set_core_generation(Some(generation));
        self
    }

    pub async fn close(&self) {
        let conn = self
            .inner
            .conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(conn) = conn {
            conn.close();
        }
    }

    async fn open_pipe_stream(&self) -> Result<(PipeReader, PipeWriter), ApiError> {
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

    async fn get_connection(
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

    fn tag(&self, err: ApiError, generation: Option<Uuid>) -> ApiError {
        if err.core_generation.is_some() {
            return err;
        }
        match generation.or_else(|| self.core_generation()) {
            Some(g) => err.with_core_generation(g),
            None => err,
        }
    }

    fn map_service_error(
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

    fn invalid_response(&self, detail: impl Into<String>, generation: Option<Uuid>) -> ApiError {
        self.tag(
            ApiError::new(ApiErrorKind::InvalidResponse {
                detail: detail.into(),
            }),
            generation,
        )
    }

    async fn roundtrip_on_conn(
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

    async fn execute_query(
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

    pub async fn status(&self) -> Result<ServiceStatus, ApiError> {
        let res = self
            .execute_query(
                ServiceCommand::Status { operation_id: None },
                self.inner.options.request_timeout,
            )
            .await?;
        match res {
            ServiceResult::Status(st) => {
                self.bump_op_watermark(st.highest_received_op_seq);
                if self.core_generation().is_none() {
                    self.set_core_generation(st.core_generation);
                }
                Ok(*st)
            }
            _ => Err(self.invalid_response("expected status result", None)),
        }
    }

    pub async fn operation_status(
        &self,
        operation_id: Uuid,
    ) -> Result<OperationStatusReport, ApiError> {
        let res = self
            .execute_query(
                ServiceCommand::OperationStatus { operation_id },
                self.inner.options.request_timeout,
            )
            .await?;
        match res {
            ServiceResult::OperationStatus(report) if report.operation_id == operation_id => {
                self.bump_op_watermark(report.highest_received_op_seq);
                Ok(report)
            }
            _ => Err(self.invalid_response("expected matching operation_status result", None)),
        }
    }

    async fn resolve_core_generation(&self) -> Result<Uuid, ApiError> {
        if let Some(g) = self.core_generation() {
            return Ok(g);
        }
        let st = self.status().await?;
        if st.state == ServiceCoreState::Running
            && let Some(g) = st.core_generation
        {
            self.set_core_generation(Some(g));
            return Ok(g);
        }
        Err(self.tag(
            ApiError::new(ApiErrorKind::Service {
                code: ServiceErrorCode::CoreNotRunning,
                message: "service core is not running".to_string(),
            }),
            st.core_generation,
        ))
    }

    /// Executes a core HTTP request through the journaled service channel.
    ///
    /// `cmd.op_seq == 0` allocates a sequence number from the transport watermark (kept above server
    /// `highest_received_op_seq` observed via status/journal responses). Non-zero `cmd.op_seq` is sent
    /// as-is for explicit idempotent replay. `StaleOperation` rejections refresh the watermark and
    /// re-submit with a fresh `op_seq` without consuming `MAX_JOURNALED_RETRIES`; timeout/disconnect
    /// retries run only after `operation_status` confirms `NotFound` and use a fresh `op_seq`.
    pub async fn core_request(
        &self,
        cmd: CoreRequestCommand,
    ) -> Result<CoreResponseResult, ApiError> {
        self.run_core_command(cmd, self.inner.options.request_timeout)
            .await
    }

    async fn run_core_command(
        &self,
        mut cmd: CoreRequestCommand,
        timeout_dur: Duration,
    ) -> Result<CoreResponseResult, ApiError> {
        if cmd.core_generation.is_nil() {
            cmd.core_generation = self.resolve_core_generation().await?;
        }
        if cmd.operation_id.is_nil() {
            cmd.operation_id = Uuid::new_v4();
        }
        let validated = service_ipc::validate_core_request(&cmd)
            .map_err(|e| self.map_service_error(e, Some(cmd.core_generation), None))?;
        cmd.path = validated.path;
        cmd.query = validated.query;
        cmd.body = validated.body;
        let core_gen = cmd.core_generation;
        let res = self
            .execute_tracked(ServiceCommand::CoreRequest(cmd), timeout_dur)
            .await
            .map_err(|e| self.tag(e, Some(core_gen)))?;
        match res {
            ServiceResult::CoreRequest(r) => Ok(r),
            _ => Err(self.invalid_response("expected core_request result", Some(core_gen))),
        }
    }

    async fn core_call(
        &self,
        core_gen: Uuid,
        method: CoreMethod,
        path: String,
        query: &str,
        body: Option<Value>,
        timeout_override: Option<Duration>,
    ) -> Result<CoreResponseResult, ApiError> {
        let cmd = CoreRequestCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 0,
            core_generation: core_gen,
            method,
            path,
            query: query.trim_start_matches('?').to_string(),
            body,
        };
        let res = self
            .run_core_command(
                cmd,
                timeout_override.unwrap_or(self.inner.options.request_timeout),
            )
            .await?;
        if !(200..300).contains(&res.status) {
            let message = http_error_message(res.body.as_ref());
            return Err(ApiError::new(ApiErrorKind::HttpStatus {
                status: res.status,
                message,
            })
            .with_core_generation(core_gen));
        }
        Ok(res)
    }

    async fn core_json<T: DeserializeOwned>(
        &self,
        method: CoreMethod,
        path: String,
        query: &str,
        body: Option<Value>,
        timeout_override: Option<Duration>,
    ) -> Result<T, ApiError> {
        let core_gen = self.resolve_core_generation().await?;
        let res = self
            .core_call(core_gen, method, path, query, body, timeout_override)
            .await?;
        decode_core_body(res.body, Some(core_gen))
    }

    async fn core_status_call(
        &self,
        method: CoreMethod,
        path: String,
        body: Option<Value>,
    ) -> Result<(), ApiError> {
        let core_gen = self.resolve_core_generation().await?;
        self.core_call(core_gen, method, path, "", body, None)
            .await
            .map(|_| ())
    }

    async fn execute_tracked(
        &self,
        command: ServiceCommand,
        timeout_dur: Duration,
    ) -> Result<ServiceResult, ApiError> {
        let Some(op_id) = command.operation_id() else {
            return Err(invalid_config("journaled command requires operation_id"));
        };
        let is_journaled = command.op_seq().is_some();
        let mut explicit_seq = command.op_seq().filter(|s| *s != 0);
        let mut stale_retries = 0u32;
        let mut transport_retries = 0u32;
        let mut broken: Option<Arc<Connection>> = None;

        loop {
            let conn = match self.get_connection(broken.as_ref()).await {
                Ok(c) => c,
                Err(e) => {
                    if transport_retries < MAX_JOURNALED_RETRIES {
                        transport_retries += 1;
                        broken = None;
                        continue;
                    }
                    return Err(self.tag(e, None));
                }
            };
            let round = match self
                .roundtrip_on_conn(&conn, &command, timeout_dur, explicit_seq)
                .await
            {
                Ok(env) => {
                    if env.result.as_ref().is_some_and(|r| {
                        !matches!(r, ServiceResult::OperationStatus(_))
                            && !result_matches_command(&command, r)
                    }) {
                        conn.close();
                        Err(RtError::Protocol)
                    } else {
                        Ok(env)
                    }
                }
                other => other,
            };
            match round {
                Ok(env) => match env.into_result() {
                    Ok(ServiceResult::OperationStatus(report)) => {
                        self.bump_op_watermark(report.highest_received_op_seq);
                        return self.reconcile_from_report(op_id, report, timeout_dur).await;
                    }
                    Ok(result) => return Ok(result),
                    Err(err) => {
                        if err.code == ServiceErrorCode::StaleOperation && is_journaled {
                            if stale_retries >= MAX_STALE_OP_RETRIES {
                                return Err(self.map_service_error(err, None, Some(&command)));
                            }
                            stale_retries += 1;
                            if let Some(st) = &err.status {
                                self.bump_op_watermark(st.highest_received_op_seq);
                            }
                            broken = if conn.is_closed() { Some(conn) } else { None };
                            // StaleOperation rejects before journal admission. Confirm NotFound
                            // when possible and re-submit with a freshly allocated sequence
                            // number without consuming MAX_JOURNALED_RETRIES.
                            match self.operation_status(op_id).await {
                                Ok(report) if report.state == OperationState::NotFound => {
                                    self.bump_op_watermark(report.highest_received_op_seq);
                                }
                                Ok(report) => {
                                    self.bump_op_watermark(report.highest_received_op_seq);
                                    return self
                                        .reconcile_from_report(op_id, report, timeout_dur)
                                        .await;
                                }
                                Err(_) => {}
                            }
                            explicit_seq = None;
                            continue;
                        }
                        return Err(self.map_service_error(err, None, Some(&command)));
                    }
                },
                Err(RtError::Service(e)) => {
                    return Err(self.map_service_error(e, None, Some(&command)));
                }
                Err(RtError::Api(e)) => return Err(self.tag(e, None)),
                Err(RtError::Timeout | RtError::Disconnected | RtError::Protocol) => {
                    if conn.is_closed() {
                        broken = Some(conn.clone());
                    } else {
                        broken = None;
                    }
                    let outcome = self.reconcile_bounded(op_id).await;
                    match outcome {
                        ReconcileOutcome::Resolved(Ok(result)) => return Ok(result),
                        ReconcileOutcome::Resolved(Err(err)) => return Err(err),
                        ReconcileOutcome::NotFound {
                            highest_received_op_seq,
                        } => {
                            self.bump_op_watermark(highest_received_op_seq);
                            if transport_retries < MAX_JOURNALED_RETRIES {
                                transport_retries += 1;
                                explicit_seq = None;
                                continue;
                            }
                        }
                        ReconcileOutcome::Exhausted => {}
                    }
                    return Err(self.tag(ApiError::new(ApiErrorKind::Timeout), None));
                }
            }
        }
    }

    fn bump_op_watermark(&self, highest_received_op_seq: u64) {
        self.inner
            .next_op_seq
            .fetch_max(highest_received_op_seq.saturating_add(1), Ordering::Relaxed);
    }

    async fn reconcile_from_report(
        &self,
        op_id: Uuid,
        report: OperationStatusReport,
        timeout_dur: Duration,
    ) -> Result<ServiceResult, ApiError> {
        match self.classify_report(op_id, report) {
            Some(ReconcileOutcome::Resolved(r)) => r,
            Some(ReconcileOutcome::NotFound { .. }) | Some(ReconcileOutcome::Exhausted) | None => {
                let budget = self
                    .inner
                    .options
                    .reconcile_timeout
                    .min(timeout_dur)
                    .max(Duration::from_millis(200));
                match self.run_reconcile_loop(op_id, budget).await {
                    ReconcileOutcome::Resolved(r) => r,
                    _ => Err(self.tag(ApiError::new(ApiErrorKind::Timeout), None)),
                }
            }
        }
    }

    async fn reconcile_bounded(&self, op_id: Uuid) -> ReconcileOutcome {
        let budget = self.inner.options.reconcile_timeout;
        tokio::time::timeout(budget, self.run_reconcile_loop(op_id, budget))
            .await
            .unwrap_or(ReconcileOutcome::Exhausted)
    }

    async fn run_reconcile_loop(&self, operation_id: Uuid, budget: Duration) -> ReconcileOutcome {
        let deadline = tokio::time::Instant::now() + budget;
        let mut broken: Option<Arc<Connection>> = None;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return ReconcileOutcome::Exhausted;
            }
            let remaining = deadline.saturating_duration_since(now);
            let attempt_timeout = self
                .inner
                .options
                .request_timeout
                .min(Duration::from_secs(3))
                .min(remaining)
                .max(Duration::from_millis(10));

            let query = ServiceCommand::OperationStatus { operation_id };
            let fetched: Result<OperationStatusReport, ApiError> = match self
                .get_connection(broken.as_ref())
                .await
            {
                Ok(conn) => match self
                    .roundtrip_on_conn(&conn, &query, attempt_timeout, None)
                    .await
                {
                    Ok(env) => match env.into_result() {
                        Ok(ServiceResult::OperationStatus(report)) => Ok(report),
                        Ok(_) => Err(self.invalid_response(
                            "expected operation_status result during reconciliation",
                            None,
                        )),
                        Err(e) => Err(self.map_service_error(e, None, Some(&query))),
                    },
                    Err(RtError::Timeout) => Err(ApiError::new(ApiErrorKind::Timeout)),
                    Err(RtError::Disconnected | RtError::Protocol) => {
                        conn.close();
                        broken = Some(conn);
                        Err(ApiError::new(ApiErrorKind::Transport {
                            detail: "disconnected during operation_status reconciliation"
                                .to_string(),
                        }))
                    }
                    Err(RtError::Service(e)) => Err(self.map_service_error(e, None, Some(&query))),
                    Err(RtError::Api(e)) => Err(e),
                },
                Err(e) => Err(e),
            };

            match fetched {
                Ok(report) => {
                    if report.operation_id != operation_id {
                        return ReconcileOutcome::Resolved(Err(self.invalid_response(
                            "operation_status response operation_id mismatch",
                            None,
                        )));
                    }
                    self.bump_op_watermark(report.highest_received_op_seq);
                    if let Some(outcome) = self.classify_report(operation_id, report) {
                        return outcome;
                    }
                }
                Err(err) => {
                    if err.service_code() == Some(ServiceErrorCode::InvalidRequest) {
                        return ReconcileOutcome::Resolved(Err(err));
                    }
                }
            }

            let sleep_for = RECONCILE_POLL_INTERVAL
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            if !sleep_for.is_zero() {
                tokio::time::sleep(sleep_for).await;
            }
        }
    }

    fn classify_report(
        &self,
        operation_id: Uuid,
        report: OperationStatusReport,
    ) -> Option<ReconcileOutcome> {
        if report.operation_id != operation_id {
            return Some(ReconcileOutcome::Resolved(Err(
                self.invalid_response("operation_status operation_id mismatch", None)
            )));
        }
        let outcome = match report.state {
            OperationState::Completed | OperationState::Committed => {
                let result = report
                    .result
                    .and_then(|v| serde_json::from_value::<ServiceResult>(v).ok());
                match result {
                    Some(r) => ReconcileOutcome::Resolved(Ok(r)),
                    None => ReconcileOutcome::Resolved(Err(self.invalid_response(
                        "terminal operation_status record has no decodable result",
                        None,
                    ))),
                }
            }
            OperationState::Failed | OperationState::Rejected | OperationState::RolledBack => {
                let err = match report.error {
                    Some(se) => self.map_service_error(se, None, None),
                    None => ApiError::new(ApiErrorKind::Service {
                        code: ServiceErrorCode::Internal,
                        message: format!("operation ended in {:?} state", report.state),
                    }),
                };
                ReconcileOutcome::Resolved(Err(err))
            }
            OperationState::Interrupted => {
                ReconcileOutcome::Resolved(Err(ApiError::new(ApiErrorKind::Service {
                    code: ServiceErrorCode::Internal,
                    message: "operation interrupted by service restart before completion"
                        .to_string(),
                })))
            }
            OperationState::NotFound => ReconcileOutcome::NotFound {
                highest_received_op_seq: report.highest_received_op_seq,
            },
            OperationState::InProgress => return None,
        };
        Some(outcome)
    }

    /// Starts the service core. `op_seq == 0` is auto-allocated above the server watermark;
    /// non-zero `cmd.op_seq` is preserved for explicit idempotent replay.
    pub async fn start_core(&self, mut cmd: StartCoreCommand) -> Result<StartCoreResult, ApiError> {
        if cmd.operation_id.is_nil() {
            cmd.operation_id = Uuid::new_v4();
        }
        cmd.validate()
            .map_err(|e| self.map_service_error(e, None, None))?;
        let res = self
            .execute_tracked(
                ServiceCommand::StartCore(cmd),
                self.inner.options.request_timeout,
            )
            .await?;
        match res {
            ServiceResult::StartCore(r) => {
                self.set_core_generation(Some(r.core_generation));
                Ok(r)
            }
            _ => Err(self.invalid_response("expected start_core result", None)),
        }
    }

    pub async fn apply_config(
        &self,
        mut cmd: ApplyConfigCommand,
    ) -> Result<ApplyConfigResult, ApiError> {
        if cmd.operation_id.is_nil() {
            cmd.operation_id = Uuid::new_v4();
        }
        if cmd.expected_core_generation.is_nil() {
            cmd.expected_core_generation = self.resolve_core_generation().await?;
        }
        let expected_gen = Some(cmd.expected_core_generation);
        cmd.validate()
            .map_err(|e| self.map_service_error(e, expected_gen, None))?;
        let res = self
            .execute_tracked(
                ServiceCommand::ApplyConfig(cmd),
                self.inner.options.request_timeout,
            )
            .await
            .map_err(|e| self.tag(e, expected_gen))?;
        match res {
            ServiceResult::ApplyConfig(r) => {
                self.set_core_generation(Some(r.core_generation));
                Ok(r)
            }
            _ => Err(self.invalid_response("expected apply_config result", expected_gen)),
        }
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

    pub async fn restart_core(&self) -> Result<(), ApiError> {
        let res = self
            .execute_tracked(
                ServiceCommand::RestartCore {
                    operation_id: Uuid::new_v4(),
                    op_seq: 0,
                },
                self.inner.options.request_timeout,
            )
            .await?;
        match res {
            ServiceResult::RestartCore => {
                self.set_core_generation(None);
                if let Ok(st) = self.status().await {
                    self.set_core_generation(st.core_generation);
                }
                Ok(())
            }
            _ => Err(self.invalid_response("expected restart_core result", None)),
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

    pub async fn version(&self) -> Result<VersionInfo, ApiError> {
        self.core_json(CoreMethod::Get, rest::version_path(), "", None, None)
            .await
    }

    pub async fn configs(&self) -> Result<RuntimeConfigs, ApiError> {
        self.core_json(CoreMethod::Get, rest::configs_path(), "", None, None)
            .await
    }

    /// Service mode forbids `PUT /configs` via `core_request`; callers must use `apply_config`.
    pub async fn reload_configs(&self, _path: &Path, _force: bool) -> Result<(), ApiError> {
        Err(self.tag(method_denied_config_error(), self.core_generation()))
    }

    /// Service mode forbids `PATCH /configs` via `core_request`; callers must use `apply_config`.
    pub async fn patch_configs(&self, _body: &Value) -> Result<(), ApiError> {
        Err(self.tag(method_denied_config_error(), self.core_generation()))
    }

    pub async fn proxies(&self) -> Result<ProxiesResponse, ApiError> {
        self.core_json(CoreMethod::Get, rest::proxies_path(), "", None, None)
            .await
    }

    pub async fn rules(&self) -> Result<RulesResponse, ApiError> {
        let rules: RulesResponse = self
            .core_json(CoreMethod::Get, rest::rules_path(), "", None, None)
            .await?;
        if rules.rules.len() > MAX_RULES {
            return Err(self.invalid_limit("rules", MAX_RULES));
        }
        Ok(rules)
    }

    pub async fn connections(&self) -> Result<ConnectionsResponse, ApiError> {
        let snapshot: ConnectionsResponse = self
            .core_json(CoreMethod::Get, rest::connections_path(), "", None, None)
            .await?;
        if snapshot.connections.len() > MAX_CONNECTIONS {
            return Err(self.invalid_limit("connections", MAX_CONNECTIONS));
        }
        Ok(snapshot)
    }

    pub async fn connections_snapshot(&self) -> Result<ConnectionsResponse, ApiError> {
        self.connections().await
    }

    pub async fn close_connection(&self, id: &str) -> Result<(), ApiError> {
        let path = rest::connection_path(id).map_err(|e| self.tag(e, None))?;
        self.core_status_call(CoreMethod::Delete, path, None).await
    }

    pub async fn close_all_connections(&self) -> Result<(), ApiError> {
        self.core_status_call(CoreMethod::Delete, rest::connections_path(), None)
            .await
    }

    pub async fn proxy_providers(&self) -> Result<ProxyProvidersResponse, ApiError> {
        let response: ProxyProvidersResponse = self
            .core_json(
                CoreMethod::Get,
                rest::proxy_providers_path(),
                "",
                None,
                None,
            )
            .await?;
        if response.providers.len() > MAX_PROXY_PROVIDERS {
            return Err(self.invalid_limit("proxy providers", MAX_PROXY_PROVIDERS));
        }
        if response
            .providers
            .values()
            .any(|provider| provider.proxies.len() > MAX_PROVIDER_PROXIES)
        {
            return Err(self.invalid_limit("provider proxies", MAX_PROVIDER_PROXIES));
        }
        Ok(response)
    }

    pub async fn update_proxy_provider(&self, name: &str) -> Result<(), ApiError> {
        let path = rest::proxy_provider_path(name).map_err(|e| self.tag(e, None))?;
        self.core_status_call(CoreMethod::Put, path, None).await
    }

    pub async fn proxy_provider_healthcheck(&self, name: &str) -> Result<(), ApiError> {
        let path = rest::proxy_provider_healthcheck_path(name).map_err(|e| self.tag(e, None))?;
        self.core_status_call(CoreMethod::Get, path, None).await
    }

    pub async fn healthcheck_proxy_provider(&self, name: &str) -> Result<(), ApiError> {
        self.proxy_provider_healthcheck(name).await
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> Result<(), ApiError> {
        let path = rest::select_proxy_path(group).map_err(|e| self.tag(e, None))?;
        let body = serde_json::to_value(SelectProxyRequest {
            name: node.to_string(),
        })
        .map_err(|_| self.invalid_response("failed to encode select_proxy body", None))?;
        self.core_status_call(CoreMethod::Put, path, Some(body))
            .await
    }

    pub async fn node_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<u32, ApiError> {
        let path = rest::node_delay_path(name).map_err(|e| self.tag(e, None))?;
        let query = rest::delay_query(test_url, timeout_ms);
        let timeout = delay_ipc_timeout(timeout_ms, self.inner.options.request_timeout);
        let parsed: DelayResponse = self
            .core_json(CoreMethod::Get, path, &query, None, Some(timeout))
            .await?;
        Ok(parsed.delay)
    }

    pub async fn group_delay(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<BTreeMap<String, u32>, ApiError> {
        let path = rest::group_delay_path(group).map_err(|e| self.tag(e, None))?;
        let query = rest::delay_query(test_url, timeout_ms);
        let timeout = delay_ipc_timeout(timeout_ms, self.inner.options.request_timeout);
        self.core_json(CoreMethod::Get, path, &query, None, Some(timeout))
            .await
    }

    fn invalid_limit(&self, what: &str, limit: usize) -> ApiError {
        self.tag(
            ApiError::new(ApiErrorKind::InvalidResponse {
                detail: format!("{what} count exceeds limit {limit}"),
            }),
            self.core_generation(),
        )
    }

    async fn subscribe_one(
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

    async fn decide_sub_reconcile(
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

    async fn confirmed_unsubscribe(&self, conn: &Arc<Connection>, stream_id: Uuid) -> bool {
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

    pub async fn traffic_stream(&self) -> Result<RealtimeStream<TrafficSample>, ApiError> {
        self.traffic_stream_with_options(StreamOptions::default())
            .await
    }

    pub async fn traffic_stream_with_options(
        &self,
        options: StreamOptions,
    ) -> Result<RealtimeStream<TrafficSample>, ApiError> {
        self.start_ipc_stream(EventStreamKind::Traffic, None, options, |ev| match ev {
            ServiceEvent::Traffic { up, down } => Some(TrafficSample {
                up: *up,
                down: *down,
            }),
            _ => None,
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
        self.start_ipc_stream(EventStreamKind::Memory, None, options, |ev| match ev {
            ServiceEvent::Memory { inuse, oslimit } => Some(MemorySample {
                in_use: *inuse,
                oslimit: *oslimit,
            }),
            _ => None,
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
        self.start_ipc_stream(
            EventStreamKind::Logs,
            level.map(to_ipc_log_level),
            options,
            |ev| match ev {
                ServiceEvent::Log { level, payload } => {
                    let log_type = from_ipc_log_level(*level).as_str().to_string();
                    let payload = redact_text(payload, &[], MAX_LOG_PAYLOAD_CHARS);
                    Some(LogEntry { log_type, payload }.bounded(MAX_LOG_PAYLOAD_CHARS))
                }
                _ => None,
            },
        )
        .await
    }

    async fn start_ipc_stream<T, F>(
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

fn new_route_channel(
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

fn sub_matches_spec(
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

enum SubStep {
    Done(Result<(Arc<Connection>, SubscribeEventsResult), ApiError>),
    Retry(Option<Arc<Connection>>),
}

fn result_matches_command(command: &ServiceCommand, result: &ServiceResult) -> bool {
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
    )
}

fn command_seq_mut(command: &mut ServiceCommand) -> Option<&mut u64> {
    match command {
        ServiceCommand::StartCore(c) => Some(&mut c.op_seq),
        ServiceCommand::ApplyConfig(c) => Some(&mut c.op_seq),
        ServiceCommand::StopCore { op_seq, .. } | ServiceCommand::RestartCore { op_seq, .. } => {
            Some(op_seq)
        }
        ServiceCommand::CoreRequest(c) => Some(&mut c.op_seq),
        ServiceCommand::SubscribeEvents(c) => Some(&mut c.op_seq),
        ServiceCommand::UnsubscribeEvents(c) => Some(&mut c.op_seq),
        _ => None,
    }
}

fn is_retryable_pipe_open(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::TimedOut
    ) || err.raw_os_error() == Some(ERROR_PIPE_BUSY)
}

fn frame_too_large_limit(err: &ServiceError, request: Option<&ServiceCommand>) -> usize {
    if let Some((_, tail)) = err.message.split_once(" exceeds ")
        && let Some(limit_str) = tail.strip_suffix(" byte limit")
        && let Ok(limit) = limit_str.parse::<usize>()
        && (1..=service_ipc::MAX_CONFIG_FRAME_BYTES).contains(&limit)
    {
        return limit;
    }
    match request {
        Some(cmd) => service_ipc::request_max_frame_bytes(cmd),
        None => service_ipc::MAX_RESPONSE_FRAME_BYTES,
    }
}

fn frame_error_to_api(err: &service_ipc::FrameError) -> ApiError {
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

fn decode_core_body<T: DeserializeOwned>(
    body: Option<Value>,
    core_gen: Option<Uuid>,
) -> Result<T, ApiError> {
    let Some(body) = body else {
        let err = ApiError::new(ApiErrorKind::InvalidResponse {
            detail: "core response has no JSON body".to_string(),
        });
        return Err(match core_gen {
            Some(g) => err.with_core_generation(g),
            None => err,
        });
    };
    serde_json::from_value(body).map_err(|e| {
        let err = ApiError::new(ApiErrorKind::InvalidResponse {
            detail: json_decode_detail(&e),
        });
        match core_gen {
            Some(g) => err.with_core_generation(g),
            None => err,
        }
    })
}

fn http_error_message(body: Option<&Value>) -> Option<String> {
    let body = body?;
    if let Some(msg) = body.get("message").and_then(Value::as_str) {
        return Some(redact_text(msg, &[], MAX_ERROR_MESSAGE_CHARS));
    }
    if let Some(text) = body.as_str() {
        let summary = bounded_summary(text.as_bytes(), MAX_ERROR_MESSAGE_CHARS, &[]);
        return if summary.is_empty() {
            None
        } else {
            Some(summary)
        };
    }
    let encoded = serde_json::to_vec(body).unwrap_or_default();
    let summary = bounded_summary(&encoded, MAX_ERROR_MESSAGE_CHARS, &[]);
    if summary.is_empty() {
        None
    } else {
        Some(summary)
    }
}

fn method_denied_config_error() -> ApiError {
    ApiError::new(ApiErrorKind::Service {
        code: ServiceErrorCode::MethodDenied,
        message: "config mutation via core_request is denied; use apply_config".to_string(),
    })
}

pub(crate) fn delay_ipc_timeout(timeout_ms: u32, base_timeout: Duration) -> Duration {
    Duration::from_millis(u64::from(timeout_ms))
        .saturating_add(GROUP_DELAY_IPC_MARGIN)
        .max(base_timeout)
        .min(MAX_IPC_REQUEST_TIMEOUT)
}

fn to_ipc_log_level(level: LogLevel) -> service_ipc::LogLevel {
    match level {
        LogLevel::Debug => service_ipc::LogLevel::Debug,
        LogLevel::Info => service_ipc::LogLevel::Info,
        LogLevel::Warning => service_ipc::LogLevel::Warning,
        LogLevel::Error => service_ipc::LogLevel::Error,
        LogLevel::Silent => service_ipc::LogLevel::Silent,
    }
}

fn from_ipc_log_level(level: service_ipc::LogLevel) -> LogLevel {
    match level {
        service_ipc::LogLevel::Debug => LogLevel::Debug,
        service_ipc::LogLevel::Info => LogLevel::Info,
        service_ipc::LogLevel::Warning => LogLevel::Warning,
        service_ipc::LogLevel::Error => LogLevel::Error,
        service_ipc::LogLevel::Silent => LogLevel::Silent,
    }
}

enum StreamSessionEnd {
    Cancelled,
    Ended(StreamEndReason),
    Disconnected,
    ReadTimeout,
}

fn is_non_retryable_stream_reconnect_error(err: &ApiError) -> bool {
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

struct IpcStreamTask<T, F> {
    transport: ServiceTransport,
    kind: EventStreamKind,
    level: Option<service_ipc::LogLevel>,
    generation: Uuid,
    options: StreamOptions,
    cancel: CancellationToken,
    out_tx: async_channel::Sender<GenerationEvent<T>>,
    out_rx: async_channel::Receiver<GenerationEvent<T>>,
    status_tx: watch::Sender<StreamStatus>,
    dropped: Arc<AtomicU64>,
    invalid_frames: Arc<AtomicU64>,
    conn: Arc<Connection>,
    stream_id: Uuid,
    route_rx: async_channel::Receiver<ServiceEvent>,
    map_fn: F,
}

async fn run_ipc_stream<T, F>(mut task: IpcStreamTask<T, F>)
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

impl Transport for ServiceTransport {
    fn version(&self) -> impl Future<Output = Result<VersionInfo, ApiError>> + Send {
        ServiceTransport::version(self)
    }

    fn configs(&self) -> impl Future<Output = Result<RuntimeConfigs, ApiError>> + Send {
        ServiceTransport::configs(self)
    }

    fn reload_configs(
        &self,
        path: &Path,
        force: bool,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        ServiceTransport::reload_configs(self, path, force)
    }

    fn proxies(&self) -> impl Future<Output = Result<ProxiesResponse, ApiError>> + Send {
        ServiceTransport::proxies(self)
    }

    fn rules(&self) -> impl Future<Output = Result<RulesResponse, ApiError>> + Send {
        ServiceTransport::rules(self)
    }

    fn select_proxy(
        &self,
        group: &str,
        node: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        ServiceTransport::select_proxy(self, group, node)
    }

    fn node_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> impl Future<Output = Result<u32, ApiError>> + Send {
        ServiceTransport::node_delay(self, name, test_url, timeout_ms)
    }

    fn group_delay(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> impl Future<Output = Result<BTreeMap<String, u32>, ApiError>> + Send {
        ServiceTransport::group_delay(self, group, test_url, timeout_ms)
    }

    fn connections(&self) -> impl Future<Output = Result<ConnectionsResponse, ApiError>> + Send {
        ServiceTransport::connections(self)
    }

    fn close_connection(&self, id: &str) -> impl Future<Output = Result<(), ApiError>> + Send {
        ServiceTransport::close_connection(self, id)
    }

    fn close_all_connections(&self) -> impl Future<Output = Result<(), ApiError>> + Send {
        ServiceTransport::close_all_connections(self)
    }

    fn proxy_providers(
        &self,
    ) -> impl Future<Output = Result<ProxyProvidersResponse, ApiError>> + Send {
        ServiceTransport::proxy_providers(self)
    }

    fn update_proxy_provider(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        ServiceTransport::update_proxy_provider(self, name)
    }

    fn proxy_provider_healthcheck(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        ServiceTransport::proxy_provider_healthcheck(self, name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_retryable_stream_reconnect_classifier_covers_permission_and_protocol_errors() {
        for code in [
            ServiceErrorCode::InvalidRequest,
            ServiceErrorCode::InvalidStream,
            ServiceErrorCode::RouteDenied,
            ServiceErrorCode::MethodDenied,
            ServiceErrorCode::CoreGenerationMismatch,
        ] {
            let err = ApiError::new(ApiErrorKind::Service {
                code,
                message: "test".to_string(),
            });
            assert!(is_non_retryable_stream_reconnect_error(&err), "{code:?}");
        }
        let permission_io = ApiError::new(ApiErrorKind::Transport {
            detail: "failed to open service pipe x (PermissionDenied, os=Some(5))".to_string(),
        });
        assert!(is_non_retryable_stream_reconnect_error(&permission_io));

        for code in [
            ServiceErrorCode::Timeout,
            ServiceErrorCode::Overloaded,
            ServiceErrorCode::ServiceStopping,
        ] {
            let err = ApiError::new(ApiErrorKind::Service {
                code,
                message: "retryable".to_string(),
            });
            assert!(!is_non_retryable_stream_reconnect_error(&err), "{code:?}");
        }
        assert!(!is_non_retryable_stream_reconnect_error(&ApiError::new(
            ApiErrorKind::Timeout
        )));
    }

    #[test]
    fn frame_too_large_limit_uses_reported_or_context_limit() {
        let reported = service_ipc::FrameError::FrameTooLarge {
            size: service_ipc::MAX_CONFIG_FRAME_BYTES + 1,
            limit: service_ipc::MAX_CONFIG_FRAME_BYTES,
        };
        let msg_err = ServiceError::new(ServiceErrorCode::FrameTooLarge, reported.to_string());
        assert_eq!(
            frame_too_large_limit(&msg_err, None),
            service_ipc::MAX_CONFIG_FRAME_BYTES
        );

        let apply_cmd = ServiceCommand::ApplyConfig(service_ipc::ApplyConfigCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 1,
            expected_core_generation: Uuid::new_v4(),
            semantic_yaml: "proxies: []\n".to_string(),
            profile_id: None,
            source_revision: None,
            settings_revision: 1,
            core_settings_snapshot: service_ipc::CoreSettingsSnapshot::default(),
        });
        let bare = ServiceError::new(ServiceErrorCode::FrameTooLarge, "frame too large");
        assert_eq!(
            frame_too_large_limit(&bare, Some(&apply_cmd)),
            service_ipc::MAX_CONFIG_FRAME_BYTES
        );

        let status_cmd = ServiceCommand::Status { operation_id: None };
        assert_eq!(
            frame_too_large_limit(&bare, Some(&status_cmd)),
            service_ipc::MAX_NORMAL_FRAME_BYTES
        );
        assert_eq!(
            frame_too_large_limit(&bare, None),
            service_ipc::MAX_RESPONSE_FRAME_BYTES
        );
    }

    #[test]
    fn add_route_flush_is_atomic_with_concurrent_dispatch_order() {
        const TRIALS: usize = 2000;
        const WARM: usize = 24;
        const TOTAL: usize = 56;

        for trial in 0..TRIALS {
            let (writer_io, _peer_io) = tokio::io::duplex(64);
            let conn = Connection {
                writer: AsyncMutex::new(Box::new(writer_io) as PipeWriter),
                cancel: CancellationToken::new(),
                closed: AtomicBool::new(false),
                pending: Mutex::new(HashMap::new()),
                routes: Mutex::new(RouteTable {
                    streams: HashMap::new(),
                    unmatched: VecDeque::new(),
                }),
                max_pending: 16,
            };
            let stream_id = Uuid::new_v4();
            let (route_tx, route_rx) = new_route_channel(EventStreamKind::Logs);
            let route = StreamRoute {
                core_generation: Uuid::new_v4(),
                kind: EventStreamKind::Logs,
                tx: route_tx,
                rx: route_rx.clone(),
                dropped: Arc::new(AtomicU64::new(0)),
                invalid_frames: Arc::new(AtomicU64::new(0)),
            };
            let core_gen = route.core_generation;
            let barrier = std::sync::Barrier::new(2);
            let send_log = |seq: usize| {
                conn.dispatch_event(EventEnvelope::new(
                    core_gen,
                    stream_id,
                    ServiceEvent::Log {
                        level: service_ipc::LogLevel::Info,
                        payload: seq.to_string(),
                    },
                ));
            };

            std::thread::scope(|s| {
                let barrier_ref = &barrier;
                s.spawn(move || {
                    for seq in 0..WARM {
                        send_log(seq);
                    }
                    barrier_ref.wait();
                    for seq in WARM..TOTAL {
                        std::thread::yield_now();
                        send_log(seq);
                    }
                });
                barrier.wait();
                conn.add_route(stream_id, route);
            });

            let mut got = Vec::new();
            while let Ok(ev) = route_rx.try_recv() {
                if let ServiceEvent::Log { payload, .. } = ev
                    && let Ok(seq) = payload.parse::<usize>()
                {
                    got.push(seq);
                }
            }
            let expected: Vec<usize> = (0..TOTAL).collect();
            assert_eq!(got, expected, "FIFO order broken on trial {trial}");
        }
    }

    #[test]
    fn frame_too_large_limit_rejects_invalid_peer_limits() {
        let status_cmd = ServiceCommand::Status { operation_id: None };
        let apply_cmd = ServiceCommand::ApplyConfig(service_ipc::ApplyConfigCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 1,
            expected_core_generation: Uuid::new_v4(),
            semantic_yaml: "proxies: []\n".to_string(),
            profile_id: None,
            source_revision: None,
            settings_revision: 1,
            core_settings_snapshot: service_ipc::CoreSettingsSnapshot::default(),
        });

        for valid in [
            service_ipc::MAX_NORMAL_FRAME_BYTES,
            service_ipc::MAX_RESPONSE_FRAME_BYTES,
            service_ipc::MAX_CONFIG_FRAME_BYTES,
        ] {
            let err = ServiceError::new(
                ServiceErrorCode::FrameTooLarge,
                format!("IPC frame of {valid} bytes exceeds {valid} byte limit"),
            );
            assert_eq!(frame_too_large_limit(&err, Some(&status_cmd)), valid);
        }

        let invalid_messages = [
            "IPC frame of 10 bytes exceeds 0 byte limit".to_string(),
            format!(
                "IPC frame of 10 bytes exceeds {} byte limit",
                service_ipc::MAX_CONFIG_FRAME_BYTES + 1
            ),
            format!("IPC frame of 10 bytes exceeds {} byte limit", usize::MAX),
            "IPC frame of 10 bytes exceeds 99999999999999999999999999999999 byte limit".to_string(),
            "IPC frame of 10 bytes exceeds -1 byte limit".to_string(),
            "IPC frame of 10 bytes exceeds abc byte limit".to_string(),
            "IPC frame of 10 bytes exceeds byte limit".to_string(),
            "IPC frame of 10 bytes exceeds 65536 bytes limit".to_string(),
            "IPC frame of 10 bytes exceeds 65536 byte limit extra".to_string(),
        ];
        for message in invalid_messages {
            let err = ServiceError::new(ServiceErrorCode::FrameTooLarge, message.clone());
            assert_eq!(
                frame_too_large_limit(&err, Some(&status_cmd)),
                service_ipc::MAX_NORMAL_FRAME_BYTES,
                "normal request fallback for {message:?}"
            );
            assert_eq!(
                frame_too_large_limit(&err, Some(&apply_cmd)),
                service_ipc::MAX_CONFIG_FRAME_BYTES,
                "config request fallback for {message:?}"
            );
            assert_eq!(
                frame_too_large_limit(&err, None),
                service_ipc::MAX_RESPONSE_FRAME_BYTES,
                "response fallback for {message:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_add_route_after_close_delivers_buffered_log_then_closes() {
        let (writer_io, _peer_io) = tokio::io::duplex(64);
        let conn = Arc::new(Connection {
            writer: AsyncMutex::new(Box::new(writer_io) as PipeWriter),
            cancel: CancellationToken::new(),
            closed: AtomicBool::new(false),
            pending: Mutex::new(HashMap::new()),
            routes: Mutex::new(RouteTable {
                streams: HashMap::new(),
                unmatched: VecDeque::new(),
            }),
            max_pending: 16,
        });
        let core_gen = Uuid::new_v4();
        let stream_id = Uuid::new_v4();
        let other_stream_id = Uuid::new_v4();

        conn.dispatch_event(EventEnvelope::new(
            core_gen,
            other_stream_id,
            ServiceEvent::Log {
                level: service_ipc::LogLevel::Info,
                payload: "unrelated-stream".to_string(),
            },
        ));
        conn.dispatch_event(EventEnvelope::new(
            core_gen,
            stream_id,
            ServiceEvent::Log {
                level: service_ipc::LogLevel::Info,
                payload: "buffered-before-close".to_string(),
            },
        ));
        conn.dispatch_event(EventEnvelope::new(
            core_gen,
            stream_id,
            ServiceEvent::StreamEnded {
                reason: StreamEndReason::CoreStopped,
            },
        ));

        conn.close();
        assert!(conn.is_closed());

        let (route_tx, route_rx) = new_route_channel(EventStreamKind::Logs);
        conn.add_route(
            stream_id,
            StreamRoute {
                core_generation: core_gen,
                kind: EventStreamKind::Logs,
                tx: route_tx,
                rx: route_rx.clone(),
                dropped: Arc::new(AtomicU64::new(0)),
                invalid_frames: Arc::new(AtomicU64::new(0)),
            },
        );

        {
            let table = conn.routes.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                !table.streams.contains_key(&stream_id),
                "closed connection must not retain a late route sender in streams"
            );
            assert!(
                table.unmatched.iter().all(|ev| ev.stream_id != stream_id),
                "consumed early events must be removed from unmatched"
            );
            assert_eq!(
                table.unmatched.len(),
                1,
                "unrelated unmatched stays bounded"
            );
        }

        let transport = ServiceTransport::with_options(ServiceTransportOptions {
            pipe_name: r"\\.\pipe\gpui-proxy-m47-late-close-test".to_string(),
            ..ServiceTransportOptions::default()
        })
        .unwrap();
        let cancel = CancellationToken::new();
        let (out_tx, out_rx) = async_channel::bounded(16);
        let (status_tx, status_rx) = watch::channel(StreamStatus::Connected);

        let task_handle = tokio::spawn(run_ipc_stream(IpcStreamTask {
            transport,
            kind: EventStreamKind::Logs,
            level: Some(service_ipc::LogLevel::Info),
            generation: core_gen,
            options: StreamOptions::default(),
            cancel,
            out_tx,
            out_rx: out_rx.clone(),
            status_tx,
            dropped: Arc::new(AtomicU64::new(0)),
            invalid_frames: Arc::new(AtomicU64::new(0)),
            conn: conn.clone(),
            stream_id,
            route_rx,
            map_fn: |ev: &ServiceEvent| match ev {
                ServiceEvent::Log { payload, .. } => Some(payload.clone()),
                _ => None,
            },
        }));

        let delivered = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("buffered log delivered without timeout")
            .expect("output channel yields buffered log");
        assert_eq!(delivered.core_generation, core_gen);
        assert_eq!(delivered.payload, "buffered-before-close");

        let mut status_watcher = status_rx;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if matches!(
                    *status_watcher.borrow_and_update(),
                    StreamStatus::Closed { .. }
                ) {
                    break;
                }
                status_watcher
                    .changed()
                    .await
                    .expect("status channel open until Closed");
            }
        })
        .await
        .expect("stream enters Closed without reconnect or permanent hang");

        assert!(
            tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
                .await
                .expect("output closes without hanging")
                .is_err(),
            "no duplicate delivery after buffered log"
        );
        tokio::time::timeout(Duration::from_secs(1), task_handle)
            .await
            .expect("run_ipc_stream exits")
            .unwrap();
        conn.close();
    }

    struct DeniedConnector(Arc<AtomicU64>);

    impl IpcConnector for DeniedConnector {
        fn connect<'a>(&'a self, _: &'a str) -> IpcConnectFut<'a> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied by test connector",
                ))
            })
        }
    }

    #[tokio::test]
    async fn custom_ipc_connector_drives_single_non_retryable_attempt() {
        let calls = Arc::new(AtomicU64::new(0));
        let transport = ServiceTransport::with_connector(
            ServiceTransportOptions {
                pipe_name: r"\\.\pipe\gpui-proxy-wp08a-connector-test".to_string(),
                ..ServiceTransportOptions::default()
            },
            Arc::new(DeniedConnector(calls.clone())),
        )
        .unwrap();
        let err = transport.status().await.unwrap_err();
        match &err.kind {
            ApiErrorKind::Transport { detail } => {
                assert!(
                    detail.contains("failed to open service pipe"),
                    "detail: {detail}"
                );
            }
            other => panic!("expected transport error, got {other:?}"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
