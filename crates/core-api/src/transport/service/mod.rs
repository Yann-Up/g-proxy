mod connection;
mod geo;
mod reconcile;
mod streams;
#[cfg(test)]
mod tests;

use super::Transport;
use crate::error::{ApiError, ApiErrorKind, bounded_summary, json_decode_detail, redact_text};
use crate::realtime::{
    RECONNECT_RESET_AFTER, RealtimeStream, StreamOptions, StreamStatus, bump, send_bounded,
};
use crate::rest;
use crate::transport::service::connection::Connection;
use crate::transport::service::reconcile::method_denied_config_error;
use crate::transport::service::streams::from_ipc_log_level;
use crate::transport::service::streams::to_ipc_log_level;
use crate::types::{
    ConnectionsResponse, DelayResponse, GenerationEvent, LogEntry, LogLevel, MemorySample,
    ProxiesResponse, ProxyProvidersResponse, RuleProvidersResponse, RulesResponse, RuntimeConfigs,
    SelectProxyRequest, TrafficSample, VersionInfo,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use service_ipc::types::MAX_LOG_TAIL_LINES;
use service_ipc::{
    ApplyConfigCommand, ApplyConfigResult, ApplyGeoUpdateCommand, ApplyGeoUpdateResult, CoreMethod,
    CoreRequestCommand, CoreResponseResult, EventEnvelope, EventStreamKind, EventStreamSpec,
    GeoStatusResult, GetLogTailCommand, LogTailResult, OperationState, OperationStatusReport,
    ResponseEnvelope, ServerFrame, ServiceCommand, ServiceCoreState, ServiceError,
    ServiceErrorCode, ServiceEvent, ServiceRequest, ServiceResult, ServiceStatus, StartCoreCommand,
    StartCoreResult, StreamEndReason, SubscribeEventsCommand, SubscribeEventsResult,
    UnsubscribeEventsCommand,
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::limits::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, MAX_CONNECTIONS, MAX_ERROR_MESSAGE_CHARS,
    MAX_PROVIDER_PROXIES, MAX_PROXY_PROVIDERS, MAX_RULE_PROVIDERS, MAX_RULES, invalid_config,
    invalid_limit_error,
};

const DEFAULT_RECONCILE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_MAX_PENDING: usize = 256;
const MAX_MAX_PENDING: usize = 4096;
const MAX_UNMATCHED_EVENTS: usize = 64;
const RECONCILE_POLL_INTERVAL: Duration = Duration::from_millis(50);
const RECONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(50);
const UNSUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_LOG_PAYLOAD_CHARS: usize = 16 * 1024;
const MAX_JOURNALED_RETRIES: u32 = 1;
const MAX_STALE_OP_RETRIES: u32 = 3;
const ERROR_PIPE_BUSY: i32 = 231;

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

type PipeReader = Box<dyn AsyncRead + Send + Unpin>;

type PipeWriter = Box<dyn AsyncWrite + Send + Unpin>;

#[derive(Debug)]
enum RtError {
    Timeout,
    Disconnected,
    Protocol,
    Service(ServiceError),
    Api(ApiError),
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

    fn node_delay_with_expected(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> impl Future<Output = Result<u32, ApiError>> + Send {
        ServiceTransport::node_delay_with_expected(self, name, test_url, timeout_ms, expected)
    }

    fn group_delay(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> impl Future<Output = Result<BTreeMap<String, u32>, ApiError>> + Send {
        ServiceTransport::group_delay(self, group, test_url, timeout_ms)
    }

    fn group_delay_with_expected(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> impl Future<Output = Result<BTreeMap<String, u32>, ApiError>> + Send {
        ServiceTransport::group_delay_with_expected(self, group, test_url, timeout_ms, expected)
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

    fn flush_fake_ip_cache(&self) -> impl Future<Output = Result<(), ApiError>> + Send {
        ServiceTransport::flush_fake_ip_cache(self)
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

    fn rule_providers(
        &self,
    ) -> impl Future<Output = Result<RuleProvidersResponse, ApiError>> + Send {
        ServiceTransport::rule_providers(self)
    }

    fn update_rule_provider(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        ServiceTransport::update_rule_provider(self, name)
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

    pub async fn configs(&self) -> Result<RuntimeConfigs, ApiError> {
        self.core_json(CoreMethod::Get, rest::configs_path(), "", None, None)
            .await
    }

    /// Service mode forbids `PATCH /configs` via `core_request`; callers must use `apply_config`.
    pub async fn patch_configs(&self, _body: &Value) -> Result<(), ApiError> {
        Err(self.tag(method_denied_config_error(), self.core_generation()))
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

    pub async fn connections_snapshot(&self) -> Result<ConnectionsResponse, ApiError> {
        self.connections().await
    }

    pub async fn close_connection(&self, id: &str) -> Result<(), ApiError> {
        let path = rest::connection_path(id).map_err(|e| self.tag(e, None))?;
        self.core_status_call(CoreMethod::Delete, path, None).await
    }

    pub async fn update_proxy_provider(&self, name: &str) -> Result<(), ApiError> {
        let path = rest::proxy_provider_path(name).map_err(|e| self.tag(e, None))?;
        self.core_status_call(CoreMethod::Put, path, None).await
    }

    pub async fn healthcheck_proxy_provider(&self, name: &str) -> Result<(), ApiError> {
        self.proxy_provider_healthcheck(name).await
    }

    /// Lists rule providers via service `core_request`, subject to the service route/method
    /// allowlist and running `core_generation` checks.
    pub async fn rule_providers(&self) -> Result<RuleProvidersResponse, ApiError> {
        let response: RuleProvidersResponse = self
            .core_json(CoreMethod::Get, rest::rule_providers_path(), "", None, None)
            .await?;
        if response.providers.len() > MAX_RULE_PROVIDERS {
            return Err(self.invalid_limit("rule providers", MAX_RULE_PROVIDERS));
        }
        Ok(response)
    }

    pub async fn update_rule_provider(&self, name: &str) -> Result<(), ApiError> {
        let path = rest::rule_provider_path(name).map_err(|e| self.tag(e, None))?;
        self.core_status_call(CoreMethod::Put, path, None).await
    }

    /// Flushes mihomo's Fake-IP cache through the service `core_request` route allowlist.
    /// Requires exact `POST /cache/fakeip/flush` with no query or body and a running `core_generation`.
    pub async fn flush_fake_ip_cache(&self) -> Result<(), ApiError> {
        self.core_status_call(CoreMethod::Post, rest::fakeip_flush_path(), None)
            .await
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

    fn invalid_limit(&self, what: &str, limit: usize) -> ApiError {
        self.tag(invalid_limit_error(what, limit), self.core_generation())
    }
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
