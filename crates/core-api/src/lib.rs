//! mihomo control-plane client types, local loopback REST transport, and authenticated realtime streams.
//!
//! `LocalTransport` uses fresh direct loopback HTTP/1.1 TCP connections with redirects disabled and
//! restricts its base URL to loopback; 3xx responses are surfaced as `HttpStatus` without following
//! `Location` (preventing SSRF, HTTPS downgrade, or Bearer credential leakage). WebSocket streams connect directly to loopback without environment proxies, require a
//! Bearer header, bound frame decoding, and cancel via their handle or generation cancellation token.
//! `ServiceTransport` talks to the privileged P3 service over the service-ipc named pipe without a
//! UI-held mihomo secret; config persistence goes through `apply_config` and `reload_configs`/`patch_configs`
//! are refused locally with `MethodDenied`.

pub mod error;
pub mod http1;
pub mod realtime;
pub mod rest;
pub mod transport;
pub mod types;
mod ws_client;

pub use error::{ApiError, ApiErrorKind};
pub use realtime::{
    CancellationToken, RealtimeStream, ReconnectPolicy, StreamOptions, StreamStatus,
};
pub use transport::{
    Transport, local::LocalTransport, service::ServiceTransport, service::ServiceTransportOptions,
};
pub use types::{
    ConnectionInfo, ConnectionMetadata, ConnectionsResponse, DelayResponse, GenerationEvent,
    GenerationFilter, LogEntry, LogLevel, MemorySample, ProviderSubscriptionInfo, ProxiesResponse,
    ProxyHistory, ProxyInfo, ProxyProviderInfo, ProxyProvidersResponse, ReloadConfigRequest,
    RuleInfo, RuleProviderInfo, RuleProvidersResponse, RuleStats, RulesResponse, RuntimeConfigs,
    TrafficSample, TunRuntimeConfig, VersionInfo,
};
