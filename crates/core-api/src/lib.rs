//! mihomo control-plane client types, local loopback REST transport, and authenticated realtime streams.
//!
//! `LocalTransport` builds its reqwest client with `.no_proxy()` and restricts its base URL to
//! loopback. WebSocket streams connect directly to loopback without environment proxies, require a
//! Bearer header, bound frame decoding, and cancel via their handle or generation cancellation token.

pub mod error;
pub mod realtime;
pub mod rest;
pub mod transport;
pub mod types;

pub use error::{ApiError, ApiErrorKind};
pub use realtime::{
    CancellationToken, RealtimeStream, ReconnectPolicy, StreamOptions, StreamStatus,
};
pub use transport::{Transport, local::LocalTransport};
pub use types::{
    ConnectionInfo, ConnectionMetadata, ConnectionsResponse, DelayResponse, GenerationEvent,
    GenerationFilter, LogEntry, LogLevel, MemorySample, ProxiesResponse, ProxyHistory, ProxyInfo,
    ProxyProviderInfo, ProxyProvidersResponse, ReloadConfigRequest, RuleInfo, RuleStats,
    RulesResponse, RuntimeConfigs, TrafficSample, TunRuntimeConfig, VersionInfo,
};
