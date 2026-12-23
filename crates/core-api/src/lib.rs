//! mihomo control-plane client types and local loopback REST transport (design §§4.2, 7, 11, 12).
//!
//! `LocalTransport` always builds its reqwest client with `.no_proxy()` and restricts its base URL
//! to loopback, so controller calls cannot be hijacked by `HTTP_PROXY` or a system proxy. Secrets
//! never appear in `Debug` output or errors, and non-2xx error summaries are bounded.

pub mod error;
pub mod rest;
pub mod transport;
pub mod types;

pub use error::{ApiError, ApiErrorKind};
pub use transport::{Transport, local::LocalTransport};
pub use types::{
    DelayResponse, GenerationEvent, GenerationFilter, ProxiesResponse, ProxyHistory, ProxyInfo,
    ReloadConfigRequest, RuleInfo, RulesResponse, RuntimeConfigs, TunRuntimeConfig, VersionInfo,
};
