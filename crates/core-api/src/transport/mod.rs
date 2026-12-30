use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;

use crate::error::ApiError;
use crate::types::{
    ConnectionsResponse, ProxiesResponse, ProxyProvidersResponse, RulesResponse, RuntimeConfigs,
    VersionInfo,
};

pub(crate) mod limits;
pub mod local;
pub mod service;

pub use local::LocalTransport;
pub use service::{ServiceTransport, ServiceTransportOptions};

/// Shared mihomo business control interface (design §7). `ServiceTransport` (P3) implements the
/// same trait over IPC without giving the UI the service-mode secret.
pub trait Transport: Clone + Send + Sync + 'static {
    fn version(&self) -> impl Future<Output = Result<VersionInfo, ApiError>> + Send;
    fn configs(&self) -> impl Future<Output = Result<RuntimeConfigs, ApiError>> + Send;
    fn reload_configs(
        &self,
        path: &Path,
        force: bool,
    ) -> impl Future<Output = Result<(), ApiError>> + Send;
    fn proxies(&self) -> impl Future<Output = Result<ProxiesResponse, ApiError>> + Send;
    fn rules(&self) -> impl Future<Output = Result<RulesResponse, ApiError>> + Send;
    fn select_proxy(
        &self,
        group: &str,
        node: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send;
    fn node_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> impl Future<Output = Result<u32, ApiError>> + Send;
    fn node_delay_with_expected(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
        _expected: Option<&str>,
    ) -> impl Future<Output = Result<u32, ApiError>> + Send {
        self.node_delay(name, test_url, timeout_ms)
    }
    fn group_delay(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> impl Future<Output = Result<BTreeMap<String, u32>, ApiError>> + Send;
    fn group_delay_with_expected(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
        _expected: Option<&str>,
    ) -> impl Future<Output = Result<BTreeMap<String, u32>, ApiError>> + Send {
        self.group_delay(group, test_url, timeout_ms)
    }
    fn connections(&self) -> impl Future<Output = Result<ConnectionsResponse, ApiError>> + Send;
    fn close_connection(&self, id: &str) -> impl Future<Output = Result<(), ApiError>> + Send;
    fn close_all_connections(&self) -> impl Future<Output = Result<(), ApiError>> + Send;
    fn flush_fake_ip_cache(&self) -> impl Future<Output = Result<(), ApiError>> + Send;
    fn proxy_providers(
        &self,
    ) -> impl Future<Output = Result<ProxyProvidersResponse, ApiError>> + Send;
    fn update_proxy_provider(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send;
    fn proxy_provider_healthcheck(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send;
    fn rule_providers(
        &self,
    ) -> impl Future<Output = Result<crate::types::RuleProvidersResponse, ApiError>> + Send;
    fn update_rule_provider(&self, name: &str)
    -> impl Future<Output = Result<(), ApiError>> + Send;
}
