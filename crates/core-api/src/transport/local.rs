use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use serde::de::DeserializeOwned;
use uuid::Uuid;

use super::Transport;
use super::limits::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, MAX_CONNECTIONS, MAX_ERROR_MESSAGE_CHARS,
    MAX_PROVIDER_PROXIES, MAX_PROXY_PROVIDERS, MAX_RULE_PROVIDERS, MAX_RULES,
};
use crate::error::{ApiError, ApiErrorKind, bounded_summary, json_decode_detail, redact_text};
use crate::http1::{self, HttpClientError};
use crate::rest;
use crate::types::{
    ConnectionsResponse, DelayResponse, ProxiesResponse, ProxyProvidersResponse,
    RuleProvidersResponse, RulesResponse, RuntimeConfigs, VersionInfo,
};

const MAX_JSON_BODY_BYTES: usize = 5 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
#[derive(Clone)]
pub struct LocalTransport {
    pub(crate) base_url: url::Url,
    pub(crate) core_generation: Uuid,
    request_timeout: Duration,
    pub(crate) secret: String,
}

impl fmt::Debug for LocalTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalTransport")
            .field("base_url", &self.base_url)
            .field("secret", &"<redacted>")
            .field("core_generation", &self.core_generation)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl LocalTransport {
    pub fn new(controller_port: u16, secret: impl Into<String>) -> Result<Self, ApiError> {
        if controller_port == 0 {
            return Err(ApiErrorKind::InvalidControllerUrl.into());
        }
        let base_url = url::Url::parse(&format!("http://127.0.0.1:{controller_port}"))
            .map_err(|_| ApiError::from(ApiErrorKind::InvalidControllerUrl))?;
        Self::with_base_url(base_url, secret)
    }

    pub fn with_base_url(base_url: url::Url, secret: impl Into<String>) -> Result<Self, ApiError> {
        rest::validate_controller_base(&base_url)?;
        Self::build(base_url, secret.into(), DEFAULT_REQUEST_TIMEOUT)
    }

    pub fn with_request_timeout(
        base_url: url::Url,
        secret: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, ApiError> {
        rest::validate_controller_base(&base_url)?;
        if timeout.is_zero() {
            return Err(ApiErrorKind::InvalidControllerUrl.into());
        }
        Self::build(base_url, secret.into(), timeout)
    }

    fn build(base_url: url::Url, secret: String, timeout: Duration) -> Result<Self, ApiError> {
        if !http1::is_valid_header_secret(&secret) {
            return Err(ApiErrorKind::InvalidControllerUrl.into());
        }
        Ok(Self {
            base_url,
            core_generation: Uuid::new_v4(),
            request_timeout: timeout,
            secret,
        })
    }

    pub fn with_core_generation(mut self, generation: Uuid) -> Self {
        self.core_generation = generation;
        self
    }

    pub fn core_generation(&self) -> Uuid {
        self.core_generation
    }

    pub fn base_url(&self) -> &url::Url {
        &self.base_url
    }

    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    pub async fn patch_configs(&self, body: &serde_json::Value) -> Result<(), ApiError> {
        self.send_status("PATCH", &rest::configs_path(), "", Some(body))
            .await
    }

    fn url(&self, path: &str, query: &str) -> Result<url::Url, ApiError> {
        rest::endpoint_url(&self.base_url, &format!("{path}{query}"))
            .map_err(|e| e.with_core_generation(self.core_generation))
    }

    fn tagged(&self, err: ApiError) -> ApiError {
        if err.core_generation.is_none() {
            err.with_core_generation(self.core_generation)
        } else {
            err
        }
    }

    fn map_http_err(&self, err: HttpClientError) -> ApiError {
        let kind = match err {
            HttpClientError::Timeout => ApiErrorKind::Timeout,
            HttpClientError::Transport(detail) => ApiErrorKind::Transport {
                detail: redact_text(&detail, &[&self.secret], 256),
            },
        };
        self.tagged(ApiError::new(kind))
    }

    async fn execute(
        &self,
        method: &str,
        path: &str,
        query: &str,
        body: Option<&serde_json::Value>,
        timeout_override: Option<Duration>,
    ) -> Result<http1::LoopbackHttpResponse, ApiError> {
        let url = self.url(path, query)?;
        let payload = match body {
            Some(value) => serde_json::to_vec(value).map_err(|e| {
                self.tagged(ApiError::new(ApiErrorKind::Transport {
                    detail: format!("request body encode failed: {e}"),
                }))
            })?,
            None => Vec::new(),
        };
        let target = match url.query() {
            Some(q) => format!("{}?{}", url.path(), q),
            None => url.path().to_string(),
        };
        let total_timeout = timeout_override.unwrap_or(self.request_timeout);
        http1::send_loopback_request(http1::LoopbackRequest {
            url: &url,
            method,
            path_and_query: &target,
            bearer_secret: Some(&self.secret),
            content_type: if body.is_some() {
                Some("application/json")
            } else {
                None
            },
            body: &payload,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT.min(total_timeout),
            total_timeout,
            success_max_bytes: MAX_JSON_BODY_BYTES,
            error_max_bytes: MAX_ERROR_BODY_BYTES,
        })
        .await
        .map_err(|e| self.map_http_err(e))
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        query: &str,
        body: Option<&serde_json::Value>,
        timeout_override: Option<Duration>,
    ) -> Result<T, ApiError> {
        let resp = self
            .execute(method, path, query, body, timeout_override)
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(self.http_error(&resp));
        }
        if resp.exceeded_limit {
            return Err(self.tagged(ApiError::new(ApiErrorKind::ResponseTooLarge {
                limit: MAX_JSON_BODY_BYTES,
            })));
        }
        serde_json::from_slice(&resp.body).map_err(|e| {
            self.tagged(ApiError::new(ApiErrorKind::InvalidResponse {
                detail: json_decode_detail(&e),
            }))
        })
    }

    async fn send_status(
        &self,
        method: &str,
        path: &str,
        query: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<(), ApiError> {
        let resp = self.execute(method, path, query, body, None).await?;
        if !(200..300).contains(&resp.status) {
            return Err(self.http_error(&resp));
        }
        Ok(())
    }

    fn http_error(&self, resp: &http1::LoopbackHttpResponse) -> ApiError {
        let body: &[u8] = if resp.exceeded_limit { &[] } else { &resp.body };
        let message = parse_error_message(body, &self.secret);
        self.tagged(ApiError::new(ApiErrorKind::HttpStatus {
            status: resp.status,
            message,
        }))
    }

    fn invalid_limit(&self, what: &str, limit: usize) -> ApiError {
        self.tagged(ApiError::new(ApiErrorKind::InvalidResponse {
            detail: format!("{what} count exceeds limit {limit}"),
        }))
    }

    pub async fn version(&self) -> Result<VersionInfo, ApiError> {
        self.send_json("GET", &rest::version_path(), "", None, None)
            .await
    }

    pub async fn configs(&self) -> Result<RuntimeConfigs, ApiError> {
        self.send_json("GET", &rest::configs_path(), "", None, None)
            .await
    }

    pub async fn reload_configs(&self, path: &Path, force: bool) -> Result<(), ApiError> {
        let path_str = path
            .to_str()
            .ok_or_else(|| self.tagged(ApiErrorKind::InvalidPathEncoding.into()))?
            .to_string();
        self.send_status(
            "PUT",
            &rest::configs_path(),
            &rest::reload_configs_query(force),
            Some(&serde_json::json!({ "path": path_str })),
        )
        .await
    }

    pub async fn flush_fake_ip_cache(&self) -> Result<(), ApiError> {
        let resp = self
            .execute("POST", &rest::fakeip_flush_path(), "", None, None)
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(self.http_error(&resp));
        }
        if resp.exceeded_limit {
            return Err(self.tagged(ApiError::new(ApiErrorKind::ResponseTooLarge {
                limit: MAX_JSON_BODY_BYTES,
            })));
        }
        Ok(())
    }

    pub async fn proxies(&self) -> Result<ProxiesResponse, ApiError> {
        self.send_json("GET", &rest::proxies_path(), "", None, None)
            .await
    }

    pub async fn rules(&self) -> Result<RulesResponse, ApiError> {
        let rules: RulesResponse = self
            .send_json("GET", &rest::rules_path(), "", None, None)
            .await?;
        if rules.rules.len() > MAX_RULES {
            return Err(self.invalid_limit("rules", MAX_RULES));
        }
        Ok(rules)
    }

    pub async fn connections(&self) -> Result<ConnectionsResponse, ApiError> {
        let snapshot: ConnectionsResponse = self
            .send_json("GET", &rest::connections_path(), "", None, None)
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
        let path = rest::connection_path(id).map_err(|e| self.tagged(e))?;
        self.send_status("DELETE", &path, "", None).await
    }

    pub async fn close_all_connections(&self) -> Result<(), ApiError> {
        self.send_status("DELETE", &rest::connections_path(), "", None)
            .await
    }

    pub async fn proxy_providers(&self) -> Result<ProxyProvidersResponse, ApiError> {
        let response: ProxyProvidersResponse = self
            .send_json("GET", &rest::proxy_providers_path(), "", None, None)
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
        let path = rest::proxy_provider_path(name).map_err(|e| self.tagged(e))?;
        self.send_status("PUT", &path, "", None).await
    }

    pub async fn proxy_provider_healthcheck(&self, name: &str) -> Result<(), ApiError> {
        let path = rest::proxy_provider_healthcheck_path(name).map_err(|e| self.tagged(e))?;
        self.send_status("GET", &path, "", None).await
    }

    pub async fn healthcheck_proxy_provider(&self, name: &str) -> Result<(), ApiError> {
        self.proxy_provider_healthcheck(name).await
    }

    pub async fn rule_providers(&self) -> Result<RuleProvidersResponse, ApiError> {
        let response: RuleProvidersResponse = self
            .send_json("GET", &rest::rule_providers_path(), "", None, None)
            .await?;
        if response.providers.len() > MAX_RULE_PROVIDERS {
            return Err(self.invalid_limit("rule providers", MAX_RULE_PROVIDERS));
        }
        Ok(response)
    }

    pub async fn update_rule_provider(&self, name: &str) -> Result<(), ApiError> {
        let path = rest::rule_provider_path(name).map_err(|e| self.tagged(e))?;
        self.send_status("PUT", &path, "", None).await
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> Result<(), ApiError> {
        let path = rest::select_proxy_path(group).map_err(|e| self.tagged(e))?;
        self.send_status("PUT", &path, "", Some(&serde_json::json!({ "name": node })))
            .await
    }

    pub async fn node_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<u32, ApiError> {
        self.node_delay_with_expected(name, test_url, timeout_ms, None)
            .await
    }

    pub async fn node_delay_with_expected(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> Result<u32, ApiError> {
        let path = rest::node_delay_path(name).map_err(|e| self.tagged(e))?;
        let http_timeout = delay_http_timeout(timeout_ms, self.request_timeout);
        let parsed: DelayResponse = self
            .send_json(
                "GET",
                &path,
                &rest::delay_query_with_expected(test_url, timeout_ms, expected),
                None,
                Some(http_timeout),
            )
            .await?;
        Ok(parsed.delay)
    }

    pub async fn group_delay(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<BTreeMap<String, u32>, ApiError> {
        self.group_delay_with_expected(group, test_url, timeout_ms, None)
            .await
    }

    pub async fn group_delay_with_expected(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> Result<BTreeMap<String, u32>, ApiError> {
        let path = rest::group_delay_path(group).map_err(|e| self.tagged(e))?;
        let http_timeout = delay_http_timeout(timeout_ms, self.request_timeout);
        self.send_json(
            "GET",
            &path,
            &rest::delay_query_with_expected(test_url, timeout_ms, expected),
            None,
            Some(http_timeout),
        )
        .await
    }
}

fn delay_http_timeout(timeout_ms: u32, base_timeout: Duration) -> Duration {
    super::limits::delay_ipc_timeout(timeout_ms, base_timeout)
}

fn parse_error_message(body: &[u8], secret: &str) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(msg) = value.get("message").and_then(|m| m.as_str())
    {
        return Some(bounded_summary(
            msg.as_bytes(),
            MAX_ERROR_MESSAGE_CHARS,
            &[secret],
        ));
    }
    let summary = bounded_summary(body, MAX_ERROR_MESSAGE_CHARS, &[secret]);
    if summary.is_empty() {
        None
    } else {
        Some(summary)
    }
}

impl Transport for LocalTransport {
    fn version(&self) -> impl Future<Output = Result<VersionInfo, ApiError>> + Send {
        LocalTransport::version(self)
    }

    fn configs(&self) -> impl Future<Output = Result<RuntimeConfigs, ApiError>> + Send {
        LocalTransport::configs(self)
    }

    fn reload_configs(
        &self,
        path: &Path,
        force: bool,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        LocalTransport::reload_configs(self, path, force)
    }

    fn proxies(&self) -> impl Future<Output = Result<ProxiesResponse, ApiError>> + Send {
        LocalTransport::proxies(self)
    }

    fn select_proxy(
        &self,
        group: &str,
        node: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        LocalTransport::select_proxy(self, group, node)
    }

    fn rules(&self) -> impl Future<Output = Result<RulesResponse, ApiError>> + Send {
        LocalTransport::rules(self)
    }

    fn node_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> impl Future<Output = Result<u32, ApiError>> + Send {
        LocalTransport::node_delay(self, name, test_url, timeout_ms)
    }

    fn node_delay_with_expected(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> impl Future<Output = Result<u32, ApiError>> + Send {
        LocalTransport::node_delay_with_expected(self, name, test_url, timeout_ms, expected)
    }

    fn group_delay(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> impl Future<Output = Result<BTreeMap<String, u32>, ApiError>> + Send {
        LocalTransport::group_delay(self, group, test_url, timeout_ms)
    }

    fn group_delay_with_expected(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> impl Future<Output = Result<BTreeMap<String, u32>, ApiError>> + Send {
        LocalTransport::group_delay_with_expected(self, group, test_url, timeout_ms, expected)
    }

    fn connections(&self) -> impl Future<Output = Result<ConnectionsResponse, ApiError>> + Send {
        LocalTransport::connections(self)
    }

    fn close_connection(&self, id: &str) -> impl Future<Output = Result<(), ApiError>> + Send {
        LocalTransport::close_connection(self, id)
    }

    fn close_all_connections(&self) -> impl Future<Output = Result<(), ApiError>> + Send {
        LocalTransport::close_all_connections(self)
    }

    fn flush_fake_ip_cache(&self) -> impl Future<Output = Result<(), ApiError>> + Send {
        LocalTransport::flush_fake_ip_cache(self)
    }

    fn proxy_providers(
        &self,
    ) -> impl Future<Output = Result<ProxyProvidersResponse, ApiError>> + Send {
        LocalTransport::proxy_providers(self)
    }

    fn update_proxy_provider(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        LocalTransport::update_proxy_provider(self, name)
    }

    fn proxy_provider_healthcheck(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        LocalTransport::proxy_provider_healthcheck(self, name)
    }

    fn rule_providers(
        &self,
    ) -> impl Future<Output = Result<RuleProvidersResponse, ApiError>> + Send {
        LocalTransport::rule_providers(self)
    }

    fn update_rule_provider(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<(), ApiError>> + Send {
        LocalTransport::update_rule_provider(self, name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::limits::{MAX_IPC_REQUEST_TIMEOUT, delay_ipc_timeout};

    #[test]
    fn local_and_service_delay_timeouts_share_cap_and_constants() {
        assert_eq!(
            delay_http_timeout(5000, Duration::from_secs(10)),
            delay_ipc_timeout(5000, Duration::from_secs(10))
        );
        assert_eq!(
            delay_http_timeout(u32::MAX, Duration::from_secs(10)),
            MAX_IPC_REQUEST_TIMEOUT
        );
        assert_eq!(
            delay_http_timeout(u32::MAX, Duration::from_secs(600)),
            MAX_IPC_REQUEST_TIMEOUT
        );
        assert_eq!(
            delay_http_timeout(5000, Duration::from_secs(60)),
            Duration::from_secs(60)
        );
    }
}
