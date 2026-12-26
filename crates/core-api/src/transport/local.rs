use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Method, RequestBuilder, Response};
use serde::de::DeserializeOwned;
use uuid::Uuid;

use super::Transport;
use crate::error::{ApiError, ApiErrorKind, bounded_summary, json_decode_detail, redact_text};
use crate::rest;
use crate::types::{
    ConnectionsResponse, DelayResponse, ProxiesResponse, ProxyProvidersResponse,
    ReloadConfigRequest, RulesResponse, RuntimeConfigs, SelectProxyRequest, VersionInfo,
};

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_JSON_BODY_BYTES: usize = 5 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_ERROR_MESSAGE_CHARS: usize = 256;
const MAX_CONNECTIONS: usize = 16_384;
const MAX_RULES: usize = 65_536;
const MAX_PROXY_PROVIDERS: usize = 4_096;
const MAX_PROVIDER_PROXIES: usize = 65_536;

#[derive(Clone)]
pub struct LocalTransport {
    client: reqwest::Client,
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
        let mut default_headers = HeaderMap::new();
        let mut auth_value = HeaderValue::from_str(&format!("Bearer {secret}"))
            .map_err(|_| ApiError::from(ApiErrorKind::InvalidControllerUrl))?;
        auth_value.set_sensitive(true);
        default_headers.insert(reqwest::header::AUTHORIZATION, auth_value);

        let client = reqwest::Client::builder()
            .no_proxy()
            // Never follow redirects: 3xx targets could escape loopback, downgrade, or leak the Bearer token.
            .redirect(reqwest::redirect::Policy::none())
            // Fresh loopback TCP connection per request avoids reusing sockets closed by mihomo reload.
            .pool_max_idle_per_host(0)
            .default_headers(default_headers)
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT.min(timeout))
            .timeout(timeout)
            .build()
            .map_err(|err| {
                let err = err.without_url();
                ApiError::new(ApiErrorKind::Transport {
                    detail: err.to_string(),
                })
            })?;

        Ok(Self {
            client,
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
        let url = self.url(&rest::configs_path(), "")?;
        self.send_status(self.client.request(Method::PATCH, url).json(body))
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

    async fn send_json<T: DeserializeOwned>(
        &self,
        req: RequestBuilder,
        timeout_override: Option<Duration>,
    ) -> Result<T, ApiError> {
        let req = match timeout_override {
            Some(t) => req.timeout(t),
            None => req,
        };
        let resp = req.send().await.map_err(|e| self.map_reqwest(e))?;
        if !resp.status().is_success() {
            return Err(self.http_error(resp).await);
        }
        let bytes = read_body_limited(
            resp,
            MAX_JSON_BODY_BYTES,
            self.core_generation,
            &self.secret,
        )
        .await?;
        serde_json::from_slice(&bytes).map_err(|e| {
            self.tagged(ApiError::new(ApiErrorKind::InvalidResponse {
                detail: json_decode_detail(&e),
            }))
        })
    }

    async fn send_status(&self, req: RequestBuilder) -> Result<(), ApiError> {
        let resp = req.send().await.map_err(|e| self.map_reqwest(e))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(self.http_error(resp).await);
        }
        Ok(())
    }

    fn map_reqwest(&self, err: reqwest::Error) -> ApiError {
        let err = err.without_url();
        let kind = if err.is_timeout() {
            ApiErrorKind::Timeout
        } else {
            ApiErrorKind::Transport {
                detail: redact_text(&err.to_string(), &[&self.secret], 256),
            }
        };
        self.tagged(ApiError::new(kind))
    }

    async fn http_error(&self, resp: Response) -> ApiError {
        let status = resp.status().as_u16();
        let body: Vec<u8> = read_body_limited(
            resp,
            MAX_ERROR_BODY_BYTES,
            self.core_generation,
            &self.secret,
        )
        .await
        .unwrap_or_default();
        let message = parse_error_message(&body, &self.secret);
        self.tagged(ApiError::new(ApiErrorKind::HttpStatus { status, message }))
    }

    fn invalid_limit(&self, what: &str, limit: usize) -> ApiError {
        self.tagged(ApiError::new(ApiErrorKind::InvalidResponse {
            detail: format!("{what} count exceeds limit {limit}"),
        }))
    }

    pub async fn version(&self) -> Result<VersionInfo, ApiError> {
        let url = self.url(&rest::version_path(), "")?;
        self.send_json(self.client.get(url), None).await
    }

    pub async fn configs(&self) -> Result<RuntimeConfigs, ApiError> {
        let url = self.url(&rest::configs_path(), "")?;
        self.send_json(self.client.get(url), None).await
    }

    pub async fn reload_configs(&self, path: &Path, force: bool) -> Result<(), ApiError> {
        let path_str = path
            .to_str()
            .ok_or_else(|| self.tagged(ApiErrorKind::InvalidPathEncoding.into()))?
            .to_string();
        let url = self.url(&rest::configs_path(), &rest::reload_configs_query(force))?;
        self.send_status(
            self.client
                .put(url)
                .json(&ReloadConfigRequest { path: path_str }),
        )
        .await
    }

    pub async fn proxies(&self) -> Result<ProxiesResponse, ApiError> {
        let url = self.url(&rest::proxies_path(), "")?;
        self.send_json(self.client.get(url), None).await
    }

    pub async fn rules(&self) -> Result<RulesResponse, ApiError> {
        let url = self.url(&rest::rules_path(), "")?;
        let rules: RulesResponse = self.send_json(self.client.get(url), None).await?;
        if rules.rules.len() > MAX_RULES {
            return Err(self.invalid_limit("rules", MAX_RULES));
        }
        Ok(rules)
    }

    pub async fn connections(&self) -> Result<ConnectionsResponse, ApiError> {
        let url = self.url(&rest::connections_path(), "")?;
        let snapshot: ConnectionsResponse = self.send_json(self.client.get(url), None).await?;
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
        let url = self.url(&path, "")?;
        self.send_status(self.client.delete(url)).await
    }

    pub async fn close_all_connections(&self) -> Result<(), ApiError> {
        let url = self.url(&rest::connections_path(), "")?;
        self.send_status(self.client.delete(url)).await
    }

    pub async fn proxy_providers(&self) -> Result<ProxyProvidersResponse, ApiError> {
        let url = self.url(&rest::proxy_providers_path(), "")?;
        let response: ProxyProvidersResponse = self.send_json(self.client.get(url), None).await?;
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
        let url = self.url(&path, "")?;
        self.send_status(self.client.put(url)).await
    }

    pub async fn proxy_provider_healthcheck(&self, name: &str) -> Result<(), ApiError> {
        let path = rest::proxy_provider_healthcheck_path(name).map_err(|e| self.tagged(e))?;
        let url = self.url(&path, "")?;
        self.send_status(self.client.get(url)).await
    }

    pub async fn healthcheck_proxy_provider(&self, name: &str) -> Result<(), ApiError> {
        self.proxy_provider_healthcheck(name).await
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> Result<(), ApiError> {
        let path = rest::select_proxy_path(group).map_err(|e| self.tagged(e))?;
        let url = self.url(&path, "")?;
        self.send_status(self.client.put(url).json(&SelectProxyRequest {
            name: node.to_string(),
        }))
        .await
    }

    pub async fn node_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<u32, ApiError> {
        let path = rest::node_delay_path(name).map_err(|e| self.tagged(e))?;
        let url = self.url(&path, &rest::delay_query(test_url, timeout_ms))?;
        let http_timeout = delay_http_timeout(timeout_ms, self.request_timeout);
        let parsed: DelayResponse = self
            .send_json(self.client.get(url), Some(http_timeout))
            .await?;
        Ok(parsed.delay)
    }

    pub async fn group_delay(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<BTreeMap<String, u32>, ApiError> {
        let path = rest::group_delay_path(group).map_err(|e| self.tagged(e))?;
        let url = self.url(&path, &rest::delay_query(test_url, timeout_ms))?;
        let http_timeout = delay_http_timeout(timeout_ms, self.request_timeout);
        self.send_json(self.client.get(url), Some(http_timeout))
            .await
    }
}

fn delay_http_timeout(timeout_ms: u32, base_timeout: Duration) -> Duration {
    super::service::delay_ipc_timeout(timeout_ms, base_timeout)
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

async fn read_body_limited(
    mut resp: Response,
    max_bytes: usize,
    generation: Uuid,
    secret: &str,
) -> Result<Vec<u8>, ApiError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(
            ApiError::new(ApiErrorKind::ResponseTooLarge { limit: max_bytes })
                .with_core_generation(generation),
        );
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let err = e.without_url();
        let kind = if err.is_timeout() {
            ApiErrorKind::Timeout
        } else {
            ApiErrorKind::Transport {
                detail: redact_text(&err.to_string(), &[secret], 256),
            }
        };
        ApiError::new(kind).with_core_generation(generation)
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(
                ApiError::new(ApiErrorKind::ResponseTooLarge { limit: max_bytes })
                    .with_core_generation(generation),
            );
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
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

    fn group_delay(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> impl Future<Output = Result<BTreeMap<String, u32>, ApiError>> + Send {
        LocalTransport::group_delay(self, group, test_url, timeout_ms)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::service::{MAX_IPC_REQUEST_TIMEOUT, delay_ipc_timeout};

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
