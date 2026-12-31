mod body;
pub(crate) mod geo_fetch;
pub(crate) mod release_fetch;
mod ssrf;
#[cfg(test)]
mod tests;

use crate::error::{DownloadError, TimeoutKind};
use crate::metadata::SubscriptionMetadata;
use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZstdDecoder};
use futures_util::StreamExt;
use reqwest::StatusCode;
use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, LOCATION, USER_AGENT};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::io::StreamReader;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};

use body::*;
use ssrf::*;

pub use ssrf::{is_blocked_domain_name, is_blocked_ip, is_blocked_ipv6};

pub const DEFAULT_USER_AGENT: &str = "mihomo";

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

pub const DEFAULT_MAX_REDIRECTS: usize = 5;

pub const DEFAULT_MAX_BODY_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadOptions {
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
    pub max_redirects: usize,
    pub max_body_bytes: u64,
    pub user_agent: String,
    pub allow_private_addresses: bool,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            allow_private_addresses: false,
        }
    }
}

pub struct DownloadedSubscription {
    pub status: u16,
    pub metadata: SubscriptionMetadata,
    body: Vec<u8>,
}

impl fmt::Debug for DownloadedSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadedSubscription")
            .field("status", &self.status)
            .field("metadata", &self.metadata)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl DownloadedSubscription {
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn into_body(self) -> Vec<u8> {
        self.body
    }
}

pub struct SubscriptionDownloader {
    options: DownloadOptions,
    proxy: Option<reqwest::Proxy>,
    via_proxy: bool,
    target_lookup: TargetLookup,
}

impl SubscriptionDownloader {
    pub fn new(options: DownloadOptions) -> Result<Self, DownloadError> {
        Self::build(options, None)
    }

    pub fn via_local_proxy(
        options: DownloadOptions,
        mixed_port: u16,
    ) -> Result<Self, DownloadError> {
        if mixed_port == 0 {
            return Err(DownloadError::InvalidUrl);
        }
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}"))
            .map_err(|_| DownloadError::InvalidUrl)?;
        Self::build(options, Some(proxy))
    }

    fn build(
        options: DownloadOptions,
        proxy: Option<reqwest::Proxy>,
    ) -> Result<Self, DownloadError> {
        Self::base_client_builder(&options, &proxy)
            .build()
            .map_err(|err| DownloadError::from_reqwest(err, TimeoutKind::Request))?;
        let via_proxy = proxy.is_some();
        let target_lookup: TargetLookup = Arc::new(|host, port| {
            Box::pin(async move {
                tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map(|it| it.collect::<Vec<_>>())
            })
        });
        Ok(Self {
            options,
            proxy,
            via_proxy,
            target_lookup,
        })
    }

    fn base_client_builder(
        options: &DownloadOptions,
        proxy: &Option<reqwest::Proxy>,
    ) -> reqwest::ClientBuilder {
        let builder = reqwest::Client::builder()
            .connect_timeout(options.connect_timeout)
            .timeout(options.total_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .user_agent(options.user_agent.clone());
        match proxy {
            Some(p) => builder.proxy(p.clone()),
            None => builder.no_proxy(),
        }
    }

    fn build_pinned_client(&self, pinned: PinnedAddrs) -> Result<reqwest::Client, DownloadError> {
        Self::base_client_builder(&self.options, &self.proxy)
            .dns_resolver(Arc::new(PinnedResolver { addrs: pinned }))
            .build()
            .map_err(|err| DownloadError::from_reqwest(err, TimeoutKind::Request))
    }

    pub fn options(&self) -> &DownloadOptions {
        &self.options
    }

    pub fn with_user_agent(&self, user_agent: Option<&str>) -> Result<Self, DownloadError> {
        let mut options = self.options.clone();
        if let Some(ua) = user_agent.map(str::trim).filter(|s| !s.is_empty()) {
            options.user_agent = ua.to_string();
        }
        let mut next = Self::build(options, self.proxy.clone())?;
        next.target_lookup = self.target_lookup.clone();
        Ok(next)
    }

    pub async fn download(&self, url: &str) -> Result<DownloadedSubscription, DownloadError> {
        self.download_with_cancel(url, None).await
    }

    pub async fn download_with_fallback(
        &self,
        url: &str,
        proxy_fallback: Option<&SubscriptionDownloader>,
        cancel: Option<&CancellationToken>,
    ) -> Result<DownloadedSubscription, DownloadError> {
        match self.download_with_cancel(url, cancel).await {
            Ok(downloaded) => Ok(downloaded),
            Err(first_err) => {
                if matches!(
                    first_err,
                    DownloadError::Cancelled
                        | DownloadError::UnsupportedScheme { .. }
                        | DownloadError::BlockedAddress
                        | DownloadError::InvalidUrl
                        | DownloadError::Redirect { .. }
                        | DownloadError::TooManyRedirects { .. }
                        | DownloadError::BodyTooLarge { .. }
                        | DownloadError::UnsupportedEncoding { .. }
                ) || cancel.is_some_and(CancellationToken::is_cancelled)
                {
                    return Err(first_err);
                }
                let Some(fallback) = proxy_fallback else {
                    return Err(first_err);
                };
                fallback.download_with_cancel(url, cancel).await
            }
        }
    }

    pub async fn download_with_cancel(
        &self,
        url: &str,
        cancel: Option<&CancellationToken>,
    ) -> Result<DownloadedSubscription, DownloadError> {
        let parsed = Url::parse(url).map_err(|_| DownloadError::InvalidUrl)?;
        validate_url_syntax(&parsed, true)?;
        if !self.options.allow_private_addresses && blocked_literal_reason(&parsed).is_some() {
            return Err(DownloadError::BlockedAddress);
        }

        let cancel_wait = async {
            match cancel {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = cancel_wait => Err(DownloadError::Cancelled),
            timed = tokio::time::timeout(self.options.total_timeout, self.run_download(parsed)) => {
                match timed {
                    Ok(result) => result,
                    Err(_) => Err(DownloadError::Timeout { kind: TimeoutKind::Total }),
                }
            }
        }
    }

    async fn run_download(
        &self,
        mut current_url: Url,
    ) -> Result<DownloadedSubscription, DownloadError> {
        let pinned: PinnedAddrs = Arc::default();
        let client = self.build_pinned_client(pinned.clone())?;
        let mut redirects_followed = 0usize;
        let mut is_initial = true;
        let mut from_https = false;
        loop {
            if let Some((key, addrs)) = self
                .validate_target(&current_url, is_initial, from_https)
                .await?
            {
                pinned
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, addrs);
            }
            let response = client
                .get(current_url.clone())
                .header(USER_AGENT, &self.options.user_agent)
                .header(ACCEPT_ENCODING, SUPPORTED_ACCEPT_ENCODING)
                .send()
                .await
                .map_err(|err| DownloadError::from_reqwest(err, TimeoutKind::Request))?;

            let status = response.status();
            if is_followed_redirect(status) {
                if redirects_followed >= self.options.max_redirects {
                    return Err(DownloadError::TooManyRedirects {
                        limit: self.options.max_redirects,
                    });
                }
                let location = response
                    .headers()
                    .get(LOCATION)
                    .ok_or_else(|| DownloadError::Redirect {
                        reason: "redirect response is missing a Location header".to_string(),
                    })?
                    .to_str()
                    .map_err(|_| DownloadError::Redirect {
                        reason: "redirect Location header is not valid ASCII".to_string(),
                    })?;
                let next = current_url
                    .join(location)
                    .map_err(|_| DownloadError::Redirect {
                        reason: "redirect Location could not be resolved".to_string(),
                    })?;
                from_https = current_url.scheme() == "https";
                is_initial = false;
                current_url = next;
                redirects_followed += 1;
                continue;
            }

            if !status.is_success() {
                return Err(DownloadError::HttpStatus {
                    status: status.as_u16(),
                });
            }

            let encoding = parse_content_encoding(response.headers())?;
            if let Some(len) = response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
            {
                let limit = match encoding {
                    BodyEncoding::Identity => self.options.max_body_bytes,
                    BodyEncoding::Gzip | BodyEncoding::Brotli | BodyEncoding::Zstd => {
                        self.options.max_body_bytes.saturating_mul(2)
                    }
                };
                if len > limit {
                    return Err(DownloadError::BodyTooLarge { limit, actual: len });
                }
            }

            let metadata = SubscriptionMetadata::from_headers(response.headers());
            let max_body = self.options.max_body_bytes;
            let body = match encoding {
                BodyEncoding::Identity => {
                    let mut body = Vec::new();
                    let mut response = response;
                    while let Some(chunk) = response
                        .chunk()
                        .await
                        .map_err(|err| DownloadError::from_reqwest(err, TimeoutKind::Total))?
                    {
                        let next_len = body.len().saturating_add(chunk.len());
                        if next_len as u64 > max_body {
                            return Err(DownloadError::BodyTooLarge {
                                limit: max_body,
                                actual: next_len as u64,
                            });
                        }
                        body.extend_from_slice(&chunk);
                    }
                    body
                }
                BodyEncoding::Gzip | BodyEncoding::Brotli | BodyEncoding::Zstd => {
                    read_decompressed_body(response, encoding, max_body).await?
                }
            };

            return Ok(DownloadedSubscription {
                status: status.as_u16(),
                metadata,
                body,
            });
        }
    }
}

impl fmt::Display for RawBodyTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "encoded subscription body exceeded {} bytes", self.limit)
    }
}

impl std::error::Error for RawBodyTooLarge {}

impl SubscriptionDownloader {
    async fn validate_target(
        &self,
        url: &Url,
        is_initial: bool,
        from_https: bool,
    ) -> Result<Option<(String, Vec<SocketAddr>)>, DownloadError> {
        validate_url_syntax(url, is_initial)?;
        if from_https && url.scheme() == "http" {
            return Err(DownloadError::BlockedAddress);
        }
        if !self.options.allow_private_addresses && blocked_literal_reason(url).is_some() {
            return Err(DownloadError::BlockedAddress);
        }
        let Some(Host::Domain(domain)) = url.host() else {
            return Ok(None);
        };
        let key = normalize_domain(domain);
        if !self.options.allow_private_addresses && is_blocked_domain_name(domain) {
            return Err(DownloadError::BlockedAddress);
        }
        let port = url.port_or_known_default().unwrap_or(80);
        let lookup = tokio::time::timeout(
            self.options.connect_timeout.min(DEFAULT_CONNECT_TIMEOUT),
            (self.target_lookup)(domain.to_string(), port),
        )
        .await;
        let raw_addrs = match lookup {
            Ok(Ok(addrs)) => addrs,
            Ok(Err(_)) if self.via_proxy => return Ok(None),
            Ok(Err(_)) => {
                return Err(DownloadError::Transport {
                    detail: "subscription host DNS resolution failed".to_string(),
                });
            }
            Err(_) if self.via_proxy => return Ok(None),
            Err(_) => {
                return Err(DownloadError::Timeout {
                    kind: TimeoutKind::Request,
                });
            }
        };
        let mut socket_addrs = Vec::with_capacity(raw_addrs.len());
        for mut addr in raw_addrs {
            if !self.options.allow_private_addresses && is_blocked_ip(addr.ip()) {
                return Err(DownloadError::BlockedAddress);
            }
            addr.set_port(port);
            socket_addrs.push(addr);
        }
        if socket_addrs.is_empty() && !self.via_proxy {
            return Err(DownloadError::Transport {
                detail: "DNS resolution returned no addresses".to_string(),
            });
        }
        if socket_addrs.is_empty() {
            return Ok(None);
        }
        Ok(Some((key, socket_addrs)))
    }
}
