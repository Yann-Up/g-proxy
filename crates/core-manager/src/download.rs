use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZstdDecoder};
use futures_util::StreamExt;
use reqwest::StatusCode;
use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, LOCATION, USER_AGENT};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::io::StreamReader;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};

use crate::error::{DownloadError, TimeoutKind};
use crate::metadata::SubscriptionMetadata;

pub const DEFAULT_USER_AGENT: &str = "mihomo";
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
pub const DEFAULT_MAX_BODY_BYTES: u64 = 5 * 1024 * 1024;
const SUPPORTED_ACCEPT_ENCODING: &str = "gzip, br, zstd";
const ZSTD_HTTP_WINDOW_LIMIT_BYTES: u64 = 8 * 1024 * 1024;
const ZSTD_WINDOW_TOO_LARGE_DETAIL: &str = "Frame requires too much memory for decoding";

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

type PinnedAddrs = Arc<Mutex<HashMap<String, Vec<SocketAddr>>>>;
type LookupFuture = Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>;
type TargetLookup = Arc<dyn Fn(String, u16) -> LookupFuture + Send + Sync>;

struct PinnedResolver {
    addrs: PinnedAddrs,
}

impl reqwest::dns::Resolve for PinnedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let key = normalize_domain(name.as_str());
        let found = self
            .addrs
            .lock()
            .ok()
            .and_then(|map| map.get(&key).cloned());
        Box::pin(async move {
            match found.filter(|v| !v.is_empty()) {
                Some(addrs) => {
                    let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                }
                None => {
                    let err: Box<dyn std::error::Error + Send + Sync> =
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "subscription target has no pinned validated addresses",
                        ));
                    Err(err)
                }
            }
        })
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyEncoding {
    Identity,
    Gzip,
    Brotli,
    Zstd,
}

fn parse_content_encoding(
    headers: &reqwest::header::HeaderMap,
) -> Result<BodyEncoding, DownloadError> {
    let mut tokens = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING).iter() {
        let text = value
            .to_str()
            .map_err(|_| DownloadError::UnsupportedEncoding {
                encoding: "non-ascii".to_string(),
            })?;
        for token in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            tokens.push(token);
        }
    }
    if tokens.is_empty() || tokens.iter().all(|t| t.eq_ignore_ascii_case("identity")) {
        return Ok(BodyEncoding::Identity);
    }
    if tokens.len() == 1 {
        let token = tokens[0];
        if token.eq_ignore_ascii_case("gzip") {
            return Ok(BodyEncoding::Gzip);
        }
        if token.eq_ignore_ascii_case("br") {
            return Ok(BodyEncoding::Brotli);
        }
        if token.eq_ignore_ascii_case("zstd") {
            return Ok(BodyEncoding::Zstd);
        }
    }
    Err(DownloadError::UnsupportedEncoding {
        encoding: sanitize_encoding_label(&tokens.join(", ")),
    })
}

fn sanitize_encoding_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ' | ','))
        .take(64)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

#[derive(Debug)]
struct RawBodyTooLarge {
    limit: u64,
    actual: u64,
}

impl fmt::Display for RawBodyTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "encoded subscription body exceeded {} bytes", self.limit)
    }
}

impl std::error::Error for RawBodyTooLarge {}

async fn read_decompressed_body(
    response: reqwest::Response,
    encoding: BodyEncoding,
    max_body_bytes: u64,
) -> Result<Vec<u8>, DownloadError> {
    let raw_cap = max_body_bytes.saturating_mul(2);
    let mut raw_seen = 0u64;
    let stream = response.bytes_stream().map(move |item| match item {
        Ok(bytes) => {
            raw_seen = raw_seen.saturating_add(bytes.len() as u64);
            if raw_seen > raw_cap {
                Err(io::Error::other(RawBodyTooLarge {
                    limit: raw_cap,
                    actual: raw_seen,
                }))
            } else {
                Ok(bytes)
            }
        }
        Err(err) => {
            let err = err.without_url();
            if err.is_timeout() {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "subscription body read timed out",
                ))
            } else {
                Err(io::Error::other(err.to_string()))
            }
        }
    });
    let reader = StreamReader::new(stream);
    match encoding {
        BodyEncoding::Gzip => {
            let mut decoder = GzipDecoder::new(reader);
            decoder.multiple_members(true);
            read_decoded_capped(decoder, max_body_bytes).await
        }
        BodyEncoding::Brotli => {
            read_decoded_capped(BrotliDecoder::new(reader), max_body_bytes).await
        }
        BodyEncoding::Zstd => {
            let mut decoder = ZstdDecoder::new_for_http(reader);
            decoder.multiple_members(true);
            read_decoded_capped(decoder, max_body_bytes).await
        }
        BodyEncoding::Identity => Err(DownloadError::Transport {
            detail: "internal error: identity body routed to decompressor".to_string(),
        }),
    }
}

async fn read_decoded_capped<R: AsyncRead + Unpin>(
    mut reader: R,
    max_body_bytes: u64,
) -> Result<Vec<u8>, DownloadError> {
    let mut body = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf).await.map_err(map_body_read_error)?;
        if n == 0 {
            break;
        }
        let next_len = body.len().saturating_add(n);
        if next_len as u64 > max_body_bytes {
            return Err(DownloadError::BodyTooLarge {
                limit: max_body_bytes,
                actual: next_len as u64,
            });
        }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(body)
}

fn map_body_read_error(err: io::Error) -> DownloadError {
    if let Some(raw) = err
        .get_ref()
        .and_then(|source| source.downcast_ref::<RawBodyTooLarge>())
    {
        return DownloadError::BodyTooLarge {
            limit: raw.limit,
            actual: raw.actual,
        };
    }
    if err.kind() == io::ErrorKind::TimedOut {
        return DownloadError::Timeout {
            kind: TimeoutKind::Total,
        };
    }
    if err.kind() == io::ErrorKind::Other && err.to_string().contains(ZSTD_WINDOW_TOO_LARGE_DETAIL)
    {
        return DownloadError::BodyTooLarge {
            limit: ZSTD_HTTP_WINDOW_LIMIT_BYTES,
            actual: ZSTD_HTTP_WINDOW_LIMIT_BYTES.saturating_add(1),
        };
    }
    DownloadError::Transport {
        detail: err.to_string(),
    }
}

fn is_followed_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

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

fn blocked_literal_reason(url: &Url) -> Option<&'static str> {
    match url.host() {
        Some(Host::Ipv4(ip)) if is_blocked_ipv4(ip) => Some("blocked IPv4 target"),
        Some(Host::Ipv6(ip)) if is_blocked_ipv6(ip) => Some("blocked IPv6 target"),
        _ => None,
    }
}

pub fn is_blocked_domain_name(domain: &str) -> bool {
    let key = normalize_domain(domain);
    key == "localhost"
        || key.ends_with(".localhost")
        || key.ends_with(".local")
        || key == "metadata.google.internal"
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
}

pub fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_blocked_ipv4(v4);
    }
    let seg = ip.segments();
    (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xffc0) == 0xfec0
        || (seg[0] == 0x0064
            && seg[1] == 0xff9b
            && seg[2] == 0
            && seg[3] == 0
            && seg[4] == 0
            && seg[5] == 0)
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
        || seg[0] == 0x2002
        || (seg[0] == 0x2001 && seg[1] == 0x0000)
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
}

fn validate_url_syntax(url: &Url, initial: bool) -> Result<(), DownloadError> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        if initial {
            return Err(DownloadError::UnsupportedScheme {
                scheme: scheme.to_string(),
            });
        }
        return Err(DownloadError::Redirect {
            reason: format!("redirect target scheme '{scheme}' is not http or https"),
        });
    }
    if url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        if initial {
            return Err(DownloadError::InvalidUrl);
        }
        return Err(DownloadError::Redirect {
            reason: "redirect target has invalid host or embedded credentials".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit_downloader(allow_private: bool) -> SubscriptionDownloader {
        SubscriptionDownloader::new(DownloadOptions {
            allow_private_addresses: allow_private,
            connect_timeout: Duration::from_millis(800),
            total_timeout: Duration::from_secs(3),
            ..DownloadOptions::default()
        })
        .unwrap()
    }

    #[tokio::test]
    async fn blocks_private_loopback_linklocal_and_metadata_literals() {
        let dl = unit_downloader(false);
        for raw in [
            "http://127.0.0.1:8080/sub",
            "http://127.1/sub",
            "http://10.0.0.5/sub",
            "http://172.16.1.2/sub",
            "http://192.168.1.1/sub",
            "http://169.254.169.254/latest/meta-data",
            "http://100.64.1.2/sub",
            "http://0.0.0.0/sub",
            "http://[::]/sub",
            "http://[::1]/sub",
            "http://[::127.0.0.1]/sub",
            "http://[::127.0.0.2]/sub",
            "http://[::10.0.0.1]/sub",
            "http://[::192.168.1.1]/sub",
            "http://[::169.254.169.254]/sub",
            "http://[::ffff:127.0.0.1]/sub",
            "http://[::ffff:10.0.0.1]/sub",
            "http://[fd00:ec2::254]/latest/meta-data",
            "http://[fe80::1]/sub",
            "http://localhost:8080/sub",
        ] {
            let url = Url::parse(raw).unwrap();
            assert!(
                dl.validate_target(&url, true, false).await.is_err(),
                "expected block for {raw}"
            );
            assert!(
                dl.validate_target(&url, false, false).await.is_err(),
                "expected redirect block for {raw}"
            );
        }

        let allowed = unit_downloader(true);
        let url = Url::parse("http://127.0.0.1:8080/sub").unwrap();
        assert!(allowed.validate_target(&url, true, false).await.is_ok());
    }

    #[tokio::test]
    async fn blocks_https_to_http_downgrade_on_redirect_only() {
        let dl = unit_downloader(false);
        let pub_http = Url::parse("http://93.184.216.34/sub").unwrap();
        assert!(dl.validate_target(&pub_http, true, false).await.is_ok());
        let err = dl
            .validate_target(&pub_http, false, true)
            .await
            .unwrap_err();
        assert!(matches!(err, DownloadError::BlockedAddress), "got {err:?}");
        let msg = err.to_string();
        assert!(!msg.contains("93.184.216.34"));
    }

    #[tokio::test]
    async fn dns_loopback_resolution_is_blocked_and_default_download_hits_nothing() {
        let dl = unit_downloader(false);
        let url = Url::parse("http://localhost:9/sub").unwrap();
        assert!(matches!(
            dl.validate_target(&url, true, false).await,
            Err(DownloadError::BlockedAddress)
        ));

        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let default_dl = unit_downloader(false);
        let err = default_dl
            .download(&format!("http://127.0.0.1:{port}/secret-token"))
            .await
            .unwrap_err();
        assert!(matches!(err, DownloadError::BlockedAddress));
        assert!(!err.to_string().contains("secret-token"));
        assert!(!err.to_string().contains("127.0.0.1"));
    }

    #[tokio::test]
    async fn dns_rebinding_public_then_loopback_never_connects_to_loopback() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let loopback_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = loopback_hits.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                hits_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let body = b"rebound-ok";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                });
            }
        });

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        let mut dl = unit_downloader(false);
        dl.options.connect_timeout = Duration::from_millis(120);
        dl.options.total_timeout = Duration::from_millis(500);
        dl.target_lookup = Arc::new(move |_host, port| {
            let n = calls_clone.fetch_add(1, Ordering::SeqCst) + 1;
            Box::pin(async move {
                if n == 1 {
                    Ok(vec![SocketAddr::from(([203, 0, 113, 10], port))])
                } else {
                    Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
                }
            })
        });

        let result = dl
            .download(&format!("http://rebind.example.test:{port}/sub"))
            .await;
        server_task.abort();
        assert!(
            result.is_err(),
            "download must not succeed via rebinding to loopback server"
        );
        assert_eq!(
            loopback_hits.load(Ordering::SeqCst),
            0,
            "connector reached 127.0.0.1 despite first validated answer being public"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "connector must use pinned validated addresses without a second DNS lookup"
        );
    }

    #[tokio::test]
    async fn pinned_addresses_and_host_header_survive_redirect_hops() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
        let seen_clone = seen.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let seen = seen_clone.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut filled = 0usize;
                    loop {
                        match stream.read(&mut buf[filled..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                filled += n;
                                if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let text = String::from_utf8_lossy(&buf[..filled]).into_owned();
                    let target = text.split_whitespace().nth(1).unwrap_or("").to_string();
                    let host_hdr = text
                        .lines()
                        .find_map(|l| l.strip_prefix("Host:").or_else(|| l.strip_prefix("host:")))
                        .map(|v| v.trim().to_string())
                        .unwrap_or_default();
                    seen.lock().unwrap().push((target.clone(), host_hdr));
                    if target == "/hop1" {
                        let head = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://second.example.test:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                    } else {
                        let body = b"pinned-body-ok";
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

        let per_domain_calls: Arc<std::sync::Mutex<HashMap<String, usize>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let calls_map = per_domain_calls.clone();
        let mut dl = unit_downloader(true);
        dl.target_lookup = Arc::new(move |host, port| {
            let key = normalize_domain(&host);
            let mut map = calls_map.lock().unwrap();
            let count = map.entry(key).or_insert(0);
            *count += 1;
            let n = *count;
            Box::pin(async move {
                let ip = if n == 1 {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::new(203, 0, 113, 99)
                };
                Ok(vec![SocketAddr::new(IpAddr::V4(ip), port)])
            })
        });

        let downloaded = dl
            .download(&format!("http://first.example.test:{port}/hop1"))
            .await
            .expect("redirect chain should succeed via pinned loopback addresses");
        server_task.abort();
        assert_eq!(downloaded.body(), b"pinned-body-ok");

        let seen = seen.lock().unwrap();
        assert_eq!(
            seen.len(),
            2,
            "expected exactly hop1 and final requests: {seen:?}"
        );
        assert_eq!(seen[0].0, "/hop1");
        assert!(seen[0].1.starts_with("first.example.test:"));
        assert_eq!(seen[1].0, "/final");
        assert!(seen[1].1.starts_with("second.example.test:"));
        let map = per_domain_calls.lock().unwrap();
        assert_eq!(map.get("first.example.test").copied(), Some(1));
        assert_eq!(map.get("second.example.test").copied(), Some(1));
    }

    #[test]
    fn ipv4_compatible_ipv6_literals_are_classified_by_embedded_v4() {
        let blocked = [
            "::",
            "::1",
            "::127.0.0.1",
            "::127.0.0.2",
            "::10.0.0.1",
            "::172.16.0.1",
            "::192.168.1.1",
            "::169.254.169.254",
            "::100.64.0.1",
            "::0.0.0.1",
            "::ffff:10.0.0.1",
        ];
        for s in blocked {
            let ip: Ipv6Addr = s.parse().unwrap();
            assert!(is_blocked_ipv6(ip), "expected blocked IPv6 for {s} ({ip})");
        }
        for s in [
            "::93.184.216.34",
            "::ffff:93.184.216.34",
            "2001:4860:4860::8888",
        ] {
            let ip: Ipv6Addr = s.parse().unwrap();
            assert!(
                !is_blocked_ipv6(ip),
                "public address must not be blocked: {s}"
            );
        }
    }

    #[test]
    fn nat64_6to4_teredo_sitelocal_and_discard_ipv6_ranges_blocked() {
        for s in [
            "64:ff9b::1",
            "64:ff9b::7f00:1",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2002:808:808::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001::1",
            "fec0::1",
            "febf::1234:5678",
            "100::1",
            "100::ffff:ffff:ffff:ffff",
        ] {
            let ip: Ipv6Addr = s.parse().unwrap();
            assert!(is_blocked_ipv6(ip), "expected blocked IPv6 for {s}");
        }
        for s in [
            "64:ff9b:2::1",
            "2003::1",
            "2001:1::1",
            "2001:4860:4860::8888",
            "100:0:0:1::1",
            "2606:4700:4700::1111",
        ] {
            let ip: Ipv6Addr = s.parse().unwrap();
            assert!(!is_blocked_ipv6(ip), "expected public/non-listed {s}");
        }
    }

    #[tokio::test]
    async fn dns_aaaa_ipv4_compatible_and_literal_urls_are_blocked() {
        let mut dl = unit_downloader(false);
        dl.target_lookup = Arc::new(|host, port| {
            let ip: Ipv6Addr = if host.starts_with("v4compat-loop") {
                "::127.0.0.1".parse().unwrap()
            } else {
                "::10.0.0.1".parse().unwrap()
            };
            Box::pin(async move { Ok(vec![SocketAddr::new(IpAddr::V6(ip), port)]) })
        });

        for url in [
            "http://v4compat-loop.example.test/sub",
            "http://v4compat-private.example.test:8080/sub",
            "http://[::127.0.0.1]:8080/sub",
            "http://[::10.0.0.1]:8080/sub",
        ] {
            let err = dl.download(url).await.unwrap_err();
            assert!(
                matches!(err, DownloadError::BlockedAddress),
                "{url} -> {err:?}"
            );
        }
        let aaaa_url = Url::parse("http://v4compat-loop.example.test/sub").unwrap();
        assert!(dl.validate_target(&aaaa_url, false, false).await.is_err());
    }

    #[test]
    fn content_encoding_parser_handles_supported_and_unsupported_values() {
        use reqwest::header::{HeaderMap, HeaderValue};

        let parse = |vals: &[&str]| {
            let mut map = HeaderMap::new();
            for v in vals {
                map.append(CONTENT_ENCODING, HeaderValue::from_str(v).unwrap());
            }
            parse_content_encoding(&map)
        };

        assert_eq!(parse(&[]).ok(), Some(BodyEncoding::Identity));
        assert_eq!(parse(&["identity"]).ok(), Some(BodyEncoding::Identity));
        assert_eq!(parse(&[" Identity "]).ok(), Some(BodyEncoding::Identity));
        assert_eq!(parse(&["gzip"]).ok(), Some(BodyEncoding::Gzip));
        assert_eq!(parse(&["GZIP"]).ok(), Some(BodyEncoding::Gzip));
        assert_eq!(parse(&["br"]).ok(), Some(BodyEncoding::Brotli));
        assert_eq!(parse(&["zstd"]).ok(), Some(BodyEncoding::Zstd));
        for vals in [
            &["deflate"][..],
            &["x-gzip"][..],
            &["compress"][..],
            &["gzip, br"][..],
            &["gzip", "zstd"][..],
        ] {
            assert!(
                matches!(parse(vals), Err(DownloadError::UnsupportedEncoding { .. })),
                "expected UnsupportedEncoding for {vals:?}"
            );
        }

        let mut non_ascii = HeaderMap::new();
        non_ascii.append(CONTENT_ENCODING, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert!(matches!(
            parse_content_encoding(&non_ascii),
            Err(DownloadError::UnsupportedEncoding { .. })
        ));
    }
}
