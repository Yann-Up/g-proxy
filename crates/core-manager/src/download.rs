use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{CONTENT_ENCODING, CONTENT_LENGTH, LOCATION, USER_AGENT};
use tokio_util::sync::CancellationToken;
use url::{Host, Url};

use crate::error::{DownloadError, TimeoutKind};
use crate::metadata::SubscriptionMetadata;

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
    client: reqwest::Client,
    options: DownloadOptions,
    via_proxy: bool,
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
        let mut builder = reqwest::Client::builder()
            .connect_timeout(options.connect_timeout)
            .timeout(options.total_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(options.user_agent.clone());
        let via_proxy = proxy.is_some();
        match proxy {
            Some(p) => builder = builder.proxy(p),
            None => builder = builder.no_proxy(),
        }
        let client = builder
            .build()
            .map_err(|err| DownloadError::from_reqwest(err, TimeoutKind::Request))?;
        Ok(Self {
            client,
            options,
            via_proxy,
        })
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
        let mut redirects_followed = 0usize;
        let mut is_initial = true;
        let mut from_https = false;
        loop {
            self.validate_target(&current_url, is_initial, from_https)
                .await?;
            let response = self
                .client
                .get(current_url.clone())
                .header(USER_AGENT, &self.options.user_agent)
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

            let has_content_encoding = response
                .headers()
                .get(CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .map(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("identity"))
                .unwrap_or(false);
            if !has_content_encoding
                && let Some(len) = response
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                && len > self.options.max_body_bytes
            {
                return Err(DownloadError::BodyTooLarge {
                    limit: self.options.max_body_bytes,
                    actual: len,
                });
            }

            let mut body = Vec::new();
            let mut response = response;
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|err| DownloadError::from_reqwest(err, TimeoutKind::Total))?
            {
                let next_len = body.len().saturating_add(chunk.len());
                if next_len as u64 > self.options.max_body_bytes {
                    return Err(DownloadError::BodyTooLarge {
                        limit: self.options.max_body_bytes,
                        actual: next_len as u64,
                    });
                }
                body.extend_from_slice(&chunk);
            }

            let metadata = SubscriptionMetadata::from_headers(response.headers());
            return Ok(DownloadedSubscription {
                status: status.as_u16(),
                metadata,
                body,
            });
        }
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

impl SubscriptionDownloader {
    async fn validate_target(
        &self,
        url: &Url,
        is_initial: bool,
        from_https: bool,
    ) -> Result<(), DownloadError> {
        validate_url_syntax(url, is_initial)?;
        if from_https && url.scheme() == "http" {
            if is_initial {
                return Err(DownloadError::BlockedAddress);
            }
            return Err(DownloadError::Redirect {
                reason: "refusing HTTPS to HTTP downgrade redirect".to_string(),
            });
        }
        if self.options.allow_private_addresses {
            return Ok(());
        }
        if blocked_literal_reason(url).is_some() {
            return Err(DownloadError::BlockedAddress);
        }
        if let Some(Host::Domain(domain)) = url.host() {
            let lower = domain.to_ascii_lowercase();
            let trimmed = lower.trim_end_matches('.');
            if trimmed == "localhost"
                || trimmed.ends_with(".localhost")
                || trimmed.ends_with(".local")
            {
                if is_initial {
                    return Err(DownloadError::BlockedAddress);
                }
                return Err(DownloadError::Redirect {
                    reason: "redirect target hostname is not allowed".to_string(),
                });
            }
            let port = url.port_or_known_default().unwrap_or(80);
            let lookup = tokio::time::timeout(
                self.options.connect_timeout.min(DEFAULT_CONNECT_TIMEOUT),
                tokio::net::lookup_host((domain, port)),
            )
            .await;
            match lookup {
                Ok(Ok(addrs)) => {
                    let mut any = false;
                    for addr in addrs {
                        any = true;
                        if is_blocked_ip(addr.ip()) {
                            if is_initial {
                                return Err(DownloadError::BlockedAddress);
                            }
                            return Err(DownloadError::Redirect {
                                reason: "redirect target resolves to a blocked private or loopback address".to_string(),
                            });
                        }
                    }
                    if !any && !self.via_proxy {
                        return Err(DownloadError::Transport {
                            detail: "DNS resolution returned no addresses".to_string(),
                        });
                    }
                }
                Ok(Err(_)) if !self.via_proxy => {
                    return Err(DownloadError::Transport {
                        detail: "subscription host DNS resolution failed".to_string(),
                    });
                }
                Err(_) if !self.via_proxy => {
                    return Err(DownloadError::Timeout {
                        kind: TimeoutKind::Request,
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn blocked_literal_reason(url: &Url) -> Option<&'static str> {
    match url.host() {
        Some(Host::Ipv4(ip)) if is_blocked_ipv4(ip) => Some("blocked IPv4 target"),
        Some(Host::Ipv6(ip)) if is_blocked_ipv6(ip) => Some("blocked IPv6 target"),
        _ => None,
    }
}

fn is_blocked_ip(ip: IpAddr) -> bool {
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

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let seg = ip.segments();
    if seg[..6] == [0, 0, 0, 0, 0, 0] && seg[7] != 0 && seg[7] != 1 {
        let low = Ipv4Addr::from(((seg[6] as u32) << 16) | u32::from(seg[7]));
        if is_blocked_ipv4(low) {
            return true;
        }
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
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
            "http://[::1]/sub",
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
        assert!(matches!(err, DownloadError::Redirect { .. }), "got {err:?}");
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
}
