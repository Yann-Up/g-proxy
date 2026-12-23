use std::fmt;
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{CONTENT_ENCODING, CONTENT_LENGTH, LOCATION, USER_AGENT};
use tokio_util::sync::CancellationToken;
use url::Url;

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
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            user_agent: DEFAULT_USER_AGENT.to_string(),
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
        match proxy {
            Some(p) => builder = builder.proxy(p),
            None => builder = builder.no_proxy(),
        }
        let client = builder
            .build()
            .map_err(|err| DownloadError::from_reqwest(err, TimeoutKind::Request))?;
        Ok(Self { client, options })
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
                    DownloadError::Cancelled | DownloadError::UnsupportedScheme { .. }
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
        validate_download_url(&parsed, true)?;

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
        loop {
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
                validate_download_url(&next, false)?;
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

fn validate_download_url(url: &Url, initial: bool) -> Result<(), DownloadError> {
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
