use super::*;
use crate::error::DownloadError;

pub(crate) struct GeoFetchPolicy {
    pub max_body_bytes: u64,
    pub allowed_https_hosts: Vec<&'static str>,
    pub is_api: bool,
    pub loopback_origin: Option<Url>,
}

fn reject_mutable_path(url: &Url) -> Result<(), DownloadError> {
    let path = url.path();
    let has_latest = path
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case("latest"));
    let lower = path.to_ascii_lowercase();
    if has_latest || lower.ends_with(".sha256sum") || lower.ends_with(".sha256") {
        return Err(DownloadError::InvalidUrl);
    }
    Ok(())
}

fn loopback_origin_matches(url: &Url, origin: &Url) -> bool {
    url.scheme() == "http"
        && matches!(url.host(), Some(Host::Ipv4(ip)) if ip == Ipv4Addr::LOCALHOST)
        && url.port() == origin.port()
        && url.username().is_empty()
        && url.password().is_none()
}

impl SubscriptionDownloader {
    pub(crate) async fn fetch_geo_bytes(
        &self,
        initial_url: &str,
        policy: &GeoFetchPolicy,
        cancel: Option<&CancellationToken>,
    ) -> Result<Vec<u8>, DownloadError> {
        let parsed = Url::parse(initial_url).map_err(|_| DownloadError::InvalidUrl)?;
        let cancel_wait = async {
            match cancel {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            _ = cancel_wait => Err(DownloadError::Cancelled),
            timed = tokio::time::timeout(self.options.total_timeout, self.run_geo_fetch(parsed, policy)) => {
                match timed {
                    Ok(result) => result,
                    Err(_) => Err(DownloadError::Timeout { kind: TimeoutKind::Total }),
                }
            }
        }
    }

    async fn run_geo_fetch(
        &self,
        mut current_url: Url,
        policy: &GeoFetchPolicy,
    ) -> Result<Vec<u8>, DownloadError> {
        let pinned: PinnedAddrs = Arc::default();
        let client = self.build_pinned_client(pinned.clone())?;
        let max_redirects = self.options.max_redirects.min(3);
        let mut redirects_followed = 0usize;
        let mut is_initial = true;
        let mut from_https = false;
        loop {
            validate_url_syntax(&current_url, is_initial)?;
            reject_mutable_path(&current_url)?;
            if let Some(origin) = &policy.loopback_origin {
                if !loopback_origin_matches(&current_url, origin) {
                    return Err(DownloadError::BlockedAddress);
                }
                if !policy.is_api && current_url.query().is_some() {
                    return Err(DownloadError::InvalidUrl);
                }
            } else {
                if current_url.scheme() != "https" {
                    return Err(if is_initial {
                        DownloadError::UnsupportedScheme {
                            scheme: current_url.scheme().to_owned(),
                        }
                    } else {
                        DownloadError::Redirect {
                            reason: "Geo download only allows https targets".to_string(),
                        }
                    });
                }
                let Some(Host::Domain(domain)) = current_url.host() else {
                    return Err(DownloadError::BlockedAddress);
                };
                let domain_lower = normalize_domain(domain);
                if !policy.allowed_https_hosts.contains(&domain_lower.as_str()) {
                    return Err(DownloadError::BlockedAddress);
                }
                if !policy.is_api && current_url.query().is_some() {
                    return Err(DownloadError::InvalidUrl);
                }
                if let Some((key, addrs)) = self
                    .validate_target(&current_url, is_initial, from_https)
                    .await?
                {
                    pinned
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(key, addrs);
                }
            }

            let mut req = client
                .get(current_url.clone())
                .header(USER_AGENT, &self.options.user_agent)
                .header(ACCEPT_ENCODING, "identity");
            if policy.is_api {
                req = req.header(reqwest::header::ACCEPT, "application/vnd.github+json");
            }
            let response = req
                .send()
                .await
                .map_err(|err| DownloadError::from_reqwest(err, TimeoutKind::Request))?;
            let status = response.status();
            if is_followed_redirect(status) {
                if redirects_followed >= max_redirects {
                    return Err(DownloadError::TooManyRedirects {
                        limit: max_redirects,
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
            if !matches!(encoding, BodyEncoding::Identity) {
                return Err(DownloadError::UnsupportedEncoding {
                    encoding: "compressed geo response".to_string(),
                });
            }
            if let Some(len) = response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                && len > policy.max_body_bytes
            {
                return Err(DownloadError::BodyTooLarge {
                    limit: policy.max_body_bytes,
                    actual: len,
                });
            }

            let max_body = policy.max_body_bytes;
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
            return Ok(body);
        }
    }
}
