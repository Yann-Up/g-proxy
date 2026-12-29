use std::cmp::Ordering;
use std::time::Duration;

use serde::Deserialize;
use url::Url;

use crate::download::geo_fetch::GeoFetchPolicy;
use crate::download::{DownloadOptions, SubscriptionDownloader};
use crate::error::DownloadError;
use crate::profile::SubscriptionUpdatePolicy;

pub const DEFAULT_APP_RELEASES_API_URL: &str =
    "https://api.github.com/repos/Yann-Up/g-proxy/releases?per_page=5";
const ALLOWED_GITHUB_WEB_PREFIX: &str = "https://github.com/Yann-Up/g-proxy/releases/";
const MAX_RELEASE_API_BYTES: u64 = 256 * 1024;
const MAX_NOTES_EXCERPT_CHARS: usize = 220;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub tag_name: String,
    pub has_update: bool,
    pub is_prerelease: bool,
    pub release_url: String,
    pub published_at: Option<String>,
    pub notes_excerpt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateCheckOptions {
    pub api_url: String,
    pub policy: SubscriptionUpdatePolicy,
    pub local_proxy_port: Option<u16>,
    pub loopback_origin: Option<Url>,
}

impl Default for AppUpdateCheckOptions {
    fn default() -> Self {
        Self {
            api_url: DEFAULT_APP_RELEASES_API_URL.to_owned(),
            policy: SubscriptionUpdatePolicy::Auto,
            local_proxy_port: None,
            loopback_origin: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseItem {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Option<String>,
}

impl ParsedSemver {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_start_matches(['v', 'V']);
        let (core, prerelease) = match trimmed.split_once('-') {
            Some((left, right)) => {
                let right = right.split('+').next().unwrap_or(right).trim();
                let pre = (!right.is_empty()).then(|| right.to_owned());
                (left, pre)
            }
            None => (trimmed.split('+').next().unwrap_or(trimmed), None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }
}

impl Ord for ParsedSemver {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for ParsedSemver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    Some(ParsedSemver::parse(a)?.cmp(&ParsedSemver::parse(b)?))
}

fn sanitize_notes_excerpt(body: Option<&str>) -> Option<String> {
    let raw = body?;
    let collapsed: String = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(" · ");
    let clean: String = collapsed
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NOTES_EXCERPT_CHARS)
        .collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        None
    } else if collapsed.chars().count() > MAX_NOTES_EXCERPT_CHARS {
        Some(format!("{trimmed}…"))
    } else {
        Some(trimmed.to_owned())
    }
}

fn validate_release_html_url(raw: &str, loopback_origin: Option<&Url>) -> Option<String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if let Some(origin) = loopback_origin {
        if parsed.scheme() == "http"
            && parsed.host() == origin.host()
            && parsed.port() == origin.port()
        {
            return Some(parsed.into());
        }
        return None;
    }
    if parsed.scheme() == "https" && trimmed.starts_with(ALLOWED_GITHUB_WEB_PREFIX) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

pub fn parse_app_releases_json(
    bytes: &[u8],
    current_version: &str,
    loopback_origin: Option<&Url>,
) -> Result<AppUpdateCheckResult, String> {
    let current_parsed =
        ParsedSemver::parse(current_version).ok_or_else(|| "当前应用版本号格式无效".to_owned())?;
    let releases: Vec<GitHubReleaseItem> = serde_json::from_slice(bytes)
        .map_err(|_| "GitHub Release 响应 JSON 解析失败".to_owned())?;

    let mut stable_candidate: Option<(ParsedSemver, &GitHubReleaseItem)> = None;
    let mut prerelease_candidate: Option<(ParsedSemver, &GitHubReleaseItem)> = None;

    for item in &releases {
        if item.draft {
            continue;
        }
        let Some(ver) = ParsedSemver::parse(&item.tag_name) else {
            continue;
        };
        if validate_release_html_url(&item.html_url, loopback_origin).is_none() {
            continue;
        }
        if item.prerelease {
            if prerelease_candidate
                .as_ref()
                .is_none_or(|(best, _)| ver > *best)
            {
                prerelease_candidate = Some((ver, item));
            }
        } else if stable_candidate
            .as_ref()
            .is_none_or(|(best, _)| ver > *best)
        {
            stable_candidate = Some((ver, item));
        }
    }

    let (latest_ver, chosen) = stable_candidate
        .or(prerelease_candidate)
        .ok_or_else(|| "仓库暂未发布可校验的正式版本".to_owned())?;
    let release_url = validate_release_html_url(&chosen.html_url, loopback_origin)
        .ok_or_else(|| "发布页链接未通过安全域名校验".to_owned())?;
    let latest_version = chosen
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_owned();
    let has_update = latest_ver > current_parsed;

    Ok(AppUpdateCheckResult {
        current_version: current_version
            .trim()
            .trim_start_matches(['v', 'V'])
            .to_owned(),
        latest_version,
        tag_name: chosen.tag_name.trim().to_owned(),
        has_update,
        is_prerelease: chosen.prerelease,
        release_url,
        published_at: chosen.published_at.clone(),
        notes_excerpt: sanitize_notes_excerpt(chosen.body.as_deref()),
    })
}

fn should_fallback_to_proxy(err: &DownloadError) -> bool {
    matches!(
        err,
        DownloadError::Transport { .. }
            | DownloadError::Timeout { .. }
            | DownloadError::HttpStatus {
                status: 429 | 500..=599
            }
    )
}

fn build_update_downloader(
    proxy_port: Option<u16>,
    allow_loopback: bool,
) -> Result<SubscriptionDownloader, String> {
    let opts = DownloadOptions {
        connect_timeout: Duration::from_secs(10),
        total_timeout: Duration::from_secs(20),
        max_redirects: 2,
        max_body_bytes: MAX_RELEASE_API_BYTES,
        user_agent: format!("GProxy/{}", env!("CARGO_PKG_VERSION")),
        allow_private_addresses: allow_loopback,
    };
    match proxy_port {
        Some(port) => SubscriptionDownloader::via_local_proxy(opts, port)
            .map_err(|e| format!("初始化本地代理更新客户端失败：{e}")),
        None => SubscriptionDownloader::new(opts).map_err(|e| format!("初始化更新客户端失败：{e}")),
    }
}

pub async fn check_app_update(
    current_version: &str,
    options: &AppUpdateCheckOptions,
) -> Result<AppUpdateCheckResult, String> {
    let policy = GeoFetchPolicy {
        max_body_bytes: MAX_RELEASE_API_BYTES,
        allowed_https_hosts: vec!["api.github.com"],
        is_api: true,
        loopback_origin: options.loopback_origin.clone(),
    };
    let allow_loopback = options.loopback_origin.is_some();

    let bytes = match options.policy {
        SubscriptionUpdatePolicy::Direct => {
            let dl = build_update_downloader(None, allow_loopback)?;
            dl.fetch_geo_bytes(&options.api_url, &policy, None)
                .await
                .map_err(|e| format!("直连检查更新失败：{e}"))?
        }
        SubscriptionUpdatePolicy::Proxy => {
            let port = options
                .local_proxy_port
                .filter(|&p| p != 0)
                .ok_or_else(|| "当前内核未运行，无法经本地代理检查更新".to_owned())?;
            let dl = build_update_downloader(Some(port), allow_loopback)?;
            dl.fetch_geo_bytes(&options.api_url, &policy, None)
                .await
                .map_err(|e| format!("经本地代理检查更新失败：{e}"))?
        }
        SubscriptionUpdatePolicy::Auto => {
            let direct = build_update_downloader(None, allow_loopback)?;
            match direct
                .fetch_geo_bytes(&options.api_url, &policy, None)
                .await
            {
                Ok(b) => b,
                Err(err) => {
                    if should_fallback_to_proxy(&err)
                        && let Some(port) = options.local_proxy_port.filter(|&p| p != 0)
                    {
                        let proxied = build_update_downloader(Some(port), allow_loopback)?;
                        proxied
                            .fetch_geo_bytes(&options.api_url, &policy, None)
                            .await
                            .map_err(|proxy_err| {
                                format!("直连与本地代理检查更新均失败：{proxy_err}")
                            })?
                    } else {
                        return Err(format!("检查更新失败：{err}"));
                    }
                }
            }
        }
    };

    parse_app_releases_json(&bytes, current_version, options.loopback_origin.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_ordering_handles_release_and_prerelease() {
        assert_eq!(compare_semver("0.1.0", "0.1.0"), Some(Ordering::Equal));
        assert_eq!(compare_semver("0.2.0", "0.1.9"), Some(Ordering::Greater));
        assert_eq!(
            compare_semver("0.1.0", "0.1.0-rc.1"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_semver("v1.0.0", "0.9.9"), Some(Ordering::Greater));
        assert_eq!(compare_semver("not-a-ver", "0.1.0"), None);
    }

    #[test]
    fn parse_releases_prefers_stable_and_rejects_untrusted_urls() {
        let json = br###"[
            {
                "tag_name": "v9.9.9",
                "draft": true,
                "prerelease": false,
                "html_url": "https://github.com/Yann-Up/g-proxy/releases/tag/v9.9.9",
                "body": "draft release"
            },
            {
                "tag_name": "v2.0.0",
                "draft": false,
                "prerelease": false,
                "html_url": "https://evil.example.com/releases/tag/v2.0.0",
                "body": "untrusted host"
            },
            {
                "tag_name": "v0.3.0-rc.1",
                "draft": false,
                "prerelease": true,
                "html_url": "https://github.com/Yann-Up/g-proxy/releases/tag/v0.3.0-rc.1",
                "body": "rc"
            },
            {
                "tag_name": "v0.2.0",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/Yann-Up/g-proxy/releases/tag/v0.2.0",
                "published_at": "2026-12-20T00:00:00Z",
                "body": "## What's New\n- Native tray node switch\n- Agent status"
            }
        ]"###;

        let parsed = parse_app_releases_json(json, "0.1.0", None).unwrap();
        assert!(parsed.has_update);
        assert_eq!(parsed.latest_version, "0.2.0");
        assert_eq!(parsed.tag_name, "v0.2.0");
        assert!(!parsed.is_prerelease);
        assert_eq!(
            parsed.release_url,
            "https://github.com/Yann-Up/g-proxy/releases/tag/v0.2.0"
        );
        assert!(
            parsed
                .notes_excerpt
                .as_deref()
                .unwrap()
                .contains("Native tray")
        );

        let up_to_date = parse_app_releases_json(json, "0.2.0", None).unwrap();
        assert!(!up_to_date.has_update);
    }

    #[tokio::test]
    async fn loopback_mock_check_app_update_fetches_and_parses() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = Url::parse(&format!("http://127.0.0.1:{}", addr.port())).unwrap();
        let release_url = format!("http://127.0.0.1:{}/releases/tag/v0.2.1", addr.port());
        let body = format!(
            r#"[{{"tag_name":"v0.2.1","draft":false,"prerelease":false,"html_url":"{release_url}","body":"Release notes"}}]"#
        );

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let opts = AppUpdateCheckOptions {
            api_url: format!(
                "http://127.0.0.1:{}/repos/Yann-Up/g-proxy/releases?per_page=5",
                addr.port()
            ),
            policy: SubscriptionUpdatePolicy::Direct,
            local_proxy_port: None,
            loopback_origin: Some(origin),
        };
        let result = check_app_update("0.1.0", &opts).await.unwrap();
        server.await.unwrap();
        assert!(result.has_update);
        assert_eq!(result.latest_version, "0.2.1");
        assert_eq!(result.release_url, release_url);
    }
}
