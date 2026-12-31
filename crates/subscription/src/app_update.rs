use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::download::release_fetch::{
    ReleaseFetchPolicy, ReleaseHostRule, compute_regular_file_sha256,
};
use crate::download::{DownloadOptions, SubscriptionDownloader};
use crate::error::DownloadError;
use crate::profile::SubscriptionUpdatePolicy;

pub const DEFAULT_GITHUB_REPO: &str = "Yann-Up/g-proxy";
pub const DEFAULT_APP_RELEASES_API_URL: &str =
    "https://api.github.com/repos/Yann-Up/g-proxy/releases?per_page=5";
/// CNB 仓库路径占位常量（建好 CNB 仓库后填入例如 `"Yann-Up/g-proxy"` 即可启用 CNB 源）。
/// 为空时，`Auto` 模式会自动跳过 CNB 并回退至 GitHub。
pub const DEFAULT_CNB_REPO: &str = "";

const ALLOWED_GITHUB_WEB_PREFIX: &str = "https://github.com/Yann-Up/g-proxy/releases/";
const MAX_RELEASE_API_BYTES: u64 = 512 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 64 * 1024;
pub const MAX_APP_UPDATE_FILE_BYTES: u64 = 50 * 1024 * 1024;
const MAX_NOTES_EXCERPT_CHARS: usize = 220;
const CHECKSUMS_FILE_NAME: &str = "SHA256SUMS.txt";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppUpdateSourcePreference {
    #[default]
    Auto,
    Cnb,
    GitHub,
}

impl AppUpdateSourcePreference {
    pub const ALL: [Self; 3] = [Self::Auto, Self::Cnb, Self::GitHub];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cnb => "cnb",
            Self::GitHub => "github",
        }
    }

    pub fn from_setting(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "cnb" => Self::Cnb,
            "github" => Self::GitHub,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolvedUpdateSource {
    Cnb,
    GitHub,
}

impl ResolvedUpdateSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cnb => "cnb",
            Self::GitHub => "github",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Cnb => "CNB",
            Self::GitHub => "GitHub",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppUpdateArtifactKind {
    Installer,
    PortableBundle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateAsset {
    pub name: String,
    pub download_url: String,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub tag_name: String,
    pub has_update: bool,
    pub is_prerelease: bool,
    pub release_url: String,
    pub published_at: Option<String>,
    pub notes_excerpt: Option<String>,
    pub source: ResolvedUpdateSource,
    pub fallback_from: Option<ResolvedUpdateSource>,
    pub fallback_reason: Option<String>,
    pub installer_asset: Option<AppUpdateAsset>,
    pub portable_asset: Option<AppUpdateAsset>,
    pub checksums_asset: Option<AppUpdateAsset>,
}

impl AppUpdateCheckResult {
    pub fn asset_for(&self, kind: AppUpdateArtifactKind) -> Option<&AppUpdateAsset> {
        match kind {
            AppUpdateArtifactKind::Installer => self.installer_asset.as_ref(),
            AppUpdateArtifactKind::PortableBundle => self.portable_asset.as_ref(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateCheckOptions {
    pub source: AppUpdateSourcePreference,
    pub api_url: String,
    pub cnb_api_url: Option<String>,
    pub github_web_prefix: String,
    pub cnb_web_prefix: Option<String>,
    pub policy: SubscriptionUpdatePolicy,
    pub local_proxy_port: Option<u16>,
    pub loopback_origin: Option<Url>,
}

impl Default for AppUpdateCheckOptions {
    fn default() -> Self {
        let cnb_repo = DEFAULT_CNB_REPO.trim().trim_matches('/');
        let (cnb_api_url, cnb_web_prefix) = if cnb_repo.is_empty() {
            (None, None)
        } else {
            (
                Some(format!(
                    "https://api.cnb.cool/{cnb_repo}/-/releases?page_size=5"
                )),
                Some(format!("https://cnb.cool/{cnb_repo}/-/releases/")),
            )
        };
        Self {
            source: AppUpdateSourcePreference::Auto,
            api_url: DEFAULT_APP_RELEASES_API_URL.to_owned(),
            cnb_api_url,
            github_web_prefix: ALLOWED_GITHUB_WEB_PREFIX.to_owned(),
            cnb_web_prefix,
            policy: SubscriptionUpdatePolicy::Auto,
            local_proxy_port: None,
            loopback_origin: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppUpdateDownloadProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

impl AppUpdateDownloadProgress {
    pub fn percent(self) -> Option<u8> {
        let total = self.total_bytes.filter(|&t| t > 0)?;
        let pct = self.downloaded_bytes.saturating_mul(100) / total;
        Some(pct.min(100) as u8)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateDownloadOptions {
    pub policy: SubscriptionUpdatePolicy,
    pub local_proxy_port: Option<u16>,
    pub loopback_origin: Option<Url>,
}

impl Default for AppUpdateDownloadOptions {
    fn default() -> Self {
        Self {
            policy: SubscriptionUpdatePolicy::Auto,
            local_proxy_port: None,
            loopback_origin: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateDownloadResult {
    pub file_path: PathBuf,
    pub file_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub reused_cache: bool,
    pub source: ResolvedUpdateSource,
}

#[derive(Debug, Deserialize)]
struct ReleaseAssetItem {
    #[serde(default)]
    name: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    browser_download_url: String,
    #[serde(default)]
    path: String,
}

#[derive(Debug, Deserialize)]
struct ReleaseItem {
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
    #[serde(default)]
    assets: Vec<ReleaseAssetItem>,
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

pub fn expected_installer_filename(version: &str) -> String {
    let clean = version.trim().trim_start_matches(['v', 'V']);
    format!("gpui-proxy-{clean}-win-x64.exe")
}

pub fn expected_portable_filename(version: &str) -> String {
    let clean = version.trim().trim_start_matches(['v', 'V']);
    format!("gproxy-{clean}-win-x64-release-bundle.zip")
}

fn is_safe_release_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_safe_tag_segment(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 64
        && !tag.eq_ignore_ascii_case("latest")
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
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

fn api_hosts_for_source(source: ResolvedUpdateSource) -> Vec<ReleaseHostRule> {
    match source {
        ResolvedUpdateSource::GitHub => vec![ReleaseHostRule::Exact("api.github.com")],
        ResolvedUpdateSource::Cnb => vec![ReleaseHostRule::Exact("api.cnb.cool")],
    }
}

fn asset_hosts_for_source(source: ResolvedUpdateSource) -> Vec<ReleaseHostRule> {
    match source {
        ResolvedUpdateSource::GitHub => vec![
            ReleaseHostRule::Exact("github.com"),
            ReleaseHostRule::Exact("api.github.com"),
            ReleaseHostRule::Exact("objects.githubusercontent.com"),
            ReleaseHostRule::Exact("release-assets.githubusercontent.com"),
            ReleaseHostRule::Suffix(".githubusercontent.com"),
        ],
        ResolvedUpdateSource::Cnb => vec![
            ReleaseHostRule::Exact("cnb.cool"),
            ReleaseHostRule::Exact("api.cnb.cool"),
            ReleaseHostRule::Suffix(".cnb.cool"),
            ReleaseHostRule::Suffix(".myqcloud.com"),
        ],
    }
}

fn validate_release_html_url(
    raw: &str,
    allowed_web_prefix: &str,
    loopback_origin: Option<&Url>,
) -> Option<String> {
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
    if parsed.scheme() == "https" && trimmed.starts_with(allowed_web_prefix) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn resolve_release_html_url(
    item: &ReleaseItem,
    allowed_web_prefix: &str,
    loopback_origin: Option<&Url>,
) -> Option<String> {
    let trimmed = item.html_url.trim();
    if !trimmed.is_empty() {
        return validate_release_html_url(trimmed, allowed_web_prefix, loopback_origin);
    }
    let tag = item.tag_name.trim();
    if !is_safe_tag_segment(tag) {
        return None;
    }
    if let Some(origin) = loopback_origin {
        let candidate = format!(
            "{}/releases/tag/{tag}",
            origin.as_str().trim_end_matches('/')
        );
        return validate_release_html_url(&candidate, allowed_web_prefix, Some(origin));
    }
    let candidate = format!("{allowed_web_prefix}tag/{tag}");
    validate_release_html_url(&candidate, allowed_web_prefix, None)
}

fn validate_asset_download_url(
    raw: &str,
    source: ResolvedUpdateSource,
    allowed_web_prefix: &str,
    loopback_origin: Option<&Url>,
) -> Option<String> {
    let trimmed = raw.trim();
    let candidate = if trimmed.starts_with('/') {
        if let Some(origin) = loopback_origin {
            format!("{}{trimmed}", origin.as_str().trim_end_matches('/'))
        } else {
            match source {
                ResolvedUpdateSource::Cnb => format!("https://cnb.cool{trimmed}"),
                ResolvedUpdateSource::GitHub => format!("https://github.com{trimmed}"),
            }
        }
    } else {
        trimmed.to_owned()
    };

    let parsed = Url::parse(&candidate).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed
        .path()
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case("latest"))
    {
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
    if parsed.scheme() != "https" {
        return None;
    }
    let web_download_prefix = format!("{allowed_web_prefix}download/");
    if candidate.starts_with(&web_download_prefix) {
        return Some(candidate);
    }
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if crate::download::release_fetch::is_host_allowed(&host, &asset_hosts_for_source(source)) {
        Some(candidate)
    } else {
        None
    }
}

fn extract_matching_asset(
    assets: &[ReleaseAssetItem],
    expected_name: &str,
    source: ResolvedUpdateSource,
    allowed_web_prefix: &str,
    loopback_origin: Option<&Url>,
) -> Option<AppUpdateAsset> {
    if !is_safe_release_filename(expected_name) {
        return None;
    }
    for asset in assets {
        if asset.name.trim() != expected_name {
            continue;
        }
        let raw_url = if !asset.browser_download_url.trim().is_empty() {
            asset.browser_download_url.as_str()
        } else {
            asset.path.as_str()
        };
        let Some(download_url) =
            validate_asset_download_url(raw_url, source, allowed_web_prefix, loopback_origin)
        else {
            continue;
        };
        return Some(AppUpdateAsset {
            name: expected_name.to_owned(),
            download_url,
            size_bytes: asset.size.filter(|&s| s > 0),
        });
    }
    None
}

pub fn parse_sha256sums_for_file(bytes: &[u8], expected_file_name: &str) -> Result<String, String> {
    if !is_safe_release_filename(expected_file_name) {
        return Err("待校验文件名不合法".to_owned());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| "SHA256SUMS.txt 不是有效 UTF-8 文本".to_owned())?;
    let mut matched: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let Some(file_raw) = parts.next() else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let normalized_name = file_raw.trim_start_matches('*');
        if normalized_name != expected_file_name {
            continue;
        }
        if hash_raw.len() != 64 || !hash_raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "SHA256SUMS.txt 中 {expected_file_name} 的哈希格式无效"
            ));
        }
        let lower = hash_raw.to_ascii_lowercase();
        if let Some(prev) = &matched
            && prev != &lower
        {
            return Err(format!(
                "SHA256SUMS.txt 中存在冲突的 {expected_file_name} 哈希记录"
            ));
        }
        matched = Some(lower);
    }

    matched.ok_or_else(|| format!("SHA256SUMS.txt 中未找到 {expected_file_name} 的校验记录"))
}

pub fn parse_releases_json_for_source(
    bytes: &[u8],
    current_version: &str,
    source: ResolvedUpdateSource,
    allowed_web_prefix: &str,
    loopback_origin: Option<&Url>,
) -> Result<AppUpdateCheckResult, String> {
    let current_parsed =
        ParsedSemver::parse(current_version).ok_or_else(|| "当前应用版本号格式无效".to_owned())?;
    let releases: Vec<ReleaseItem> = serde_json::from_slice(bytes)
        .map_err(|_| format!("{} Release 响应 JSON 解析失败", source.display_name()))?;

    let mut stable_candidate: Option<(ParsedSemver, &ReleaseItem, String)> = None;
    let mut prerelease_candidate: Option<(ParsedSemver, &ReleaseItem, String)> = None;

    for item in &releases {
        if item.draft {
            continue;
        }
        let Some(ver) = ParsedSemver::parse(&item.tag_name) else {
            continue;
        };
        let Some(html_url) = resolve_release_html_url(item, allowed_web_prefix, loopback_origin)
        else {
            continue;
        };
        if item.prerelease {
            if prerelease_candidate
                .as_ref()
                .is_none_or(|(best, _, _)| ver > *best)
            {
                prerelease_candidate = Some((ver, item, html_url));
            }
        } else if stable_candidate
            .as_ref()
            .is_none_or(|(best, _, _)| ver > *best)
        {
            stable_candidate = Some((ver, item, html_url));
        }
    }

    let (latest_ver, chosen, release_url) = stable_candidate
        .or(prerelease_candidate)
        .ok_or_else(|| format!("{} 仓库暂未发布可校验的正式版本", source.display_name()))?;
    let latest_version = chosen
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_owned();
    let has_update = latest_ver > current_parsed;

    let installer_name = expected_installer_filename(&latest_version);
    let portable_name = expected_portable_filename(&latest_version);

    let installer_asset = extract_matching_asset(
        &chosen.assets,
        &installer_name,
        source,
        allowed_web_prefix,
        loopback_origin,
    );
    let portable_asset = extract_matching_asset(
        &chosen.assets,
        &portable_name,
        source,
        allowed_web_prefix,
        loopback_origin,
    );
    let checksums_asset = extract_matching_asset(
        &chosen.assets,
        CHECKSUMS_FILE_NAME,
        source,
        allowed_web_prefix,
        loopback_origin,
    );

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
        source,
        fallback_from: None,
        fallback_reason: None,
        installer_asset,
        portable_asset,
        checksums_asset,
    })
}

pub fn parse_app_releases_json(
    bytes: &[u8],
    current_version: &str,
    loopback_origin: Option<&Url>,
) -> Result<AppUpdateCheckResult, String> {
    parse_releases_json_for_source(
        bytes,
        current_version,
        ResolvedUpdateSource::GitHub,
        ALLOWED_GITHUB_WEB_PREFIX,
        loopback_origin,
    )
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
    max_body_bytes: u64,
    total_timeout: Duration,
) -> Result<SubscriptionDownloader, String> {
    let opts = DownloadOptions {
        connect_timeout: Duration::from_secs(10),
        total_timeout,
        max_redirects: 3,
        max_body_bytes,
        user_agent: format!("GProxy/{}", env!("CARGO_PKG_VERSION")),
        allow_private_addresses: allow_loopback,
    };
    match proxy_port {
        Some(port) => SubscriptionDownloader::via_local_proxy(opts, port)
            .map_err(|e| format!("初始化本地代理更新客户端失败：{e}")),
        None => SubscriptionDownloader::new(opts).map_err(|e| format!("初始化更新客户端失败：{e}")),
    }
}

async fn fetch_bytes_with_policy(
    url: &str,
    fetch_policy: &ReleaseFetchPolicy,
    net_policy: SubscriptionUpdatePolicy,
    local_proxy_port: Option<u16>,
    total_timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> Result<Vec<u8>, String> {
    let allow_loopback = fetch_policy.loopback_origin.is_some();
    match net_policy {
        SubscriptionUpdatePolicy::Direct => {
            let dl = build_update_downloader(
                None,
                allow_loopback,
                fetch_policy.max_body_bytes,
                total_timeout,
            )?;
            dl.fetch_release_bytes(url, fetch_policy, cancel)
                .await
                .map_err(|e| format!("直连请求失败：{e}"))
        }
        SubscriptionUpdatePolicy::Proxy => {
            let port = local_proxy_port
                .filter(|&p| p != 0)
                .ok_or_else(|| "当前内核未运行，无法经本地代理请求".to_owned())?;
            let dl = build_update_downloader(
                Some(port),
                allow_loopback,
                fetch_policy.max_body_bytes,
                total_timeout,
            )?;
            dl.fetch_release_bytes(url, fetch_policy, cancel)
                .await
                .map_err(|e| format!("经本地代理请求失败：{e}"))
        }
        SubscriptionUpdatePolicy::Auto => {
            let direct = build_update_downloader(
                None,
                allow_loopback,
                fetch_policy.max_body_bytes,
                total_timeout,
            )?;
            match direct.fetch_release_bytes(url, fetch_policy, cancel).await {
                Ok(b) => Ok(b),
                Err(err) => {
                    if should_fallback_to_proxy(&err)
                        && let Some(port) = local_proxy_port.filter(|&p| p != 0)
                    {
                        let proxied = build_update_downloader(
                            Some(port),
                            allow_loopback,
                            fetch_policy.max_body_bytes,
                            total_timeout,
                        )?;
                        proxied
                            .fetch_release_bytes(url, fetch_policy, cancel)
                            .await
                            .map_err(|proxy_err| format!("直连与本地代理均失败：{proxy_err}"))
                    } else {
                        Err(format!("请求失败：{err}"))
                    }
                }
            }
        }
    }
}

async fn check_single_source(
    source: ResolvedUpdateSource,
    current_version: &str,
    options: &AppUpdateCheckOptions,
) -> Result<AppUpdateCheckResult, String> {
    let (api_url, web_prefix, accept) = match source {
        ResolvedUpdateSource::GitHub => (
            options.api_url.as_str(),
            options.github_web_prefix.as_str(),
            Some("application/vnd.github+json"),
        ),
        ResolvedUpdateSource::Cnb => {
            let Some(api_url) = options
                .cnb_api_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err("CNB 镜像仓库尚未配置".to_owned());
            };
            let web_prefix = options
                .cnb_web_prefix
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "CNB 发布页白名单前缀尚未配置".to_owned())?;
            (api_url, web_prefix, Some("application/json"))
        }
    };

    let fetch_policy = ReleaseFetchPolicy {
        max_body_bytes: MAX_RELEASE_API_BYTES,
        allowed_hosts: api_hosts_for_source(source),
        accept_header: accept,
        allow_initial_query: true,
        allow_redirect_query: true,
        loopback_origin: options.loopback_origin.clone(),
    };

    let bytes = fetch_bytes_with_policy(
        api_url,
        &fetch_policy,
        options.policy,
        options.local_proxy_port,
        Duration::from_secs(20),
        None,
    )
    .await
    .map_err(|err| format!("{} 检查更新失败：{err}", source.display_name()))?;

    parse_releases_json_for_source(
        &bytes,
        current_version,
        source,
        web_prefix,
        options.loopback_origin.as_ref(),
    )
}

pub async fn check_app_update(
    current_version: &str,
    options: &AppUpdateCheckOptions,
) -> Result<AppUpdateCheckResult, String> {
    match options.source {
        AppUpdateSourcePreference::Cnb => {
            check_single_source(ResolvedUpdateSource::Cnb, current_version, options).await
        }
        AppUpdateSourcePreference::GitHub => {
            check_single_source(ResolvedUpdateSource::GitHub, current_version, options).await
        }
        AppUpdateSourcePreference::Auto => {
            let cnb_configured = options
                .cnb_api_url
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if !cnb_configured {
                let mut res =
                    check_single_source(ResolvedUpdateSource::GitHub, current_version, options)
                        .await?;
                res.fallback_from = Some(ResolvedUpdateSource::Cnb);
                res.fallback_reason = Some("CNB 仓库尚未配置，已自动切换 GitHub".to_owned());
                return Ok(res);
            }

            match check_single_source(ResolvedUpdateSource::Cnb, current_version, options).await {
                Ok(res) => Ok(res),
                Err(cnb_err) => {
                    let mut gh_res =
                        check_single_source(ResolvedUpdateSource::GitHub, current_version, options)
                            .await
                            .map_err(|gh_err| {
                                format!("CNB 与 GitHub 检查均失败（{cnb_err}；{gh_err}）")
                            })?;
                    gh_res.fallback_from = Some(ResolvedUpdateSource::Cnb);
                    gh_res.fallback_reason =
                        Some(format!("CNB 不可用，已自动回退 GitHub（{cnb_err}）"));
                    Ok(gh_res)
                }
            }
        }
    }
}

pub async fn download_verified_app_update<F>(
    release: &AppUpdateCheckResult,
    artifact_kind: AppUpdateArtifactKind,
    staging_dir: &Path,
    options: &AppUpdateDownloadOptions,
    cancel: Option<&CancellationToken>,
    mut on_progress: F,
) -> Result<AppUpdateDownloadResult, String>
where
    F: FnMut(AppUpdateDownloadProgress),
{
    let asset = release
        .asset_for(artifact_kind)
        .ok_or_else(|| match artifact_kind {
            AppUpdateArtifactKind::Installer => {
                format!(
                    "{} 发布页缺少对应的 Windows 安装包资产",
                    release.source.display_name()
                )
            }
            AppUpdateArtifactKind::PortableBundle => {
                format!(
                    "{} 发布页缺少对应的便携包资产",
                    release.source.display_name()
                )
            }
        })?;
    if !is_safe_release_filename(&asset.name) {
        return Err("发布资产文件名未通过安全校验".to_owned());
    }
    let checksums_asset = release.checksums_asset.as_ref().ok_or_else(|| {
        format!(
            "{} 发布页缺少 SHA256SUMS.txt，已拒绝无校验下载",
            release.source.display_name()
        )
    })?;

    let checksums_policy = ReleaseFetchPolicy {
        max_body_bytes: MAX_CHECKSUMS_BYTES,
        allowed_hosts: asset_hosts_for_source(release.source),
        accept_header: None,
        allow_initial_query: false,
        allow_redirect_query: true,
        loopback_origin: options.loopback_origin.clone(),
    };

    let checksums_bytes = fetch_bytes_with_policy(
        &checksums_asset.download_url,
        &checksums_policy,
        options.policy,
        options.local_proxy_port,
        Duration::from_secs(20),
        cancel,
    )
    .await
    .map_err(|err| format!("获取 SHA256SUMS.txt 失败：{err}"))?;

    let expected_sha256 = parse_sha256sums_for_file(&checksums_bytes, &asset.name)?;
    let dest_path = staging_dir.join(&asset.name);

    if dest_path.exists()
        && let Ok((existing_sha, existing_size)) =
            compute_regular_file_sha256(&dest_path, MAX_APP_UPDATE_FILE_BYTES)
        && existing_sha == expected_sha256
    {
        on_progress(AppUpdateDownloadProgress {
            downloaded_bytes: existing_size,
            total_bytes: Some(existing_size),
        });
        return Ok(AppUpdateDownloadResult {
            file_path: dest_path,
            file_name: asset.name.clone(),
            sha256: expected_sha256,
            size_bytes: existing_size,
            reused_cache: true,
            source: release.source,
        });
    }

    let file_policy = ReleaseFetchPolicy {
        max_body_bytes: MAX_APP_UPDATE_FILE_BYTES,
        allowed_hosts: asset_hosts_for_source(release.source),
        accept_header: None,
        allow_initial_query: false,
        allow_redirect_query: true,
        loopback_origin: options.loopback_origin.clone(),
    };

    let allow_loopback = options.loopback_origin.is_some();
    let total_timeout = Duration::from_secs(300);

    let size_bytes = match options.policy {
        SubscriptionUpdatePolicy::Direct => {
            let dl = build_update_downloader(
                None,
                allow_loopback,
                MAX_APP_UPDATE_FILE_BYTES,
                total_timeout,
            )?;
            dl.download_release_file_verified(
                &asset.download_url,
                &dest_path,
                &expected_sha256,
                &file_policy,
                cancel,
                |downloaded_bytes, total_bytes| {
                    on_progress(AppUpdateDownloadProgress {
                        downloaded_bytes,
                        total_bytes: total_bytes.or(asset.size_bytes),
                    });
                },
            )
            .await
            .map_err(|e| format!("直连下载更新包失败：{e}"))?
        }
        SubscriptionUpdatePolicy::Proxy => {
            let port = options
                .local_proxy_port
                .filter(|&p| p != 0)
                .ok_or_else(|| "当前内核未运行，无法经本地代理下载更新包".to_owned())?;
            let dl = build_update_downloader(
                Some(port),
                allow_loopback,
                MAX_APP_UPDATE_FILE_BYTES,
                total_timeout,
            )?;
            dl.download_release_file_verified(
                &asset.download_url,
                &dest_path,
                &expected_sha256,
                &file_policy,
                cancel,
                |downloaded_bytes, total_bytes| {
                    on_progress(AppUpdateDownloadProgress {
                        downloaded_bytes,
                        total_bytes: total_bytes.or(asset.size_bytes),
                    });
                },
            )
            .await
            .map_err(|e| format!("经本地代理下载更新包失败：{e}"))?
        }
        SubscriptionUpdatePolicy::Auto => {
            let direct = build_update_downloader(
                None,
                allow_loopback,
                MAX_APP_UPDATE_FILE_BYTES,
                total_timeout,
            )?;
            match direct
                .download_release_file_verified(
                    &asset.download_url,
                    &dest_path,
                    &expected_sha256,
                    &file_policy,
                    cancel,
                    |downloaded_bytes, total_bytes| {
                        on_progress(AppUpdateDownloadProgress {
                            downloaded_bytes,
                            total_bytes: total_bytes.or(asset.size_bytes),
                        });
                    },
                )
                .await
            {
                Ok(n) => n,
                Err(err) => {
                    if should_fallback_to_proxy(&err)
                        && !cancel.is_some_and(CancellationToken::is_cancelled)
                        && let Some(port) = options.local_proxy_port.filter(|&p| p != 0)
                    {
                        let proxied = build_update_downloader(
                            Some(port),
                            allow_loopback,
                            MAX_APP_UPDATE_FILE_BYTES,
                            total_timeout,
                        )?;
                        proxied
                            .download_release_file_verified(
                                &asset.download_url,
                                &dest_path,
                                &expected_sha256,
                                &file_policy,
                                cancel,
                                |downloaded_bytes, total_bytes| {
                                    on_progress(AppUpdateDownloadProgress {
                                        downloaded_bytes,
                                        total_bytes: total_bytes.or(asset.size_bytes),
                                    });
                                },
                            )
                            .await
                            .map_err(|proxy_err| {
                                format!("直连与本地代理下载更新包均失败：{proxy_err}")
                            })?
                    } else {
                        return Err(format!("下载更新包失败：{err}"));
                    }
                }
            }
        }
    };

    Ok(AppUpdateDownloadResult {
        file_path: dest_path,
        file_name: asset.name.clone(),
        sha256: expected_sha256,
        size_bytes,
        reused_cache: false,
        source: release.source,
    })
}

pub fn verify_downloaded_update_file(path: &Path, expected_sha256: &str) -> Result<u64, String> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("预期 SHA-256 哈希格式无效".to_owned());
    }
    let (actual, size) = compute_regular_file_sha256(path, MAX_APP_UPDATE_FILE_BYTES)?;
    if actual != expected {
        return Err("安装包本地二次 SHA-256 校验失败，文件可能已被修改".to_owned());
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sha256_of(bytes: &[u8]) -> String {
        crate::download::release_fetch::hex_lower(&Sha256::digest(bytes))
    }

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
    fn parse_releases_prefers_stable_and_extracts_verified_assets() {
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
                "body": "## What's New\n- Native tray node switch\n- Agent status",
                "assets": [
                    {
                        "name": "gpui-proxy-0.2.0-win-x64.exe",
                        "size": 12345678,
                        "browser_download_url": "https://github.com/Yann-Up/g-proxy/releases/download/v0.2.0/gpui-proxy-0.2.0-win-x64.exe"
                    },
                    {
                        "name": "gproxy-0.2.0-win-x64-release-bundle.zip",
                        "size": 23456789,
                        "browser_download_url": "https://github.com/Yann-Up/g-proxy/releases/download/v0.2.0/gproxy-0.2.0-win-x64-release-bundle.zip"
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "size": 512,
                        "browser_download_url": "https://github.com/Yann-Up/g-proxy/releases/download/v0.2.0/SHA256SUMS.txt"
                    }
                ]
            }
        ]"###;

        let parsed = parse_app_releases_json(json, "0.1.0", None).unwrap();
        assert!(parsed.has_update);
        assert_eq!(parsed.latest_version, "0.2.0");
        assert_eq!(parsed.tag_name, "v0.2.0");
        assert_eq!(parsed.source, ResolvedUpdateSource::GitHub);
        assert!(!parsed.is_prerelease);
        assert_eq!(
            parsed.release_url,
            "https://github.com/Yann-Up/g-proxy/releases/tag/v0.2.0"
        );
        assert_eq!(
            parsed.installer_asset.as_ref().unwrap().name,
            "gpui-proxy-0.2.0-win-x64.exe"
        );
        assert_eq!(
            parsed.portable_asset.as_ref().unwrap().name,
            "gproxy-0.2.0-win-x64-release-bundle.zip"
        );
        assert_eq!(
            parsed.checksums_asset.as_ref().unwrap().name,
            "SHA256SUMS.txt"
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

    #[test]
    fn parse_cnb_releases_supports_relative_asset_paths_and_rejects_evil_hosts() {
        let json = br###"[
            {
                "tag_name": "v0.2.5",
                "draft": false,
                "prerelease": false,
                "html_url": "",
                "body": "CNB release notes",
                "assets": [
                    {
                        "name": "gpui-proxy-0.2.5-win-x64.exe",
                        "size": 1000,
                        "path": "/Yann-Up/g-proxy/-/releases/download/v0.2.5/gpui-proxy-0.2.5-win-x64.exe"
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "size": 120,
                        "browser_download_url": "https://evil.example.com/SHA256SUMS.txt"
                    }
                ]
            }
        ]"###;

        let parsed = parse_releases_json_for_source(
            json,
            "0.1.0",
            ResolvedUpdateSource::Cnb,
            "https://cnb.cool/Yann-Up/g-proxy/-/releases/",
            None,
        )
        .unwrap();
        assert_eq!(parsed.source, ResolvedUpdateSource::Cnb);
        assert_eq!(
            parsed.release_url,
            "https://cnb.cool/Yann-Up/g-proxy/-/releases/tag/v0.2.5"
        );
        assert_eq!(
            parsed.installer_asset.as_ref().unwrap().download_url,
            "https://cnb.cool/Yann-Up/g-proxy/-/releases/download/v0.2.5/gpui-proxy-0.2.5-win-x64.exe"
        );
        assert!(parsed.checksums_asset.is_none());
    }

    #[test]
    fn parse_sha256sums_validates_format_and_rejects_conflicts() {
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let ok_body = format!("{h1}  gpui-proxy-0.2.0-win-x64.exe\r\n{h2} *other.zip\r\n");
        assert_eq!(
            parse_sha256sums_for_file(ok_body.as_bytes(), "gpui-proxy-0.2.0-win-x64.exe").unwrap(),
            h1
        );
        assert!(parse_sha256sums_for_file(ok_body.as_bytes(), "missing.exe").is_err());

        let conflict =
            format!("{h1}  gpui-proxy-0.2.0-win-x64.exe\n{h2}  gpui-proxy-0.2.0-win-x64.exe\n");
        assert!(
            parse_sha256sums_for_file(conflict.as_bytes(), "gpui-proxy-0.2.0-win-x64.exe").is_err()
        );
    }

    async fn spawn_mock_http_server(
        routes: Vec<(String, u16, Vec<u8>)>,
    ) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = Url::parse(&format!("http://127.0.0.1:{}", addr.port())).unwrap();
        let handle = tokio::spawn(async move {
            let max_requests = routes.len().saturating_mul(2).max(1);
            for _ in 0..max_requests {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let Ok(n) = sock.read(&mut req_buf).await else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let path = req_str
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = routes
                    .iter()
                    .find(|(p, _, _)| p == path)
                    .map(|(_, s, b)| (*s, b.clone()))
                    .unwrap_or((404, b"not found".to_vec()));
                let reason = match status {
                    200 => "OK",
                    500 => "Internal Server Error",
                    _ => "Not Found",
                };
                let header = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });
        (origin, handle)
    }

    #[tokio::test]
    async fn auto_mode_prefers_cnb_and_falls_back_to_github_on_cnb_failure() {
        let installer_bytes = b"MZfake-installer-binary-payload".to_vec();
        let installer_sha = sha256_of(&installer_bytes);
        let sums = format!("{installer_sha}  gpui-proxy-0.2.1-win-x64.exe\r\n").into_bytes();

        // Case 1: CNB returns 500 -> Auto falls back to GitHub.
        let (origin, server) = spawn_mock_http_server(vec![
            ("/cnb/releases".to_owned(), 500, b"boom".to_vec()),
            (
                "/gh/releases".to_owned(),
                200,
                br#"[{"tag_name":"v0.2.1","draft":false,"prerelease":false,"html_url":"","body":"from gh","assets":[{"name":"gpui-proxy-0.2.1-win-x64.exe","size":31,"path":"/dl/gpui-proxy-0.2.1-win-x64.exe"},{"name":"SHA256SUMS.txt","size":96,"path":"/dl/SHA256SUMS.txt"}]}]"#.to_vec(),
            ),
            ("/dl/SHA256SUMS.txt".to_owned(), 200, sums.clone()),
            ("/dl/gpui-proxy-0.2.1-win-x64.exe".to_owned(), 200, installer_bytes.clone()),
        ])
        .await;

        let opts = AppUpdateCheckOptions {
            source: AppUpdateSourcePreference::Auto,
            api_url: format!("{}/gh/releases", origin.as_str().trim_end_matches('/')),
            cnb_api_url: Some(format!(
                "{}/cnb/releases",
                origin.as_str().trim_end_matches('/')
            )),
            github_web_prefix: "https://github.com/Yann-Up/g-proxy/releases/".to_owned(),
            cnb_web_prefix: Some("https://cnb.cool/Yann-Up/g-proxy/-/releases/".to_owned()),
            policy: SubscriptionUpdatePolicy::Direct,
            local_proxy_port: None,
            loopback_origin: Some(origin.clone()),
        };

        let result = check_app_update("0.1.0", &opts).await.unwrap();
        assert!(result.has_update);
        assert_eq!(result.source, ResolvedUpdateSource::GitHub);
        assert_eq!(result.fallback_from, Some(ResolvedUpdateSource::Cnb));
        assert!(result.fallback_reason.is_some());

        // Download verified installer + verify cache reuse.
        let staging = tempfile::tempdir().unwrap();
        let dl_opts = AppUpdateDownloadOptions {
            policy: SubscriptionUpdatePolicy::Direct,
            local_proxy_port: None,
            loopback_origin: Some(origin.clone()),
        };
        let mut progress_events = Vec::new();
        let downloaded = download_verified_app_update(
            &result,
            AppUpdateArtifactKind::Installer,
            staging.path(),
            &dl_opts,
            None,
            |p| progress_events.push(p),
        )
        .await
        .unwrap();
        assert!(!downloaded.reused_cache);
        assert_eq!(downloaded.sha256, installer_sha);
        assert_eq!(downloaded.size_bytes, installer_bytes.len() as u64);
        assert!(!progress_events.is_empty());
        assert!(verify_downloaded_update_file(&downloaded.file_path, &installer_sha).is_ok());

        // Second call reuses verified cached file without re-downloading installer.
        let reused = download_verified_app_update(
            &result,
            AppUpdateArtifactKind::Installer,
            staging.path(),
            &dl_opts,
            None,
            |_| {},
        )
        .await
        .unwrap();
        assert!(reused.reused_cache);
        assert_eq!(reused.file_path, downloaded.file_path);

        server.abort();
    }

    #[tokio::test]
    async fn download_rejects_tampered_payload_and_cleans_temp_files() {
        let good_bytes = b"good-installer".to_vec();
        let tampered_bytes = b"evil-installer".to_vec();
        let good_sha = sha256_of(&good_bytes);
        let sums = format!("{good_sha}  gpui-proxy-0.2.2-win-x64.exe\r\n").into_bytes();

        let (origin, server) = spawn_mock_http_server(vec![
            (
                "/cnb/releases".to_owned(),
                200,
                br#"[{"tag_name":"v0.2.2","draft":false,"prerelease":false,"html_url":"","body":"from cnb","assets":[{"name":"gpui-proxy-0.2.2-win-x64.exe","size":14,"path":"/dl/gpui-proxy-0.2.2-win-x64.exe"},{"name":"SHA256SUMS.txt","size":96,"path":"/dl/SHA256SUMS.txt"}]}]"#.to_vec(),
            ),
            ("/dl/SHA256SUMS.txt".to_owned(), 200, sums),
            ("/dl/gpui-proxy-0.2.2-win-x64.exe".to_owned(), 200, tampered_bytes),
        ])
        .await;

        let opts = AppUpdateCheckOptions {
            source: AppUpdateSourcePreference::Auto,
            api_url: format!("{}/gh/releases", origin.as_str().trim_end_matches('/')),
            cnb_api_url: Some(format!(
                "{}/cnb/releases",
                origin.as_str().trim_end_matches('/')
            )),
            github_web_prefix: "https://github.com/Yann-Up/g-proxy/releases/".to_owned(),
            cnb_web_prefix: Some("https://cnb.cool/Yann-Up/g-proxy/-/releases/".to_owned()),
            policy: SubscriptionUpdatePolicy::Direct,
            local_proxy_port: None,
            loopback_origin: Some(origin.clone()),
        };

        let checked = check_app_update("0.1.0", &opts).await.unwrap();
        assert_eq!(checked.source, ResolvedUpdateSource::Cnb);
        assert!(checked.fallback_from.is_none());

        let staging = tempfile::tempdir().unwrap();
        let dl_opts = AppUpdateDownloadOptions {
            policy: SubscriptionUpdatePolicy::Direct,
            local_proxy_port: None,
            loopback_origin: Some(origin),
        };
        let err = download_verified_app_update(
            &checked,
            AppUpdateArtifactKind::Installer,
            staging.path(),
            &dl_opts,
            None,
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.contains("SHA-256"), "unexpected error: {err}");

        let leftovers: Vec<_> = std::fs::read_dir(staging.path())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(leftovers.is_empty(), "leftover files: {leftovers:?}");
        server.abort();
    }

    #[tokio::test]
    async fn cnb_unconfigured_falls_back_in_auto_and_errors_in_explicit_cnb() {
        let (origin, server) = spawn_mock_http_server(vec![(
            "/gh/releases".to_owned(),
            200,
            br#"[{"tag_name":"v0.2.3","draft":false,"prerelease":false,"html_url":"","body":"ok"}]"#
                .to_vec(),
        )])
        .await;

        let auto_opts = AppUpdateCheckOptions {
            source: AppUpdateSourcePreference::Auto,
            api_url: format!("{}/gh/releases", origin.as_str().trim_end_matches('/')),
            cnb_api_url: None,
            github_web_prefix: "https://github.com/Yann-Up/g-proxy/releases/".to_owned(),
            cnb_web_prefix: None,
            policy: SubscriptionUpdatePolicy::Direct,
            local_proxy_port: None,
            loopback_origin: Some(origin.clone()),
        };
        let res = check_app_update("0.1.0", &auto_opts).await.unwrap();
        assert_eq!(res.source, ResolvedUpdateSource::GitHub);
        assert_eq!(res.fallback_from, Some(ResolvedUpdateSource::Cnb));

        let cnb_only = AppUpdateCheckOptions {
            source: AppUpdateSourcePreference::Cnb,
            ..auto_opts
        };
        let err = check_app_update("0.1.0", &cnb_only).await.unwrap_err();
        assert!(err.contains("尚未配置"));
        server.abort();
    }
}
