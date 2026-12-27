//! Safe manual GeoIP/GeoSite download bound to immutable upstream evidence.
//!
//! Evidence chain:
//! 1. Fixed GitHub API endpoint for the `release` branch commit -> 40-hex commit SHA.
//! 2. Fixed GitHub API endpoint listing releases -> non-draft, non-prerelease release assets with
//!    upstream `sha256:` digests and immutable numeric asset IDs (never asset tag URLs or online
//!    `.sha256sum` files, and never the `/releases/latest` redirect endpoint).
//! 3. Raw files fetched only at the immutable commit SHA on `raw.githubusercontent.com`, verified
//!    against asset SHA-256 + size and Geo format rules before any bundle is returned.

use core_manager::geo::{
    GEO_FILE_MAX_BYTES, GEO_FILE_MIN_BYTES, GEO_FILE_NAMES, GeoError, GeoFileDigest, GeoProvenance,
    is_valid_geo_commit_sha, is_valid_geo_sha256, sha256_hex, validate_geo_bytes,
    validate_geo_leaf_name,
};
use serde::Deserialize;
use url::{Host, Url};

use crate::download::geo_fetch::GeoFetchPolicy;
use crate::download::{DownloadOptions, SubscriptionDownloader};
use crate::error::DownloadError;
use crate::profile::SubscriptionUpdatePolicy;
use tokio_util::sync::CancellationToken;

const PROD_API_ROOT: &str = "https://api.github.com/repos/MetaCubeX/meta-rules-dat";
const PROD_RAW_ROOT: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat";
const PROD_API_HOSTS: [&str; 1] = ["api.github.com"];
const PROD_RAW_HOSTS: [&str; 1] = ["raw.githubusercontent.com"];
const MAX_API_BODY_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RELEASES_IN_RESPONSE: usize = 10;
const MAX_RELEASE_TAG_LEN: usize = 128;
pub const GEO_DOWNLOAD_USER_AGENT: &str = "gpui-proxy-geo-updater";
pub const GEO_SOURCE_LABEL_GITHUB: &str = "github-meta-rules-dat";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoFetchStage {
    ResolveCommit,
    ResolveAssets,
    Download { index: usize, name: String },
    Verify { index: usize, name: String },
}

#[derive(Debug)]
pub enum GeoUpdateError {
    Network(DownloadError),
    InvalidSourceUrl(&'static str),
    MutableSourceRejected,
    InvalidManifest(String),
    NoVerifiedRelease,
    InvalidProxyPort,
    ProxyUnavailable,
    SizeMismatch {
        name: String,
        expected: u64,
        actual: u64,
    },
    HashMismatch {
        name: String,
    },
    FormatInvalid {
        name: String,
        detail: String,
    },
    Cancelled,
}

impl std::fmt::Display for GeoUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(err) => write!(f, "Geo 网络请求失败：{err}"),
            Self::InvalidSourceUrl(msg) => write!(f, "Geo 来源地址不合法：{msg}"),
            Self::MutableSourceRejected => {
                f.write_str("拒绝可变 latest 下载地址或在线 .sha256sum 校验文件")
            }
            Self::InvalidManifest(msg) => write!(f, "上游 GitHub API 响应格式无效：{msg}"),
            Self::NoVerifiedRelease => {
                f.write_str("未找到同时具备完整上游 sha256 digest 的正式发布（已跳过草稿/预发布）")
            }
            Self::InvalidProxyPort => {
                f.write_str("本地代理端口无效：必须指定 1024..=65535 的混合端口且不可静默回退直连")
            }
            Self::ProxyUnavailable => f.write_str("本地代理模式不可用：未配置本地代理端口"),
            Self::SizeMismatch {
                name,
                expected,
                actual,
            } => write!(
                f,
                "Geo 文件 {name} 大小不符：预期 {expected}，实际 {actual}"
            ),
            Self::HashMismatch { name } => {
                write!(f, "Geo 文件 {name} SHA-256 与上游 digest 不一致")
            }
            Self::FormatInvalid { name, detail } => {
                write!(f, "Geo 文件 {name} 格式校验未通过：{detail}")
            }
            Self::Cancelled => f.write_str("Geo 更新已取消或已被新操作取代"),
        }
    }
}

impl std::error::Error for GeoUpdateError {}

impl From<GeoError> for GeoUpdateError {
    fn from(err: GeoError) -> Self {
        match err {
            GeoError::HashMismatch { name } => Self::HashMismatch { name },
            GeoError::InvalidFormat { name, reason } => Self::FormatInvalid {
                name,
                detail: reason.to_owned(),
            },
            GeoError::InvalidSize { name, .. } => Self::FormatInvalid {
                name,
                detail: "size out of bounds".to_owned(),
            },
            GeoError::InvalidName(name) => Self::FormatInvalid {
                name,
                detail: "invalid leaf name".to_owned(),
            },
            other => Self::InvalidManifest(other.to_string()),
        }
    }
}

impl From<DownloadError> for GeoUpdateError {
    fn from(err: DownloadError) -> Self {
        if matches!(err, DownloadError::Cancelled) {
            Self::Cancelled
        } else if matches!(
            err,
            DownloadError::InvalidUrl
                | DownloadError::Redirect { .. }
                | DownloadError::UnsupportedScheme { .. }
        ) {
            Self::MutableSourceRejected
        } else {
            Self::Network(err)
        }
    }
}

fn is_retryable_network_failure(err: &GeoUpdateError) -> bool {
    match err {
        GeoUpdateError::Network(DownloadError::Transport { .. }) => true,
        GeoUpdateError::Network(DownloadError::Timeout { .. }) => true,
        GeoUpdateError::Network(DownloadError::HttpStatus { status }) => {
            *status == 429 || *status >= 500
        }
        _ => false,
    }
}

pub fn default_geo_download_options() -> DownloadOptions {
    DownloadOptions {
        connect_timeout: std::time::Duration::from_secs(10),
        total_timeout: std::time::Duration::from_secs(90),
        max_redirects: 3,
        max_body_bytes: GEO_FILE_MAX_BYTES,
        user_agent: GEO_DOWNLOAD_USER_AGENT.to_owned(),
        allow_private_addresses: false,
    }
}

fn sanitize_download_options(mut options: DownloadOptions) -> DownloadOptions {
    options.allow_private_addresses = false;
    options.max_redirects = options.max_redirects.min(3);
    if options.connect_timeout.is_zero()
        || options.connect_timeout > std::time::Duration::from_secs(15)
    {
        options.connect_timeout = std::time::Duration::from_secs(10);
    }
    if options.total_timeout.is_zero()
        || options.total_timeout > std::time::Duration::from_secs(120)
    {
        options.total_timeout = std::time::Duration::from_secs(90);
    }
    if options.user_agent.trim().is_empty() || options.user_agent.len() > 128 {
        options.user_agent = GEO_DOWNLOAD_USER_AGENT.to_owned();
    }
    options
}

#[derive(Debug, Clone)]
pub struct GeoSourceEndpoints {
    api_root: String,
    raw_root: String,
    branch: String,
    loopback_origin: Option<Url>,
}

impl Default for GeoSourceEndpoints {
    fn default() -> Self {
        Self::fixed_production()
    }
}

impl GeoSourceEndpoints {
    pub fn fixed_production() -> Self {
        Self {
            api_root: PROD_API_ROOT.to_owned(),
            raw_root: PROD_RAW_ROOT.to_owned(),
            branch: "release".to_owned(),
            loopback_origin: None,
        }
    }

    /// Loopback-only override for isolated mock tests. Never accepts DNS names, non-loopback IPs,
    /// credentials or non-http schemes, so it cannot be used as an SSRF or remote override.
    pub fn for_loopback_test(base_url: &str) -> Result<Self, GeoUpdateError> {
        let url =
            Url::parse(base_url).map_err(|_| GeoUpdateError::InvalidSourceUrl("invalid URL"))?;
        if url.scheme() != "http"
            || !matches!(url.host(), Some(Host::Ipv4(ip)) if ip == std::net::Ipv4Addr::LOCALHOST)
            || url.port().is_none_or(|p| p == 0)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(GeoUpdateError::InvalidSourceUrl(
                "loopback test endpoint must be http://127.0.0.1:<port>",
            ));
        }
        let trimmed = url.as_str().trim_end_matches('/').to_owned();
        Ok(Self {
            api_root: trimmed.clone(),
            raw_root: trimmed,
            branch: "release".to_owned(),
            loopback_origin: Some(url),
        })
    }

    pub fn branch_api_url(&self) -> String {
        format!("{}/branches/{}", self.api_root, self.branch)
    }

    pub fn releases_api_url(&self) -> String {
        format!(
            "{}/releases?per_page={MAX_RELEASES_IN_RESPONSE}",
            self.api_root
        )
    }

    pub fn raw_file_url(
        &self,
        commit_sha: &str,
        file_name: &str,
    ) -> Result<String, GeoUpdateError> {
        validate_geo_leaf_name(file_name).map_err(|_| GeoUpdateError::InvalidSourceUrl("leaf"))?;
        let commit = commit_sha.to_ascii_lowercase();
        if !is_valid_geo_commit_sha(&commit) {
            return Err(GeoUpdateError::InvalidSourceUrl(
                "commit sha must be 40 hex",
            ));
        }
        let raw = format!("{}/{commit}/{file_name}", self.raw_root);
        if self.loopback_origin.is_none() {
            validate_immutable_prod_raw_url(&raw)?;
        } else {
            let parsed =
                Url::parse(&raw).map_err(|_| GeoUpdateError::InvalidSourceUrl("raw url"))?;
            if parsed.path().contains("latest") {
                return Err(GeoUpdateError::MutableSourceRejected);
            }
        }
        Ok(raw)
    }

    fn fetch_policy(
        &self,
        max_body_bytes: u64,
        hosts: &[&'static str],
        is_api: bool,
    ) -> GeoFetchPolicy {
        GeoFetchPolicy {
            max_body_bytes,
            allowed_https_hosts: hosts.to_vec(),
            is_api,
            loopback_origin: self.loopback_origin.clone(),
        }
    }
}

pub fn validate_immutable_prod_raw_url(raw_url: &str) -> Result<(), GeoUpdateError> {
    if raw_url.contains("latest") || raw_url.to_ascii_lowercase().contains(".sha256") {
        return Err(GeoUpdateError::MutableSourceRejected);
    }
    let url =
        Url::parse(raw_url).map_err(|_| GeoUpdateError::InvalidSourceUrl("unparseable URL"))?;
    if url.scheme() != "https"
        || !matches!(url.host_str(), Some("raw.githubusercontent.com"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(GeoUpdateError::InvalidSourceUrl(
            "only https://raw.githubusercontent.com immutable URLs are allowed",
        ));
    }
    let segments: Vec<&str> = url.path().split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() != 4
        || segments[0] != "MetaCubeX"
        || segments[1] != "meta-rules-dat"
        || !is_valid_geo_commit_sha(&segments[2].to_ascii_lowercase())
        || validate_geo_leaf_name(segments[3]).is_err()
    {
        return Err(GeoUpdateError::InvalidSourceUrl(
            "unexpected immutable path layout",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct BranchResponse {
    name: String,
    commit: BranchCommit,
}

#[derive(Deserialize)]
struct BranchCommit {
    sha: String,
}

#[derive(Deserialize)]
struct ReleaseItem {
    id: u64,
    tag_name: String,
    draft: bool,
    prerelease: bool,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
struct ReleaseAsset {
    id: u64,
    name: String,
    size: u64,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GeoRemoteManifest {
    pub commit_sha: String,
    pub release_id: u64,
    pub release_tag: String,
    pub files: Vec<GeoFileDigest>,
    pub asset_ids: Vec<u64>,
}

pub fn parse_branch_commit_json(
    bytes: &[u8],
    expected_branch: &str,
) -> Result<String, GeoUpdateError> {
    let parsed: BranchResponse = serde_json::from_slice(bytes)
        .map_err(|_| GeoUpdateError::InvalidManifest("branch JSON".to_owned()))?;
    if parsed.name != expected_branch || parsed.commit.sha.len() != 40 {
        return Err(GeoUpdateError::InvalidManifest(
            "unexpected branch name or sha length".to_owned(),
        ));
    }
    let commit = parsed.commit.sha.to_ascii_lowercase();
    if !is_valid_geo_commit_sha(&commit) {
        return Err(GeoUpdateError::InvalidManifest(
            "branch sha is not 40 hex".to_owned(),
        ));
    }
    Ok(commit)
}

pub fn parse_verified_release_manifest(
    bytes: &[u8],
    commit_sha: &str,
) -> Result<GeoRemoteManifest, GeoUpdateError> {
    let commit = commit_sha.to_ascii_lowercase();
    if !is_valid_geo_commit_sha(&commit) {
        return Err(GeoUpdateError::InvalidManifest(
            "commit sha must be 40 hex".to_owned(),
        ));
    }
    parse_verified_release_assets_for_commit(bytes, &commit)
}

fn parse_verified_release_assets_for_commit(
    bytes: &[u8],
    commit_sha: &str,
) -> Result<GeoRemoteManifest, GeoUpdateError> {
    let mut releases: Vec<ReleaseItem> = serde_json::from_slice(bytes)
        .map_err(|_| GeoUpdateError::InvalidManifest("releases JSON array".to_owned()))?;
    if releases.len() > MAX_RELEASES_IN_RESPONSE {
        return Err(GeoUpdateError::InvalidManifest(
            "too many releases in response".to_owned(),
        ));
    }
    releases.sort_by_key(|r| std::cmp::Reverse(r.id));
    for rel in releases {
        if rel.draft
            || rel.prerelease
            || rel.id == 0
            || rel.tag_name.is_empty()
            || rel.tag_name.len() > MAX_RELEASE_TAG_LEN
            || rel.tag_name.chars().any(char::is_control)
        {
            continue;
        }
        let mut digests = Vec::with_capacity(3);
        let mut ids = Vec::with_capacity(3);
        let mut complete = true;
        for expected_name in GEO_FILE_NAMES {
            let mut matches = rel.assets.iter().filter(|a| a.name == expected_name);
            let Some(asset) = matches.next() else {
                complete = false;
                break;
            };
            if matches.next().is_some() {
                complete = false;
                break;
            }
            let Some(digest_raw) = asset.digest.as_deref() else {
                complete = false;
                break;
            };
            let Some(hex_part) = digest_raw.strip_prefix("sha256:") else {
                complete = false;
                break;
            };
            let sha = hex_part.to_ascii_lowercase();
            if asset.id == 0
                || !(GEO_FILE_MIN_BYTES..=GEO_FILE_MAX_BYTES).contains(&asset.size)
                || !is_valid_geo_sha256(&sha)
                || asset.state.as_deref().is_some_and(|s| s != "uploaded")
            {
                complete = false;
                break;
            }
            digests.push(GeoFileDigest {
                name: expected_name.to_owned(),
                sha256: sha,
                size: asset.size,
            });
            ids.push(asset.id);
        }
        if complete {
            return Ok(GeoRemoteManifest {
                commit_sha: commit_sha.to_owned(),
                release_id: rel.id,
                release_tag: rel.tag_name,
                files: digests,
                asset_ids: ids,
            });
        }
    }
    Err(GeoUpdateError::NoVerifiedRelease)
}

pub struct DownloadedGeoBundle {
    pub provenance: GeoProvenance,
    pub files: [(String, Vec<u8>); 3],
    pub release_tag: String,
    pub via_proxy: bool,
}

impl std::fmt::Debug for DownloadedGeoBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadedGeoBundle")
            .field("commit_sha", &self.provenance.commit_sha)
            .field("release_tag", &self.release_tag)
            .field("via_proxy", &self.via_proxy)
            .field("file_bytes", &self.files.each_ref().map(|(_, b)| b.len()))
            .finish()
    }
}

struct GeoClientPair {
    direct: SubscriptionDownloader,
    proxy: Option<SubscriptionDownloader>,
}

fn build_clients(
    options: DownloadOptions,
    policy: SubscriptionUpdatePolicy,
    mixed_port: Option<u16>,
) -> Result<GeoClientPair, GeoUpdateError> {
    let options = sanitize_download_options(options);
    let direct = SubscriptionDownloader::new(options.clone()).map_err(GeoUpdateError::Network)?;
    let needs_proxy = !matches!(policy, SubscriptionUpdatePolicy::Direct);
    let proxy = if needs_proxy {
        match mixed_port {
            Some(port) if (1024..=65535).contains(&port) => Some(
                SubscriptionDownloader::via_local_proxy(options, port)
                    .map_err(|_| GeoUpdateError::InvalidProxyPort)?,
            ),
            _ => None,
        }
    } else {
        None
    };
    if matches!(policy, SubscriptionUpdatePolicy::Proxy) && proxy.is_none() {
        return Err(
            if mixed_port.is_some_and(|p| !(1024..=65535).contains(&p)) {
                GeoUpdateError::InvalidProxyPort
            } else {
                GeoUpdateError::ProxyUnavailable
            },
        );
    }
    Ok(GeoClientPair { direct, proxy })
}

async fn resolve_manifest_with_client(
    client: &SubscriptionDownloader,
    endpoints: &GeoSourceEndpoints,
    cancel: Option<&CancellationToken>,
) -> Result<GeoRemoteManifest, GeoUpdateError> {
    let branch_body = client
        .fetch_geo_bytes(
            &endpoints.branch_api_url(),
            &endpoints.fetch_policy(MAX_API_BODY_BYTES, &PROD_API_HOSTS, true),
            cancel,
        )
        .await
        .map_err(GeoUpdateError::from)?;
    let commit_sha = parse_branch_commit_json(&branch_body, &endpoints.branch)?;

    let releases_body = client
        .fetch_geo_bytes(
            &endpoints.releases_api_url(),
            &endpoints.fetch_policy(MAX_API_BODY_BYTES, &PROD_API_HOSTS, true),
            cancel,
        )
        .await
        .map_err(GeoUpdateError::from)?;
    parse_verified_release_manifest(&releases_body, &commit_sha)
}

async fn download_once_with_client(
    client: &SubscriptionDownloader,
    via_proxy: bool,
    endpoints: &GeoSourceEndpoints,
    progress: Option<&(dyn Fn(GeoFetchStage) + Send + Sync)>,
    cancel: Option<&CancellationToken>,
) -> Result<DownloadedGeoBundle, GeoUpdateError> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(GeoUpdateError::Cancelled);
    }
    if let Some(cb) = progress {
        cb(GeoFetchStage::ResolveCommit);
    }
    let manifest = resolve_manifest_with_client(client, endpoints, cancel).await?;
    if let Some(cb) = progress {
        cb(GeoFetchStage::ResolveAssets);
    }

    let mut downloaded: Vec<(String, Vec<u8>)> = Vec::with_capacity(3);
    for (i, spec) in manifest.files.iter().enumerate() {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(GeoUpdateError::Cancelled);
        }
        if let Some(cb) = progress {
            cb(GeoFetchStage::Download {
                index: i,
                name: spec.name.clone(),
            });
        }
        let raw_url = endpoints.raw_file_url(&manifest.commit_sha, &spec.name)?;
        let body = client
            .fetch_geo_bytes(
                &raw_url,
                &endpoints.fetch_policy(spec.size, &PROD_RAW_HOSTS, false),
                cancel,
            )
            .await
            .map_err(GeoUpdateError::from)?;
        if let Some(cb) = progress {
            cb(GeoFetchStage::Verify {
                index: i,
                name: spec.name.clone(),
            });
        }
        if body.len() as u64 != spec.size {
            return Err(GeoUpdateError::SizeMismatch {
                name: spec.name.clone(),
                expected: spec.size,
                actual: body.len() as u64,
            });
        }
        if !sha256_hex(&body).eq_ignore_ascii_case(&spec.sha256) {
            return Err(GeoUpdateError::HashMismatch {
                name: spec.name.clone(),
            });
        }
        validate_geo_bytes(&spec.name, &body).map_err(|e| match e {
            GeoError::InvalidFormat { reason, .. } => GeoUpdateError::FormatInvalid {
                name: spec.name.clone(),
                detail: reason.to_owned(),
            },
            other => GeoUpdateError::FormatInvalid {
                name: spec.name.clone(),
                detail: other.to_string(),
            },
        })?;
        downloaded.push((spec.name.clone(), body));
    }

    let files: [(String, Vec<u8>); 3] = downloaded.try_into().map_err(|_| {
        GeoUpdateError::InvalidManifest("downloaded file count mismatch".to_owned())
    })?;
    let applied_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let provenance = GeoProvenance {
        schema_version: core_manager::geo::GEO_PROVENANCE_VERSION,
        commit_sha: manifest.commit_sha,
        source_label: GEO_SOURCE_LABEL_GITHUB.to_owned(),
        release_id: Some(manifest.release_id),
        asset_ids: manifest.asset_ids,
        applied_at_unix,
        files: manifest.files,
    };
    provenance.validate().map_err(|_| {
        GeoUpdateError::InvalidManifest("constructed provenance failed self-validation".to_owned())
    })?;
    Ok(DownloadedGeoBundle {
        provenance,
        files,
        release_tag: manifest.release_tag,
        via_proxy,
    })
}

pub async fn download_verified_geo_bundle(
    endpoints: &GeoSourceEndpoints,
    options: DownloadOptions,
    policy: SubscriptionUpdatePolicy,
    mixed_port: Option<u16>,
    progress: Option<&(dyn Fn(GeoFetchStage) + Send + Sync)>,
    cancel: Option<&CancellationToken>,
) -> Result<DownloadedGeoBundle, GeoUpdateError> {
    if endpoints.loopback_origin.is_none() && endpoints.branch != "release" {
        return Err(GeoUpdateError::InvalidSourceUrl(
            "release branch must be 'release'",
        ));
    }
    let clients = build_clients(options, policy, mixed_port)?;
    match policy {
        SubscriptionUpdatePolicy::Direct => {
            download_once_with_client(&clients.direct, false, endpoints, progress, cancel).await
        }
        SubscriptionUpdatePolicy::Proxy => {
            let proxy = clients
                .proxy
                .as_ref()
                .ok_or(GeoUpdateError::ProxyUnavailable)?;
            download_once_with_client(proxy, true, endpoints, progress, cancel).await
        }
        SubscriptionUpdatePolicy::Auto => {
            match download_once_with_client(&clients.direct, false, endpoints, progress, cancel)
                .await
            {
                Ok(bundle) => Ok(bundle),
                Err(err)
                    if is_retryable_network_failure(&err)
                        && !cancel.is_some_and(CancellationToken::is_cancelled) =>
                {
                    let Some(proxy) = clients.proxy.as_ref() else {
                        return Err(err);
                    };
                    download_once_with_client(proxy, true, endpoints, progress, cancel).await
                }
                Err(err) => Err(err),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prod_fetch_policy_blocks_non_allowlisted_and_mutable_urls_before_network() {
        let dl = SubscriptionDownloader::new(default_geo_download_options()).unwrap();
        let ep = GeoSourceEndpoints::fixed_production();
        let policy = ep.fetch_policy(4096, &PROD_API_HOSTS, false);
        for bad in [
            "http://api.github.com/repos/MetaCubeX/meta-rules-dat/branches/release",
            "https://evil.example.com/MetaCubeX/meta-rules-dat/x",
            "https://127.0.0.1/MetaCubeX/meta-rules-dat/x",
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/latest/geoip.metadb",
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/4f81db400b04d08fc61fe1c525f1cc432fc00fb7/geoip.metadb.sha256sum",
        ] {
            assert!(
                dl.fetch_geo_bytes(bad, &policy, None).await.is_err(),
                "accepted {bad}"
            );
        }
        assert!(ep.raw_file_url("latest", "geoip.metadb").is_err());
        assert!(
            ep.raw_file_url(
                "4f81db400b04d08fc61fe1c525f1cc432fc00fb7",
                "country.mmdb.sha256sum"
            )
            .is_err()
        );
    }
}
