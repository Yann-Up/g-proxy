use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::Instant;

use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::*;
use crate::error::DownloadError;

const STREAM_WRITE_BUF_BYTES: usize = 64 * 1024;
const PROGRESS_STEP_BYTES: u64 = 128 * 1024;
const PROGRESS_STEP_INTERVAL: Duration = Duration::from_millis(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleaseHostRule {
    Exact(&'static str),
    /// Matches any subdomain strictly below the dot-prefixed suffix (e.g. `".cnb.cool"` matches
    /// `"assets.cnb.cool"` but not `"evilcnb.cool"`).
    Suffix(&'static str),
}

impl ReleaseHostRule {
    pub(crate) fn matches(self, normalized_host: &str) -> bool {
        match self {
            Self::Exact(expected) => normalized_host == expected,
            Self::Suffix(suffix) => {
                normalized_host.len() > suffix.len() && normalized_host.ends_with(suffix)
            }
        }
    }
}

pub(crate) struct ReleaseFetchPolicy {
    pub max_body_bytes: u64,
    pub allowed_hosts: Vec<ReleaseHostRule>,
    pub accept_header: Option<&'static str>,
    pub allow_initial_query: bool,
    pub allow_redirect_query: bool,
    pub loopback_origin: Option<Url>,
}

fn reject_mutable_release_path(url: &Url) -> Result<(), DownloadError> {
    let has_latest = url
        .path()
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case("latest"));
    if has_latest {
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

pub(crate) fn is_host_allowed(normalized_host: &str, rules: &[ReleaseHostRule]) -> bool {
    rules.iter().any(|rule| rule.matches(normalized_host))
}

#[cfg(windows)]
pub(crate) fn is_reparse_point_metadata(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub(crate) fn is_reparse_point_metadata(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

pub(crate) fn validate_local_regular_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err("更新缓存路径必须为绝对路径".to_owned());
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => return Err("更新缓存路径不允许包含父目录跳转".to_owned()),
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) => {}
                _ => {
                    return Err(
                        "更新缓存路径必须为本机磁盘盘符路径，不支持 UNC 或设备路径".to_owned()
                    );
                }
            },
            _ => {}
        }
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && is_reparse_point_metadata(&meta)
        {
            return Err("更新缓存路径包含符号链接或重解析点，已拒绝写入".to_owned());
        }
    }
    Ok(())
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn compute_regular_file_sha256(
    path: &Path,
    max_bytes: u64,
) -> Result<(String, u64), String> {
    validate_local_regular_path(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| format!("读取本地文件元信息失败：{e}"))?;
    if is_reparse_point_metadata(&meta) || !meta.is_file() {
        return Err("目标更新文件不是普通本地文件".to_owned());
    }
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err("目标更新文件体积超出允许范围".to_owned());
    }
    let mut file = File::open(path).map_err(|e| format!("打开本地更新文件失败：{e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取本地更新文件失败：{e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err("目标更新文件体积超出允许范围".to_owned());
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex_lower(&hasher.finalize()), total))
}

fn replace_file_atomic(tmp_path: &Path, dest_path: &Path) -> io::Result<()> {
    if dest_path.exists() {
        let meta = fs::symlink_metadata(dest_path)?;
        if is_reparse_point_metadata(&meta) || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is a directory or reparse point",
            ));
        }
    }
    match fs::rename(tmp_path, dest_path) {
        Ok(()) => Ok(()),
        Err(err) if dest_path.exists() => {
            fs::remove_file(dest_path)?;
            fs::rename(tmp_path, dest_path).map_err(|_| err)
        }
        Err(err) => Err(err),
    }
}

struct TempFileCleanup {
    path: PathBuf,
    armed: bool,
}

impl TempFileCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl SubscriptionDownloader {
    async fn open_release_response(
        &self,
        initial_url: Url,
        policy: &ReleaseFetchPolicy,
    ) -> Result<reqwest::Response, DownloadError> {
        let pinned: PinnedAddrs = Arc::default();
        let client = self.build_pinned_client(pinned.clone())?;
        let max_redirects = self.options.max_redirects.min(3);
        let mut redirects_followed = 0usize;
        let mut is_initial = true;
        let mut from_https = false;
        let mut current_url = initial_url;

        loop {
            validate_url_syntax(&current_url, is_initial)?;
            reject_mutable_release_path(&current_url)?;
            let query_allowed = if is_initial {
                policy.allow_initial_query
            } else {
                policy.allow_redirect_query
            };
            if !query_allowed && current_url.query().is_some() {
                return Err(DownloadError::InvalidUrl);
            }

            if let Some(origin) = &policy.loopback_origin {
                if !loopback_origin_matches(&current_url, origin) {
                    return Err(DownloadError::BlockedAddress);
                }
            } else {
                if current_url.scheme() != "https" {
                    return Err(if is_initial {
                        DownloadError::UnsupportedScheme {
                            scheme: current_url.scheme().to_owned(),
                        }
                    } else {
                        DownloadError::Redirect {
                            reason: "release download only allows https targets".to_owned(),
                        }
                    });
                }
                let Some(Host::Domain(domain)) = current_url.host() else {
                    return Err(DownloadError::BlockedAddress);
                };
                let domain_lower = normalize_domain(domain);
                if !is_host_allowed(&domain_lower, &policy.allowed_hosts) {
                    return Err(DownloadError::BlockedAddress);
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
            if is_initial && let Some(accept) = policy.accept_header {
                req = req.header(reqwest::header::ACCEPT, accept);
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
                        reason: "redirect response is missing a Location header".to_owned(),
                    })?
                    .to_str()
                    .map_err(|_| DownloadError::Redirect {
                        reason: "redirect Location header is not valid ASCII".to_owned(),
                    })?;
                let next = current_url
                    .join(location)
                    .map_err(|_| DownloadError::Redirect {
                        reason: "redirect Location could not be resolved".to_owned(),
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
                    encoding: "compressed release response".to_owned(),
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
            return Ok(response);
        }
    }

    pub(crate) async fn fetch_release_bytes(
        &self,
        initial_url: &str,
        policy: &ReleaseFetchPolicy,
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
            timed = tokio::time::timeout(self.options.total_timeout, async {
                let mut response = self.open_release_response(parsed, policy).await?;
                let max_body = policy.max_body_bytes;
                let mut body = Vec::new();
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
                Ok(body)
            }) => match timed {
                Ok(result) => result,
                Err(_) => Err(DownloadError::Timeout { kind: TimeoutKind::Total }),
            }
        }
    }

    pub(crate) async fn download_release_file_verified<F>(
        &self,
        initial_url: &str,
        dest_path: &Path,
        expected_sha256_lower: &str,
        policy: &ReleaseFetchPolicy,
        cancel: Option<&CancellationToken>,
        mut on_progress: F,
    ) -> Result<u64, DownloadError>
    where
        F: FnMut(u64, Option<u64>),
    {
        let parsed = Url::parse(initial_url).map_err(|_| DownloadError::InvalidUrl)?;
        validate_local_regular_path(dest_path)
            .map_err(|detail| DownloadError::Transport { detail })?;
        let parent = dest_path.parent().ok_or_else(|| DownloadError::Transport {
            detail: "更新文件路径缺少父目录".to_owned(),
        })?;
        fs::create_dir_all(parent).map_err(|e| DownloadError::Transport {
            detail: format!("创建更新暂存目录失败：{e}"),
        })?;
        validate_local_regular_path(dest_path)
            .map_err(|detail| DownloadError::Transport { detail })?;

        let file_name = dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(DownloadError::InvalidUrl)?;
        let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));
        let mut cleanup = TempFileCleanup::new(tmp_path.clone());

        let cancel_wait = async {
            match cancel {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        let result: Result<u64, DownloadError> = tokio::select! {
            biased;
            _ = cancel_wait => Err(DownloadError::Cancelled),
            timed = tokio::time::timeout(self.options.total_timeout, async {
                let mut response = self.open_release_response(parsed, policy).await?;
                let total_bytes = response
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok());

                let file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
                    .map_err(|e| DownloadError::Transport {
                        detail: format!("创建临时更新文件失败：{e}"),
                    })?;
                let mut writer = BufWriter::with_capacity(STREAM_WRITE_BUF_BYTES, file);
                let mut hasher = Sha256::new();
                let mut downloaded = 0u64;
                let mut last_reported_bytes = 0u64;
                let mut last_reported_at = Instant::now();
                on_progress(0, total_bytes);

                while let Some(chunk) = response
                    .chunk()
                    .await
                    .map_err(|err| DownloadError::from_reqwest(err, TimeoutKind::Total))?
                {
                    if cancel.is_some_and(CancellationToken::is_cancelled) {
                        return Err(DownloadError::Cancelled);
                    }
                    let next_len = downloaded.saturating_add(chunk.len() as u64);
                    if next_len > policy.max_body_bytes {
                        return Err(DownloadError::BodyTooLarge {
                            limit: policy.max_body_bytes,
                            actual: next_len,
                        });
                    }
                    writer.write_all(&chunk).map_err(|e| DownloadError::Transport {
                        detail: format!("写入临时更新文件失败：{e}"),
                    })?;
                    hasher.update(&chunk);
                    downloaded = next_len;

                    if downloaded.saturating_sub(last_reported_bytes) >= PROGRESS_STEP_BYTES
                        || last_reported_at.elapsed() >= PROGRESS_STEP_INTERVAL
                    {
                        last_reported_bytes = downloaded;
                        last_reported_at = Instant::now();
                        on_progress(downloaded, total_bytes);
                    }
                }

                if downloaded == 0 {
                    return Err(DownloadError::Transport {
                        detail: "下载到的更新文件为空".to_owned(),
                    });
                }

                writer.flush().map_err(|e| DownloadError::Transport {
                    detail: format!("刷新临时更新文件失败：{e}"),
                })?;
                let file = writer.into_inner().map_err(|e| DownloadError::Transport {
                    detail: format!("提交临时更新文件缓冲失败：{e}"),
                })?;
                file.sync_all().map_err(|e| DownloadError::Transport {
                    detail: format!("同步临时更新文件到磁盘失败：{e}"),
                })?;
                drop(file);

                on_progress(downloaded, total_bytes.or(Some(downloaded)));

                let actual_sha = hex_lower(&hasher.finalize());
                if actual_sha != expected_sha256_lower {
                    return Err(DownloadError::Transport {
                        detail: format!(
                            "SHA-256 校验不匹配（预期 {}…，实际 {}…）",
                            &expected_sha256_lower[..expected_sha256_lower.len().min(12)],
                            &actual_sha[..actual_sha.len().min(12)]
                        ),
                    });
                }

                replace_file_atomic(&tmp_path, dest_path).map_err(|e| DownloadError::Transport {
                    detail: format!("原子落盘更新文件失败：{e}"),
                })?;
                Ok(downloaded)
            }) => match timed {
                Ok(res) => res,
                Err(_) => Err(DownloadError::Timeout { kind: TimeoutKind::Total }),
            }
        };

        if result.is_ok() {
            cleanup.disarm();
        }
        result
    }
}
