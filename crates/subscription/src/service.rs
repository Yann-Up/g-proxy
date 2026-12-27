use std::fmt;
use std::path::{Path, PathBuf};

use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::download::{DownloadedSubscription, SubscriptionDownloader};
use crate::error::{DownloadError, StoreError, SubscriptionError};
use crate::link_parse::SkippedEntry;
use crate::local_import::{DEFAULT_MAX_LOCAL_PROXIES, read_local_yaml_subscription};
use crate::metadata::SubscriptionMetadata;
use crate::normalize::{ParseLimits, SourceFormat, parse_subscription};
use crate::profile::{
    ProfileEditPatch, ProfileEntry, ProfileKind, ProfileRefreshToken, ProfileStore,
    SubscriptionUpdatePolicy,
};

#[derive(Clone)]
pub struct RemoteFetchRequest<'a> {
    pub profile_id: Option<&'a str>,
    pub name_hint: &'a str,
    pub url: &'a str,
}

impl fmt::Debug for RemoteFetchRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteFetchRequest")
            .field("profile_id", &self.profile_id)
            .field("name_hint", &self.name_hint)
            .field("url", &"<redacted>")
            .finish()
    }
}

pub struct ProfileRefreshSpec {
    pub name_hint: String,
    pub url: String,
    pub user_agent: Option<String>,
    pub update_policy: SubscriptionUpdatePolicy,
    pub token: ProfileRefreshToken,
}

impl fmt::Debug for ProfileRefreshSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileRefreshSpec")
            .field("name_hint", &self.name_hint)
            .field("url", &"<redacted>")
            .field("has_custom_user_agent", &self.user_agent.is_some())
            .field("update_policy", &self.update_policy)
            .field("token", &self.token)
            .finish()
    }
}

pub struct ProfileFetchOutcome {
    pub profile_id: String,
    pub source_revision: String,
    pub revision_path: PathBuf,
    pub active_revision: Option<String>,
    pub content_sha256: String,
    pub format: SourceFormat,
    pub imported_count: usize,
    pub skipped: Vec<SkippedEntry>,
    pub metadata: SubscriptionMetadata,
}

impl fmt::Debug for ProfileFetchOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileFetchOutcome")
            .field("profile_id", &self.profile_id)
            .field("source_revision", &self.source_revision)
            .field("active_revision", &self.active_revision)
            .field("format", &self.format)
            .field("imported_count", &self.imported_count)
            .field("skipped_count", &self.skipped.len())
            .finish()
    }
}

impl ProfileFetchOutcome {
    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }
}

pub struct ProfileService {
    store: ProfileStore,
    downloader: SubscriptionDownloader,
    proxy_downloader: Option<SubscriptionDownloader>,
    parse_limits: ParseLimits,
    max_local_proxies: usize,
}

impl ProfileService {
    pub fn new(store: ProfileStore, downloader: SubscriptionDownloader) -> Self {
        Self {
            store,
            downloader,
            proxy_downloader: None,
            parse_limits: ParseLimits::default(),
            max_local_proxies: DEFAULT_MAX_LOCAL_PROXIES,
        }
    }

    pub fn with_proxy_fallback_downloader(mut self, fallback: SubscriptionDownloader) -> Self {
        self.proxy_downloader = Some(fallback);
        self
    }

    pub fn with_parse_limits(mut self, limits: ParseLimits) -> Self {
        self.parse_limits = limits;
        self
    }

    pub fn with_max_local_proxies(mut self, max_local_proxies: usize) -> Self {
        self.max_local_proxies = max_local_proxies;
        self
    }

    pub fn store(&self) -> &ProfileStore {
        &self.store
    }

    pub fn remote_request_parts(
        &self,
        profile_id: &str,
    ) -> Result<(String, String), SubscriptionError> {
        let spec = self.remote_request_spec(profile_id)?;
        Ok((spec.name_hint, spec.url))
    }

    pub fn remote_request_spec(
        &self,
        profile_id: &str,
    ) -> Result<ProfileRefreshSpec, SubscriptionError> {
        core_manager::paths::validate_id(profile_id, "profile")?;
        let entry =
            self.store
                .find_profile(profile_id)?
                .ok_or_else(|| StoreError::ProfileNotFound {
                    profile_id: profile_id.to_string(),
                })?;
        let metadata_revision = entry.metadata_revision;
        let url = entry.url.filter(|u| !u.trim().is_empty()).ok_or_else(|| {
            StoreError::RemoteUrlMissing {
                profile_id: profile_id.to_string(),
            }
        })?;
        let token = ProfileRefreshToken {
            metadata_revision,
            url: url.clone(),
        };
        Ok(ProfileRefreshSpec {
            name_hint: entry.name,
            url,
            user_agent: entry.user_agent,
            update_policy: entry.update_policy,
            token,
        })
    }

    pub async fn download_remote(
        &self,
        request: &RemoteFetchRequest<'_>,
        cancel: Option<&CancellationToken>,
    ) -> Result<DownloadedSubscription, SubscriptionError> {
        self.download_remote_with_policy(request, None, SubscriptionUpdatePolicy::Auto, cancel)
            .await
    }

    pub async fn download_remote_with_policy(
        &self,
        request: &RemoteFetchRequest<'_>,
        user_agent: Option<&str>,
        policy: SubscriptionUpdatePolicy,
        cancel: Option<&CancellationToken>,
    ) -> Result<DownloadedSubscription, SubscriptionError> {
        tracing::debug!(
            has_existing_profile = request.profile_id.is_some(),
            update_policy = policy.as_str(),
            "starting subscription download"
        );
        let ua = user_agent.map(str::trim).filter(|s| !s.is_empty());
        let result = async {
            let direct = self.downloader.with_user_agent(ua)?;
            let proxy = self
                .proxy_downloader
                .as_ref()
                .map(|d| d.with_user_agent(ua))
                .transpose()?;
            match policy {
                SubscriptionUpdatePolicy::Auto => {
                    direct
                        .download_with_fallback(request.url, proxy.as_ref(), cancel)
                        .await
                }
                SubscriptionUpdatePolicy::Direct => {
                    direct.download_with_cancel(request.url, cancel).await
                }
                SubscriptionUpdatePolicy::Proxy => {
                    let proxy = proxy.ok_or(DownloadError::ProxyUnavailable)?;
                    proxy.download_with_cancel(request.url, cancel).await
                }
            }
        }
        .await;
        result.map_err(|err| {
            tracing::debug!(
                error_kind = download_error_kind(&err),
                "subscription download failed"
            );
            SubscriptionError::Download(err)
        })
    }

    /// Downloads `request.url` and persists it. When `request.profile_id` is `Some`, a
    /// pre-download `ProfileRefreshToken` is captured from the store and checked at commit;
    /// concurrent edits, deletes, or newer commits cause `SubscriptionError::StaleRefresh`
    /// (or `StoreError::ProfileNotFound`) before any write.
    pub async fn refresh_remote(
        &self,
        request: &RemoteFetchRequest<'_>,
        cancel: Option<&CancellationToken>,
    ) -> Result<ProfileFetchOutcome, SubscriptionError> {
        let expected_token = match request.profile_id {
            Some(id) => {
                core_manager::paths::validate_id(id, "profile")?;
                let entry =
                    self.store
                        .find_profile(id)?
                        .ok_or_else(|| StoreError::ProfileNotFound {
                            profile_id: id.to_string(),
                        })?;
                if entry.kind != ProfileKind::Remote {
                    return Err(StoreError::ProfileNotFound {
                        profile_id: id.to_string(),
                    }
                    .into());
                }
                Some(ProfileRefreshToken {
                    metadata_revision: entry.metadata_revision,
                    url: entry.url.unwrap_or_default(),
                })
            }
            None => None,
        };
        let downloaded = self.download_remote(request, cancel).await?;
        self.persist_downloaded_with_token(request, downloaded, expected_token.as_ref())
    }

    pub async fn refresh_profile(
        &self,
        profile_id: &str,
        cancel: Option<&CancellationToken>,
    ) -> Result<ProfileFetchOutcome, SubscriptionError> {
        let spec = self.remote_request_spec(profile_id)?;
        tracing::debug!(profile_id = %profile_id, "refreshing stored remote profile");
        let request = RemoteFetchRequest {
            profile_id: Some(profile_id),
            name_hint: &spec.name_hint,
            url: &spec.url,
        };
        let downloaded = self
            .download_remote_with_policy(
                &request,
                spec.user_agent.as_deref(),
                spec.update_policy,
                cancel,
            )
            .await?;
        self.persist_downloaded_with_token(&request, downloaded, Some(&spec.token))
    }

    pub fn edit_profile(
        &self,
        profile_id: &str,
        patch: &ProfileEditPatch,
    ) -> Result<ProfileEntry, SubscriptionError> {
        self.store.edit_profile(profile_id, patch)
    }

    pub fn import_local_yaml_file(
        &self,
        path: &Path,
        name: Option<&str>,
    ) -> Result<ProfileFetchOutcome, SubscriptionError> {
        let normalized =
            read_local_yaml_subscription(path, &self.parse_limits, self.max_local_proxies)?;
        let resolved_name = match name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => crate::profile::validate_profile_name(explicit)?,
            None => path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| crate::profile::validate_profile_name(s).ok())
                .unwrap_or_else(|| "本地 YAML".to_string()),
        };
        let profile_id = Uuid::new_v4().to_string();
        let stored = self.store.save_source_revision(
            &profile_id,
            &resolved_name,
            ProfileKind::Local,
            None,
            &normalized,
            &SubscriptionMetadata::default(),
        )?;
        let active_revision = self
            .store
            .find_profile(&profile_id)?
            .and_then(|p| p.active_revision);
        Ok(ProfileFetchOutcome {
            profile_id: stored.profile_id,
            source_revision: stored.source_revision,
            revision_path: stored.path,
            active_revision,
            content_sha256: stored.content_sha256,
            format: stored.format,
            imported_count: stored.imported_count,
            skipped: stored.skipped,
            metadata: SubscriptionMetadata::default(),
        })
    }

    pub fn import_local_links(
        &self,
        name: &str,
        text: &str,
    ) -> Result<ProfileFetchOutcome, SubscriptionError> {
        let normalized = parse_subscription(text.as_bytes(), &self.parse_limits)?;
        let profile_id = Uuid::new_v4().to_string();
        let stored = self.store.save_source_revision(
            &profile_id,
            name,
            ProfileKind::Local,
            None,
            &normalized,
            &SubscriptionMetadata::default(),
        )?;
        let active_revision = self
            .store
            .find_profile(&profile_id)?
            .and_then(|p| p.active_revision);
        Ok(ProfileFetchOutcome {
            profile_id: stored.profile_id,
            source_revision: stored.source_revision,
            revision_path: stored.path,
            active_revision,
            content_sha256: stored.content_sha256,
            format: stored.format,
            imported_count: stored.imported_count,
            skipped: stored.skipped,
            metadata: SubscriptionMetadata::default(),
        })
    }

    pub fn commit_active_revision(
        &self,
        profile_id: &str,
        source_revision: &str,
        make_active_profile: bool,
    ) -> Result<(), StoreError> {
        self.store
            .commit_active_revision(profile_id, source_revision, make_active_profile)
    }

    /// Tokenless persistence is only valid for new-profile creation (`request.profile_id` is
    /// `None`). Supplying an existing `profile_id` without a pre-fetch token fails with
    /// `SubscriptionError::MissingRefreshToken` before parsing or any filesystem write.
    pub fn persist_downloaded(
        &self,
        request: &RemoteFetchRequest<'_>,
        downloaded: DownloadedSubscription,
    ) -> Result<ProfileFetchOutcome, SubscriptionError> {
        self.persist_downloaded_with_token(request, downloaded, None)
    }

    pub fn persist_downloaded_with_token(
        &self,
        request: &RemoteFetchRequest<'_>,
        downloaded: DownloadedSubscription,
        expected_token: Option<&ProfileRefreshToken>,
    ) -> Result<ProfileFetchOutcome, SubscriptionError> {
        if let Some(id) = request.profile_id {
            core_manager::paths::validate_id(id, "profile")?;
        }
        if request.profile_id.is_some() && expected_token.is_none() {
            return Err(SubscriptionError::MissingRefreshToken);
        }
        let normalized = parse_subscription(downloaded.body(), &self.parse_limits)?;
        let metadata = downloaded.metadata;
        let profile_id = request
            .profile_id
            .map(str::to_string)
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let kind = ProfileKind::Remote;

        let stored = match (request.profile_id, expected_token) {
            (Some(_), Some(expected)) => self.store.save_refreshed_source_revision(
                &profile_id,
                request.name_hint,
                request.url,
                &normalized,
                &metadata,
                expected,
            )?,
            (Some(_), None) => return Err(SubscriptionError::MissingRefreshToken),
            (None, _) => self.store.save_source_revision(
                &profile_id,
                request.name_hint,
                kind,
                Some(request.url),
                &normalized,
                &metadata,
            )?,
        };
        let active_revision = self
            .store
            .find_profile(&profile_id)?
            .and_then(|p| p.active_revision);

        Ok(ProfileFetchOutcome {
            profile_id: stored.profile_id,
            source_revision: stored.source_revision,
            revision_path: stored.path,
            active_revision,
            content_sha256: stored.content_sha256,
            format: stored.format,
            imported_count: stored.imported_count,
            skipped: stored.skipped,
            metadata,
        })
    }
}

fn download_error_kind(err: &DownloadError) -> &'static str {
    match err {
        DownloadError::InvalidUrl => "invalid_url",
        DownloadError::BlockedAddress => "blocked_address",
        DownloadError::UnsupportedScheme { .. } => "unsupported_scheme",
        DownloadError::HttpStatus { .. } => "http_status",
        DownloadError::Timeout { .. } => "timeout",
        DownloadError::ProxyUnavailable => "proxy_unavailable",
        DownloadError::TooManyRedirects { .. } => "too_many_redirects",
        DownloadError::Redirect { .. } => "redirect",
        DownloadError::BodyTooLarge { .. } => "body_too_large",
        DownloadError::UnsupportedEncoding { .. } => "unsupported_encoding",
        DownloadError::Cancelled => "cancelled",
        DownloadError::Transport { .. } => "transport",
    }
}

pub async fn apply_profile_revision(
    supervisor: &core_manager::supervisor::CoreSupervisor,
    profile_service: &ProfileService,
    profile_id: &str,
    source_revision: &str,
) -> Result<core_manager::supervisor::CoreStatus, core_manager::SupervisorError> {
    let source_yaml = profile_service
        .store()
        .read_source_revision(profile_id, source_revision)?;
    supervisor
        .apply_profile_source(profile_id, source_revision, source_yaml)
        .await
}

pub fn profile_reconcile_hook(root: PathBuf) -> core_manager::supervisor::ProfileReconcileHook {
    std::sync::Arc::new(move |profile_id, source_revision| {
        ProfileStore::new(root.clone()).reconcile_active_profile(profile_id, source_revision)
    })
}

pub fn reconcile_committed_metadata(
    paths: &core_manager::AppPaths,
) -> Result<bool, core_manager::error::RuntimeError> {
    core_manager::transaction::reconcile_committed_metadata(paths, |profile_id, source_revision| {
        ProfileStore::new(paths.root().to_path_buf())
            .reconcile_active_profile(profile_id, source_revision)
    })
}

pub fn reconcile_committed_metadata_for_host(
    paths: &core_manager::AppPaths,
    host: core_manager::transaction::CommittedMetadataHost,
) -> Result<bool, core_manager::error::RuntimeError> {
    core_manager::transaction::reconcile_committed_metadata_for_host(
        paths,
        host,
        |profile_id, source_revision| {
            ProfileStore::new(paths.root().to_path_buf())
                .reconcile_active_profile(profile_id, source_revision)
        },
    )
}
