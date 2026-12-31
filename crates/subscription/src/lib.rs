//! Subscription download, share-link parsing, normalization, profile storage and refresh workflows.

pub mod app_update;
pub mod download;
pub mod error;
pub mod geo_update;
pub mod link_parse;
pub mod local_import;
pub mod metadata;
pub mod normalize;
pub mod preview;
pub mod profile;
pub mod service;

pub use app_update::{
    AppUpdateArtifactKind, AppUpdateAsset, AppUpdateCheckOptions, AppUpdateCheckResult,
    AppUpdateDownloadOptions, AppUpdateDownloadProgress, AppUpdateDownloadResult,
    AppUpdateSourcePreference, DEFAULT_APP_RELEASES_API_URL, DEFAULT_CNB_REPO, DEFAULT_GITHUB_REPO,
    MAX_APP_UPDATE_FILE_BYTES, ResolvedUpdateSource, check_app_update, compare_semver,
    download_verified_app_update, expected_installer_filename, expected_portable_filename,
    parse_app_releases_json, parse_releases_json_for_source, parse_sha256sums_for_file,
    verify_downloaded_update_file,
};
pub use core_manager::atomic_write;
pub use core_manager::error::{ParseError, StoreError};
pub use core_manager::paths;
pub use download::{DownloadOptions, DownloadedSubscription, SubscriptionDownloader};
pub use error::{DownloadError, LocalImportError, SubscriptionError, TimeoutKind};
pub use geo_update::{
    DownloadedGeoBundle, GeoFetchStage, GeoRemoteManifest, GeoSourceEndpoints, GeoUpdateError,
    default_geo_download_options, download_verified_geo_bundle, parse_branch_commit_json,
    parse_verified_release_manifest, validate_immutable_prod_raw_url,
};
pub use link_parse::{
    ShareLinkBatch, ShareLinkPreview, ShareLinkPreviewItem, ShareLinkSkipItem, SkippedEntry,
    parse_share_links, preview_share_links,
};
pub use local_import::DEFAULT_MAX_LOCAL_PROXIES;
pub use metadata::{SubscriptionMetadata, UserInfo};
pub use normalize::{
    NormalizedSubscription, ParseLimits, SourceFormat, direct_only_template, parse_subscription,
};
pub use profile::{
    ProfileEditPatch, ProfileEntry, ProfileKind, ProfileRefreshToken, ProfileStore, ProfilesFile,
    StoredSourceRevision, SubscriptionUpdatePolicy,
};
pub use service::{
    ProfileFetchOutcome, ProfileRefreshSpec, ProfileService, RemoteFetchRequest,
    apply_profile_revision, profile_reconcile_hook, reconcile_committed_metadata,
    reconcile_committed_metadata_for_host,
};
