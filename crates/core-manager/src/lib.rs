//! Subscription download, normalization, and source-revision persistence (design §§5.1, 5.3, 8.2).
//!
//! Raw response bytes are bounded and staged only in memory, then discarded after normalized
//! YAML is persisted. Remote URLs are stored only in private GPUI_PROXY_HOME `profiles.json`
//! (design §8.2) so `ProfileService::refresh_profile` works across restarts; URLs and credentials
//! never appear in errors, tracing, or `Debug` output.
//! `ProfileService::refresh_remote` saves an immutable source revision without touching
//! `active_revision`; callers (AppActor / later supervisor) invoke `commit_active_revision`
//! only after the candidate configuration has been applied and committed successfully.

pub mod atomic_write;
pub mod download;
pub mod error;
pub mod link_parse;
pub mod metadata;
pub mod paths;
pub mod profile;
pub mod service;
pub mod subscription;

pub use download::{DownloadOptions, DownloadedSubscription, SubscriptionDownloader};
pub use error::{DownloadError, ParseError, StoreError, SubscriptionError, TimeoutKind};
pub use link_parse::{ShareLinkBatch, SkippedEntry, parse_share_links};
pub use metadata::{SubscriptionMetadata, UserInfo};
pub use paths::{AppPaths, GPUI_PROXY_HOME_ENV};
pub use profile::{ProfileEntry, ProfileKind, ProfileStore, ProfilesFile, StoredSourceRevision};
pub use service::{ProfileFetchOutcome, ProfileService, RemoteFetchRequest};
pub use subscription::{
    NormalizedSubscription, ParseLimits, SourceFormat, direct_only_template, parse_subscription,
};
