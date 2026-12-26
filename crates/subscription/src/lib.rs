//! Subscription download, share-link parsing, normalization, profile storage and refresh workflows.

pub mod download;
pub mod error;
pub mod link_parse;
pub mod metadata;
pub mod normalize;
pub mod preview;
pub mod profile;
pub mod service;

pub use core_manager::atomic_write;
pub use core_manager::error::{ParseError, StoreError};
pub use core_manager::paths;
pub use download::{DownloadOptions, DownloadedSubscription, SubscriptionDownloader};
pub use error::{DownloadError, SubscriptionError, TimeoutKind};
pub use link_parse::{
    ShareLinkBatch, ShareLinkPreview, ShareLinkPreviewItem, ShareLinkSkipItem, SkippedEntry,
    parse_share_links, preview_share_links,
};
pub use metadata::{SubscriptionMetadata, UserInfo};
pub use normalize::{
    NormalizedSubscription, ParseLimits, SourceFormat, direct_only_template, parse_subscription,
};
pub use profile::{ProfileEntry, ProfileKind, ProfileStore, ProfilesFile, StoredSourceRevision};
pub use service::{
    ProfileFetchOutcome, ProfileService, RemoteFetchRequest, apply_profile_revision,
    profile_reconcile_hook, reconcile_committed_metadata, reconcile_committed_metadata_for_host,
};
