//! Subscription download/normalization, deterministic Merge, immutable candidate generation
//! and commit state, and Windows ordinary-mode mihomo sidecar supervision (design §§5, 6, 7, 11, 12).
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
pub mod job;
pub mod link_parse;
pub mod logs;
pub mod merge;
pub mod metadata;
pub mod paths;
pub mod ports;
pub mod profile;
pub mod service;
pub mod settings;
pub mod subscription;
pub mod supervisor;
pub mod transaction;
pub mod yaml_bounds;

pub use download::{DownloadOptions, DownloadedSubscription, SubscriptionDownloader};
pub use error::{
    ConfigError, DownloadError, ParseError, RuntimeError, StoreError, SubscriptionError,
    SupervisorError, TimeoutKind,
};
pub use link_parse::{
    ShareLinkBatch, ShareLinkPreview, ShareLinkPreviewItem, ShareLinkSkipItem, SkippedEntry,
    parse_share_links, preview_share_links,
};
pub use metadata::{SubscriptionMetadata, UserInfo};
pub use paths::{AppPaths, GPUI_PROXY_HOME_ENV};
pub use ports::PortError;
pub use profile::{ProfileEntry, ProfileKind, ProfileStore, ProfilesFile, StoredSourceRevision};
pub use service::{ProfileFetchOutcome, ProfileService, RemoteFetchRequest};
pub use settings::{AppSettings, CoreSettingsSnapshot, SettingsStore, generate_local_secret};
pub use subscription::{
    NormalizedSubscription, ParseLimits, SourceFormat, direct_only_template, parse_subscription,
};
pub use supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreRuntimeEventKind, CoreState, CoreStatus, CoreSupervisor,
    DelayOutcome, SelectionOutcome, SupervisorFaultHooks, SupervisorOptions,
};
pub use transaction::{
    CommittedMetadata, CommittedMetadataHost, LastOperation, OperationStatus, PendingOperation,
    RuntimeState, RuntimeStore, reconcile_committed_metadata_for_host,
};
pub use yaml_bounds::parse_yaml_value_bounded;
