//! Deterministic Merge, candidate configuration transactions, immutable local storage
//! and Windows ordinary-mode mihomo sidecar supervision (design §§5, 6, 7, 11, 12).
//!
//! Subscription download/normalization and profile metadata storage live in the
//! `gpui-proxy-subscription` crate, which composes these primitives one-way.

pub mod atomic_write;
pub mod backup;
pub mod download;
pub mod error;
pub mod geo;
pub mod hotkeys;
pub mod job;
pub mod logs;
pub mod merge;
pub mod paths;
pub mod ports;
pub mod runtime;
pub mod settings;
pub mod subscription;
pub mod transaction;
pub mod tun_dns;
pub mod yaml_bounds;

pub use error::{ConfigError, ParseError, RuntimeError, SkippedEntry, StoreError, SupervisorError};
pub use paths::{AppPaths, GPUI_PROXY_HOME_ENV};
pub use ports::PortError;
pub use runtime::supervisor;
pub use settings::{AppSettings, CoreSettingsSnapshot, SettingsStore, generate_local_secret};
pub use subscription::{ParseLimits, check_value_bounds, direct_only_template};
pub use supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreRuntimeEventKind, CoreState, CoreStatus, CoreSupervisor,
    DelayOutcome, ProfileReconcileHook, SelectionOutcome, SupervisorFaultHooks, SupervisorOptions,
};
pub use transaction::{
    CommittedMetadata, CommittedMetadataHost, LastOperation, OperationStatus, PendingOperation,
    RuntimeState, RuntimeStore, reconcile_committed_metadata,
    reconcile_committed_metadata_for_host,
};
pub use yaml_bounds::parse_yaml_value_bounded;
