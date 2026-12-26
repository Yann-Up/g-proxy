use std::io;
use std::path::PathBuf;

use thiserror::Error;

use crate::link_parse::SkippedEntry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutKind {
    Request,
    Total,
}

#[derive(Debug, Error)]
pub enum DownloadError {
    #[error("subscription URL is invalid")]
    InvalidUrl,
    #[error(
        "subscription target resolves to a blocked loopback, private, link-local, or metadata address"
    )]
    BlockedAddress,
    #[error("unsupported URL scheme '{scheme}' (only http and https are allowed)")]
    UnsupportedScheme { scheme: String },
    #[error("subscription request failed with HTTP status {status}")]
    HttpStatus { status: u16 },
    #[error("subscription request timed out ({kind:?})")]
    Timeout { kind: TimeoutKind },
    #[error("subscription download exceeded the redirect limit of {limit}")]
    TooManyRedirects { limit: usize },
    #[error("subscription redirect error: {reason}")]
    Redirect { reason: String },
    #[error(
        "subscription response exceeds decompressed size limit of {limit} bytes (received at least {actual} bytes)"
    )]
    BodyTooLarge { limit: u64, actual: u64 },
    #[error(
        "subscription response uses unsupported Content-Encoding '{encoding}' (supported: identity, gzip, br, zstd)"
    )]
    UnsupportedEncoding { encoding: String },
    #[error("subscription download was cancelled")]
    Cancelled,
    #[error("subscription network transport error: {detail}")]
    Transport { detail: String },
}

impl DownloadError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout { .. })
    }
}

impl DownloadError {
    pub(crate) fn from_reqwest(err: reqwest::Error, kind: TimeoutKind) -> Self {
        let err = err.without_url();
        if err.is_timeout() {
            Self::Timeout { kind }
        } else {
            Self::Transport {
                detail: err.to_string(),
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseError {
    #[error("invalid subscription: server returned an empty response body")]
    EmptyResponse,
    #[error("invalid subscription: response body is not valid UTF-8 text")]
    InvalidUtf8,
    #[error("subscription input exceeds the {limit}-byte parse limit")]
    InputTooLarge { limit: usize },
    #[error("subscription YAML parse failed (line {line:?}, column {column:?})")]
    InvalidYaml {
        line: Option<usize>,
        column: Option<usize>,
    },
    #[error("subscription YAML exceeds the maximum nesting depth of {max_depth}")]
    YamlTooDeep { max_depth: usize },
    #[error("subscription YAML exceeds the maximum node count of {max_nodes}")]
    YamlTooManyNodes { max_nodes: usize },
    #[error("invalid mihomo YAML structure: {reason} (entry index: {entry_index:?})")]
    InvalidStructure {
        reason: &'static str,
        entry_index: Option<usize>,
    },
    #[error(
        "invalid subscription: content is neither mihomo YAML nor a base64 share-link subscription"
    )]
    InvalidSubscription,
    #[error("no usable nodes in subscription: {skipped_count} entries skipped")]
    NoUsableNodes {
        skipped_count: usize,
        skipped: Vec<SkippedEntry>,
    },
    #[error("normalized source YAML exceeds the {limit}-byte limit")]
    NormalizedTooLarge { limit: usize },
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("GPUI_PROXY_HOME environment variable is not set")]
    MissingHomeEnv,
    #[error("filesystem {operation} failed at {path}: {source}")]
    Io {
        operation: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("invalid {kind} identifier")]
    InvalidId { kind: &'static str },
    #[error("profile '{profile_id}' was not found")]
    ProfileNotFound { profile_id: String },
    #[error("profile '{profile_id}' has no stored remote URL for refresh")]
    RemoteUrlMissing { profile_id: String },
    #[error("source revision '{revision}' was not found for profile '{profile_id}'")]
    RevisionNotFound {
        profile_id: String,
        revision: String,
    },
    #[error("stored source revision is not valid YAML")]
    InvalidRevisionYaml,
    #[error(
        "profiles.json and its .bak backup are both corrupt; files were left untouched for manual repair"
    )]
    CorruptProfiles,
    #[error(
        "settings.json and its .bak backup are both invalid or corrupt; files were left untouched for manual repair"
    )]
    CorruptSettings,
    #[error("refusing to persist invalid settings.json: {0}")]
    InvalidSettingsData(&'static str),
    #[error("metadata JSON serialization failed: {0}")]
    SerializeJson(serde_json::Error),
}

impl StoreError {
    pub(crate) fn io(operation: &'static str, path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            operation,
            path: path.into(),
            source,
        }
    }
}

#[derive(Debug, Error)]
pub enum SubscriptionError {
    #[error(transparent)]
    Download(#[from] DownloadError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl SubscriptionError {
    pub fn is_empty_response(&self) -> bool {
        matches!(self, Self::Parse(ParseError::EmptyResponse))
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{layer} root must be a YAML mapping")]
    NotMapping { layer: &'static str },
    #[error("merge directive '{key}' must be a sequence")]
    ExtensionNotSequence { key: &'static str },
    #[error("merge directive '{directive}' item #{index} has an invalid shape")]
    ExtensionItemInvalid {
        directive: &'static str,
        index: usize,
    },
    #[error("duplicate item '{name}' across merge directives for '{section}'")]
    DuplicateDirectiveName { section: &'static str, name: String },
    #[error("duplicate name '{name}' in '{section}'")]
    DuplicateItemName { section: &'static str, name: String },
    #[error("proxy group '{group}' references unknown target '{target}'")]
    InvalidReference { group: String, target: String },
    #[error("proxy group '{group}' uses missing proxy-provider '{provider}'")]
    MissingProvider { group: String, provider: String },
    #[error("field '{field}' has an invalid type or value")]
    InvalidFieldType { field: &'static str },
    #[error("invalid core settings: {0}")]
    InvalidSettings(&'static str),
    #[error("semantic candidate is {size} bytes, exceeding the {limit}-byte limit")]
    CandidateTooLarge { size: usize, limit: usize },
    #[error("final host YAML is {size} bytes, exceeding the {limit}-byte limit")]
    FinalTooLarge { size: usize, limit: usize },
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Api(#[from] core_api::ApiError),
    #[error("config generation '{generation}' already exists and is immutable")]
    GenerationConflict { generation: String },
    #[error("config generation '{generation}' was not found")]
    GenerationMissing { generation: String },
    #[error("config generation '{generation}' failed SHA-256 verification")]
    GenerationHashMismatch { generation: String },
    #[error("pending operation does not match expected config generation")]
    PendingMismatch,
    #[error("runtime/state.json and its .bak backup are both corrupt; files left untouched")]
    CorruptState,
    #[error("metadata JSON serialization failed: {0}")]
    SerializeJson(serde_json::Error),
}

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("mihomo executable not found at {path}")]
    CoreNotFound { path: PathBuf },
    #[error("mihomo executable path must be absolute: {path}")]
    CorePathNotAbsolute { path: PathBuf },
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Runtime(#[from] RuntimeError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Api(#[from] core_api::ApiError),
    #[error("filesystem {operation} failed at {path}: {source}")]
    Io {
        operation: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Windows job object {operation} failed: {source}")]
    Job {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("core is already running")]
    AlreadyRunning,
    #[error("core is not running")]
    NotRunning,
    #[error("operation was cancelled or superseded by a newer lifecycle command")]
    Cancelled,
    #[error("core failed to become healthy after {attempts} attempt(s): {detail}")]
    StartupFailed { attempts: usize, detail: String },
    #[error("core exited or became unhealthy: {detail}")]
    Unhealthy { detail: String },
    #[error("core entered Crashed state: {detail}")]
    Crashed { detail: String },
    #[error("no available port for core listener: {detail}")]
    NoAvailablePort { detail: String },
    #[error("core cleanup failed: {detail}")]
    CleanupFailed { detail: String },
    #[error("supervisor actor has stopped")]
    ChannelClosed,
}

impl SupervisorError {
    pub(crate) fn io(operation: &'static str, path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            operation,
            path: path.into(),
            source,
        }
    }

    pub(crate) fn job(operation: &'static str, source: io::Error) -> Self {
        Self::Job { operation, source }
    }
}
