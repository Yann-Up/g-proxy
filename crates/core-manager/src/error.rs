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
