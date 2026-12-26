pub use core_manager::error::{ParseError, StoreError};
use thiserror::Error;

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
