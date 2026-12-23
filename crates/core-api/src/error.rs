use std::fmt;

use thiserror::Error;
use uuid::Uuid;

#[derive(Debug)]
pub enum ApiErrorKind {
    Timeout,
    Transport {
        detail: String,
    },
    HttpStatus {
        status: u16,
        message: Option<String>,
    },
    InvalidResponse {
        detail: String,
    },
    ResponseTooLarge {
        limit: usize,
    },
    InvalidControllerUrl,
    InvalidPathEncoding,
}

impl fmt::Display for ApiErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("mihomo API request timed out"),
            Self::Transport { detail } => write!(f, "mihomo API transport error: {detail}"),
            Self::HttpStatus { status, message } => {
                write!(f, "mihomo API returned HTTP {status}")?;
                if let Some(msg) = message.as_deref().filter(|m| !m.trim().is_empty()) {
                    write!(f, ": {msg}")?;
                }
                Ok(())
            }
            Self::InvalidResponse { detail } => {
                write!(f, "mihomo API response could not be decoded: {detail}")
            }
            Self::ResponseTooLarge { limit } => {
                write!(f, "mihomo API response exceeded {limit} bytes")
            }
            Self::InvalidControllerUrl => {
                f.write_str("mihomo external-controller URL must be http on a loopback host")
            }
            Self::InvalidPathEncoding => f.write_str(
                "mihomo config path cannot be represented as UTF-8 for the JSON reload request",
            ),
        }
    }
}

impl std::error::Error for ApiErrorKind {}

#[derive(Debug, Error)]
#[error("{kind}")]
pub struct ApiError {
    #[source]
    pub kind: ApiErrorKind,
    pub core_generation: Option<Uuid>,
}

impl ApiError {
    pub fn new(kind: ApiErrorKind) -> Self {
        Self {
            kind,
            core_generation: None,
        }
    }

    pub fn with_core_generation(mut self, generation: Uuid) -> Self {
        self.core_generation = Some(generation);
        self
    }

    pub fn status(&self) -> Option<u16> {
        match self.kind {
            ApiErrorKind::HttpStatus { status, .. } => Some(status),
            _ => None,
        }
    }

    pub fn is_timeout(&self) -> bool {
        matches!(self.kind, ApiErrorKind::Timeout)
    }
}

impl From<ApiErrorKind> for ApiError {
    fn from(kind: ApiErrorKind) -> Self {
        Self::new(kind)
    }
}

pub(crate) fn bounded_summary(raw: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(raw);
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = collapsed.chars().count();
    let mut out: String = collapsed.chars().take(max_chars).collect();
    if count > max_chars {
        out.push('…');
    }
    out
}
