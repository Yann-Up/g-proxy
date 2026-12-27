use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::redact::{redact_error_message, redact_log_line};
use crate::types::ServiceStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceErrorCode {
    InvalidRequest,
    SemanticYamlTooLarge,
    FrameTooLarge,
    RouteDenied,
    MethodDenied,
    InvalidPath,
    InvalidQuery,
    InvalidBody,
    StaleOperation,
    IdempotencyConflict,
    AlreadyRunning,
    CoreGenerationMismatch,
    CoreNotRunning,
    InvalidStream,
    StreamNotFound,
    Timeout,
    Overloaded,
    ServiceStopping,
    AccessDenied,
    ElevationRequired,
    UwpContainerNotFound,
    Internal,
}

impl ServiceErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::SemanticYamlTooLarge => "semantic_yaml_too_large",
            Self::FrameTooLarge => "frame_too_large",
            Self::RouteDenied => "route_denied",
            Self::MethodDenied => "method_denied",
            Self::InvalidPath => "invalid_path",
            Self::InvalidQuery => "invalid_query",
            Self::InvalidBody => "invalid_body",
            Self::StaleOperation => "stale_operation",
            Self::IdempotencyConflict => "idempotency_conflict",
            Self::AlreadyRunning => "already_running",
            Self::CoreGenerationMismatch => "core_generation_mismatch",
            Self::CoreNotRunning => "core_not_running",
            Self::InvalidStream => "invalid_stream",
            Self::StreamNotFound => "stream_not_found",
            Self::Timeout => "timeout",
            Self::Overloaded => "overloaded",
            Self::ServiceStopping => "service_stopping",
            Self::AccessDenied => "access_denied",
            Self::ElevationRequired => "elevation_required",
            Self::UwpContainerNotFound => "uwp_container_not_found",
            Self::Internal => "internal",
        }
    }

    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::Overloaded | Self::ServiceStopping
        )
    }
}

impl fmt::Display for ServiceErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub(crate) fn deserialize_redacted_message<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    Ok(redact_error_message(&raw))
}

pub(crate) fn deserialize_opt_redacted_line<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw.map(|s| redact_log_line(&s, &[])))
}

pub(crate) fn deserialize_redacted_log_payload<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    Ok(redact_log_line(&raw, &[]))
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceError {
    pub code: ServiceErrorCode,
    #[serde(deserialize_with = "deserialize_redacted_message")]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Box<ServiceStatus>>,
}

impl ServiceError {
    pub fn new(code: ServiceErrorCode, message: impl AsRef<str>) -> Self {
        Self {
            code,
            message: redact_error_message(message.as_ref()),
            status: None,
        }
    }

    pub fn with_status(mut self, status: ServiceStatus) -> Self {
        self.status = Some(Box::new(status));
        self
    }

    pub fn is_retryable(&self) -> bool {
        self.code.is_retryable()
    }
}

impl fmt::Debug for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceError")
            .field("code", &self.code)
            .field("message", &self.message)
            .field("has_status", &self.status.is_some())
            .finish()
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{}: {}", self.code, self.message)
        }
    }
}

impl std::error::Error for ServiceError {}
