use std::time::Duration;

use crate::error::{ApiError, ApiErrorKind};

pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) const GROUP_DELAY_IPC_MARGIN: Duration = Duration::from_secs(15);

pub(crate) const MAX_IPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

pub(crate) const MAX_ERROR_MESSAGE_CHARS: usize = 256;

pub(crate) const MAX_RULES: usize = 65_536;

pub(crate) const MAX_CONNECTIONS: usize = 16_384;

pub(crate) const MAX_PROXY_PROVIDERS: usize = 4_096;

pub(crate) const MAX_RULE_PROVIDERS: usize = 4_096;

pub(crate) const MAX_PROVIDER_PROXIES: usize = 65_536;

pub(crate) fn delay_ipc_timeout(timeout_ms: u32, base_timeout: Duration) -> Duration {
    Duration::from_millis(u64::from(timeout_ms))
        .saturating_add(GROUP_DELAY_IPC_MARGIN)
        .max(base_timeout)
        .min(MAX_IPC_REQUEST_TIMEOUT)
}

pub(crate) fn invalid_config(detail: impl Into<String>) -> ApiError {
    ApiError::new(ApiErrorKind::InvalidConfiguration {
        detail: detail.into(),
    })
}

pub(crate) fn invalid_limit_error(what: &str, limit: usize) -> ApiError {
    ApiError::new(ApiErrorKind::InvalidResponse {
        detail: format!("{what} count exceeds limit {limit}"),
    })
}
