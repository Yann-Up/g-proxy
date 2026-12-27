use std::fmt;

use core_api::ApiError;
use core_manager::{StoreError, SupervisorError};
use subscription::SubscriptionError;

use crate::redact::redact_text;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppErrorKind {
    StartupFailed,
    ShuttingDown,
    QueueFull,
    ActorClosed,
    CoreNotFound,
    CoreNotRunning,
    CoreAlreadyRunning,
    CoreCrashed,
    CoreLifecycle,
    CoreConfigRejected,
    SelectionFailed,
    DelayTestFailed,
    ProfileDownload,
    ProfileParse,
    ProfileNotFound,
    StorageFailed,
    MergeExternalModified,
    SettingsInvalid,
    SystemProxyExternalModified,
    SystemProxyRecoveryRequired,
    SystemProxyFailed,
    CoreQueryFailed,
    ConnectionCloseFailed,
    StreamFailed,
    DeepLinkInvalid,
    DeepLinkConfirmationMismatch,
    AutoLaunchFailed,
    DeepLinkRegistrationFailed,
    HostSwitchFailed,
    HostSwitchInProgress,
    TunSystemProxyConflict,
    ServiceUnavailable,
    ServiceNotInstalled,
    ServiceReconnectFailed,
    ProviderOperationFailed,
    ProviderCapabilityUnsupported,
    ProviderStaleGeneration,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AppError {
    pub kind: AppErrorKind,
    pub message: String,
}

impl fmt::Debug for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

impl AppError {
    pub fn new(kind: AppErrorKind, message: impl AsRef<str>) -> Self {
        Self {
            kind,
            message: redact_text(message.as_ref(), &[]),
        }
    }

    pub fn with_secrets(kind: AppErrorKind, message: impl AsRef<str>, secrets: &[&str]) -> Self {
        Self {
            kind,
            message: redact_text(message.as_ref(), secrets),
        }
    }

    pub fn shutting_down() -> Self {
        Self::new(
            AppErrorKind::ShuttingDown,
            "actor is shutting down and is not accepting new operations",
        )
    }

    pub fn queue_full() -> Self {
        Self::new(
            AppErrorKind::QueueFull,
            "command queue is full; retry after current operations finish",
        )
    }

    pub(crate) fn from_anyhow(kind: AppErrorKind, err: &anyhow::Error, secrets: &[&str]) -> Self {
        Self::with_secrets(kind, format!("{err:#}"), secrets)
    }

    pub(crate) fn from_subscription(err: &SubscriptionError, secrets: &[&str]) -> Self {
        let kind = match err {
            SubscriptionError::Download(_)
            | SubscriptionError::StaleRefresh
            | SubscriptionError::MissingRefreshToken => AppErrorKind::ProfileDownload,
            SubscriptionError::Parse(_) => AppErrorKind::ProfileParse,
            SubscriptionError::LocalFile(subscription::LocalImportError::Parse(_)) => {
                AppErrorKind::ProfileParse
            }
            SubscriptionError::LocalFile(_) | SubscriptionError::InvalidProfileEdit(_) => {
                AppErrorKind::SettingsInvalid
            }
            SubscriptionError::Store(StoreError::ProfileNotFound { .. }) => {
                AppErrorKind::ProfileNotFound
            }
            SubscriptionError::Store(StoreError::RemoteUrlMissing { .. }) => {
                AppErrorKind::ProfileDownload
            }
            SubscriptionError::Store(_) => AppErrorKind::StorageFailed,
        };
        Self::with_secrets(kind, err.to_string(), secrets)
    }

    pub(crate) fn from_store(err: &StoreError, secret: &str) -> Self {
        let kind = match err {
            StoreError::ProfileNotFound { .. } | StoreError::RevisionNotFound { .. } => {
                AppErrorKind::ProfileNotFound
            }
            StoreError::InvalidId { .. } => AppErrorKind::SettingsInvalid,
            _ => AppErrorKind::StorageFailed,
        };
        Self::with_secrets(kind, err.to_string(), &[secret])
    }

    pub(crate) fn from_api(kind: AppErrorKind, err: &ApiError, secret: &str) -> Self {
        Self::with_secrets(kind, err.to_string(), &[secret])
    }

    pub(crate) fn from_service_api(default_kind: AppErrorKind, err: &ApiError) -> Self {
        use core_api::ApiErrorKind;
        use service_ipc::ServiceErrorCode;
        let kind = match err.service_code() {
            Some(ServiceErrorCode::CoreNotRunning) => AppErrorKind::CoreNotRunning,
            Some(ServiceErrorCode::AlreadyRunning) => AppErrorKind::CoreAlreadyRunning,
            Some(ServiceErrorCode::InvalidRequest | ServiceErrorCode::InvalidPath) => {
                AppErrorKind::CoreConfigRejected
            }
            Some(ServiceErrorCode::StaleOperation | ServiceErrorCode::IdempotencyConflict) => {
                AppErrorKind::HostSwitchFailed
            }
            _ => match &err.kind {
                ApiErrorKind::Timeout | ApiErrorKind::Transport { .. } => {
                    AppErrorKind::ServiceUnavailable
                }
                _ => default_kind,
            },
        };
        Self::with_secrets(kind, err.to_string(), &[])
    }

    pub(crate) fn from_supervisor(err: &SupervisorError, secret: &str) -> Self {
        let kind = match err {
            SupervisorError::CoreNotFound { .. } | SupervisorError::CorePathNotAbsolute { .. } => {
                AppErrorKind::CoreNotFound
            }
            SupervisorError::NotRunning => AppErrorKind::CoreNotRunning,
            SupervisorError::AlreadyRunning => AppErrorKind::CoreAlreadyRunning,
            SupervisorError::Crashed { .. } => AppErrorKind::CoreCrashed,
            SupervisorError::ChannelClosed => AppErrorKind::ActorClosed,
            SupervisorError::Config(_) => AppErrorKind::CoreConfigRejected,
            SupervisorError::Api(api_err) => {
                if api_err.status().is_some_and(|s| (400..500).contains(&s)) {
                    AppErrorKind::CoreConfigRejected
                } else {
                    AppErrorKind::CoreLifecycle
                }
            }
            SupervisorError::Store(StoreError::ProfileNotFound { .. }) => {
                AppErrorKind::ProfileNotFound
            }
            SupervisorError::Store(StoreError::CorruptProfiles)
            | SupervisorError::Store(StoreError::CorruptSettings)
            | SupervisorError::Store(StoreError::Io { .. }) => AppErrorKind::StorageFailed,
            SupervisorError::Cancelled | SupervisorError::StartupFailed { .. } => {
                AppErrorKind::CoreLifecycle
            }
            _ => AppErrorKind::CoreLifecycle,
        };
        Self::with_secrets(kind, err.to_string(), &[secret])
    }
}
