use std::path::PathBuf;

use service_ipc::{ServiceError, ServiceErrorCode};

#[derive(Debug, thiserror::Error)]
pub enum HostError {
    #[error("service configuration error: {0}")]
    InvalidConfig(String),
    #[error("protected path error at {path}: {detail}")]
    ProtectedPath { path: PathBuf, detail: String },
    #[error("service ACL error: {0}")]
    Acl(String),
    #[error("service pipe security error: {0}")]
    PipeSecurity(String),
    #[error("service state error: {0}")]
    State(String),
    #[error("core binary boundary rejected: {0}")]
    CoreBoundary(String),
    #[error("core process error: {0}")]
    Core(String),
    #[error("named pipe I/O error: {0}")]
    PipeIo(String),
    #[error("service is stopping")]
    ServiceStopping,
    #[error("SCM error: {0}")]
    Scm(String),
}

impl HostError {
    pub fn to_service_error(&self) -> ServiceError {
        match self {
            Self::ServiceStopping => {
                ServiceError::new(ServiceErrorCode::ServiceStopping, "service is stopping")
            }
            Self::InvalidConfig(msg)
            | Self::CoreBoundary(msg)
            | Self::State(msg)
            | Self::ProtectedPath { detail: msg, .. } => {
                ServiceError::new(ServiceErrorCode::InvalidRequest, msg)
            }
            _ => ServiceError::new(ServiceErrorCode::Internal, self.to_string()),
        }
    }
}

impl From<service_ipc::ServiceError> for HostError {
    fn from(err: ServiceError) -> Self {
        Self::State(err.to_string())
    }
}

impl From<std::io::Error> for HostError {
    fn from(err: std::io::Error) -> Self {
        Self::Core(err.to_string())
    }
}
