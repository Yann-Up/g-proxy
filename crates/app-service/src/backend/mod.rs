use crate::error::{AppError, AppErrorKind};
use core_api::CancellationToken;
use core_api::{
    ApiError, ApiErrorKind, ConnectionsResponse, LocalTransport, LogEntry, LogLevel, MemorySample,
    ProxiesResponse, ProxyProvidersResponse, RealtimeStream, RuleProvidersResponse, RulesResponse,
    ServiceTransport, StreamOptions, TrafficSample,
};
use core_manager::SupervisorError;
use core_manager::geo::{
    BundleRollbackOutcome, CoreRecoveryOutcome, GeoBundleFailure, GeoFailureStage,
    GeoLocalApplyRequest, GeoLocalBundleReport,
};
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreState, CoreSupervisor, DelayOutcome, SelectionOutcome,
    SupervisorOptions,
};
use core_manager::{ConfigError, CoreStatus};
use gpui_proxy_platform::autolaunch::{AutoLaunchBackend, RunValueEntry};
use gpui_proxy_platform::deeplink::{DeepLinkBackend, DeepLinkValue};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyField, ProxySnapshot, RegistryValue};
use service_ipc::{
    ApplyConfigCommand, ApplyConfigResult, ApplyGeoUpdateCommand, ApplyGeoUpdateResult,
    GeoStatusResult, ListUwpLoopbackResult, OperationStatusReport, ServiceStatus,
    SetUwpLoopbackCommand, SetUwpLoopbackResult, StartCoreCommand, StartCoreResult,
};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use uuid::Uuid;

mod local;
mod platform_bridge;
mod service;
pub(crate) mod uwp_ipc;

pub use local::SupervisorCoreBackend;
pub use platform_bridge::{
    AutoLaunchRestoreBackend, DynProxyBackend, PlainAutoLaunchRestore, SharedAutoLaunchBackend,
    SharedDeepLinkBackend,
};
pub use service::{
    ServiceCoreBackend, core_status_from_service, service_client_from_transport,
    unavailable_transport_error,
};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateCommitState {
    Rejected,
    Committed,
    Uncertain,
}

#[derive(Debug)]
pub struct CandidateBackendError {
    pub source: SupervisorError,
    pub commit: CandidateCommitState,
}

impl CandidateBackendError {
    pub fn rejected(source: SupervisorError) -> Self {
        Self {
            source,
            commit: CandidateCommitState::Rejected,
        }
    }
}

impl From<SupervisorError> for CandidateBackendError {
    fn from(source: SupervisorError) -> Self {
        Self::rejected(source)
    }
}

pub trait CoreBackend: Send + Sync {
    fn status(&self) -> CoreStatus;
    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent>;
    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>>;
    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>>;
    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;

    fn apply_geo_bundle<'a>(
        &'a self,
        request: GeoLocalApplyRequest,
        cancel: CancellationToken,
    ) -> BoxFut<'a, Result<GeoLocalBundleReport, GeoBundleFailure>> {
        Box::pin(async move {
            let _ = (request, cancel);
            Err(GeoBundleFailure {
                stage: GeoFailureStage::Unsupported,
                rollback: BundleRollbackOutcome::Untouched,
                recovery: CoreRecoveryOutcome::NotAttempted,
            })
        })
    }
    fn switch_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>>;
    fn delay_test<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>>;
    fn delay_test_with_expected<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
        _expected_status: Option<&'a str>,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        self.delay_test(name, test_url, timeout_ms)
    }
    fn group_delay_test<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>>;
    fn group_delay_test_with_expected<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
        _expected_status: Option<&'a str>,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        self.group_delay_test(group, test_url, timeout_ms)
    }
    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, AppError>>;
    fn connections<'a>(&'a self) -> BoxFut<'a, Result<ConnectionsResponse, AppError>> {
        Box::pin(async {
            Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "connections query is unavailable for this core backend",
            ))
        })
    }
    fn rules<'a>(&'a self) -> BoxFut<'a, Result<RulesResponse, AppError>> {
        Box::pin(async {
            Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "rules query is unavailable for this core backend",
            ))
        })
    }
    fn close_connection<'a>(&'a self, _id: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async {
            Err(AppError::new(
                AppErrorKind::ConnectionCloseFailed,
                "close connection is unavailable for this core backend",
            ))
        })
    }
    fn close_all_connections<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async {
            Err(AppError::new(
                AppErrorKind::ConnectionCloseFailed,
                "close all connections is unavailable for this core backend",
            ))
        })
    }
    fn flush_fake_ip_cache<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async {
            Err(AppError::new(
                AppErrorKind::CoreQueryFailed,
                "当前内核后端不支持清空 Fake-IP 缓存",
            ))
        })
    }
    fn proxy_providers<'a>(&'a self) -> BoxFut<'a, Result<ProxyProvidersResponse, AppError>> {
        Box::pin(async { Err(provider_unavailable_error()) })
    }
    fn rule_providers<'a>(&'a self) -> BoxFut<'a, Result<RuleProvidersResponse, AppError>> {
        Box::pin(async { Err(provider_unavailable_error()) })
    }
    fn update_proxy_provider<'a>(&'a self, _name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async { Err(provider_unavailable_error()) })
    }
    fn update_rule_provider<'a>(&'a self, _name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async { Err(provider_unavailable_error()) })
    }
    fn proxy_provider_healthcheck<'a>(
        &'a self,
        _name: &'a str,
    ) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async { Err(provider_unavailable_error()) })
    }
    fn realtime_transport(&self) -> Result<LocalTransport, AppError> {
        Err(AppError::new(
            AppErrorKind::CoreNotRunning,
            "realtime streams are unavailable for this core backend",
        ))
    }

    fn realtime_source(&self) -> Result<RealtimeTransport, AppError> {
        self.realtime_transport().map(RealtimeTransport::Local)
    }

    fn update_service_status(&self, _status: &ServiceStatus) {}
}

#[derive(Clone)]
pub enum RealtimeTransport {
    Local(LocalTransport),
    Service(ServiceTransport),
}

impl From<LocalTransport> for RealtimeTransport {
    fn from(value: LocalTransport) -> Self {
        Self::Local(value)
    }
}

impl From<ServiceTransport> for RealtimeTransport {
    fn from(value: ServiceTransport) -> Self {
        Self::Service(value)
    }
}

impl RealtimeTransport {
    pub fn core_generation(&self) -> Option<Uuid> {
        match self {
            Self::Local(t) => Some(t.core_generation()),
            Self::Service(t) => t.core_generation(),
        }
    }

    pub async fn traffic_stream_with_options(
        &self,
        opts: StreamOptions,
    ) -> Result<RealtimeStream<TrafficSample>, ApiError> {
        match self {
            Self::Local(t) => t.traffic_stream_with_options(opts).await,
            Self::Service(t) => t.traffic_stream_with_options(opts).await,
        }
    }

    pub async fn memory_stream_with_options(
        &self,
        opts: StreamOptions,
    ) -> Result<RealtimeStream<MemorySample>, ApiError> {
        match self {
            Self::Local(t) => t.memory_stream_with_options(opts).await,
            Self::Service(t) => t.memory_stream_with_options(opts).await,
        }
    }

    pub async fn logs_stream_with_options(
        &self,
        level: Option<LogLevel>,
        opts: StreamOptions,
    ) -> Result<RealtimeStream<LogEntry>, ApiError> {
        match self {
            Self::Local(t) => t.logs_stream_with_options(level, opts).await,
            Self::Service(t) => t.logs_stream_with_options(level, opts).await,
        }
    }
}

fn provider_unavailable_error() -> AppError {
    AppError::new(
        AppErrorKind::ProviderCapabilityUnsupported,
        "provider operations are unavailable for this core backend",
    )
}

pub(crate) fn map_local_provider_error(
    err: ApiError,
    secret: &str,
    unsupported_msg: &str,
) -> AppError {
    if matches!(err.status(), Some(405 | 501)) {
        return AppError::with_secrets(
            AppErrorKind::ProviderCapabilityUnsupported,
            unsupported_msg,
            &[secret],
        );
    }
    AppError::from_api(AppErrorKind::ProviderOperationFailed, &err, secret)
}

pub(crate) fn map_service_provider_error(err: ApiError, unsupported_msg: &str) -> AppError {
    use service_ipc::ServiceErrorCode;
    match err.service_code() {
        Some(ServiceErrorCode::MethodDenied | ServiceErrorCode::RouteDenied) => {
            AppError::with_secrets(
                AppErrorKind::ProviderCapabilityUnsupported,
                unsupported_msg,
                &[],
            )
        }
        Some(ServiceErrorCode::CoreNotRunning) => {
            AppError::with_secrets(AppErrorKind::CoreNotRunning, err.to_string(), &[])
        }
        _ => AppError::from_service_api(AppErrorKind::ProviderOperationFailed, &err),
    }
}

pub type ServiceFut<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + Send + 'a>>;

pub type ServiceUnitFut<'a> = Pin<Box<dyn Future<Output = Result<(), ApiError>> + Send + 'a>>;

/// Injectable service control/data seam. Production wraps `ServiceTransport`; tests can inject an
/// in-memory or fault-driven implementation without installing a Windows service.
pub trait ServiceClient: Send + Sync {
    fn status(&self) -> ServiceFut<'_, ServiceStatus>;
    fn operation_status(&self, operation_id: Uuid) -> ServiceFut<'_, OperationStatusReport>;
    fn start_core(&self, cmd: StartCoreCommand) -> ServiceFut<'_, StartCoreResult>;
    fn apply_config(&self, cmd: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult>;
    fn stop_core(&self) -> ServiceUnitFut<'_>;
    fn restart_core(&self) -> ServiceUnitFut<'_>;

    fn geo_status(&self) -> ServiceFut<'_, GeoStatusResult> {
        Box::pin(async move { Err(unavailable_transport_error()) })
    }

    fn apply_geo_update(&self, cmd: ApplyGeoUpdateCommand) -> ServiceFut<'_, ApplyGeoUpdateResult> {
        Box::pin(async move {
            let _ = cmd;
            Err(unavailable_transport_error())
        })
    }

    fn close<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }

    fn transport(&self) -> Option<ServiceTransport> {
        None
    }

    fn proxies(&self) -> ServiceFut<'_, ProxiesResponse> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.proxies().await
        })
    }

    fn connections(&self) -> ServiceFut<'_, ConnectionsResponse> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.connections().await
        })
    }

    fn rules(&self) -> ServiceFut<'_, RulesResponse> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.rules().await
        })
    }

    fn close_connection<'a>(&'a self, id: &'a str) -> ServiceUnitFut<'a> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.close_connection(id).await
        })
    }

    fn close_all_connections(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.close_all_connections().await
        })
    }

    fn flush_fake_ip_cache(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.flush_fake_ip_cache().await
        })
    }

    fn select_proxy<'a>(&'a self, group: &'a str, node: &'a str) -> ServiceUnitFut<'a> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.select_proxy(group, node).await
        })
    }

    fn node_delay<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> ServiceFut<'a, u32> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.node_delay(name, test_url, timeout_ms).await
        })
    }

    fn node_delay_with_expected<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
        expected_status: Option<&'a str>,
    ) -> ServiceFut<'a, u32> {
        Box::pin(async move {
            if let Some(t) = self.transport() {
                t.node_delay_with_expected(name, test_url, timeout_ms, expected_status)
                    .await
            } else {
                self.node_delay(name, test_url, timeout_ms).await
            }
        })
    }

    fn group_delay<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> ServiceFut<'a, BTreeMap<String, u32>> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.group_delay(group, test_url, timeout_ms).await
        })
    }

    fn group_delay_with_expected<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
        expected_status: Option<&'a str>,
    ) -> ServiceFut<'a, BTreeMap<String, u32>> {
        Box::pin(async move {
            if let Some(t) = self.transport() {
                t.group_delay_with_expected(group, test_url, timeout_ms, expected_status)
                    .await
            } else {
                self.group_delay(group, test_url, timeout_ms).await
            }
        })
    }

    fn proxy_providers(&self) -> ServiceFut<'_, ProxyProvidersResponse> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.proxy_providers().await
        })
    }

    fn rule_providers(&self) -> ServiceFut<'_, RuleProvidersResponse> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.rule_providers().await
        })
    }

    fn update_proxy_provider<'a>(&'a self, name: &'a str) -> ServiceUnitFut<'a> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.update_proxy_provider(name).await
        })
    }

    fn update_rule_provider<'a>(&'a self, name: &'a str) -> ServiceUnitFut<'a> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.update_rule_provider(name).await
        })
    }

    fn proxy_provider_healthcheck<'a>(&'a self, name: &'a str) -> ServiceUnitFut<'a> {
        Box::pin(async move {
            let t = self.transport().ok_or_else(unavailable_transport_error)?;
            t.proxy_provider_healthcheck(name).await
        })
    }

    fn list_uwp_loopback(&self) -> ServiceFut<'_, ListUwpLoopbackResult> {
        uwp_ipc::uwp_unsupported_trait_default()
    }

    fn set_uwp_loopback_exemption(
        &self,
        _cmd: SetUwpLoopbackCommand,
    ) -> ServiceFut<'_, SetUwpLoopbackResult> {
        uwp_ipc::uwp_unsupported_trait_default()
    }
}

pub fn status_core_generation(status: &CoreStatus) -> Option<String> {
    match &status.state {
        CoreState::Running { core_generation }
        | CoreState::Starting { core_generation }
        | CoreState::Stopping { core_generation } => Some(core_generation.clone()),
        CoreState::Restarting {
            core_generation, ..
        } => Some(core_generation.clone()),
        CoreState::Crashed {
            last_core_generation,
        } => last_core_generation.clone(),
        CoreState::Stopped => status.last_core_generation.clone(),
    }
}

pub(crate) fn map_local_fake_ip_flush_error(err: ApiError, secret: &str) -> AppError {
    if matches!(err.status(), Some(404 | 405 | 501)) {
        return AppError::with_secrets(
            AppErrorKind::CoreQueryFailed,
            "当前内核不支持清空 Fake-IP 缓存（接口不可用）",
            &[secret],
        );
    }
    if matches!(err.status(), Some(401 | 403)) {
        return AppError::with_secrets(
            AppErrorKind::CoreQueryFailed,
            "清空 Fake-IP 缓存时内核鉴权失败",
            &[secret],
        );
    }
    AppError::from_api(AppErrorKind::CoreQueryFailed, &err, secret)
}

pub(crate) fn map_service_fake_ip_flush_error(err: ApiError) -> AppError {
    use service_ipc::ServiceErrorCode;
    match err.service_code() {
        Some(ServiceErrorCode::MethodDenied | ServiceErrorCode::RouteDenied) => {
            return AppError::new(
                AppErrorKind::CoreQueryFailed,
                "当前服务接口策略不支持清空 Fake-IP 缓存",
            );
        }
        Some(ServiceErrorCode::CoreNotRunning) => {
            return AppError::new(
                AppErrorKind::CoreNotRunning,
                "内核未运行，无法清空 Fake-IP 缓存",
            );
        }
        Some(ServiceErrorCode::CoreGenerationMismatch) => {
            return AppError::new(
                AppErrorKind::CoreLifecycle,
                "清空 Fake-IP 缓存时内核代次已变更，操作未应用到当前实例",
            );
        }
        _ => {}
    }
    if matches!(err.status(), Some(404 | 405 | 501)) {
        return AppError::new(
            AppErrorKind::CoreQueryFailed,
            "当前内核不支持清空 Fake-IP 缓存（接口不可用）",
        );
    }
    AppError::from_service_api(AppErrorKind::CoreQueryFailed, &err)
}
