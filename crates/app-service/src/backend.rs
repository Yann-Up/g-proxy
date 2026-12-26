use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};

use core_api::{
    ApiError, ApiErrorKind, ConnectionsResponse, LocalTransport, LogEntry, LogLevel, MemorySample,
    ProxiesResponse, RealtimeStream, RulesResponse, ServiceTransport, StreamOptions, TrafficSample,
};
use core_manager::SupervisorError;
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreState, CoreSupervisor, DelayOutcome, SelectionOutcome,
    SupervisorOptions,
};
use core_manager::{ConfigError, CoreStatus};
use gpui_proxy_platform::autolaunch::{AutoLaunchBackend, RunValueEntry, WindowsAutoLaunchBackend};
use gpui_proxy_platform::deeplink::{DeepLinkBackend, DeepLinkValue};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};
use service_ipc::{
    ApplyConfigCommand, ApplyConfigResult, OperationStatusReport, ServiceStatus, StartCoreCommand,
    StartCoreResult,
};
use uuid::Uuid;

use crate::error::{AppError, AppErrorKind};

pub(crate) type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub(crate) trait CoreBackend: Send + Sync {
    fn status(&self) -> CoreStatus;
    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent>;
    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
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
    fn group_delay_test<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>>;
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
pub(crate) enum RealtimeTransport {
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
}

fn unavailable_transport_error() -> ApiError {
    ApiError::new(ApiErrorKind::Transport {
        detail: "service transport is not available for this client".to_string(),
    })
}

struct ServiceTransportClient {
    transport: ServiceTransport,
}

impl ServiceTransportClient {
    fn new(transport: ServiceTransport) -> Self {
        Self { transport }
    }
}

impl ServiceClient for ServiceTransportClient {
    fn status(&self) -> ServiceFut<'_, ServiceStatus> {
        Box::pin(async move { self.transport.status().await })
    }

    fn operation_status(&self, operation_id: Uuid) -> ServiceFut<'_, OperationStatusReport> {
        Box::pin(async move { self.transport.operation_status(operation_id).await })
    }

    fn start_core(&self, cmd: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
        Box::pin(async move { self.transport.start_core(cmd).await })
    }

    fn apply_config(&self, cmd: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
        Box::pin(async move { self.transport.apply_config(cmd).await })
    }

    fn stop_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move { self.transport.stop_core().await })
    }

    fn restart_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move { self.transport.restart_core().await })
    }

    fn close<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move { self.transport.close().await })
    }

    fn transport(&self) -> Option<ServiceTransport> {
        Some(self.transport.clone())
    }

    fn proxies(&self) -> ServiceFut<'_, ProxiesResponse> {
        Box::pin(async move { self.transport.proxies().await })
    }

    fn connections(&self) -> ServiceFut<'_, ConnectionsResponse> {
        Box::pin(async move { self.transport.connections().await })
    }

    fn rules(&self) -> ServiceFut<'_, RulesResponse> {
        Box::pin(async move { self.transport.rules().await })
    }

    fn close_connection<'a>(&'a self, id: &'a str) -> ServiceUnitFut<'a> {
        Box::pin(async move { self.transport.close_connection(id).await })
    }

    fn close_all_connections(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move { self.transport.close_all_connections().await })
    }

    fn select_proxy<'a>(&'a self, group: &'a str, node: &'a str) -> ServiceUnitFut<'a> {
        Box::pin(async move { self.transport.select_proxy(group, node).await })
    }

    fn node_delay<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> ServiceFut<'a, u32> {
        Box::pin(async move { self.transport.node_delay(name, test_url, timeout_ms).await })
    }

    fn group_delay<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> ServiceFut<'a, BTreeMap<String, u32>> {
        Box::pin(async move {
            self.transport
                .group_delay(group, test_url, timeout_ms)
                .await
        })
    }
}

pub(crate) fn service_client_from_transport(transport: ServiceTransport) -> Arc<dyn ServiceClient> {
    Arc::new(ServiceTransportClient::new(transport))
}

pub(crate) fn core_status_from_service(st: &ServiceStatus) -> CoreStatus {
    let generation = st.core_generation.map(|g| g.to_string());
    let state = match st.state {
        service_ipc::ServiceCoreState::Stopped => CoreState::Stopped,
        service_ipc::ServiceCoreState::Starting => CoreState::Starting {
            core_generation: generation.clone().unwrap_or_default(),
        },
        service_ipc::ServiceCoreState::Running => CoreState::Running {
            core_generation: generation.clone().unwrap_or_default(),
        },
        service_ipc::ServiceCoreState::Restarting => CoreState::Restarting {
            core_generation: generation.clone().unwrap_or_default(),
            attempt: 1,
        },
        service_ipc::ServiceCoreState::Stopping => CoreState::Stopping {
            core_generation: generation.clone().unwrap_or_default(),
        },
        service_ipc::ServiceCoreState::Crashed => CoreState::Crashed {
            last_core_generation: generation.clone(),
        },
    };
    CoreStatus {
        state,
        desired_running: st.desired_running,
        last_core_generation: generation,
        active_config_generation: st.active_config_generation.map(|g| g.to_string()),
        pid: st.pid,
        mixed_port: st.actual_mixed_port,
        controller_port: st.actual_controller_port,
        version: st.version.clone(),
        last_error: st.last_error.clone(),
    }
}

pub(crate) struct ServiceCoreBackend {
    client: Arc<dyn ServiceClient>,
    status: RwLock<ServiceStatus>,
    events_rx: async_channel::Receiver<CoreRuntimeEvent>,
    _events_tx: async_channel::Sender<CoreRuntimeEvent>,
    tun_stack: RwLock<String>,
    keep_running_on_exit: bool,
}

impl ServiceCoreBackend {
    pub fn new(
        client: Arc<dyn ServiceClient>,
        initial: ServiceStatus,
        tun_stack: String,
        keep_running_on_exit: bool,
    ) -> Self {
        let (tx, rx) = async_channel::bounded(1);
        Self {
            client,
            status: RwLock::new(initial),
            events_rx: rx,
            _events_tx: tx,
            tun_stack: RwLock::new(tun_stack),
            keep_running_on_exit,
        }
    }

    pub fn set_tun_stack(&self, stack: String) {
        *self.tun_stack.write().unwrap_or_else(|p| p.into_inner()) = stack;
    }

    fn cached(&self) -> ServiceStatus {
        self.status
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    async fn refresh(&self) -> Result<ServiceStatus, ApiError> {
        let st = self.client.status().await?;
        *self.status.write().unwrap_or_else(|p| p.into_inner()) = st.clone();
        Ok(st)
    }
}

fn semantic_candidate_config_error(e: &AppError) -> SupervisorError {
    let msg = crate::redact::redact_text(&e.message, &[]);
    tracing::warn!(error = %msg, "failed to build service semantic candidate");
    SupervisorError::Config(ConfigError::InvalidSettings(
        "invalid service semantic candidate",
    ))
}

fn map_service_config_error(err: ApiError) -> SupervisorError {
    use service_ipc::ServiceErrorCode;
    if matches!(
        err.service_code(),
        Some(
            ServiceErrorCode::InvalidRequest
                | ServiceErrorCode::InvalidPath
                | ServiceErrorCode::InvalidQuery
                | ServiceErrorCode::InvalidBody
                | ServiceErrorCode::SemanticYamlTooLarge
        )
    ) {
        SupervisorError::Config(ConfigError::InvalidSettings("service candidate rejected"))
    } else {
        SupervisorError::Api(err)
    }
}

impl CoreBackend for ServiceCoreBackend {
    fn status(&self) -> CoreStatus {
        core_status_from_service(&self.cached())
    }

    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.events_rx.clone()
    }

    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let stack = self
                .tun_stack
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let semantic_yaml = crate::host_switch::generate_forward_semantic_candidate(
                &input,
                crate::host_switch::HostKind::Service,
                &stack,
            )
            .map_err(|e| semantic_candidate_config_error(&e))?;
            if let Err(err) = self.refresh().await {
                let err = AppError::from_service_api(AppErrorKind::ServiceUnavailable, &err);
                tracing::warn!(error = %err, "service status refresh before start_core failed");
            }
            let cmd = StartCoreCommand {
                operation_id: Uuid::new_v4(),
                op_seq: input.op_seq,
                semantic_yaml,
                profile_id: input.profile_id,
                source_revision: input.source_revision,
                settings_revision: input.settings_revision,
                core_settings_snapshot: crate::host_switch::to_service_core_snapshot(
                    &input.settings,
                ),
            };
            self.client
                .start_core(cmd)
                .await
                .map_err(map_service_config_error)?;
            let st = self.refresh().await?;
            Ok(core_status_from_service(&st))
        })
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let stack = self
                .tun_stack
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let semantic_yaml = crate::host_switch::generate_forward_semantic_candidate(
                &input,
                crate::host_switch::HostKind::Service,
                &stack,
            )
            .map_err(|e| semantic_candidate_config_error(&e))?;
            if let Err(err) = self.refresh().await {
                let err = AppError::from_service_api(AppErrorKind::ServiceUnavailable, &err);
                tracing::warn!(error = %err, "service status refresh before apply_config failed");
            }
            let expected = self
                .cached()
                .core_generation
                .or_else(|| self.client.transport().and_then(|t| t.core_generation()))
                .ok_or(SupervisorError::NotRunning)?;
            let cmd = ApplyConfigCommand {
                operation_id: Uuid::new_v4(),
                op_seq: input.op_seq,
                expected_core_generation: expected,
                semantic_yaml,
                profile_id: input.profile_id,
                source_revision: input.source_revision,
                settings_revision: input.settings_revision,
                core_settings_snapshot: crate::host_switch::to_service_core_snapshot(
                    &input.settings,
                ),
            };
            self.client
                .apply_config(cmd)
                .await
                .map_err(map_service_config_error)?;
            let st = self.refresh().await?;
            Ok(core_status_from_service(&st))
        })
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            self.client.restart_core().await?;
            let st = self.refresh().await?;
            Ok(core_status_from_service(&st))
        })
    }

    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            if self.cached().active_config_generation.is_none() {
                return Err(SupervisorError::NotRunning);
            }
            self.client.restart_core().await?;
            let st = self.refresh().await?;
            Ok(core_status_from_service(&st))
        })
    }

    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            self.client.stop_core().await?;
            let st = self.refresh().await?;
            Ok(core_status_from_service(&st))
        })
    }

    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            if self.keep_running_on_exit {
                self.client.close().await;
                Ok(self.status())
            } else {
                self.client.stop_core().await?;
                let st = self.refresh().await?;
                Ok(core_status_from_service(&st))
            }
        })
    }

    fn switch_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>> {
        Box::pin(async move {
            self.client.select_proxy(group, node).await?;
            let core_generation = self
                .client
                .transport()
                .and_then(|t| t.core_generation())
                .or_else(|| self.cached().core_generation)
                .ok_or(SupervisorError::NotRunning)?;
            let proxies = self.client.proxies().await?;
            Ok(SelectionOutcome {
                core_generation,
                proxies,
            })
        })
    }

    fn delay_test<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        Box::pin(async move {
            let delay_ms = self.client.node_delay(name, test_url, timeout_ms).await?;
            let core_generation = self
                .client
                .transport()
                .and_then(|t| t.core_generation())
                .or_else(|| self.cached().core_generation)
                .ok_or(SupervisorError::NotRunning)?;
            Ok(DelayOutcome {
                core_generation,
                delay_ms,
                usable: delay_ms != 0 && delay_ms < timeout_ms,
            })
        })
    }

    fn group_delay_test<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        Box::pin(async move {
            self.client
                .group_delay(group, test_url, timeout_ms)
                .await
                .map_err(SupervisorError::from)
        })
    }

    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, AppError>> {
        Box::pin(async move {
            self.client
                .proxies()
                .await
                .map_err(|e| AppError::from_service_api(AppErrorKind::CoreQueryFailed, &e))
        })
    }

    fn connections<'a>(&'a self) -> BoxFut<'a, Result<ConnectionsResponse, AppError>> {
        Box::pin(async move {
            self.client
                .connections()
                .await
                .map_err(|e| AppError::from_service_api(AppErrorKind::CoreQueryFailed, &e))
        })
    }

    fn rules<'a>(&'a self) -> BoxFut<'a, Result<RulesResponse, AppError>> {
        Box::pin(async move {
            self.client
                .rules()
                .await
                .map_err(|e| AppError::from_service_api(AppErrorKind::CoreQueryFailed, &e))
        })
    }

    fn close_connection<'a>(&'a self, id: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            self.client
                .close_connection(id)
                .await
                .map_err(|e| AppError::from_service_api(AppErrorKind::ConnectionCloseFailed, &e))
        })
    }

    fn close_all_connections<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            self.client
                .close_all_connections()
                .await
                .map_err(|e| AppError::from_service_api(AppErrorKind::ConnectionCloseFailed, &e))
        })
    }

    fn realtime_transport(&self) -> Result<LocalTransport, AppError> {
        Err(AppError::new(
            AppErrorKind::CoreNotRunning,
            "service core uses IPC realtime streams",
        ))
    }

    fn realtime_source(&self) -> Result<RealtimeTransport, AppError> {
        let st = self.cached();
        let generation = st.core_generation.ok_or_else(|| {
            AppError::new(
                AppErrorKind::CoreNotRunning,
                "service core generation is unavailable",
            )
        })?;
        let transport = self.client.transport().ok_or_else(|| {
            AppError::new(
                AppErrorKind::StreamFailed,
                "service streams are unavailable without ServiceTransport",
            )
        })?;
        Ok(RealtimeTransport::Service(
            transport.with_core_generation(generation),
        ))
    }

    fn update_service_status(&self, status: &ServiceStatus) {
        *self.status.write().unwrap_or_else(|p| p.into_inner()) = status.clone();
    }
}

struct CachedTransport {
    port: u16,
    generation: Uuid,
    transport: LocalTransport,
}

pub(crate) struct SupervisorCoreBackend {
    supervisor: CoreSupervisor,
    controller_secret: String,
    transport_cache: Mutex<Option<CachedTransport>>,
}

impl SupervisorCoreBackend {
    pub fn new(
        paths: &core_manager::AppPaths,
        options: SupervisorOptions,
    ) -> Result<Self, SupervisorError> {
        let controller_secret = options.settings.controller_secret.clone();
        let supervisor = CoreSupervisor::new(paths.clone(), options)?;
        Ok(Self {
            supervisor,
            controller_secret,
            transport_cache: Mutex::new(None),
        })
    }

    fn transport(&self) -> Result<LocalTransport, AppError> {
        let status = self.supervisor.status();
        let port = status.controller_port.ok_or_else(|| {
            AppError::new(
                AppErrorKind::CoreNotRunning,
                "mihomo controller port is not available because core is not running",
            )
        })?;
        let gen_str = match &status.state {
            CoreState::Running { core_generation }
            | CoreState::Starting { core_generation }
            | CoreState::Stopping { core_generation } => Some(core_generation.as_str()),
            CoreState::Restarting {
                core_generation, ..
            } => Some(core_generation.as_str()),
            _ => None,
        };
        let generation = gen_str
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| {
                AppError::new(
                    AppErrorKind::CoreNotRunning,
                    "mihomo core generation is unavailable because core is not running",
                )
            })?;
        let mut cache = self
            .transport_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = cache.as_ref()
            && entry.port == port
            && entry.generation == generation
        {
            return Ok(entry.transport.clone());
        }
        let transport = LocalTransport::new(port, self.controller_secret.clone())
            .map_err(|e| {
                AppError::from_api(AppErrorKind::CoreLifecycle, &e, &self.controller_secret)
            })?
            .with_core_generation(generation);
        *cache = Some(CachedTransport {
            port,
            generation,
            transport: transport.clone(),
        });
        Ok(transport)
    }
}

impl CoreBackend for SupervisorCoreBackend {
    fn status(&self) -> CoreStatus {
        self.supervisor.status()
    }

    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.supervisor.events()
    }

    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.start(input))
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.apply(input))
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.restart())
    }

    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.recover())
    }

    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.stop())
    }

    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.shutdown())
    }

    fn switch_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>> {
        Box::pin(self.supervisor.switch_node(group, node))
    }

    fn delay_test<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        Box::pin(self.supervisor.delay_test(name, test_url, timeout_ms))
    }

    fn group_delay_test<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        Box::pin(
            self.supervisor
                .group_delay_test(group, test_url, timeout_ms),
        )
    }

    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.proxies().await.map_err(|e| {
                AppError::from_api(AppErrorKind::CoreLifecycle, &e, &self.controller_secret)
            })
        })
    }

    fn connections<'a>(&'a self) -> BoxFut<'a, Result<ConnectionsResponse, AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.connections().await.map_err(|e| {
                AppError::from_api(AppErrorKind::CoreQueryFailed, &e, &self.controller_secret)
            })
        })
    }

    fn rules<'a>(&'a self) -> BoxFut<'a, Result<RulesResponse, AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.rules().await.map_err(|e| {
                AppError::from_api(AppErrorKind::CoreQueryFailed, &e, &self.controller_secret)
            })
        })
    }

    fn close_connection<'a>(&'a self, id: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.close_connection(id).await.map_err(|e| {
                AppError::from_api(
                    AppErrorKind::ConnectionCloseFailed,
                    &e,
                    &self.controller_secret,
                )
            })
        })
    }

    fn close_all_connections<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.close_all_connections().await.map_err(|e| {
                AppError::from_api(
                    AppErrorKind::ConnectionCloseFailed,
                    &e,
                    &self.controller_secret,
                )
            })
        })
    }

    fn realtime_transport(&self) -> Result<LocalTransport, AppError> {
        let status = self.supervisor.status();
        let CoreState::Running { core_generation } = &status.state else {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "realtime streams require a running mihomo core",
            ));
        };
        let gen_uuid = Uuid::parse_str(core_generation).map_err(|_| {
            AppError::new(
                AppErrorKind::CoreLifecycle,
                "running core generation is not a valid uuid",
            )
        })?;
        let transport = self.transport()?;
        Ok(transport.with_core_generation(gen_uuid))
    }
}

pub(crate) struct DynProxyBackend(pub Box<dyn ProxyBackend + Send>);

impl ProxyBackend for DynProxyBackend {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        self.0.read_snapshot()
    }

    fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> anyhow::Result<()> {
        self.0.write_value(key, value)
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        self.0.refresh()
    }
}

const REG_SZ_TYPE: u32 = 1;
const RUN_SUBKEY: &str = gpui_proxy_platform::autolaunch::RUN_KEY_PATH;

/// Extension of [`AutoLaunchBackend`] that can restore an exact prior `RunValueEntry` (including
/// its registry value type, not only REG_SZ) so post-mutation failures can roll back losslessly.
/// Plain `AutoLaunchBackend` backends passed to `with_auto_launch_backend` are adapted through
/// `write_sz_entry` (exact for REG_SZ and absence); implement and inject this trait via
/// `with_exact_auto_launch_backend` when non-REG_SZ mock restoration is needed.
pub trait AutoLaunchRestoreBackend: AutoLaunchBackend {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()>;
}

pub(crate) struct PlainAutoLaunchRestore(pub Box<dyn AutoLaunchBackend + Send>);

impl AutoLaunchBackend for PlainAutoLaunchRestore {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        self.0.read_entry(value_name)
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0.write_sz_entry(value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.0.delete_entry(value_name)
    }
}

impl AutoLaunchRestoreBackend for PlainAutoLaunchRestore {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        self.0.write_sz_entry(value_name, &entry.data)
    }
}

pub(crate) struct WindowsAutoLaunchRestoreBackend(pub WindowsAutoLaunchBackend);

impl AutoLaunchBackend for WindowsAutoLaunchRestoreBackend {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        self.0.read_entry(value_name)
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0.write_sz_entry(value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.0.delete_entry(value_name)
    }
}

impl AutoLaunchRestoreBackend for WindowsAutoLaunchRestoreBackend {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        if entry.reg_type == REG_SZ_TYPE {
            return self.0.write_sz_entry(value_name, &entry.data);
        }
        write_windows_typed_value(RUN_SUBKEY, value_name, entry)
    }
}

#[cfg(windows)]
fn write_windows_typed_value(
    subkey: &str,
    value_name: &str,
    entry: &RunValueEntry,
) -> anyhow::Result<()> {
    use std::ffi::c_void;
    use std::io;

    const KEY_SET_VALUE: u32 = 0x0002;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const HKEY_CURRENT_USER: *mut c_void = 0x8000_0001usize as *mut c_void;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: *mut c_void,
            sub_key: *const u16,
            options: u32,
            access: u32,
            result: *mut *mut c_void,
        ) -> i32;
        fn RegSetValueExW(
            hkey: *mut c_void,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            data_len: u32,
        ) -> i32;
        fn RegCloseKey(hkey: *mut c_void) -> i32;
    }

    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let name_w: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut units: Vec<u16> = entry.data.encode_utf16().collect();
    if units.last().copied() != Some(0) {
        units.push(0);
    }
    let mut bytes: Vec<u8> = Vec::with_capacity(units.len() * 2);
    for unit in &units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let data_len = u32::try_from(bytes.len())?;

    // SAFETY: subkey_w, name_w and bytes are NUL-terminated/live buffers outliving the block; handle
    // receives a registry key handle from RegOpenKeyExW with KEY_SET_VALUE access, and that exact
    // handle is closed once via RegCloseKey after RegSetValueExW (never reused after close).
    unsafe {
        let mut handle: *mut c_void = std::ptr::null_mut();
        let open_rc = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut handle,
        );
        if open_rc == ERROR_FILE_NOT_FOUND {
            return Err(anyhow::anyhow!(
                "HKCU auto-launch Run key does not exist for exact rollback"
            ));
        }
        if open_rc != ERROR_SUCCESS || handle.is_null() {
            return Err(io::Error::from_raw_os_error(open_rc).into());
        }
        let rc = RegSetValueExW(
            handle,
            name_w.as_ptr(),
            0,
            entry.reg_type,
            bytes.as_ptr(),
            data_len,
        );
        let _ = RegCloseKey(handle);
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc).into());
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn write_windows_typed_value(
    _subkey: &str,
    _value_name: &str,
    _entry: &RunValueEntry,
) -> anyhow::Result<()> {
    anyhow::bail!("typed registry rollback is only supported on Windows")
}

#[derive(Clone)]
pub(crate) struct SharedAutoLaunchBackend(pub Arc<Mutex<Box<dyn AutoLaunchRestoreBackend + Send>>>);

impl AutoLaunchBackend for SharedAutoLaunchBackend {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .read_entry(value_name)
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_sz_entry(value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delete_entry(value_name)
    }
}

#[derive(Clone)]
pub(crate) struct SharedDeepLinkBackend(pub Arc<Mutex<Box<dyn DeepLinkBackend + Send>>>);

impl DeepLinkBackend for SharedDeepLinkBackend {
    fn read_value(
        &mut self,
        subkey: &str,
        value_name: &str,
    ) -> anyhow::Result<Option<DeepLinkValue>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .read_value(subkey, value_name)
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_sz_value(subkey, value_name, data)
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delete_value(subkey, value_name)
    }

    fn delete_key_if_empty(&mut self, subkey: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delete_key_if_empty(subkey)
    }
}

pub(crate) fn status_core_generation(status: &CoreStatus) -> Option<String> {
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
