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
use gpui_proxy_platform::autolaunch::{AutoLaunchBackend, RunValueEntry};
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

async fn build_service_semantic_yaml(
    input: CandidateInput,
    tun_stack: String,
) -> Result<String, SupervisorError> {
    tokio::task::spawn_blocking(move || {
        crate::host_switch::generate_forward_semantic_candidate(
            &input,
            crate::host_switch::HostKind::Service,
            &tun_stack,
        )
    })
    .await
    .map_err(|err| {
        tracing::warn!(error = %err, "service semantic candidate generation task failed");
        SupervisorError::ChannelClosed
    })?
    .map_err(|e| semantic_candidate_config_error(&e))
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
            let semantic_yaml = build_service_semantic_yaml(input.clone(), stack).await?;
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
            let semantic_yaml = build_service_semantic_yaml(input.clone(), stack).await?;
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

/// Extension of [`AutoLaunchBackend`] that can restore an exact prior `RunValueEntry` (including
/// its registry value type, not only REG_SZ) so post-mutation failures can roll back losslessly.
/// Plain `AutoLaunchBackend` backends passed to `with_auto_launch_backend` delegate through
/// `AutoLaunchBackend::restore_entry`; implement and inject this trait via
/// `with_exact_auto_launch_backend` when specialized mock restoration is needed.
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

    fn restore_entry(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        self.0.restore_entry(value_name, entry)
    }
}

impl AutoLaunchRestoreBackend for PlainAutoLaunchRestore {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        self.0.restore_entry(value_name, entry)
    }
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

#[cfg(test)]
mod service_yaml_offload_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::{oneshot, watch};

    struct GateServiceClient {
        status: ServiceStatus,
        status_calls: AtomicUsize,
        start_calls: AtomicUsize,
        apply_calls: AtomicUsize,
        last_semantic_bytes: AtomicUsize,
        ticks: Arc<AtomicUsize>,
        ticks_at_first_status: Arc<AtomicUsize>,
        first_status_tx: std::sync::Mutex<Option<oneshot::Sender<()>>>,
        release_rx: watch::Receiver<bool>,
    }

    impl ServiceClient for GateServiceClient {
        fn status(&self) -> ServiceFut<'_, ServiceStatus> {
            let idx = self.status_calls.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                self.ticks_at_first_status
                    .store(self.ticks.load(Ordering::SeqCst), Ordering::SeqCst);
                if let Some(tx) = self
                    .first_status_tx
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
                {
                    let _ = tx.send(());
                }
            }
            let mut release_rx = self.release_rx.clone();
            let st = self.status.clone();
            Box::pin(async move {
                while !*release_rx.borrow_and_update() {
                    if release_rx.changed().await.is_err() {
                        break;
                    }
                }
                Ok(st)
            })
        }

        fn operation_status(&self, _: Uuid) -> ServiceFut<'_, OperationStatusReport> {
            Box::pin(async { Err(ApiError::new(ApiErrorKind::Timeout)) })
        }

        fn start_core(&self, cmd: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            self.last_semantic_bytes
                .store(cmd.semantic_yaml.len(), Ordering::SeqCst);
            let gen_id = self.status.core_generation.unwrap_or_else(Uuid::new_v4);
            Box::pin(async move {
                Ok(StartCoreResult {
                    core_generation: gen_id,
                    config_generation: Uuid::new_v4(),
                    already_running: false,
                })
            })
        }

        fn apply_config(&self, cmd: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
            self.apply_calls.fetch_add(1, Ordering::SeqCst);
            self.last_semantic_bytes
                .store(cmd.semantic_yaml.len(), Ordering::SeqCst);
            let gen_id = self.status.core_generation.unwrap_or_else(Uuid::new_v4);
            Box::pin(async move {
                Ok(ApplyConfigResult {
                    core_generation: gen_id,
                    config_generation: Uuid::new_v4(),
                })
            })
        }

        fn stop_core(&self) -> ServiceUnitFut<'_> {
            Box::pin(async { Ok(()) })
        }

        fn restart_core(&self) -> ServiceUnitFut<'_> {
            Box::pin(async { Ok(()) })
        }
    }

    fn large_candidate_input() -> CandidateInput {
        let mut source = String::with_capacity(700_000);
        source.push_str("proxies:\n");
        for i in 0..12_000 {
            source.push_str(&format!("  - {{name: node-{i}, type: direct}}\n"));
        }
        source.push_str("proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n");
        for i in 0..12_000 {
            source.push_str(&format!("      - node-{i}\n"));
        }
        source.push_str("rules:\n");
        for i in 0..4_000 {
            source.push_str(&format!("  - DOMAIN-SUFFIX,example{i}.com,Proxy\n"));
        }
        source.push_str("  - MATCH,Proxy\n");

        CandidateInput {
            source_yaml: Some(source),
            merge_yaml: Some("rules:\n  - MATCH,Proxy\n".to_string()),
            settings: core_manager::settings::CoreSettingsSnapshot {
                mixed_port: 7890,
                controller_port: 19090,
                allow_lan: false,
                mode: "rule".to_string(),
                log_level: "info".to_string(),
            },
            profile_id: Some(Uuid::new_v4().to_string()),
            source_revision: Some(Uuid::new_v4().to_string()),
            settings_revision: 1,
            op_seq: 7,
        }
    }

    fn initial_status(gen_id: Uuid) -> ServiceStatus {
        ServiceStatus {
            state: service_ipc::ServiceCoreState::Running,
            desired_running: true,
            core_generation: Some(gen_id),
            pid: Some(4242),
            ..ServiceStatus::default()
        }
    }

    struct CaseEnv {
        backend: Arc<ServiceCoreBackend>,
        client: Arc<GateServiceClient>,
        release_tx: watch::Sender<bool>,
        first_status_rx: oneshot::Receiver<()>,
        ticks: Arc<AtomicUsize>,
        ticker: tokio::task::JoinHandle<()>,
    }

    fn setup_case() -> CaseEnv {
        let (release_tx, release_rx) = watch::channel(false);
        let (first_tx, first_status_rx) = oneshot::channel();
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_for_ticker = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1)).await;
                ticks_for_ticker.fetch_add(1, Ordering::SeqCst);
            }
        });
        let gen_id = Uuid::new_v4();
        let st = initial_status(gen_id);
        let client = Arc::new(GateServiceClient {
            status: st.clone(),
            status_calls: AtomicUsize::new(0),
            start_calls: AtomicUsize::new(0),
            apply_calls: AtomicUsize::new(0),
            last_semantic_bytes: AtomicUsize::new(0),
            ticks: ticks.clone(),
            ticks_at_first_status: Arc::new(AtomicUsize::new(0)),
            first_status_tx: std::sync::Mutex::new(Some(first_tx)),
            release_rx,
        });
        let backend = Arc::new(ServiceCoreBackend::new(
            client.clone(),
            st,
            "mixed".to_string(),
            true,
        ));
        CaseEnv {
            backend,
            client,
            release_tx,
            first_status_rx,
            ticks,
            ticker,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn service_backend_start_and_apply_generate_yaml_without_blocking_worker() {
        // Start path on single Tokio worker: concurrent timer ticks during large YAML merge.
        let env = setup_case();
        let input = large_candidate_input();
        let h = {
            let b = env.backend.clone();
            tokio::spawn(async move { b.start(input).await })
        };
        tokio::time::timeout(Duration::from_secs(30), env.first_status_rx)
            .await
            .expect("start reached service status query after candidate generation")
            .unwrap();
        let ticks_at_gen_done = env.client.ticks_at_first_status.load(Ordering::SeqCst);
        assert!(
            ticks_at_gen_done >= 5,
            "expected concurrent Tokio timer ticks during service start YAML merge; got {ticks_at_gen_done}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            env.ticks.load(Ordering::SeqCst) > ticks_at_gen_done,
            "concurrent runtime tasks continue while service start awaits client"
        );
        env.release_tx.send(true).unwrap();
        let start_res = tokio::time::timeout(Duration::from_secs(10), h)
            .await
            .expect("start completed after releasing gate")
            .unwrap();
        assert!(start_res.is_ok(), "service start succeeded: {start_res:?}");
        assert_eq!(env.client.start_calls.load(Ordering::SeqCst), 1);
        assert!(env.client.last_semantic_bytes.load(Ordering::SeqCst) > 0);
        env.ticker.abort();

        // Apply path on single Tokio worker.
        let env = setup_case();
        let input = large_candidate_input();
        let h = {
            let b = env.backend.clone();
            tokio::spawn(async move { b.apply(input).await })
        };
        tokio::time::timeout(Duration::from_secs(30), env.first_status_rx)
            .await
            .expect("apply reached service status query after candidate generation")
            .unwrap();
        let ticks_at_gen_done = env.client.ticks_at_first_status.load(Ordering::SeqCst);
        assert!(
            ticks_at_gen_done >= 5,
            "expected concurrent Tokio timer ticks during service apply YAML merge; got {ticks_at_gen_done}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            env.ticks.load(Ordering::SeqCst) > ticks_at_gen_done,
            "concurrent runtime tasks continue while service apply awaits client"
        );
        env.release_tx.send(true).unwrap();
        let apply_res = tokio::time::timeout(Duration::from_secs(10), h)
            .await
            .expect("apply completed after releasing gate")
            .unwrap();
        assert!(apply_res.is_ok(), "service apply succeeded: {apply_res:?}");
        assert_eq!(env.client.apply_calls.load(Ordering::SeqCst), 1);
        assert!(env.client.last_semantic_bytes.load(Ordering::SeqCst) > 0);
        env.ticker.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_backend_candidate_error_mapping_preserved_and_generated_once() {
        let (_tx, rx) = watch::channel(false);
        let (first_tx, _first_rx) = oneshot::channel();
        let gen_id = Uuid::new_v4();
        let client = Arc::new(GateServiceClient {
            status: initial_status(gen_id),
            status_calls: AtomicUsize::new(0),
            start_calls: AtomicUsize::new(0),
            apply_calls: AtomicUsize::new(0),
            last_semantic_bytes: AtomicUsize::new(0),
            ticks: Arc::new(AtomicUsize::new(0)),
            ticks_at_first_status: Arc::new(AtomicUsize::new(0)),
            first_status_tx: std::sync::Mutex::new(Some(first_tx)),
            release_rx: rx,
        });
        drop(_tx);
        let backend = ServiceCoreBackend::new(
            client.clone(),
            initial_status(gen_id),
            "mixed".to_string(),
            true,
        );
        let mut bad = large_candidate_input();
        bad.source_yaml = Some("tun: [unclosed\n".to_string());

        let err1 = backend.start(bad.clone()).await.unwrap_err();
        assert!(
            matches!(
                err1,
                SupervisorError::Config(ConfigError::InvalidSettings(
                    "invalid service semantic candidate"
                ))
            ),
            "start error mapping preserved: {err1:?}"
        );
        assert_eq!(
            AppError::from_supervisor(&err1, "").kind,
            AppErrorKind::CoreConfigRejected
        );

        let err2 = backend.apply(bad).await.unwrap_err();
        assert!(
            matches!(
                err2,
                SupervisorError::Config(ConfigError::InvalidSettings(
                    "invalid service semantic candidate"
                ))
            ),
            "apply error mapping preserved: {err2:?}"
        );
        assert_eq!(
            AppError::from_supervisor(&err2, "").kind,
            AppErrorKind::CoreConfigRejected
        );
        assert_eq!(
            client.status_calls.load(Ordering::SeqCst),
            0,
            "invalid candidate never triggers service status refresh"
        );
        assert_eq!(client.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(client.apply_calls.load(Ordering::SeqCst), 0);
    }
}
