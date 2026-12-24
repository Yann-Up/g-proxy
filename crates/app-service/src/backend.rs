use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use core_api::{LocalTransport, ProxiesResponse};
use core_manager::CoreStatus;
use core_manager::SupervisorError;
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreState, CoreSupervisor, DelayOutcome, SelectionOutcome,
    SupervisorOptions,
};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};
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
            .unwrap_or_else(Uuid::new_v4);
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
