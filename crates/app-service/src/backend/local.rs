use super::*;

pub struct CachedTransport {
    pub port: u16,
    pub generation: Uuid,
    pub transport: LocalTransport,
}

pub struct SupervisorCoreBackend {
    pub supervisor: CoreSupervisor,
    pub controller_secret: String,
    pub transport_cache: Mutex<Option<CachedTransport>>,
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
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            self.supervisor
                .start(input)
                .await
                .map_err(CandidateBackendError::rejected)
        })
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            self.supervisor
                .apply(input)
                .await
                .map_err(CandidateBackendError::rejected)
        })
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.restart())
    }

    fn apply_geo_bundle<'a>(
        &'a self,
        request: GeoLocalApplyRequest,
        cancel: CancellationToken,
    ) -> BoxFut<'a, Result<GeoLocalBundleReport, GeoBundleFailure>> {
        Box::pin(async move { self.supervisor.apply_geo_bundle(request, cancel).await })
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

    fn delay_test_with_expected<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
        expected_status: Option<&'a str>,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        Box::pin(self.supervisor.delay_test_with_expected(
            name,
            test_url,
            timeout_ms,
            expected_status,
        ))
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

    fn group_delay_test_with_expected<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
        expected_status: Option<&'a str>,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        Box::pin(self.supervisor.group_delay_test_with_expected(
            group,
            test_url,
            timeout_ms,
            expected_status,
        ))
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

    fn proxy_providers<'a>(&'a self) -> BoxFut<'a, Result<ProxyProvidersResponse, AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.proxy_providers().await.map_err(|e| {
                AppError::from_api(AppErrorKind::CoreQueryFailed, &e, &self.controller_secret)
            })
        })
    }

    fn rule_providers<'a>(&'a self) -> BoxFut<'a, Result<RuleProvidersResponse, AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.rule_providers().await.map_err(|e| {
                if matches!(e.status(), Some(405 | 501)) {
                    map_local_provider_error(
                        e,
                        &self.controller_secret,
                        "规则集合查询不被当前内核支持",
                    )
                } else {
                    AppError::from_api(AppErrorKind::CoreQueryFailed, &e, &self.controller_secret)
                }
            })
        })
    }

    fn update_proxy_provider<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.update_proxy_provider(name).await.map_err(|e| {
                map_local_provider_error(e, &self.controller_secret, "代理集合刷新不被当前内核支持")
            })
        })
    }

    fn update_rule_provider<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.update_rule_provider(name).await.map_err(|e| {
                map_local_provider_error(
                    e,
                    &self.controller_secret,
                    "规则集合刷新不被当前内核或服务接口支持",
                )
            })
        })
    }

    fn proxy_provider_healthcheck<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport
                .proxy_provider_healthcheck(name)
                .await
                .map_err(|e| {
                    map_local_provider_error(
                        e,
                        &self.controller_secret,
                        "代理集合健康检查不被当前内核支持",
                    )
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

    fn flush_fake_ip_cache<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport
                .flush_fake_ip_cache()
                .await
                .map_err(|e| map_local_fake_ip_flush_error(e, &self.controller_secret))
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
