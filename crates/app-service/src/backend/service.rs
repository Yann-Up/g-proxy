use super::*;

pub fn unavailable_transport_error() -> ApiError {
    ApiError::new(ApiErrorKind::Transport {
        detail: "service transport is not available for this client".to_string(),
    })
}

pub struct ServiceTransportClient {
    pub transport: ServiceTransport,
}

impl ServiceTransportClient {
    pub fn new(transport: ServiceTransport) -> Self {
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

    fn geo_status(&self) -> ServiceFut<'_, GeoStatusResult> {
        Box::pin(async move { self.transport.geo_status().await })
    }

    fn apply_geo_update(&self, cmd: ApplyGeoUpdateCommand) -> ServiceFut<'_, ApplyGeoUpdateResult> {
        Box::pin(async move { self.transport.apply_geo_update(cmd).await })
    }

    fn list_uwp_loopback(&self) -> ServiceFut<'_, ListUwpLoopbackResult> {
        Box::pin(async move { super::uwp_ipc::list_uwp_loopback_via_pipe(&self.transport).await })
    }

    fn set_uwp_loopback_exemption(
        &self,
        cmd: SetUwpLoopbackCommand,
    ) -> ServiceFut<'_, SetUwpLoopbackResult> {
        Box::pin(
            async move { super::uwp_ipc::set_uwp_loopback_via_pipe(&self.transport, cmd).await },
        )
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

    fn flush_fake_ip_cache(&self) -> ServiceUnitFut<'_> {
        Box::pin(async move { self.transport.flush_fake_ip_cache().await })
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

pub fn service_client_from_transport(transport: ServiceTransport) -> Arc<dyn ServiceClient> {
    Arc::new(ServiceTransportClient::new(transport))
}

pub fn core_status_from_service(st: &ServiceStatus) -> CoreStatus {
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

pub struct ServiceCoreBackend {
    pub client: Arc<dyn ServiceClient>,
    pub status: RwLock<ServiceStatus>,
    pub events_rx: async_channel::Receiver<CoreRuntimeEvent>,
    pub _events_tx: async_channel::Sender<CoreRuntimeEvent>,
    pub tun_stack: RwLock<String>,
    pub keep_running_on_exit: bool,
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

    pub fn cached(&self) -> ServiceStatus {
        self.status
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub async fn refresh(&self) -> Result<ServiceStatus, ApiError> {
        let st = self.client.status().await?;
        *self.status.write().unwrap_or_else(|p| p.into_inner()) = st.clone();
        Ok(st)
    }
}

pub fn semantic_candidate_config_error(e: &AppError) -> SupervisorError {
    let msg = crate::redact::redact_text(&e.message, &[]);
    tracing::warn!(error = %msg, "failed to build service semantic candidate");
    SupervisorError::Config(ConfigError::InvalidSettings(
        "invalid service semantic candidate",
    ))
}

pub async fn build_service_semantic_yaml(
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

fn service_candidate_error_disposition(err: &ApiError) -> CandidateCommitState {
    use service_ipc::ServiceErrorCode;
    if let Some(code) = err.service_code() {
        return match code {
            ServiceErrorCode::InvalidRequest
            | ServiceErrorCode::SemanticYamlTooLarge
            | ServiceErrorCode::FrameTooLarge
            | ServiceErrorCode::RouteDenied
            | ServiceErrorCode::MethodDenied
            | ServiceErrorCode::InvalidPath
            | ServiceErrorCode::InvalidQuery
            | ServiceErrorCode::InvalidBody
            | ServiceErrorCode::StaleOperation
            | ServiceErrorCode::IdempotencyConflict
            | ServiceErrorCode::AlreadyRunning
            | ServiceErrorCode::CoreGenerationMismatch
            | ServiceErrorCode::CoreNotRunning
            | ServiceErrorCode::InvalidStream
            | ServiceErrorCode::StreamNotFound => CandidateCommitState::Rejected,
            ServiceErrorCode::AccessDenied
            | ServiceErrorCode::ElevationRequired
            | ServiceErrorCode::UwpContainerNotFound => CandidateCommitState::Rejected,
            ServiceErrorCode::Timeout
            | ServiceErrorCode::Overloaded
            | ServiceErrorCode::ServiceStopping
            | ServiceErrorCode::Internal => CandidateCommitState::Uncertain,
        };
    }
    match &err.kind {
        ApiErrorKind::HttpStatus { status, .. } if (400..500).contains(status) => {
            CandidateCommitState::Rejected
        }
        _ => CandidateCommitState::Uncertain,
    }
}

pub fn map_service_config_error(err: ApiError) -> SupervisorError {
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
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            let stack = self
                .tun_stack
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let semantic_yaml = build_service_semantic_yaml(input.clone(), stack)
                .await
                .map_err(CandidateBackendError::rejected)?;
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
                .map_err(|err| CandidateBackendError {
                    commit: service_candidate_error_disposition(&err),
                    source: map_service_config_error(err),
                })?;
            let st = self.refresh().await.map_err(|err| CandidateBackendError {
                commit: CandidateCommitState::Committed,
                source: SupervisorError::Api(err),
            })?;
            Ok(core_status_from_service(&st))
        })
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, CandidateBackendError>> {
        Box::pin(async move {
            let stack = self
                .tun_stack
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let semantic_yaml = build_service_semantic_yaml(input.clone(), stack)
                .await
                .map_err(CandidateBackendError::rejected)?;
            if let Err(err) = self.refresh().await {
                let err = AppError::from_service_api(AppErrorKind::ServiceUnavailable, &err);
                tracing::warn!(error = %err, "service status refresh before apply_config failed");
            }
            let expected = self
                .cached()
                .core_generation
                .or_else(|| self.client.transport().and_then(|t| t.core_generation()))
                .ok_or_else(|| CandidateBackendError::rejected(SupervisorError::NotRunning))?;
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
                .map_err(|err| CandidateBackendError {
                    commit: service_candidate_error_disposition(&err),
                    source: map_service_config_error(err),
                })?;
            let st = self.refresh().await.map_err(|err| CandidateBackendError {
                commit: CandidateCommitState::Committed,
                source: SupervisorError::Api(err),
            })?;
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
        self.delay_test_with_expected(name, test_url, timeout_ms, None)
    }

    fn delay_test_with_expected<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
        expected_status: Option<&'a str>,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        Box::pin(async move {
            let delay_ms = self
                .client
                .node_delay_with_expected(name, test_url, timeout_ms, expected_status)
                .await?;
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
        self.group_delay_test_with_expected(group, test_url, timeout_ms, None)
    }

    fn group_delay_test_with_expected<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
        expected_status: Option<&'a str>,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        Box::pin(async move {
            self.client
                .group_delay_with_expected(group, test_url, timeout_ms, expected_status)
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

    fn proxy_providers<'a>(&'a self) -> BoxFut<'a, Result<ProxyProvidersResponse, AppError>> {
        Box::pin(async move {
            self.client
                .proxy_providers()
                .await
                .map_err(|e| map_service_provider_error(e, "代理集合查询不被当前服务接口支持"))
        })
    }

    fn rule_providers<'a>(&'a self) -> BoxFut<'a, Result<RuleProvidersResponse, AppError>> {
        Box::pin(async move {
            self.client.rule_providers().await.map_err(|e| {
                map_service_provider_error(e, "规则集合查询被当前服务接口策略拒绝（不支持该能力）")
            })
        })
    }

    fn update_proxy_provider<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            self.client
                .update_proxy_provider(name)
                .await
                .map_err(|e| map_service_provider_error(e, "代理集合刷新不被当前服务接口支持"))
        })
    }

    fn update_rule_provider<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            self.client.update_rule_provider(name).await.map_err(|e| {
                map_service_provider_error(e, "规则集合刷新被当前服务接口策略拒绝（不支持该能力）")
            })
        })
    }

    fn proxy_provider_healthcheck<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            self.client
                .proxy_provider_healthcheck(name)
                .await
                .map_err(|e| map_service_provider_error(e, "代理集合健康检查不被当前服务接口支持"))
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

    fn flush_fake_ip_cache<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            self.client
                .flush_fake_ip_cache()
                .await
                .map_err(map_service_fake_ip_flush_error)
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
