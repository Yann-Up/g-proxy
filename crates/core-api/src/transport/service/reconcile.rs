use super::*;
use crate::transport::limits::delay_ipc_timeout;
use crate::transport::service::connection::Connection;
use crate::transport::service::connection::result_matches_command;

pub(super) enum ReconcileOutcome {
    Resolved(Result<ServiceResult, ApiError>),
    NotFound { highest_received_op_seq: u64 },
    Exhausted,
}

impl ServiceTransport {
    pub(super) async fn resolve_core_generation(&self) -> Result<Uuid, ApiError> {
        if let Some(g) = self.core_generation() {
            return Ok(g);
        }
        let st = self.status().await?;
        if st.state == ServiceCoreState::Running
            && let Some(g) = st.core_generation
        {
            self.set_core_generation(Some(g));
            return Ok(g);
        }
        Err(self.tag(
            ApiError::new(ApiErrorKind::Service {
                code: ServiceErrorCode::CoreNotRunning,
                message: "service core is not running".to_string(),
            }),
            st.core_generation,
        ))
    }

    /// Executes a core HTTP request through the journaled service channel.
    ///
    /// `cmd.op_seq == 0` allocates a sequence number from the transport watermark (kept above server
    /// `highest_received_op_seq` observed via status/journal responses). Non-zero `cmd.op_seq` is sent
    /// as-is for explicit idempotent replay. `StaleOperation` rejections refresh the watermark and
    /// re-submit with a fresh `op_seq` without consuming `MAX_JOURNALED_RETRIES`; timeout/disconnect
    /// retries run only after `operation_status` confirms `NotFound` and use a fresh `op_seq`.
    pub async fn core_request(
        &self,
        cmd: CoreRequestCommand,
    ) -> Result<CoreResponseResult, ApiError> {
        self.run_core_command(cmd, self.inner.options.request_timeout)
            .await
    }

    pub(super) async fn run_core_command(
        &self,
        mut cmd: CoreRequestCommand,
        timeout_dur: Duration,
    ) -> Result<CoreResponseResult, ApiError> {
        if cmd.core_generation.is_nil() {
            cmd.core_generation = self.resolve_core_generation().await?;
        }
        if cmd.operation_id.is_nil() {
            cmd.operation_id = Uuid::new_v4();
        }
        let validated = service_ipc::validate_core_request(&cmd)
            .map_err(|e| self.map_service_error(e, Some(cmd.core_generation), None))?;
        cmd.path = validated.path;
        cmd.query = validated.query;
        cmd.body = validated.body;
        let core_gen = cmd.core_generation;
        let res = self
            .execute_tracked(ServiceCommand::CoreRequest(cmd), timeout_dur)
            .await
            .map_err(|e| self.tag(e, Some(core_gen)))?;
        match res {
            ServiceResult::CoreRequest(r) => Ok(r),
            _ => Err(self.invalid_response("expected core_request result", Some(core_gen))),
        }
    }

    pub(super) async fn core_call(
        &self,
        core_gen: Uuid,
        method: CoreMethod,
        path: String,
        query: &str,
        body: Option<Value>,
        timeout_override: Option<Duration>,
    ) -> Result<CoreResponseResult, ApiError> {
        let cmd = CoreRequestCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 0,
            core_generation: core_gen,
            method,
            path,
            query: query.trim_start_matches('?').to_string(),
            body,
        };
        let res = self
            .run_core_command(
                cmd,
                timeout_override.unwrap_or(self.inner.options.request_timeout),
            )
            .await?;
        if !(200..300).contains(&res.status) {
            let message = http_error_message(res.body.as_ref());
            return Err(ApiError::new(ApiErrorKind::HttpStatus {
                status: res.status,
                message,
            })
            .with_core_generation(core_gen));
        }
        Ok(res)
    }

    pub(super) async fn core_json<T: DeserializeOwned>(
        &self,
        method: CoreMethod,
        path: String,
        query: &str,
        body: Option<Value>,
        timeout_override: Option<Duration>,
    ) -> Result<T, ApiError> {
        let core_gen = self.resolve_core_generation().await?;
        let res = self
            .core_call(core_gen, method, path, query, body, timeout_override)
            .await?;
        decode_core_body(res.body, Some(core_gen))
    }

    pub(super) async fn core_status_call(
        &self,
        method: CoreMethod,
        path: String,
        body: Option<Value>,
    ) -> Result<(), ApiError> {
        let core_gen = self.resolve_core_generation().await?;
        self.core_call(core_gen, method, path, "", body, None)
            .await
            .map(|_| ())
    }

    pub(super) async fn execute_tracked(
        &self,
        command: ServiceCommand,
        timeout_dur: Duration,
    ) -> Result<ServiceResult, ApiError> {
        let Some(op_id) = command.operation_id() else {
            return Err(invalid_config("journaled command requires operation_id"));
        };
        let is_journaled = command.op_seq().is_some();
        let mut explicit_seq = command.op_seq().filter(|s| *s != 0);
        let mut stale_retries = 0u32;
        let mut transport_retries = 0u32;
        let mut broken: Option<Arc<Connection>> = None;

        loop {
            let conn = match self.get_connection(broken.as_ref()).await {
                Ok(c) => c,
                Err(e) => {
                    if transport_retries < MAX_JOURNALED_RETRIES {
                        transport_retries += 1;
                        broken = None;
                        continue;
                    }
                    return Err(self.tag(e, None));
                }
            };
            let round = match self
                .roundtrip_on_conn(&conn, &command, timeout_dur, explicit_seq)
                .await
            {
                Ok(env) => {
                    if env.result.as_ref().is_some_and(|r| {
                        !matches!(r, ServiceResult::OperationStatus(_))
                            && !result_matches_command(&command, r)
                    }) {
                        conn.close();
                        Err(RtError::Protocol)
                    } else {
                        Ok(env)
                    }
                }
                other => other,
            };
            match round {
                Ok(env) => match env.into_result() {
                    Ok(ServiceResult::OperationStatus(report)) => {
                        self.bump_op_watermark(report.highest_received_op_seq);
                        return self.reconcile_from_report(op_id, report, timeout_dur).await;
                    }
                    Ok(result) => return Ok(result),
                    Err(err) => {
                        if err.code == ServiceErrorCode::StaleOperation && is_journaled {
                            if stale_retries >= MAX_STALE_OP_RETRIES {
                                return Err(self.map_service_error(err, None, Some(&command)));
                            }
                            stale_retries += 1;
                            if let Some(st) = &err.status {
                                self.bump_op_watermark(st.highest_received_op_seq);
                            }
                            broken = if conn.is_closed() { Some(conn) } else { None };
                            // StaleOperation rejects before journal admission. Confirm NotFound
                            // when possible and re-submit with a freshly allocated sequence
                            // number without consuming MAX_JOURNALED_RETRIES.
                            match self.operation_status(op_id).await {
                                Ok(report) if report.state == OperationState::NotFound => {
                                    self.bump_op_watermark(report.highest_received_op_seq);
                                }
                                Ok(report) => {
                                    self.bump_op_watermark(report.highest_received_op_seq);
                                    return self
                                        .reconcile_from_report(op_id, report, timeout_dur)
                                        .await;
                                }
                                Err(_) => {}
                            }
                            explicit_seq = None;
                            continue;
                        }
                        return Err(self.map_service_error(err, None, Some(&command)));
                    }
                },
                Err(RtError::Service(e)) => {
                    return Err(self.map_service_error(e, None, Some(&command)));
                }
                Err(RtError::Api(e)) => return Err(self.tag(e, None)),
                Err(RtError::Timeout | RtError::Disconnected | RtError::Protocol) => {
                    if conn.is_closed() {
                        broken = Some(conn.clone());
                    } else {
                        broken = None;
                    }
                    let outcome = self.reconcile_bounded(op_id).await;
                    match outcome {
                        ReconcileOutcome::Resolved(Ok(result)) => return Ok(result),
                        ReconcileOutcome::Resolved(Err(err)) => return Err(err),
                        ReconcileOutcome::NotFound {
                            highest_received_op_seq,
                        } => {
                            self.bump_op_watermark(highest_received_op_seq);
                            if transport_retries < MAX_JOURNALED_RETRIES {
                                transport_retries += 1;
                                explicit_seq = None;
                                continue;
                            }
                        }
                        ReconcileOutcome::Exhausted => {}
                    }
                    return Err(self.tag(ApiError::new(ApiErrorKind::Timeout), None));
                }
            }
        }
    }

    pub(super) fn bump_op_watermark(&self, highest_received_op_seq: u64) {
        self.inner
            .next_op_seq
            .fetch_max(highest_received_op_seq.saturating_add(1), Ordering::Relaxed);
    }

    pub(super) async fn reconcile_from_report(
        &self,
        op_id: Uuid,
        report: OperationStatusReport,
        timeout_dur: Duration,
    ) -> Result<ServiceResult, ApiError> {
        match self.classify_report(op_id, report) {
            Some(ReconcileOutcome::Resolved(r)) => r,
            Some(ReconcileOutcome::NotFound { .. }) | Some(ReconcileOutcome::Exhausted) | None => {
                let budget = self
                    .inner
                    .options
                    .reconcile_timeout
                    .min(timeout_dur)
                    .max(Duration::from_millis(200));
                match self.run_reconcile_loop(op_id, budget).await {
                    ReconcileOutcome::Resolved(r) => r,
                    _ => Err(self.tag(ApiError::new(ApiErrorKind::Timeout), None)),
                }
            }
        }
    }

    pub(super) async fn reconcile_bounded(&self, op_id: Uuid) -> ReconcileOutcome {
        let budget = self.inner.options.reconcile_timeout;
        tokio::time::timeout(budget, self.run_reconcile_loop(op_id, budget))
            .await
            .unwrap_or(ReconcileOutcome::Exhausted)
    }

    pub(super) async fn run_reconcile_loop(
        &self,
        operation_id: Uuid,
        budget: Duration,
    ) -> ReconcileOutcome {
        let deadline = tokio::time::Instant::now() + budget;
        let mut broken: Option<Arc<Connection>> = None;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return ReconcileOutcome::Exhausted;
            }
            let remaining = deadline.saturating_duration_since(now);
            let attempt_timeout = self
                .inner
                .options
                .request_timeout
                .min(Duration::from_secs(3))
                .min(remaining)
                .max(Duration::from_millis(10));

            let query = ServiceCommand::OperationStatus { operation_id };
            let fetched: Result<OperationStatusReport, ApiError> = match self
                .get_connection(broken.as_ref())
                .await
            {
                Ok(conn) => match self
                    .roundtrip_on_conn(&conn, &query, attempt_timeout, None)
                    .await
                {
                    Ok(env) => match env.into_result() {
                        Ok(ServiceResult::OperationStatus(report)) => Ok(report),
                        Ok(_) => Err(self.invalid_response(
                            "expected operation_status result during reconciliation",
                            None,
                        )),
                        Err(e) => Err(self.map_service_error(e, None, Some(&query))),
                    },
                    Err(RtError::Timeout) => Err(ApiError::new(ApiErrorKind::Timeout)),
                    Err(RtError::Disconnected | RtError::Protocol) => {
                        conn.close();
                        broken = Some(conn);
                        Err(ApiError::new(ApiErrorKind::Transport {
                            detail: "disconnected during operation_status reconciliation"
                                .to_string(),
                        }))
                    }
                    Err(RtError::Service(e)) => Err(self.map_service_error(e, None, Some(&query))),
                    Err(RtError::Api(e)) => Err(e),
                },
                Err(e) => Err(e),
            };

            match fetched {
                Ok(report) => {
                    if report.operation_id != operation_id {
                        return ReconcileOutcome::Resolved(Err(self.invalid_response(
                            "operation_status response operation_id mismatch",
                            None,
                        )));
                    }
                    self.bump_op_watermark(report.highest_received_op_seq);
                    if let Some(outcome) = self.classify_report(operation_id, report) {
                        return outcome;
                    }
                }
                Err(err) => {
                    if err.service_code() == Some(ServiceErrorCode::InvalidRequest) {
                        return ReconcileOutcome::Resolved(Err(err));
                    }
                }
            }

            let sleep_for = RECONCILE_POLL_INTERVAL
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            if !sleep_for.is_zero() {
                tokio::time::sleep(sleep_for).await;
            }
        }
    }

    pub(super) fn classify_report(
        &self,
        operation_id: Uuid,
        report: OperationStatusReport,
    ) -> Option<ReconcileOutcome> {
        if report.operation_id != operation_id {
            return Some(ReconcileOutcome::Resolved(Err(
                self.invalid_response("operation_status operation_id mismatch", None)
            )));
        }
        let outcome = match report.state {
            OperationState::Completed | OperationState::Committed => {
                let result = report
                    .result
                    .and_then(|v| serde_json::from_value::<ServiceResult>(v).ok());
                match result {
                    Some(r) => ReconcileOutcome::Resolved(Ok(r)),
                    None => ReconcileOutcome::Resolved(Err(self.invalid_response(
                        "terminal operation_status record has no decodable result",
                        None,
                    ))),
                }
            }
            OperationState::Failed | OperationState::Rejected | OperationState::RolledBack => {
                let err = match report.error {
                    Some(se) => self.map_service_error(se, None, None),
                    None => ApiError::new(ApiErrorKind::Service {
                        code: ServiceErrorCode::Internal,
                        message: format!("operation ended in {:?} state", report.state),
                    }),
                };
                ReconcileOutcome::Resolved(Err(err))
            }
            OperationState::Interrupted => {
                ReconcileOutcome::Resolved(Err(ApiError::new(ApiErrorKind::Service {
                    code: ServiceErrorCode::Internal,
                    message: "operation interrupted by service restart before completion"
                        .to_string(),
                })))
            }
            OperationState::NotFound => ReconcileOutcome::NotFound {
                highest_received_op_seq: report.highest_received_op_seq,
            },
            OperationState::InProgress => return None,
        };
        Some(outcome)
    }

    pub async fn restart_core(&self) -> Result<(), ApiError> {
        let res = self
            .execute_tracked(
                ServiceCommand::RestartCore {
                    operation_id: Uuid::new_v4(),
                    op_seq: 0,
                },
                self.inner.options.request_timeout,
            )
            .await?;
        match res {
            ServiceResult::RestartCore => {
                self.set_core_generation(None);
                if let Ok(st) = self.status().await {
                    self.set_core_generation(st.core_generation);
                }
                Ok(())
            }
            _ => Err(self.invalid_response("expected restart_core result", None)),
        }
    }

    pub async fn version(&self) -> Result<VersionInfo, ApiError> {
        self.core_json(CoreMethod::Get, rest::version_path(), "", None, None)
            .await
    }

    /// Service mode forbids `PUT /configs` via `core_request`; callers must use `apply_config`.
    pub async fn reload_configs(&self, _path: &Path, _force: bool) -> Result<(), ApiError> {
        Err(self.tag(method_denied_config_error(), self.core_generation()))
    }

    pub async fn proxies(&self) -> Result<ProxiesResponse, ApiError> {
        self.core_json(CoreMethod::Get, rest::proxies_path(), "", None, None)
            .await
    }

    pub async fn connections(&self) -> Result<ConnectionsResponse, ApiError> {
        let snapshot: ConnectionsResponse = self
            .core_json(CoreMethod::Get, rest::connections_path(), "", None, None)
            .await?;
        if snapshot.connections.len() > MAX_CONNECTIONS {
            return Err(self.invalid_limit("connections", MAX_CONNECTIONS));
        }
        Ok(snapshot)
    }

    pub async fn close_all_connections(&self) -> Result<(), ApiError> {
        self.core_status_call(CoreMethod::Delete, rest::connections_path(), None)
            .await
    }

    pub async fn proxy_providers(&self) -> Result<ProxyProvidersResponse, ApiError> {
        let response: ProxyProvidersResponse = self
            .core_json(
                CoreMethod::Get,
                rest::proxy_providers_path(),
                "",
                None,
                None,
            )
            .await?;
        if response.providers.len() > MAX_PROXY_PROVIDERS {
            return Err(self.invalid_limit("proxy providers", MAX_PROXY_PROVIDERS));
        }
        if response
            .providers
            .values()
            .any(|provider| provider.proxies.len() > MAX_PROVIDER_PROXIES)
        {
            return Err(self.invalid_limit("provider proxies", MAX_PROVIDER_PROXIES));
        }
        Ok(response)
    }

    pub async fn group_delay(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<BTreeMap<String, u32>, ApiError> {
        self.group_delay_with_expected(group, test_url, timeout_ms, None)
            .await
    }

    pub async fn group_delay_with_expected(
        &self,
        group: &str,
        test_url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> Result<BTreeMap<String, u32>, ApiError> {
        let path = rest::group_delay_path(group).map_err(|e| self.tag(e, None))?;
        let query = rest::delay_query_with_expected(test_url, timeout_ms, expected);
        let timeout = delay_ipc_timeout(timeout_ms, self.inner.options.request_timeout);
        self.core_json(CoreMethod::Get, path, &query, None, Some(timeout))
            .await
    }
}

pub(super) fn decode_core_body<T: DeserializeOwned>(
    body: Option<Value>,
    core_gen: Option<Uuid>,
) -> Result<T, ApiError> {
    let Some(body) = body else {
        let err = ApiError::new(ApiErrorKind::InvalidResponse {
            detail: "core response has no JSON body".to_string(),
        });
        return Err(match core_gen {
            Some(g) => err.with_core_generation(g),
            None => err,
        });
    };
    serde_json::from_value(body).map_err(|e| {
        let err = ApiError::new(ApiErrorKind::InvalidResponse {
            detail: json_decode_detail(&e),
        });
        match core_gen {
            Some(g) => err.with_core_generation(g),
            None => err,
        }
    })
}

pub(super) fn http_error_message(body: Option<&Value>) -> Option<String> {
    let body = body?;
    if let Some(msg) = body.get("message").and_then(Value::as_str) {
        return Some(redact_text(msg, &[], MAX_ERROR_MESSAGE_CHARS));
    }
    if let Some(text) = body.as_str() {
        let summary = bounded_summary(text.as_bytes(), MAX_ERROR_MESSAGE_CHARS, &[]);
        return if summary.is_empty() {
            None
        } else {
            Some(summary)
        };
    }
    let encoded = serde_json::to_vec(body).unwrap_or_default();
    let summary = bounded_summary(&encoded, MAX_ERROR_MESSAGE_CHARS, &[]);
    if summary.is_empty() {
        None
    } else {
        Some(summary)
    }
}

pub(super) fn method_denied_config_error() -> ApiError {
    ApiError::new(ApiErrorKind::Service {
        code: ServiceErrorCode::MethodDenied,
        message: "config mutation via core_request is denied; use apply_config".to_string(),
    })
}
