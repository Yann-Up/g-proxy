use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_manager::transaction::{OperationStatus as CmOperationStatus, RuntimeStore};
use serde_json::Value;
use service_ipc::{
    AdmissionDecision, ApplyGeoUpdateCommand, ApplyGeoUpdateResult, GeoStatusResult,
    OperationState, OperationStatusReport, ResponseEnvelope, ServerFrame, ServiceCommand,
    ServiceCoreState, ServiceError, ServiceErrorCode, ServiceRequest, ServiceResult, ServiceStatus,
    StreamEndReason, UnsubscribeEventsResult,
};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::{HostOptions, HostPaths};
use crate::core::CoreHandle;
use crate::error::HostError;
#[cfg(any(test, debug_assertions, feature = "test-faults"))]
use crate::faults::ServiceFaultHooks;
use crate::secret::ServiceSecret;
use crate::state::ServiceStateStore;
use crate::streams::StreamRegistry;

pub(crate) struct ConnectionContext {
    pub conn_id: Uuid,
    pub out_tx: mpsc::Sender<ServerFrame>,
    pub conn_cancel: CancellationToken,
}

impl Clone for ConnectionContext {
    fn clone(&self) -> Self {
        Self {
            conn_id: self.conn_id,
            out_tx: self.out_tx.clone(),
            conn_cancel: self.conn_cancel.clone(),
        }
    }
}

struct HostInner {
    options: Arc<HostOptions>,
    core: CoreHandle,
    state_store: Arc<ServiceStateStore>,
    runtime_store: RuntimeStore,
    streams: StreamRegistry,
    stopping: AtomicBool,
    config_lock: AsyncMutex<()>,
    uwp_lock: Arc<AsyncMutex<()>>,
    uwp_backend: std::sync::RwLock<Arc<dyn gpui_proxy_platform::uwp_loopback::UwpLoopbackBackend>>,
    service_cancel: CancellationToken,
    core_task: Mutex<Option<JoinHandle<()>>>,
}

/// Shared privileged service host. Cheap to clone; all clones share one core supervisor and journal.
#[derive(Clone)]
pub struct ServiceHost {
    inner: Arc<HostInner>,
}

impl ServiceHost {
    pub async fn open(options: HostOptions) -> Result<Self, HostError> {
        options.validate()?;
        options.verify_runtime_core_boundary()?;
        options.paths.prepare(options.enforce_protected_acl)?;

        ServiceSecret::migrate_legacy_to_control(
            &options.paths.legacy_secret_file,
            &options.paths.secret_file,
            options.enforce_protected_acl,
        )?;
        let secret = Arc::new(ServiceSecret::load_or_create(
            &options.paths.secret_file,
            options.enforce_protected_acl,
        )?);
        let runtime_store = RuntimeStore::new(options.paths.root.clone());
        let state_store = Arc::new(ServiceStateStore::open_managed(
            &options.paths.service_state_file,
            Some(&options.paths.legacy_service_state_file),
            options.enforce_protected_acl,
            options.fault_hooks_option(),
        )?);

        // Corrupt runtime/state.json is fail-closed: never silently reset active/pending state.
        let rt_state = runtime_store.load_state().map_err(|e| {
            tracing::error!(error = %e, "runtime/state.json corrupt or unreadable; failing closed");
            HostError::State(format!(
                "load runtime state.json failed (refusing to ignore corrupt state): {e}"
            ))
        })?;
        // Interrupted config candidates never become active on restart: keep committed LKG only.
        let mut interrupted_pending_op: Option<Uuid> = None;
        if let Some(p) = rt_state.pending {
            interrupted_pending_op = Uuid::parse_str(&p.operation_id).ok();
            runtime_store
                .finish_without_commit(
                    &p.operation_id,
                    Some(&p.config_generation),
                    CmOperationStatus::RolledBack,
                    Some("service restarted before candidate commit; retained last-known-good active".to_string()),
                )
                .map_err(|e| HostError::State(format!("clear interrupted pending: {e}")))?;
        }

        let pending_config_ids: Vec<Uuid> = interrupted_pending_op.into_iter().collect();
        state_store
            .with_journal(|j| {
                j.recover_after_restart(&pending_config_ids);
                if let Some(id) = interrupted_pending_op
                    && let Some(rec) = j.get(id)
                    && !rec.state.is_terminal()
                {
                    j.finish(
                        id,
                        OperationState::RolledBack,
                        None,
                        Some(ServiceError::new(
                            ServiceErrorCode::Internal,
                            "service restarted during apply; rolled back to last-known-good",
                        )),
                    )
                    .map_err(|e| {
                        HostError::State(format!("finish interrupted journal entry: {e}"))
                    })?;
                }
                Ok(())
            })
            .map_err(|e| HostError::State(format!("persist recovered journal: {e}")))?;

        // Mark running/not-cleanly-exited marker; restored on clean service shutdown.
        state_store.update_persisted(|s| {
            s.last_exit_clean = false;
        })?;

        let options = Arc::new(options);
        let (core, core_task) = CoreHandle::spawn(
            options.clone(),
            secret.clone(),
            runtime_store.clone(),
            state_store.clone(),
        )?;

        let host = Self {
            inner: Arc::new(HostInner {
                options,
                core,
                state_store,
                runtime_store,
                streams: StreamRegistry::default(),
                stopping: AtomicBool::new(false),
                config_lock: AsyncMutex::new(()),
                uwp_lock: Arc::new(AsyncMutex::new(())),
                uwp_backend: std::sync::RwLock::new(Arc::new(
                    gpui_proxy_platform::uwp_loopback::WindowsUwpLoopbackBackend,
                )),
                service_cancel: CancellationToken::new(),
                core_task: Mutex::new(Some(core_task)),
            }),
        };

        if host.inner.state_store.desired_running() {
            match host.inner.runtime_store.active_generation_path() {
                Ok(Some(_)) => {
                    tracing::info!(
                        "restoring service core from committed last-known-good active config"
                    );
                    if let Err(err) = host.inner.core.restore_active().await {
                        tracing::warn!(error = %err.message, "service desired_running restore failed");
                    }
                }
                Ok(None) => {
                    host.inner.core.mark_boot_restore_failed(
                        "desired_running=true but no committed active config exists; refusing auto-start",
                    );
                }
                Err(e) => {
                    host.inner.core.mark_boot_restore_failed(&format!(
                        "desired_running=true but committed active verification failed: {e}"
                    ));
                }
            }
        }

        Ok(host)
    }

    pub fn options(&self) -> &HostOptions {
        &self.inner.options
    }

    /// Replaces the UWP loopback platform backend (in-memory mocks in tests; production default is
    /// `WindowsUwpLoopbackBackend`). Never changes core lifecycle state.
    pub fn set_uwp_loopback_backend(
        &self,
        backend: Arc<dyn gpui_proxy_platform::uwp_loopback::UwpLoopbackBackend>,
    ) {
        *self
            .inner
            .uwp_backend
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = backend;
    }

    pub(crate) fn uwp_serialization_lock(&self) -> Arc<AsyncMutex<()>> {
        self.inner.uwp_lock.clone()
    }

    pub(crate) fn uwp_loopback_backend_snapshot(
        &self,
    ) -> Arc<dyn gpui_proxy_platform::uwp_loopback::UwpLoopbackBackend> {
        self.inner
            .uwp_backend
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn paths(&self) -> &HostPaths {
        &self.inner.options.paths
    }

    pub fn status(&self) -> ServiceStatus {
        let mut st = self.inner.core.status();
        let snap = self.inner.state_store.journal_snapshot();
        st.highest_received_op_seq = snap.highest_received_op_seq;
        st.last_completed_op_seq = snap.last_completed_op_seq;
        st.desired_running = self.inner.state_store.desired_running();
        st
    }

    pub fn desired_running(&self) -> bool {
        self.inner.state_store.desired_running()
    }

    pub fn last_exit_clean(&self) -> bool {
        self.inner.state_store.persisted().last_exit_clean
    }

    pub fn is_stopping(&self) -> bool {
        self.inner.stopping.load(Ordering::SeqCst)
    }

    pub fn tracked_operation_count(&self) -> usize {
        self.inner.state_store.journal_snapshot().entries.len()
    }

    pub fn active_stream_count(&self) -> usize {
        self.inner.streams.active_count()
    }

    /// Generation IDs currently protected by a live/retained child instance against pruning.
    pub fn protected_config_generations(&self) -> Vec<String> {
        self.inner.runtime_store.protected_generations()
    }

    pub fn secret_file_path(&self) -> std::path::PathBuf {
        self.inner.options.paths.secret_file.clone()
    }

    pub async fn operation_status(&self, operation_id: Uuid) -> OperationStatusReport {
        self.inner.state_store.operation_status(operation_id)
    }

    pub fn service_cancel_token(&self) -> CancellationToken {
        self.inner.service_cancel.clone()
    }

    pub(crate) async fn geo_status_now(&self) -> Result<GeoStatusResult, ServiceError> {
        let dir = self.inner.options.paths.core_home_dir.clone();
        tokio::task::spawn_blocking(move || crate::geo_update::geo_status_from_dir(&dir))
            .await
            .map_err(|_| ServiceError::new(ServiceErrorCode::Internal, "Geo 状态读取任务失败"))
    }

    pub(crate) async fn apply_geo_update_now(
        &self,
        cmd: ApplyGeoUpdateCommand,
    ) -> Result<ApplyGeoUpdateResult, ServiceError> {
        cmd.validate()?;
        let st = self.status();
        if matches!(
            st.state,
            ServiceCoreState::Starting | ServiceCoreState::Restarting | ServiceCoreState::Stopping
        ) {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreGenerationMismatch,
                "内核处于启动/重启/停止转换中，拒绝应用 Geo 更新",
            ));
        }
        if st.core_generation != cmd.expected_core_generation {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreGenerationMismatch,
                "Geo 更新代次与当前内核代次不一致，拒绝应用",
            ));
        }
        let was_running = matches!(st.state, ServiceCoreState::Running);
        let cmd_for_io = cmd.clone();
        let files = tokio::task::spawn_blocking(move || {
            crate::geo_update::read_and_verify_user_staging(&cmd_for_io)
        })
        .await
        .map_err(|_| ServiceError::new(ServiceErrorCode::Internal, "Geo staging 复核任务失败"))??;
        let prov = crate::geo_update::provenance_for_apply(&cmd);
        let stop_f = || {
            let core = &self.inner.core;
            async move { core.stop_core().await.is_ok() }
        };
        let restart_f = || {
            let core = &self.inner.core;
            async move {
                if core.restart_core().await.is_err() {
                    return false;
                }
                matches!(core.status().state, ServiceCoreState::Running)
            }
        };
        let summary = crate::geo_update::apply_verified_files_transaction(
            &self.inner.options.paths.core_home_dir,
            self.inner.options.enforce_protected_acl,
            prov,
            files,
            crate::geo_update::GeoQuiesceControl {
                was_running,
                stop_core: stop_f,
                restart_core: restart_f,
            },
            std::sync::Arc::new(core_manager::geo::NoopGeoHooks),
            self.inner.service_cancel.clone(),
        )
        .await
        .map_err(|failure| {
            let code = match failure.stage {
                core_manager::geo::GeoFailureStage::Precondition
                | core_manager::geo::GeoFailureStage::Cancelled => {
                    ServiceErrorCode::CoreGenerationMismatch
                }
                core_manager::geo::GeoFailureStage::Validation => ServiceErrorCode::InvalidRequest,
                core_manager::geo::GeoFailureStage::QuiesceStop
                | core_manager::geo::GeoFailureStage::Reload => ServiceErrorCode::CoreNotRunning,
                _ => ServiceErrorCode::Internal,
            };
            ServiceError::new(code, failure.user_message())
        })?;
        let after = self.status();
        let core_running = matches!(after.state, ServiceCoreState::Running);
        let result = ApplyGeoUpdateResult {
            commit_sha: summary.commit_sha,
            updated: summary.updated,
            reloaded: summary.reloaded && core_running,
            core_running,
            core_generation: after.core_generation,
        };
        result.validate()?;
        Ok(result)
    }

    pub async fn handle_request(&self, request: ServiceRequest) -> ResponseEnvelope {
        self.dispatch(request, None).await
    }

    pub(crate) async fn handle_pipe_request(
        &self,
        request: ServiceRequest,
        conn: &ConnectionContext,
    ) -> ResponseEnvelope {
        self.dispatch(request, Some(conn)).await
    }

    async fn dispatch(
        &self,
        request: ServiceRequest,
        conn: Option<&ConnectionContext>,
    ) -> ResponseEnvelope {
        if let Err(e) = request.validate() {
            return request.error_response(e);
        }

        let is_query = matches!(
            request.command,
            ServiceCommand::Status { .. }
                | ServiceCommand::OperationStatus { .. }
                | ServiceCommand::GetLogTail(_)
                | ServiceCommand::GetGeoStatus {}
                | ServiceCommand::ListUwpLoopback { .. }
        );
        if self.is_stopping() && !is_query {
            return request.error_response(
                ServiceError::new(ServiceErrorCode::ServiceStopping, "service is stopping")
                    .with_status(self.status()),
            );
        }

        match &request.command {
            ServiceCommand::Status { .. } => {
                return request.ok_response(ServiceResult::status(self.status()));
            }
            ServiceCommand::OperationStatus { operation_id } => {
                let report = self.inner.state_store.operation_status(*operation_id);
                return request.ok_response(ServiceResult::OperationStatus(report));
            }
            ServiceCommand::GetLogTail(c) => {
                return match self.inner.core.log_tail(c) {
                    Ok(r) => request.ok_response(ServiceResult::GetLogTail(r)),
                    Err(e) => request.error_response(e),
                };
            }
            ServiceCommand::GetGeoStatus {} => {
                return match self.geo_status_now().await {
                    Ok(r) => request.ok_response(ServiceResult::GetGeoStatus(r)),
                    Err(e) => request.error_response(e),
                };
            }
            ServiceCommand::ListUwpLoopback { .. } => {
                return match crate::uwp::execute_list_uwp_loopback(self).await {
                    Ok(r) => request.ok_response(r),
                    Err(e) => request.error_response(e),
                };
            }
            _ => {}
        }

        let (Some(op_id), Some(op_seq)) = (request.operation_id(), request.op_seq()) else {
            return request.error_response(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "command missing operation_id/op_seq",
            ));
        };

        let is_lifecycle = matches!(
            request.command,
            ServiceCommand::StartCore(_)
                | ServiceCommand::ApplyConfig(_)
                | ServiceCommand::StopCore { .. }
                | ServiceCommand::RestartCore { .. }
                | ServiceCommand::ApplyGeoUpdate(_)
        );
        let _guard = if is_lifecycle {
            Some(self.inner.config_lock.lock().await)
        } else {
            None
        };

        if self.is_stopping() {
            return request.error_response(
                ServiceError::new(ServiceErrorCode::ServiceStopping, "service is stopping")
                    .with_status(self.status()),
            );
        }

        let hash = match request.request_hash() {
            Ok(h) => h,
            Err(e) => return request.error_response(e),
        };
        let admission = match self
            .inner
            .state_store
            .with_journal(|j| Ok(j.admit(op_id, op_seq, &hash)))
        {
            Ok(Ok(d)) => d,
            Ok(Err(ae)) => {
                let st = self.status();
                return request.error_response(ae.to_service_error(Some(st)));
            }
            Err(e) => {
                return request.error_response(
                    ServiceError::new(
                        ServiceErrorCode::Internal,
                        format!("failed to persist operation admission: {e}"),
                    )
                    .with_status(self.status()),
                );
            }
        };

        match admission {
            AdmissionDecision::Replay(record) => {
                self.refresh_watermarks();
                return replay_response(&request, record);
            }
            AdmissionDecision::InProgress(_) | AdmissionDecision::Interrupted(_) => {
                self.refresh_watermarks();
                let report = self.inner.state_store.operation_status(op_id);
                return request.ok_response(ServiceResult::OperationStatus(report));
            }
            AdmissionDecision::Execute => {}
        }

        self.refresh_watermarks();

        let outcome: Result<(OperationState, ServiceResult), ServiceError> = match &request.command
        {
            ServiceCommand::StartCore(c) => self
                .inner
                .core
                .start_core(c.clone())
                .await
                .map(|r| (OperationState::Committed, ServiceResult::StartCore(r))),
            ServiceCommand::ApplyConfig(c) => self
                .inner
                .core
                .apply_config(c.clone())
                .await
                .map(|r| (OperationState::Committed, ServiceResult::ApplyConfig(r))),
            ServiceCommand::StopCore { .. } => self
                .inner
                .core
                .stop_core()
                .await
                .map(|_| (OperationState::Completed, ServiceResult::StopCore)),
            ServiceCommand::RestartCore { .. } => self
                .inner
                .core
                .restart_core()
                .await
                .map(|_| (OperationState::Completed, ServiceResult::RestartCore)),
            ServiceCommand::ApplyGeoUpdate(c) => {
                self.apply_geo_update_now(c.clone()).await.map(|r| {
                    let state = if r.updated {
                        OperationState::Committed
                    } else {
                        OperationState::Completed
                    };
                    (state, ServiceResult::ApplyGeoUpdate(r))
                })
            }
            ServiceCommand::CoreRequest(c) => self
                .inner
                .core
                .core_request(c)
                .await
                .map(|r| (OperationState::Completed, ServiceResult::CoreRequest(r))),
            ServiceCommand::SetUwpLoopback(c) => crate::uwp::execute_set_uwp_loopback(self, c)
                .await
                .map(|r| (OperationState::Completed, r)),
            ServiceCommand::UnsubscribeEvents(u) => {
                let removed = match conn {
                    Some(c) => self.inner.streams.unsubscribe(c.conn_id, u.stream_id),
                    None => false,
                };
                Ok((
                    OperationState::Completed,
                    ServiceResult::UnsubscribeEvents(UnsubscribeEventsResult {
                        stream_id: u.stream_id,
                        removed,
                    }),
                ))
            }
            ServiceCommand::SubscribeEvents(_) => Err(ServiceError::new(
                ServiceErrorCode::InvalidStream,
                "subscribe_events must be dispatched on a connected pipe client",
            )),
            ServiceCommand::Status { .. }
            | ServiceCommand::OperationStatus { .. }
            | ServiceCommand::GetLogTail(_)
            | ServiceCommand::GetGeoStatus {}
            | ServiceCommand::ListUwpLoopback { .. } => Err(ServiceError::new(
                ServiceErrorCode::Internal,
                "query command routed through journal",
            )),
        };

        match outcome {
            Ok((op_state, result)) => {
                let result_json = serde_json::to_value(&result).ok();
                match self.persist_completion(op_id, op_state, result_json, None) {
                    Ok(()) => {
                        self.refresh_watermarks();
                        request.ok_response(result)
                    }
                    Err(e) => {
                        let rerr = self.reconcile_after_persist_failure(op_id, &e.to_string());
                        request.error_response(rerr)
                    }
                }
            }
            Err(err) => {
                let journal_state = if matches!(
                    request.command,
                    ServiceCommand::ApplyConfig(_) | ServiceCommand::SetUwpLoopback(_)
                ) && err.code == ServiceErrorCode::InvalidRequest
                {
                    OperationState::Rejected
                } else {
                    OperationState::Failed
                };
                if let Err(e) =
                    self.persist_completion(op_id, journal_state, None, Some(err.clone()))
                {
                    let rerr = self.reconcile_after_persist_failure(
                        op_id,
                        &format!("{e}; original operation error: {}", err.message),
                    );
                    return request.error_response(rerr);
                }
                self.refresh_watermarks();
                let err = err.with_status(self.status());
                request.error_response(err)
            }
        }
    }

    /// Two-phase subscribe for pipe connections: returns response to write before spawning pumps.
    pub(crate) async fn prepare_pipe_subscribe(
        &self,
        request: &ServiceRequest,
        conn: &ConnectionContext,
    ) -> (
        ResponseEnvelope,
        Option<crate::streams::PreparedSubscription>,
    ) {
        let ServiceCommand::SubscribeEvents(cmd) = &request.command else {
            return (
                request.error_response(ServiceError::new(
                    ServiceErrorCode::InvalidStream,
                    "expected subscribe_events",
                )),
                None,
            );
        };
        if self.is_stopping() {
            return (
                request.error_response(
                    ServiceError::new(ServiceErrorCode::ServiceStopping, "service is stopping")
                        .with_status(self.status()),
                ),
                None,
            );
        }
        if let Err(e) = cmd.validate() {
            return (request.error_response(e), None);
        }

        let Some(op_id) = request.operation_id() else {
            return (
                request.error_response(ServiceError::new(
                    ServiceErrorCode::InvalidRequest,
                    "subscribe_events missing operation_id",
                )),
                None,
            );
        };
        let Some(op_seq) = request.op_seq() else {
            return (
                request.error_response(ServiceError::new(
                    ServiceErrorCode::InvalidRequest,
                    "subscribe_events missing op_seq",
                )),
                None,
            );
        };
        let hash = match request.request_hash() {
            Ok(h) => h,
            Err(e) => return (request.error_response(e), None),
        };
        let admission = self
            .inner
            .state_store
            .with_journal(|j| Ok(j.admit(op_id, op_seq, &hash)));
        let decision = match admission {
            Ok(Ok(d)) => d,
            Ok(Err(ae)) => {
                let st = self.status();
                return (request.error_response(ae.to_service_error(Some(st))), None);
            }
            Err(_) => {
                return (
                    request.error_response(ServiceError::new(
                        ServiceErrorCode::Internal,
                        "failed to persist operation admission",
                    )),
                    None,
                );
            }
        };
        match decision {
            AdmissionDecision::Replay(record) => {
                self.refresh_watermarks();
                return (replay_response(request, record), None);
            }
            AdmissionDecision::InProgress(_) | AdmissionDecision::Interrupted(_) => {
                self.refresh_watermarks();
                let report = self.inner.state_store.operation_status(op_id);
                return (
                    request.ok_response(ServiceResult::OperationStatus(report)),
                    None,
                );
            }
            AdmissionDecision::Execute => {}
        }
        self.refresh_watermarks();

        let reg = self.inner.streams.clone();
        match reg
            .begin_subscribe(
                conn.conn_id,
                &self.inner.core,
                self.inner.options.max_streams,
                cmd,
            )
            .await
        {
            Ok(prepared) => {
                let result = prepared.result().clone();
                if let Err(e) = self.persist_completion(
                    op_id,
                    OperationState::Completed,
                    serde_json::to_value(ServiceResult::SubscribeEvents(result.clone())).ok(),
                    None,
                ) {
                    let rerr = self.reconcile_after_persist_failure(op_id, &e.to_string());
                    drop(prepared);
                    self.refresh_watermarks();
                    return (request.error_response(rerr), None);
                }
                self.refresh_watermarks();
                let response = request.ok_response(ServiceResult::SubscribeEvents(result));
                (response, Some(prepared))
            }
            Err(e) => {
                match self.persist_completion(op_id, OperationState::Failed, None, Some(e.clone()))
                {
                    Ok(()) => {
                        self.refresh_watermarks();
                        (request.error_response(e), None)
                    }
                    Err(fe) => {
                        let rerr = self.reconcile_after_persist_failure(op_id, &fe.to_string());
                        (request.error_response(rerr), None)
                    }
                }
            }
        }
    }

    pub(crate) fn streams_handle(&self) -> StreamRegistry {
        self.inner.streams.clone()
    }

    fn persist_completion(
        &self,
        op_id: Uuid,
        state: OperationState,
        result: Option<Value>,
        error: Option<ServiceError>,
    ) -> Result<(), HostError> {
        #[cfg(any(test, debug_assertions, feature = "test-faults"))]
        if ServiceFaultHooks::take(&self.inner.options.fault_hooks.fail_journal_finishes) {
            return Err(HostError::State(
                "injected journal finish failure".to_string(),
            ));
        }
        self.inner.state_store.with_completion_journal(|j| {
            j.finish(op_id, state, result, error)
                .map_err(|e| HostError::State(format!("journal finish rejected: {e}")))
        })
    }

    fn reconcile_after_persist_failure(&self, op_id: Uuid, detail: &str) -> ServiceError {
        let secret = self.inner.core.log_secret_for_redaction();
        let clean_detail = service_ipc::redact::redact_log_line(detail, &[secret.as_str()]);
        let msg = format!(
            "operation completion journal persistence failed; reconcile via operation_status/status ({clean_detail})"
        );
        let secondary = self.persist_completion(
            op_id,
            OperationState::Failed,
            None,
            Some(ServiceError::new(ServiceErrorCode::Internal, msg.clone())),
        );
        self.inner.core.publish_persistence_warning(msg.clone());
        self.refresh_watermarks();
        if let Err(e) = secondary {
            tracing::error!(error = %e, "secondary journal failure marker persistence also failed");
        }
        ServiceError::new(ServiceErrorCode::Internal, msg).with_status(self.status())
    }

    fn refresh_watermarks(&self) {
        let snap = self.inner.state_store.journal_snapshot();
        self.inner
            .core
            .refresh_journal_watermarks(snap.highest_received_op_seq, snap.last_completed_op_seq);
    }

    pub async fn shutdown_for_service_stop(&self) -> Result<(), HostError> {
        if self.inner.stopping.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.inner
            .streams
            .close_all(StreamEndReason::ServiceStopping);

        let stop_res =
            tokio::time::timeout(Duration::from_secs(25), self.inner.core.shutdown_for_scm()).await;
        match stop_res {
            Ok(Ok(())) => {
                self.inner.state_store.update_persisted(|s| {
                    s.last_exit_clean = true;
                })?;
            }
            Ok(Err(e)) => {
                return Err(e);
            }
            Err(_) => {
                return Err(HostError::Core(
                    "timed out waiting for core shutdown during SCM stop".to_string(),
                ));
            }
        }

        self.inner.service_cancel.cancel();
        let handle = self
            .inner
            .core_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(task) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
        Ok(())
    }
}

fn replay_response(
    request: &ServiceRequest,
    record: service_ipc::OperationRecord,
) -> ResponseEnvelope {
    if let Some(err) = record.error {
        return request.error_response(err);
    }
    match record
        .result
        .and_then(|v| serde_json::from_value::<ServiceResult>(v).ok())
    {
        Some(result) => request.ok_response(result),
        None => request.error_response(ServiceError::new(
            ServiceErrorCode::Internal,
            "stored operation result could not be decoded",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconcile_after_persist_failure_never_leaks_real_secret() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = HostOptions::for_testing(
            tmp.path(),
            tmp.path().join("absent-core.exe"),
            "gpui-proxy-host-reconcile-test-pipe",
            "S-1-5-18",
        );
        let host = ServiceHost::open(opts).await.unwrap();
        let real_secret = std::fs::read_to_string(host.secret_file_path()).unwrap();
        assert_eq!(real_secret.len(), 64);

        let detail = format!(
            "injected write failure: controller_secret={real_secret}; authorization=Bearer {real_secret}; password=topsecretpass {}",
            "x".repeat(6000)
        );
        let op_id = Uuid::new_v4();
        let err = host.reconcile_after_persist_failure(op_id, &detail);
        assert_eq!(err.code, ServiceErrorCode::Internal);
        assert!(!err.message.contains(&real_secret));
        assert!(!err.message.contains(&real_secret[..32]));
        assert!(!err.message.contains("topsecretpass"));

        if let Some(last_err) = &host.status().last_error {
            assert!(!last_err.contains(&real_secret));
            assert!(!last_err.contains(&real_secret[..32]));
        }
        let control_text =
            std::fs::read_to_string(host.paths().service_state_file.clone()).unwrap_or_default();
        assert!(!control_text.contains(&real_secret));

        host.shutdown_for_service_stop().await.unwrap();
    }
}
