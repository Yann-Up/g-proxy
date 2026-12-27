//! Async AppActor API for UWP AppContainer loopback exemptions (for M73 UI; no UI code here).
//!
//! Threading and freshness contract:
//! - `AppActorHandle::query_uwp_loopback_exemptions` and `set_uwp_loopback_exemption` send a bounded
//!   `ActorQuery` start message. The actor handler never awaits network/pipe I/O: it clones the
//!   `ServiceClient` seam and spawns a tokio task bounded by `UWP_ACTOR_TASK_TIMEOUT`. Completion
//!   returns on a dedicated bounded channel and is applied synchronously on the actor loop.
//! - No `core_generation` and no core lifecycle lock is used: UWP loopback exemptions are host
//!   firewall state independent of mihomo restarts or local/service host ownership.
//! - Per-request monotonic `request_seq` + `last_request_id` isolate stale results: a completion
//!   older than `last_committed_seq` (or any completion arriving while actor is shutting down) never
//!   overwrites shared UWP snapshot state and its caller receives an `Err` whose message reports
//!   supersession (or `ShuttingDown`), with unchanged `last_request_id` on shared state.
//! - Local / no-service mode never invokes local `NetworkIsolationSetAppContainerConfig` and never
//!   triggers UAC: queries return `Ok(snapshot)` with `capability == ServiceRequired` and empty
//!   containers, and toggles return `Err` (`ServiceNotInstalled`) while recording the
//!   `ServiceRequired` capability and redacted `last_error` in `AppSnapshot::uwp_loopback`.
//! - On a toggle, the service performs read-modify-write + readback verification, and the spawned
//!   task additionally re-queries the list so `containers` / `exempt` reflect actual post-set
//!   readback rather than desired intent. Errors never fabricate success.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use core_api::{ApiError, ApiErrorKind};
use service_ipc::{
    ListUwpLoopbackResult, ServiceErrorCode, SetUwpLoopbackCommand, UwpLoopbackContainer,
    is_valid_uwp_app_container_sid,
};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::actor::{ActorState, AppActorHandle};
use crate::backend::ServiceClient;
use crate::error::{AppError, AppErrorKind};
use crate::snapshot::ActorPhase;

pub const MAX_IN_FLIGHT_UWP_REQUESTS: usize = 8;
pub const UWP_COMPLETION_CHANNEL_CAPACITY: usize = 64;
pub const UWP_ACTOR_TASK_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_UWP_ERROR_CHARS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UwpLoopbackCapability {
    /// Initial state before any UWP loopback query has completed on this actor.
    NotQueried,
    /// Privileged Windows service is not installed/connected; local mutation is unavailable.
    ServiceRequired,
    /// Privileged service answered and UWP loopback state is current as of last readback.
    Available,
    /// Service/platform reported elevation is required for the operation.
    ElevationRequired,
    /// Windows denied access to loopback configuration.
    AccessDenied,
    /// Service is configured/installed but could not be reached or rejected UWP IPC (e.g. timeout,
    /// pipe disconnect, or older service without UWP command support).
    Unavailable,
}

#[derive(Clone, PartialEq, Eq)]
pub struct UwpLoopbackSnapshot {
    pub capability: UwpLoopbackCapability,
    pub containers: Arc<Vec<UwpLoopbackContainer>>,
    pub configured_exempt_sid_count: u32,
    pub in_flight: bool,
    pub last_request_id: Option<Uuid>,
    pub request_seq: u64,
    pub revision: u64,
    pub last_error: Option<String>,
}

impl Default for UwpLoopbackSnapshot {
    fn default() -> Self {
        Self {
            capability: UwpLoopbackCapability::NotQueried,
            containers: Arc::new(Vec::new()),
            configured_exempt_sid_count: 0,
            in_flight: false,
            last_request_id: None,
            request_seq: 0,
            revision: 0,
            last_error: None,
        }
    }
}

impl UwpLoopbackSnapshot {
    pub fn requires_service(&self) -> bool {
        matches!(self.capability, UwpLoopbackCapability::ServiceRequired)
    }

    pub fn elevation_required(&self) -> bool {
        matches!(self.capability, UwpLoopbackCapability::ElevationRequired)
    }

    pub fn exempt_container_count(&self) -> usize {
        self.containers.iter().filter(|c| c.exempt).count()
    }
}

impl fmt::Debug for UwpLoopbackSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UwpLoopbackSnapshot")
            .field("capability", &self.capability)
            .field("container_count", &self.containers.len())
            .field("exempt_container_count", &self.exempt_container_count())
            .field(
                "configured_exempt_sid_count",
                &self.configured_exempt_sid_count,
            )
            .field("in_flight", &self.in_flight)
            .field("last_request_id", &self.last_request_id)
            .field("request_seq", &self.request_seq)
            .field("revision", &self.revision)
            .field("has_last_error", &self.last_error.is_some())
            .finish()
    }
}

#[derive(Clone)]
pub(crate) enum UwpLoopbackActionKind {
    Query,
    SetExemption { sid: String, enabled: bool },
}

pub(crate) struct UwpLoopbackStartRequest {
    pub kind: UwpLoopbackActionKind,
    pub reply: oneshot::Sender<Result<UwpLoopbackSnapshot, AppError>>,
}

pub(crate) struct UwpLoopbackCompletion {
    pub request_id: Uuid,
    pub request_seq: u64,
    pub outcome: Result<UwpLoopbackSnapshot, (Option<UwpLoopbackCapability>, AppError)>,
    pub reply: oneshot::Sender<Result<UwpLoopbackSnapshot, AppError>>,
}

pub(crate) struct UwpLoopbackActorRuntime {
    pub next_request_seq: u64,
    pub last_committed_seq: u64,
    pub in_flight_count: usize,
    pub done_tx: async_channel::Sender<UwpLoopbackCompletion>,
    pub done_rx: async_channel::Receiver<UwpLoopbackCompletion>,
}

impl UwpLoopbackActorRuntime {
    pub fn new() -> Self {
        let (done_tx, done_rx) = async_channel::bounded(UWP_COMPLETION_CHANNEL_CAPACITY);
        Self {
            next_request_seq: 0,
            last_committed_seq: 0,
            in_flight_count: 0,
            done_tx,
            done_rx,
        }
    }
}

fn uwp_api_to_task_failure(err: &ApiError) -> (Option<UwpLoopbackCapability>, AppError) {
    let (cap, kind) = match err.service_code() {
        Some(ServiceErrorCode::ElevationRequired) => (
            Some(UwpLoopbackCapability::ElevationRequired),
            AppErrorKind::SystemProxyFailed,
        ),
        Some(ServiceErrorCode::AccessDenied) => (
            Some(UwpLoopbackCapability::AccessDenied),
            AppErrorKind::SystemProxyFailed,
        ),
        Some(ServiceErrorCode::UwpContainerNotFound) => (None, AppErrorKind::SettingsInvalid),
        Some(ServiceErrorCode::InvalidRequest) => (None, AppErrorKind::SettingsInvalid),
        Some(ServiceErrorCode::IdempotencyConflict | ServiceErrorCode::StaleOperation) => {
            (None, AppErrorKind::SystemProxyFailed)
        }
        Some(
            ServiceErrorCode::Timeout
            | ServiceErrorCode::Overloaded
            | ServiceErrorCode::ServiceStopping
            | ServiceErrorCode::MethodDenied
            | ServiceErrorCode::RouteDenied,
        ) => (
            Some(UwpLoopbackCapability::Unavailable),
            AppErrorKind::ServiceUnavailable,
        ),
        Some(_) => (None, AppErrorKind::SystemProxyFailed),
        None => match &err.kind {
            ApiErrorKind::Timeout | ApiErrorKind::Transport { .. } => (
                Some(UwpLoopbackCapability::Unavailable),
                AppErrorKind::ServiceUnavailable,
            ),
            _ => (None, AppErrorKind::SystemProxyFailed),
        },
    };
    (cap, AppError::with_secrets(kind, err.to_string(), &[]))
}

fn snapshot_from_list(
    list: &ListUwpLoopbackResult,
) -> Result<UwpLoopbackSnapshot, (Option<UwpLoopbackCapability>, AppError)> {
    list.validate().map_err(|e| {
        (
            None,
            AppError::new(AppErrorKind::SystemProxyFailed, e.message),
        )
    })?;
    Ok(UwpLoopbackSnapshot {
        capability: UwpLoopbackCapability::Available,
        containers: Arc::new(list.containers.clone()),
        configured_exempt_sid_count: list.configured_exempt_sid_count,
        ..UwpLoopbackSnapshot::default()
    })
}

impl ActorState {
    fn actor_is_shutting_down(&self) -> bool {
        matches!(
            self.snapshot.phase,
            ActorPhase::ShuttingDown | ActorPhase::Stopped
        )
    }

    pub(crate) fn start_uwp_loopback_request(&mut self, req: UwpLoopbackStartRequest) {
        if self.actor_is_shutting_down() {
            let _ = req.reply.send(Err(AppError::shutting_down()));
            return;
        }
        if let UwpLoopbackActionKind::SetExemption { ref sid, .. } = req.kind
            && !is_valid_uwp_app_container_sid(sid)
        {
            let _ = req.reply.send(Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "app_container_sid must be a canonical S-1-15-2- AppContainer SID",
            )));
            return;
        }

        self.uwp_loopback.next_request_seq = self.uwp_loopback.next_request_seq.saturating_add(1);
        let request_seq = self.uwp_loopback.next_request_seq;
        let request_id = Uuid::new_v4();

        let has_service = self.host.service_client.is_some()
            || self.host.injected_service_client
            || self.host.service_installed
            || self.options.service_installed_override == Some(true);

        if !has_service {
            let msg = "UWP loopback exemptions require the privileged Windows service; local mode never modifies them";
            self.snapshot.uwp_loopback.capability = UwpLoopbackCapability::ServiceRequired;
            self.snapshot.uwp_loopback.containers = Arc::new(Vec::new());
            self.snapshot.uwp_loopback.configured_exempt_sid_count = 0;
            self.snapshot.uwp_loopback.last_error = Some(msg.to_string());
            self.snapshot.uwp_loopback.last_request_id = Some(request_id);
            self.snapshot.uwp_loopback.request_seq = request_seq;
            self.snapshot.uwp_loopback.revision =
                self.snapshot.uwp_loopback.revision.saturating_add(1);
            self.publish();
            match req.kind {
                UwpLoopbackActionKind::Query => {
                    let _ = req.reply.send(Ok(self.snapshot.uwp_loopback.clone()));
                }
                UwpLoopbackActionKind::SetExemption { .. } => {
                    let _ = req
                        .reply
                        .send(Err(AppError::new(AppErrorKind::ServiceNotInstalled, msg)));
                }
            }
            return;
        }

        if self.uwp_loopback.in_flight_count >= MAX_IN_FLIGHT_UWP_REQUESTS {
            let _ = req.reply.send(Err(AppError::queue_full()));
            return;
        }

        let client: Arc<dyn ServiceClient> = match self.host.service_client.clone() {
            Some(c) => c,
            None => match self.ensure_service_client() {
                Ok(c) => c,
                Err(err) => {
                    self.snapshot.uwp_loopback.capability = UwpLoopbackCapability::Unavailable;
                    self.snapshot.uwp_loopback.last_error = Some(err.message.clone());
                    self.publish();
                    let _ = req.reply.send(Err(err));
                    return;
                }
            },
        };

        self.uwp_loopback.in_flight_count += 1;
        self.snapshot.uwp_loopback.in_flight = true;
        self.publish();

        let done_tx = self.uwp_loopback.done_tx.clone();
        let kind = req.kind.clone();
        let reply = req.reply;
        tokio::spawn(async move {
            let work = async move {
                match kind {
                    UwpLoopbackActionKind::Query => {
                        let list = client
                            .list_uwp_loopback()
                            .await
                            .map_err(|e| uwp_api_to_task_failure(&e))?;
                        snapshot_from_list(&list)
                    }
                    UwpLoopbackActionKind::SetExemption { sid, enabled } => {
                        let cmd = SetUwpLoopbackCommand {
                            operation_id: request_id,
                            op_seq: request_seq,
                            app_container_sid: sid,
                            enabled,
                        };
                        let set_res = client
                            .set_uwp_loopback_exemption(cmd)
                            .await
                            .map_err(|e| uwp_api_to_task_failure(&e))?;
                        set_res.validate().map_err(|e| {
                            (
                                None,
                                AppError::new(AppErrorKind::SystemProxyFailed, e.message),
                            )
                        })?;
                        let list = client
                            .list_uwp_loopback()
                            .await
                            .map_err(|e| uwp_api_to_task_failure(&e))?;
                        snapshot_from_list(&list)
                    }
                }
            };
            let outcome = tokio::time::timeout(UWP_ACTOR_TASK_TIMEOUT, work)
                .await
                .unwrap_or_else(|_| {
                    Err((
                        Some(UwpLoopbackCapability::Unavailable),
                        AppError::new(
                            AppErrorKind::ServiceUnavailable,
                            "UWP loopback operation timed out before verified completion",
                        ),
                    ))
                });
            let _ = done_tx
                .send(UwpLoopbackCompletion {
                    request_id,
                    request_seq,
                    outcome,
                    reply,
                })
                .await;
        });
    }

    pub(crate) fn complete_uwp_loopback_from(&mut self, done: UwpLoopbackCompletion) {
        self.uwp_loopback.in_flight_count = self.uwp_loopback.in_flight_count.saturating_sub(1);
        let in_flight = self.uwp_loopback.in_flight_count > 0;
        self.snapshot.uwp_loopback.in_flight = in_flight;

        if self.actor_is_shutting_down() {
            self.publish();
            let _ = done.reply.send(Err(AppError::shutting_down()));
            return;
        }
        if done.request_seq <= self.uwp_loopback.last_committed_seq {
            self.publish();
            let _ = done.reply.send(Err(AppError::new(
                AppErrorKind::SystemProxyFailed,
                "UWP loopback result was superseded by a newer request and not applied (stale result discarded)",
            )));
            return;
        }
        self.uwp_loopback.last_committed_seq = done.request_seq;

        let reply_res = match done.outcome {
            Ok(fresh) => {
                self.snapshot.uwp_loopback.capability = fresh.capability;
                self.snapshot.uwp_loopback.containers = fresh.containers;
                self.snapshot.uwp_loopback.configured_exempt_sid_count =
                    fresh.configured_exempt_sid_count;
                self.snapshot.uwp_loopback.last_error = None;
                self.snapshot.uwp_loopback.in_flight = in_flight;
                self.snapshot.uwp_loopback.last_request_id = Some(done.request_id);
                self.snapshot.uwp_loopback.request_seq = done.request_seq;
                self.snapshot.uwp_loopback.revision =
                    self.snapshot.uwp_loopback.revision.saturating_add(1);
                self.publish();
                Ok(self.snapshot.uwp_loopback.clone())
            }
            Err((cap_override, err)) => {
                if let Some(cap) = cap_override {
                    self.snapshot.uwp_loopback.capability = cap;
                }
                self.snapshot.uwp_loopback.last_error =
                    Some(err.message.chars().take(MAX_UWP_ERROR_CHARS).collect());
                self.snapshot.uwp_loopback.last_request_id = Some(done.request_id);
                self.snapshot.uwp_loopback.request_seq = done.request_seq;
                self.snapshot.uwp_loopback.revision =
                    self.snapshot.uwp_loopback.revision.saturating_add(1);
                self.publish();
                Err(err)
            }
        };
        let _ = done.reply.send(reply_res);
    }
}

impl AppActorHandle {
    async fn submit_uwp_action(
        &self,
        kind: UwpLoopbackActionKind,
    ) -> Result<UwpLoopbackSnapshot, AppError> {
        if self
            .inner
            .shut_down
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(AppError::shutting_down());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(crate::actor::ActorQuery::UwpLoopbackStart(
                UwpLoopbackStartRequest {
                    kind,
                    reply: reply_tx,
                },
            ))
            .await
            .map_err(|_| {
                AppError::new(AppErrorKind::ActorClosed, "actor query channel is closed")
            })?;
        reply_rx.await.map_err(|_| {
            AppError::new(
                AppErrorKind::ActorClosed,
                "actor dropped UWP query response",
            )
        })?
    }

    /// Queries all bounded AppContainer loopback candidates through the privileged service.
    /// In local/no-service mode resolves to `Ok` with `capability == ServiceRequired` and no local
    /// write. Use `subscribe_snapshots` / `snapshot().uwp_loopback` for passive observation.
    pub async fn query_uwp_loopback_exemptions(&self) -> Result<UwpLoopbackSnapshot, AppError> {
        self.submit_uwp_action(UwpLoopbackActionKind::Query).await
    }

    /// Selectively enables or disables loopback exemption for one enumerated AppContainer SID via
    /// the service (never arbitrary SIDs, never "enable all", never local elevation). Returns the
    /// post-readback committed snapshot, or an `AppError` with truthful elevation/service status.
    pub async fn set_uwp_loopback_exemption(
        &self,
        app_container_sid: impl Into<String>,
        enabled: bool,
    ) -> Result<UwpLoopbackSnapshot, AppError> {
        self.submit_uwp_action(UwpLoopbackActionKind::SetExemption {
            sid: app_container_sid.into(),
            enabled,
        })
        .await
    }
}
