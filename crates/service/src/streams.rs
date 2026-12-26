use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_api::{LogLevel as CoreLogLevel, RealtimeStream, StreamOptions};
use service_ipc::{
    EventEnvelope, EventStreamBuffer, EventStreamKind, EventStreamSpec, ServerFrame,
    ServiceCoreState, ServiceError, ServiceErrorCode, ServiceEvent, ServiceStatus, StreamEndReason,
    SubscribeEventsCommand, SubscribeEventsResult, SubscribedStream,
};
use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::core::CoreHandle;
#[cfg(any(test, debug_assertions, feature = "test-faults"))]
use crate::faults::ServiceFaultHooks;

const SOURCE_WS_CHANNEL_CAPACITY: usize = 64;
const SINK_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const LOG_STREAM_CAPACITY: usize = 256;

struct ActiveStream {
    conn_id: Uuid,
    buffer: Arc<Mutex<EventStreamBuffer>>,
    notify: Arc<Notify>,
    cancel: CancellationToken,
}

#[derive(Clone, Default)]
pub struct StreamRegistry {
    inner: Arc<Mutex<HashMap<Uuid, ActiveStream>>>,
}

enum WsSource {
    Traffic(RealtimeStream<core_api::TrafficSample>),
    Memory(RealtimeStream<core_api::MemorySample>),
    Logs {
        stream: RealtimeStream<core_api::LogEntry>,
        secret: String,
    },
}

impl WsSource {
    async fn recv_event(&self) -> Option<ServiceEvent> {
        match self {
            Self::Traffic(s) => s.recv().await.map(|e| ServiceEvent::Traffic {
                up: e.payload.up,
                down: e.payload.down,
            }),
            Self::Memory(s) => s.recv().await.map(|e| ServiceEvent::Memory {
                inuse: e.payload.in_use,
                oslimit: e.payload.oslimit,
            }),
            Self::Logs { stream, secret } => stream
                .recv()
                .await
                .map(|e| map_ws_log_event(&e.payload, secret.as_str())),
        }
    }
}

struct PreparedItem {
    stream_id: Uuid,
    core_gen: Uuid,
    spec: EventStreamSpec,
    ws: Option<WsSource>,
    buffer: Arc<Mutex<EventStreamBuffer>>,
    notify: Arc<Notify>,
    cancel: CancellationToken,
}

struct SlotReservationGuard {
    registry: StreamRegistry,
    stream_ids: Vec<Uuid>,
    armed: bool,
}

impl SlotReservationGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SlotReservationGuard {
    fn drop(&mut self) {
        if self.armed {
            for id in &self.stream_ids {
                self.registry
                    .close_one_internal(*id, StreamEndReason::Unsubscribed);
            }
        }
    }
}

/// Reserved subscription whose pump tasks start only after the caller writes the IPC response.
pub struct PreparedSubscription {
    result: SubscribeEventsResult,
    items: Option<Vec<PreparedItem>>,
    guard: Option<SlotReservationGuard>,
    registry: StreamRegistry,
    core: CoreHandle,
}

impl PreparedSubscription {
    pub fn result(&self) -> &SubscribeEventsResult {
        &self.result
    }

    pub fn activate(mut self, out_tx: mpsc::Sender<ServerFrame>) {
        if let Some(mut guard) = self.guard.take() {
            guard.disarm();
        }
        let Some(items) = self.items.take() else {
            return;
        };
        for item in items {
            let stream_id = item.stream_id;
            let registry = self.registry.clone();
            let Some(ws) = item.ws else {
                registry.close_one_internal(stream_id, StreamEndReason::CoreStopped);
                continue;
            };
            let status_rx = self.core.watch_status();
            let stream_out = out_tx.clone();
            tokio::spawn(async move {
                run_stream_pair(
                    ws,
                    StreamSinkCtx {
                        core_gen: item.core_gen,
                        stream_id,
                        buffer: item.buffer,
                        notify: item.notify,
                        cancel: item.cancel,
                        status_rx,
                        out_tx: stream_out,
                    },
                )
                .await;
                registry.remove_entry(stream_id);
            });
        }
    }
}

impl StreamRegistry {
    pub fn active_count(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub async fn begin_subscribe(
        &self,
        conn_id: Uuid,
        core: &CoreHandle,
        max_streams: usize,
        cmd: &SubscribeEventsCommand,
    ) -> Result<PreparedSubscription, ServiceError> {
        cmd.validate()?;
        let status = core.status();
        if status.state != ServiceCoreState::Running || status.core_generation.is_none() {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreNotRunning,
                "core is not running for event subscription",
            )
            .with_status(status));
        }
        if status.core_generation != Some(cmd.core_generation) {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreGenerationMismatch,
                "subscribe_events core_generation mismatch",
            )
            .with_status(status));
        }

        let (items, result, guard) = self
            .reserve_slots(conn_id, max_streams, cmd)
            .map_err(|e| e.with_status(core.status()))?;
        let mut prepared = PreparedSubscription {
            result,
            items: Some(items),
            guard: Some(guard),
            registry: self.clone(),
            core: core.clone(),
        };
        let prepared_items = prepared.items.as_mut().expect("reserved items present");
        for item in prepared_items.iter_mut() {
            match open_ws_source(core, cmd.core_generation, &item.spec, item.cancel.clone()).await {
                Ok(ws) => item.ws = Some(ws),
                Err(_) => {
                    // Dropping `prepared` releases every reserved slot and cancels opened WS streams.
                    return Err(ServiceError::new(
                        ServiceErrorCode::CoreNotRunning,
                        "failed to open core event stream for subscription",
                    )
                    .with_status(core.status()));
                }
            }
        }

        Ok(prepared)
    }

    fn reserve_slots(
        &self,
        conn_id: Uuid,
        max_streams: usize,
        cmd: &SubscribeEventsCommand,
    ) -> Result<
        (
            Vec<PreparedItem>,
            SubscribeEventsResult,
            SlotReservationGuard,
        ),
        ServiceError,
    > {
        let mut items: Vec<PreparedItem> = Vec::with_capacity(cmd.streams.len());
        {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() + cmd.streams.len() > max_streams {
                return Err(ServiceError::new(
                    ServiceErrorCode::Overloaded,
                    "maximum active event streams exceeded",
                ));
            }
            for spec in &cmd.streams {
                let stream_id = Uuid::new_v4();
                let kind = spec.kind;
                let capacity = match kind {
                    EventStreamKind::Traffic | EventStreamKind::Memory => 1,
                    EventStreamKind::Logs => LOG_STREAM_CAPACITY,
                };
                let buffer = Arc::new(Mutex::new(EventStreamBuffer::new(kind, capacity)));
                let notify = Arc::new(Notify::new());
                let cancel = CancellationToken::new();
                map.insert(
                    stream_id,
                    ActiveStream {
                        conn_id,
                        buffer: buffer.clone(),
                        notify: notify.clone(),
                        cancel: cancel.clone(),
                    },
                );
                items.push(PreparedItem {
                    stream_id,
                    core_gen: cmd.core_generation,
                    spec: *spec,
                    ws: None,
                    buffer,
                    notify,
                    cancel,
                });
            }
        }

        let result = SubscribeEventsResult {
            core_generation: cmd.core_generation,
            streams: items
                .iter()
                .map(|it| SubscribedStream {
                    stream_id: it.stream_id,
                    kind: it.spec.kind,
                    level: it.spec.level,
                })
                .collect(),
        };
        let stream_ids = items.iter().map(|it| it.stream_id).collect();
        let guard = SlotReservationGuard {
            registry: self.clone(),
            stream_ids,
            armed: true,
        };
        Ok((items, result, guard))
    }

    pub fn unsubscribe(&self, conn_id: Uuid, stream_id: Uuid) -> bool {
        let entry = {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match map.get(&stream_id) {
                Some(active) if active.conn_id == conn_id => map.remove(&stream_id),
                _ => None,
            }
        };
        if let Some(active) = entry {
            close_buffer(&active.buffer, StreamEndReason::Unsubscribed);
            active.notify.notify_waiters();
            active.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn close_connection(&self, conn_id: Uuid, reason: StreamEndReason) {
        let removed: Vec<ActiveStream> = {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<Uuid> = map
                .iter()
                .filter(|(_, v)| v.conn_id == conn_id)
                .map(|(k, _)| *k)
                .collect();
            ids.into_iter().filter_map(|id| map.remove(&id)).collect()
        };
        for active in removed {
            close_buffer(&active.buffer, reason);
            active.notify.notify_waiters();
            active.cancel.cancel();
        }
    }

    pub fn close_all(&self, reason: StreamEndReason) {
        let removed: Vec<ActiveStream> = {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, v)| v).collect()
        };
        for active in removed {
            close_buffer(&active.buffer, reason);
            active.notify.notify_waiters();
            active.cancel.cancel();
        }
    }

    fn close_one_internal(&self, stream_id: Uuid, reason: StreamEndReason) {
        let entry = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&stream_id);
        if let Some(active) = entry {
            close_buffer(&active.buffer, reason);
            active.notify.notify_waiters();
            active.cancel.cancel();
        }
    }

    fn remove_entry(&self, stream_id: Uuid) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&stream_id);
    }
}

async fn open_ws_source(
    core: &CoreHandle,
    core_gen: Uuid,
    spec: &EventStreamSpec,
    cancel: CancellationToken,
) -> Result<WsSource, core_api::ApiError> {
    let transport = core
        .local_transport(core_gen)
        .map_err(|_| core_api::ApiError::from(core_api::ApiErrorKind::InvalidControllerUrl))?;
    let opts = StreamOptions::default()
        .with_channel_capacity(SOURCE_WS_CHANNEL_CAPACITY)
        .with_cancellation(cancel)
        .with_reconnect_policy(
            core_api::ReconnectPolicy::new(Duration::from_secs(1), Duration::from_secs(5))
                .with_max_attempts(Some(3)),
        );
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    if ServiceFaultHooks::take(&core.options_fault_hooks().fail_ws_open_attempts) {
        return Err(core_api::ApiError::from(
            core_api::ApiErrorKind::InvalidControllerUrl,
        ));
    }
    match spec.kind {
        EventStreamKind::Traffic => transport
            .traffic_stream_with_options(opts)
            .await
            .map(WsSource::Traffic),
        EventStreamKind::Memory => transport
            .memory_stream_with_options(opts)
            .await
            .map(WsSource::Memory),
        EventStreamKind::Logs => {
            let core_level = spec.level.map(|l| match l {
                service_ipc::LogLevel::Debug => CoreLogLevel::Debug,
                service_ipc::LogLevel::Info => CoreLogLevel::Info,
                service_ipc::LogLevel::Warning => CoreLogLevel::Warning,
                service_ipc::LogLevel::Error => CoreLogLevel::Error,
                service_ipc::LogLevel::Silent => CoreLogLevel::Silent,
            });
            let secret = core.log_secret_for_redaction();
            transport
                .logs_stream_with_options(core_level, opts)
                .await
                .map(|stream| WsSource::Logs { stream, secret })
        }
    }
}

struct StreamSinkCtx {
    core_gen: Uuid,
    stream_id: Uuid,
    buffer: Arc<Mutex<EventStreamBuffer>>,
    notify: Arc<Notify>,
    cancel: CancellationToken,
    status_rx: watch::Receiver<ServiceStatus>,
    out_tx: mpsc::Sender<ServerFrame>,
}

async fn run_stream_pair(ws: WsSource, ctx: StreamSinkCtx) {
    tokio::join!(
        run_source(
            ws,
            ctx.core_gen,
            ctx.buffer.clone(),
            ctx.notify.clone(),
            ctx.cancel.clone(),
            ctx.status_rx
        ),
        run_sink(
            ctx.core_gen,
            ctx.buffer,
            ctx.notify,
            ctx.stream_id,
            ctx.out_tx,
            ctx.cancel
        )
    );
}

async fn run_source(
    ws: WsSource,
    core_gen: Uuid,
    buffer: Arc<Mutex<EventStreamBuffer>>,
    notify: Arc<Notify>,
    cancel: CancellationToken,
    mut status_rx: watch::Receiver<ServiceStatus>,
) {
    let reason;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                reason = buffer.lock().unwrap_or_else(|e| e.into_inner()).closed_reason().unwrap_or(StreamEndReason::Unsubscribed);
                break;
            }
            _ = status_rx.changed() => {
                let st = status_rx.borrow().clone();
                if st.core_generation != Some(core_gen) || st.state != ServiceCoreState::Running {
                    reason = match st.state {
                        ServiceCoreState::Stopped | ServiceCoreState::Stopping => StreamEndReason::CoreStopped,
                        _ => StreamEndReason::CoreGenerationChanged,
                    };
                    break;
                }
            }
            item = ws.recv_event() => {
                match item {
                    Some(event) => {
                        buffer.lock().unwrap_or_else(|e| e.into_inner()).push(event);
                        notify.notify_one();
                    }
                    None => {
                        let st = status_rx.borrow().clone();
                        reason = if st.state == ServiceCoreState::Running {
                            StreamEndReason::CoreStopped
                        } else {
                            StreamEndReason::CoreGenerationChanged
                        };
                        break;
                    }
                }
            }
        }
    }
    close_buffer(&buffer, reason);
    notify.notify_waiters();
}

async fn run_sink(
    core_gen: Uuid,
    buffer: Arc<Mutex<EventStreamBuffer>>,
    notify: Arc<Notify>,
    stream_id: Uuid,
    out_tx: mpsc::Sender<ServerFrame>,
    cancel: CancellationToken,
) {
    loop {
        // Register Notify interest before checking buffer/closed state so neither notify_waiters
        // (which stores no permit) nor a concurrent cancel can be lost between check and wait.
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let next = buffer.lock().unwrap_or_else(|e| e.into_inner()).pop();
        match next {
            Some(event) => {
                let env = EventEnvelope::new(core_gen, stream_id, event);
                let sent =
                    tokio::time::timeout(SINK_SEND_TIMEOUT, out_tx.send(ServerFrame::Event(env)))
                        .await;
                if !matches!(sent, Ok(Ok(()))) {
                    close_buffer(&buffer, StreamEndReason::Disconnected);
                    notify.notify_waiters();
                    cancel.cancel();
                    return;
                }
            }
            None => {
                let closed = buffer
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .closed_reason();
                if let Some(reason) = closed {
                    let end = EventEnvelope::new(
                        core_gen,
                        stream_id,
                        ServiceEvent::StreamEnded { reason },
                    );
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        out_tx.send(ServerFrame::Event(end)),
                    )
                    .await;
                    cancel.cancel();
                    return;
                }
                tokio::select! {
                    _ = &mut notified => {}
                    _ = cancel.cancelled() => {
                        close_buffer(&buffer, StreamEndReason::Unsubscribed);
                        notify.notify_waiters();
                    }
                }
            }
        }
    }
}

fn close_buffer(buf: &Arc<Mutex<EventStreamBuffer>>, reason: StreamEndReason) {
    buf.lock().unwrap_or_else(|e| e.into_inner()).close(reason);
}

pub(crate) fn map_ws_log_event(entry: &core_api::LogEntry, secret: &str) -> ServiceEvent {
    let level = match entry.log_type.as_str() {
        "debug" => service_ipc::LogLevel::Debug,
        "warning" | "warn" => service_ipc::LogLevel::Warning,
        "error" => service_ipc::LogLevel::Error,
        "silent" => service_ipc::LogLevel::Silent,
        _ => service_ipc::LogLevel::Info,
    };
    ServiceEvent::log(level, &entry.payload, &[secret])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sink_never_misses_close_without_permit_or_cancel_race() {
        for iteration in 0..40 {
            let buffer = Arc::new(Mutex::new(EventStreamBuffer::new(
                EventStreamKind::Logs,
                LOG_STREAM_CAPACITY,
            )));
            let notify = Arc::new(Notify::new());
            let cancel = CancellationToken::new();
            let (tx, mut rx) = mpsc::channel(8);
            let stream_id = Uuid::new_v4();
            let handle = tokio::spawn(run_sink(
                Uuid::new_v4(),
                buffer.clone(),
                notify.clone(),
                stream_id,
                tx,
                cancel.clone(),
            ));

            // Alternate close+notify_waiters-only and bare cancel (both without notify_one permit).
            if iteration % 2 == 0 {
                close_buffer(&buffer, StreamEndReason::CoreStopped);
                notify.notify_waiters();
            } else {
                cancel.cancel();
            }

            tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("sink exited without hanging on lost wakeup")
                .expect("sink task did not panic");
            let mut saw_end = false;
            while let Ok(Some(frame)) =
                tokio::time::timeout(Duration::from_millis(100), rx.recv()).await
            {
                if let ServerFrame::Event(env) = frame
                    && matches!(
                        env.event,
                        ServiceEvent::StreamEnded {
                            reason: StreamEndReason::CoreStopped | StreamEndReason::Unsubscribed
                        }
                    )
                {
                    saw_end = true;
                }
            }
            assert!(
                saw_end,
                "expected terminal StreamEnded frame on iteration {iteration}"
            );
        }
    }

    #[tokio::test]
    async fn dropped_slot_reservation_releases_all_slots_and_cancels_streams() {
        let registry = StreamRegistry::default();
        let cmd = SubscribeEventsCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 1,
            core_generation: Uuid::new_v4(),
            streams: vec![
                EventStreamSpec {
                    kind: EventStreamKind::Traffic,
                    level: None,
                },
                EventStreamSpec {
                    kind: EventStreamKind::Logs,
                    level: Some(service_ipc::LogLevel::Info),
                },
            ],
        };
        let (items, _res, guard) = registry.reserve_slots(Uuid::new_v4(), 2, &cmd).unwrap();
        assert_eq!(registry.active_count(), 2);
        assert!(registry.reserve_slots(Uuid::new_v4(), 2, &cmd).is_err());

        drop((items, guard));
        assert_eq!(registry.active_count(), 0);

        let (items2, _res2, guard2) = registry.reserve_slots(Uuid::new_v4(), 2, &cmd).unwrap();
        let tokens: Vec<CancellationToken> = items2.iter().map(|it| it.cancel.clone()).collect();
        for it in &items2 {
            assert!(!it.cancel.is_cancelled());
            assert_eq!(it.buffer.lock().unwrap().closed_reason(), None);
        }
        drop((items2, guard2));
        assert_eq!(registry.active_count(), 0);
        assert!(tokens.iter().all(CancellationToken::is_cancelled));
    }

    #[test]
    fn ws_log_event_redacts_bare_service_secret_without_key_prefix() {
        let secret = "9f4a1c2e7b8d6039f4a1c2e7b8d6039f4a1c2e7b8d6039f4a1c2e7b8d6039";
        let entry = core_api::LogEntry {
            log_type: "info".to_string(),
            payload: format!("upstream selected route token value {secret} complete"),
        };
        let ev = map_ws_log_event(&entry, secret);
        match ev {
            ServiceEvent::Log { payload, .. } => {
                assert!(
                    !payload.contains(secret),
                    "bare secret leaked in log event: {payload}"
                );
                assert!(payload.contains("<redacted>"));
            }
            other => panic!("expected Log event, got {other:?}"),
        }
    }
}
