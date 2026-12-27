use super::*;
use crate::transport::service::connection::RouteTable;
use crate::transport::service::connection::StreamRoute;
use crate::transport::service::streams::IpcStreamTask;
use crate::transport::service::streams::is_non_retryable_stream_reconnect_error;
use crate::transport::service::streams::new_route_channel;
use crate::transport::service::streams::run_ipc_stream;

#[test]
fn non_retryable_stream_reconnect_classifier_covers_permission_and_protocol_errors() {
    for code in [
        ServiceErrorCode::InvalidRequest,
        ServiceErrorCode::InvalidStream,
        ServiceErrorCode::RouteDenied,
        ServiceErrorCode::MethodDenied,
        ServiceErrorCode::CoreGenerationMismatch,
    ] {
        let err = ApiError::new(ApiErrorKind::Service {
            code,
            message: "test".to_string(),
        });
        assert!(is_non_retryable_stream_reconnect_error(&err), "{code:?}");
    }
    let permission_io = ApiError::new(ApiErrorKind::Transport {
        detail: "failed to open service pipe x (PermissionDenied, os=Some(5))".to_string(),
    });
    assert!(is_non_retryable_stream_reconnect_error(&permission_io));

    for code in [
        ServiceErrorCode::Timeout,
        ServiceErrorCode::Overloaded,
        ServiceErrorCode::ServiceStopping,
    ] {
        let err = ApiError::new(ApiErrorKind::Service {
            code,
            message: "retryable".to_string(),
        });
        assert!(!is_non_retryable_stream_reconnect_error(&err), "{code:?}");
    }
    assert!(!is_non_retryable_stream_reconnect_error(&ApiError::new(
        ApiErrorKind::Timeout
    )));
}

#[test]
fn frame_too_large_limit_uses_reported_or_context_limit() {
    let reported = service_ipc::FrameError::FrameTooLarge {
        size: service_ipc::MAX_CONFIG_FRAME_BYTES + 1,
        limit: service_ipc::MAX_CONFIG_FRAME_BYTES,
    };
    let msg_err = ServiceError::new(ServiceErrorCode::FrameTooLarge, reported.to_string());
    assert_eq!(
        frame_too_large_limit(&msg_err, None),
        service_ipc::MAX_CONFIG_FRAME_BYTES
    );

    let apply_cmd = ServiceCommand::ApplyConfig(service_ipc::ApplyConfigCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        expected_core_generation: Uuid::new_v4(),
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot::default(),
    });
    let bare = ServiceError::new(ServiceErrorCode::FrameTooLarge, "frame too large");
    assert_eq!(
        frame_too_large_limit(&bare, Some(&apply_cmd)),
        service_ipc::MAX_CONFIG_FRAME_BYTES
    );

    let status_cmd = ServiceCommand::Status { operation_id: None };
    assert_eq!(
        frame_too_large_limit(&bare, Some(&status_cmd)),
        service_ipc::MAX_NORMAL_FRAME_BYTES
    );
    assert_eq!(
        frame_too_large_limit(&bare, None),
        service_ipc::MAX_RESPONSE_FRAME_BYTES
    );
}

#[test]
fn add_route_flush_is_atomic_with_concurrent_dispatch_order() {
    const TRIALS: usize = 2000;
    const WARM: usize = 24;
    const TOTAL: usize = 56;

    for trial in 0..TRIALS {
        let (writer_io, _peer_io) = tokio::io::duplex(64);
        let conn = Connection {
            writer: AsyncMutex::new(Box::new(writer_io) as PipeWriter),
            cancel: CancellationToken::new(),
            closed: AtomicBool::new(false),
            pending: Mutex::new(HashMap::new()),
            routes: Mutex::new(RouteTable {
                streams: HashMap::new(),
                unmatched: VecDeque::new(),
            }),
            max_pending: 16,
        };
        let stream_id = Uuid::new_v4();
        let (route_tx, route_rx) = new_route_channel(EventStreamKind::Logs);
        let route = StreamRoute {
            core_generation: Uuid::new_v4(),
            kind: EventStreamKind::Logs,
            tx: route_tx,
            rx: route_rx.clone(),
            dropped: Arc::new(AtomicU64::new(0)),
            invalid_frames: Arc::new(AtomicU64::new(0)),
        };
        let core_gen = route.core_generation;
        let barrier = std::sync::Barrier::new(2);
        let send_log = |seq: usize| {
            conn.dispatch_event(EventEnvelope::new(
                core_gen,
                stream_id,
                ServiceEvent::Log {
                    level: service_ipc::LogLevel::Info,
                    payload: seq.to_string(),
                },
            ));
        };

        std::thread::scope(|s| {
            let barrier_ref = &barrier;
            s.spawn(move || {
                for seq in 0..WARM {
                    send_log(seq);
                }
                barrier_ref.wait();
                for seq in WARM..TOTAL {
                    std::thread::yield_now();
                    send_log(seq);
                }
            });
            barrier.wait();
            conn.add_route(stream_id, route);
        });

        let mut got = Vec::new();
        while let Ok(ev) = route_rx.try_recv() {
            if let ServiceEvent::Log { payload, .. } = ev
                && let Ok(seq) = payload.parse::<usize>()
            {
                got.push(seq);
            }
        }
        let expected: Vec<usize> = (0..TOTAL).collect();
        assert_eq!(got, expected, "FIFO order broken on trial {trial}");
    }
}

#[test]
fn frame_too_large_limit_rejects_invalid_peer_limits() {
    let status_cmd = ServiceCommand::Status { operation_id: None };
    let apply_cmd = ServiceCommand::ApplyConfig(service_ipc::ApplyConfigCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        expected_core_generation: Uuid::new_v4(),
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot::default(),
    });

    for valid in [
        service_ipc::MAX_NORMAL_FRAME_BYTES,
        service_ipc::MAX_RESPONSE_FRAME_BYTES,
        service_ipc::MAX_CONFIG_FRAME_BYTES,
    ] {
        let err = ServiceError::new(
            ServiceErrorCode::FrameTooLarge,
            format!("IPC frame of {valid} bytes exceeds {valid} byte limit"),
        );
        assert_eq!(frame_too_large_limit(&err, Some(&status_cmd)), valid);
    }

    let invalid_messages = [
        "IPC frame of 10 bytes exceeds 0 byte limit".to_string(),
        format!(
            "IPC frame of 10 bytes exceeds {} byte limit",
            service_ipc::MAX_CONFIG_FRAME_BYTES + 1
        ),
        format!("IPC frame of 10 bytes exceeds {} byte limit", usize::MAX),
        "IPC frame of 10 bytes exceeds 99999999999999999999999999999999 byte limit".to_string(),
        "IPC frame of 10 bytes exceeds -1 byte limit".to_string(),
        "IPC frame of 10 bytes exceeds abc byte limit".to_string(),
        "IPC frame of 10 bytes exceeds byte limit".to_string(),
        "IPC frame of 10 bytes exceeds 65536 bytes limit".to_string(),
        "IPC frame of 10 bytes exceeds 65536 byte limit extra".to_string(),
    ];
    for message in invalid_messages {
        let err = ServiceError::new(ServiceErrorCode::FrameTooLarge, message.clone());
        assert_eq!(
            frame_too_large_limit(&err, Some(&status_cmd)),
            service_ipc::MAX_NORMAL_FRAME_BYTES,
            "normal request fallback for {message:?}"
        );
        assert_eq!(
            frame_too_large_limit(&err, Some(&apply_cmd)),
            service_ipc::MAX_CONFIG_FRAME_BYTES,
            "config request fallback for {message:?}"
        );
        assert_eq!(
            frame_too_large_limit(&err, None),
            service_ipc::MAX_RESPONSE_FRAME_BYTES,
            "response fallback for {message:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_add_route_after_close_delivers_buffered_log_then_closes() {
    let (writer_io, _peer_io) = tokio::io::duplex(64);
    let conn = Arc::new(Connection {
        writer: AsyncMutex::new(Box::new(writer_io) as PipeWriter),
        cancel: CancellationToken::new(),
        closed: AtomicBool::new(false),
        pending: Mutex::new(HashMap::new()),
        routes: Mutex::new(RouteTable {
            streams: HashMap::new(),
            unmatched: VecDeque::new(),
        }),
        max_pending: 16,
    });
    let core_gen = Uuid::new_v4();
    let stream_id = Uuid::new_v4();
    let other_stream_id = Uuid::new_v4();

    conn.dispatch_event(EventEnvelope::new(
        core_gen,
        other_stream_id,
        ServiceEvent::Log {
            level: service_ipc::LogLevel::Info,
            payload: "unrelated-stream".to_string(),
        },
    ));
    conn.dispatch_event(EventEnvelope::new(
        core_gen,
        stream_id,
        ServiceEvent::Log {
            level: service_ipc::LogLevel::Info,
            payload: "buffered-before-close".to_string(),
        },
    ));
    conn.dispatch_event(EventEnvelope::new(
        core_gen,
        stream_id,
        ServiceEvent::StreamEnded {
            reason: StreamEndReason::CoreStopped,
        },
    ));

    conn.close();
    assert!(conn.is_closed());

    let (route_tx, route_rx) = new_route_channel(EventStreamKind::Logs);
    conn.add_route(
        stream_id,
        StreamRoute {
            core_generation: core_gen,
            kind: EventStreamKind::Logs,
            tx: route_tx,
            rx: route_rx.clone(),
            dropped: Arc::new(AtomicU64::new(0)),
            invalid_frames: Arc::new(AtomicU64::new(0)),
        },
    );

    {
        let table = conn.routes.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            !table.streams.contains_key(&stream_id),
            "closed connection must not retain a late route sender in streams"
        );
        assert!(
            table.unmatched.iter().all(|ev| ev.stream_id != stream_id),
            "consumed early events must be removed from unmatched"
        );
        assert_eq!(
            table.unmatched.len(),
            1,
            "unrelated unmatched stays bounded"
        );
    }

    let transport = ServiceTransport::with_options(ServiceTransportOptions {
        pipe_name: r"\\.\pipe\gpui-proxy-m47-late-close-test".to_string(),
        ..ServiceTransportOptions::default()
    })
    .unwrap();
    let cancel = CancellationToken::new();
    let (out_tx, out_rx) = async_channel::bounded(16);
    let (status_tx, status_rx) = watch::channel(StreamStatus::Connected);

    let task_handle = tokio::spawn(run_ipc_stream(IpcStreamTask {
        transport,
        kind: EventStreamKind::Logs,
        level: Some(service_ipc::LogLevel::Info),
        generation: core_gen,
        options: StreamOptions::default(),
        cancel,
        out_tx,
        out_rx: out_rx.clone(),
        status_tx,
        dropped: Arc::new(AtomicU64::new(0)),
        invalid_frames: Arc::new(AtomicU64::new(0)),
        conn: conn.clone(),
        stream_id,
        route_rx,
        map_fn: |ev: &ServiceEvent| match ev {
            ServiceEvent::Log { payload, .. } => Some(payload.clone()),
            _ => None,
        },
    }));

    let delivered = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .expect("buffered log delivered without timeout")
        .expect("output channel yields buffered log");
    assert_eq!(delivered.core_generation, core_gen);
    assert_eq!(delivered.payload, "buffered-before-close");

    let mut status_watcher = status_rx;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if matches!(
                *status_watcher.borrow_and_update(),
                StreamStatus::Closed { .. }
            ) {
                break;
            }
            status_watcher
                .changed()
                .await
                .expect("status channel open until Closed");
        }
    })
    .await
    .expect("stream enters Closed without reconnect or permanent hang");

    assert!(
        tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
            .await
            .expect("output closes without hanging")
            .is_err(),
        "no duplicate delivery after buffered log"
    );
    tokio::time::timeout(Duration::from_secs(1), task_handle)
        .await
        .expect("run_ipc_stream exits")
        .unwrap();
    conn.close();
}

struct DeniedConnector(Arc<AtomicU64>);

impl IpcConnector for DeniedConnector {
    fn connect<'a>(&'a self, _: &'a str) -> IpcConnectFut<'a> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied by test connector",
            ))
        })
    }
}

#[tokio::test]
async fn custom_ipc_connector_drives_single_non_retryable_attempt() {
    let calls = Arc::new(AtomicU64::new(0));
    let transport = ServiceTransport::with_connector(
        ServiceTransportOptions {
            pipe_name: r"\\.\pipe\gpui-proxy-wp08a-connector-test".to_string(),
            ..ServiceTransportOptions::default()
        },
        Arc::new(DeniedConnector(calls.clone())),
    )
    .unwrap();
    let err = transport.status().await.unwrap_err();
    match &err.kind {
        ApiErrorKind::Transport { detail } => {
            assert!(
                detail.contains("failed to open service pipe"),
                "detail: {detail}"
            );
        }
        other => panic!("expected transport error, got {other:?}"),
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
