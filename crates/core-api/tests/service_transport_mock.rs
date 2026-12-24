#![cfg(windows)]

use std::path::Path;
use std::time::Duration;

use core_api::ReconnectPolicy;
use core_api::{ApiErrorKind, LogLevel, ServiceTransport, ServiceTransportOptions, StreamOptions};
use serde_json::{Value, json};
use service_ipc::{
    AdmissionDecision, CoreMethod, CoreRequestCommand, CoreResponseResult, EventEnvelope,
    EventStreamKind, EventStreamKind as Kind, EventStreamSpec, LogTailResult,
    MAX_NORMAL_FRAME_BYTES, OperationJournal, OperationState, OperationStatusReport,
    ResponseEnvelope, ServiceCommand, ServiceCoreState, ServiceError, ServiceErrorCode,
    ServiceEvent, ServiceRequest, ServiceResult, ServiceStatus, StreamEndReason,
    SubscribeEventsResult, SubscribedStream, UnsubscribeEventsResult,
};
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct MockPipe {
    pub name: String,
    pub connections: mpsc::UnboundedReceiver<NamedPipeServer>,
    pub cancel: CancellationToken,
    pub task: JoinHandle<()>,
}

impl Drop for MockPipe {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

fn start_mock_pipe(tag: &str) -> MockPipe {
    let name = format!(
        r"\\.\pipe\gpui-proxy-st-test-{tag}-{}",
        Uuid::new_v4().simple()
    );
    let (tx, rx) = mpsc::unbounded_channel();
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let pipe_name = name.clone();
    let task = tokio::spawn(async move {
        let mut first = true;
        loop {
            let mut opts = ServerOptions::new();
            opts.reject_remote_clients(true);
            if first {
                opts.first_pipe_instance(true);
                first = false;
            }
            let server = match opts.create(&pipe_name) {
                Ok(s) => s,
                Err(e) => panic!("failed to create mock pipe server: {e}"),
            };
            tokio::select! {
                _ = task_cancel.cancelled() => break,
                res = server.connect() => {
                    if res.is_err() {
                        continue;
                    }
                    if tx.send(server).is_err() {
                        break;
                    }
                }
            }
        }
    });
    MockPipe {
        name,
        connections: rx,
        cancel,
        task,
    }
}

async fn next_server(pipe: &mut MockPipe) -> ServerStream {
    let server = tokio::time::timeout(Duration::from_secs(3), pipe.connections.recv())
        .await
        .expect("server accepted a connection within timeout")
        .expect("connection channel open");
    ServerStream::new(server)
}

struct ServerStream {
    r: ReadHalf<NamedPipeServer>,
    w: WriteHalf<NamedPipeServer>,
}

impl ServerStream {
    fn new(server: NamedPipeServer) -> Self {
        let (r, w) = tokio::io::split(server);
        Self { r, w }
    }

    async fn read_req(&mut self, dur: Duration) -> Option<ServiceRequest> {
        tokio::time::timeout(dur, service_ipc::read_request(&mut self.r, dur))
            .await
            .ok()?
            .ok()
    }

    async fn read_req_or_panic(&mut self, dur: Duration) -> ServiceRequest {
        self.read_req(dur)
            .await
            .expect("expected a valid canonical service request")
    }

    async fn send_resp(&mut self, env: &ResponseEnvelope) {
        service_ipc::write_response(&mut self.w, env, Duration::from_secs(2))
            .await
            .expect("write response frame");
    }

    async fn send_ev(&mut self, ev: &EventEnvelope) {
        service_ipc::write_event(&mut self.w, ev, Duration::from_secs(2))
            .await
            .expect("write event frame");
    }

    async fn send_raw(&mut self, bytes: &[u8]) {
        self.w.write_all(bytes).await.unwrap();
        self.w.flush().await.unwrap();
    }
}

fn test_options(pipe_name: &str) -> ServiceTransportOptions {
    ServiceTransportOptions {
        pipe_name: pipe_name.to_string(),
        request_timeout: Duration::from_millis(800),
        connect_timeout: Duration::from_secs(3),
        reconcile_timeout: Duration::from_secs(3),
        io_timeout: Duration::from_secs(2),
        ..ServiceTransportOptions::default()
    }
}

fn running_status(core_generation: Uuid) -> ServiceStatus {
    ServiceStatus {
        state: ServiceCoreState::Running,
        desired_running: true,
        core_generation: Some(core_generation),
        ..ServiceStatus::default()
    }
}

fn core_result(req: &ServiceRequest, status: u16, body: Value) -> ResponseEnvelope {
    req.ok_response(ServiceResult::CoreRequest(CoreResponseResult {
        status,
        body: Some(body),
    }))
}

fn core_report(
    operation_id: Uuid,
    op_seq: Option<u64>,
    state: OperationState,
    result: Option<Value>,
    highest: u64,
) -> OperationStatusReport {
    OperationStatusReport {
        operation_id,
        op_seq,
        state,
        result,
        error: None,
        highest_received_op_seq: highest,
        last_completed_op_seq: if state.is_terminal() { highest } else { 0 },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unordered_responses_and_unknown_ids_are_demultiplexed() {
    let mut pipe = start_mock_pipe("unordered");
    let client = ServiceTransport::connect_pipe(&pipe.name)
        .await
        .unwrap()
        .with_core_generation(Uuid::new_v4());

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        let mut reqs = Vec::new();
        for _ in 0..6 {
            let req = conn.read_req_or_panic(Duration::from_secs(3)).await;
            assert!(matches!(req.command, ServiceCommand::CoreRequest(_)));
            reqs.push(req);
        }
        for pair in reqs.windows(2) {
            assert!(pair[0].op_seq().unwrap() < pair[1].op_seq().unwrap());
        }

        let stray = ServiceRequest::new(ServiceCommand::Status { operation_id: None });
        conn.send_resp(&core_result(&stray, 200, json!({"delay": 999999})))
            .await;

        let mut by_node = std::collections::HashMap::new();
        for req in &reqs {
            let ServiceCommand::CoreRequest(c) = &req.command else {
                unreachable!()
            };
            let n: usize = c
                .path
                .strip_prefix("/proxies/node-")
                .and_then(|s| s.strip_suffix("/delay"))
                .unwrap()
                .parse()
                .unwrap();
            by_node.insert(n, req);
        }
        for n in [3usize, 1, 5, 0, 4, 2] {
            let req = by_node[&n];
            conn.send_resp(&core_result(req, 200, json!({ "delay": 1000 + n })))
                .await;
            if n == 3 {
                let other = by_node[&0];
                conn.send_resp(&core_result(other, 200, json!({ "delay": 1000 })))
                    .await;
            }
        }

        let v_req = conn.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(v_req.command, ServiceCommand::CoreRequest(_)));
        conn.send_resp(&core_result(&v_req, 200, json!({ "version": "after-uno" })))
            .await;
        assert!(pipe.connections.try_recv().is_err(), "used one shared pipe");
    });

    let mut handles = Vec::new();
    for i in 0..6 {
        let t = client.clone();
        handles.push(tokio::spawn(async move {
            t.node_delay(
                &format!("node-{i}"),
                "http://www.example.com/generate_204",
                2000,
            )
            .await
        }));
    }
    for (i, h) in handles.into_iter().enumerate() {
        let delay = h.await.unwrap().unwrap();
        assert_eq!(delay, 1000 + i as u32);
    }
    assert_eq!(client.version().await.unwrap().version, "after-uno");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeout_reconciles_operation_status_and_ignores_late_response() {
    let mut pipe = start_mock_pipe("timeout-reconcile");
    let opts = ServiceTransportOptions {
        request_timeout: Duration::from_millis(200),
        reconcile_timeout: Duration::from_secs(3),
        ..test_options(&pipe.name)
    };
    let client = ServiceTransport::connect_with_options(opts)
        .await
        .unwrap()
        .with_core_generation(Uuid::new_v4());

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        let first = conn.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::CoreRequest(c) = &first.command else {
            panic!("expected CoreRequest");
        };
        assert_eq!(c.path, "/version");
        let op_id = first.operation_id().unwrap();
        let op_seq = first.op_seq().unwrap();

        let mut status_polls = 0;
        loop {
            let req = conn.read_req_or_panic(Duration::from_secs(3)).await;
            assert_eq!(
                req.operation_id(),
                Some(op_id),
                "must not blindly retry core_request before reconciliation"
            );
            match &req.command {
                ServiceCommand::OperationStatus { operation_id } => {
                    assert_eq!(*operation_id, op_id);
                    status_polls += 1;
                    if status_polls == 1 {
                        let report = core_report(
                            op_id,
                            Some(op_seq),
                            OperationState::InProgress,
                            None,
                            op_seq,
                        );
                        conn.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
                            .await;
                        // Late original response arrives after timeout and must be ignored.
                        conn.send_resp(&core_result(
                            &first,
                            200,
                            json!({ "version": "late-wrong" }),
                        ))
                        .await;
                    } else {
                        let stored = ServiceResult::CoreRequest(CoreResponseResult {
                            status: 200,
                            body: Some(json!({ "version": "reconciled-777" })),
                        });
                        let report = core_report(
                            op_id,
                            Some(op_seq),
                            OperationState::Completed,
                            Some(serde_json::to_value(stored).unwrap()),
                            op_seq,
                        );
                        conn.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
                            .await;
                        break;
                    }
                }
                other => panic!("unexpected command during reconcile: {other:?}"),
            }
        }
        assert!(conn.read_req(Duration::from_millis(250)).await.is_none());
    });

    let version = client.version().await.unwrap();
    assert_eq!(version.version, "reconciled-777");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disconnect_before_admission_reconciles_notfound_before_retry() {
    let mut pipe = start_mock_pipe("disc-notfound");
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(Uuid::new_v4());

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let first = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let op_id = first.operation_id().unwrap();
        let first_seq = first.op_seq().unwrap();
        drop(c1);

        let mut c2 = next_server(&mut pipe).await;
        let probe = c2.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(
            matches!(probe.command, ServiceCommand::OperationStatus { operation_id } if operation_id == op_id),
            "first frame after reconnect must be operation_status, got {:?}",
            probe.command
        );
        let report = core_report(op_id, None, OperationState::NotFound, None, first_seq);
        c2.send_resp(&probe.ok_response(ServiceResult::OperationStatus(report)))
            .await;

        let retry = c2.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(retry.command, ServiceCommand::CoreRequest(_)));
        assert_eq!(retry.operation_id(), Some(op_id));
        assert!(retry.op_seq().unwrap() > first_seq);
        c2.send_resp(&core_result(&retry, 200, json!({ "delay": 4242 })))
            .await;
    });

    let delay = client
        .node_delay("direct", "http://www.example.com/generate_204", 2000)
        .await
        .unwrap();
    assert_eq!(delay, 4242);
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disconnect_after_commit_reconciles_completed_without_retry() {
    let mut pipe = start_mock_pipe("disc-completed");
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(Uuid::new_v4());

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let first = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(first.command, ServiceCommand::CoreRequest(_)));
        let op_id = first.operation_id().unwrap();
        let op_seq = first.op_seq().unwrap();
        drop(c1);

        let mut c2 = next_server(&mut pipe).await;
        let probe = c2.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(
            probe.command,
            ServiceCommand::OperationStatus { .. }
        ));
        let stored = ServiceResult::CoreRequest(CoreResponseResult {
            status: 200,
            body: Some(json!({ "version": "committed-before-disconnect" })),
        });
        let report = core_report(
            op_id,
            Some(op_seq),
            OperationState::Completed,
            Some(serde_json::to_value(stored).unwrap()),
            op_seq,
        );
        c2.send_resp(&probe.ok_response(ServiceResult::OperationStatus(report)))
            .await;
        assert!(
            c2.read_req(Duration::from_millis(300)).await.is_none(),
            "completed operation must not be re-executed"
        );
    });

    let version = client.version().await.unwrap();
    assert_eq!(version.version, "committed-before-disconnect");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_operation_watermark_and_idempotency_conflict() {
    let mut pipe = start_mock_pipe("journal");
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(Uuid::new_v4());

    let server_task = tokio::spawn(async move {
        let mut journal = OperationJournal::new();
        let seed_id = Uuid::new_v4();
        journal.admit(seed_id, 100, "preexisting-hash").unwrap();
        journal
            .finish(
                seed_id,
                OperationState::Completed,
                Some(json!({"type": "stop_core"})),
                None,
            )
            .unwrap();

        let mut conn = next_server(&mut pipe).await;
        for _ in 0..16 {
            let Some(req) = conn.read_req(Duration::from_secs(2)).await else {
                break;
            };
            let st = ServiceStatus {
                highest_received_op_seq: journal.highest_received_op_seq(),
                last_completed_op_seq: journal.last_completed_op_seq(),
                ..ServiceStatus::default()
            };

            if let ServiceCommand::OperationStatus { operation_id } = req.command {
                let report = journal.operation_status(operation_id);
                conn.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
                    .await;
                continue;
            }

            let (Some(op_id), Some(op_seq)) = (req.operation_id(), req.op_seq()) else {
                conn.send_resp(&req.ok_response(ServiceResult::status(st)))
                    .await;
                continue;
            };
            let hash = req.request_hash().unwrap();
            match journal.admit(op_id, op_seq, &hash) {
                Ok(AdmissionDecision::Execute) => {
                    let ServiceCommand::CoreRequest(c) = &req.command else {
                        panic!("only CoreRequest journaled in this test");
                    };
                    if c.path == "/version" {
                        let result = ServiceResult::CoreRequest(CoreResponseResult {
                            status: 200,
                            body: Some(json!({ "version": format!("seq-{op_seq}") })),
                        });
                        journal
                            .finish(
                                op_id,
                                OperationState::Completed,
                                Some(serde_json::to_value(&result).unwrap()),
                                None,
                            )
                            .unwrap();
                        conn.send_resp(&req.ok_response(result)).await;
                    } else {
                        let err =
                            ServiceError::new(ServiceErrorCode::RouteDenied, "unexpected path")
                                .with_status(st);
                        journal.fail(op_id, err.clone()).unwrap();
                        conn.send_resp(&req.error_response(err)).await;
                    }
                }
                Ok(AdmissionDecision::Replay(record)) => {
                    if let Some(e) = record.error {
                        conn.send_resp(&req.error_response(e)).await;
                    } else {
                        let r: ServiceResult =
                            serde_json::from_value(record.result.unwrap()).unwrap();
                        conn.send_resp(&req.ok_response(r)).await;
                    }
                }
                Ok(AdmissionDecision::InProgress(_) | AdmissionDecision::Interrupted(_)) => {
                    let report = journal.operation_status(op_id);
                    conn.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
                        .await;
                }
                Err(ae) => {
                    let err = ae.to_service_error(Some(st));
                    conn.send_resp(&req.error_response(err)).await;
                }
            }
        }
    });

    let v1 = client.version().await.unwrap();
    assert_eq!(
        v1.version, "seq-101",
        "recovered from StaleOperation watermark"
    );

    let fixed_op = Uuid::new_v4();
    let r1 = client
        .core_request(CoreRequestCommand {
            operation_id: fixed_op,
            op_seq: 0,
            core_generation: Uuid::new_v4(),
            method: CoreMethod::Get,
            path: "/version".to_string(),
            query: String::new(),
            body: None,
        })
        .await
        .unwrap();
    assert_eq!(r1.status, 200);

    let conflict = client
        .core_request(CoreRequestCommand {
            operation_id: fixed_op,
            op_seq: 0,
            core_generation: Uuid::new_v4(),
            method: CoreMethod::Get,
            path: "/proxies".to_string(),
            query: String::new(),
            body: None,
        })
        .await
        .unwrap_err();
    assert_eq!(
        conflict.service_code(),
        Some(ServiceErrorCode::IdempotencyConflict)
    );

    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_inbound_frame_is_rejected_before_allocation_and_reconciled() {
    let mut pipe = start_mock_pipe("frame-limit");
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(Uuid::new_v4());

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let first = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let op_id = first.operation_id().unwrap();
        let op_seq = first.op_seq().unwrap();

        let declared = (MAX_NORMAL_FRAME_BYTES + 8192) as u32;
        let mut prefix_only = Vec::new();
        prefix_only.extend_from_slice(&declared.to_le_bytes());
        prefix_only.extend_from_slice(&[b'x'; 16]);
        c1.send_raw(&prefix_only).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        drop(c1);

        let mut c2 = next_server(&mut pipe).await;
        let mut saw_probe = false;
        loop {
            let req = c2.read_req_or_panic(Duration::from_secs(3)).await;
            match req.command {
                ServiceCommand::OperationStatus { .. } => {
                    saw_probe = true;
                    let report = core_report(op_id, None, OperationState::NotFound, None, op_seq);
                    c2.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
                        .await;
                }
                ServiceCommand::CoreRequest(_) => {
                    assert!(
                        saw_probe,
                        "operation_status must precede retry after frame overflow"
                    );
                    c2.send_resp(&core_result(
                        &req,
                        200,
                        json!({ "version": "after-frame-limit" }),
                    ))
                    .await;
                    break;
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }
    });

    let version = client.version().await.unwrap();
    assert_eq!(version.version, "after-frame-limit");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_response_frame_closes_pipe_and_reconciles() {
    let mut pipe = start_mock_pipe("bad-json-frame");
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(Uuid::new_v4());

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let first = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let op_id = first.operation_id().unwrap();
        let op_seq = first.op_seq().unwrap();
        let payload = b"{\"request_id\": not-json";
        let mut raw = (payload.len() as u32).to_le_bytes().to_vec();
        raw.extend_from_slice(payload);
        c1.send_raw(&raw).await;
        drop(c1);

        let mut c2 = next_server(&mut pipe).await;
        let req = c2.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(
            req.command,
            ServiceCommand::OperationStatus { .. }
        ));
        let stored = ServiceResult::CoreRequest(CoreResponseResult {
            status: 200,
            body: Some(json!({ "version": "reconciled-json" })),
        });
        let report = core_report(
            op_id,
            Some(op_seq),
            OperationState::Completed,
            Some(serde_json::to_value(stored).unwrap()),
            op_seq,
        );
        c2.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
            .await;
    });

    let version = client.version().await.unwrap();
    assert_eq!(version.version, "reconciled-json");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_mutation_and_invalid_routes_are_denied_locally_without_pipe_io() {
    let mut pipe = start_mock_pipe("deny-config");
    let client = ServiceTransport::with_options(test_options(&pipe.name)).unwrap();
    let core_gen = Uuid::new_v4();

    let e = client
        .reload_configs(Path::new("C:/config.yaml"), true)
        .await
        .unwrap_err();
    assert_eq!(e.service_code(), Some(ServiceErrorCode::MethodDenied));
    let e = client
        .patch_configs(&json!({"mode": "direct"}))
        .await
        .unwrap_err();
    assert_eq!(e.service_code(), Some(ServiceErrorCode::MethodDenied));

    for method in [CoreMethod::Put, CoreMethod::Patch] {
        let e = client
            .core_request(CoreRequestCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 0,
                core_generation: core_gen,
                method,
                path: "/configs".to_string(),
                query: String::new(),
                body: Some(json!({"mode": "direct"})),
            })
            .await
            .unwrap_err();
        assert_eq!(e.service_code(), Some(ServiceErrorCode::MethodDenied));
    }

    for (method, path, query) in [
        (CoreMethod::Get, "/unknown-admin", ""),
        (CoreMethod::Get, "/configs", ""),
        (CoreMethod::Get, "/proxies/%2E%2E/configs", ""),
    ] {
        if path == "/configs" {
            continue;
        }
        assert!(
            client
                .core_request(CoreRequestCommand {
                    operation_id: Uuid::new_v4(),
                    op_seq: 0,
                    core_generation: core_gen,
                    method,
                    path: path.to_string(),
                    query: query.to_string(),
                    body: None,
                })
                .await
                .is_err()
        );
    }

    let long_query = "a=".to_string() + &"b".repeat(9000);
    assert!(
        client
            .core_request(CoreRequestCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 0,
                core_generation: core_gen,
                method: CoreMethod::Get,
                path: "/proxies/x/delay".to_string(),
                query: long_query,
                body: None,
            })
            .await
            .is_err()
    );

    assert!(
        tokio::time::timeout(Duration::from_millis(200), pipe.connections.recv())
            .await
            .is_err(),
        "denied requests must never open pipe or touch HTTP"
    );
    let dbg = format!("{client:?}");
    assert!(!dbg.contains("secret") && !dbg.contains("Bearer"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_generation_and_cross_stream_events_are_filtered() {
    let mut pipe = start_mock_pipe("stream-isolation");
    let gen1 = Uuid::new_v4();
    let gen2 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(gen1);

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        let sub = conn.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::SubscribeEvents(cmd) = &sub.command else {
            panic!("expected SubscribeEvents");
        };
        assert_eq!(cmd.core_generation, gen1);
        assert_eq!(
            cmd.streams,
            vec![EventStreamSpec {
                kind: EventStreamKind::Traffic,
                level: None,
            }]
        );
        let sid1 = Uuid::new_v4();
        let other_sid = Uuid::new_v4();
        conn.send_resp(
            &sub.ok_response(ServiceResult::SubscribeEvents(SubscribeEventsResult {
                core_generation: gen1,
                streams: vec![SubscribedStream {
                    stream_id: sid1,
                    kind: EventStreamKind::Traffic,
                    level: None,
                }],
            })),
        )
        .await;

        conn.send_ev(&EventEnvelope::new(
            gen2,
            sid1,
            ServiceEvent::Traffic { up: 111, down: 111 },
        ))
        .await;
        conn.send_ev(&EventEnvelope::new(
            gen1,
            other_sid,
            ServiceEvent::Traffic { up: 222, down: 222 },
        ))
        .await;
        conn.send_ev(&EventEnvelope::new(
            gen1,
            sid1,
            ServiceEvent::Memory {
                inuse: 333,
                oslimit: 333,
            },
        ))
        .await;
        conn.send_ev(&EventEnvelope::new(
            gen1,
            sid1,
            ServiceEvent::Traffic { up: 55, down: 66 },
        ))
        .await;

        let mut saw_unsub = false;
        let mut saw_v1 = false;
        while !(saw_unsub && saw_v1) {
            let r = conn.read_req_or_panic(Duration::from_secs(3)).await;
            match &r.command {
                ServiceCommand::UnsubscribeEvents(u) => {
                    saw_unsub = true;
                    conn.send_resp(&r.ok_response(ServiceResult::UnsubscribeEvents(
                        UnsubscribeEventsResult {
                            stream_id: u.stream_id,
                            removed: true,
                        },
                    )))
                    .await;
                }
                ServiceCommand::CoreRequest(_) if !saw_v1 => {
                    saw_v1 = true;
                    conn.send_resp(
                        &r.error_response(
                            ServiceError::new(
                                ServiceErrorCode::CoreGenerationMismatch,
                                "old generation",
                            )
                            .with_status(running_status(gen2)),
                        ),
                    )
                    .await;
                }
                other => panic!("unexpected request while draining unsub/version: {other:?}"),
            }
        }

        let v2 = conn.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::CoreRequest(c2) = &v2.command else {
            panic!()
        };
        assert_eq!(
            c2.core_generation, gen2,
            "subsequent call uses refreshed generation"
        );
        conn.send_resp(&core_result(&v2, 200, json!({ "version": "gen2-core" })))
            .await;

        let lt = conn.read_req_or_panic(Duration::from_secs(3)).await;
        conn.send_resp(&lt.ok_response(ServiceResult::GetLogTail(LogTailResult {
            core_generation: Uuid::new_v4(),
            lines: vec!["wrong core_gen".to_string()],
            truncated: false,
        })))
        .await;
    });

    let stream = client.traffic_stream().await.unwrap();
    assert_eq!(stream.core_generation(), gen1);
    let first = tokio::time::timeout(Duration::from_secs(2), stream.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.payload.up, 55);
    assert_eq!(first.payload.down, 66);
    assert_eq!(first.core_generation, gen1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        stream.try_recv().is_err(),
        "stale core_gen/cross-stream events must not leak"
    );
    assert!(stream.invalid_frame_count() >= 2);
    assert!(stream.recv_for(gen2).await.is_none());
    stream.cancel();

    let err = client.version().await.unwrap_err();
    assert_eq!(
        err.service_code(),
        Some(ServiceErrorCode::CoreGenerationMismatch)
    );
    assert_eq!(err.core_generation, Some(gen1));

    assert_eq!(client.version().await.unwrap().version, "gen2-core");

    let lt_err = client.get_log_tail(10).await.unwrap_err();
    assert_eq!(
        lt_err.service_code(),
        Some(ServiceErrorCode::CoreGenerationMismatch)
    );

    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_reconnect_same_generation_and_unsubscribe_on_cancel() {
    let mut pipe = start_mock_pipe("stream-reconnect");
    let gen1 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(gen1);

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let sub1 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let sid1 = Uuid::new_v4();
        c1.send_resp(
            &sub1.ok_response(ServiceResult::SubscribeEvents(SubscribeEventsResult {
                core_generation: gen1,
                streams: vec![SubscribedStream {
                    stream_id: sid1,
                    kind: Kind::Traffic,
                    level: None,
                }],
            })),
        )
        .await;
        c1.send_ev(&EventEnvelope::new(
            gen1,
            sid1,
            ServiceEvent::Traffic { up: 1, down: 1 },
        ))
        .await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        drop(c1);

        let mut c2 = next_server(&mut pipe).await;
        let st = c2.read_req_or_panic(Duration::from_secs(5)).await;
        assert!(matches!(st.command, ServiceCommand::Status { .. }));
        c2.send_resp(&st.ok_response(ServiceResult::status(running_status(gen1))))
            .await;

        let sub2 = c2.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::SubscribeEvents(cmd2) = &sub2.command else {
            panic!()
        };
        assert_eq!(cmd2.core_generation, gen1);
        let sid2 = Uuid::new_v4();
        c2.send_resp(
            &sub2.ok_response(ServiceResult::SubscribeEvents(SubscribeEventsResult {
                core_generation: gen1,
                streams: vec![SubscribedStream {
                    stream_id: sid2,
                    kind: Kind::Traffic,
                    level: None,
                }],
            })),
        )
        .await;
        c2.send_ev(&EventEnvelope::new(
            gen1,
            sid2,
            ServiceEvent::Traffic { up: 2, down: 2 },
        ))
        .await;

        let un = c2.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::UnsubscribeEvents(u) = &un.command else {
            panic!(
                "expected unsubscribe_events on cancel, got {:?}",
                un.command
            );
        };
        assert_eq!(u.stream_id, sid2);
        c2.send_resp(
            &un.ok_response(ServiceResult::UnsubscribeEvents(UnsubscribeEventsResult {
                stream_id: sid2,
                removed: true,
            })),
        )
        .await;
    });

    let options = StreamOptions::default().with_reconnect_policy(
        ReconnectPolicy::new(Duration::from_secs(1), Duration::from_secs(1))
            .with_max_attempts(Some(3)),
    );
    let stream = client.traffic_stream_with_options(options).await.unwrap();
    let e1 = tokio::time::timeout(Duration::from_secs(2), stream.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(e1.payload.up, 1);

    let e2 = tokio::time::timeout(Duration::from_secs(6), stream.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(e2.payload.up, 2);
    assert_eq!(e2.core_generation, gen1);
    assert_eq!(stream.status(), core_api::StreamStatus::Connected);

    stream.cancel();
    let mut status_rx = stream.watch_status();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if matches!(*status_rx.borrow(), core_api::StreamStatus::Cancelled) {
                break;
            }
            status_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn business_errors_map_to_http_status_and_log_stream_maps_events() {
    let mut pipe = start_mock_pipe("http-status-logs");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;

        let r1 = conn.read_req_or_panic(Duration::from_secs(3)).await;
        conn.send_resp(&core_result(
            &r1,
            404,
            json!({ "message": "node not found Bearer xyz" }),
        ))
        .await;

        let sub = conn.read_req_or_panic(Duration::from_secs(3)).await;
        let sid = Uuid::new_v4();
        conn.send_resp(
            &sub.ok_response(ServiceResult::SubscribeEvents(SubscribeEventsResult {
                core_generation: core_gen,
                streams: vec![SubscribedStream {
                    stream_id: sid,
                    kind: EventStreamKind::Logs,
                    level: Some(service_ipc::LogLevel::Info),
                }],
            })),
        )
        .await;
        conn.send_ev(&EventEnvelope::new(
            core_gen,
            sid,
            ServiceEvent::Log {
                level: service_ipc::LogLevel::Warning,
                payload: "warn payload".to_string(),
            },
        ))
        .await;
        conn.send_ev(&EventEnvelope::new(
            core_gen,
            sid,
            ServiceEvent::StreamEnded {
                reason: StreamEndReason::CoreStopped,
            },
        ))
        .await;

        let lt = conn.read_req_or_panic(Duration::from_secs(3)).await;
        conn.send_resp(&lt.ok_response(ServiceResult::GetLogTail(LogTailResult {
            core_generation: core_gen,
            lines: vec!["l1".to_string(), "l2".to_string()],
            truncated: true,
        })))
        .await;
    });

    let err = client.select_proxy("missing", "node").await.unwrap_err();
    assert_eq!(err.status(), Some(404));
    assert_eq!(err.core_generation, Some(core_gen));
    match &err.kind {
        ApiErrorKind::HttpStatus { message, .. } => {
            let msg = message.as_deref().unwrap_or("");
            assert!(!msg.contains("xyz"), "bearer token must be redacted: {msg}");
        }
        other => panic!("expected HttpStatus, got {other:?}"),
    }

    let log_stream = client.logs_stream(LogLevel::Info).await.unwrap();
    let log = tokio::time::timeout(Duration::from_secs(2), log_stream.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(log.payload.log_type, "warning");
    assert_eq!(log.payload.payload, "warn payload");
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if matches!(log_stream.status(), core_api::StreamStatus::Closed { .. }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let tail = client.get_log_tail(50).await.unwrap();
    assert_eq!(tail.lines, vec!["l1", "l2"]);
    assert!(tail.truncated);
    assert_eq!(tail.core_generation, core_gen);

    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_discovers_running_core_generation_via_status() {
    let mut pipe = start_mock_pipe("auto-gen");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name)).unwrap();
    assert_eq!(client.core_generation(), None);

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        let st = conn.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(st.command, ServiceCommand::Status { .. }));
        conn.send_resp(&st.ok_response(ServiceResult::status(running_status(core_gen))))
            .await;

        let v = conn.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::CoreRequest(c) = &v.command else {
            panic!()
        };
        assert_eq!(c.core_generation, core_gen);
        conn.send_resp(&core_result(&v, 200, json!({ "version": "auto-gen-ok" })))
            .await;
    });

    let v = client.version().await.unwrap();
    assert_eq!(v.version, "auto-gen-ok");
    assert_eq!(client.core_generation(), Some(core_gen));
    server_task.await.unwrap();
}

async fn exercise_trait_surface<T: core_api::Transport>(t: &T) {
    assert_eq!(t.version().await.unwrap().version, "1.2.3");
    assert_eq!(t.configs().await.unwrap().mixed_port, 7890);
    assert!(t.proxies().await.unwrap().proxies.is_empty());
    assert!(t.rules().await.unwrap().rules.is_empty());
    assert!(t.connections().await.unwrap().connections.is_empty());
    assert!(t.proxy_providers().await.unwrap().providers.is_empty());
    t.select_proxy("Select Group/+", "node 1/香港")
        .await
        .unwrap();
    assert_eq!(
        t.node_delay("n 1", "http://www.example.com/gen", 3000)
            .await
            .unwrap(),
        12
    );
    assert!(
        t.group_delay("g 1", "http://www.example.com/gen", 3000)
            .await
            .unwrap()
            .is_empty()
    );
    t.close_connection("conn/id 1").await.unwrap();
    t.close_all_connections().await.unwrap();
    t.update_proxy_provider("prov 1").await.unwrap();
    t.proxy_provider_healthcheck("prov 1").await.unwrap();
    assert_eq!(
        t.reload_configs(Path::new("x.yaml"), true)
            .await
            .unwrap_err()
            .service_code(),
        Some(ServiceErrorCode::MethodDenied)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_trait_business_surface_matches_whitelist() {
    let mut pipe = start_mock_pipe("trait-surface");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        for _ in 0..13 {
            let req = conn.read_req_or_panic(Duration::from_secs(3)).await;
            let ServiceCommand::CoreRequest(c) = &req.command else {
                panic!("expected CoreRequest, got {:?}", req.command);
            };
            assert_eq!(c.core_generation, core_gen);
            assert!(!matches!(c.path.as_str(), "/configs") || c.method == CoreMethod::Get);
            match (c.method, c.path.as_str()) {
                (CoreMethod::Get, "/version") => {
                    conn.send_resp(&core_result(&req, 200, json!({"version": "1.2.3"})))
                        .await
                }
                (CoreMethod::Get, "/configs") => {
                    conn.send_resp(&core_result(
                        &req,
                        200,
                        json!({"mixed-port": 7890, "mode": "rule"}),
                    ))
                    .await
                }
                (CoreMethod::Get, "/proxies") => {
                    conn.send_resp(&core_result(&req, 200, json!({"proxies": {}})))
                        .await
                }
                (CoreMethod::Get, "/rules") => {
                    conn.send_resp(&core_result(&req, 200, json!({"rules": []})))
                        .await
                }
                (CoreMethod::Get, "/connections") => {
                    conn.send_resp(&core_result(&req, 200, json!({"connections": []})))
                        .await
                }
                (CoreMethod::Get, "/providers/proxies") => {
                    conn.send_resp(&core_result(&req, 200, json!({"providers": {}})))
                        .await
                }
                (CoreMethod::Put, p) if p.starts_with("/proxies/") => {
                    assert_eq!(c.body, Some(json!({"name": "node 1/香港"})));
                    conn.send_resp(&core_result(&req, 204, Value::Null)).await;
                }
                (CoreMethod::Get, p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
                    conn.send_resp(&core_result(&req, 200, json!({"delay": 12})))
                        .await;
                }
                (CoreMethod::Get, p) if p.starts_with("/group/") && p.ends_with("/delay") => {
                    conn.send_resp(&core_result(&req, 200, json!({}))).await;
                }
                (CoreMethod::Delete, p) if p.starts_with("/connections") => {
                    conn.send_resp(&core_result(&req, 204, Value::Null)).await;
                }
                (CoreMethod::Put, p) if p.starts_with("/providers/proxies/") => {
                    conn.send_resp(&core_result(&req, 204, Value::Null)).await;
                }
                (CoreMethod::Get, p)
                    if p.starts_with("/providers/proxies/") && p.ends_with("/healthcheck") =>
                {
                    conn.send_resp(&core_result(&req, 204, Value::Null)).await;
                }
                other => panic!("unexpected core_request route: {other:?}"),
            }
        }
    });

    exercise_trait_surface(&client).await;
    server_task.await.unwrap();
}
