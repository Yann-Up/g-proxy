#![cfg(windows)]
// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::time::Duration;

use core_api::ReconnectPolicy;
use core_api::{ApiErrorKind, LogLevel, ServiceTransport, ServiceTransportOptions, StreamOptions};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use service_ipc::{
    AdmissionDecision, ApplyConfigCommand, ApplyConfigResult, CoreMethod, CoreRequestCommand,
    CoreResponseResult, CoreSettingsSnapshot, EventEnvelope, EventStreamKind,
    EventStreamKind as Kind, EventStreamSpec, LogTailResult, MAX_NORMAL_FRAME_BYTES,
    OperationJournal, OperationState, OperationStatusReport, ResponseEnvelope, ServiceCommand,
    ServiceCoreState, ServiceError, ServiceErrorCode, ServiceEvent, ServiceRequest, ServiceResult,
    ServiceStatus, StreamEndReason, SubscribeEventsResult, SubscribedStream,
    UnsubscribeEventsResult,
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

enum ReadOutcome {
    Req(Box<ServiceRequest>),
    Timeout,
    Closed,
}

async fn read_outcome(conn: &mut ServerStream, dur: Duration) -> ReadOutcome {
    match tokio::time::timeout(
        dur,
        service_ipc::read_request(&mut conn.r, Duration::from_secs(30)),
    )
    .await
    {
        Ok(Ok(req)) => ReadOutcome::Req(Box::new(req)),
        Err(_) => ReadOutcome::Timeout,
        Ok(Err(service_ipc::FrameError::Timeout(_))) => ReadOutcome::Timeout,
        Ok(Err(_)) => ReadOutcome::Closed,
    }
}

fn one_sub_result(core_gen: Uuid, stream_id: Uuid, kind: EventStreamKind) -> SubscribeEventsResult {
    SubscribeEventsResult {
        core_generation: core_gen,
        streams: vec![SubscribedStream {
            stream_id,
            kind,
            level: None,
        }],
    }
}

fn apply_cmd_fixture(operation_id: Uuid, op_seq: u64, core_gen: Uuid) -> ApplyConfigCommand {
    ApplyConfigCommand {
        operation_id,
        op_seq,
        expected_core_generation: core_gen,
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_subscribe_reconciles_completed_and_adopts_without_orphan() {
    let mut pipe = start_mock_pipe("sub-adopt");
    let core_gen = Uuid::new_v4();
    let sid_orig = Uuid::new_v4();
    let opts = ServiceTransportOptions {
        request_timeout: Duration::from_millis(150),
        reconcile_timeout: Duration::from_secs(2),
        ..test_options(&pipe.name)
    };
    let client = ServiceTransport::connect_with_options(opts)
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        let mut sub_req: Option<ServiceRequest> = None;
        let mut sub_op_id = Uuid::nil();
        let mut sub_seq = 0u64;
        let mut sub_received_at = None;
        let mut activated = false;
        let mut subscribe_count = 0usize;
        let mut status_queries = 0usize;
        let mut late_sent = false;
        let reconcile_deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        while tokio::time::Instant::now() < reconcile_deadline {
            if !activated
                && sub_received_at.is_some_and(|t: tokio::time::Instant| {
                    t.elapsed() >= Duration::from_millis(250)
                })
            {
                activated = true;
            }
            match read_outcome(&mut conn, Duration::from_millis(40)).await {
                ReadOutcome::Req(req) => match &req.command {
                    ServiceCommand::SubscribeEvents(_) => {
                        subscribe_count += 1;
                        assert_eq!(
                            subscribe_count, 1,
                            "must not retry subscribe while original can complete"
                        );
                        sub_op_id = req.operation_id().unwrap();
                        sub_seq = req.op_seq().unwrap();
                        sub_received_at = Some(tokio::time::Instant::now());
                        sub_req = Some(*req);
                    }
                    ServiceCommand::OperationStatus { operation_id } => {
                        assert_eq!(*operation_id, sub_op_id);
                        status_queries += 1;
                        if activated {
                            let sub = one_sub_result(core_gen, sid_orig, EventStreamKind::Traffic);
                            let report = core_report(
                                sub_op_id,
                                Some(sub_seq),
                                OperationState::Completed,
                                Some(
                                    serde_json::to_value(ServiceResult::SubscribeEvents(
                                        sub.clone(),
                                    ))
                                    .unwrap(),
                                ),
                                sub_seq,
                            );
                            conn.send_resp(
                                &req.ok_response(ServiceResult::OperationStatus(report)),
                            )
                            .await;
                            if !late_sent {
                                late_sent = true;
                                // Late original subscribe response arrives on the same pipe after adoption.
                                conn.send_resp(&sub_req.as_ref().unwrap().ok_response(
                                    ServiceResult::SubscribeEvents(one_sub_result(
                                        core_gen,
                                        sid_orig,
                                        EventStreamKind::Traffic,
                                    )),
                                ))
                                .await;
                            }
                            break;
                        } else {
                            let report = core_report(
                                sub_op_id,
                                Some(sub_seq),
                                OperationState::InProgress,
                                None,
                                sub_seq,
                            );
                            conn.send_resp(
                                &req.ok_response(ServiceResult::OperationStatus(report)),
                            )
                            .await;
                        }
                    }
                    other => panic!("unexpected command in adopt phase: {other:?}"),
                },
                ReadOutcome::Timeout => {}
                ReadOutcome::Closed => {
                    panic!("client closed pipe before delayed subscribe completed")
                }
            }
        }
        assert!(
            activated,
            "mock subscribe must have completed before adoption"
        );

        // Send event immediately (tests route registration draining pre-attached buffered events),
        // then verify unsubscribe targets the adopted original stream_id only.
        conn.send_ev(&EventEnvelope::new(
            core_gen,
            sid_orig,
            ServiceEvent::Traffic { up: 77, down: 88 },
        ))
        .await;

        let un = conn.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::UnsubscribeEvents(u) = &un.command else {
            panic!(
                "expected unsubscribe_events on cancel, got {:?}",
                un.command
            );
        };
        assert_eq!(u.stream_id, sid_orig);
        conn.send_resp(&un.ok_response(ServiceResult::UnsubscribeEvents(
            UnsubscribeEventsResult {
                stream_id: sid_orig,
                removed: true,
            },
        )))
        .await;

        assert!(
            late_sent,
            "late original response was sent and must have been ignored"
        );
        (subscribe_count, status_queries)
    });

    let stream = client.traffic_stream().await.unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(2), stream.recv())
        .await
        .expect("adopted stream delivered event")
        .unwrap();
    assert_eq!((ev.payload.up, ev.payload.down), (77, 88));
    assert_eq!(ev.core_generation, core_gen);
    stream.cancel();
    assert!(stream.is_cancelled());

    let (subscribe_count, status_queries) = server_task.await.unwrap();
    assert_eq!(
        subscribe_count, 1,
        "adopted original subscription, never created a duplicate"
    );
    assert!(
        status_queries >= 1,
        "polled operation_status to reconcile delayed subscribe"
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_subscribe_with_status_timeout_closes_pipe_and_leaves_no_orphan() {
    struct MockStreamState {
        active: HashMap<Uuid, u32>,
        ever_activated: Vec<Uuid>,
        status_queries_conn1: usize,
        conn1_closed_observed: bool,
    }
    let mut pipe = start_mock_pipe("sub-status-timeout");
    let core_gen = Uuid::new_v4();
    let sid_a = Uuid::new_v4();
    let sid_b = Uuid::new_v4();
    let opts = ServiceTransportOptions {
        request_timeout: Duration::from_millis(150),
        reconcile_timeout: Duration::from_millis(500),
        ..test_options(&pipe.name)
    };
    let client = ServiceTransport::connect_with_options(opts)
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let state = Arc::new(Mutex::new(MockStreamState {
        active: HashMap::new(),
        ever_activated: Vec::new(),
        status_queries_conn1: 0,
        conn1_closed_observed: false,
    }));

    let c1 = next_server(&mut pipe).await;
    let state_c1 = state.clone();
    let conn1_task = tokio::spawn(async move {
        let mut c1 = c1;
        let mut sub_received_at: Option<tokio::time::Instant> = None;
        let mut activated = false;
        let safety_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while tokio::time::Instant::now() < safety_deadline {
            if !activated
                && sub_received_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(220))
            {
                activated = true;
                let mut st = state_c1.lock().unwrap();
                st.active.insert(sid_a, 1);
                st.ever_activated.push(sid_a);
            }
            match read_outcome(&mut c1, Duration::from_millis(40)).await {
                ReadOutcome::Req(req) => match &req.command {
                    ServiceCommand::SubscribeEvents(_) => {
                        assert!(
                            sub_received_at.is_none(),
                            "inconclusive subscribe must never be retried on the same live pipe"
                        );
                        sub_received_at = Some(tokio::time::Instant::now());
                    }
                    ServiceCommand::OperationStatus { .. } => {
                        // Simulate operation_status queries hanging/timing out with no response.
                        state_c1.lock().unwrap().status_queries_conn1 += 1;
                    }
                    other => panic!("unexpected command on conn1: {other:?}"),
                },
                ReadOutcome::Timeout => {}
                ReadOutcome::Closed => {
                    // Mirror M21 StreamRegistry::close_connection(conn_id, Disconnected): all streams
                    // belonging to the closed pipe connection are removed on EOF.
                    let mut st = state_c1.lock().unwrap();
                    st.active.retain(|_, owner| *owner != 1);
                    st.conn1_closed_observed = true;
                    break;
                }
            }
        }
    });

    let state_c2 = state.clone();
    let client_task = {
        let client = client.clone();
        tokio::spawn(async move {
            let stream = client.traffic_stream().await.unwrap();
            stream.cancel();
            stream
        })
    };

    let mut c2 = next_server(&mut pipe).await;
    let sub2 = c2.read_req_or_panic(Duration::from_secs(3)).await;
    assert!(matches!(sub2.command, ServiceCommand::SubscribeEvents(_)));
    c2.send_resp(
        &sub2.ok_response(ServiceResult::SubscribeEvents(one_sub_result(
            core_gen,
            sid_b,
            EventStreamKind::Traffic,
        ))),
    )
    .await;
    state_c2.lock().unwrap().active.insert(sid_b, 2);

    // Handle unsubscribe for sid_b on cancel and confirm stream is removed from active registry.
    let un2 = c2.read_req_or_panic(Duration::from_secs(3)).await;
    let ServiceCommand::UnsubscribeEvents(u) = &un2.command else {
        panic!("expected unsubscribe on conn2, got {:?}", un2.command);
    };
    assert_eq!(u.stream_id, sid_b);
    c2.send_resp(
        &un2.ok_response(ServiceResult::UnsubscribeEvents(UnsubscribeEventsResult {
            stream_id: sid_b,
            removed: true,
        })),
    )
    .await;
    state_c2.lock().unwrap().active.remove(&sid_b);

    client_task.await.unwrap();
    tokio::time::timeout(Duration::from_secs(6), conn1_task)
        .await
        .expect("conn1 handler observed pipe close within timeout")
        .unwrap();

    let st = state.lock().unwrap();
    assert!(
        st.conn1_closed_observed,
        "transport must close live pipe on inconclusive cleanup"
    );
    assert!(
        st.status_queries_conn1 >= 1,
        "attempted operation_status reconciliation before closing pipe"
    );
    assert!(
        st.ever_activated.contains(&sid_a),
        "test genuinely exercised a late-activated server stream that would have been orphaned"
    );
    assert!(
        !st.active.contains_key(&sid_a),
        "orphan sid_a must have been cleaned up by pipe close"
    );
    assert!(
        st.active.is_empty(),
        "no active streams remain after cancel"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_same_id_and_op_seq_replay_no_reexecution_and_conflict() {
    let mut pipe = start_mock_pipe("explicit-replay");
    let core_gen = Uuid::new_v4();
    let cfg_gen = Uuid::new_v4();
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let exec_count = Arc::new(AtomicUsize::new(0));
    let replay_count = Arc::new(AtomicUsize::new(0));
    let seen_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
    let exec_s = exec_count.clone();
    let replay_s = replay_count.clone();
    let seqs_s = seen_seqs.clone();

    let server_task = tokio::spawn(async move {
        let mut journal = OperationJournal::new();
        let mut conn = next_server(&mut pipe).await;
        while let Some(req) = conn.read_req(Duration::from_secs(3)).await {
            let st = ServiceStatus {
                highest_received_op_seq: journal.highest_received_op_seq(),
                last_completed_op_seq: journal.last_completed_op_seq(),
                ..running_status(core_gen)
            };
            if let ServiceCommand::OperationStatus { operation_id } = req.command {
                let report = journal.operation_status(operation_id);
                conn.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
                    .await;
                continue;
            }
            let (Some(op_id), Some(op_seq)) = (req.operation_id(), req.op_seq()) else {
                panic!("expected journaled command, got {:?}", req.command);
            };
            seqs_s.lock().unwrap().push(op_seq);
            let hash = req.request_hash().unwrap();
            match journal.admit(op_id, op_seq, &hash) {
                Ok(AdmissionDecision::Execute) => {
                    exec_s.fetch_add(1, Ordering::SeqCst);
                    let result = match &req.command {
                        ServiceCommand::CoreRequest(_) => {
                            ServiceResult::CoreRequest(CoreResponseResult {
                                status: 200,
                                body: Some(json!({ "version": "original-v1" })),
                            })
                        }
                        ServiceCommand::ApplyConfig(_) => {
                            ServiceResult::ApplyConfig(ApplyConfigResult {
                                core_generation: core_gen,
                                config_generation: cfg_gen,
                            })
                        }
                        other => panic!("unexpected journaled command: {other:?}"),
                    };
                    let state = if matches!(req.command, ServiceCommand::ApplyConfig(_)) {
                        OperationState::Committed
                    } else {
                        OperationState::Completed
                    };
                    journal
                        .finish(
                            op_id,
                            state,
                            Some(serde_json::to_value(&result).unwrap()),
                            None,
                        )
                        .unwrap();
                    conn.send_resp(&req.ok_response(result)).await;
                }
                Ok(AdmissionDecision::Replay(record)) => {
                    replay_s.fetch_add(1, Ordering::SeqCst);
                    if let Some(err) = record.error {
                        conn.send_resp(&req.error_response(err)).await;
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
                    conn.send_resp(&req.error_response(ae.to_service_error(Some(st))))
                        .await;
                }
            }
        }
    });

    let core_cmd = CoreRequestCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 700,
        core_generation: core_gen,
        method: CoreMethod::Get,
        path: "/version".to_string(),
        query: String::new(),
        body: None,
    };
    let r1 = client.core_request(core_cmd.clone()).await.unwrap();
    let r2 = client.core_request(core_cmd.clone()).await.unwrap();
    assert_eq!(r1, r2);
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);
    assert_eq!(replay_count.load(Ordering::SeqCst), 1);

    let ac = apply_cmd_fixture(Uuid::new_v4(), 800, core_gen);
    let a1 = client.apply_config(ac.clone()).await.unwrap();
    let a2 = client.apply_config(ac.clone()).await.unwrap();
    assert_eq!(a1, a2);
    assert_eq!(a1.config_generation, cfg_gen);
    assert_eq!(
        exec_count.load(Ordering::SeqCst),
        2,
        "apply replay must not re-execute"
    );
    assert_eq!(replay_count.load(Ordering::SeqCst), 2);

    // Auto-allocated op_seq after explicit 800 must exceed 800 without StaleOperation reexecution.
    let v_auto = client.version().await.unwrap();
    assert_eq!(v_auto.version, "original-v1");
    assert_eq!(exec_count.load(Ordering::SeqCst), 3);
    assert_eq!(replay_count.load(Ordering::SeqCst), 2);

    // Same operation_id + same explicit op_seq but different content -> IdempotencyConflict, no execution.
    let mut conflict_cmd = core_cmd.clone();
    conflict_cmd.path = "/proxies".to_string();
    let e1 = client.core_request(conflict_cmd).await.unwrap_err();
    assert_eq!(
        e1.service_code(),
        Some(ServiceErrorCode::IdempotencyConflict)
    );
    // Same operation_id with op_seq 0 (fresh seq) and different content also conflicts.
    let e2 = client
        .core_request(CoreRequestCommand {
            op_seq: 0,
            path: "/proxies".to_string(),
            ..core_cmd
        })
        .await
        .unwrap_err();
    assert_eq!(
        e2.service_code(),
        Some(ServiceErrorCode::IdempotencyConflict)
    );
    assert_eq!(
        exec_count.load(Ordering::SeqCst),
        3,
        "conflicts never execute business command"
    );

    client.close().await;
    server_task.await.unwrap();
    let seqs = seen_seqs.lock().unwrap();
    assert_eq!(seqs[0], 700);
    assert_eq!(seqs[1], 700);
    assert!(seqs[2] > 700);
}

async fn assert_mismatch_reconciles_committed(is_apply: bool) {
    let mut pipe = start_mock_pipe(if is_apply { "mm-apply" } else { "mm-core" });
    let core_gen = Uuid::new_v4();
    let real_cfg = Uuid::new_v4();
    let bogus_cfg = Uuid::new_v4();
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let first = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let op_id = first.operation_id().unwrap();
        let op_seq = first.op_seq().unwrap();

        let bogus_result = if is_apply {
            assert!(matches!(first.command, ServiceCommand::ApplyConfig(_)));
            ServiceResult::ApplyConfig(ApplyConfigResult {
                core_generation: core_gen,
                config_generation: bogus_cfg,
            })
        } else {
            assert!(matches!(first.command, ServiceCommand::CoreRequest(_)));
            ServiceResult::CoreRequest(CoreResponseResult {
                status: 200,
                body: Some(json!({ "version": "bogus-wrong-version" })),
            })
        };
        let bogus_env = ResponseEnvelope {
            request_id: Some(first.request_id),
            operation_id: if is_apply {
                Some(Uuid::new_v4())
            } else {
                Some(op_id)
            },
            op_seq: Some(if is_apply { op_seq } else { op_seq + 1 }),
            result: Some(bogus_result),
            error: None,
        };
        c1.send_resp(&bogus_env).await;
        drop(c1);

        // Reconciliation must occur on a fresh pipe before any retry.
        let mut c2 = next_server(&mut pipe).await;
        let probe = c2.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(
            matches!(probe.command, ServiceCommand::OperationStatus { operation_id } if operation_id == op_id),
            "first frame after metadata mismatch must be operation_status, got {:?}",
            probe.command
        );

        if is_apply {
            let real_result = ServiceResult::ApplyConfig(ApplyConfigResult {
                core_generation: core_gen,
                config_generation: real_cfg,
            });
            let report = core_report(
                op_id,
                Some(op_seq),
                OperationState::Committed,
                Some(serde_json::to_value(real_result).unwrap()),
                op_seq,
            );
            c2.send_resp(&probe.ok_response(ServiceResult::OperationStatus(report)))
                .await;
            assert!(
                c2.read_req(Duration::from_millis(300)).await.is_none(),
                "committed apply must never be retried after mismatch"
            );
        } else {
            // Confirm NotFound-only retry: report NotFound, then expect exactly one retried core_request.
            let report = core_report(op_id, None, OperationState::NotFound, None, op_seq);
            c2.send_resp(&probe.ok_response(ServiceResult::OperationStatus(report)))
                .await;
            let retry = c2.read_req_or_panic(Duration::from_secs(3)).await;
            assert!(matches!(retry.command, ServiceCommand::CoreRequest(_)));
            assert_eq!(retry.operation_id(), Some(op_id));
            assert!(retry.op_seq().unwrap() > op_seq);
            c2.send_resp(&core_result(
                &retry,
                200,
                json!({ "version": "retried-after-notfound" }),
            ))
            .await;
        }
    });

    if is_apply {
        let out = client
            .apply_config(apply_cmd_fixture(Uuid::new_v4(), 0, core_gen))
            .await
            .unwrap();
        assert_eq!(
            out.config_generation, real_cfg,
            "returns committed journal result, not bogus mismatched frame"
        );
    } else {
        let out = client.version().await.unwrap();
        assert_eq!(out.version, "retried-after-notfound");
    }
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_config_metadata_mismatch_reconciles_committed_without_retry() {
    assert_mismatch_reconciles_committed(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_request_metadata_mismatch_reconciles_before_notfound_retry() {
    assert_mismatch_reconciles_committed(false).await;
}

fn subscribe_ok(req: &ServiceRequest, core_gen: Uuid, stream_id: Uuid) -> ResponseEnvelope {
    req.ok_response(ServiceResult::SubscribeEvents(SubscribeEventsResult {
        core_generation: core_gen,
        streams: vec![SubscribedStream {
            stream_id,
            kind: Kind::Traffic,
            level: None,
        }],
    }))
}

fn unsubscribe_ok(req: &ServiceRequest, stream_id: Uuid) -> ResponseEnvelope {
    req.ok_response(ServiceResult::UnsubscribeEvents(UnsubscribeEventsResult {
        stream_id,
        removed: true,
    }))
}

async fn wait_cancelled(stream: &core_api::RealtimeStream<core_api::TrafficSample>) {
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
    .expect("stream reaches Cancelled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_timeout_unsubscribes_old_stream_before_reconnect_on_same_pipe() {
    let mut pipe = start_mock_pipe("read-timeout-unsub");
    let gen1 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(gen1);

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let mut active = HashSet::new();

        let sub1 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(sub1.command, ServiceCommand::SubscribeEvents(_)));
        let sid1 = Uuid::new_v4();
        active.insert(sid1);
        c1.send_resp(&subscribe_ok(&sub1, gen1, sid1)).await;

        let un = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::UnsubscribeEvents(u) = &un.command else {
            panic!(
                "expected UnsubscribeEvents after read_timeout, got {:?}",
                un.command
            );
        };
        assert_eq!(
            u.stream_id, sid1,
            "read_timeout must unsubscribe old stream_id"
        );
        active.remove(&u.stream_id);
        c1.send_resp(&unsubscribe_ok(&un, sid1)).await;

        let st = c1.read_req_or_panic(Duration::from_secs(5)).await;
        assert!(
            matches!(st.command, ServiceCommand::Status { .. }),
            "status must run on same pipe after confirmed unsubscribe, got {:?}",
            st.command
        );
        c1.send_resp(&st.ok_response(ServiceResult::status(running_status(gen1))))
            .await;

        let sub2 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(
            matches!(sub2.command, ServiceCommand::SubscribeEvents(_)),
            "expected second subscribe on clean existing pipe, got {:?}",
            sub2.command
        );
        assert!(
            active.is_empty(),
            "old subscription must be removed server-side before resubscribing"
        );
        let sid2 = Uuid::new_v4();
        active.insert(sid2);
        c1.send_resp(&subscribe_ok(&sub2, gen1, sid2)).await;
        c1.send_ev(&EventEnvelope::new(
            gen1,
            sid2,
            ServiceEvent::Traffic { up: 77, down: 7 },
        ))
        .await;

        let un2 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(un2.command, ServiceCommand::UnsubscribeEvents(_)));
        active.remove(&sid2);
        assert!(active.is_empty());
        c1.send_resp(&unsubscribe_ok(&un2, sid2)).await;
    });

    let options = StreamOptions::default()
        .with_read_timeout(Some(Duration::from_millis(200)))
        .with_reconnect_policy(
            ReconnectPolicy::new(Duration::from_secs(1), Duration::from_secs(1))
                .with_max_attempts(Some(3)),
        );
    let stream = client.traffic_stream_with_options(options).await.unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(8), stream.recv())
        .await
        .expect("event after read_timeout reconnect")
        .unwrap();
    assert_eq!(ev.payload.up, 77);
    assert_eq!(stream.status(), core_api::StreamStatus::Connected);

    wait_cancelled(&stream).await;
    server_task.await.unwrap();
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_timeout_unsubscribe_failure_closes_pipe_and_never_reuses_old_connection() {
    let mut pipe = start_mock_pipe("read-timeout-unsub-fail");
    let gen1 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(gen1);

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let sub1 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let sid1 = Uuid::new_v4();
        c1.send_resp(&subscribe_ok(&sub1, gen1, sid1)).await;

        let un = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::UnsubscribeEvents(u) = &un.command else {
            panic!(
                "expected UnsubscribeEvents attempt on read_timeout, got {:?}",
                un.command
            );
        };
        assert_eq!(u.stream_id, sid1);
        // Never answer unsubscribe: client must time out, close this pipe, and never resubscribe on it.

        let server2 = tokio::time::timeout(Duration::from_secs(10), pipe.connections.recv())
            .await
            .expect("fresh pipe accepted within timeout")
            .expect("pipe channel open");
        let mut c2 = ServerStream::new(server2);
        let st = c2.read_req_or_panic(Duration::from_secs(8)).await;
        assert!(
            matches!(st.command, ServiceCommand::Status { .. }),
            "status after failed unsubscribe must use a fresh pipe, got {:?}",
            st.command
        );
        c2.send_resp(&st.ok_response(ServiceResult::status(running_status(gen1))))
            .await;

        let sub2 = c2.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(
            matches!(sub2.command, ServiceCommand::SubscribeEvents(_)),
            "resubscribe must happen on fresh pipe, got {:?}",
            sub2.command
        );
        let sid2 = Uuid::new_v4();
        assert_ne!(sid2, sid1);
        c2.send_resp(&subscribe_ok(&sub2, gen1, sid2)).await;
        c2.send_ev(&EventEnvelope::new(
            gen1,
            sid2,
            ServiceEvent::Traffic { up: 88, down: 8 },
        ))
        .await;

        assert!(
            c1.read_req(Duration::from_millis(300)).await.is_none(),
            "old pipe carrying leaked subscription must never receive new requests/subscribes"
        );

        let un2 = c2.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(un2.command, ServiceCommand::UnsubscribeEvents(_)));
        c2.send_resp(&unsubscribe_ok(&un2, sid2)).await;
    });

    let options = StreamOptions::default()
        .with_read_timeout(Some(Duration::from_millis(200)))
        .with_reconnect_policy(
            ReconnectPolicy::new(Duration::from_secs(1), Duration::from_secs(1))
                .with_max_attempts(Some(3)),
        );
    let stream = client.traffic_stream_with_options(options).await.unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(12), stream.recv())
        .await
        .expect("event on fresh pipe after failed unsubscribe")
        .unwrap();
    assert_eq!(ev.payload.up, 88);

    wait_cancelled(&stream).await;
    server_task.await.unwrap();
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_op_seq_recovery_preserves_real_transport_retry_budget() {
    let mut pipe = start_mock_pipe("stale-then-real-retry");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(core_gen);

    let fixed_op = Uuid::new_v4();
    let server_task = tokio::spawn(async move {
        let mut highest: u64 = 50;
        let mut admitted_seqs = Vec::new();

        let mut c1 = next_server(&mut pipe).await;
        let first = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(first.command, ServiceCommand::CoreRequest(_)));
        assert_eq!(first.operation_id(), Some(fixed_op));
        assert_eq!(
            first.op_seq(),
            Some(10),
            "explicit non-zero op_seq is preserved on initial attempt"
        );
        assert!(10 <= highest);
        let st = ServiceStatus {
            highest_received_op_seq: highest,
            last_completed_op_seq: 50,
            ..running_status(core_gen)
        };
        let stale_err =
            ServiceError::new(ServiceErrorCode::StaleOperation, "stale seq").with_status(st);
        c1.send_resp(&first.error_response(stale_err)).await;

        let probe1 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(
            probe1.command,
            ServiceCommand::OperationStatus { operation_id } if operation_id == fixed_op
        ));
        let nf1 = core_report(fixed_op, None, OperationState::NotFound, None, highest);
        c1.send_resp(&probe1.ok_response(ServiceResult::OperationStatus(nf1)))
            .await;

        let second = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(second.command, ServiceCommand::CoreRequest(_)));
        assert_eq!(second.operation_id(), Some(fixed_op));
        let second_seq = second.op_seq().unwrap();
        assert!(
            second_seq > 50,
            "stale retry must allocate seq > server highest"
        );
        admitted_seqs.push(second_seq);
        // Simulate disconnect before the journal record is persisted (only watermark advanced).
        highest = highest.max(second_seq);
        drop(c1);

        let mut c2 = next_server(&mut pipe).await;
        let probe2 = c2.read_req_or_panic(Duration::from_secs(5)).await;
        assert!(
            matches!(probe2.command, ServiceCommand::OperationStatus { operation_id } if operation_id == fixed_op),
            "must reconcile after disconnect before retrying, got {:?}",
            probe2.command
        );
        let nf2 = core_report(fixed_op, None, OperationState::NotFound, None, highest);
        c2.send_resp(&probe2.ok_response(ServiceResult::OperationStatus(nf2)))
            .await;

        let third = c2.read_req_or_panic(Duration::from_secs(5)).await;
        assert!(
            matches!(third.command, ServiceCommand::CoreRequest(_)),
            "real transport retry after NotFound must be sent even though StaleOperation happened first, got {:?}",
            third.command
        );
        assert_eq!(third.operation_id(), Some(fixed_op));
        let third_seq = third.op_seq().unwrap();
        assert!(third_seq > second_seq);
        admitted_seqs.push(third_seq);
        c2.send_resp(&core_result(
            &third,
            200,
            json!({ "version": "recovered-real-retry" }),
        ))
        .await;

        assert!(
            c2.read_req(Duration::from_millis(300)).await.is_none(),
            "no extra requests after success"
        );
        admitted_seqs
    });

    let res = client
        .core_request(CoreRequestCommand {
            operation_id: fixed_op,
            op_seq: 10,
            core_generation: core_gen,
            method: CoreMethod::Get,
            path: "/version".to_string(),
            query: String::new(),
            body: None,
        })
        .await
        .expect("core_request recovers from StaleOperation and still has a real transport retry");
    assert_eq!(res.status, 200);
    assert_eq!(res.body, Some(json!({ "version": "recovered-real-retry" })));
    let seqs = server_task.await.unwrap();
    assert_eq!(seqs.len(), 2);
    assert!(seqs[0] > 50 && seqs[1] > seqs[0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_explicit_op_seq_and_concurrent_out_of_order_auto_seq() {
    let mut pipe = start_mock_pipe("dup-ooo-op-seq");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(core_gen);

    let exec_count = Arc::new(AtomicUsize::new(0));
    let stale_count = Arc::new(AtomicUsize::new(0));
    let admitted_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
    let exec_s = exec_count.clone();
    let stale_s = stale_count.clone();
    let seqs_s = admitted_seqs.clone();

    let server_task = tokio::spawn(async move {
        let mut journal = OperationJournal::new();
        let mut conn = next_server(&mut pipe).await;
        while let Some(req) = conn.read_req(Duration::from_secs(5)).await {
            let st = ServiceStatus {
                highest_received_op_seq: journal.highest_received_op_seq(),
                last_completed_op_seq: journal.last_completed_op_seq(),
                ..running_status(core_gen)
            };
            if let ServiceCommand::OperationStatus { operation_id } = req.command {
                let report = journal.operation_status(operation_id);
                conn.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
                    .await;
                continue;
            }
            let (Some(op_id), Some(op_seq)) = (req.operation_id(), req.op_seq()) else {
                panic!("expected journaled request, got {:?}", req.command);
            };
            let hash = req.request_hash().unwrap();
            match journal.admit(op_id, op_seq, &hash) {
                Ok(AdmissionDecision::Execute) => {
                    exec_s.fetch_add(1, Ordering::SeqCst);
                    seqs_s.lock().unwrap().push(op_seq);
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
                }
                Ok(AdmissionDecision::Replay(record)) => {
                    let r: ServiceResult = serde_json::from_value(record.result.unwrap()).unwrap();
                    conn.send_resp(&req.ok_response(r)).await;
                }
                Ok(AdmissionDecision::InProgress(_) | AdmissionDecision::Interrupted(_)) => {
                    let report = journal.operation_status(op_id);
                    conn.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
                        .await;
                }
                Err(ae) => {
                    if ae.to_service_error(None).code == ServiceErrorCode::StaleOperation {
                        stale_s.fetch_add(1, Ordering::SeqCst);
                    }
                    conn.send_resp(&req.error_response(ae.to_service_error(Some(st))))
                        .await;
                }
            }
        }
    });

    let base_cmd = |op_id: Uuid, seq: u64, path: &str| CoreRequestCommand {
        operation_id: op_id,
        op_seq: seq,
        core_generation: core_gen,
        method: CoreMethod::Get,
        path: path.to_string(),
        query: String::new(),
        body: None,
    };

    let op_a = Uuid::new_v4();
    let r_a1 = client
        .core_request(base_cmd(op_a, 600, "/version"))
        .await
        .unwrap();
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);

    // Duplicate explicit op_seq under a NEW operation_id: server rejects StaleOperation; transport
    // must allocate a fresh sequence without re-executing the earlier command.
    let op_b = Uuid::new_v4();
    let r_b1 = client
        .core_request(base_cmd(op_b, 600, "/version"))
        .await
        .unwrap();
    assert_ne!(r_b1, r_a1);
    assert_eq!(exec_count.load(Ordering::SeqCst), 2);

    // Replaying original (operation_id, op_seq) verbatim replays journal without re-execution.
    let r_a2 = client
        .core_request(base_cmd(op_a, 600, "/version"))
        .await
        .unwrap();
    assert_eq!(r_a1, r_a2);
    assert_eq!(exec_count.load(Ordering::SeqCst), 2);

    // Concurrent auto-seq requests must arrive in strictly increasing sequence order (allocated
    // while holding the pipe writer lock) and trigger zero self-inflicted StaleOperation.
    let before_stale = stale_count.load(Ordering::SeqCst);
    let before_exec = exec_count.load(Ordering::SeqCst);
    let results = futures_util::future::join_all((0..12).map(|_| client.version())).await;
    for r in results {
        assert!(r.is_ok(), "concurrent version failed: {r:?}");
    }
    assert_eq!(exec_count.load(Ordering::SeqCst), before_exec + 12);
    assert_eq!(
        stale_count.load(Ordering::SeqCst),
        before_stale,
        "concurrent auto-allocated op_seq must not go out of order on the wire"
    );

    client.close().await;
    server_task.await.unwrap();

    let seqs = admitted_seqs.lock().unwrap();
    assert!(
        seqs.windows(2).all(|w| w[0] < w[1]),
        "admitted seqs not sorted: {seqs:?}"
    );
    // 600, fresh > 600 for op_b, then 12 strictly increasing auto seqs (auto seq 601.. may include
    // status/op-status bumps, all unique and increasing here).
    assert_eq!(seqs[0], 600);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_watermark_sync_prevents_first_request_stale_operation() {
    let mut pipe = start_mock_pipe("status-watermark");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name)).unwrap();

    let server_task = tokio::spawn(async move {
        let mut journal = OperationJournal::new();
        let seed = Uuid::new_v4();
        journal.admit(seed, 900, "seed-hash").unwrap();
        journal
            .finish(
                seed,
                OperationState::Completed,
                Some(json!({"type":"stop_core"})),
                None,
            )
            .unwrap();

        let mut conn = next_server(&mut pipe).await;
        while let Some(req) = conn.read_req(Duration::from_secs(3)).await {
            let st = ServiceStatus {
                highest_received_op_seq: journal.highest_received_op_seq(),
                last_completed_op_seq: journal.last_completed_op_seq(),
                ..running_status(core_gen)
            };
            match &req.command {
                ServiceCommand::Status { .. } => {
                    conn.send_resp(&req.ok_response(ServiceResult::status(st)))
                        .await;
                }
                ServiceCommand::CoreRequest(_) => {
                    let op_id = req.operation_id().unwrap();
                    let op_seq = req.op_seq().unwrap();
                    assert!(
                        op_seq > 900,
                        "first core_request seq must exceed 900, got {op_seq}"
                    );
                    let hash = req.request_hash().unwrap();
                    match journal.admit(op_id, op_seq, &hash) {
                        Ok(AdmissionDecision::Execute) => {
                            let result = ServiceResult::CoreRequest(CoreResponseResult {
                                status: 200,
                                body: Some(json!({ "version": "fresh-no-stale" })),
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
                        }
                        other => panic!("unexpected admission outcome: {other:?}"),
                    }
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }
    });

    let v = client.version().await.unwrap();
    assert_eq!(v.version, "fresh-no-stale");
    client.close().await;
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_proxies_response_over_128kib_roundtrips_service_transport() {
    let mut pipe = start_mock_pipe("large-proxies");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::connect_pipe(&pipe.name)
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        let req = conn.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::CoreRequest(c) = &req.command else {
            panic!("expected CoreRequest for /proxies");
        };
        assert_eq!(c.path, "/proxies");
        assert_eq!(c.method, CoreMethod::Get);

        let mut proxies = serde_json::Map::new();
        for i in 0..300 {
            let label = format!("节点-{i}-{}", "l".repeat(120));
            proxies.insert(
                format!("node-{i}"),
                json!({
                    "name": label,
                    "type": "Shadowsocks",
                    "all": [format!("member-{i}-1"), format!("member-{i}-2")],
                    "history": [],
                    "pad": "p".repeat(768),
                }),
            );
        }
        let body = json!({ "proxies": proxies });
        let encoded_len = serde_json::to_vec(&body).unwrap().len();
        assert!(encoded_len > 128 * 1024, "body only {encoded_len} bytes");
        conn.send_resp(&core_result(&req, 200, body)).await;
    });

    let proxies = client.proxies().await.unwrap();
    assert_eq!(proxies.proxies.len(), 300);
    assert_eq!(
        proxies.proxies["node-299"].name,
        format!("节点-299-{}", "l".repeat(120))
    );
    assert_eq!(
        proxies.proxies["node-0"]
            .extra
            .get("pad")
            .and_then(Value::as_str),
        Some("p".repeat(768).as_str())
    );
    client.close().await;
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_and_operation_status_carry_512kib_results_over_service_transport() {
    let mut pipe = start_mock_pipe("large-replay-status");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::connect_pipe(&pipe.name)
        .await
        .unwrap()
        .with_core_generation(core_gen);
    let op_id = Uuid::new_v4();
    let expected_result = ServiceResult::CoreRequest(CoreResponseResult {
        status: 200,
        body: Some(json!({
            "marker": "big-idempotent-result",
            "blob": "z".repeat(512 * 1024),
        })),
    });
    let stored_value = serde_json::to_value(&expected_result).unwrap();
    assert!(
        serde_json::to_vec(&stored_value).unwrap().len()
            < service_ipc::idempotency::MAX_STORED_RESULT_BYTES
    );

    let expected_for_server = expected_result.clone();
    let server_task = tokio::spawn(async move {
        let mut journal = OperationJournal::new();
        let mut exec_count = 0usize;
        let mut replay_count = 0usize;
        let mut conn = next_server(&mut pipe).await;
        for _ in 0..3 {
            let req = conn.read_req_or_panic(Duration::from_secs(5)).await;
            match &req.command {
                ServiceCommand::CoreRequest(_) => match journal.admit_request(&req).unwrap() {
                    Some(AdmissionDecision::Execute) => {
                        exec_count += 1;
                        journal
                            .complete(
                                op_id,
                                Some(serde_json::to_value(&expected_for_server).unwrap()),
                            )
                            .unwrap();
                        conn.send_resp(&req.ok_response(expected_for_server.clone()))
                            .await;
                    }
                    Some(AdmissionDecision::Replay(record)) => {
                        replay_count += 1;
                        assert!(record.result.as_ref().is_some_and(|r| {
                            serde_json::to_vec(r).map(|b| b.len()).unwrap_or(0) >= 512 * 1024
                        }));
                        let stored: ServiceResult =
                            serde_json::from_value(record.result.unwrap()).unwrap();
                        conn.send_resp(&req.ok_response(stored)).await;
                    }
                    other => panic!("unexpected journal decision: {other:?}"),
                },
                ServiceCommand::OperationStatus { operation_id } => {
                    assert_eq!(*operation_id, op_id);
                    let report = journal.operation_status(*operation_id);
                    conn.send_resp(&req.ok_response(ServiceResult::OperationStatus(report)))
                        .await;
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }
        assert_eq!(exec_count, 1, "explicit op_seq replay must not re-execute");
        assert_eq!(replay_count, 1);
    });

    let make_cmd = || CoreRequestCommand {
        operation_id: op_id,
        op_seq: 42,
        core_generation: core_gen,
        method: CoreMethod::Get,
        path: "/proxies".to_string(),
        query: String::new(),
        body: None,
    };

    let first = client.core_request(make_cmd()).await.unwrap();
    let replay = client.core_request(make_cmd()).await.unwrap();
    assert_eq!(first, replay);
    assert!(first.body.as_ref().is_some_and(|b| {
        b.get("blob")
            .and_then(Value::as_str)
            .is_some_and(|s| s.len() == 512 * 1024)
    }));

    let status = client.operation_status(op_id).await.unwrap();
    assert_eq!(status.state, OperationState::Completed);
    let status_result: ServiceResult =
        serde_json::from_value(status.result.clone().unwrap()).unwrap();
    assert_eq!(status_result, expected_result);

    client.close().await;
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_transport_error_paths_redact_wp03_credentials() {
    let mut pipe = start_mock_pipe("wp03-error-redact");
    let client = ServiceTransport::connect_pipe(&pipe.name)
        .await
        .unwrap()
        .with_core_generation(Uuid::new_v4());

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        for message in [
            "upstream failed Authorization: Basic dXNlcjpwYXNz",
            "upstream failed Proxy-Authorization: Token proxyTokenSecret789",
            "node failed uuid=550e8400-e29b-41d4-a716-446655440000",
            "auth failed Bearer\u{00A0}NbspCredentialSecret and Bearer\u{2003}EmspaceCredentialSecret",
            "Header failure Authorization: Digest username=\"digestUserSecret\", response=\"digestRespSecret\"",
            "SigV4 failure Proxy-Authorization: AWS4-HMAC-SHA256 Credential=awsCredSecret/2026, SignedHeaders=host;x-amz-date, Signature=awsSignatureSecret",
            r#"{"ctx":"Authorization: Digest username=\"ali\\\"ce\", response=\"deadbeef\"", "keep":42}"#,
            "Tail failure Authorization: Digest username=\"alice\", response=deadbeef, malformedCommaTailSecret",
            r#"{"ctx":"Authorization: Bearer \"transportBearerSecret words\"", "keep":42}"#,
            r#"{"ctx":"Proxy-Authorization: Bearer \"transportProxyBearerSecret words\"", "keep":42}"#,
            r#"{"ctx":"Proxy-Authorization:\tBearer\t\"transportTabBearerSecret words\"","keep":42}"#,
            r#"Authorization: Digest username="alice", response=deadbeef, malformed"transportInnerQuoteSecret"#,
            r#"{"ctx":"prefix Bearer\ttransportStandaloneEscTabSec suffix","keep":42}"#,
            r#"{"ctx":"Authorization: Be\u0061rer transportEscapedSchemeSec","keep":42}"#,
            r#"{"ctx":"Authorization: Bearer \\\"transportNested2A transportNested2B\\\"","keep":42}"#,
        ] {
            let req = conn.read_req_or_panic(Duration::from_secs(3)).await;
            let raw_err = ServiceError {
                code: ServiceErrorCode::Internal,
                message: message.to_string(),
                status: None,
            };
            conn.send_resp(&req.error_response(raw_err)).await;
        }
    });

    for forbidden in [
        &["dXNlcjpwYXNz", "Basic"][..],
        &["proxyTokenSecret789"][..],
        &["550e8400-e29b-41d4-a716-446655440000"][..],
        &["NbspCredentialSecret", "EmspaceCredentialSecret"][..],
        &["digestUserSecret", "digestRespSecret", "Digest"][..],
        &["awsCredSecret", "awsSignatureSecret", "Signature"][..],
        &["ali", "deadbeef", "response="][..],
        &["malformedCommaTailSecret", "deadbeef"][..],
        &["transportBearerSecret"][..],
        &["transportProxyBearerSecret"][..],
        &["transportTabBearerSecret"][..],
        &["transportInnerQuoteSecret"][..],
        &["transportStandaloneEscTabSec"][..],
        &["transportEscapedSchemeSec"][..],
        &["transportNested2A", "transportNested2B"][..],
    ] {
        let err = client.version().await.unwrap_err();
        for rendered in [err.to_string(), format!("{err:?}")] {
            for secret in forbidden {
                assert!(!rendered.contains(secret), "{secret} leaked in {rendered}");
            }
        }
    }
    client.close().await;
    server_task.await.unwrap();
}

async fn wait_stream_closed_error(
    stream: &core_api::RealtimeStream<core_api::TrafficSample>,
) -> core_api::ApiError {
    let mut rx = stream.watch_status();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let core_api::StreamStatus::Closed { error: Some(err) } = &*rx.borrow_and_update() {
                return err.clone();
            }
            rx.changed().await.expect("status channel open");
        }
    })
    .await
    .expect("stream reaches Closed with error")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_timeout_reports_timeout_error_when_reconnect_budget_exhausted() {
    let mut pipe = start_mock_pipe("read-timeout-kind");
    let gen1 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(gen1);
    let options = StreamOptions::default()
        .with_read_timeout(Some(Duration::from_millis(150)))
        .with_reconnect_policy(
            ReconnectPolicy::new(Duration::from_millis(50), Duration::from_millis(50))
                .with_max_attempts(Some(0)),
        );

    let server_fut = async {
        let mut c1 = next_server(&mut pipe).await;
        let sub1 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let sid1 = Uuid::new_v4();
        c1.send_resp(&subscribe_ok(&sub1, gen1, sid1)).await;

        let un = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(un.command, ServiceCommand::UnsubscribeEvents(_)));
        c1.send_resp(&unsubscribe_ok(&un, sid1)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    let client_fut = async {
        let stream = client.traffic_stream_with_options(options).await.unwrap();
        let err = wait_stream_closed_error(&stream).await;
        assert!(
            matches!(err.kind, ApiErrorKind::Timeout),
            "read_timeout must surface Timeout, got {err:?}"
        );
        stream.cancel();
    };

    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(server_fut, client_fut);
    })
    .await
    .expect("read_timeout test completes");
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_stops_immediately_on_invalid_request_from_status_and_keeps_real_error() {
    let mut pipe = start_mock_pipe("reconnect-nonretry-status");
    let gen1 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(gen1);
    let options = StreamOptions::default().with_reconnect_policy(
        ReconnectPolicy::new(Duration::from_millis(40), Duration::from_millis(40))
            .with_max_attempts(Some(20)),
    );

    let server_fut = async {
        let mut c1 = next_server(&mut pipe).await;
        let sub1 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let sid1 = Uuid::new_v4();
        c1.send_resp(&subscribe_ok(&sub1, gen1, sid1)).await;

        c1.send_ev(&EventEnvelope::new(
            gen1,
            sid1,
            ServiceEvent::StreamEnded {
                reason: StreamEndReason::Disconnected,
            },
        ))
        .await;

        let un = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(un.command, ServiceCommand::UnsubscribeEvents(_)));
        c1.send_resp(&unsubscribe_ok(&un, sid1)).await;

        let st = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(st.command, ServiceCommand::Status { .. }));
        c1.send_resp(&st.error_response(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            "status rejected non-retryably",
        )))
        .await;

        assert!(
            c1.read_req(Duration::from_millis(400)).await.is_none(),
            "no further reconnect requests after non-retryable status error"
        );
    };
    let client_fut = async {
        let stream = client.traffic_stream_with_options(options).await.unwrap();
        let err = wait_stream_closed_error(&stream).await;
        assert_eq!(
            err.service_code(),
            Some(ServiceErrorCode::InvalidRequest),
            "closed error must be the real InvalidRequest error, got {err:?}"
        );
        stream.cancel();
    };

    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(server_fut, client_fut);
    })
    .await
    .expect("non-retryable status reconnect test completes");
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_stops_immediately_on_generation_mismatch_from_subscribe() {
    let mut pipe = start_mock_pipe("reconnect-nonretry-sub");
    let gen1 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(gen1);
    let options = StreamOptions::default().with_reconnect_policy(
        ReconnectPolicy::new(Duration::from_millis(40), Duration::from_millis(40))
            .with_max_attempts(Some(20)),
    );

    let server_fut = async {
        let mut c1 = next_server(&mut pipe).await;
        let sub1 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let sid1 = Uuid::new_v4();
        c1.send_resp(&subscribe_ok(&sub1, gen1, sid1)).await;

        c1.send_ev(&EventEnvelope::new(
            gen1,
            sid1,
            ServiceEvent::StreamEnded {
                reason: StreamEndReason::Disconnected,
            },
        ))
        .await;

        let un = c1.read_req_or_panic(Duration::from_secs(3)).await;
        c1.send_resp(&unsubscribe_ok(&un, sid1)).await;

        let st = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(st.command, ServiceCommand::Status { .. }));
        c1.send_resp(&st.ok_response(ServiceResult::status(running_status(gen1))))
            .await;

        let sub2 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(sub2.command, ServiceCommand::SubscribeEvents(_)));
        c1.send_resp(&sub2.error_response(ServiceError::new(
            ServiceErrorCode::CoreGenerationMismatch,
            "generation mismatch during resubscribe",
        )))
        .await;

        assert!(
            c1.read_req(Duration::from_millis(400)).await.is_none(),
            "no further resubscribe after CoreGenerationMismatch"
        );
    };
    let client_fut = async {
        let stream = client.traffic_stream_with_options(options).await.unwrap();
        let err = wait_stream_closed_error(&stream).await;
        assert_eq!(
            err.service_code(),
            Some(ServiceErrorCode::CoreGenerationMismatch),
            "closed error must retain CoreGenerationMismatch, got {err:?}"
        );
        stream.cancel();
    };

    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(server_fut, client_fut);
    })
    .await
    .expect("non-retryable subscribe reconnect test completes");
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_core_ignores_transient_post_restart_status_failure() {
    let mut pipe = start_mock_pipe("restart-transient-status");
    let gen1 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(gen1);

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let restart = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(
            restart.command,
            ServiceCommand::RestartCore { .. }
        ));
        c1.send_resp(&restart.ok_response(ServiceResult::RestartCore))
            .await;

        let st = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(st.command, ServiceCommand::Status { .. }));
        c1.send_resp(&st.error_response(ServiceError::new(
            ServiceErrorCode::Timeout,
            "transient status failure",
        )))
        .await;
    });

    let res = client.restart_core().await;
    assert!(
        res.is_ok(),
        "restart_core must succeed despite transient status failure: {res:?}"
    );
    assert_eq!(client.core_generation(), None);
    server_task.await.unwrap();
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_query_preserves_get_connection_error_on_retry() {
    let mut pipe = start_mock_pipe("query-get-conn-err");
    let mut opts = test_options(&pipe.name);
    opts.connect_timeout = Duration::from_millis(400);
    let client = ServiceTransport::with_options(opts).unwrap();

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let first = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(first.command, ServiceCommand::Status { .. }));
        drop(c1);
        pipe.cancel.cancel();
        pipe.task.abort();
    });

    let err = client.status().await.unwrap_err();
    match &err.kind {
        ApiErrorKind::Timeout => {}
        ApiErrorKind::Transport { detail } => {
            assert!(
                detail.contains("failed to open service pipe"),
                "expected real get_connection pipe-open error, got {detail}"
            );
        }
        other => panic!("expected real get_connection error, got {other:?}"),
    }

    server_task.await.unwrap();
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_json_resolves_uncached_generation_once_per_request() {
    let mut pipe = start_mock_pipe("core-json-once-gen");
    let gen1 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name)).unwrap();
    assert_eq!(client.core_generation(), None);

    let server_task = tokio::spawn(async move {
        let mut c1 = next_server(&mut pipe).await;
        let st = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(
            matches!(st.command, ServiceCommand::Status { .. }),
            "uncached generation resolves via one status call, got {:?}",
            st.command
        );
        c1.send_resp(&st.ok_response(ServiceResult::status(running_status(gen1))))
            .await;

        let core = c1.read_req_or_panic(Duration::from_secs(3)).await;
        match &core.command {
            ServiceCommand::CoreRequest(cmd) => {
                assert_eq!(cmd.core_generation, gen1);
                assert_eq!(cmd.path, "/version");
            }
            other => panic!("expected CoreRequest, got {other:?}"),
        }
        c1.send_resp(&core_result(&core, 200, json!({"version": "1.19.35"})))
            .await;

        assert!(
            c1.read_req(Duration::from_millis(250)).await.is_none(),
            "core_json must not issue a second generation/status lookup"
        );
    });

    let version = client.version().await.unwrap();
    assert_eq!(version.version, "1.19.35");
    server_task.await.unwrap();
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_events_after_subscribe_response_are_routed_before_close() {
    const ROUNDS: u32 = 64;
    let mut pipe = start_mock_pipe("immediate-first-frame");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        for round in 0..ROUNDS {
            let sub = conn.read_req_or_panic(Duration::from_secs(3)).await;
            assert!(matches!(sub.command, ServiceCommand::SubscribeEvents(_)));
            let sid = Uuid::new_v4();
            let resp = sub.ok_response(ServiceResult::SubscribeEvents(SubscribeEventsResult {
                core_generation: core_gen,
                streams: vec![SubscribedStream {
                    stream_id: sid,
                    kind: EventStreamKind::Logs,
                    level: Some(service_ipc::LogLevel::Info),
                }],
            }));
            let ev_log = EventEnvelope::new(
                core_gen,
                sid,
                ServiceEvent::Log {
                    level: service_ipc::LogLevel::Info,
                    payload: format!("round-{round}-immediate"),
                },
            );
            let ev_end = EventEnvelope::new(
                core_gen,
                sid,
                ServiceEvent::StreamEnded {
                    reason: StreamEndReason::CoreStopped,
                },
            );
            let mut burst = service_ipc::encode_response_frame(&resp).unwrap();
            burst.extend_from_slice(&service_ipc::encode_event_frame(&ev_log).unwrap());
            burst.extend_from_slice(&service_ipc::encode_event_frame(&ev_end).unwrap());
            conn.send_raw(&burst).await;
        }
        assert!(
            conn.read_req(Duration::from_millis(200)).await.is_none(),
            "CoreStopped stream close must not trigger reconnect or extra requests"
        );
    });

    for round in 0..ROUNDS {
        let stream = client.logs_stream(LogLevel::Info).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), stream.recv())
            .await
            .expect("first immediate log must arrive")
            .expect("log channel yields first event");
        assert_eq!(first.payload.log_type, "info");
        assert_eq!(first.payload.payload, format!("round-{round}-immediate"));

        tokio::time::timeout(Duration::from_secs(2), async {
            let mut rx = stream.watch_status();
            loop {
                if matches!(
                    *rx.borrow_and_update(),
                    core_api::StreamStatus::Closed { .. }
                ) {
                    break;
                }
                rx.changed().await.unwrap();
            }
        })
        .await
        .expect("stream reaches Closed after StreamEnded");

        assert_eq!(stream.dropped_count(), 0);
        assert_eq!(stream.invalid_frame_count(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), stream.recv())
                .await
                .expect("stream output closes")
                .is_none(),
            "no duplicate delivery after first log"
        );
    }

    server_task.await.unwrap();
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribe_burst_log_end_then_eof_never_loses_or_strands_stream() {
    const ROUNDS: u32 = 32;
    let mut pipe = start_mock_pipe("immediate-burst-eof");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let server_fut = async {
        for round in 0..ROUNDS {
            let mut conn = next_server(&mut pipe).await;
            let sub = conn.read_req_or_panic(Duration::from_secs(3)).await;
            assert!(matches!(sub.command, ServiceCommand::SubscribeEvents(_)));
            let sid = Uuid::new_v4();
            let resp = sub.ok_response(ServiceResult::SubscribeEvents(SubscribeEventsResult {
                core_generation: core_gen,
                streams: vec![SubscribedStream {
                    stream_id: sid,
                    kind: EventStreamKind::Logs,
                    level: Some(service_ipc::LogLevel::Info),
                }],
            }));
            let ev_log = EventEnvelope::new(
                core_gen,
                sid,
                ServiceEvent::Log {
                    level: service_ipc::LogLevel::Info,
                    payload: format!("round-{round}-eof"),
                },
            );
            let ev_end = EventEnvelope::new(
                core_gen,
                sid,
                ServiceEvent::StreamEnded {
                    reason: StreamEndReason::CoreStopped,
                },
            );
            let mut burst = service_ipc::encode_response_frame(&resp).unwrap();
            burst.extend_from_slice(&service_ipc::encode_event_frame(&ev_log).unwrap());
            burst.extend_from_slice(&service_ipc::encode_event_frame(&ev_end).unwrap());
            conn.send_raw(&burst).await;
            drop(conn);
        }
    };

    let client_fut = async {
        for round in 0..ROUNDS {
            let stream =
                tokio::time::timeout(Duration::from_secs(3), client.logs_stream(LogLevel::Info))
                    .await
                    .expect("logs_stream returns without hanging")
                    .unwrap();
            let first = tokio::time::timeout(Duration::from_secs(2), stream.recv())
                .await
                .expect("first burst log must arrive before close")
                .expect("stream yields log event");
            assert_eq!(first.payload.payload, format!("round-{round}-eof"));

            tokio::time::timeout(Duration::from_secs(2), async {
                let mut rx = stream.watch_status();
                loop {
                    if matches!(
                        *rx.borrow_and_update(),
                        core_api::StreamStatus::Closed { .. }
                    ) {
                        break;
                    }
                    rx.changed().await.unwrap();
                }
            })
            .await
            .expect("stream reaches Closed and never stays Connected indefinitely");

            assert_eq!(stream.dropped_count(), 0);
            assert!(
                tokio::time::timeout(Duration::from_millis(300), stream.recv())
                    .await
                    .expect("output channel closes")
                    .is_none(),
                "no duplicate delivery after burst close"
            );
        }
    };

    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(server_fut, client_fut);
    })
    .await
    .expect("all immediate burst + EOF rounds complete");
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frame_too_large_maps_actual_server_and_context_limits() {
    let mut pipe = start_mock_pipe("frame-too-large-limit");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;

        let r1 = conn.read_req_or_panic(Duration::from_secs(3)).await;
        let reported = service_ipc::FrameError::FrameTooLarge {
            size: service_ipc::MAX_CONFIG_FRAME_BYTES + 1024,
            limit: service_ipc::MAX_CONFIG_FRAME_BYTES,
        };
        conn.send_resp(&r1.error_response(ServiceError::new(
            ServiceErrorCode::FrameTooLarge,
            reported.to_string(),
        )))
        .await;

        let r2 = conn.read_req_or_panic(Duration::from_secs(3)).await;
        let response_report = service_ipc::FrameError::FrameTooLarge {
            size: service_ipc::MAX_RESPONSE_FRAME_BYTES + 2048,
            limit: service_ipc::MAX_RESPONSE_FRAME_BYTES,
        };
        conn.send_resp(&r2.error_response(ServiceError::new(
            ServiceErrorCode::FrameTooLarge,
            response_report.to_string(),
        )))
        .await;

        let r3 = conn.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(r3.command, ServiceCommand::Status { .. }));
        conn.send_resp(&r3.error_response(ServiceError::new(
            ServiceErrorCode::FrameTooLarge,
            "request frame rejected by peer",
        )))
        .await;

        let r4 = conn.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(r4.command, ServiceCommand::ApplyConfig(_)));
        conn.send_resp(&r4.error_response(ServiceError::new(
            ServiceErrorCode::FrameTooLarge,
            "config request frame too large",
        )))
        .await;
    });

    let err1 = client.version().await.unwrap_err();
    assert_eq!(
        err1.kind,
        ApiErrorKind::ResponseTooLarge {
            limit: service_ipc::MAX_CONFIG_FRAME_BYTES
        },
        "must use limit reported by peer: {err1:?}"
    );

    let err2 = client.version().await.unwrap_err();
    assert_eq!(
        err2.kind,
        ApiErrorKind::ResponseTooLarge {
            limit: service_ipc::MAX_RESPONSE_FRAME_BYTES
        },
        "must report response limit from server context: {err2:?}"
    );

    let err3 = client.status().await.unwrap_err();
    assert_eq!(
        err3.kind,
        ApiErrorKind::ResponseTooLarge {
            limit: service_ipc::MAX_NORMAL_FRAME_BYTES
        },
        "normal request fallback uses normal frame limit: {err3:?}"
    );

    let err4 = client
        .apply_config(apply_cmd_fixture(Uuid::new_v4(), 0, core_gen))
        .await
        .unwrap_err();
    assert_eq!(
        err4.kind,
        ApiErrorKind::ResponseTooLarge {
            limit: service_ipc::MAX_CONFIG_FRAME_BYTES
        },
        "config request fallback uses config frame limit: {err4:?}"
    );

    server_task.await.unwrap();
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_stops_immediately_on_invalid_stream_from_subscribe() {
    let mut pipe = start_mock_pipe("reconnect-nonretry-invalid-stream");
    let gen1 = Uuid::new_v4();
    let client = ServiceTransport::with_options(test_options(&pipe.name))
        .unwrap()
        .with_core_generation(gen1);
    let options = StreamOptions::default().with_reconnect_policy(
        ReconnectPolicy::new(Duration::from_millis(40), Duration::from_millis(40))
            .with_max_attempts(Some(20)),
    );

    let server_fut = async {
        let mut c1 = next_server(&mut pipe).await;
        let sub1 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        let sid1 = Uuid::new_v4();
        c1.send_resp(&subscribe_ok(&sub1, gen1, sid1)).await;

        c1.send_ev(&EventEnvelope::new(
            gen1,
            sid1,
            ServiceEvent::StreamEnded {
                reason: StreamEndReason::Disconnected,
            },
        ))
        .await;

        let un = c1.read_req_or_panic(Duration::from_secs(3)).await;
        c1.send_resp(&unsubscribe_ok(&un, sid1)).await;

        let st = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(st.command, ServiceCommand::Status { .. }));
        c1.send_resp(&st.ok_response(ServiceResult::status(running_status(gen1))))
            .await;

        let sub2 = c1.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(sub2.command, ServiceCommand::SubscribeEvents(_)));
        c1.send_resp(&sub2.error_response(ServiceError::new(
            ServiceErrorCode::InvalidStream,
            "stream id is invalid during resubscribe",
        )))
        .await;

        assert!(
            c1.read_req(Duration::from_millis(400)).await.is_none(),
            "no further reconnect requests after InvalidStream during resubscribe"
        );
    };
    let client_fut = async {
        let stream = client.traffic_stream_with_options(options).await.unwrap();
        let err = wait_stream_closed_error(&stream).await;
        assert_eq!(
            err.service_code(),
            Some(ServiceErrorCode::InvalidStream),
            "closed error must retain InvalidStream, got {err:?}"
        );
        stream.cancel();
    };

    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(server_fut, client_fut);
    })
    .await
    .expect("InvalidStream reconnect stop test completes");
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_transport_rule_provider_list_and_refresh_over_ipc() {
    let mut pipe = start_mock_pipe("rule-providers-ipc");
    let core_gen = Uuid::new_v4();
    let client = ServiceTransport::connect_with_options(test_options(&pipe.name))
        .await
        .unwrap()
        .with_core_generation(core_gen);

    let server_task = tokio::spawn(async move {
        let mut conn = next_server(&mut pipe).await;
        for _ in 0..3 {
            let req = conn.read_req_or_panic(Duration::from_secs(3)).await;
            let ServiceCommand::CoreRequest(c) = &req.command else {
                panic!("expected CoreRequest");
            };
            assert_eq!(c.core_generation, core_gen);
            assert!(c.query.is_empty() && c.body.is_none());
            match (c.method, c.path.as_str()) {
                (CoreMethod::Get, "/providers/rules") => {
                    conn.send_resp(&core_result(
                        &req,
                        200,
                        json!({"providers": {"rule set/a": {
                            "name": "rule set/a", "type": "Rule", "behavior": "IPCIDR",
                            "format": "Mrs", "vehicleType": "HTTP", "ruleCount": 99,
                            "updatedAt": "2026-12-27T08:00:00Z"
                        }}}),
                    ))
                    .await;
                }
                (CoreMethod::Put, "/providers/rules/fail-ipc") => {
                    conn.send_resp(&core_result(
                        &req,
                        503,
                        json!({"message": "rule update failed"}),
                    ))
                    .await;
                }
                (CoreMethod::Put, p) if p.starts_with("/providers/rules/") => {
                    conn.send_resp(&core_result(&req, 204, Value::Null)).await;
                }
                other => panic!("unexpected core_request route: {other:?}"),
            }
        }
    });

    let listed = client.rule_providers().await.unwrap();
    assert_eq!(listed.providers.len(), 1);
    let info = &listed.providers["rule set/a"];
    assert_eq!(info.rule_count, 99);
    assert_eq!(info.behavior, "IPCIDR");
    assert_eq!(info.format, "Mrs");

    let special = "规则 / + % 名";
    client.update_rule_provider(special).await.unwrap();

    let err = client.update_rule_provider("fail-ipc").await.unwrap_err();
    assert_eq!(err.status(), Some(503), "{err:?}");
    server_task.await.unwrap();
}

#[tokio::test]
async fn geo_update_and_geo_status_transport_roundtrip_and_commit_guard() {
    use service_ipc::{
        ApplyGeoUpdateCommand, ApplyGeoUpdateResult, GeoStatusResult, GeoUpdateFileSpec,
    };

    let mut pipe = start_mock_pipe("geo");
    let pipe_name = pipe.name.clone();
    let core_gen_uuid = Uuid::new_v4();
    let commit = "4f81db400b04d08fc61fe1c525f1cc432fc00fb7".to_string();
    let commit_b = "b".repeat(40);
    let commit_c = commit.clone();

    let server_task = tokio::spawn(async move {
        let mut s = next_server(&mut pipe).await;

        let r1 = s.read_req_or_panic(Duration::from_secs(3)).await;
        assert!(matches!(r1.command, ServiceCommand::GetGeoStatus {}));
        s.send_resp(
            &r1.ok_response(ServiceResult::GetGeoStatus(GeoStatusResult {
                commit_sha: Some(commit),
                source_label: "github-meta-rules-dat".to_owned(),
                applied_at_unix: Some(1_800_000_000),
                files: service_ipc::geo::GEO_FILE_NAMES
                    .iter()
                    .map(|n| service_ipc::GeoFileStatusEntry {
                        name: (*n).to_owned(),
                        present: true,
                        bytes: 8192,
                    })
                    .collect(),
            })),
        )
        .await;

        let r2 = s.read_req_or_panic(Duration::from_secs(3)).await;
        let ServiceCommand::ApplyGeoUpdate(c2) = &r2.command else {
            panic!("expected apply_geo_update, got {:?}", r2.command.kind_str());
        };
        assert!(c2.op_seq > 0, "transport must allocate non-zero op_seq");
        s.send_resp(
            &r2.ok_response(ServiceResult::ApplyGeoUpdate(ApplyGeoUpdateResult {
                commit_sha: c2.commit_sha.clone(),
                updated: true,
                reloaded: true,
                core_running: true,
                core_generation: Some(core_gen_uuid),
            })),
        )
        .await;

        let r3 = s.read_req_or_panic(Duration::from_secs(3)).await;
        s.send_resp(
            &r3.ok_response(ServiceResult::ApplyGeoUpdate(ApplyGeoUpdateResult {
                commit_sha: "f".repeat(40),
                updated: true,
                reloaded: false,
                core_running: false,
                core_generation: None,
            })),
        )
        .await;
    });

    let t = ServiceTransport::connect_with_options(test_options(&pipe_name))
        .await
        .unwrap();
    let gs = t.geo_status().await.unwrap();
    assert_eq!(gs.commit_sha.as_deref(), Some(commit_c.as_str()));

    let op_id = Uuid::new_v4();
    let cmd = ApplyGeoUpdateCommand {
        operation_id: op_id,
        op_seq: 0,
        expected_core_generation: Some(core_gen_uuid),
        staging_dir: format!(r"C:\Users\u\geo-update-staging\{}", op_id.simple()),
        commit_sha: commit_c,
        release_id: 700,
        asset_ids: vec![1000, 1001, 1002],
        files: service_ipc::geo::GEO_FILE_NAMES
            .iter()
            .map(|n| GeoUpdateFileSpec {
                name: (*n).to_owned(),
                sha256: "a".repeat(64),
                size: 8192,
            })
            .collect(),
    };
    let applied = t.apply_geo_update(cmd.clone()).await.unwrap();
    assert!(applied.updated && applied.reloaded && applied.core_running);

    let mut cmd_bad = cmd;
    cmd_bad.commit_sha = commit_b;
    let bad_op_id = Uuid::new_v4();
    cmd_bad.operation_id = bad_op_id;
    cmd_bad.staging_dir = format!(r"C:\Users\u\geo-update-staging\{}", bad_op_id.simple());
    let err = t.apply_geo_update(cmd_bad).await.unwrap_err();
    assert!(format!("{err:?}").contains("commit_sha"), "{err:?}");
    server_task.await.unwrap();
    t.close().await;
}
