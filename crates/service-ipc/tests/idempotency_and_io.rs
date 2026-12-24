use std::time::Duration;

use serde_json::json;
use service_ipc::*;
use tokio::io::{AsyncWriteExt, duplex};
use uuid::Uuid;

fn hash_of(label: &str) -> String {
    sha256_hex(label.as_bytes())
}

#[test]
fn high_water_stale_conflict_and_replay_semantics() {
    let mut j = OperationJournal::new();
    let op1 = Uuid::new_v4();
    let h1 = hash_of("cmd1");

    assert_eq!(j.admit(op1, 1, &h1).unwrap(), AdmissionDecision::Execute);
    assert_eq!(j.highest_received_op_seq(), 1);
    assert_eq!(j.last_completed_op_seq(), 0);

    assert!(matches!(
        j.admit(op1, 1, &h1).unwrap(),
        AdmissionDecision::InProgress(_)
    ));
    assert_eq!(j.len(), 1);

    assert!(matches!(
        j.admit(op1, 1, &hash_of("changed")).unwrap_err(),
        AdmissionError::IdempotencyConflict { .. }
    ));
    let conflict_svc_err: ServiceError = AdmissionError::IdempotencyConflict {
        operation_id: op1,
        recorded_op_seq: 1,
        incoming_op_seq: 1,
    }
    .into();
    assert_eq!(conflict_svc_err.code, ServiceErrorCode::IdempotencyConflict);

    assert!(matches!(
        j.admit(Uuid::new_v4(), 1, &hash_of("other")).unwrap_err(),
        AdmissionError::StaleOperation { .. }
    ));
    assert!(matches!(
        j.admit(Uuid::new_v4(), 0, &hash_of("other0")).unwrap_err(),
        AdmissionError::StaleOperation { .. }
    ));
    assert_eq!(j.len(), 1, "stale/conflict attempts must not add records");

    j.complete(op1, Some(json!({"core_generation": Uuid::new_v4()})))
        .unwrap();
    assert_eq!(j.last_completed_op_seq(), 1);
    match j.admit(op1, 1, &h1).unwrap() {
        AdmissionDecision::Replay(rec) => {
            assert_eq!(rec.state, OperationState::Completed);
            assert!(rec.result.is_some());
        }
        other => panic!("expected Replay, got {other:?}"),
    }
}

#[test]
fn monotonic_high_water_out_of_order_completion_and_known_id_priority() {
    let mut j = OperationJournal::new();
    let op_a = Uuid::new_v4();
    let op_b = Uuid::new_v4();
    let op_c = Uuid::new_v4();

    assert_eq!(j.admit(op_a, 5, "ha").unwrap(), AdmissionDecision::Execute);
    assert_eq!(j.admit(op_b, 10, "hb").unwrap(), AdmissionDecision::Execute);
    assert_eq!(j.highest_received_op_seq(), 10);

    assert!(matches!(
        j.admit(op_a, 5, "ha").unwrap(),
        AdmissionDecision::InProgress(_)
    ));

    assert!(matches!(
        j.admit(op_c, 9, "hc").unwrap_err(),
        AdmissionError::StaleOperation { .. }
    ));
    assert_eq!(
        j.highest_received_op_seq(),
        10,
        "stale rejection must not change watermark"
    );

    j.complete(op_b, Some(json!("b"))).unwrap();
    j.complete(op_a, Some(json!("a"))).unwrap();
    assert_eq!(
        j.last_completed_op_seq(),
        10,
        "completion watermark must not regress"
    );

    let op_d = Uuid::new_v4();
    assert_eq!(j.admit(op_d, 11, "hd").unwrap(), AdmissionDecision::Execute);
    assert_eq!(j.highest_received_op_seq(), 11);
    assert!(j.operation_status(op_a).state == OperationState::Completed);
    assert_eq!(
        j.operation_status(Uuid::new_v4()).state,
        OperationState::NotFound
    );
}

#[test]
fn bounded_64_entries_eviction_and_evicted_replay_blocked_by_watermark() {
    let mut j = OperationJournal::new();
    let mut first_id = Uuid::nil();
    let mut first_hash = String::new();
    for seq in 1..=100u64 {
        let id = Uuid::new_v4();
        if seq == 1 {
            first_id = id;
            first_hash = hash_of(&format!("req-{seq}"));
        }
        let h = hash_of(&format!("req-{seq}"));
        assert_eq!(j.admit(id, seq, &h).unwrap(), AdmissionDecision::Execute);
        j.complete(id, Some(json!({"seq": seq}))).unwrap();
        assert!(j.len() <= MAX_TRACKED_OPERATIONS);
    }
    assert_eq!(j.len(), 64);
    assert_eq!(j.highest_received_op_seq(), 100);
    assert_eq!(j.last_completed_op_seq(), 100);
    assert!(j.get(first_id).is_none(), "oldest entry should be evicted");

    assert!(matches!(
        j.admit(first_id, 1, &first_hash).unwrap_err(),
        AdmissionError::StaleOperation { .. }
    ));
    assert_eq!(j.highest_received_op_seq(), 100);

    let snap_json = serde_json::to_vec(&j.snapshot()).unwrap();
    let snap: OperationJournalSnapshot = serde_json::from_slice(&snap_json).unwrap();
    let restored = OperationJournal::from_snapshot(snap).unwrap();
    assert_eq!(restored.len(), 64);
    assert_eq!(restored.highest_received_op_seq(), 100);

    let mut corrupt = j.snapshot();
    corrupt.entries = (0..70)
        .map(|i| OperationRecord {
            operation_id: Uuid::new_v4(),
            op_seq: i + 1,
            request_hash: "x".to_string(),
            state: OperationState::Completed,
            result: None,
            error: None,
        })
        .collect();
    assert!(OperationJournal::from_snapshot(corrupt).is_err());
}

#[test]
fn restart_marks_in_progress_interrupted_and_preserves_config_pending() {
    let mut j = OperationJournal::new();
    let normal_id = Uuid::new_v4();
    let cfg_id = Uuid::new_v4();
    let done_id = Uuid::new_v4();

    j.admit(normal_id, 10, "hn").unwrap();
    j.admit(cfg_id, 11, "hc").unwrap();
    j.admit(done_id, 12, "hd").unwrap();
    j.complete(done_id, Some(json!({"ok": true}))).unwrap();

    let persisted = serde_json::to_vec(&j.snapshot()).unwrap();
    let mut restored =
        OperationJournal::from_snapshot(serde_json::from_slice(&persisted).unwrap()).unwrap();

    let report = restored.recover_after_restart(&[cfg_id]);
    assert_eq!(report.interrupted_operation_ids, vec![normal_id]);
    assert_eq!(report.pending_config_operation_ids, vec![cfg_id]);

    assert_eq!(
        restored.operation_status(normal_id).state,
        OperationState::Interrupted
    );
    assert_eq!(
        restored.operation_status(cfg_id).state,
        OperationState::InProgress
    );
    assert_eq!(
        restored.operation_status(done_id).state,
        OperationState::Completed
    );
    assert_eq!(restored.last_completed_op_seq(), 12);

    assert!(matches!(
        restored.admit(normal_id, 10, "hn").unwrap(),
        AdmissionDecision::Interrupted(_)
    ));
    assert!(matches!(
        restored.admit(normal_id, 10, "different-hash").unwrap_err(),
        AdmissionError::IdempotencyConflict { .. }
    ));

    assert!(
        restored
            .finish(Uuid::new_v4(), OperationState::Completed, None, None)
            .is_err()
    );
    assert!(matches!(
        restored.admit(cfg_id, 99, "hc").unwrap(),
        AdmissionDecision::InProgress(_)
    ));
    restored
        .finish(
            cfg_id,
            OperationState::Committed,
            Some(json!({"committed": true})),
            None,
        )
        .unwrap();
    assert!(matches!(
        restored.admit(cfg_id, 11, "hc").unwrap(),
        AdmissionDecision::Replay(_)
    ));
}

#[test]
fn admit_request_hashes_command_content_and_skips_read_only_queries() {
    let mut j = OperationJournal::new();
    let oid = Uuid::new_v4();
    let req = ServiceRequest::new(ServiceCommand::StopCore {
        operation_id: oid,
        op_seq: 1,
    });
    assert!(matches!(
        j.admit_request(&req).unwrap().unwrap(),
        AdmissionDecision::Execute
    ));
    j.complete(oid, None).unwrap();
    assert!(matches!(
        j.admit_request(&req).unwrap().unwrap(),
        AdmissionDecision::Replay(_)
    ));

    let same_op_different_body = ServiceRequest::new(ServiceCommand::RestartCore {
        operation_id: oid,
        op_seq: 1,
    });
    let err = j.admit_request(&same_op_different_body).unwrap_err();
    assert_eq!(
        err,
        AdmissionError::IdempotencyConflict {
            operation_id: oid,
            recorded_op_seq: 1,
            incoming_op_seq: 1,
        }
    );

    let status = ServiceRequest::new(ServiceCommand::Status { operation_id: None });
    assert_eq!(j.admit_request(&status).unwrap(), None);
}

#[test]
fn stream_buffer_latest_only_and_bounded_logs_with_dropped_counter() {
    let mut traffic = EventStreamBuffer::for_kind(EventStreamKind::Traffic);
    for i in 0..5 {
        traffic.push(ServiceEvent::Traffic { up: i, down: i * 2 });
    }
    assert_eq!(traffic.len(), 1);
    assert_eq!(
        traffic.pop(),
        Some(ServiceEvent::Traffic { up: 4, down: 8 })
    );
    assert_eq!(traffic.len(), 0);

    let mut logs = EventStreamBuffer::new(EventStreamKind::Logs, 3);
    assert!(!logs.push(ServiceEvent::Traffic { up: 1, down: 1 }));
    for i in 0..5u64 {
        assert!(logs.push(ServiceEvent::log(LogLevel::Info, &format!("line {i}"), &[])));
    }
    assert_eq!(logs.len(), 3);
    assert_eq!(logs.dropped_oldest(), 2);
    let mut seen = Vec::new();
    while let Some(ServiceEvent::Log { payload, .. }) = logs.pop() {
        seen.push(payload);
    }
    assert_eq!(seen, vec!["line 2", "line 3", "line 4"]);

    logs.push(ServiceEvent::log(LogLevel::Info, "after close", &[]));
    logs.close(StreamEndReason::CoreStopped);
    assert!(!logs.push(ServiceEvent::log(LogLevel::Info, "late", &[])));
    assert_eq!(logs.closed_reason(), Some(StreamEndReason::CoreStopped));
    assert!(matches!(
        logs.end_event(),
        Some(ServiceEvent::StreamEnded {
            reason: StreamEndReason::CoreStopped
        })
    ));

    let log_event = ServiceEvent::log(
        LogLevel::Info,
        "url=https://example.invalid/a?token=secret12345 password=hunter22",
        &[],
    );
    let encoded = serde_json::to_string(&log_event).unwrap();
    assert!(!encoded.contains("secret12345"));
    assert!(!encoded.contains("hunter22"));
}

#[test]
fn stream_decoder_handles_partial_and_batched_frames_and_oversized_prefix() {
    let r1 = ServiceRequest::new(ServiceCommand::StopCore {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
    });
    let r2 = ServiceRequest::new(ServiceCommand::RestartCore {
        operation_id: Uuid::new_v4(),
        op_seq: 2,
    });
    let f1 = encode_request_frame(&r1).unwrap();
    let f2 = encode_request_frame(&r2).unwrap();

    let mut dec = FrameDecoder::normal();
    for b in &f1 {
        dec.push(&[*b]).unwrap();
        assert!(dec.buffered_bytes() <= f1.len());
    }
    assert_eq!(dec.next_request().unwrap(), Some(r1.clone()));
    assert_eq!(dec.next_request().unwrap(), None);
    assert_eq!(dec.buffered_bytes(), 0);

    dec.push(&[f2.as_slice(), f1.as_slice()].concat()).unwrap();
    assert_eq!(dec.next_request().unwrap(), Some(r2));
    assert_eq!(dec.next_request().unwrap(), Some(r1));
    assert_eq!(dec.next_request().unwrap(), None);

    let mut bad_dec = FrameDecoder::normal();
    let huge_prefix = ((MAX_NORMAL_FRAME_BYTES + 1) as u32).to_le_bytes();
    assert!(matches!(
        bad_dec.push(&huge_prefix),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert_eq!(bad_dec.buffered_bytes(), 0);
}

#[tokio::test]
async fn async_framing_round_trip_and_timeouts_over_duplex() {
    let (mut client, mut server) = duplex(256 * 1024);
    let io_timeout = Duration::from_secs(2);

    let req = ServiceRequest::new(ServiceCommand::GetLogTail(GetLogTailCommand {
        core_generation: Uuid::new_v4(),
        max_lines: 25,
    }));
    write_request(&mut client, &req, io_timeout).await.unwrap();
    let got = read_request(&mut server, io_timeout).await.unwrap();
    assert_eq!(got, req);

    let cg = Uuid::new_v4();
    let resp = req.ok_response(ServiceResult::GetLogTail(LogTailResult {
        core_generation: cg,
        lines: vec!["ok".to_string()],
        truncated: false,
    }));
    write_response(&mut server, &resp, io_timeout)
        .await
        .unwrap();
    let got_resp = read_server_frame(&mut client, io_timeout).await.unwrap();
    assert_eq!(got_resp, ServerFrame::Response(resp));

    let ev = EventEnvelope::new(
        cg,
        Uuid::new_v4(),
        ServiceEvent::Memory {
            inuse: 100,
            oslimit: 1000,
        },
    );
    write_event(&mut server, &ev, io_timeout).await.unwrap();
    let got_ev = read_server_frame(&mut client, io_timeout).await.unwrap();
    assert_eq!(got_ev, ServerFrame::Event(ev));

    let (idle_writer, mut idle_reader) = duplex(1024);
    let err = read_request(&mut idle_reader, Duration::from_millis(50))
        .await
        .unwrap_err();
    assert_eq!(err, FrameError::Timeout("read_frame"));
    drop(idle_writer);

    let (closer, mut reader2) = duplex(1024);
    drop(closer);
    assert_eq!(
        read_frame_payload(&mut reader2, MAX_NORMAL_FRAME_BYTES, Duration::from_secs(1)).await,
        Err(FrameError::Disconnected)
    );

    let (mut partial_writer, mut reader3) = duplex(1024);
    partial_writer.write_all(&[64, 0]).await.unwrap();
    drop(partial_writer);
    assert_eq!(
        read_frame_payload(&mut reader3, MAX_NORMAL_FRAME_BYTES, Duration::from_secs(1)).await,
        Err(FrameError::TruncatedFrame)
    );

    let (mut huge_writer, mut reader4) = duplex(1024);
    huge_writer
        .write_all(&u32::MAX.to_le_bytes())
        .await
        .unwrap();
    assert!(matches!(
        read_frame_payload(&mut reader4, MAX_NORMAL_FRAME_BYTES, Duration::from_secs(1)).await,
        Err(FrameError::FrameTooLarge { .. })
    ));
}
