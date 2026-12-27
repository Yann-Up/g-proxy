// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use serde_json::json;
use service_ipc::redact::{
    MAX_ERROR_MESSAGE_CHARS, MAX_LOG_LINE_CHARS, redact_error_message, redact_log_line,
    redact_text, redact_url_summary,
};
use service_ipc::*;
use tokio::io::{AsyncWriteExt, duplex};
use uuid::Uuid;

fn apply_config_request(semantic_yaml: String) -> ServiceRequest {
    ServiceRequest::new(ServiceCommand::ApplyConfig(ApplyConfigCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 7,
        expected_core_generation: Uuid::new_v4(),
        semantic_yaml,
        settings_revision: 3,
        source_revision: None,
        profile_id: None,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    }))
}

fn yaml_with_marker_at(marker: &str, target_offset: usize) -> String {
    let probe_req = apply_config_request(format!("{marker}\n"));
    let probe_bytes = serde_json::to_vec(&probe_req).unwrap();
    let base = probe_bytes
        .windows(marker.len())
        .position(|w| w == marker.as_bytes())
        .expect("marker present");
    assert!(target_offset >= base);
    let pad_len = target_offset - base;
    format!("{}\n{marker}\n", "a".repeat(pad_len))
}

async fn read_request_bytes(bytes: &[u8], chunk: usize) -> Result<ServiceRequest, FrameError> {
    let (mut w, mut r) = duplex(bytes.len() + 64);
    let bytes_owned = bytes.to_vec();
    tokio::spawn(async move {
        for part in bytes_owned.chunks(chunk) {
            if w.write_all(part).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
    });
    read_request(&mut r, Duration::from_secs(5)).await
}

#[tokio::test]
async fn utf8_multibyte_and_number_at_1024_boundary_accepted_everywhere() {
    let markers = [
        "香港节点中文名称-策略组自动选择",
        "上海BGP中转节点-香港专线-策略组",
        "weight: 12.5e-3 # 节点权重中文说明",
        "port: 7890 # 混合端口中文备注",
    ];
    for marker in markers {
        for target in 1018usize..=1028usize {
            let yaml = yaml_with_marker_at(marker, target);
            let req = apply_config_request(yaml);
            let payload = encode_request_payload(&req).unwrap();
            assert!(payload.len() > MAX_CANONICAL_REQUEST_PREFIX_BYTES);
            assert_eq!(decode_request_payload(&payload).unwrap(), req);

            let mut framed = (payload.len() as u32).to_le_bytes().to_vec();
            framed.extend_from_slice(&payload);

            for chunk in [1usize, 3, 7, 1024, framed.len()] {
                let got = read_request_bytes(&framed, chunk).await.unwrap_or_else(|e| {
                    panic!("async read_request failed for marker={marker:?} target={target} chunk={chunk}: {e:?}")
                });
                assert_eq!(got, req);

                let mut dec = FrameDecoder::config();
                for part in framed.chunks(chunk) {
                    dec.push(part).unwrap_or_else(|e| {
                        panic!(
                            "push failed for marker={marker:?} target={target} chunk={chunk}: {e:?}"
                        )
                    });
                }
                assert_eq!(dec.next_request().unwrap(), Some(req.clone()));
            }

            // Probe-only partial push stopping right at the 1024-byte prefix bound must also classify cleanly.
            let mut dec = FrameDecoder::config();
            dec.push(&framed[..4 + MAX_CANONICAL_REQUEST_PREFIX_BYTES])
                .unwrap_or_else(|e| {
                    panic!("partial 1024 probe failed for marker={marker:?} target={target}: {e:?}")
                });
            assert_eq!(dec.next_request().unwrap(), None);
            dec.push(&framed[4 + MAX_CANONICAL_REQUEST_PREFIX_BYTES..])
                .unwrap();
            assert_eq!(dec.next_request().unwrap(), Some(req));
        }
    }
}

#[test]
fn operation_journal_never_evicts_in_progress_and_recovers_after_capacity_frees() {
    let mut j = OperationJournal::new();
    let mut ids = Vec::new();
    for seq in 1..=(MAX_TRACKED_OPERATIONS as u64) {
        let id = Uuid::new_v4();
        ids.push(id);
        assert_eq!(
            j.admit(id, seq, &format!("hash-{seq}")).unwrap(),
            AdmissionDecision::Execute
        );
    }
    assert_eq!(j.len(), MAX_TRACKED_OPERATIONS);
    assert_eq!(j.highest_received_op_seq(), MAX_TRACKED_OPERATIONS as u64);

    // All 64 slots InProgress: a 65th new operation is safely rejected with retryable Overloaded.
    let extra_id = Uuid::new_v4();
    let err = j.admit(extra_id, 1000, "hash-extra").unwrap_err();
    assert_eq!(err, AdmissionError::Overloaded);
    assert_eq!(err.code(), ServiceErrorCode::Overloaded);
    assert!(err.to_service_error(None).is_retryable());
    assert_eq!(j.highest_received_op_seq(), MAX_TRACKED_OPERATIONS as u64);
    assert_eq!(j.len(), MAX_TRACKED_OPERATIONS);
    assert!(j.get(extra_id).is_none());

    // Known in-progress IDs still resolve before watermark/stale checks and conflict on hash change.
    assert!(matches!(
        j.admit(ids[0], 1, "hash-1").unwrap(),
        AdmissionDecision::InProgress(_)
    ));
    assert!(matches!(
        j.admit(ids[0], 1, "other-hash").unwrap_err(),
        AdmissionError::IdempotencyConflict { .. }
    ));

    // Complete one middle operation; it remains queryable and completion watermarks advance.
    j.complete(ids[10], Some(json!({"done": true}))).unwrap();
    assert_eq!(j.operation_status(ids[10]).state, OperationState::Completed);
    assert_eq!(
        j.operation_status(ids[10]).result,
        Some(json!({"done": true}))
    );
    assert_eq!(j.last_completed_op_seq(), 11);

    // Next admission evicts a non-in-progress entry (or front once non-in-progress) without touching others.
    j.admit(extra_id, 1000, "hash-extra").unwrap();
    assert_eq!(j.len(), MAX_TRACKED_OPERATIONS);
    assert_eq!(j.highest_received_op_seq(), 1000);
    assert_eq!(
        j.get(extra_id).map(|r| r.state),
        Some(OperationState::InProgress)
    );
    for (idx, id) in ids.iter().enumerate() {
        if idx != 10 {
            assert_eq!(
                j.operation_status(*id).state,
                OperationState::InProgress,
                "in-progress op {idx} must never be evicted"
            );
        }
    }

    // Finish every remaining in-progress operation: all complete successfully.
    for (idx, id) in ids.iter().enumerate() {
        if idx == 10 {
            continue;
        }
        if j.operation_status(*id).state == OperationState::InProgress {
            j.complete(*id, Some(json!({"seq": idx + 1}))).unwrap();
            assert_eq!(j.operation_status(*id).state, OperationState::Completed);
        }
    }
    j.complete(extra_id, None).unwrap();
    assert_eq!(
        j.operation_status(extra_id).state,
        OperationState::Completed
    );

    // Once entries are terminal, further admissions evict only completed/terminal entries.
    let next_id = Uuid::new_v4();
    assert_eq!(
        j.admit(next_id, 1001, "hash-next").unwrap(),
        AdmissionDecision::Execute
    );
    assert!(j.get(next_id).is_some());
}

#[test]
fn op_seq_zero_pre_transport_sentinel_validates_and_nonzero_replay_stays_strict() {
    let oid = Uuid::new_v4();
    let zero_req = ServiceRequest::new(ServiceCommand::StartCore(StartCoreCommand {
        operation_id: oid,
        op_seq: 0,
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    }));
    zero_req
        .validate()
        .expect("op_seq=0 pre-wire sentinel must validate");
    assert_eq!(zero_req.op_seq(), Some(0));
    let frame = encode_request_frame(&zero_req).unwrap();
    assert_eq!(decode_request_frame(&frame).unwrap(), zero_req);

    let apply_zero = ServiceRequest::new(ServiceCommand::ApplyConfig(ApplyConfigCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 0,
        expected_core_generation: Uuid::new_v4(),
        semantic_yaml: "proxies: []\n".to_string(),
        settings_revision: 1,
        source_revision: None,
        profile_id: None,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    }));
    apply_zero.validate().unwrap();
    assert_eq!(apply_zero.op_seq(), Some(0));

    // Once a non-zero sequence is assigned (by ServiceTransport before wire), journal replay rules apply.
    let mut j = OperationJournal::new();
    assert_eq!(
        j.admit(oid, 1, "hash-start").unwrap(),
        AdmissionDecision::Execute
    );
    j.complete(oid, Some(json!({"ok": true}))).unwrap();
    assert!(matches!(
        j.admit(oid, 1, "hash-start").unwrap(),
        AdmissionDecision::Replay(_)
    ));
    assert!(matches!(
        j.admit(oid, 1, "hash-changed").unwrap_err(),
        AdmissionError::IdempotencyConflict { .. }
    ));
    assert!(matches!(
        j.admit(Uuid::new_v4(), 1, "hash-other").unwrap_err(),
        AdmissionError::StaleOperation { .. }
    ));
    assert!(matches!(
        j.admit(Uuid::new_v4(), 0, "hash-zero-wire").unwrap_err(),
        AdmissionError::StaleOperation { .. }
    ));
}

#[test]
fn wire_errors_and_log_events_share_link_and_escape_redaction() {
    let raw = "apply failed via trojan://wirePassSecret@example.com:443?allowInsecure=1#frag password=\"ab\\\"cd\\\"ef\" access_token=atSecret socks5://u:sp@127.0.0.1:1080";
    let err = ServiceError::new(ServiceErrorCode::InvalidRequest, raw);
    for leaked in ["wirePassSecret", "ab", "cd", "ef", "atSecret"] {
        assert!(
            !err.message.contains(leaked),
            "error leaked {leaked}: {}",
            err.message
        );
    }
    assert_eq!(err.message, redact_error_message(raw));
    assert!(err.message.chars().count() <= MAX_ERROR_MESSAGE_CHARS + 1);

    let log = ServiceEvent::log(LogLevel::Info, raw, &["atSecret"]);
    let encoded = serde_json::to_string(&log).unwrap();
    for leaked in ["wirePassSecret", "tailSecret", "atSecret"] {
        assert!(
            !encoded.contains(leaked),
            "wire event leaked {leaked}: {encoded}"
        );
    }
    let line = redact_log_line(raw, &[]);
    assert_eq!(line, redact_text(raw, &[], MAX_LOG_LINE_CHARS));
    assert_eq!(
        redact_url_summary("vmess://eyJhZGQiOiJleGFtcGxlLmNvbSJ9"),
        "<redacted-url>"
    );
}
