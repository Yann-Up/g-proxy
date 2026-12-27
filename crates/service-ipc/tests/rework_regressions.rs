// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

mod common;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use service_ipc::*;
use tokio::io::{AsyncRead, ReadBuf, duplex};
use uuid::Uuid;

fn snapshot_val() -> Value {
    serde_json::to_value(CoreSettingsSnapshot::default()).unwrap()
}

fn start_wire(yaml: &str) -> Value {
    json!({
        "request_id": Uuid::new_v4(),
        "type": "start_core",
        "operation_id": Uuid::new_v4(),
        "op_seq": 1,
        "semantic_yaml": yaml,
        "profile_id": "profile-1",
        "source_revision": "rev-1",
        "settings_revision": 1,
        "core_settings_snapshot": snapshot_val(),
    })
}

fn cr_wire(body_raw_fragment: &str) -> String {
    format!(
        r#"{{"request_id":"{}","type":"core_request","operation_id":"{}","op_seq":1,"core_generation":"{}","method":"PUT","path":"/proxies/grp","query":"","body":{body_raw_fragment}}}"#,
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4()
    )
}

#[test]
fn nested_duplicates_rejected_during_raw_parsing_everywhere() {
    // Duplicate keys inside core_request body must NOT be collapsed by Value conversion.
    let dup_name = cr_wire(r#"{"name":"first-node","name":"second-node"}"#);
    assert!(decode_request_payload(dup_name.as_bytes()).is_err());
    assert!(serde_json::from_slice::<ServiceRequest>(dup_name.as_bytes()).is_err());

    let deep_dup = cr_wire(r#"{"name":"x","meta":{"inner":{"k":1,"k":2}}}"#);
    assert!(decode_request_payload(deep_dup.as_bytes()).is_err());
    assert!(serde_json::from_slice::<ServiceRequest>(deep_dup.as_bytes()).is_err());

    // Duplicate keys inside core_settings_snapshot.
    let s = start_wire("proxies: []");
    assert!(decode_request_payload(&common::canonical_json_bytes(&s)).is_ok());
    let mut raw = common::canonical_json_string(&s);
    assert!(raw.contains("\"mixed_port\":7890"));
    raw = raw.replace(
        "\"mixed_port\":7890",
        "\"mixed_port\":7890,\"mixed_port\":7891",
    );
    assert!(decode_request_payload(raw.as_bytes()).is_err());
    assert!(serde_json::from_slice::<ServiceRequest>(raw.as_bytes()).is_err());

    // Duplicate keys inside stream specs in subscribe_events.
    let dup_stream = format!(
        r#"{{"request_id":"{}","type":"subscribe_events","operation_id":"{}","op_seq":1,"core_generation":"{}","streams":[{{"kind":"logs","kind":"memory","level":"info"}}]}}"#,
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4()
    );
    assert!(decode_request_payload(dup_stream.as_bytes()).is_err());
    assert!(serde_json::from_slice::<ServiceRequest>(dup_stream.as_bytes()).is_err());
}

#[test]
fn unknown_and_forbidden_fields_in_nested_objects_rejected() {
    assert!(
        decode_request_payload(&common::canonical_json_bytes(&start_wire("proxies: []"))).is_ok()
    );
    for field in ["exe_path", "config_dir", "config_path", "unexpected_field"] {
        for mut obj in [start_wire("proxies: []"), {
            let mut a = start_wire("proxies: []");
            a["type"] = json!("apply_config");
            a["expected_core_generation"] = json!(Uuid::new_v4());
            a
        }] {
            obj["core_settings_snapshot"][field] = json!("C:\\evil\\path");
            assert!(
                decode_request_payload(&common::canonical_json_bytes(&obj)).is_err(),
                "snapshot accepted forbidden/unknown {field}"
            );
            assert!(
                serde_json::from_slice::<ServiceRequest>(&common::canonical_json_bytes(&obj))
                    .is_err()
            );
        }

        let stream_raw = format!(
            r#"{{"request_id":"{}","type":"subscribe_events","operation_id":"{}","op_seq":1,"core_generation":"{}","streams":[{{"kind":"traffic","{field}":"x"}}]}}"#,
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        assert!(decode_request_payload(stream_raw.as_bytes()).is_err());
    }

    for body in [
        r#"{"name":"ok","exe_path":"C:\\x"}"#,
        r#"{"name":"ok","config_dir":"x"}"#,
        r#"{"name":"ok","config_path":"C:\\c.yaml"}"#,
        r#"{"name":"ok","path":"C:\\c.yaml"}"#,
        r#"{"name":"ok","extra":1}"#,
    ] {
        let raw = cr_wire(body);
        assert!(
            decode_request_payload(raw.as_bytes()).is_err(),
            "accepted body {body}"
        );
        assert!(
            serde_json::from_slice::<ServiceRequest>(raw.as_bytes()).is_err(),
            "serde accepted body {body}"
        );
    }
}

#[test]
fn body_null_and_omitted_and_valid_snapshot_round_trip() {
    for extra in [r#""query":"""#, r#""query":"","body":null"#] {
        let raw = format!(
            r#"{{"request_id":"{}","type":"core_request","operation_id":"{}","op_seq":1,"core_generation":"{}","method":"GET","path":"/version",{extra}}}"#,
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        assert!(decode_request_payload(raw.as_bytes()).is_ok(), "raw: {raw}");
    }

    // Wire JSON for CoreSettingsSnapshot stays field-compatible with core-manager.
    let encoded = serde_json::to_value(CoreSettingsSnapshot::default()).unwrap();
    assert_eq!(
        encoded,
        json!({
            "mixed_port": 7890,
            "controller_port": 19090,
            "allow_lan": false,
            "mode": "rule",
            "log_level": "info"
        })
    );
}

#[test]
fn sync_decode_enforces_class_size_before_utf8_and_json_parse() {
    // 100 KiB of 0xFF bytes: if size limit ran after UTF-8/parse it would return InvalidUtf8 instead.
    let mut junk = format!(
        r#"{{"request_id":"{}","type":"stop_core","pad":""#,
        Uuid::new_v4()
    )
    .into_bytes();
    junk.extend(std::iter::repeat_n(
        0xffu8,
        MAX_NORMAL_FRAME_BYTES + 1024 - junk.len(),
    ));
    assert_eq!(
        decode_request_payload(&junk),
        Err(FrameError::FrameTooLarge {
            size: junk.len(),
            limit: MAX_NORMAL_FRAME_BYTES
        })
    );

    let mut oversized_stop = serde_json::to_vec(&ServiceRequest::new(ServiceCommand::StopCore {
        operation_id: Uuid::new_v4(),
        op_seq: 2,
    }))
    .unwrap();
    oversized_stop.resize(MAX_NORMAL_FRAME_BYTES + 500, b' ');
    assert!(matches!(
        decode_request_payload(&oversized_stop),
        Err(FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        })
    ));
}

struct CountingReader<R> {
    inner: R,
    total_read: Arc<Mutex<usize>>,
}

impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let me = self.get_mut();
        match Pin::new(&mut me.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len() - before;
                *me.total_read.lock().unwrap() += n;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[tokio::test]
async fn async_readers_reject_oversized_normal_before_allocating_or_reading_payload() {
    // 1. Default read_request auto-selects normal 64 KiB limit after tiny probe, never waits for rest.
    let (mut client, server) = duplex(1024 * 1024);
    let counter = Arc::new(Mutex::new(0usize));
    let mut counting = CountingReader {
        inner: server,
        total_read: counter.clone(),
    };

    let declared: u32 = 5 * 1024 * 1024; // 5 MiB normal frame claim, only partial header sent.
    client.write_all_bytes(&declared.to_le_bytes()).await;
    let partial = format!(r#"{{"request_id":"{}","type":"stop_core""#, Uuid::new_v4());
    client.write_all_bytes(partial.as_bytes()).await;

    let start = Instant::now();
    let err = read_request(&mut counting, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(
        matches!(err, FrameError::FrameTooLarge { size, limit } if size == declared as usize && limit == MAX_NORMAL_FRAME_BYTES),
        "got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "must reject without waiting for 5 MiB"
    );
    let read_bytes = *counter.lock().unwrap();
    assert!(
        read_bytes <= 4 + 4096,
        "read {read_bytes} payload bytes before rejecting oversized normal frame"
    );
    drop(client);

    // 2. Explicit normal reader rejects at 4-byte prefix with zero payload bytes read.
    let (mut client2, server2) = duplex(1024);
    let counter2 = Arc::new(Mutex::new(0usize));
    let mut counting2 = CountingReader {
        inner: server2,
        total_read: counter2.clone(),
    };
    client2
        .write_all_bytes(&((MAX_NORMAL_FRAME_BYTES as u32) + 1).to_le_bytes())
        .await;
    assert!(matches!(
        read_normal_request(&mut counting2, Duration::from_secs(2)).await,
        Err(FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        })
    ));
    assert_eq!(*counter2.lock().unwrap(), 4);
    drop(client2);

    // 3. Declared > 32 MiB config cap also rejected on prefix alone by read_request.
    let (mut client3, server3) = duplex(1024);
    let counter3 = Arc::new(Mutex::new(0usize));
    let mut counting3 = CountingReader {
        inner: server3,
        total_read: counter3.clone(),
    };
    client3
        .write_all_bytes(&((MAX_CONFIG_FRAME_BYTES as u32) + 1).to_le_bytes())
        .await;
    assert!(matches!(
        read_request(&mut counting3, Duration::from_secs(2)).await,
        Err(FrameError::FrameTooLarge {
            limit: MAX_CONFIG_FRAME_BYTES,
            ..
        })
    ));
    assert_eq!(*counter3.lock().unwrap(), 4);
    drop(client3);

    // 4. Explicit normal reader rejects a valid config command larger than 64 KiB at prefix only.
    let cfg_req = ServiceRequest::new(ServiceCommand::StartCore(StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        semantic_yaml: "proxies: [] # padding".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    }));
    let mut big_cfg = cfg_req.clone();
    if let ServiceCommand::StartCore(ref mut c) = big_cfg.command {
        c.semantic_yaml = "a".repeat(100 * 1024);
    }
    let cfg_frame = encode_request_frame(&big_cfg).unwrap();
    assert!(cfg_frame.len() - 4 > MAX_NORMAL_FRAME_BYTES);
    let (mut client4, mut server4) = duplex(256 * 1024);
    client4.write_all_bytes(&cfg_frame).await;
    drop(client4);
    assert!(matches!(
        read_normal_request(&mut server4, Duration::from_secs(2)).await,
        Err(FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        })
    ));

    // 5. Auto read_request and read_config_request accept large valid config frames.
    let (mut client5, mut server5) = duplex(256 * 1024);
    client5.write_all_bytes(&cfg_frame).await;
    drop(client5);
    assert_eq!(
        read_request(&mut server5, Duration::from_secs(2))
            .await
            .unwrap(),
        big_cfg
    );
}

trait WriteHelper {
    async fn write_all_bytes(&mut self, bytes: &[u8]);
}

impl WriteHelper for tokio::io::DuplexStream {
    async fn write_all_bytes(&mut self, bytes: &[u8]) {
        use tokio::io::AsyncWriteExt;
        self.write_all(bytes).await.unwrap();
    }
}

#[test]
fn incremental_decoder_push_is_fallible_and_bounded() {
    let mut dec = FrameDecoder::normal();
    let cap = dec.max_buffered_bytes();
    assert!(cap <= MAX_NORMAL_FRAME_BYTES + 4);

    // Oversized chunk rejected before buffering anything.
    let huge_chunk = vec![0u8; cap + 100];
    assert!(matches!(
        dec.push(&huge_chunk),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert_eq!(dec.buffered_bytes(), 0);

    // Oversized declared length rejected on push without payload, even across split prefix pushes.
    let mut dec2 = FrameDecoder::normal();
    let bad_prefix = ((MAX_NORMAL_FRAME_BYTES + 1) as u32).to_le_bytes();
    dec2.push(&bad_prefix[..2]).unwrap();
    assert_eq!(dec2.buffered_bytes(), 2);
    assert!(matches!(
        dec2.push(&bad_prefix[2..]),
        Err(FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        })
    ));
    assert_eq!(
        dec2.buffered_bytes(),
        2,
        "failed push must roll back appended bytes"
    );

    // Repeated pushes without draining cannot grow buffer past bound.
    let mut dec3 = FrameDecoder::normal();
    let filler = vec![b'a'; 4096];
    let mut pushed_ok = 0usize;
    loop {
        if dec3.push(&filler).is_err() {
            break;
        }
        pushed_ok += 1;
        assert!(dec3.buffered_bytes() <= dec3.max_buffered_bytes());
        assert!(pushed_ok < 100, "push never failed to bound memory");
    }
    assert!(dec3.buffered_bytes() <= dec3.max_buffered_bytes());

    // Custom larger buffer can hold batched frames and still rejects beyond its cap.
    let r1 = ServiceRequest::new(ServiceCommand::StopCore {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
    });
    let r2 = ServiceRequest::new(ServiceCommand::StopCore {
        operation_id: Uuid::new_v4(),
        op_seq: 2,
    });
    let f1 = encode_request_frame(&r1).unwrap();
    let f2 = encode_request_frame(&r2).unwrap();
    let batch = [f1.as_slice(), f2.as_slice()].concat();
    let mut batched = FrameDecoder::with_buffer_capacity(MAX_NORMAL_FRAME_BYTES, batch.len() * 2);
    batched.push(&batch).unwrap();
    assert_eq!(batched.next_request().unwrap(), Some(r1));
    assert_eq!(batched.next_request().unwrap(), Some(r2));
    assert_eq!(batched.next_request().unwrap(), None);

    let mut strict = FrameDecoder::with_buffer_capacity(MAX_NORMAL_FRAME_BYTES, 8);
    assert!(strict.push(&[1, 2, 3]).is_ok());
    assert!(strict.push(&[4, 5, 6, 7, 8, 9]).is_err());
    assert_eq!(strict.buffered_bytes(), 3);
}

#[test]
fn terminal_records_are_immutable_except_identical_noop_and_reject_ambiguity() {
    let mut j = OperationJournal::new();
    let id = Uuid::new_v4();
    let hash = sha256_hex(b"op-payload");
    j.admit(id, 1, &hash).unwrap();

    let r1 = json!({"config_generation": Uuid::new_v4()});
    let r2 = json!({"config_generation": Uuid::new_v4()});
    j.complete(id, Some(r1.clone())).unwrap();
    assert_eq!(j.last_completed_op_seq(), 1);

    // Identical no-op is allowed and changes nothing.
    j.complete(id, Some(r1.clone())).unwrap();

    // Any non-identical terminal-to-terminal mutation is rejected and original survives replay.
    assert!(j.complete(id, Some(r2)).is_err());
    assert!(
        j.fail(
            id,
            ServiceError::new(ServiceErrorCode::Internal, "late failure")
        )
        .is_err()
    );
    assert!(
        j.finish(id, OperationState::Committed, Some(r1.clone()), None)
            .is_err()
    );
    match j.admit(id, 1, &hash).unwrap() {
        AdmissionDecision::Replay(rec) => {
            assert_eq!(rec.state, OperationState::Completed);
            assert_eq!(rec.result, Some(r1.clone()));
            assert_eq!(rec.error, None);
        }
        other => panic!("expected Replay, got {other:?}"),
    }

    // Ambiguous / inconsistent finish calls must fail without mutating InProgress entry.
    let id2 = Uuid::new_v4();
    j.admit(id2, 2, "h2").unwrap();
    let some_err = ServiceError::new(ServiceErrorCode::Internal, "boom");
    assert!(
        j.finish(
            id2,
            OperationState::Failed,
            Some(json!(1)),
            Some(some_err.clone())
        )
        .is_err()
    );
    assert!(
        j.finish(id2, OperationState::Completed, None, Some(some_err.clone()))
            .is_err()
    );
    assert!(
        j.finish(id2, OperationState::Failed, Some(json!(1)), None)
            .is_err()
    );
    assert!(
        j.finish(id2, OperationState::InProgress, None, None)
            .is_err()
    );
    assert!(
        j.finish(id2, OperationState::Interrupted, None, None)
            .is_err()
    );
    assert_eq!(j.operation_status(id2).state, OperationState::InProgress);

    j.fail(id2, some_err.clone()).unwrap();
    j.fail(id2, some_err).unwrap();
    assert!(
        j.fail(
            id2,
            ServiceError::new(ServiceErrorCode::Timeout, "different error")
        )
        .is_err()
    );

    // Ambiguous records rejected by serde and from_snapshot even via Rust struct literals.
    let both_json = json!({
        "operation_id": id,
        "op_seq": 1,
        "request_hash": "abc",
        "state": "completed",
        "result": {"a": 1},
        "error": {"code": "internal", "message": "x"}
    });
    assert!(serde_json::from_value::<OperationRecord>(both_json).is_err());

    let ambiguous_literal = OperationRecord {
        operation_id: id,
        op_seq: 1,
        request_hash: "abc".to_string(),
        state: OperationState::Failed,
        result: Some(json!({"a": 1})),
        error: None,
    };
    assert!(ambiguous_literal.validate().is_err());
    let snap = OperationJournalSnapshot {
        entries: vec![ambiguous_literal],
        ..OperationJournalSnapshot::default()
    };
    assert!(OperationJournal::from_snapshot(snap).is_err());

    // Recovery: Interrupted is resolved once to terminal, then immutable.
    let mut j2 = OperationJournal::new();
    let rid = Uuid::new_v4();
    j2.admit(rid, 5, "hr").unwrap();
    let report = j2.recover_after_restart(&[]);
    assert_eq!(report.interrupted_operation_ids, vec![rid]);
    assert_eq!(j2.operation_status(rid).state, OperationState::Interrupted);
    j2.finish(
        rid,
        OperationState::Committed,
        Some(json!({"ok": true})),
        None,
    )
    .unwrap();
    assert!(
        j2.finish(
            rid,
            OperationState::Committed,
            Some(json!({"ok": false})),
            None
        )
        .is_err()
    );
    assert_eq!(j2.operation_status(rid).result, Some(json!({"ok": true})));
    assert_eq!(j2.last_completed_op_seq(), 5);
}
