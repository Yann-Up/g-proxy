use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde_json::Value;
use service_ipc::*;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf, duplex};
use uuid::Uuid;

use crate::common;

fn snapshot_val() -> Value {
    serde_json::to_value(CoreSettingsSnapshot::default()).unwrap()
}

fn big_yaml() -> String {
    "proxies:\n  # ".to_string() + &"a".repeat(200 * 1024)
}

fn framed(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

fn valid_normal_frame(seq: u64) -> Vec<u8> {
    let req = ServiceRequest::new(ServiceCommand::StopCore {
        operation_id: Uuid::new_v4(),
        op_seq: seq,
    });
    encode_request_frame(&req).unwrap()
}

fn canonical_start_raw(rid: Uuid, yaml: &str, whitespace: bool) -> String {
    let yaml_json = serde_json::to_string(yaml).unwrap();
    let snap_json = serde_json::to_string(&snapshot_val()).unwrap();
    let oid = Uuid::new_v4();
    if whitespace {
        format!(
            " \r\n\t {{\n  \"request_id\"  :  \"{rid}\"  ,\r\n  \"type\" \t : \t \"start_core\" ,\n  \"operation_id\":\"{oid}\",\"op_seq\":1,\"semantic_yaml\" : {yaml_json},\n  \"profile_id\":null,\"source_revision\":null,\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}\n}}\n "
        )
    } else {
        format!(
            "{{\"request_id\":\"{rid}\",\"type\":\"start_core\",\"operation_id\":\"{oid}\",\"op_seq\":1,\"semantic_yaml\":{yaml_json},\"profile_id\":null,\"source_revision\":null,\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}}}"
        )
    }
}

/// Builds a canonical JSON object whose closing quote of `"type":"..."` lands at byte offset
/// `type_end` (1-based byte count from start of payload), by inserting leading whitespace.
fn padded_canonical_request(ty: &str, type_end: usize, is_config: bool) -> Vec<u8> {
    let rid = Uuid::new_v4();
    let op = Uuid::new_v4();
    let base_head = format!("{{\"request_id\":\"{rid}\",\"type\":\"{ty}\"");
    assert!(type_end >= base_head.len());
    let pad = " ".repeat(type_end - base_head.len());
    let extra = if is_config {
        format!(
            ",\"operation_id\":\"{op}\",\"op_seq\":1,\"semantic_yaml\":\"proxies: []\",\"settings_revision\":1,\"core_settings_snapshot\":{}",
            serde_json::to_string(&snapshot_val()).unwrap()
        )
    } else {
        format!(",\"operation_id\":\"{op}\",\"op_seq\":1")
    };
    format!("{pad}{base_head}{extra}}}").into_bytes()
}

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

async fn read_from_bytes_with<F, Fut>(bytes: &[u8], f: F) -> Result<ServiceRequest, FrameError>
where
    F: FnOnce(tokio::io::DuplexStream) -> Fut,
    Fut: std::future::Future<Output = Result<ServiceRequest, FrameError>>,
{
    let (mut w, r) = duplex(bytes.len().max(16) * 2 + 64);
    w.write_all(bytes).await.unwrap();
    drop(w);
    f(r).await
}

async fn read_request_chunked(bytes: &[u8], chunk: usize) -> Result<ServiceRequest, FrameError> {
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

#[test]
fn canonical_type_first_frame_starts_with_request_id_then_type() {
    let req = ServiceRequest::new(ServiceCommand::StartCore(StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        semantic_yaml: big_yaml(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    }));
    let frame = encode_request_frame(&req).unwrap();
    let payload = &frame[4..];
    assert!(payload.starts_with(b"{\"request_id\":\""));
    let parsed: Value = serde_json::from_slice(payload).unwrap();
    assert_eq!(payload, common::canonical_json_bytes(&parsed).as_slice());
}

#[test]
fn whitespace_canonical_prefix_accepted_sync_async_and_incremental() {
    let yaml = big_yaml();
    let raw = canonical_start_raw(Uuid::new_v4(), &yaml, true);
    assert!(raw.len() > MAX_NORMAL_FRAME_BYTES && raw.len() < MAX_CONFIG_FRAME_BYTES);

    let decoded_sync =
        decode_request_payload(raw.as_bytes()).expect("sync whitespace canonical accepted");
    assert_eq!(decoded_sync.op_seq(), Some(1));

    let raw_framed = framed(raw.as_bytes());
    let mut dec = FrameDecoder::new(MAX_CONFIG_FRAME_BYTES);
    for chunk in raw_framed.chunks(4093) {
        dec.push(chunk).unwrap();
    }
    assert_eq!(dec.next_request().unwrap(), Some(decoded_sync));
    assert_eq!(dec.next_request().unwrap(), None);
}

#[tokio::test]
async fn whitespace_canonical_prefix_accepted_async_and_explicit_readers() {
    let yaml = big_yaml();
    for raw in [
        canonical_start_raw(Uuid::new_v4(), &yaml, true),
        canonical_start_raw(Uuid::new_v4(), &yaml, false),
    ] {
        let raw_framed = framed(raw.as_bytes());
        let r1 = read_from_bytes_with(&raw_framed, |mut r| async move {
            read_request(&mut r, Duration::from_secs(2)).await
        })
        .await
        .expect("async read_request accepted");
        assert_eq!(r1.op_seq(), Some(1));

        let r2 = read_from_bytes_with(&raw_framed, |mut r| async move {
            read_config_request(&mut r, Duration::from_secs(2)).await
        })
        .await
        .unwrap();
        assert_eq!(r2, r1);
    }
}

#[test]
fn reordered_and_late_type_rejected_sync_and_incremental_with_dedicated_error() {
    let rid = Uuid::new_v4();
    let snap_json = serde_json::to_string(&snapshot_val()).unwrap();

    let type_first = format!(
        "{{\"type\":\"start_core\",\"request_id\":\"{rid}\",\"semantic_yaml\":\"proxies: []\",\"profile_id\":null,\"source_revision\":null,\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}}}"
    );
    assert!(matches!(
        decode_request_payload(type_first.as_bytes()),
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));

    let big_yaml_json = serde_json::to_string(&big_yaml()).unwrap();
    let late_type = format!(
        "{{\"request_id\":\"{rid}\",\"semantic_yaml\":{big_yaml_json},\"type\":\"start_core\",\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}}}"
    );
    assert!(late_type.len() > MAX_NORMAL_FRAME_BYTES);
    assert!(matches!(
        decode_request_payload(late_type.as_bytes()),
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));

    for first_field in [
        "\"profile_id\":\"profile-1\",\"type\":\"start_core\"".to_string(),
        format!(
            "\"semantic_yaml\":{},\"type\":\"start_core\"",
            serde_json::to_string("proxies: []").unwrap()
        ),
        format!("\"core_settings_snapshot\":{snap_json},\"type\":\"start_core\""),
    ] {
        let raw = format!("{{\"request_id\":\"{rid}\",{first_field}}}");
        assert!(
            matches!(
                decode_request_payload(raw.as_bytes()),
                Err(FrameError::NonCanonicalFieldOrder(_))
            ),
            "accepted non-canonical prefix for {raw}"
        );
    }

    let raw_framed = framed(late_type.as_bytes());
    let mut dec = FrameDecoder::config();
    assert!(matches!(
        dec.push(&raw_framed),
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));
    assert!(matches!(
        dec.next_request(),
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));
}

#[tokio::test]
async fn reordered_and_late_type_rejected_async_before_body_allocation_or_read() {
    let rid = Uuid::new_v4();
    let declared: u32 = 20 * 1024 * 1024;
    let partial = format!("{{\"request_id\":\"{rid}\",\"semantic_yaml\":\"");
    let (mut w, r) = duplex(1024);
    let counter = Arc::new(Mutex::new(0usize));
    let mut counting = CountingReader {
        inner: r,
        total_read: counter.clone(),
    };
    w.write_all(&declared.to_le_bytes()).await.unwrap();
    w.write_all(partial.as_bytes()).await.unwrap();

    let start = Instant::now();
    let err = read_request(&mut counting, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(
        matches!(err, FrameError::NonCanonicalFieldOrder(_)),
        "got {err:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(*counter.lock().unwrap() <= 4 + MAX_CANONICAL_REQUEST_PREFIX_BYTES);

    let partial2 = format!("{{\"type\":\"start_core\",\"request_id\":\"{rid}\"");
    let (mut w2, mut r2) = duplex(1024);
    w2.write_all(&declared.to_le_bytes()).await.unwrap();
    w2.write_all(partial2.as_bytes()).await.unwrap();
    assert!(matches!(
        read_request(&mut r2, Duration::from_secs(5)).await,
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));

    let small_framed = framed(b"{\"type\":\"status\"}");
    assert!(matches!(
        read_from_bytes_with(&small_framed, |mut r| async move {
            read_normal_request(&mut r, Duration::from_secs(2)).await
        })
        .await,
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));
    assert!(matches!(
        read_from_bytes_with(&small_framed, |mut r| async move {
            read_config_request(&mut r, Duration::from_secs(2)).await
        })
        .await,
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));
}

#[tokio::test]
async fn duplicate_type_in_both_orders_rejected_across_apis() {
    let rid = Uuid::new_v4();
    let yaml_json = serde_json::to_string("proxies: []").unwrap();
    let snap_json = serde_json::to_string(&snapshot_val()).unwrap();

    let dup_cases = [
        format!(
            "{{\"request_id\":\"{rid}\",\"type\":\"start_core\",\"type\":\"stop_core\",\"semantic_yaml\":{yaml_json},\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}}}"
        ),
        format!(
            "{{\"request_id\":\"{rid}\",\"type\":\"stop_core\",\"type\":\"start_core\",\"semantic_yaml\":{yaml_json},\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}}}"
        ),
        format!(
            "{{\"request_id\":\"{rid}\",\"type\":\"start_core\",\"semantic_yaml\":{yaml_json},\"type\":\"start_core\",\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}}}"
        ),
        format!(
            "{{\"request_id\":\"{rid}\",\"type\":\"start_core\",\"operation_id\":\"{}\",\"op_seq\":1,\"operation_id\":\"{}\",\"semantic_yaml\":{yaml_json},\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}}}",
            Uuid::new_v4(),
            Uuid::new_v4()
        ),
    ];

    for raw in &dup_cases {
        assert!(
            decode_request_payload(raw.as_bytes()).is_err(),
            "sync accepted: {raw}"
        );
        let raw_framed = framed(raw.as_bytes());
        assert!(
            read_from_bytes_with(&raw_framed, |mut r| async move {
                read_request(&mut r, Duration::from_secs(2)).await
            })
            .await
            .is_err(),
            "async accepted: {raw}"
        );

        let mut dec = FrameDecoder::config();
        assert!(
            dec.push(&raw_framed).is_err() || dec.next_request().is_err(),
            "incremental accepted: {raw}"
        );
    }
}

#[tokio::test]
async fn normal_oversize_and_config_size_bounds_still_hold_after_canonical_change() {
    let stop_raw = format!(
        "{{\"request_id\":\"{}\",\"type\":\"stop_core\",\"operation_id\":\"{}\",\"op_seq\":1}}",
        Uuid::new_v4(),
        Uuid::new_v4()
    );
    let declared = (MAX_NORMAL_FRAME_BYTES + 5000) as u32;
    let (mut w, mut r) = duplex(1024);
    w.write_all(&declared.to_le_bytes()).await.unwrap();
    w.write_all(stop_raw.as_bytes()).await.unwrap();
    assert!(matches!(
        read_request(&mut r, Duration::from_secs(2)).await,
        Err(FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        })
    ));

    let (mut w2, mut r2) = duplex(64);
    w2.write_all(&((MAX_CONFIG_FRAME_BYTES as u32) + 1).to_le_bytes())
        .await
        .unwrap();
    assert!(matches!(
        read_request(&mut r2, Duration::from_secs(2)).await,
        Err(FrameError::FrameTooLarge {
            limit: MAX_CONFIG_FRAME_BYTES,
            ..
        })
    ));
}

#[test]
fn sync_decode_enforces_class_size_before_utf8_and_json_parse() {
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

#[tokio::test]
async fn async_readers_reject_oversized_normal_before_allocating_or_reading_payload() {
    let (mut client, server) = duplex(1024 * 1024);
    let counter = Arc::new(Mutex::new(0usize));
    let mut counting = CountingReader {
        inner: server,
        total_read: counter.clone(),
    };

    let declared: u32 = 5 * 1024 * 1024;
    client.write_all(&declared.to_le_bytes()).await.unwrap();
    let partial = format!(r#"{{"request_id":"{}","type":"stop_core""#, Uuid::new_v4());
    client.write_all(partial.as_bytes()).await.unwrap();

    let start = Instant::now();
    let err = read_request(&mut counting, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(
        matches!(err, FrameError::FrameTooLarge { size, limit } if size == declared as usize && limit == MAX_NORMAL_FRAME_BYTES),
        "got {err:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(*counter.lock().unwrap() <= 4 + 4096);
    drop(client);

    let (mut client2, server2) = duplex(1024);
    let counter2 = Arc::new(Mutex::new(0usize));
    let mut counting2 = CountingReader {
        inner: server2,
        total_read: counter2.clone(),
    };
    client2
        .write_all(&((MAX_NORMAL_FRAME_BYTES as u32) + 1).to_le_bytes())
        .await
        .unwrap();
    assert!(matches!(
        read_normal_request(&mut counting2, Duration::from_secs(2)).await,
        Err(FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        })
    ));
    assert_eq!(*counter2.lock().unwrap(), 4);
    drop(client2);

    let (mut client3, server3) = duplex(1024);
    let counter3 = Arc::new(Mutex::new(0usize));
    let mut counting3 = CountingReader {
        inner: server3,
        total_read: counter3.clone(),
    };
    client3
        .write_all(&((MAX_CONFIG_FRAME_BYTES as u32) + 1).to_le_bytes())
        .await
        .unwrap();
    assert!(matches!(
        read_request(&mut counting3, Duration::from_secs(2)).await,
        Err(FrameError::FrameTooLarge {
            limit: MAX_CONFIG_FRAME_BYTES,
            ..
        })
    ));
    assert_eq!(*counter3.lock().unwrap(), 4);
    drop(client3);

    let big_cfg = ServiceRequest::new(ServiceCommand::StartCore(StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        semantic_yaml: "a".repeat(100 * 1024),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    }));
    let cfg_frame = encode_request_frame(&big_cfg).unwrap();
    assert!(cfg_frame.len() - 4 > MAX_NORMAL_FRAME_BYTES);
    assert!(matches!(
        read_from_bytes_with(&cfg_frame, |mut r| async move {
            read_normal_request(&mut r, Duration::from_secs(2)).await
        })
        .await,
        Err(FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        })
    ));
    assert_eq!(
        read_from_bytes_with(&cfg_frame, |mut r| async move {
            read_request(&mut r, Duration::from_secs(2)).await
        })
        .await
        .unwrap(),
        big_cfg
    );
}

#[test]
fn incremental_decoder_push_is_fallible_and_bounded() {
    let mut dec = FrameDecoder::normal();
    let cap = dec.max_buffered_bytes();
    assert!(cap <= MAX_NORMAL_FRAME_BYTES + 4);

    let huge_chunk = vec![0u8; cap + 100];
    assert!(matches!(
        dec.push(&huge_chunk),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert_eq!(dec.buffered_bytes(), 0);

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
    assert_eq!(dec2.buffered_bytes(), 2);

    let mut dec3 = FrameDecoder::normal();
    let filler = vec![b'a'; 4096];
    let mut pushed_ok = 0usize;
    while dec3.push(&filler).is_ok() {
        pushed_ok += 1;
        assert!(dec3.buffered_bytes() <= dec3.max_buffered_bytes());
        assert!(pushed_ok < 100, "push never failed to bound memory");
    }
    assert!(dec3.buffered_bytes() <= dec3.max_buffered_bytes());

    let r1 = ServiceRequest::new(ServiceCommand::StopCore {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
    });
    let r2 = ServiceRequest::new(ServiceCommand::StopCore {
        operation_id: Uuid::new_v4(),
        op_seq: 2,
    });
    let batch = [
        encode_request_frame(&r1).unwrap().as_slice(),
        encode_request_frame(&r2).unwrap().as_slice(),
    ]
    .concat();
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

#[tokio::test]
async fn uniform_1024_prefix_bound_exact_and_just_over_across_all_decoders() {
    assert_eq!(MAX_CANONICAL_REQUEST_PREFIX_BYTES, 1024);

    for (ty, is_config) in [("start_core", true), ("stop_core", false)] {
        let payload = padded_canonical_request(ty, MAX_CANONICAL_REQUEST_PREFIX_BYTES, is_config);
        let expected = decode_request_payload(&payload).expect("sync accepts 1024 bound");
        let raw_framed = framed(&payload);

        let auto = read_from_bytes_with(&raw_framed, |mut r| async move {
            read_request(&mut r, Duration::from_secs(2)).await
        })
        .await
        .unwrap();
        assert_eq!(auto, expected);

        if is_config {
            let c = read_from_bytes_with(&raw_framed, |mut r| async move {
                read_config_request(&mut r, Duration::from_secs(2)).await
            })
            .await
            .unwrap();
            assert_eq!(c, expected);
            let mut dec = FrameDecoder::config();
            dec.push(&raw_framed).unwrap();
            assert_eq!(dec.next_request().unwrap(), Some(expected));
        } else {
            let n = read_from_bytes_with(&raw_framed, |mut r| async move {
                read_normal_request(&mut r, Duration::from_secs(2)).await
            })
            .await
            .unwrap();
            assert_eq!(n, expected);
            let mut dec = FrameDecoder::normal();
            dec.push(&raw_framed).unwrap();
            assert_eq!(dec.next_request().unwrap(), Some(expected));
        }
    }

    for (ty, is_config) in [("start_core", true), ("stop_core", false)] {
        let payload =
            padded_canonical_request(ty, MAX_CANONICAL_REQUEST_PREFIX_BYTES + 1, is_config);
        assert!(matches!(
            decode_request_payload(&payload),
            Err(FrameError::NonCanonicalFieldOrder(_))
        ));

        let over_prefix_bytes = MAX_CANONICAL_REQUEST_PREFIX_BYTES + 16;
        let partial_framed = {
            let mut b = ((payload.len() + 50_000) as u32).to_le_bytes().to_vec();
            b.extend_from_slice(&payload[..over_prefix_bytes.min(payload.len())]);
            b
        };
        let (mut w, r) = duplex(8192);
        let counter = Arc::new(Mutex::new(0usize));
        let mut cr = CountingReader {
            inner: r,
            total_read: counter.clone(),
        };
        w.write_all(&partial_framed).await.unwrap();
        let err = read_request(&mut cr, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(err, FrameError::NonCanonicalFieldOrder(_)));
        assert!(*counter.lock().unwrap() <= 4 + MAX_CANONICAL_REQUEST_PREFIX_BYTES);
        drop(w);

        let raw_framed = framed(&payload);
        if is_config {
            assert!(matches!(
                read_from_bytes_with(&raw_framed, |mut r| async move {
                    read_config_request(&mut r, Duration::from_secs(2)).await
                })
                .await,
                Err(FrameError::NonCanonicalFieldOrder(_))
            ));
            let mut dec = FrameDecoder::config();
            assert!(matches!(
                dec.push(&raw_framed),
                Err(FrameError::NonCanonicalFieldOrder(_))
            ));
            assert!(matches!(
                dec.next_request(),
                Err(FrameError::NonCanonicalFieldOrder(_))
            ));
        } else {
            assert!(matches!(
                read_from_bytes_with(&raw_framed, |mut r| async move {
                    read_normal_request(&mut r, Duration::from_secs(2)).await
                })
                .await,
                Err(FrameError::NonCanonicalFieldOrder(_))
            ));
            let mut dec = FrameDecoder::normal();
            assert!(matches!(
                dec.push(&raw_framed),
                Err(FrameError::NonCanonicalFieldOrder(_))
            ));
            assert!(matches!(
                dec.next_request(),
                Err(FrameError::NonCanonicalFieldOrder(_))
            ));
        }
    }
}

#[test]
fn incremental_partial_late_reordered_duplicate_and_config_mode_normal_oversize_fail_fast() {
    let rid = Uuid::new_v4();

    {
        let mut dec = FrameDecoder::config();
        let partial = format!("{{\"request_id\":\"{rid}\",\"semantic_yaml\":\"");
        let mut input = (20 * 1024 * 1024u32).to_le_bytes().to_vec();
        input.extend_from_slice(partial.as_bytes());
        assert!(matches!(
            dec.push(&input),
            Err(FrameError::NonCanonicalFieldOrder(_))
        ));
        assert_eq!(dec.buffered_bytes(), 0);
        assert!(matches!(
            dec.next_request(),
            Err(FrameError::NonCanonicalFieldOrder(_))
        ));
        assert!(dec.push(&vec![b'a'; 4096]).is_err());
    }

    {
        let partial = format!("{{\"request_id\":\"{rid}\",\"semantic_yaml\":\"");
        let mut input = (20 * 1024 * 1024u32).to_le_bytes().to_vec();
        input.extend_from_slice(partial.as_bytes());
        let mut dec = FrameDecoder::config();
        let mut failed_at = None;
        for (idx, b) in input.iter().enumerate() {
            if dec.push(&[*b]).is_err() {
                failed_at = Some(idx + 1);
                break;
            }
        }
        assert!(failed_at.expect("push must fail on partial late-type") < 128);
        assert_ne!(
            dec.next_request().unwrap_err(),
            FrameError::Timeout("never")
        );
    }

    {
        let partial = format!("{{\"request_id\":\"{rid}\",\"type\":\"stop_core\"");
        let mut input = (20 * 1024 * 1024u32).to_le_bytes().to_vec();
        input.extend_from_slice(partial.as_bytes());
        let mut dec = FrameDecoder::config();
        assert!(matches!(
            dec.push(&input),
            Err(FrameError::FrameTooLarge {
                limit: MAX_NORMAL_FRAME_BYTES,
                ..
            })
        ));
        assert_eq!(dec.buffered_bytes(), 0);
        assert!(matches!(
            dec.next_request(),
            Err(FrameError::FrameTooLarge {
                limit: MAX_NORMAL_FRAME_BYTES,
                ..
            })
        ));
    }

    for dup_head in [
        format!("{{\"request_id\":\"{rid}\",\"type\":\"start_core\",\"type\":\"stop_core\""),
        format!("{{\"request_id\":\"{rid}\",\"type\":\"stop_core\",\"type\":\"start_core\""),
    ] {
        let mut input = (20 * 1024 * 1024u32).to_le_bytes().to_vec();
        input.extend_from_slice(dup_head.as_bytes());
        let mut dec = FrameDecoder::config();
        assert!(dec.push(&input).is_err());
        assert!(dec.next_request().is_err());
        assert_eq!(dec.buffered_bytes(), 0);
    }

    {
        let req = ServiceRequest::new(ServiceCommand::StartCore(StartCoreCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 3,
            semantic_yaml: "proxies: []\n".to_string(),
            profile_id: None,
            source_revision: None,
            settings_revision: 1,
            core_settings_snapshot: CoreSettingsSnapshot::default(),
        }));
        let full = encode_request_frame(&req).unwrap();
        let mut dec = FrameDecoder::config();
        for b in &full {
            dec.push(&[*b]).unwrap();
        }
        assert_eq!(dec.next_request().unwrap(), Some(req));
    }
}

#[tokio::test]
async fn async_immediate_duplicate_type_fails_fast_before_unsent_large_body() {
    let rid = Uuid::new_v4();
    for dup_head in [
        format!(
            "{{\"request_id\":\"{rid}\",\"type\":\"start_core\",\"type\":\"stop_core\",\"semantic_yaml\":\""
        ),
        format!(
            "{{\"request_id\":\"{rid}\",\"type\":\"stop_core\",\"type\":\"start_core\",\"semantic_yaml\":\""
        ),
    ] {
        let declared = (20 * 1024 * 1024u32).to_le_bytes();
        let (mut w, r) = duplex(1024);
        let counter = Arc::new(Mutex::new(0usize));
        let mut cr = CountingReader {
            inner: r,
            total_read: counter.clone(),
        };
        w.write_all(&declared).await.unwrap();
        w.write_all(dup_head.as_bytes()).await.unwrap();

        let start = Instant::now();
        let err = read_request(&mut cr, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(matches!(err, FrameError::InvalidSchema { .. }));
        assert!(*counter.lock().unwrap() < 1024);
        drop(w);
    }
}

#[test]
fn for_server_frames_decoder_handles_non_canonical_server_messages() {
    let env = ResponseEnvelope::ok(None, None, None, ServiceResult::StopCore);
    let frame = encode_response_frame(&env).unwrap();
    let mut dec = FrameDecoder::for_server_frames(MAX_NORMAL_FRAME_BYTES);
    dec.push(&frame).unwrap();
    assert_eq!(
        dec.next_server_frame().unwrap(),
        Some(ServerFrame::Response(env))
    );
}

#[test]
fn just_under_prefix_bound_with_heavy_whitespace_still_works() {
    let payload = padded_canonical_request("stop_core", 950, false);
    assert!(decode_request_payload(&payload).is_ok());
    let f = framed(&payload);
    let mut dec = FrameDecoder::normal();
    dec.push(&f).unwrap();
    assert!(dec.next_request().unwrap().is_some());
}

#[test]
fn length_prefix_and_capacity_failures_are_sticky_across_repeated_calls() {
    let mut dec = FrameDecoder::normal();
    let bad_prefix = ((MAX_NORMAL_FRAME_BYTES + 1) as u32).to_le_bytes();
    let first_err = dec.push(&bad_prefix).unwrap_err();
    assert!(matches!(
        first_err,
        FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        }
    ));

    for _ in 0..3 {
        assert_eq!(dec.next_request(), Err(first_err.clone()));
        assert_eq!(dec.push(&valid_normal_frame(1)), Err(first_err.clone()));
        assert_eq!(dec.push(&[]), Err(first_err.clone()));
        assert_eq!(dec.next_request(), Err(first_err.clone()));
    }

    let mut cap_dec = FrameDecoder::with_buffer_capacity(1024, 1028);
    let cap_err = cap_dec.push(&[0u8; 2000]).unwrap_err();
    assert!(matches!(cap_err, FrameError::FrameTooLarge { .. }));
    for _ in 0..3 {
        assert_eq!(cap_dec.next_request(), Err(cap_err.clone()));
        assert_eq!(cap_dec.push(&valid_normal_frame(2)), Err(cap_err.clone()));
        assert_eq!(cap_dec.next_request(), Err(cap_err.clone()));
    }

    let mut zero_dec = FrameDecoder::normal();
    let zero_err = zero_dec.push(&0u32.to_le_bytes()).unwrap_err();
    assert_eq!(zero_err, FrameError::EmptyFrame);
    assert_eq!(zero_dec.next_request(), Err(zero_err.clone()));
    assert_eq!(zero_dec.push(&valid_normal_frame(3)), Err(zero_err.clone()));
}

#[test]
fn full_body_schema_and_late_duplicate_failures_are_sticky_and_block_following_frames() {
    let bad_schema_payload = format!(
        "{{\"request_id\":\"{}\",\"type\":\"status\",\"bogus_extra\":123}}",
        Uuid::new_v4()
    );
    let bad_frame = framed(bad_schema_payload.as_bytes());
    let good_frame = valid_normal_frame(99);

    let mut dec = FrameDecoder::config();
    dec.push(&[bad_frame.as_slice(), good_frame.as_slice()].concat())
        .unwrap();
    let first_err = dec.next_request().unwrap_err();
    assert!(matches!(first_err, FrameError::InvalidSchema { .. }));

    for _ in 0..4 {
        assert_eq!(dec.next_request(), Err(first_err.clone()));
        assert_eq!(dec.push(&good_frame), Err(first_err.clone()));
    }

    let rid = Uuid::new_v4();
    let op1 = Uuid::new_v4();
    let op2 = Uuid::new_v4();
    let spaces = " ".repeat(2000);
    let late_dup_payload = format!(
        "{{\"request_id\":\"{rid}\",\"type\":\"status\",\"operation_id\":\"{op1}\",{spaces}\"operation_id\":\"{op2}\"}}"
    );
    assert!(late_dup_payload.len() > 2048);
    let mut dec2 = FrameDecoder::config();
    dec2.push(&framed(late_dup_payload.as_bytes())).unwrap();
    let dup_err = dec2.next_request().unwrap_err();
    assert!(matches!(dup_err, FrameError::InvalidSchema { .. }));

    for _ in 0..3 {
        assert_eq!(dec2.next_request(), Err(dup_err.clone()));
        assert_eq!(dec2.push(&good_frame), Err(dup_err.clone()));
    }

    let mut dec3 = FrameDecoder::config();
    let partial = format!("{{\"request_id\":\"{rid}\",\"semantic_yaml\":\"");
    let mut prefix_bad = (1024 * 1024u32).to_le_bytes().to_vec();
    prefix_bad.extend_from_slice(partial.as_bytes());
    let pe = dec3.push(&prefix_bad).unwrap_err();
    for _ in 0..3 {
        assert_eq!(dec3.push(&prefix_bad), Err(pe.clone()));
        assert_eq!(dec3.next_request(), Err(pe.clone()));
    }
}

#[test]
fn large_small_chunk_config_trickling_is_linear_and_validates_fully() {
    let yaml = "a".repeat(4 * 1024 * 1024);
    let req = ServiceRequest::new(ServiceCommand::StartCore(StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 42,
        semantic_yaml: yaml,
        profile_id: Some("profile-x".to_string()),
        source_revision: Some("rev-x".to_string()),
        settings_revision: 7,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    }));
    let frame = encode_request_frame(&req).unwrap();
    assert!(frame.len() > 4 * 1024 * 1024);

    let start = Instant::now();
    let mut dec = FrameDecoder::config();
    for b in &frame {
        dec.push(std::slice::from_ref(b)).unwrap();
    }
    assert_eq!(dec.next_request().unwrap(), Some(req));
    assert_eq!(dec.next_request().unwrap(), None);
    assert!(start.elapsed() < Duration::from_secs(5));

    let mut heavy_yaml = String::from("k: \"\n#");
    while heavy_yaml.len() < MAX_SEMANTIC_YAML_BYTES - 32 {
        heavy_yaml.push('"');
    }
    let req2 = ServiceRequest::new(ServiceCommand::ApplyConfig(ApplyConfigCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 43,
        expected_core_generation: Uuid::new_v4(),
        semantic_yaml: heavy_yaml,
        profile_id: None,
        source_revision: None,
        settings_revision: 8,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    }));
    let frame2 = encode_request_frame(&req2).unwrap();
    assert!(frame2.len() > 8 * 1024 * 1024);

    let start2 = Instant::now();
    let mut dec2 = FrameDecoder::new(MAX_CONFIG_FRAME_BYTES);
    let pattern = [1usize, 7, 63, 3, 127];
    let mut idx = 0usize;
    let mut p = 0usize;
    while p < frame2.len() {
        let n = pattern[idx % pattern.len()].min(frame2.len() - p);
        dec2.push(&frame2[p..p + n]).unwrap();
        p += n;
        idx += 1;
    }
    assert_eq!(dec2.next_request().unwrap(), Some(req2));
    assert!(start2.elapsed() < Duration::from_secs(5));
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

            let raw_framed = framed(&payload);
            for chunk in [1usize, 3, 7, 1024, raw_framed.len()] {
                let got = read_request_chunked(&raw_framed, chunk)
                    .await
                    .unwrap_or_else(|e| {
                        panic!("async read_request failed for marker={marker:?} target={target} chunk={chunk}: {e:?}")
                    });
                assert_eq!(got, req);

                let mut dec = FrameDecoder::config();
                for part in raw_framed.chunks(chunk) {
                    dec.push(part).unwrap_or_else(|e| {
                        panic!(
                            "push failed for marker={marker:?} target={target} chunk={chunk}: {e:?}"
                        )
                    });
                }
                assert_eq!(dec.next_request().unwrap(), Some(req.clone()));
            }

            let mut dec = FrameDecoder::config();
            dec.push(&raw_framed[..4 + MAX_CANONICAL_REQUEST_PREFIX_BYTES])
                .unwrap();
            assert_eq!(dec.next_request().unwrap(), None);
            dec.push(&raw_framed[4 + MAX_CANONICAL_REQUEST_PREFIX_BYTES..])
                .unwrap();
            assert_eq!(dec.next_request().unwrap(), Some(req));
        }
    }
}
