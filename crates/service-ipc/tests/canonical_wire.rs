// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

mod common;

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde_json::Value;
use service_ipc::*;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf, duplex};
use uuid::Uuid;

fn snapshot_val() -> Value {
    serde_json::to_value(CoreSettingsSnapshot::default()).unwrap()
}

fn big_yaml() -> String {
    "proxies:\n  # ".to_string() + &"a".repeat(200 * 1024)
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
    let expected = common::canonical_json_bytes(&parsed);
    assert_eq!(payload, expected.as_slice());
}

#[test]
fn whitespace_canonical_prefix_accepted_sync_async_and_incremental() {
    let yaml = big_yaml();
    let raw = canonical_start_raw(Uuid::new_v4(), &yaml, true);
    let len = raw.len();
    assert!(len > MAX_NORMAL_FRAME_BYTES);
    assert!(len < MAX_CONFIG_FRAME_BYTES);

    let decoded_sync =
        decode_request_payload(raw.as_bytes()).expect("sync whitespace canonical accepted");
    assert_eq!(decoded_sync.op_seq(), Some(1));

    let mut framed = (raw.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(raw.as_bytes());

    // Incremental FrameDecoder in config mode with bounded pushes.
    let mut dec = FrameDecoder::new(MAX_CONFIG_FRAME_BYTES);
    for chunk in framed.chunks(4093) {
        dec.push(chunk).unwrap();
    }
    let dec_req = dec
        .next_request()
        .unwrap()
        .expect("incremental frame decoded");
    assert_eq!(dec_req, decoded_sync);
    assert_eq!(dec.next_request().unwrap(), None);
}

#[tokio::test]
async fn whitespace_canonical_prefix_accepted_async_and_explicit_readers() {
    let yaml = big_yaml();
    for raw in [
        canonical_start_raw(Uuid::new_v4(), &yaml, true),
        canonical_start_raw(Uuid::new_v4(), &yaml, false),
    ] {
        let mut framed = (raw.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(raw.as_bytes());

        let (mut w, mut r) = duplex(512 * 1024);
        w.write_all(&framed).await.unwrap();
        let r1 = read_request(&mut r, Duration::from_secs(2))
            .await
            .expect("async read_request accepted");
        assert_eq!(r1.op_seq(), Some(1));

        let (mut w2, mut r2) = duplex(512 * 1024);
        w2.write_all(&framed).await.unwrap();
        drop(w2);
        assert_eq!(
            read_config_request(&mut r2, Duration::from_secs(2))
                .await
                .unwrap(),
            r1
        );
    }
}

#[test]
fn reordered_and_late_type_rejected_sync_and_incremental_with_dedicated_error() {
    let rid = Uuid::new_v4();
    let snap_json = serde_json::to_string(&snapshot_val()).unwrap();

    // Type before request_id (small frame too - canonical order applies to all sizes).
    let type_first = format!(
        "{{\"type\":\"start_core\",\"request_id\":\"{rid}\",\"semantic_yaml\":\"proxies: []\",\"profile_id\":null,\"source_revision\":null,\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}}}"
    );
    assert!(matches!(
        decode_request_payload(type_first.as_bytes()),
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));

    // Large semantic_yaml before type: must NOT silently get normal 64 KiB FrameTooLarge.
    let big_yaml_json = serde_json::to_string(&big_yaml()).unwrap();
    let late_type = format!(
        "{{\"request_id\":\"{rid}\",\"semantic_yaml\":{big_yaml_json},\"type\":\"start_core\",\"settings_revision\":1,\"core_settings_snapshot\":{snap_json}}}"
    );
    assert!(late_type.len() > MAX_NORMAL_FRAME_BYTES);
    assert!(matches!(
        decode_request_payload(late_type.as_bytes()),
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));

    // Other command fields (profile_id / semantic_yaml / core_settings_snapshot) before type.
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

    // Incremental decoder must surface the same canonical error.
    let mut framed = (late_type.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(late_type.as_bytes());
    let mut dec = FrameDecoder::config();
    assert!(matches!(
        dec.push(&framed),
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

    // Late type after large semantic_yaml: peer sends ONLY prefix + beginning of semantic_yaml key
    // and never sends the remaining 20 MiB. Must fail fast with NonCanonicalFieldOrder (not timeout).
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
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "rejected too slowly: {:?}",
        start.elapsed()
    );
    assert!(*counter.lock().unwrap() <= 4 + MAX_CANONICAL_REQUEST_PREFIX_BYTES);

    // Type before request_id on a large frame also rejected before body read.
    let partial2 = format!("{{\"type\":\"start_core\",\"request_id\":\"{rid}\"");
    let (mut w2, mut r2) = duplex(1024);
    w2.write_all(&declared.to_le_bytes()).await.unwrap();
    w2.write_all(partial2.as_bytes()).await.unwrap();
    assert!(matches!(
        read_request(&mut r2, Duration::from_secs(5)).await,
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));

    // Non-canonical small frame read via explicit normal/config readers also rejects consistently.
    let small_noncanon = b"{\"type\":\"status\"}";
    let mut framed = (small_noncanon.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(small_noncanon);
    let (mut w3, mut r3) = duplex(1024);
    w3.write_all(&framed).await.unwrap();
    drop(w3);
    assert!(matches!(
        read_normal_request(&mut r3, Duration::from_secs(2)).await,
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));
    let (mut w4, mut r4) = duplex(1024);
    w4.write_all(&framed).await.unwrap();
    drop(w4);
    assert!(matches!(
        read_config_request(&mut r4, Duration::from_secs(2)).await,
        Err(FrameError::NonCanonicalFieldOrder(_))
    ));
}

#[test]
fn duplicate_type_in_both_orders_rejected_across_apis() {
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
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        for raw in &dup_cases {
            let mut framed = (raw.len() as u32).to_le_bytes().to_vec();
            framed.extend_from_slice(raw.as_bytes());
            let (mut w, mut r) = duplex(framed.len() * 2 + 16);
            w.write_all(&framed).await.unwrap();
            drop(w);
            assert!(
                read_request(&mut r, Duration::from_secs(2)).await.is_err(),
                "async accepted: {raw}"
            );

            let mut dec = FrameDecoder::config();
            let push_err = dec.push(&framed).is_err();
            assert!(
                push_err || dec.next_request().is_err(),
                "incremental accepted: {raw}"
            );
        }
    });
}

#[tokio::test]
async fn normal_oversize_and_config_size_bounds_still_hold_after_canonical_change() {
    // Canonical non-config oversized frame: rejected at 64 KiB limit after tiny probe only.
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

    // Canonical oversized >32 MiB config frame rejected on 4-byte prefix before any payload read.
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
