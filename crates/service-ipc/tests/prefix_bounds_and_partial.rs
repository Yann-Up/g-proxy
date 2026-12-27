// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};

use serde_json::Value;
use service_ipc::*;
use tokio::io::{AsyncWriteExt, duplex};
use uuid::Uuid;

fn snapshot_val() -> Value {
    serde_json::to_value(CoreSettingsSnapshot::default()).unwrap()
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
    format!(
        "{pad}{base_head}{extra}}}",
        pad = pad,
        base_head = base_head,
        extra = extra
    )
    .into_bytes()
}

fn framed(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(payload);
    out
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

#[tokio::test]
async fn uniform_1024_prefix_bound_exact_and_just_over_across_all_decoders() {
    assert_eq!(MAX_CANONICAL_REQUEST_PREFIX_BYTES, 1024);

    // Exact boundary: end of type string at byte 1024 -> accepted everywhere.
    for (ty, is_config) in [("start_core", true), ("stop_core", false)] {
        let payload = padded_canonical_request(ty, MAX_CANONICAL_REQUEST_PREFIX_BYTES, is_config);
        assert!(
            decode_request_payload(&payload).is_ok(),
            "sync rejected 1024 for {ty}"
        );

        let expected = decode_request_payload(&payload).unwrap();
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

    // Just over boundary: type ends at byte 1025 -> rejected everywhere with NonCanonicalFieldOrder.
    for (ty, is_config) in [("start_core", true), ("stop_core", false)] {
        let payload =
            padded_canonical_request(ty, MAX_CANONICAL_REQUEST_PREFIX_BYTES + 1, is_config);
        assert!(matches!(
            decode_request_payload(&payload),
            Err(FrameError::NonCanonicalFieldOrder(_))
        ));

        // Partial async input only (prefix only, unsent body) must fail fast on the bound.
        let over_prefix_bytes = MAX_CANONICAL_REQUEST_PREFIX_BYTES + 16;
        let partial_framed = {
            let mut b = ((payload.len() + 50_000) as u32).to_le_bytes().to_vec();
            b.extend_from_slice(&payload[..over_prefix_bytes.min(payload.len())]);
            b
        };
        let (mut w, r) = duplex(8192);
        let counter = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let mut cr = CountingReader {
            inner: r,
            total_read: counter.clone(),
        };
        w.write_all(&partial_framed).await.unwrap();
        let err = read_request(&mut cr, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(
            matches!(err, FrameError::NonCanonicalFieldOrder(_)),
            "async got {err:?}"
        );
        assert!(*counter.lock().unwrap() <= 4 + MAX_CANONICAL_REQUEST_PREFIX_BYTES);
        drop(w);

        // Full-body explicit readers still reject with the same NonCanonicalFieldOrder.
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
            let p_err = dec.push(&raw_framed);
            assert!(
                matches!(p_err, Err(FrameError::NonCanonicalFieldOrder(_))),
                "push should fail fast at bound"
            );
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

struct CountingReader<R> {
    inner: R,
    total_read: std::sync::Arc<std::sync::Mutex<usize>>,
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CountingReader<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let me = self.get_mut();
        match std::pin::Pin::new(&mut me.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                let n = buf.filled().len() - before;
                *me.total_read.lock().unwrap() += n;
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[test]
fn incremental_partial_late_reordered_duplicate_and_config_mode_normal_oversize_fail_fast() {
    let rid = Uuid::new_v4();

    // 1. Reviewer exact case: config-mode decoder, 20 MiB declared, only partial prefix sent.
    {
        let mut dec = FrameDecoder::config();
        let partial = format!("{{\"request_id\":\"{rid}\",\"semantic_yaml\":\"");
        let mut input = (20 * 1024 * 1024u32).to_le_bytes().to_vec();
        input.extend_from_slice(partial.as_bytes());
        assert!(matches!(
            dec.push(&input),
            Err(FrameError::NonCanonicalFieldOrder(_))
        ));
        assert_eq!(
            dec.buffered_bytes(),
            0,
            "failed partial push must not retain body bytes"
        );
        assert!(matches!(
            dec.next_request(),
            Err(FrameError::NonCanonicalFieldOrder(_))
        ));
        assert!(
            dec.push(&vec![b'a'; 4096]).is_err(),
            "sticky error prevents further ingestion"
        );
    }

    // 2. Byte-by-byte late-type failure occurs long before body buffering.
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
        let at = failed_at.expect("push must fail on partial late-type input");
        assert!(at < 128, "failed at {at} bytes instead of tiny prefix");
        assert_ne!(
            dec.next_request().unwrap_err(),
            FrameError::Timeout("never")
        );
    }

    // 3. Config-mode incremental normal oversize: canonical normal type declaring >64 KiB in 32 MiB decoder.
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

    // 4. Partial immediately duplicated type (both orders) before unsent body -> Err, never Ok(None).
    for dup_head in [
        format!("{{\"request_id\":\"{rid}\",\"type\":\"start_core\",\"type\":\"stop_core\""),
        format!("{{\"request_id\":\"{rid}\",\"type\":\"stop_core\",\"type\":\"start_core\""),
    ] {
        let mut input = (20 * 1024 * 1024u32).to_le_bytes().to_vec();
        input.extend_from_slice(dup_head.as_bytes());
        let mut dec = FrameDecoder::config();
        assert!(
            dec.push(&input).is_err(),
            "push accepted partial duplicate type"
        );
        assert!(
            dec.next_request().is_err(),
            "next_request returned Ok after duplicate type"
        );
        assert_eq!(dec.buffered_bytes(), 0);
    }

    // 5. Valid partial canonical config frame pushed byte-by-byte still decodes cleanly (no false positives).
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
        let counter = std::sync::Arc::new(std::sync::Mutex::new(0usize));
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
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "async duplicate type timed out instead of failing fast: {err}"
        );
        assert!(
            matches!(err, FrameError::InvalidSchema { .. }),
            "expected InvalidSchema for duplicate type, got {err}"
        );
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
    // 900 spaces of leading whitespace (prefix end ~960 < 1024) accepted by sync and incremental.
    let payload = padded_canonical_request("stop_core", 950, false);
    assert!(decode_request_payload(&payload).is_ok());
    let f = framed(&payload);
    let mut dec = FrameDecoder::normal();
    dec.push(&f).unwrap();
    assert!(dec.next_request().unwrap().is_some());
}
