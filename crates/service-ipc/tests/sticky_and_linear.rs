// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};

use service_ipc::*;
use uuid::Uuid;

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

#[test]
fn length_prefix_and_capacity_failures_are_sticky_across_repeated_calls() {
    // Over-limit length prefix in a single push: subsequent next_request must never return Ok(None).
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

    // Buffer-capacity failure: also sticky.
    let mut cap_dec = FrameDecoder::with_buffer_capacity(1024, 1028);
    let cap_err = cap_dec.push(&[0u8; 2000]).unwrap_err();
    assert!(matches!(cap_err, FrameError::FrameTooLarge { .. }));
    for _ in 0..3 {
        assert_eq!(cap_dec.next_request(), Err(cap_err.clone()));
        assert_eq!(cap_dec.push(&valid_normal_frame(2)), Err(cap_err.clone()));
        assert_eq!(cap_dec.next_request(), Err(cap_err.clone()));
    }

    // Zero-length prefix inside otherwise plausible stream.
    let mut zero_dec = FrameDecoder::normal();
    let zero_err = zero_dec.push(&0u32.to_le_bytes()).unwrap_err();
    assert_eq!(zero_err, FrameError::EmptyFrame);
    assert_eq!(zero_dec.next_request(), Err(zero_err.clone()));
    assert_eq!(zero_dec.push(&valid_normal_frame(3)), Err(zero_err.clone()));
}

#[test]
fn full_body_schema_and_late_duplicate_failures_are_sticky_and_block_following_frames() {
    // Schema-invalid complete body (unknown extra field on status) with clean prefix.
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
    assert!(
        matches!(first_err, FrameError::InvalidSchema { .. }),
        "got {first_err:?}"
    );

    // Even though bad frame was consumed and a VALID frame is queued behind it, error stays sticky.
    for _ in 0..4 {
        assert_eq!(dec.next_request(), Err(first_err.clone()));
        assert_eq!(dec.push(&good_frame), Err(first_err.clone()));
    }

    // Late duplicate operation_id beyond the 1024-byte early scan probe (after 2000 spaces of whitespace).
    let rid = Uuid::new_v4();
    let op1 = Uuid::new_v4();
    let op2 = Uuid::new_v4();
    let spaces = " ".repeat(2000);
    let late_dup_payload = format!(
        "{{\"request_id\":\"{rid}\",\"type\":\"status\",\"operation_id\":\"{op1}\",{spaces}\"operation_id\":\"{op2}\"}}"
    );
    assert!(late_dup_payload.len() > 2048);
    let late_dup_frame = framed(late_dup_payload.as_bytes());
    let mut dec2 = FrameDecoder::config();
    dec2.push(&late_dup_frame).unwrap();
    let dup_err = dec2.next_request().unwrap_err();
    assert!(
        matches!(dup_err, FrameError::InvalidSchema { .. }),
        "expected full-body duplicate detection, got {dup_err:?}"
    );

    for _ in 0..3 {
        assert_eq!(dec2.next_request(), Err(dup_err.clone()));
        assert_eq!(dec2.push(&good_frame), Err(dup_err.clone()));
    }

    // Partial prefix/class failures also return identical sticky error on repeated calls.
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
    // ~4 MiB JSON config frame (4 MiB YAML body) trickled ONE BYTE at a time.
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
    let decoded = dec
        .next_request()
        .unwrap()
        .expect("frame should be complete");
    assert_eq!(decoded, req);
    assert_eq!(dec.next_request().unwrap(), None);
    let one_byte_elapsed = start.elapsed();
    assert!(
        one_byte_elapsed < Duration::from_secs(5),
        "1-byte trickle took {one_byte_elapsed:?}, suggesting quadratic rescanning"
    );

    // Near-5 MiB worst-case JSON-escaped config (raw YAML < 5 MiB) in mixed tiny chunks (1, 7, 63 bytes).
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
    let decoded2 = dec2.next_request().unwrap().expect("second frame complete");
    assert_eq!(decoded2, req2);
    let mixed_elapsed = start2.elapsed();
    assert!(
        mixed_elapsed < Duration::from_secs(5),
        "mixed small-chunk trickle took {mixed_elapsed:?}"
    );
}
