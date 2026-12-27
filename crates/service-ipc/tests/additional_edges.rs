// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

mod common;
use serde_json::{Value, json};
use service_ipc::*;
use uuid::Uuid;

#[test]
fn every_command_variant_rejects_unknown_extra_fields() {
    let rid = Uuid::new_v4().to_string();
    let oid = Uuid::new_v4().to_string();
    let cg = Uuid::new_v4().to_string();
    let sid = Uuid::new_v4().to_string();

    let bases = [
        json!({"request_id": rid, "type": "start_core", "operation_id": oid, "op_seq": 1, "semantic_yaml": "proxies: []", "settings_revision": 1, "core_settings_snapshot": CoreSettingsSnapshot::default()}),
        json!({"request_id": rid, "type": "apply_config", "operation_id": oid, "op_seq": 1, "expected_core_generation": cg, "semantic_yaml": "proxies: []", "settings_revision": 1, "core_settings_snapshot": CoreSettingsSnapshot::default()}),
        json!({"request_id": rid, "type": "stop_core", "operation_id": oid, "op_seq": 1}),
        json!({"request_id": rid, "type": "restart_core", "operation_id": oid, "op_seq": 1}),
        json!({"request_id": rid, "type": "status"}),
        json!({"request_id": rid, "type": "operation_status", "operation_id": oid}),
        json!({"request_id": rid, "type": "core_request", "operation_id": oid, "op_seq": 1, "core_generation": cg, "method": "GET", "path": "/version", "query": ""}),
        json!({"request_id": rid, "type": "subscribe_events", "operation_id": oid, "op_seq": 1, "core_generation": cg, "streams": [{"kind": "traffic"}]}),
        json!({"request_id": rid, "type": "unsubscribe_events", "operation_id": oid, "op_seq": 1, "stream_id": sid}),
        json!({"request_id": rid, "type": "get_log_tail", "core_generation": cg, "max_lines": 10}),
    ];

    for base in bases {
        let mut valid = base.clone();
        let type_str = valid.get("type").unwrap().as_str().unwrap().to_string();
        let raw_ok = common::canonical_json_bytes(&valid);
        assert!(
            decode_request_payload(&raw_ok).is_ok(),
            "{type_str} should decode: {base}"
        );
        valid
            .as_object_mut()
            .unwrap()
            .insert("unexpected_extra_field".to_string(), json!(123));
        assert!(
            decode_request_payload(&common::canonical_json_bytes(&valid)).is_err(),
            "{type_str} accepted unknown field"
        );

        for forbidden in ["exe_path", "config_dir", "config_path"] {
            let mut with_forbidden = base.clone();
            with_forbidden
                .as_object_mut()
                .unwrap()
                .insert(forbidden.to_string(), json!("C:\\bad.exe"));
            assert!(
                decode_request_payload(&common::canonical_json_bytes(&with_forbidden)).is_err(),
                "{type_str} accepted {forbidden}"
            );
        }
    }
}

#[test]
fn kind_str_matches_wire_type_tag() {
    let cases = [
        (ServiceCommand::Status { operation_id: None }, "status"),
        (
            ServiceCommand::GetLogTail(GetLogTailCommand {
                core_generation: Uuid::new_v4(),
                max_lines: 1,
            }),
            "get_log_tail",
        ),
    ];
    for (cmd, expected) in cases {
        assert_eq!(cmd.kind_str(), expected);
        let req = ServiceRequest::new(cmd);
        let v: Value = serde_json::from_slice(&encode_request_payload(&req).unwrap()).unwrap();
        assert_eq!(v.get("type").unwrap().as_str().unwrap(), expected);
    }
}

#[test]
fn dot_segments_hidden_inside_encoded_slashes_are_denied() {
    let cmd = CoreRequestCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        core_generation: Uuid::new_v4(),
        method: CoreMethod::Get,
        path: "/proxies/a%2F..%2F..%2Fconfigs/delay?url=http%3A%2F%2Fa.com&timeout=5000"
            .to_string(),
        query: String::new(),
        body: None,
    };
    assert_eq!(
        cmd.validate().unwrap_err().code,
        ServiceErrorCode::InvalidPath
    );

    let ok = CoreRequestCommand {
        path: format!(
            "/proxies/{}/delay?url=http%3A%2F%2Fa.com&timeout=5000",
            route::encode_segment("dir/sub/node")
        ),
        ..cmd
    };
    let validated = ok.validate().unwrap();
    assert_eq!(
        validated.route,
        CoreRoute::NodeDelay {
            name: "dir/sub/node".to_string()
        }
    );
    assert_eq!(
        validated.path,
        format!("/proxies/{}/delay", route::encode_segment("dir/sub/node"))
    );
}

#[test]
fn log_tail_from_raw_lines_redacts_and_clamps_to_100() {
    let raw: Vec<String> = (0..130)
        .map(|i| format!("line {i} password=pw{i:05} token=abc{i}"))
        .collect();
    let secret = "extra-secret-value";
    let mut with_secret = raw.clone();
    with_secret.push(format!("last line contains {secret}"));
    let tail = LogTailResult::from_raw_lines(Uuid::new_v4(), with_secret, &[secret], 500);
    assert_eq!(tail.lines.len(), 100);
    assert!(tail.truncated);
    assert!(tail.lines.last().unwrap().contains("<redacted>"));
    assert!(!tail.lines.last().unwrap().contains(secret));
    assert!(!format!("{tail:?}").contains("extra-secret-value"));

    let tail_from_wire: LogTailResult = serde_json::from_value(json!({
        "core_generation": Uuid::new_v4(),
        "lines": ["password=supersecretline token=tok123456"],
        "truncated": false
    }))
    .unwrap();
    assert!(!tail_from_wire.lines[0].contains("supersecretline"));
}

#[test]
fn worst_case_json_escaped_5mib_yaml_fits_32mib_config_frame() {
    let mut yaml = String::from("a: 1\n");
    while yaml.len() < MAX_SEMANTIC_YAML_BYTES {
        yaml.push('\u{000b}');
    }
    let cmd = ServiceCommand::StartCore(StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        semantic_yaml: yaml,
        profile_id: Some("p".to_string()),
        source_revision: Some("r".to_string()),
        settings_revision: 1,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
    });
    let req = ServiceRequest::new(cmd);
    let frame =
        encode_request_frame(&req).expect("worst-case escaped 5 MiB YAML fits in 32 MiB frame");
    assert!(frame.len() <= MAX_CONFIG_FRAME_BYTES);
    assert_eq!(decode_request_frame(&frame).unwrap(), req);
}

#[test]
fn stale_operation_service_error_carries_status_and_watermarks() {
    let mut j = OperationJournal::new();
    let id = Uuid::new_v4();
    j.admit(id, 20, "h20").unwrap();
    let stale = j.admit(Uuid::new_v4(), 15, "h15").unwrap_err();
    let status = ServiceStatus {
        highest_received_op_seq: j.highest_received_op_seq(),
        last_completed_op_seq: j.last_completed_op_seq(),
        ..ServiceStatus::default()
    };
    let err = stale.to_service_error(Some(status));
    assert_eq!(err.code, ServiceErrorCode::StaleOperation);
    assert!(err.status.is_some());
    assert_eq!(err.status.as_ref().unwrap().highest_received_op_seq, 20);
    assert!(!format!("{err:?}").contains("semantic_yaml"));
}

#[test]
fn operation_request_hashes_differ_for_semantic_yaml_changes() {
    let oid = Uuid::new_v4();
    let r1 = ServiceRequest::with_request_id(
        Uuid::new_v4(),
        ServiceCommand::StopCore {
            operation_id: oid,
            op_seq: 1,
        },
    );
    let r2 = ServiceRequest::with_request_id(
        Uuid::new_v4(),
        ServiceCommand::StopCore {
            operation_id: oid,
            op_seq: 1,
        },
    );
    assert_eq!(
        r1.request_hash().unwrap(),
        r2.request_hash().unwrap(),
        "request_id must not affect operation request hash"
    );

    let a = ServiceRequest::new(ServiceCommand::GetLogTail(GetLogTailCommand {
        core_generation: Uuid::new_v4(),
        max_lines: 10,
    }));
    assert_ne!(a.request_hash().unwrap(), r1.request_hash().unwrap());
}
