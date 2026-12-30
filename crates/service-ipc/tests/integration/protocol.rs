use crate::common;
use serde_json::{Value, json};
use service_ipc::*;
use uuid::Uuid;

fn snapshot() -> CoreSettingsSnapshot {
    CoreSettingsSnapshot::default()
}

fn start_cmd(seq: u64, yaml: &str) -> ServiceCommand {
    ServiceCommand::StartCore(StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: seq,
        semantic_yaml: yaml.to_string(),
        profile_id: Some("profile-1".to_string()),
        source_revision: Some("rev-1".to_string()),
        settings_revision: 3,
        core_settings_snapshot: snapshot(),
    })
}

fn core_cmd(
    method: CoreMethod,
    path: &str,
    query: &str,
    body: Option<Value>,
) -> CoreRequestCommand {
    CoreRequestCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 7,
        core_generation: Uuid::new_v4(),
        method,
        path: path.to_string(),
        query: query.to_string(),
        body,
    }
}

#[test]
fn all_commands_round_trip_flat_wire_shape() {
    let cg = Uuid::new_v4();
    let sid = Uuid::new_v4();
    let commands = vec![
        start_cmd(1, "proxies: []\n"),
        ServiceCommand::ApplyConfig(ApplyConfigCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 2,
            expected_core_generation: cg,
            semantic_yaml: "proxies: []\ntun:\n  enable: true\n".to_string(),
            profile_id: None,
            source_revision: None,
            settings_revision: 4,
            core_settings_snapshot: snapshot(),
        }),
        ServiceCommand::StopCore {
            operation_id: Uuid::new_v4(),
            op_seq: 3,
        },
        ServiceCommand::RestartCore {
            operation_id: Uuid::new_v4(),
            op_seq: 4,
        },
        ServiceCommand::Status { operation_id: None },
        ServiceCommand::Status {
            operation_id: Some(Uuid::new_v4()),
        },
        ServiceCommand::OperationStatus {
            operation_id: Uuid::new_v4(),
        },
        ServiceCommand::CoreRequest(core_cmd(
            CoreMethod::Put,
            "/proxies/%E9%A6%99%E6%B8%AF%2001",
            "",
            Some(json!({"name": "DIRECT"})),
        )),
        ServiceCommand::SubscribeEvents(SubscribeEventsCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 5,
            core_generation: cg,
            streams: vec![
                EventStreamSpec {
                    kind: EventStreamKind::Traffic,
                    level: None,
                },
                EventStreamSpec {
                    kind: EventStreamKind::Logs,
                    level: Some(LogLevel::Warning),
                },
            ],
        }),
        ServiceCommand::UnsubscribeEvents(UnsubscribeEventsCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 6,
            stream_id: sid,
        }),
        ServiceCommand::GetLogTail(GetLogTailCommand {
            core_generation: cg,
            max_lines: 50,
        }),
    ];
    for command in commands {
        let req = ServiceRequest::new(command);
        let frame = encode_request_frame(&req).expect("valid request encodes");
        let decoded = decode_request_frame(&frame).expect("frame decodes");
        assert_eq!(decoded, req);

        let val: Value = serde_json::from_slice(&frame[4..]).unwrap();
        let obj = val.as_object().unwrap();
        assert_eq!(
            obj.get("request_id").unwrap(),
            &json!(req.request_id.to_string())
        );
        let type_name = obj.get("type").unwrap().as_str().unwrap();
        assert_eq!(type_name, type_name.to_lowercase());
        assert!(
            !type_name.contains('_')
                || matches!(
                    type_name,
                    "start_core"
                        | "apply_config"
                        | "stop_core"
                        | "restart_core"
                        | "operation_status"
                        | "core_request"
                        | "subscribe_events"
                        | "unsubscribe_events"
                        | "get_log_tail"
                )
        );
        if matches!(req.command, ServiceCommand::StartCore(_)) {
            assert!(obj.contains_key("semantic_yaml"));
            assert!(obj.contains_key("core_settings_snapshot"));
        }
    }
}

#[test]
fn forbidden_privileged_fields_rejected_everywhere() {
    for field in ["exe_path", "config_dir", "config_path"] {
        for base in [
            json!({"request_id": Uuid::new_v4(), "type": "start_core", "operation_id": Uuid::new_v4(), "op_seq": 1, "semantic_yaml": "proxies: []", "settings_revision": 1, "core_settings_snapshot": snapshot()}),
            json!({"request_id": Uuid::new_v4(), "type": "apply_config", "operation_id": Uuid::new_v4(), "op_seq": 1, "expected_core_generation": Uuid::new_v4(), "semantic_yaml": "proxies: []", "settings_revision": 1, "core_settings_snapshot": snapshot()}),
            json!({"request_id": Uuid::new_v4(), "type": "stop_core", "operation_id": Uuid::new_v4(), "op_seq": 1}),
            json!({"request_id": Uuid::new_v4(), "type": "status"}),
            json!({"request_id": Uuid::new_v4(), "type": "get_log_tail", "core_generation": Uuid::new_v4(), "max_lines": 10}),
        ] {
            let mut obj = base;
            obj.as_object_mut()
                .unwrap()
                .insert(field.to_string(), json!("C:\\evil\\core.exe"));
            let raw = serde_json::to_vec(&obj).unwrap();
            assert!(
                decode_request_payload(&raw).is_err(),
                "accepted forbidden {field}"
            );
        }
    }
}

#[test]
fn duplicate_unknown_and_malformed_json_rejected_without_leaking_secrets() {
    let op = Uuid::new_v4().to_string();
    let rid = Uuid::new_v4().to_string();
    let duplicate_seq = format!(
        r#"{{"request_id":"{rid}","type":"stop_core","operation_id":"{op}","op_seq":1,"op_seq":2}}"#
    );
    assert!(decode_request_payload(duplicate_seq.as_bytes()).is_err());

    let duplicate_rid = format!(
        r#"{{"request_id":"{rid}","request_id":"{rid}","type":"stop_core","operation_id":"{op}","op_seq":1}}"#
    );
    assert!(decode_request_payload(duplicate_rid.as_bytes()).is_err());

    let bad_secret_type = format!(
        r#"{{"request_id":"{rid}","type":"stop_core","operation_id":"{op}","op_seq":"ultrasecretpassword123"}}"#
    );
    let err = decode_request_payload(bad_secret_type.as_bytes()).unwrap_err();
    assert!(
        matches!(err, FrameError::InvalidSchema { .. }),
        "got {err:?}"
    );
    assert!(!format!("{err:?}").contains("ultrasecretpassword123"));
    assert!(!err.to_string().contains("ultrasecretpassword123"));

    for bad in [
        &b""[..],
        &b"not json"[..],
        &b"[]"[..],
        &b"42"[..],
        b"{\"request_id\":42}",
        br#"{"request_id":"not-a-uuid","type":"status"}"#,
        br#"{"request_id":"6a1c2d30-1111-2222-3333-444455556666"}"#,
        br#"{"request_id":"6a1c2d30-1111-2222-3333-444455556666","type":"unknown_cmd"}"#,
    ] {
        assert!(decode_request_payload(bad).is_err(), "accepted {bad:?}");
    }

    let valid = encode_request_frame(&ServiceRequest::new(ServiceCommand::Status {
        operation_id: None,
    }))
    .unwrap();
    let double = [valid.as_slice(), valid.as_slice()].concat();
    assert!(decode_request_frame(&double).is_err());

    let mut utf8_bad =
        br#"{"request_id":"6a1c2d30-1111-2222-3333-444455556666","type":"operation_status","operation_id":""#
            .to_vec();
    utf8_bad.extend_from_slice(&[0xff, 0xfe]);
    utf8_bad.extend_from_slice(br#""}"#);
    assert_eq!(
        decode_request_payload(&utf8_bad),
        Err(FrameError::InvalidUtf8)
    );
}

#[test]
fn envelope_xor_and_event_frames_work() {
    let rid = Uuid::new_v4();
    let oid = Uuid::new_v4();
    let cg = Uuid::new_v4();
    let sid = Uuid::new_v4();

    let ok = ResponseEnvelope::ok(
        Some(rid),
        Some(oid),
        Some(9),
        ServiceResult::Status(Box::new(ServiceStatus {
            state: ServiceCoreState::Running,
            desired_running: true,
            core_generation: Some(cg),
            active_config_generation: Some(Uuid::new_v4()),
            pid: Some(4242),
            actual_mixed_port: Some(7890),
            actual_controller_port: Some(19090),
            ..ServiceStatus::default()
        })),
    );
    let frame = encode_response_frame(&ok).unwrap();
    let back = decode_response_frame(&frame).unwrap();
    assert_eq!(back, ok);
    assert_eq!(
        back,
        serde_json::from_slice::<ResponseEnvelope>(&frame[4..]).unwrap()
    );

    let err_env = ResponseEnvelope::err(
        Some(rid),
        ServiceError::new(
            ServiceErrorCode::AlreadyRunning,
            "core already running with different config",
        ),
    );
    let back_err = decode_response_frame(&encode_response_frame(&err_env).unwrap()).unwrap();
    assert_eq!(back_err, err_env);

    for bad_json in [
        json!({"request_id": rid, "operation_id": oid, "op_seq": 9}),
        json!({"request_id": rid, "operation_id": oid, "op_seq": 9, "result": {"type": "stop_core"}, "error": {"code": "internal", "message": "x"}}),
        json!({"request_id": rid, "operation_id": oid, "op_seq": 9, "result": {"type": "stop_core"}, "extra": 1}),
    ] {
        assert!(decode_response_payload(&serde_json::to_vec(&bad_json).unwrap()).is_err());
    }

    let ev = EventEnvelope::new(cg, sid, ServiceEvent::Traffic { up: 100, down: 200 });
    let ev_frame = encode_event_frame(&ev).unwrap();
    let ev_back = decode_event_frame(&ev_frame).unwrap();
    assert_eq!(ev_back, ev);

    let server_ev = decode_server_frame(&ev_frame).unwrap();
    assert_eq!(server_ev, ServerFrame::Event(ev));
    let server_res = decode_server_frame(&frame).unwrap();
    assert_eq!(server_res, ServerFrame::Response(ok));

    let raw_val: Value = serde_json::from_slice(&ev_frame[4..]).unwrap();
    assert!(raw_val.get("core_generation").is_some());
    assert!(raw_val.get("stream_id").is_some());
}

#[test]
fn debug_redacts_yaml_query_body_and_error_secrets() {
    let yaml = "proxies:\n  - name: n1\n    type: trojan\n    server: node.example.invalid\n    password: supersecretnodepass\nurl: https://sub.example.invalid/feed?token=topsecretvalue\n";
    let req = ServiceRequest::new(start_cmd(1, yaml));
    let dbg = format!("{req:?}");
    assert!(
        !dbg.contains("supersecretnodepass"),
        "leaked password: {dbg}"
    );
    assert!(!dbg.contains("topsecretvalue"), "leaked token: {dbg}");
    assert!(!dbg.contains("feed?token"), "leaked url query: {dbg}");
    assert!(dbg.contains("semantic_yaml_bytes"));

    let cr = CoreRequestCommand {
        body: Some(json!({"name": "secret-node"})),
        ..core_cmd(
            CoreMethod::Get,
            "/proxies/test/delay?url=https%3A%2F%2Fsub.example.invalid%2Fprobe%3Ftoken%3Dquerysecret99",
            "",
            None,
        )
    };
    let cr = CoreRequestCommand {
        query: "url=http%3A%2F%2Fexample.invalid%2Fcheck%3Ftoken%3Dquerysecret99&timeout=5000"
            .to_string(),
        ..cr
    };
    let cr_dbg = format!("{cr:?}");
    assert!(
        !cr_dbg.contains("querysecret99"),
        "leaked query secret: {cr_dbg}"
    );

    let err = ServiceError::new(
        ServiceErrorCode::Internal,
        "connect failed https://sub.example.invalid/feed?token=topsecretvalue password=supersecretnodepass Authorization: Bearer bearertoken123",
    );
    let formatted = format!("{err:?} {err}");
    assert!(
        !formatted.contains("topsecretvalue"),
        "error leaked token: {formatted}"
    );
    assert!(
        !formatted.contains("supersecretnodepass"),
        "error leaked password: {formatted}"
    );
    assert!(
        !formatted.contains("bearertoken123"),
        "error leaked bearer: {formatted}"
    );

    let raw_err: ServiceError = serde_json::from_value(json!({
        "code": "internal",
        "message": "token=anothersecretvalue https://example.invalid/sub?token=anothersecretvalue"
    }))
    .unwrap();
    assert!(!format!("{raw_err:?}").contains("anothersecretvalue"));

    let ev = ServiceEvent::log(
        LogLevel::Info,
        "dial trojan://trojanpassword@node.example.invalid:443?allowInsecure=1 password=extrasecret",
        &["extrasecret"],
    );
    let ev_ser = serde_json::to_string(&ev).unwrap();
    assert!(
        !ev_ser.contains("trojanpassword"),
        "event leaked share link: {ev_ser}"
    );
    assert!(
        !ev_ser.contains("extrasecret"),
        "event leaked password: {ev_ser}"
    );
    assert!(!format!("{ev:?}").contains("trojanpassword"));

    let body_res = ServiceResult::CoreRequest(CoreResponseResult {
        status: 400,
        body: Some(json!({"message": "password=hunter2hunter2 failed"})),
    });
    assert!(!format!("{body_res:?}").contains("hunter2hunter2"));

    let log_tail = ServiceResult::GetLogTail(LogTailResult {
        core_generation: Uuid::new_v4(),
        lines: vec!["password=hunter2hunter2".to_string()],
        truncated: false,
    });
    assert!(!format!("{log_tail:?}").contains("hunter2hunter2"));
}

#[test]
fn framing_prefix_and_normal_64kib_boundaries() {
    assert_eq!(
        decode_length_prefix(&[1, 0, 0, 0], MAX_NORMAL_FRAME_BYTES).unwrap(),
        1
    );
    assert_eq!(
        decode_length_prefix(&[0, 1, 0, 0], MAX_NORMAL_FRAME_BYTES).unwrap(),
        256
    );
    assert_eq!(
        decode_length_prefix(&0u32.to_le_bytes(), MAX_NORMAL_FRAME_BYTES),
        Err(FrameError::EmptyFrame)
    );
    assert_eq!(
        decode_length_prefix(&[1, 2, 3], MAX_NORMAL_FRAME_BYTES),
        Err(FrameError::InvalidLengthPrefix)
    );
    assert!(matches!(
        decode_length_prefix(
            &(MAX_NORMAL_FRAME_BYTES as u32 + 1).to_le_bytes(),
            MAX_NORMAL_FRAME_BYTES
        ),
        Err(FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        })
    ));
    assert!(matches!(
        decode_length_prefix(&u32::MAX.to_le_bytes(), MAX_CONFIG_FRAME_BYTES),
        Err(FrameError::FrameTooLarge {
            limit: MAX_CONFIG_FRAME_BYTES,
            ..
        })
    ));

    let req = ServiceRequest::new(ServiceCommand::StopCore {
        operation_id: Uuid::new_v4(),
        op_seq: 5,
    });
    let payload = serde_json::to_vec(&req).unwrap();
    let mut exact_max = payload.clone();
    exact_max.resize(MAX_NORMAL_FRAME_BYTES, b' ');
    let decoded = decode_request_payload(&exact_max).expect("64 KiB exact normal frame accepted");
    assert_eq!(decoded, req);

    let mut over = exact_max.clone();
    over.push(b' ');
    assert!(matches!(
        decode_request_payload(&over),
        Err(FrameError::FrameTooLarge {
            limit: MAX_NORMAL_FRAME_BYTES,
            ..
        })
    ));

    let big_config = ServiceRequest::new(start_cmd(1, &"a".repeat(MAX_NORMAL_FRAME_BYTES + 1024)));
    let big_frame = encode_request_frame(&big_config).expect("config frame above 64 KiB allowed");
    assert!(big_frame.len() > MAX_NORMAL_FRAME_BYTES);
    assert_eq!(decode_request_frame(&big_frame).unwrap(), big_config);
}

#[test]
fn semantic_yaml_5mib_and_config_frame_32mib_checked_separately() {
    let exact_yaml = "a".repeat(MAX_SEMANTIC_YAML_BYTES);
    assert_eq!(exact_yaml.len(), 5 * 1024 * 1024);
    let req = ServiceRequest::new(start_cmd(1, &exact_yaml));
    req.validate().expect("5 MiB exact raw YAML accepted");

    let over_yaml = format!("{exact_yaml}a");
    let over_req = ServiceRequest::new(start_cmd(1, &over_yaml));
    let err = encode_request_frame(&over_req).unwrap_err();
    assert!(matches!(
        err,
        FrameError::RequestValidation(ref e) if e.code == ServiceErrorCode::SemanticYamlTooLarge
    ));
    assert!(decode_request_payload(&serde_json::to_vec(&over_req).unwrap()).is_err());

    let base = ServiceRequest::new(start_cmd(1, "proxies: []\n"));
    let mut frame_payload = serde_json::to_vec(&base).unwrap();
    frame_payload.resize(MAX_CONFIG_FRAME_BYTES, b' ');
    assert_eq!(decode_request_payload(&frame_payload).unwrap(), base);

    frame_payload.push(b' ');
    assert!(matches!(
        decode_request_payload(&frame_payload),
        Err(FrameError::FrameTooLarge { size, limit }) if size == MAX_CONFIG_FRAME_BYTES + 1 && limit == MAX_CONFIG_FRAME_BYTES
    ));

    let mut framed_exact = encode_length_prefix(MAX_CONFIG_FRAME_BYTES, MAX_CONFIG_FRAME_BYTES)
        .unwrap()
        .to_vec();
    framed_exact.extend_from_slice(&[b' '; 4]);
    assert!(decode_request_frame(&framed_exact).is_err());
    assert!(matches!(
        encode_length_prefix(MAX_CONFIG_FRAME_BYTES + 1, MAX_CONFIG_FRAME_BYTES),
        Err(FrameError::FrameTooLarge {
            limit: MAX_CONFIG_FRAME_BYTES,
            ..
        })
    ));
}

#[test]
fn semantic_candidate_validation_and_snapshot_rules() {
    assert!(
        ServiceRequest::new(start_cmd(1, "   \n"))
            .validate()
            .is_err()
    );
    assert!(
        ServiceRequest::new(start_cmd(1, "proxies: []\0"))
            .validate()
            .is_err()
    );
    let mut bad_id = start_cmd(1, "proxies: []");
    if let ServiceCommand::StartCore(ref mut c) = bad_id {
        c.profile_id = Some("../escape".to_string());
    }
    assert!(ServiceRequest::new(bad_id).validate().is_err());

    let mut snap = snapshot();
    snap.mixed_port = 80;
    assert!(snap.validate().is_err());
    let mut snap2 = snapshot();
    snap2.mode = "fake-mode".to_string();
    assert!(snap2.validate().is_err());
}

#[test]
fn core_request_allowed_routes_and_canonical_forms() {
    let v = validate_core_request(&core_cmd(CoreMethod::Get, "/version", "", None)).unwrap();
    assert_eq!(v.route, CoreRoute::Version);
    assert_eq!(v.path_and_query(), "/version");

    assert_eq!(
        validate_core_request(&core_cmd(CoreMethod::Get, "/version/", "", None))
            .unwrap()
            .path,
        "/version"
    );
    assert_eq!(
        validate_core_request(&core_cmd(CoreMethod::Get, "/configs", "", None))
            .unwrap()
            .route,
        CoreRoute::RuntimeConfigs
    );

    let group = "slash/inside 香港 + emoji 🚀";
    let encoded_group = route::encode_segment(group);
    let select = validate_core_request(&core_cmd(
        CoreMethod::Put,
        &format!("/proxies/{encoded_group}"),
        "",
        Some(json!({"name": "node + / 1"})),
    ))
    .unwrap();
    assert_eq!(
        select.route,
        CoreRoute::SelectProxy {
            group: group.to_string()
        }
    );
    assert_eq!(select.path, format!("/proxies/{encoded_group}"));
    assert_eq!(select.body, Some(json!({"name": "node + / 1"})));

    for name in [
        "...",
        "..hidden",
        "a\\b:c",
        "100% literal %2F %20",
        "emoji 🚀 测试",
    ] {
        let seg = route::encode_segment(name);
        let r = validate_core_request(&core_cmd(
            CoreMethod::Put,
            &format!("/proxies/{seg}"),
            "",
            Some(json!({"name": "ok"})),
        ));
        assert!(r.is_ok(), "rejected valid segment {name:?}: {r:?}");
        assert_eq!(r.unwrap().path, format!("/proxies/{seg}"));
    }

    let delay = validate_core_request(&core_cmd(
        CoreMethod::Get,
        "/proxies/hk%2001/delay",
        "?url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000",
        None,
    ))
    .unwrap();
    assert_eq!(
        delay.route,
        CoreRoute::NodeDelay {
            name: "hk 01".to_string()
        }
    );
    assert_eq!(
        delay.query,
        "url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000"
    );

    let inline = validate_core_request(&core_cmd(
        CoreMethod::Get,
        "/proxies/hk%2001/delay?url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000",
        "",
        None,
    ))
    .unwrap();
    assert_eq!(inline, delay);

    let group_delay = validate_core_request(&core_cmd(
        CoreMethod::Get,
        "/group/Proxy/delay",
        "url=https%3A%2F%2Fcp.cloudflare.com%2F&timeout=10000",
        None,
    ))
    .unwrap();
    assert!(matches!(group_delay.route, CoreRoute::GroupDelay { .. }));

    let allowed: Vec<CoreRequestCommand> = vec![
        core_cmd(CoreMethod::Get, "/providers/proxies", "", None),
        core_cmd(CoreMethod::Put, "/providers/proxies/sub%20a", "", None),
        core_cmd(
            CoreMethod::Get,
            "/providers/proxies/sub%20a/healthcheck",
            "",
            None,
        ),
        core_cmd(CoreMethod::Get, "/connections", "", None),
        core_cmd(CoreMethod::Delete, "/connections", "", None),
        core_cmd(CoreMethod::Delete, "/connections/abc-123", "", None),
        core_cmd(CoreMethod::Get, "/rules", "", None),
        core_cmd(CoreMethod::Get, "/traffic", "", None),
        core_cmd(CoreMethod::Get, "/memory", "", None),
        core_cmd(CoreMethod::Get, "/logs?level=warning", "", None),
    ];
    for c in allowed {
        assert!(c.validate().is_ok(), "should allow {} {}", c.method, c.path);
    }

    let logs =
        validate_core_request(&core_cmd(CoreMethod::Get, "/logs?level=warning", "", None)).unwrap();
    assert_eq!(
        logs.route,
        CoreRoute::Logs {
            level: Some(LogLevel::Warning)
        }
    );
    assert_eq!(logs.query, "level=warning");
}

#[test]
fn core_request_denies_configs_mutation_paths_and_bad_schemas() {
    let denied: Vec<CoreRequestCommand> = vec![
        core_cmd(
            CoreMethod::Patch,
            "/configs",
            "",
            Some(json!({"mode": "global"})),
        ),
        core_cmd(CoreMethod::Patch, "/configs", "", None),
        core_cmd(
            CoreMethod::Put,
            "/configs",
            "?force=true",
            Some(json!({"path": "C:\\evil\\config.yaml"})),
        ),
        core_cmd(
            CoreMethod::Put,
            "/configs",
            "",
            Some(json!({"path": "/tmp/cfg.yaml"})),
        ),
        core_cmd(CoreMethod::Post, "/configs", "", None),
        core_cmd(CoreMethod::Put, "/configs/geox", "", None),
        core_cmd(CoreMethod::Get, "/configs/reload", "", None),
        core_cmd(CoreMethod::Get, "/configs?force=true", "", None),
        core_cmd(CoreMethod::Put, "/configs?force=true", "", None),
        core_cmd(CoreMethod::Get, "/proxies/../configs", "", None),
        core_cmd(
            CoreMethod::Put,
            "/proxies/%2e%2e",
            "",
            Some(json!({"name": "x"})),
        ),
        core_cmd(
            CoreMethod::Get,
            "/proxies/%2E%2E/delay?url=http%3A%2F%2Fa.com&timeout=1",
            "",
            None,
        ),
        core_cmd(CoreMethod::Get, "/%252e%252e/..", "", None),
        core_cmd(CoreMethod::Get, "//evil.example/version", "", None),
        core_cmd(CoreMethod::Get, "http://127.0.0.1:19090/version", "", None),
        core_cmd(CoreMethod::Get, "/version#frag", "", None),
        core_cmd(CoreMethod::Get, "/proxies/bad%2Gname", "", None),
        core_cmd(CoreMethod::Get, "/proxies/bad%name", "", None),
        core_cmd(CoreMethod::Get, "/proxies/%FF", "", None),
        core_cmd(CoreMethod::Get, "/proxies//delay", "", None),
        core_cmd(CoreMethod::Get, "/proxies\\..\\version", "", None),
        core_cmd(CoreMethod::Get, "/proxies/raw space/delay", "", None),
        core_cmd(CoreMethod::Get, "/cache/fakeip/flush", "", None),
        core_cmd(CoreMethod::Get, "/cache/fakeip/flush/extra", "", None),
        core_cmd(CoreMethod::Get, "/dns/query?name=a.com", "", None),
        core_cmd(CoreMethod::Get, "/", "", None),
        core_cmd(CoreMethod::Put, "/proxies", "", Some(json!({"name": "x"}))),
        core_cmd(
            CoreMethod::Put,
            "/proxies/grp",
            "",
            Some(json!({"name": "x", "path": "C:\\a"})),
        ),
        core_cmd(
            CoreMethod::Put,
            "/proxies/grp",
            "",
            Some(json!({"name": ""})),
        ),
        core_cmd(
            CoreMethod::Put,
            "/proxies/grp",
            "",
            Some(json!({"name": 123})),
        ),
        core_cmd(CoreMethod::Put, "/proxies/grp", "", None),
        core_cmd(CoreMethod::Get, "/version", "", Some(json!({}))),
        core_cmd(
            CoreMethod::Get,
            "/proxies/a/delay?url=http%3A%2F%2Fa.com&timeout=5000&timeout=6000",
            "",
            None,
        ),
        core_cmd(
            CoreMethod::Get,
            "/proxies/a/delay?url=http%3A%2F%2Fa.com&timeout=5000&foo=1",
            "",
            None,
        ),
        core_cmd(
            CoreMethod::Get,
            "/proxies/a/delay?url=file%3A%2F%2Fc%3A%2Fx&timeout=5000",
            "",
            None,
        ),
        core_cmd(
            CoreMethod::Get,
            "/proxies/a/delay?url=http%3A%2F%2Fu%3Ap%40a.com&timeout=5000",
            "",
            None,
        ),
        core_cmd(
            CoreMethod::Get,
            "/proxies/a/delay?url=http%3A%2F%2Fa.com&timeout=0",
            "",
            None,
        ),
        core_cmd(
            CoreMethod::Get,
            "/proxies/a/delay?url=http%3A%2F%2Fa.com&timeout=999999",
            "",
            None,
        ),
        core_cmd(
            CoreMethod::Get,
            "/proxies/a/delay?url=http%3A%2F%2Fa.com",
            "",
            None,
        ),
        core_cmd(CoreMethod::Get, "/logs?level=verbose", "", None),
    ];
    for c in &denied {
        assert!(
            validate_core_request(c).is_err(),
            "should deny {} {}?{} body={:?}",
            c.method,
            c.path,
            c.query,
            c.body
        );
    }

    let c = &denied[2];
    let e = c.validate().unwrap_err();
    assert_eq!(e.code, ServiceErrorCode::MethodDenied);

    let traversal = core_cmd(
        CoreMethod::Put,
        "/proxies/%2e%2e",
        "",
        Some(json!({"name": "x"})),
    );
    assert_eq!(
        traversal.validate().unwrap_err().code,
        ServiceErrorCode::InvalidPath
    );

    let raw_forbidden = json!({
        "request_id": Uuid::new_v4(),
        "type": "core_request",
        "operation_id": Uuid::new_v4(),
        "op_seq": 1,
        "core_generation": Uuid::new_v4(),
        "method": "PUT",
        "path": "/configs",
        "query": "force=true",
        "body": {"path": "C:\\evil.yaml"}
    });
    assert!(decode_request_payload(&common::canonical_json_bytes(&raw_forbidden)).is_err());
}

#[test]
fn log_tail_and_stream_spec_validation() {
    for max_lines in [0, 101, 1000] {
        let s = ServiceRequest::new(ServiceCommand::GetLogTail(GetLogTailCommand {
            core_generation: Uuid::new_v4(),
            max_lines,
        }));
        assert!(s.validate().is_err());
    }
    for max_lines in [1, 100] {
        let s = ServiceRequest::new(ServiceCommand::GetLogTail(GetLogTailCommand {
            core_generation: Uuid::new_v4(),
            max_lines,
        }));
        assert!(s.validate().is_ok());
    }

    let cg = Uuid::new_v4();
    let bad_level = ServiceCommand::SubscribeEvents(SubscribeEventsCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        core_generation: cg,
        streams: vec![EventStreamSpec {
            kind: EventStreamKind::Traffic,
            level: Some(LogLevel::Info),
        }],
    });
    assert!(bad_level.validate().is_err());

    let dup_kind = ServiceCommand::SubscribeEvents(SubscribeEventsCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 1,
        core_generation: cg,
        streams: vec![
            EventStreamSpec {
                kind: EventStreamKind::Logs,
                level: Some(LogLevel::Info),
            },
            EventStreamSpec {
                kind: EventStreamKind::Logs,
                level: Some(LogLevel::Debug),
            },
        ],
    });
    assert!(dup_kind.validate().is_err());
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
        "core_settings_snapshot": serde_json::to_value(CoreSettingsSnapshot::default()).unwrap(),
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

#[test]
fn nested_duplicates_rejected_during_raw_parsing_everywhere() {
    let dup_name = cr_wire(r#"{"name":"first-node","name":"second-node"}"#);
    assert!(decode_request_payload(dup_name.as_bytes()).is_err());
    assert!(serde_json::from_slice::<ServiceRequest>(dup_name.as_bytes()).is_err());

    let deep_dup = cr_wire(r#"{"name":"x","meta":{"inner":{"k":1,"k":2}}}"#);
    assert!(decode_request_payload(deep_dup.as_bytes()).is_err());
    assert!(serde_json::from_slice::<ServiceRequest>(deep_dup.as_bytes()).is_err());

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
fn wire_errors_and_log_events_share_link_and_escape_redaction() {
    use service_ipc::redact::{
        MAX_ERROR_MESSAGE_CHARS, MAX_LOG_LINE_CHARS, redact_error_message, redact_log_line,
        redact_text, redact_url_summary,
    };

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
