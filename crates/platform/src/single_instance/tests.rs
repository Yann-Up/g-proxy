use crate::single_instance::pipe_io::overlapped_write_all;
use crate::single_instance::pipe_io::wait_for_pipe_close;
use crate::single_instance::validate::decode_length_prefix;
use crate::single_instance::windows::open_client_pipe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::*;

static PIPE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn test_pipe_name(tag: &str) -> String {
    let n = PIPE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        r"{PIPE_PREFIX}{PIPE_BASENAME_PREFIX}test-{tag}-{}-{n}",
        std::process::id()
    )
}

struct ToggleVerifier {
    allow: AtomicBool,
}

impl ClientVerifier for ToggleVerifier {
    unsafe fn verify_client(&self, _pipe: HANDLE) -> Result<(), IpcError> {
        if self.allow.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(IpcError::AccessDenied)
        }
    }
}

#[test]
fn frame_codec_boundaries_and_strict_json_schema() {
    let cmd =
        InstanceCommand::import_url("https://sub.example.invalid/feed?token=dummy-token").unwrap();
    let encoded = encode_frame(&cmd).unwrap();
    let len = u32::from_le_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]) as usize;
    assert_eq!(len, encoded.len() - 4);
    assert_eq!(decode_frame_payload(&encoded[4..]).unwrap(), cmd);

    let exit_json = serde_json::to_vec(&InstanceCommand::Exit).unwrap();
    assert_eq!(exit_json, br#"{"type":"exit"}"#.to_vec());
    assert_eq!(
        decode_frame_payload(&exit_json).unwrap(),
        InstanceCommand::Exit
    );
    assert_eq!(InstanceCommand::Exit.validate(), Ok(()));
    assert_eq!(format!("{:?}", InstanceCommand::Exit), "Exit");
    let exit_frame = encode_frame(&InstanceCommand::Exit).unwrap();
    assert_eq!(
        decode_frame_payload(&exit_frame[4..]).unwrap(),
        InstanceCommand::Exit
    );
    assert!(decode_frame_payload(br#"{"type":"exit2"}"#).is_err());

    let base = serde_json::to_vec(&InstanceCommand::ShowWindow).unwrap();
    let mut exact_max = base.clone();
    exact_max.resize(MAX_FRAME_BYTES, b' ');
    assert_eq!(
        decode_frame_payload(&exact_max).unwrap(),
        InstanceCommand::ShowWindow
    );
    let mut over_max = exact_max.clone();
    over_max.push(b' ');
    assert!(matches!(
        decode_frame_payload(&over_max),
        Err(IpcError::FrameTooLarge {
            limit: MAX_FRAME_BYTES,
            ..
        })
    ));
    assert_eq!(decode_frame_payload(&[]), Err(IpcError::FrameEmpty));
    assert_eq!(
        decode_length_prefix(&u32::MAX.to_le_bytes()),
        Err(IpcError::FrameTooLarge {
            size: u32::MAX,
            limit: MAX_FRAME_BYTES
        })
    );
    assert_eq!(
        decode_length_prefix(&((MAX_FRAME_BYTES + 1) as u32).to_le_bytes()),
        Err(IpcError::FrameTooLarge {
            size: (MAX_FRAME_BYTES + 1) as u32,
            limit: MAX_FRAME_BYTES
        })
    );
    assert_eq!(
        decode_length_prefix(&0u32.to_le_bytes()),
        Err(IpcError::FrameEmpty)
    );

    for bad_json in [
        br#"{"type":"import_url","url":"https://example.invalid","extra":1}"#.to_vec(),
        br#"{"type":"unknown"}"#.to_vec(),
        br#"{"type":"import_url"}"#.to_vec(),
        br#"{"type":"import_url","url":42}"#.to_vec(),
        br#"{"type":"show_window"}{"type":"show_window"}"#.to_vec(),
        br#"["import_url"]"#.to_vec(),
        vec![0xff, 0xfe, 0xfd],
    ] {
        assert!(
            matches!(
                decode_frame_payload(&bad_json),
                Err(IpcError::MalformedFrame(_))
            ),
            "expected malformed for {:?}",
            String::from_utf8_lossy(&bad_json)
        );
    }
}

#[test]
fn command_url_validation_blocks_bad_schemes_credentials_and_length() {
    for bad_url in [
        "file:///C:/boot.ini",
        "ftp://example.invalid/feed",
        "http://user:pw@example.invalid/feed",
        "https://example.invalid/bad space",
    ] {
        let raw = format!(
            r#"{{"type":"import_url","url":{}}}"#,
            serde_json::to_string(bad_url).unwrap()
        );
        assert!(
            matches!(
                decode_frame_payload(raw.as_bytes()),
                Err(IpcError::InvalidCommand(_))
            ),
            "expected invalid command for {bad_url}"
        );
    }

    let long_url = format!("https://example.invalid/{}", "x".repeat(5000));
    assert!(matches!(
        decode_frame_payload(format!(r#"{{"type":"import_url","url":"{long_url}"}}"#).as_bytes()),
        Err(IpcError::InvalidCommand(DeepLinkError::UrlTooLong { .. }))
    ));

    let dbg = format!(
        "{:?}",
        InstanceCommand::import_url("https://sub.example.invalid/path?token=supersecretvalue")
            .unwrap()
    );
    assert!(dbg.contains("example.invalid"));
    assert!(
        !dbg.contains("supersecretvalue"),
        "Debug must redact subscription secrets: {dbg}"
    );
}

#[test]
fn pipe_names_sddl_and_remote_paths_are_strictly_validated() {
    let sid = "S-1-5-21-100000-200000-300000-1001";
    assert_eq!(
        pipe_name_for_sid(sid).unwrap(),
        format!(r"\\.\pipe\gpui-proxy-ui-{sid}")
    );
    assert_eq!(
        pipe_security_sddl(sid).unwrap(),
        format!("D:P(A;;GA;;;{sid})")
    );
    for bad_sid in [
        "",
        "S-1-x",
        "S-1-5;drop",
        "S-1-5\\evil",
        "everyone",
        "S-1-5\n",
    ] {
        assert!(
            pipe_name_for_sid(bad_sid).is_err(),
            "accepted bad SID {bad_sid:?}"
        );
        assert!(pipe_security_sddl(bad_sid).is_err());
    }

    assert!(validate_pipe_name(&format!(r"\\.\pipe\gpui-proxy-ui-{sid}")).is_ok());
    assert!(validate_pipe_name(r"\\127.0.0.1\pipe\gpui-proxy-ui-x").is_err());
    assert!(validate_pipe_name(r"\\remotehost\pipe\gpui-proxy-ui-x").is_err());
    assert!(validate_pipe_name(r"\\.\pipe\sub\gpui-proxy-ui-x").is_err());
    assert!(validate_pipe_name(r"\\.\pipe\").is_err());

    let sid_now = crate::current_user_sid().unwrap();
    assert_eq!(
        current_user_pipe_name().unwrap(),
        format!(r"\\.\pipe\gpui-proxy-ui-{sid_now}")
    );
}

#[test]
fn pipe_acl_only_grants_current_user_and_rejects_remote_clients() {
    let name = test_pipe_name("acl");
    let mut server = InstanceServer::bind(ServerOptions::named(&name).unwrap()).unwrap();
    let report = server.check_security().unwrap();
    assert_eq!(report.ace_count, 1);
    assert!(report.only_allows_user);
    assert!(report.rejects_remote_clients);

    let handle = thread::spawn(move || server.accept_command(Duration::from_secs(3)));
    let client_opts = ClientOptions::named(&name).unwrap();
    send_command(&InstanceCommand::ShowWindow, &client_opts).unwrap();
    assert_eq!(handle.join().unwrap().unwrap(), InstanceCommand::ShowWindow);
}

#[test]
fn listener_forwards_commands_and_deep_links_without_side_effects() {
    let name = test_pipe_name("fwd");
    let (tx, rx) = mpsc::sync_channel(16);
    let handle = spawn_command_listener(ServerOptions::named(&name).unwrap(), tx).unwrap();

    let opts = ClientOptions::named(&name).unwrap();
    send_command(&InstanceCommand::ShowWindow, &opts).unwrap();
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(3)).unwrap(),
        InstanceCommand::ShowWindow
    );

    let url = "https://feed.example.invalid/sub?token=only-test";
    forward_deep_link_to_primary(
        "clash://install-config?url=https%3A%2F%2Ffeed.example.invalid%2Fsub%3Ftoken%3Donly-test",
        &opts,
    )
    .unwrap();
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(3)).unwrap(),
        InstanceCommand::ImportUrl {
            url: url.to_string()
        }
    );

    assert_eq!(
        rx.recv_timeout(Duration::from_millis(150)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    handle.stop();
}

#[test]
fn unauthorized_client_sid_is_rejected_before_frame_read() {
    let name = test_pipe_name("deny");
    let verifier = Arc::new(ToggleVerifier {
        allow: AtomicBool::new(false),
    });
    let mut server =
        InstanceServer::bind_with_verifier(ServerOptions::named(&name).unwrap(), verifier.clone())
            .unwrap();

    let worker = thread::spawn(move || {
        let first = server.accept_command(Duration::from_secs(3));
        verifier.allow.store(true, Ordering::SeqCst);
        let second = server.accept_command(Duration::from_secs(3));
        (first, second)
    });

    {
        let raw_client =
            open_client_pipe(&name, GENERIC_WRITE | GENERIC_READ, Duration::from_secs(2)).unwrap();
        let oversized_header = (MAX_FRAME_BYTES + 100) as u32;
        let _ = overlapped_write_all(
            raw_client.as_raw(),
            &oversized_header.to_le_bytes(),
            Duration::from_secs(1),
        );
        let _ = wait_for_pipe_close(raw_client.as_raw(), Duration::from_secs(2));
    }

    let opts = ClientOptions::named(&name)
        .unwrap()
        .with_timeouts(Duration::from_secs(3), Duration::from_secs(3));
    let valid = InstanceCommand::import_url("https://ok.example.invalid/feed").unwrap();
    send_command(&valid, &opts).unwrap();

    let (first, second) = worker.join().unwrap();
    assert_eq!(first, Err(IpcError::AccessDenied));
    assert_eq!(second, Ok(valid));
}

#[test]
fn server_recovers_from_malformed_oversized_closed_and_stalled_clients() {
    let name = test_pipe_name("recover");
    let mut server = InstanceServer::bind(ServerOptions::named(&name).unwrap()).unwrap();

    let bad_json = br#"{"type":"bogus"}"#.to_vec();
    let bad_field = br#"{"type":"import_url","url":"https://example.invalid","x":1}"#.to_vec();
    let bad_scheme = br#"{"type":"import_url","url":"file:///C:/Windows/win.ini"}"#.to_vec();
    let long_url = format!("https://example.invalid/{}", "z".repeat(4200));
    let long_url_json = format!(r#"{{"type":"import_url","url":"{long_url}"}}"#).into_bytes();

    let worker = thread::spawn(move || {
        let mut outcomes = Vec::new();
        for _ in 0..9 {
            outcomes.push(server.accept_command(Duration::from_millis(600)));
        }
        outcomes
    });

    let raw_exchange = |frame: &[u8]| {
        let client =
            open_client_pipe(&name, GENERIC_WRITE | GENERIC_READ, Duration::from_secs(2)).unwrap();
        let _ = overlapped_write_all(client.as_raw(), frame, Duration::from_secs(1));
        let _ = wait_for_pipe_close(client.as_raw(), Duration::from_secs(2));
    };
    let raw_send = |payload: &[u8]| {
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        raw_exchange(&frame);
    };

    raw_send(&bad_json);
    raw_send(&bad_field);
    raw_send(&bad_scheme);
    raw_send(&long_url_json);
    raw_exchange(&((MAX_FRAME_BYTES + 1) as u32).to_le_bytes());
    raw_exchange(&0u32.to_le_bytes());
    {
        let _client =
            open_client_pipe(&name, GENERIC_WRITE | GENERIC_READ, Duration::from_secs(2)).unwrap();
    }
    {
        let client =
            open_client_pipe(&name, GENERIC_WRITE | GENERIC_READ, Duration::from_secs(2)).unwrap();
        let _ = overlapped_write_all(client.as_raw(), &[0x20, 0x00], Duration::from_secs(1));
        let _ = wait_for_pipe_close(client.as_raw(), Duration::from_secs(2));
    }

    let valid_cmd =
        InstanceCommand::import_url("https://after-recovery.example.invalid/sub").unwrap();
    let opts = ClientOptions::named(&name).unwrap();
    send_command(&valid_cmd, &opts).unwrap();

    let outcomes = worker.join().unwrap();
    assert!(matches!(outcomes[0], Err(IpcError::MalformedFrame(_))));
    assert!(matches!(outcomes[1], Err(IpcError::MalformedFrame(_))));
    assert!(matches!(outcomes[2], Err(IpcError::InvalidCommand(_))));
    assert!(matches!(outcomes[3], Err(IpcError::InvalidCommand(_))));
    assert!(matches!(outcomes[4], Err(IpcError::FrameTooLarge { .. })));
    assert!(matches!(outcomes[5], Err(IpcError::FrameEmpty)));
    assert!(outcomes[6].is_err());
    assert!(
        matches!(outcomes[7], Err(IpcError::Timeout(_))),
        "outcomes={outcomes:?}"
    );
    assert_eq!(outcomes[8], Ok(valid_cmd));
}

#[test]
fn client_fails_bounded_when_no_primary_pipe_exists() {
    let name = test_pipe_name("absent");
    let opts = ClientOptions::named(&name)
        .unwrap()
        .with_timeouts(Duration::from_millis(200), Duration::from_millis(200));
    let start = Instant::now();
    assert_eq!(
        send_command(&InstanceCommand::ShowWindow, &opts),
        Err(IpcError::ServerUnavailable)
    );
    assert!(start.elapsed() < Duration::from_secs(2));

    assert_eq!(
        forward_deep_link_to_primary(
            "clash://install-config?url=file%3A%2F%2F%2FC%3A%2Fboot.ini",
            &opts
        ),
        Err(IpcError::InvalidCommand(DeepLinkError::UnsupportedScheme))
    );
}

#[test]
fn instance_namespace_mutex_and_pipe_names_are_isolated_and_validated() {
    let tag = format!("nstest-{}", std::process::id());
    let ns_a = format!("{tag}-a");
    let ns_b = format!("{tag}-b");
    assert!(validate_instance_namespace(&ns_a).is_ok());
    for bad in ["", "-bad", "a/b", r"a\b", "中文", &"a".repeat(33)] {
        assert!(
            validate_instance_namespace(bad).is_err(),
            "accepted {bad:?}"
        );
    }

    let pipe_a = instance_pipe_name_for_namespace(Some(&ns_a)).unwrap();
    assert!(pipe_a.contains(&format!("{ns_a}-")));
    assert!(validate_pipe_name(&pipe_a).is_ok());
    assert_eq!(
        instance_pipe_name_for_namespace(None).unwrap(),
        current_user_pipe_name().unwrap()
    );
    assert_ne!(
        instance_pipe_name_for_namespace(Some(&ns_a)).unwrap(),
        instance_pipe_name_for_namespace(Some(&ns_b)).unwrap()
    );

    let g1 = acquire_single_instance_named(Some(&ns_a)).unwrap();
    assert!(matches!(g1, InstanceStatus::Primary(_)));
    let g2 = acquire_single_instance_named(Some(&ns_b)).unwrap();
    assert!(matches!(g2, InstanceStatus::Primary(_)));
    assert!(matches!(
        acquire_single_instance_named(Some(&ns_a)).unwrap(),
        InstanceStatus::AlreadyRunning
    ));
    assert!(acquire_single_instance_named(Some("bad ns!")).is_err());
}
