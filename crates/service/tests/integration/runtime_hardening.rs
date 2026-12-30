use std::path::{Path, PathBuf};
use std::time::Duration;

use gpui_proxy_platform::privilege::sha256_file;
use service_host::{HostOptions, ServiceHost};
use service_ipc::{ServiceCommand, ServiceCoreState, ServiceRequest, ServiceResult};
use uuid::Uuid;

use crate::common;
use common::{
    apply_cmd, basic_semantic_yaml, core_snapshot, free_ports, start_cmd, test_sid,
    unique_pipe_name,
};

fn real_opts(dir: &Path, pipe: &str) -> HostOptions {
    let core = common::workspace_core_path().expect("mihomo.exe available for service tests");
    let mut o = HostOptions::for_testing(dir, core, pipe, test_sid()).with_force_tun(false);
    o.startup_timeout = Duration::from_secs(15);
    o.verify_timeout = Duration::from_secs(6);
    o
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_config_swaps_protected_generation_set_and_stop_releases_it() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = real_opts(tmp.path(), &unique_pipe_name("prot-gen"));
    let host = ServiceHost::open(opts).await.unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);

    let started = host
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "prot",
            "r1",
            1,
            snap.clone(),
        )))
        .await
        .into_result()
        .expect("initial start_core");
    let (core_gen, cfg_gen_1) = match started {
        ServiceResult::StartCore(r) => (r.core_generation, r.config_generation),
        _ => panic!("expected StartCore result"),
    };
    let g1_str = cfg_gen_1.to_string();
    assert_eq!(host.protected_config_generations(), vec![g1_str.clone()]);

    // First hot apply: new generation protected, previous generation unprotected.
    let yaml2 = format!("{}\n# hot-apply-generation-2\n", basic_semantic_yaml());
    let applied = host
        .handle_request(ServiceRequest::new(apply_cmd(
            Uuid::new_v4(),
            2,
            core_gen,
            &yaml2,
            "prot",
            "r2",
            2,
            snap.clone(),
        )))
        .await
        .into_result()
        .expect("first apply_config");
    let cfg_gen_2 = match applied {
        ServiceResult::ApplyConfig(r) => r.config_generation,
        _ => panic!("expected ApplyConfig result"),
    };
    let g2_str = cfg_gen_2.to_string();
    assert_ne!(g2_str, g1_str);
    assert_eq!(
        host.protected_config_generations(),
        vec![g2_str.clone()],
        "protected set must hold only current generation after hot apply"
    );

    // Second hot apply must not leak an accumulating set of protected generations either.
    let yaml3 = format!("{}\n# hot-apply-generation-3\n", basic_semantic_yaml());
    let applied2 = host
        .handle_request(ServiceRequest::new(apply_cmd(
            Uuid::new_v4(),
            3,
            core_gen,
            &yaml3,
            "prot",
            "r3",
            3,
            snap,
        )))
        .await
        .into_result()
        .expect("second apply_config");
    let cfg_gen_3 = match applied2 {
        ServiceResult::ApplyConfig(r) => r.config_generation,
        _ => unreachable!(),
    };
    assert_eq!(
        host.protected_config_generations(),
        vec![cfg_gen_3.to_string()]
    );

    let stopped = host
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: Uuid::new_v4(),
            op_seq: 4,
        }))
        .await;
    assert!(stopped.error.is_none(), "stop failed: {:?}", stopped.error);
    assert!(
        host.protected_config_generations().is_empty(),
        "protected set released on core stop"
    );
    host.shutdown_for_service_stop().await.unwrap();
}

#[test]
fn protected_mode_missing_or_tampered_core_hash_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let core_copy = tmp.path().join("core-bin");
    // Place under non-user-writable style path: only test boundary helper directly so ACL is bypassed.
    let core_src = common::workspace_core_path().unwrap();
    std::fs::copy(&core_src, &core_copy).unwrap();
    let real_sha = sha256_file(&core_src).unwrap();

    let base = HostOptions::for_testing(
        tmp.path().join("data"),
        &core_copy,
        unique_pipe_name("hash-boundary"),
        test_sid(),
    )
    .with_expected_core_sha256(Some(real_sha.clone()));
    assert!(base.verify_runtime_core_boundary().is_ok());

    let wrong_hash = "a".repeat(64);
    let pinned_bad = base.clone().with_expected_core_sha256(Some(wrong_hash));
    assert!(pinned_bad.verify_runtime_core_boundary().is_err());

    // Production (enforce_protected_acl=true) refuses missing core_sha256 fail-closed before ACL/path skips.
    let prod_missing_pin = base
        .clone()
        .with_enforce_binary_boundary(true)
        .with_enforce_acl(true)
        .with_expected_core_sha256(None);
    let err = prod_missing_pin
        .verify_runtime_core_boundary()
        .unwrap_err()
        .to_string();
    assert!(err.contains("core_sha256 is not configured"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_file_tampered_after_stop_fails_boundary_check_before_next_spawn() {
    let core_src = common::workspace_core_path().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    // Put copy under non-Temp path? for_testing without enforce_binary_boundary skips user-writable check.
    let core_copy: PathBuf = tmp.path().join("mihomo.exe");
    std::fs::copy(&core_src, &core_copy).unwrap();
    let real_sha = sha256_file(&core_src).unwrap();

    let mut opts = real_opts(tmp.path(), &unique_pipe_name("tamper-respawn"));
    opts.core_exe = core_copy.clone();
    opts.expected_core_sha256 = Some(real_sha);
    let host = ServiceHost::open(opts).await.unwrap();
    let ports = free_ports(2);

    let started = host
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "tamper",
            "r1",
            1,
            core_snapshot(ports[0], ports[1]),
        )))
        .await
        .into_result()
        .expect("start with matching hash");
    assert!(matches!(started, ServiceResult::StartCore(_)));

    // Stop core so its exe file is unlocked, then replace binary with tampered content.
    let stop = host
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: Uuid::new_v4(),
            op_seq: 2,
        }))
        .await;
    assert!(stop.error.is_none());
    assert_eq!(host.status().state, ServiceCoreState::Stopped);
    assert!(host.status().pid.is_none(), "core pid cleared after stop");

    // DiagTrack/telemetry on Windows can briefly hold a non-write-shared handle and an image
    // mapping after process exit: truncating in place then fails with 1224 even after 32 clears.
    // Unlink the stopped image first, then write fresh bytes; retry only Win32 32 within a deadline.
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const REPLACE_DEADLINE: Duration = Duration::from_secs(5);
    let replace_start = std::time::Instant::now();
    loop {
        match std::fs::remove_file(&core_copy) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e)
                if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
                    && replace_start.elapsed() < REPLACE_DEADLINE =>
            {
                assert_eq!(host.status().state, ServiceCoreState::Stopped);
                assert!(host.status().pid.is_none());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => panic!("failed to unlink stopped core binary: {e}"),
        }
    }
    loop {
        match std::fs::write(&core_copy, b"tampered-not-a-valid-mihomo-binary") {
            Ok(()) => break,
            Err(e)
                if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
                    && replace_start.elapsed() < REPLACE_DEADLINE =>
            {
                assert_eq!(host.status().state, ServiceCoreState::Stopped);
                assert!(host.status().pid.is_none());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => panic!("failed to write tampered core binary: {e}"),
        }
    }
    assert_eq!(
        std::fs::read(&core_copy).unwrap(),
        b"tampered-not-a-valid-mihomo-binary",
        "core binary must be replaced with tampered content"
    );

    let start_again = host
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            3,
            &basic_semantic_yaml(),
            "tamper",
            "r2",
            2,
            core_snapshot(ports[0], ports[1]),
        )))
        .await;
    let start_err = start_again.error.expect("tampered core binary must fail");
    assert!(
        start_err
            .message
            .contains("boundary verification before spawn failed")
            && start_err.message.contains("core SHA-256 mismatch"),
        "expected pre-spawn hash boundary rejection, got: {}",
        start_err.message
    );
    assert_ne!(host.status().state, ServiceCoreState::Running);
    assert!(host.status().pid.is_none(), "no tampered process spawned");

    host.shutdown_for_service_stop().await.unwrap();
}

#[test]
fn scm_error_log_helper_writes_append_lines_and_unstarted_scm_reports_win32_code() {
    let tmp = tempfile::tempdir().unwrap();
    let log_path = tmp.path().join("nested").join("scm-error.log");
    assert!(service_host::scm::append_scm_error_line(
        &log_path,
        "epoch=1 context=test detail=first\n"
    ));
    assert!(service_host::scm::append_scm_error_line(
        &log_path,
        "epoch=2 context=test detail=second\n"
    ));
    let content = std::fs::read_to_string(&log_path).unwrap();
    assert!(content.contains("detail=first") && content.contains("detail=second"));

    // Running service binary with no args outside SCM must fail non-zero with recorded Win32 code.
    let bin = env!("CARGO_BIN_EXE_gpui-proxy-service");
    let log_dir = tmp.path().join("child-logs");
    let out = std::process::Command::new(bin)
        .env("GPUI_PROXY_SCM_ERROR_LOG_DIR", &log_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("spawn service binary without SCM");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("StartServiceCtrlDispatcherW failed with Win32 error"),
        "expected recorded SCM Win32 error in stderr, got: {stderr}"
    );
    let child_log = std::fs::read_to_string(log_dir.join("scm-error.log")).unwrap();
    assert!(
        child_log.contains("StartServiceCtrlDispatcherW") && child_log.contains("Win32 error"),
        "SCM error persisted to log file: {child_log}"
    );
}

#[test]
fn console_cli_refuses_unguarded_or_production_arguments() {
    let bin = env!("CARGO_BIN_EXE_gpui-proxy-service");
    let core = common::workspace_core_path().unwrap();
    let tmp = tempfile::tempdir().unwrap();

    let cases: Vec<Vec<String>> = vec![
        // Missing explicit pipe name -> unguarded default pipe refused.
        vec![
            "--console".into(),
            "--data-dir".into(),
            tmp.path().to_string_lossy().to_string(),
            "--core-exe".into(),
            core.to_string_lossy().to_string(),
        ],
        // Production pipe name refused.
        vec![
            "--console".into(),
            "--data-dir".into(),
            tmp.path().to_string_lossy().to_string(),
            "--core-exe".into(),
            core.to_string_lossy().to_string(),
            "--pipe-name".into(),
            r"\\.\pipe\gpui-proxy-service".into(),
        ],
        // Unknown flags refused.
        vec![
            "--console".into(),
            "--data-dir".into(),
            tmp.path().to_string_lossy().to_string(),
            "--core-exe".into(),
            core.to_string_lossy().to_string(),
            "--pipe-name".into(),
            unique_pipe_name("unguarded"),
            "--unknown".into(),
        ],
    ];
    for args in cases {
        let out = std::process::Command::new(bin)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .expect("run service binary with console args");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected CLI rejection (exit 2), stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn control_dir_secret_migration_and_corrupt_runtime_state_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = service_host::HostPaths::from_data_dir(tmp.path());
    paths.prepare(false).unwrap();

    let legacy_hex = "0123456789abcdef".repeat(4);
    std::fs::write(&paths.legacy_secret_file, legacy_hex.as_bytes()).unwrap();
    assert_eq!(paths.legacy_secret_file, paths.runtime_dir.join("secret"));

    let opts = HostOptions::for_testing(
        tmp.path(),
        tmp.path().join("absent-core.exe"),
        unique_pipe_name("ctrl-migrate"),
        test_sid(),
    );
    let host = ServiceHost::open(opts).await.unwrap();
    assert_eq!(host.secret_file_path(), paths.control_dir.join("secret"));
    assert_eq!(
        std::fs::read_to_string(&paths.secret_file).unwrap(),
        legacy_hex,
        "migration must preserve existing secret value in control/secret"
    );
    assert!(
        !paths.legacy_secret_file.exists(),
        "legacy runtime/secret removed after verified migration so mihomo cannot read it"
    );
    assert!(paths.service_state_file.exists());
    assert_eq!(
        paths.service_state_file,
        paths.control_dir.join("service-state.json")
    );
    assert!(
        !paths.legacy_service_state_file.exists(),
        "legacy runtime/service-state.json must not be created"
    );
    assert!(!paths.runtime_dir.join("service-state.json.bak").exists());
    host.shutdown_for_service_stop().await.unwrap();

    // Fresh directory with corrupt runtime/state.json and corrupt .bak must fail closed at open.
    let tmp2 = tempfile::tempdir().unwrap();
    let paths2 = service_host::HostPaths::from_data_dir(tmp2.path());
    paths2.prepare(false).unwrap();
    std::fs::write(
        tmp2.path().join("runtime").join("state.json"),
        b"{corrupt-json",
    )
    .unwrap();
    std::fs::write(
        tmp2.path().join("runtime").join("state.json.bak"),
        b"{also-corrupt",
    )
    .unwrap();
    let opts2 = HostOptions::for_testing(
        tmp2.path(),
        tmp2.path().join("absent-core.exe"),
        unique_pipe_name("corrupt-rt"),
        test_sid(),
    );
    let err = match ServiceHost::open(opts2).await {
        Ok(_) => panic!("corrupt runtime/state.json must fail closed at ServiceHost::open"),
        Err(e) => e,
    };
    assert!(
        matches!(
            err,
            service_host::HostError::State(_) | service_host::HostError::Core(_)
        ),
        "corrupt runtime/state.json must fail closed, got {err}"
    );
}

#[test]
fn one_mib_stored_results_and_large_core_responses_fit_response_frames() {
    use service_ipc::{
        AdmissionDecision, CoreResponseResult, MAX_NORMAL_FRAME_BYTES, MAX_RESPONSE_FRAME_BYTES,
        MAX_STORED_RESULT_BYTES, OperationJournal, OperationState, ResponseEnvelope, ServiceResult,
        decode_response_frame, encode_response_frame,
    };

    // 1 MiB stored result replay envelope fits comfortably inside 8 MiB response frame limit.
    let big_body = serde_json::json!({ "payload": "x".repeat(MAX_STORED_RESULT_BYTES - 1024) });
    let result = ServiceResult::CoreRequest(CoreResponseResult {
        status: 200,
        body: Some(big_body.clone()),
    });
    let env = ResponseEnvelope::ok(
        Some(Uuid::new_v4()),
        Some(Uuid::new_v4()),
        Some(1),
        result.clone(),
    );
    let frame = encode_response_frame(&env).expect("~1 MiB response frame must encode");
    assert!(frame.len() > MAX_NORMAL_FRAME_BYTES && frame.len() < MAX_RESPONSE_FRAME_BYTES);
    let decoded = decode_response_frame(&frame).expect("response frame decode roundtrip");
    assert_eq!(decoded, env);

    // OperationJournal stores up to 1 MiB and replay produces a frame well below 8 MiB limit.
    let op_id = Uuid::new_v4();
    let mut journal = OperationJournal::new();
    journal.admit(op_id, 1, "hash-big-core").unwrap();
    let stored_val = serde_json::to_value(&result).unwrap();
    journal
        .finish(op_id, OperationState::Completed, Some(stored_val), None)
        .unwrap();
    let decision = journal.admit(op_id, 1, "hash-big-core").unwrap();
    let AdmissionDecision::Replay(rec) = decision else {
        panic!("expected replay for completed operation");
    };
    assert_eq!(rec.state, OperationState::Completed);
    let replay_env = ResponseEnvelope::ok(
        Some(Uuid::new_v4()),
        Some(op_id),
        Some(1),
        serde_json::from_value::<ServiceResult>(rec.result.unwrap()).unwrap(),
    );
    let replay_frame = encode_response_frame(&replay_env).unwrap();
    assert!(replay_frame.len() > MAX_NORMAL_FRAME_BYTES);
    assert!(replay_frame.len() < MAX_RESPONSE_FRAME_BYTES);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_boundary_rejects_junction_and_symlink_dir_before_prepare() {
    async fn assert_reparse_rejected_before_prepare(
        opts: HostOptions,
        data_dir: &Path,
        canonical_core: &Path,
        label: &str,
    ) {
        assert!(
            !gpui_proxy_platform::privilege::is_user_writable_location(&opts.core_exe),
            "{label}: core path must not be under user-writable env roots: {}",
            opts.core_exe.display()
        );
        assert!(
            !gpui_proxy_platform::privilege::is_user_writable_location(canonical_core),
            "{label}: canonical target must also avoid user-writable env roots: {}",
            canonical_core.display()
        );
        let err = match ServiceHost::open(opts).await {
            Ok(_) => panic!(
                "{label}: ServiceHost::open silently followed reparse link and opened core through junction/symlink"
            ),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            matches!(err, service_host::HostError::CoreBoundary(_))
                && msg.contains("core reparse check")
                && msg.contains("reparse point is not allowed"),
            "{label}: expected specific core reparse boundary rejection, got: {msg}"
        );
        assert!(
            !data_dir.exists(),
            "{label}: boundary rejection must happen before paths.prepare creates data dir"
        );
    }

    // Fixture lives directly under a drive root, outside APPDATA/LOCALAPPDATA/USERPROFILE/TEMP/TMP,
    // so HostOptions::validate() passes and ServiceHost::open itself reaches boundary verification.
    let tmp = tempfile::Builder::new()
        .prefix("gpui-m45-boundary-")
        .tempdir_in(r"C:\")
        .or_else(|_| {
            tempfile::Builder::new()
                .prefix("gpui-m45-boundary-")
                .tempdir_in(r"D:\")
        })
        .expect("create drive-root fixture outside user-writable env roots");
    let real_dir = tmp.path().join("real-core-dir");
    std::fs::create_dir_all(&real_dir).unwrap();
    let real_core = real_dir.join("mihomo.exe");
    std::fs::copy(common::workspace_core_path().unwrap(), &real_core).unwrap();

    let junction = tmp.path().join("junction-core-dir");
    let out = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&junction)
        .arg(&real_dir)
        .output()
        .expect("run mklink /J");
    assert!(
        out.status.success(),
        "NTFS junction creation failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let data_junction = tmp.path().join("data-junction");
    let junction_opts = HostOptions::for_testing(
        &data_junction,
        junction.join("mihomo.exe"),
        unique_pipe_name("core-junction"),
        test_sid(),
    )
    .with_enforce_binary_boundary(true);
    assert_reparse_rejected_before_prepare(junction_opts, &data_junction, &real_core, "junction")
        .await;
    std::fs::remove_dir(&junction).unwrap();

    let symlink_dir = tmp.path().join("symlink-core-dir");
    match std::os::windows::fs::symlink_dir(&real_dir, &symlink_dir) {
        Ok(()) => {
            let data_symlink = tmp.path().join("data-symlink");
            let opts = HostOptions::for_testing(
                &data_symlink,
                symlink_dir.join("mihomo.exe"),
                unique_pipe_name("core-symlink"),
                test_sid(),
            )
            .with_enforce_binary_boundary(true);
            assert_reparse_rejected_before_prepare(opts, &data_symlink, &real_core, "symlink")
                .await;
            std::fs::remove_dir(&symlink_dir).unwrap();
        }
        Err(e) if e.raw_os_error() == Some(1314) => {
            eprintln!(
                "skipping symlink-dir arm: SeCreateSymbolicLinkPrivilege not held (Win32 1314)"
            );
        }
        Err(e) => panic!("symlink_dir creation failed unexpectedly: {e}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_state_one_time_migration_and_no_subsequent_runtime_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = service_host::HostPaths::from_data_dir(tmp.path());
    paths.prepare(false).unwrap();

    let mut legacy = service_host::PersistedServiceState {
        desired_running: false,
        last_exit_clean: true,
        ..Default::default()
    };
    legacy.journal.highest_received_op_seq = 7;
    legacy.journal.last_completed_op_seq = 7;
    std::fs::write(
        &paths.legacy_service_state_file,
        serde_json::to_vec_pretty(&legacy).unwrap(),
    )
    .unwrap();
    let legacy_bak = paths.runtime_dir.join("service-state.json.bak");
    std::fs::write(&legacy_bak, b"stale-corrupt-backup").unwrap();

    let opts = HostOptions::for_testing(
        tmp.path(),
        tmp.path().join("absent-core.exe"),
        unique_pipe_name("state-migrate"),
        test_sid(),
    );
    let host = ServiceHost::open(opts).await.unwrap();
    assert!(paths.service_state_file.exists());
    assert!(!paths.legacy_service_state_file.exists());
    assert!(!legacy_bak.exists());
    assert_eq!(host.status().highest_received_op_seq, 7);

    // Subsequent journal/persist writes must touch control/service-state.json(.bak) only.
    let stop = host
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: Uuid::new_v4(),
            op_seq: 8,
        }))
        .await;
    assert!(stop.error.is_none(), "stop failed: {:?}", stop.error);
    assert!(host.status().highest_received_op_seq >= 8);
    assert!(!paths.legacy_service_state_file.exists());
    assert!(!legacy_bak.exists());
    assert!(!paths.runtime_dir.join("service-state.json.bak").exists());
    assert!(paths.service_state_file.exists());
    host.shutdown_for_service_stop().await.unwrap();
    assert!(!paths.legacy_service_state_file.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn valid_control_state_wins_over_newer_legacy_and_cleans_residual_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = service_host::HostPaths::from_data_dir(tmp.path());
    paths.prepare(false).unwrap();

    let control_secret =
        service_host::ServiceSecret::load_or_create(&paths.secret_file, false).unwrap();
    std::fs::write(&paths.legacy_secret_file, "f".repeat(64)).unwrap();
    assert_ne!(
        control_secret.as_str(),
        std::fs::read_to_string(&paths.legacy_secret_file).unwrap()
    );

    let mut control = service_host::PersistedServiceState {
        desired_running: false,
        last_exit_clean: true,
        ..Default::default()
    };
    control.journal.highest_received_op_seq = 42;
    std::fs::write(
        &paths.service_state_file,
        serde_json::to_vec_pretty(&control).unwrap(),
    )
    .unwrap();

    let mut stale_legacy = control.clone();
    stale_legacy.desired_running = true;
    stale_legacy.journal.highest_received_op_seq = 999;
    std::fs::write(
        &paths.legacy_service_state_file,
        serde_json::to_vec_pretty(&stale_legacy).unwrap(),
    )
    .unwrap();
    std::fs::write(
        paths.runtime_dir.join("service-state.json.bak"),
        serde_json::to_vec_pretty(&stale_legacy).unwrap(),
    )
    .unwrap();
    let future = std::time::SystemTime::now() + Duration::from_secs(3600);
    for p in [
        paths.legacy_service_state_file.clone(),
        paths.runtime_dir.join("service-state.json.bak"),
    ] {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(future)
            .unwrap();
    }

    let opts = HostOptions::for_testing(
        tmp.path(),
        tmp.path().join("absent-core.exe"),
        unique_pipe_name("ctrl-wins"),
        test_sid(),
    );
    let host = ServiceHost::open(opts).await.unwrap();
    assert_eq!(host.status().highest_received_op_seq, 42);
    assert!(!host.desired_running());
    assert!(!paths.legacy_service_state_file.exists());
    assert!(!paths.runtime_dir.join("service-state.json.bak").exists());
    assert!(!paths.legacy_secret_file.exists());
    assert_eq!(
        std::fs::read_to_string(&paths.secret_file).unwrap(),
        control_secret.as_str()
    );
    host.shutdown_for_service_stop().await.unwrap();
}

#[test]
fn strict_owner_policy_rejects_user_owned_objects_and_core() {
    use gpui_proxy_platform::privilege::{
        ADMINISTRATORS_SID, AceEntry, AclSnapshot, AclTarget, AclViolation, SYSTEM_SID,
        evaluate_protected_acl, read_path_acl,
    };
    use service_host::service_runtime_acl_policy;

    let policy = service_runtime_acl_policy();
    assert!(policy.require_admin_owner);
    assert!(policy.require_protected_dacl);

    let user_sid = "S-1-5-21-1000-2000-3000-1005";
    let mut snap = AclSnapshot {
        owner_sid: Some(user_sid.to_string()),
        dacl_present: true,
        dacl_protected: true,
        dacl_defaulted: false,
        entries: vec![
            AceEntry::allowed(SYSTEM_SID, 0x001F_FFFF),
            AceEntry::allowed(ADMINISTRATORS_SID, 0x001F_FFFF),
        ],
    };
    for target in [AclTarget::Directory, AclTarget::File] {
        assert!(matches!(
            evaluate_protected_acl(&snap, policy, target),
            Err(AclViolation::UntrustedOwner { .. })
        ));
    }

    let tmp = tempfile::tempdir().unwrap();
    let real_snap = read_path_acl(tmp.path()).unwrap();
    if let Some(owner) = real_snap.owner_sid.as_deref()
        && !owner.eq_ignore_ascii_case(ADMINISTRATORS_SID)
        && !owner.eq_ignore_ascii_case(SYSTEM_SID)
    {
        assert!(matches!(
            evaluate_protected_acl(&real_snap, policy, AclTarget::Directory),
            Err(AclViolation::UntrustedOwner { .. })
        ));
        let core_copy = tmp.path().join("mihomo.exe");
        std::fs::copy(common::workspace_core_path().unwrap(), &core_copy).unwrap();
        let opts =
            HostOptions::for_testing(tmp.path(), &core_copy, unique_pipe_name("own"), test_sid())
                .with_enforce_binary_boundary(true)
                .with_enforce_acl(true);
        assert!(opts.verify_runtime_core_boundary().is_err());
    }

    snap.owner_sid = Some(SYSTEM_SID.to_string());
    assert!(evaluate_protected_acl(&snap, policy, AclTarget::Directory).is_ok());
    snap.entries.push(AceEntry::allowed(user_sid, 0x0000_0002));
    assert!(evaluate_protected_acl(&snap, policy, AclTarget::Directory).is_err());
}
