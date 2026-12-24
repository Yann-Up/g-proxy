use std::fs;
use std::path::{PathBuf};
use std::sync::Mutex;

use gpui_proxy_platform::privilege::{
    CreateServiceParams, ScmBackend, ServiceConfigInfo, ServicePaths, ServiceState,
    ServiceStatusInfo, sha256_file,
};
use service_host::setup::{
    EXIT_ABORT_BEFORE_COMMIT, EXIT_CORE_STILL_RUNNING, EXIT_FOREIGN_SCM, EXIT_HASH_MISMATCH,
    EXIT_INVALID_ARGS, EXIT_OK, EXIT_ROLLED_BACK, EXIT_SCM_DELETE_FAILED, EXIT_UNINSTALL_STOP_FAILED,
    SetupAction, SetupContext, SetupFaultPoint, SetupOptions, parse_setup_args, run_setup,
};

const TEST_SID: &str = "S-1-5-21-1000-2000-3000-1005";

struct MockState {
    exists: bool,
    binary_path: String,
    service_type: u32,
    start_type: u32,
    state: ServiceState,
    fail_create: bool,
    fail_stop: bool,
    fail_delete: bool,
    delete_pending: bool,
}

struct MockScm {
    inner: Mutex<MockState>,
}

impl MockScm {
    fn new() -> Self {
        Self {
            inner: Mutex::new(MockState {
                exists: false,
                binary_path: String::new(),
                service_type: 16,
                start_type: 2,
                state: ServiceState::Stopped,
                fail_create: false,
                fail_stop: false,
                fail_delete: false,
                delete_pending: false,
            }),
        }
    }
}

impl ScmBackend for MockScm {
    fn create_service(&self, params: &CreateServiceParams) -> Result<(), u32> {
        let mut s = self.inner.lock().unwrap();
        if s.fail_create {
            return Err(5);
        }
        s.exists = true;
        s.binary_path = params.binary_path_quoted.clone();
        s.service_type = 16;
        s.start_type = params.start_type;
        s.state = ServiceState::Stopped;
        Ok(())
    }

    fn query_service_config(&self, _name: &str) -> Result<ServiceConfigInfo, u32> {
        let s = self.inner.lock().unwrap();
        if !s.exists {
            return Err(1060);
        }
        Ok(ServiceConfigInfo {
            binary_path: s.binary_path.clone(),
            service_type: s.service_type,
            start_type: s.start_type,
            display_name: "gpui-proxy TUN Service".to_string(),
        })
    }

    fn start_service(&self, _name: &str) -> Result<(), u32> {
        let mut s = self.inner.lock().unwrap();
        if !s.exists {
            return Err(1060);
        }
        s.state = ServiceState::Running;
        Ok(())
    }

    fn stop_service(&self, _name: &str) -> Result<(), u32> {
        let mut s = self.inner.lock().unwrap();
        if s.fail_stop {
            return Err(5);
        }
        s.state = ServiceState::Stopped;
        Ok(())
    }

    fn query_service_status(&self, _name: &str) -> Result<ServiceStatusInfo, u32> {
        let s = self.inner.lock().unwrap();
        if !s.exists {
            return Err(1060);
        }
        Ok(ServiceStatusInfo {
            state: s.state,
            process_id: if s.state == ServiceState::Running { 4242 } else { 0 },
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            controls_accepted: 1,
        })
    }

    fn delete_service(&self, _name: &str) -> Result<(), u32> {
        let mut s = self.inner.lock().unwrap();
        if !s.exists {
            return Err(1060);
        }
        if s.fail_delete {
            return Err(5);
        }
        if !s.delete_pending {
            s.exists = false;
            s.state = ServiceState::Stopped;
        }
        Ok(())
    }
}

struct Fixture {
    _tmp: tempfile::TempDir,
    paths: ServicePaths,
    payload_dir: PathBuf,
    exe_dir: PathBuf,
    new_svc_bytes: Vec<u8>,
    new_core_bytes: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let pf = root.join("Program Files");
        let pd = root.join("ProgramData");
        fs::create_dir_all(&pf).unwrap();
        fs::create_dir_all(&pd).unwrap();
        let paths = ServicePaths::from_roots(&pf, &pd).unwrap();
        let payload_dir = root.join("payload");
        fs::create_dir_all(&payload_dir).unwrap();
        let exe_dir = root.join("setup-exe-dir");
        fs::create_dir_all(&exe_dir).unwrap();

        let new_svc_bytes = b"gpui-proxy-service-binary-v2".to_vec();
        let new_core_bytes = b"mihomo-pinned-core-binary-v2".to_vec();
        fs::write(payload_dir.join("gpui-proxy-service.exe"), &new_svc_bytes).unwrap();
        fs::write(payload_dir.join("mihomo.exe"), &new_core_bytes).unwrap();

        let svc_sha = sha256_file(&payload_dir.join("gpui-proxy-service.exe")).unwrap();
        let core_sha = sha256_file(&payload_dir.join("mihomo.exe")).unwrap();
        let manifest = serde_json::json!({
            "schemaVersion": 1,
            "serviceVersion": "0.1.0-test",
            "pinnedCoreSha256": core_sha,
            "files": {
                "gpui-proxy-service.exe": { "sha256": svc_sha, "size": new_svc_bytes.len() },
                "mihomo.exe": { "sha256": core_sha, "size": new_core_bytes.len() },
            }
        });
        fs::write(
            payload_dir.join("service-manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        Self {
            _tmp: tmp,
            paths,
            payload_dir,
            exe_dir,
            new_svc_bytes,
            new_core_bytes,
        }
    }

    fn opts(&self, action: SetupAction) -> SetupOptions {
        SetupOptions {
            action,
            payload_dir: Some(self.payload_dir.clone()),
            manifest_path: None,
            core_source_dir: None,
            authorized_user_sid: Some(TEST_SID.to_string()),
            result_path: None,
            remove_service_data: false,
            elevate: false,
            stop_timeout_sec: 5,
            start_timeout_sec: 5,
            delete_timeout_sec: 5,
        }
    }
}

fn seed_old_target_and_scm(fx: &Fixture, scm: &MockScm, running: bool) {
    fs::create_dir_all(&fx.paths.install_dir).unwrap();
    fs::create_dir_all(&fx.paths.data_dir).unwrap();
    fs::write(&fx.paths.service_exe, b"old-service-binary").unwrap();
    fs::write(&fx.paths.core_exe, b"old-core-binary").unwrap();
    fs::create_dir_all(fx.paths.settings_file.parent().unwrap()).unwrap();
    fs::write(
        &fx.paths.settings_file,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "authorized_user_sid": "S-1-5-21-9999-8888-7777-5555",
            "service_version": "0.0.1-old",
            "core_sha256": sha256_file(&fx.paths.core_exe).unwrap(),
        }))
        .unwrap(),
    )
    .unwrap();
    let mut s = scm.inner.lock().unwrap();
    s.exists = true;
    s.binary_path = format!("\"{}\"", fx.paths.service_exe.display());
    s.service_type = 16;
    s.start_type = 2;
    s.state = if running {
        ServiceState::Running
    } else {
        ServiceState::Stopped
    };
}

#[test]
fn cli_parses_verbs_equals_forms_and_rejects_invalid() {
    let args: Vec<String> = [
        "--install-service",
        "--payload-dir=C:\\payload",
        "--stop-timeout-sec",
        "30",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let o = parse_setup_args(&args).unwrap();
    assert_eq!(o.action, SetupAction::Install);
    assert_eq!(o.payload_dir, Some(PathBuf::from("C:\\payload")));
    assert_eq!(o.stop_timeout_sec, 30);

    for (flag, want) in [
        ("--install-service", SetupAction::Install),
        ("--repair-service", SetupAction::Repair),
        ("--upgrade-service", SetupAction::Upgrade),
        ("--uninstall-service", SetupAction::Uninstall),
    ] {
        let a = vec![flag.to_string()];
        assert_eq!(parse_setup_args(&a).unwrap().action, want);
    }

    assert!(parse_setup_args(&[]).is_err());
    assert!(parse_setup_args(&["--install-service".into(), "--uninstall-service".into()]).is_err());
    assert!(parse_setup_args(&["--bogus".into()]).is_err());
    assert!(parse_setup_args(&["--install-service".into(), "--authorized-user-sid".into(), "not-a-sid".into()]).is_err());
    assert!(parse_setup_args(&["--install-service".into(), "--stop-timeout-sec".into(), "9999".into()]).is_err());
}

#[test]
fn install_writes_pinned_hash_settings_and_starts_scm() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    let ctx = SetupContext::for_test(fx.paths.clone(), &scm, fx.exe_dir.clone());
    let rep = run_setup(&fx.opts(SetupAction::Install), &ctx);
    assert_eq!(rep.exit_code, EXIT_OK, "report: {}", rep.json_compact());
    assert_eq!(rep.get_str("status"), Some("succeeded"));
    assert_eq!(fs::read(&fx.paths.service_exe).unwrap(), fx.new_svc_bytes);
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), fx.new_core_bytes);

    let settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&fx.paths.settings_file).unwrap()).unwrap();
    let expected_core_sha = sha256_file(&fx.paths.core_exe).unwrap();
    assert_eq!(
        settings.get("core_sha256").and_then(|v| v.as_str()),
        Some(expected_core_sha.as_str())
    );
    assert_eq!(
        settings.get("authorized_user_sid").and_then(|v| v.as_str()),
        Some(TEST_SID)
    );
    assert_eq!(settings.get("version").and_then(|v| v.as_u64()), Some(1));

    let s = scm.inner.lock().unwrap();
    assert!(s.exists);
    assert_eq!(s.state, ServiceState::Running);
    assert_eq!(s.binary_path, format!("\"{}\"", fx.paths.service_exe.display()));
}

#[test]
fn manifest_hash_mismatch_exits_20_without_touching_target() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, false);
    // Tamper with core payload after manifest generation.
    fs::write(fx.payload_dir.join("mihomo.exe"), b"tampered-core-payload").unwrap();

    let ctx = SetupContext::for_test(fx.paths.clone(), &scm, fx.exe_dir.clone());
    let rep = run_setup(&fx.opts(SetupAction::Upgrade), &ctx);
    assert_eq!(rep.exit_code, EXIT_HASH_MISMATCH, "report: {}", rep.json_compact());
    assert_eq!(fs::read(&fx.paths.service_exe).unwrap(), b"old-service-binary");
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), b"old-core-binary");
}

#[test]
fn foreign_scm_registration_rejected_for_install_and_uninstall() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, true);
    scm.inner.lock().unwrap().binary_path = r#""C:\evil\other.exe""#.to_string();

    let ctx = SetupContext::for_test(fx.paths.clone(), &scm, fx.exe_dir.clone());
    let rep = run_setup(&fx.opts(SetupAction::Install), &ctx);
    assert_eq!(rep.exit_code, EXIT_FOREIGN_SCM);
    assert_eq!(rep.value["refusedForeignRegistration"], serde_json::json!(true));

    let rep_u = run_setup(&fx.opts(SetupAction::Uninstall), &ctx);
    assert_eq!(rep_u.exit_code, EXIT_FOREIGN_SCM);
    let s = scm.inner.lock().unwrap();
    assert!(s.exists, "foreign service must not be deleted");
    assert_eq!(s.state, ServiceState::Running, "foreign service must not be stopped");
    drop(s);
    assert_eq!(fs::read(&fx.paths.service_exe).unwrap(), b"old-service-binary");
}

#[test]
fn pre_commit_fault_keeps_prior_state_and_post_commit_fault_rolls_back_verified() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, true);
    let old_core_hash = sha256_file(&fx.paths.core_exe).unwrap();

    let opts = fx.opts(SetupAction::Upgrade);
    let mut ctx = SetupContext::for_test(fx.paths.clone(), &scm, fx.exe_dir.clone());
    ctx.fault_point = Some(SetupFaultPoint::AfterStaging);
    let rep_pre = run_setup(&opts, &ctx);
    assert_eq!(rep_pre.exit_code, EXIT_ABORT_BEFORE_COMMIT, "{}", rep_pre.json_compact());
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), b"old-core-binary");
    assert_eq!(scm.inner.lock().unwrap().state, ServiceState::Running);

    ctx.fault_point = Some(SetupFaultPoint::AfterBinaryCommit);
    let rep_post = run_setup(&opts, &ctx);
    assert_eq!(rep_post.exit_code, EXIT_ROLLED_BACK, "{}", rep_post.json_compact());
    assert_eq!(rep_post.value["rolledBack"], serde_json::json!(true));
    assert_eq!(fs::read(&fx.paths.service_exe).unwrap(), b"old-service-binary");
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), b"old-core-binary");
    assert_eq!(sha256_file(&fx.paths.core_exe).unwrap(), old_core_hash);
    let restored_settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&fx.paths.settings_file).unwrap()).unwrap();
    assert_eq!(
        restored_settings.get("service_version").and_then(|v| v.as_str()),
        Some("0.0.1-old")
    );
    assert_eq!(scm.inner.lock().unwrap().state, ServiceState::Running);
}

#[test]
fn uninstall_verifies_stop_core_exit_delete_and_preserves_data_by_default() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    let ctx = SetupContext::for_test(fx.paths.clone(), &scm, fx.exe_dir.clone());
    assert_eq!(run_setup(&fx.opts(SetupAction::Install), &ctx).exit_code, EXIT_OK);

    // 1. Core process still running blocks uninstall with exit 50.
    let mut busy_ctx = SetupContext::for_test(fx.paths.clone(), &scm, fx.exe_dir.clone());
    busy_ctx.core_process_running = Some(std::sync::Arc::new(|_| true));
    let rep_busy = run_setup(&fx.opts(SetupAction::Uninstall), &busy_ctx);
    assert_eq!(rep_busy.exit_code, EXIT_UNINSTALL_STOP_FAILED);
    assert!(scm.inner.lock().unwrap().exists);
    assert!(fx.paths.service_exe.exists());

    // 2. DeleteService failure exits 53 and keeps binaries.
    let fail_del_ctx = SetupContext::for_test(fx.paths.clone(), &scm, fx.exe_dir.clone());
    scm.inner.lock().unwrap().fail_delete = true;
    let rep_del = run_setup(&fx.opts(SetupAction::Uninstall), &fail_del_ctx);
    assert_eq!(rep_del.exit_code, EXIT_SCM_DELETE_FAILED);
    assert!(fx.paths.service_exe.exists());
    scm.inner.lock().unwrap().fail_delete = false;

    // 3. Normal uninstall removes SCM and binaries, preserves settings by default.
    let rep_ok = run_setup(&fx.opts(SetupAction::Uninstall), &ctx);
    assert_eq!(rep_ok.exit_code, EXIT_OK, "{}", rep_ok.json_compact());
    assert_eq!(rep_ok.get_str("status"), Some("uninstalled"));
    assert!(!scm.inner.lock().unwrap().exists);
    assert!(!fx.paths.service_exe.exists());
    assert!(!fx.paths.core_exe.exists());
    assert!(fx.paths.settings_file.exists(), "settings preserved by default");

    // 4. Uninstall when already absent is idempotent success.
    let rep_absent = run_setup(&fx.opts(SetupAction::Uninstall), &ctx);
    assert_eq!(rep_absent.exit_code, EXIT_OK);
}

#[test]
fn payload_without_manifest_uses_resources_core_and_computes_core_pin() {
    let fx = Fixture::new();
    fs::remove_file(fx.payload_dir.join("service-manifest.json")).unwrap();
    fs::remove_file(fx.payload_dir.join("mihomo.exe")).unwrap();
    let res_core_dir = fx.payload_dir.join("resources").join("core");
    fs::create_dir_all(&res_core_dir).unwrap();
    fs::write(res_core_dir.join("mihomo.exe"), &fx.new_core_bytes).unwrap();
    let core_sha = sha256_file(&res_core_dir.join("mihomo.exe")).unwrap();

    let scm = MockScm::new();
    let ctx = SetupContext::for_test(fx.paths.clone(), &scm, fx.exe_dir.clone());
    let rep = run_setup(&fx.opts(SetupAction::Install), &ctx);
    assert_eq!(rep.exit_code, EXIT_OK, "{}", rep.json_compact());
    let settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&fx.paths.settings_file).unwrap()).unwrap();
    assert_eq!(
        settings.get("core_sha256").and_then(|v| v.as_str()),
        Some(core_sha.as_str())
    );
}

#[test]
fn real_setup_binary_rejects_invalid_cli_with_exit_64_without_elevation() {
    let bin = env!("CARGO_BIN_EXE_gpui-proxy-service-setup");
    let out = std::process::Command::new(bin)
        .arg("--bogus-flag")
        .output()
        .expect("run setup binary");
    assert_eq!(out.status.code(), Some(EXIT_INVALID_ARGS as i32));

    let out2 = std::process::Command::new(bin)
        .output()
        .expect("run setup binary no args");
    assert_eq!(out2.status.code(), Some(EXIT_INVALID_ARGS as i32));

    let out3 = std::process::Command::new(bin)
        .arg("--help")
        .output()
        .expect("run setup binary help");
    assert_eq!(out3.status.code(), Some(EXIT_INVALID_ARGS as i32));

    // Non-elevated direct invocation without --elevate must refuse with exit 70 and emit JSON.
    if !service_host::setup::is_process_elevated() {
        let tmp = tempfile::tempdir().unwrap();
        let result_path = tmp.path().join("result.json");
        let out4 = std::process::Command::new(bin)
            .args(["--install-service", "--result-path"])
            .arg(&result_path)
            .output()
            .expect("run setup binary non-elevated");
        assert_eq!(out4.status.code(), Some(70));
        let stdout = String::from_utf8_lossy(&out4.stdout);
        assert!(stdout.contains("SERVICE_SETUP_RESULT "), "stdout: {stdout}");
        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&result_path).unwrap()).unwrap();
        assert_eq!(saved["exitCode"], serde_json::json!(70));
    }
}

#[test]
fn core_still_running_blocks_replacing_binaries() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, true);
    let mut ctx = SetupContext::for_test(fx.paths.clone(), &scm, fx.exe_dir.clone());
    ctx.core_process_running = Some(std::sync::Arc::new(|_| true));
    let mut opts = fx.opts(SetupAction::Upgrade);
    opts.stop_timeout_sec = 1;
    let rep = run_setup(&opts, &ctx);
    assert_eq!(rep.exit_code, EXIT_CORE_STILL_RUNNING, "{}", rep.json_compact());
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), b"old-core-binary");
}
