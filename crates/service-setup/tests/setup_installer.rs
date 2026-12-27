// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::time::Duration;

use gpui_proxy_platform::privilege::{
    CreateServiceParams, ScmBackend, ServiceConfigInfo, ServicePaths, ServiceState,
    ServiceStatusInfo, sha256_file,
};
use service_setup::{
    EXIT_ABORT_BEFORE_COMMIT, EXIT_CORE_STILL_RUNNING, EXIT_FOREIGN_SCM, EXIT_HASH_MISMATCH,
    EXIT_INVALID_ARGS, EXIT_LOCK_TIMEOUT, EXIT_OK, EXIT_ROLLED_BACK, EXIT_SCM_DELETE_FAILED,
    EXIT_UNINSTALL_FILES_FAILED, EXIT_UNINSTALL_STOP_FAILED, SetupAction, SetupContext,
    SetupFaultPoint, SetupOptions, parse_setup_args, run_setup,
};

const NONEXISTENT_DOMAIN_SID: &str = "S-1-5-21-1000-2000-3000-1005";

fn test_sid() -> String {
    gpui_proxy_platform::current_user_sid().expect("resolve real current user SID for tests")
}

struct MockState {
    exists: bool,
    binary_path: String,
    service_type: u32,
    start_type: u32,
    state: ServiceState,
    fail_create: bool,
    fail_stop: bool,
    fail_delete: bool,
    fail_change_start_type: bool,
    delete_pending: bool,
}

struct MockScm {
    inner: Arc<Mutex<MockState>>,
    start_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    stop_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl MockScm {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockState {
                exists: false,
                binary_path: String::new(),
                service_type: 16,
                start_type: 2,
                state: ServiceState::Stopped,
                fail_create: false,
                fail_stop: false,
                fail_delete: false,
                fail_change_start_type: false,
                delete_pending: false,
            })),
            start_hook: None,
            stop_hook: None,
        }
    }
}

fn make_ctx<'a>(paths: ServicePaths, scm: &'a MockScm, exe_dir: PathBuf) -> SetupContext<'a> {
    let shared = scm.inner.clone();
    let shared_bp = scm.inner.clone();
    let restore_bp = scm.inner.clone();
    SetupContext {
        update_start_type: Some(Arc::new(move |st| {
            let mut s = shared.lock().unwrap();
            if s.fail_change_start_type {
                return Err(5);
            }
            s.start_type = st;
            Ok(())
        })),
        update_binary_path: Some(Arc::new(move |bp: &str| {
            // Simulate production ChangeServiceConfigW quote guard for NEW binary path updates.
            if !bp.starts_with('"') || !bp.ends_with('"') {
                return Err(87);
            }
            let mut s = shared_bp.lock().unwrap();
            s.binary_path = bp.to_string();
            Ok(())
        })),
        restore_binary_path: Some(Arc::new(move |bp: &str| {
            // Raw prior-value restore path (no surrounding-quote requirement).
            let mut s = restore_bp.lock().unwrap();
            s.binary_path = bp.to_string();
            Ok(())
        })),
        ..SetupContext::for_test(paths, scm, exe_dir)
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
        if let Some(hook) = &self.start_hook {
            hook();
        }
        let mut s = self.inner.lock().unwrap();
        if !s.exists {
            return Err(1060);
        }
        if s.start_type == 4 {
            return Err(1058);
        }
        s.state = ServiceState::Running;
        Ok(())
    }

    fn stop_service(&self, _name: &str) -> Result<(), u32> {
        {
            let s = self.inner.lock().unwrap();
            if s.fail_stop {
                return Err(5);
            }
        }
        if let Some(hook) = &self.stop_hook {
            hook();
        }
        let mut s = self.inner.lock().unwrap();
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
            process_id: if s.state == ServiceState::Running {
                4242
            } else {
                0
            },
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
            authorized_user_sid: Some(test_sid()),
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
            "authorized_user_sid": test_sid(),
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
    assert!(
        parse_setup_args(&[
            "--install-service".into(),
            "--authorized-user-sid".into(),
            "not-a-sid".into()
        ])
        .is_err()
    );
    assert!(
        parse_setup_args(&[
            "--install-service".into(),
            "--stop-timeout-sec".into(),
            "9999".into()
        ])
        .is_err()
    );
}

#[test]
fn install_writes_pinned_hash_settings_and_starts_scm() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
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
        Some(test_sid().as_str())
    );
    assert_eq!(settings.get("version").and_then(|v| v.as_u64()), Some(1));

    let s = scm.inner.lock().unwrap();
    assert!(s.exists);
    assert_eq!(s.state, ServiceState::Running);
    assert_eq!(
        s.binary_path,
        format!("\"{}\"", fx.paths.service_exe.display())
    );
}

#[test]
fn manifest_hash_mismatch_exits_20_without_touching_target() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, false);
    // Tamper with core payload after manifest generation.
    fs::write(fx.payload_dir.join("mihomo.exe"), b"tampered-core-payload").unwrap();

    let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    let rep = run_setup(&fx.opts(SetupAction::Upgrade), &ctx);
    assert_eq!(
        rep.exit_code,
        EXIT_HASH_MISMATCH,
        "report: {}",
        rep.json_compact()
    );
    assert_eq!(
        fs::read(&fx.paths.service_exe).unwrap(),
        b"old-service-binary"
    );
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), b"old-core-binary");
}

#[test]
fn foreign_scm_registration_rejected_for_install_and_uninstall() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, true);
    scm.inner.lock().unwrap().binary_path = r#""C:\evil\other.exe""#.to_string();

    let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    let rep = run_setup(&fx.opts(SetupAction::Install), &ctx);
    assert_eq!(rep.exit_code, EXIT_FOREIGN_SCM);
    assert_eq!(
        rep.value["refusedForeignRegistration"],
        serde_json::json!(true)
    );

    let rep_u = run_setup(&fx.opts(SetupAction::Uninstall), &ctx);
    assert_eq!(rep_u.exit_code, EXIT_FOREIGN_SCM);
    let s = scm.inner.lock().unwrap();
    assert!(s.exists, "foreign service must not be deleted");
    assert_eq!(
        s.state,
        ServiceState::Running,
        "foreign service must not be stopped"
    );
    drop(s);
    assert_eq!(
        fs::read(&fx.paths.service_exe).unwrap(),
        b"old-service-binary"
    );
}

#[test]
fn pre_commit_fault_keeps_prior_state_and_post_commit_fault_rolls_back_verified() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, true);
    let old_core_hash = sha256_file(&fx.paths.core_exe).unwrap();

    let opts = fx.opts(SetupAction::Upgrade);
    let mut ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    ctx.fault_point = Some(SetupFaultPoint::AfterStaging);
    let rep_pre = run_setup(&opts, &ctx);
    assert_eq!(
        rep_pre.exit_code,
        EXIT_ABORT_BEFORE_COMMIT,
        "{}",
        rep_pre.json_compact()
    );
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), b"old-core-binary");
    assert_eq!(scm.inner.lock().unwrap().state, ServiceState::Running);

    ctx.fault_point = Some(SetupFaultPoint::AfterBinaryCommit);
    let rep_post = run_setup(&opts, &ctx);
    assert_eq!(
        rep_post.exit_code,
        EXIT_ROLLED_BACK,
        "{}",
        rep_post.json_compact()
    );
    assert_eq!(rep_post.value["rolledBack"], serde_json::json!(true));
    assert_eq!(
        fs::read(&fx.paths.service_exe).unwrap(),
        b"old-service-binary"
    );
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), b"old-core-binary");
    assert_eq!(sha256_file(&fx.paths.core_exe).unwrap(), old_core_hash);
    let restored_settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&fx.paths.settings_file).unwrap()).unwrap();
    assert_eq!(
        restored_settings
            .get("service_version")
            .and_then(|v| v.as_str()),
        Some("0.0.1-old")
    );
    assert_eq!(scm.inner.lock().unwrap().state, ServiceState::Running);
}

#[test]
fn uninstall_verifies_stop_core_exit_delete_and_preserves_data_by_default() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    assert_eq!(
        run_setup(&fx.opts(SetupAction::Install), &ctx).exit_code,
        EXIT_OK
    );

    // 1. Core process still running blocks uninstall with exit 50.
    let mut busy_ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    busy_ctx.core_process_running = Some(std::sync::Arc::new(|_| true));
    let rep_busy = run_setup(&fx.opts(SetupAction::Uninstall), &busy_ctx);
    assert_eq!(rep_busy.exit_code, EXIT_UNINSTALL_STOP_FAILED);
    assert!(scm.inner.lock().unwrap().exists);
    assert!(fx.paths.service_exe.exists());

    // 2. DeleteService failure exits 53 and keeps binaries.
    let fail_del_ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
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
    assert!(
        fx.paths.settings_file.exists(),
        "settings preserved by default"
    );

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
    let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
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
    if !service_setup::is_process_elevated() {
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
    let mut ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    ctx.core_process_running = Some(std::sync::Arc::new(|_| true));
    let mut opts = fx.opts(SetupAction::Upgrade);
    opts.stop_timeout_sec = 1;
    let rep = run_setup(&opts, &ctx);
    assert_eq!(
        rep.exit_code,
        EXIT_CORE_STILL_RUNNING,
        "{}",
        rep.json_compact()
    );
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), b"old-core-binary");
}

#[test]
fn uninstall_cannot_interleave_with_upgrade_rollback_barrier() {
    let fx = Fixture::new();
    let mut scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, true);

    let barrier = Arc::new(Barrier::new(2));
    let fired = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let b2 = barrier.clone();
    scm.start_hook = Some(Arc::new(move || {
        if fired
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            tx.send(()).unwrap();
            b2.wait();
        }
    }));

    let upgrade_opts = fx.opts(SetupAction::Upgrade);
    std::thread::scope(|s| {
        let upgrade_handle = s.spawn(|| {
            let mut ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
            ctx.fault_point = Some(SetupFaultPoint::AfterBinaryCommit);
            run_setup(&upgrade_opts, &ctx)
        });

        rx.recv_timeout(Duration::from_secs(5))
            .expect("upgrade reached rollback start_service while holding mutex");

        // Concurrent uninstall attempts to delete SCM/binaries/.backup while upgrade is paused.
        let mut uninstall_ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        uninstall_ctx.lock_timeout_ms = 200;
        let rep_u = run_setup(&fx.opts(SetupAction::Uninstall), &uninstall_ctx);
        assert_eq!(
            rep_u.exit_code,
            EXIT_LOCK_TIMEOUT,
            "concurrent uninstall must time out on setup mutex, got: {}",
            rep_u.json_compact()
        );
        assert!(
            scm.inner.lock().unwrap().exists,
            "uninstall must not delete SCM while blocked"
        );

        barrier.wait();
        let rep_upgrade = upgrade_handle.join().unwrap();
        assert_eq!(
            rep_upgrade.exit_code,
            EXIT_ROLLED_BACK,
            "upgrade rollback must still succeed from intact backup: {}",
            rep_upgrade.json_compact()
        );
    });

    let state = scm.inner.lock().unwrap();
    assert!(state.exists);
    assert_eq!(state.state, ServiceState::Running);
    drop(state);
    assert_eq!(
        fs::read(&fx.paths.service_exe).unwrap(),
        b"old-service-binary"
    );
    assert_eq!(fs::read(&fx.paths.core_exe).unwrap(), b"old-core-binary");
    let leftovers: Vec<_> = fs::read_dir(&fx.paths.install_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".backup-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "no backup dirs left after verified rollback"
    );
}

#[test]
fn uninstall_holds_same_mutex_against_concurrent_install_barrier() {
    let fx = Fixture::new();
    let mut scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, true);

    let barrier = Arc::new(Barrier::new(2));
    let fired = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let b2 = barrier.clone();
    scm.stop_hook = Some(Arc::new(move || {
        if fired
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            tx.send(()).unwrap();
            b2.wait();
        }
    }));

    std::thread::scope(|s| {
        let uninstall_handle = s.spawn(|| {
            let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
            run_setup(&fx.opts(SetupAction::Uninstall), &ctx)
        });

        rx.recv_timeout(Duration::from_secs(5))
            .expect("uninstall reached stop_service while holding mutex");

        let mut install_ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        install_ctx.lock_timeout_ms = 200;
        let rep_i = run_setup(&fx.opts(SetupAction::Install), &install_ctx);
        assert_eq!(
            rep_i.exit_code, EXIT_LOCK_TIMEOUT,
            "install must serialize behind uninstall"
        );
        assert!(
            fx.paths.service_exe.exists(),
            "install did not touch binaries"
        );

        barrier.wait();
        let rep_u = uninstall_handle.join().unwrap();
        assert_eq!(rep_u.exit_code, EXIT_OK, "{}", rep_u.json_compact());
    });
}

#[test]
fn repair_and_upgrade_restore_manual_and_disabled_to_automatic() {
    for initial_start in [3u32, 4u32] {
        for action in [SetupAction::Repair, SetupAction::Upgrade] {
            let fx = Fixture::new();
            let scm = MockScm::new();
            seed_old_target_and_scm(&fx, &scm, false);
            scm.inner.lock().unwrap().start_type = initial_start;

            let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
            let rep = run_setup(&fx.opts(action), &ctx);
            assert_eq!(
                rep.exit_code,
                EXIT_OK,
                "start={initial_start} report={}",
                rep.json_compact()
            );
            let s = scm.inner.lock().unwrap();
            assert_eq!(
                s.start_type, 2,
                "start_type must be restored to SERVICE_AUTO_START (2)"
            );
            assert_eq!(s.state, ServiceState::Running);
        }
    }
}

#[test]
fn start_type_change_failure_and_post_change_fault_restore_prior_type() {
    // 1. Backend rejects start_type update -> non-zero and original Manual start_type preserved.
    {
        let fx = Fixture::new();
        let scm = MockScm::new();
        seed_old_target_and_scm(&fx, &scm, false);
        {
            let mut s = scm.inner.lock().unwrap();
            s.start_type = 3;
            s.fail_change_start_type = true;
        }
        let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        let rep = run_setup(&fx.opts(SetupAction::Repair), &ctx);
        assert_ne!(rep.exit_code, EXIT_OK);
        assert_eq!(scm.inner.lock().unwrap().start_type, 3);
        assert_eq!(
            fs::read(&fx.paths.service_exe).unwrap(),
            b"old-service-binary"
        );
    }

    // 2. start_type updated to Automatic, then fault before start -> rollback restores Manual(3).
    {
        let fx = Fixture::new();
        let scm = MockScm::new();
        seed_old_target_and_scm(&fx, &scm, false);
        scm.inner.lock().unwrap().start_type = 3;
        let mut ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        ctx.fault_point = Some(SetupFaultPoint::BeforeServiceStart);
        let rep = run_setup(&fx.opts(SetupAction::Repair), &ctx);
        assert_eq!(rep.exit_code, EXIT_ROLLED_BACK, "{}", rep.json_compact());
        assert_eq!(scm.inner.lock().unwrap().start_type, 3);
    }
}

fn open_locked_no_share(path: &std::path::Path) -> fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .expect("open exclusive lock handle")
}

#[test]
fn remove_service_data_lock_failures_report_nonzero_and_per_path_truth() {
    // 1. settings.json exclusively locked -> removed SCM/binaries but exit 54, settings preserved truthfully.
    {
        let fx = Fixture::new();
        let scm = MockScm::new();
        let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        assert_eq!(
            run_setup(&fx.opts(SetupAction::Install), &ctx).exit_code,
            EXIT_OK
        );

        let lock = open_locked_no_share(&fx.paths.settings_file);
        let mut opts = fx.opts(SetupAction::Uninstall);
        opts.remove_service_data = true;
        let rep = run_setup(&opts, &ctx);
        assert_eq!(
            rep.exit_code,
            EXIT_UNINSTALL_FILES_FAILED,
            "{}",
            rep.json_compact()
        );
        assert_eq!(rep.get_str("status"), Some("uninstall_partial"));
        assert_eq!(rep.value["serviceInstalled"], serde_json::json!(false));
        assert_eq!(rep.value["binariesRemoved"], serde_json::json!(true));
        assert_eq!(rep.value["serviceDataPreserved"], serde_json::json!(true));
        assert_eq!(rep.value["settingsPresent"], serde_json::json!(true));
        assert_eq!(rep.value["runtimeDataPresent"], serde_json::json!(false));
        assert_eq!(rep.value["providersDataPresent"], serde_json::json!(false));
        assert!(fx.paths.settings_file.exists());
        drop(lock);
    }

    // 2. settings deleted successfully but runtime/ subdirectory locked -> must NOT report serviceDataPreserved=false.
    {
        let fx = Fixture::new();
        let scm = MockScm::new();
        let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        assert_eq!(
            run_setup(&fx.opts(SetupAction::Install), &ctx).exit_code,
            EXIT_OK
        );
        fs::create_dir_all(&fx.paths.runtime_dir).unwrap();
        let inner_file = fx.paths.runtime_dir.join("busy-state.bin");
        fs::write(&inner_file, b"busy").unwrap();

        let lock = open_locked_no_share(&inner_file);
        let mut opts = fx.opts(SetupAction::Uninstall);
        opts.remove_service_data = true;
        let rep = run_setup(&opts, &ctx);
        assert_eq!(
            rep.exit_code,
            EXIT_UNINSTALL_FILES_FAILED,
            "{}",
            rep.json_compact()
        );
        assert_eq!(rep.value["settingsPresent"], serde_json::json!(false));
        assert_eq!(rep.value["runtimeDataPresent"], serde_json::json!(true));
        assert_eq!(rep.value["providersDataPresent"], serde_json::json!(false));
        assert_eq!(
            rep.value["serviceDataPreserved"],
            serde_json::json!(true),
            "remaining runtime data must be reported as preserved, not hidden"
        );
        assert!(fx.paths.runtime_dir.exists());
        drop(lock);

        // 3. Once lock released, uninstall --remove-service-data removes everything cleanly.
        let rep_clean = run_setup(&opts, &ctx);
        assert_eq!(rep_clean.exit_code, EXIT_OK, "{}", rep_clean.json_compact());
        assert_eq!(
            rep_clean.value["serviceDataPreserved"],
            serde_json::json!(false)
        );
        assert!(!fx.paths.runtime_dir.exists());
        assert!(!fx.paths.settings_file.exists());
    }
}

#[test]
fn string_sid_validation_requires_sidtypeuser_and_fails_closed_on_lookup_errors() {
    use service_setup::validate_user_sid;

    let cur = test_sid();
    assert_eq!(
        validate_user_sid(&cur),
        Ok(()),
        "real current user SID must pass positive LookupAccountSidW validation"
    );

    let mapped_err = validate_user_sid(NONEXISTENT_DOMAIN_SID)
        .expect_err("nonexistent domain SID must fail closed on ERROR_NONE_MAPPED");
    assert!(
        mapped_err.contains("LookupAccountSidW") && mapped_err.contains("1332"),
        "error explains LookupAccountSidW ERROR_NONE_MAPPED failure: {mapped_err}"
    );

    for bad in [
        "",
        "   ",
        "not-a-sid",
        "S-1-5-21",
        "s-1-5-21-100-200-300-1001",
        "S-1-5-21-1000-2000-3000-99999999999999999999",
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-32-544",
        "S-1-5-32-545",
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-12",
        "S-1-5-21-1000-2000-3000-513",
        "S-1-5-80-123456-789012-345678-901234-567890",
        "S-1-5-21-1000-2000-3000-10999",
        "S-1-5-21-1000-2000-3000-1005-42",
        "S-1-5-21-1000-2000-3000",
        "S-1-12-2-1000-2000-3000-1005",
        "S-1-12-1-1000-2000-3000-1005",
    ] {
        assert!(
            validate_user_sid(bad).is_err(),
            "string SID must fail closed without positive SidTypeUser evidence: {bad:?}"
        );
    }
}

#[test]
fn token_source_sid_contract_supports_offline_users_and_rejects_non_user_sids() {
    use service_setup::{validate_token_user_sid, validate_user_sid};

    let cur = test_sid();
    assert_eq!(validate_token_user_sid(&cur), Ok(()));
    assert!(
        validate_token_user_sid(NONEXISTENT_DOMAIN_SID).is_ok(),
        "token-derived offline user SID shape allowed for token sources"
    );
    assert!(
        validate_user_sid(NONEXISTENT_DOMAIN_SID).is_err(),
        "token-source trust must never extend to explicit/persisted strings"
    );

    for bad in [
        "",
        "not-a-sid",
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-32-544",
        "S-1-5-32-545",
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-80-123456-789012-345678-901234-567890",
        "S-1-5-21-1000-2000-3000-512",
        "S-1-5-21-1000-2000-3000-513",
        "S-1-5-21-1000-2000-3000-100",
        "S-1-5-21-1000-2000-3000",
        "S-1-5-21-1000-2000-3000-1005-42",
        "S-1-12-2-1000-2000-3000-1005",
    ] {
        assert!(
            validate_token_user_sid(bad).is_err(),
            "token-source validator must reject non-user/well-known/group/service shape: {bad:?}"
        );
    }
}

#[test]
fn parse_args_and_run_setup_reject_non_user_or_unmapped_explicit_sids_before_changes() {
    for bad in [
        "S-1-5-18",
        "S-1-5-32-544",
        "",
        "garbage",
        NONEXISTENT_DOMAIN_SID,
        "S-1-5-21-1000-2000-3000-10999",
        "S-1-5-21-1000-2000-3000-1005-42",
        "S-1-12-2-1000-2000-3000-1005",
    ] {
        let args = vec![
            "--install-service".to_string(),
            "--authorized-user-sid".to_string(),
            bad.to_string(),
        ];
        assert!(
            parse_setup_args(&args).is_err(),
            "CLI must reject non-user/unmapped explicit SID: {bad:?}"
        );

        let fx = Fixture::new();
        let scm = MockScm::new();
        let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        let mut opts = fx.opts(SetupAction::Install);
        opts.authorized_user_sid = Some(bad.to_string());
        let rep = run_setup(&opts, &ctx);
        assert_eq!(
            rep.exit_code,
            EXIT_INVALID_ARGS,
            "run_setup must reject explicit SID {bad:?} with EXIT_INVALID_ARGS: {}",
            rep.json_compact()
        );
        assert!(!scm.inner.lock().unwrap().exists);
        assert!(!fx.paths.service_exe.exists());
        assert!(!fx.paths.settings_file.exists());
    }

    let cur = test_sid();
    let ok_args = vec![
        "--install-service".to_string(),
        "--authorized-user-sid".to_string(),
        cur,
    ];
    assert!(parse_setup_args(&ok_args).is_ok());
}

#[test]
fn authorized_sid_resolution_precedence_and_source_aware_fallback_rules() {
    use service_setup::{resolve_authorized_sid_from_sources, validate_token_user_sid};
    use std::cell::Cell;

    let real_user_sid = test_sid();
    let explorer_token_sid = "S-1-5-21-1000-2000-3000-3001";
    let fallback_token_sid = "S-1-5-21-1000-2000-3000-3002";
    assert_eq!(validate_token_user_sid(explorer_token_sid), Ok(()));
    assert_eq!(validate_token_user_sid(fallback_token_sid), Ok(()));

    for action in [
        SetupAction::Install,
        SetupAction::Repair,
        SetupAction::Upgrade,
    ] {
        let mut opts = SetupOptions {
            action,
            payload_dir: None,
            manifest_path: None,
            core_source_dir: None,
            authorized_user_sid: Some(real_user_sid.clone()),
            result_path: None,
            remove_service_data: false,
            elevate: false,
            stop_timeout_sec: 5,
            start_timeout_sec: 5,
            delete_timeout_sec: 5,
        };

        let calls = Cell::new(0usize);
        let got = resolve_authorized_sid_from_sources(
            &opts,
            || {
                calls.set(calls.get() + 1);
                Some(real_user_sid.clone())
            },
            || {
                calls.set(calls.get() + 1);
                Some(explorer_token_sid.to_string())
            },
            || {
                calls.set(calls.get() + 1);
                Ok(fallback_token_sid.to_string())
            },
        )
        .expect("explicit real user SID resolves");
        assert_eq!(got, real_user_sid);
        assert_eq!(
            calls.get(),
            0,
            "explicit SID short-circuits all other sources"
        );

        for bad_explicit in [
            "S-1-5-32-544".to_string(),
            NONEXISTENT_DOMAIN_SID.to_string(),
            "S-1-5-21-1000-2000-3000-1005-42".to_string(),
            "S-1-12-2-1000-2000-3000-1005".to_string(),
        ] {
            opts.authorized_user_sid = Some(bad_explicit.clone());
            let fallback_calls = Cell::new(0usize);
            let bad_explicit_res = resolve_authorized_sid_from_sources(
                &opts,
                || {
                    fallback_calls.set(fallback_calls.get() + 1);
                    Some(real_user_sid.clone())
                },
                || {
                    fallback_calls.set(fallback_calls.get() + 1);
                    Some(explorer_token_sid.to_string())
                },
                || {
                    fallback_calls.set(fallback_calls.get() + 1);
                    Ok(real_user_sid.clone())
                },
            );
            assert!(
                bad_explicit_res.is_err(),
                "invalid explicit string {bad_explicit} must fail without borrowing token/explorer trust"
            );
            assert_eq!(fallback_calls.get(), 0);
        }

        for persisted in [None, Some(real_user_sid.clone())] {
            opts.authorized_user_sid = None;
            opts.action = SetupAction::Install;
            let got_new_install = resolve_authorized_sid_from_sources(
                &opts,
                || persisted.clone(),
                || Some(explorer_token_sid.to_string()),
                || Ok(fallback_token_sid.to_string()),
            )
            .expect("install resolves explorer token owner SID");
            assert_eq!(
                got_new_install, explorer_token_sid,
                "fresh Install ignores persisted SID and prefers active console explorer owner"
            );
        }

        opts.action = SetupAction::Repair;
        let persisted_calls = Cell::new(0usize);
        let got_repair = resolve_authorized_sid_from_sources(
            &opts,
            || {
                persisted_calls.set(persisted_calls.get() + 1);
                Some(real_user_sid.clone())
            },
            || Some(explorer_token_sid.to_string()),
            || Ok(fallback_token_sid.to_string()),
        )
        .expect("repair resolves persisted SID");
        assert_eq!(
            got_repair, real_user_sid,
            "verified persisted SID keeps precedence over explorer/current for repair/upgrade"
        );
        assert_eq!(persisted_calls.get(), 1);

        opts.action = SetupAction::Upgrade;
        assert_eq!(
            resolve_authorized_sid_from_sources(
                &opts,
                || Some(real_user_sid.clone()),
                || Some(explorer_token_sid.to_string()),
                || Ok(fallback_token_sid.to_string()),
            )
            .unwrap(),
            real_user_sid
        );

        opts.action = SetupAction::Repair;
        for bad_persisted in ["S-1-5-18".to_string(), NONEXISTENT_DOMAIN_SID.to_string()] {
            let explorer_calls = Cell::new(0usize);
            let got_skipped_bad = resolve_authorized_sid_from_sources(
                &opts,
                || Some(bad_persisted.clone()),
                || {
                    explorer_calls.set(explorer_calls.get() + 1);
                    Some(explorer_token_sid.to_string())
                },
                || Ok(fallback_token_sid.to_string()),
            )
            .expect("non-user/unmapped persisted string skipped in favor of token user SID");
            assert_eq!(got_skipped_bad, explorer_token_sid);
            assert_eq!(explorer_calls.get(), 1);
        }
    }

    let install_opts = SetupOptions {
        action: SetupAction::Install,
        payload_dir: None,
        manifest_path: None,
        core_source_dir: None,
        authorized_user_sid: None,
        result_path: None,
        remove_service_data: false,
        elevate: false,
        stop_timeout_sec: 5,
        start_timeout_sec: 5,
        delete_timeout_sec: 5,
    };

    assert_eq!(
        resolve_authorized_sid_from_sources(
            &install_opts,
            || None,
            || None,
            || Ok(real_user_sid.clone()),
        )
        .unwrap(),
        real_user_sid,
        "falls back to current_user_sid token when explorer owner is unavailable"
    );

    assert_eq!(
        resolve_authorized_sid_from_sources(
            &install_opts,
            || None,
            || Some("S-1-5-32-544".to_string()),
            || Ok(real_user_sid.clone()),
        )
        .unwrap(),
        real_user_sid,
        "group SID from explorer token source is rejected and current user token SID is used"
    );

    assert_eq!(
        resolve_authorized_sid_from_sources(
            &install_opts,
            || None,
            || None,
            || Ok(explorer_token_sid.to_string()),
        )
        .unwrap(),
        explorer_token_sid,
        "offline user-shaped current token SID is accepted for token-source fallback"
    );

    assert!(
        resolve_authorized_sid_from_sources(
            &install_opts,
            || None,
            || None,
            || Err("simulated token query failure".to_string()),
        )
        .is_err(),
        "current_user_sid failure must return Err honestly"
    );

    assert!(
        resolve_authorized_sid_from_sources(
            &install_opts,
            || None,
            || None,
            || Ok("S-1-5-18".to_string()),
        )
        .is_err(),
        "SYSTEM current token SID is rejected rather than written to settings"
    );

    assert!(
        resolve_authorized_sid_from_sources(
            &install_opts,
            || None,
            || None,
            || Ok("S-1-5-21-1000-2000-3000-1005-42".to_string()),
        )
        .is_err(),
        "extra-subauthority current token SID is rejected"
    );
}

#[test]
fn result_path_rejects_reparse_and_protected_roots_without_writes() {
    use service_setup::{SetupReport, emit_report, validate_result_path, write_result_json_pinned};

    let fx = Fixture::new();
    let tmp = tempfile::tempdir().unwrap();
    let sp = ServicePaths::discover().unwrap();

    let protected_targets = vec![
        sp.program_files_root.join("wp05-result-test.json"),
        sp.program_data_root
            .join("gpui-proxy")
            .join("wp05-result.json"),
        sp.program_data_root
            .join("gpui-proxy")
            .join("service")
            .join("result.json"),
        sp.program_data_root
            .parent()
            .unwrap()
            .join("Windows")
            .join("wp05-result.json"),
        PathBuf::from(r"C:\Windows\System32\wp05-result.json"),
    ];

    for target in protected_targets {
        assert!(
            validate_result_path(&target).is_err(),
            "must reject protected result path {}",
            target.display()
        );
        assert!(
            !target.exists(),
            "protected target must not exist after rejection"
        );
    }

    // Also verify run_setup rejects a protected result path before touching SCM or binaries.
    let protected_rp = sp.program_files_root.join("wp05-protected-out.json");
    let mut opts = fx.opts(SetupAction::Install);
    opts.result_path = Some(protected_rp.clone());
    let scm = MockScm::new();
    let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    let rep = run_setup(&opts, &ctx);
    assert_eq!(rep.exit_code, EXIT_INVALID_ARGS);
    assert!(!protected_rp.exists());
    assert!(!scm.inner.lock().unwrap().exists);

    // Relative / traversal result paths rejected at argument parse and write helper level.
    assert!(validate_result_path(PathBuf::from("relative-result.json").as_path()).is_err());
    assert!(
        write_result_json_pinned(&tmp.path().join("sub").join(r"..\evil.json"), b"{}").is_err()
    );
    assert!(!tmp.path().join("sub").exists());

    // Directory junction ancestor: --result-path must be rejected with zero writes through the link.
    let real_dir = tmp.path().join("real-parent");
    std::fs::create_dir_all(&real_dir).unwrap();
    let junction = tmp.path().join("junction-parent");
    let out = std::process::Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&real_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("run mklink /J");
    assert!(out.success());

    let via_junction = junction.join("result.json");
    assert!(validate_result_path(&via_junction).is_err());
    assert!(write_result_json_pinned(&via_junction, b"{\"x\":1}").is_err());
    assert!(!real_dir.join("result.json").exists());

    // emit_report (called by CLI after run_setup) independently refuses unsafe result paths.
    let rep = SetupReport {
        exit_code: EXIT_OK,
        value: serde_json::json!({"status": "succeeded"}),
    };
    emit_report(&rep, Some(&via_junction));
    assert!(!real_dir.join("result.json").exists());
    assert!(fs::read_dir(&real_dir).unwrap().next().is_none());

    // run_setup with reparse-ancestor result_path returns EXIT_INVALID_ARGS and never touches target dir.
    let mut opts2 = fx.opts(SetupAction::Install);
    opts2.result_path = Some(via_junction.clone());
    let rep2 = run_setup(&opts2, &ctx);
    assert_eq!(rep2.exit_code, EXIT_INVALID_ARGS);
    assert!(fs::read_dir(&real_dir).unwrap().next().is_none());

    // Safe temp result path still writes and is readable JSON.
    let safe_path = tmp.path().join("safe-result.json");
    assert!(validate_result_path(&safe_path).is_ok());
    write_result_json_pinned(&safe_path, br#"{"ok":true}"#).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&safe_path).unwrap())
            .unwrap()["ok"],
        serde_json::json!(true)
    );
}

#[test]
fn unquoted_scm_path_repaired_by_repair_and_upgrade() {
    for action in [SetupAction::Repair, SetupAction::Upgrade] {
        let fx = Fixture::new();
        let scm = MockScm::new();
        seed_old_target_and_scm(&fx, &scm, false);
        let unquoted = fx.paths.service_exe.to_string_lossy().to_string();
        scm.inner.lock().unwrap().binary_path = unquoted.clone();

        let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        let rep = run_setup(&fx.opts(action), &ctx);
        assert_eq!(
            rep.exit_code,
            EXIT_OK,
            "action {action:?}: {}",
            rep.json_compact()
        );
        let s = scm.inner.lock().unwrap();
        let expected_quoted = format!("\"{}\"", fx.paths.service_exe.display());
        assert_eq!(s.binary_path, expected_quoted);
        assert_eq!(
            s.binary_path,
            rep.get_str("binaryPath").unwrap().to_string()
        );
    }

    // Repair with a foreign unquoted path must still refuse as foreign SCM registration.
    let fx = Fixture::new();
    let scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, false);
    scm.inner.lock().unwrap().binary_path = r"C:\evil\unquoted-service.exe".to_string();
    let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    let rep = run_setup(&fx.opts(SetupAction::Repair), &ctx);
    assert_eq!(rep.exit_code, EXIT_FOREIGN_SCM);
    assert_eq!(
        scm.inner.lock().unwrap().binary_path,
        r"C:\evil\unquoted-service.exe"
    );
}

#[test]
fn remove_service_data_clears_all_listed_dirs_and_settings() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    assert_eq!(
        run_setup(&fx.opts(SetupAction::Install), &ctx).exit_code,
        EXIT_OK
    );

    let core_home = fx.paths.data_dir.join("core-home");
    let control = fx.paths.data_dir.join("control");
    for dir in [
        &fx.paths.runtime_dir,
        &fx.paths.providers_dir,
        &core_home,
        &fx.paths.logs_dir,
        &control,
    ] {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("marker.bin"), b"service data").unwrap();
    }
    assert!(fx.paths.settings_file.exists());

    let mut opts = fx.opts(SetupAction::Uninstall);
    opts.remove_service_data = true;
    let rep = run_setup(&opts, &ctx);
    assert_eq!(rep.exit_code, EXIT_OK, "{}", rep.json_compact());
    assert_eq!(rep.value["serviceDataPreserved"], serde_json::json!(false));
    for dir in [
        &fx.paths.runtime_dir,
        &fx.paths.providers_dir,
        &core_home,
        &fx.paths.logs_dir,
        &control,
    ] {
        assert!(!dir.exists(), "dir should be removed: {}", dir.display());
    }
    assert!(!fx.paths.settings_file.exists());
    assert!(!scm.inner.lock().unwrap().exists);
}

#[test]
fn leftover_commit_and_restore_temp_files_cleaned_on_setup() {
    let fx = Fixture::new();
    let scm = MockScm::new();
    seed_old_target_and_scm(&fx, &scm, false);
    fs::write(
        fx.paths.install_dir.join(".commit-deadbeef.tmp"),
        b"stale commit temp",
    )
    .unwrap();
    fs::write(
        fx.paths.install_dir.join(".restore-deadbeef.tmp"),
        b"stale restore temp",
    )
    .unwrap();

    let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
    let rep = run_setup(&fx.opts(SetupAction::Repair), &ctx);
    assert_eq!(rep.exit_code, EXIT_OK);
    let leftovers: Vec<String> = fs::read_dir(&fx.paths.install_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with(".commit-") || n.starts_with(".restore-"))
        .collect();
    assert!(leftovers.is_empty(), "stale temp files left: {leftovers:?}");
}

#[test]
fn result_path_forward_slash_protected_roots_rejected_without_any_writes() {
    use service_setup::{SetupReport, emit_report, validate_result_path, write_result_json_pinned};

    let fx = Fixture::new();
    let tmp = tempfile::tempdir().unwrap();
    let sp = ServicePaths::discover().unwrap();

    let win_root = sp
        .program_data_root
        .parent()
        .unwrap()
        .join("Windows")
        .to_string_lossy()
        .replace('\\', "/");
    let pf_root = sp.program_files_root.to_string_lossy().replace('\\', "/");
    let pd_svc = sp
        .program_data_root
        .join("gpui-proxy")
        .to_string_lossy()
        .replace('\\', "/");

    let candidates = vec![
        format!("{win_root}/System32/wp05-fslash.json"),
        "C:/Windows/System32/wp05-fslash-hardcoded.json".to_string(),
        format!("{pf_root}/gpui-proxy/wp05-fslash.json"),
        "C:/Program Files/gpui-proxy/wp05-fslash.json".to_string(),
        format!("{pd_svc}/wp05-fslash.json"),
        format!("{pd_svc}/service/nested/out.json"),
        // Uppercase/mixed case directory segments with forward slashes.
        format!(
            "{}/SyStEm32/MiXeD.json",
            win_root
                .to_ascii_lowercase()
                .replacen("windows", "WiNdOwS", 1)
        ),
        format!("{}/GPUI-PROXY/MixedCase.json", pf_root.to_ascii_uppercase()),
        format!("{}/CONTROL/out.json", pd_svc.to_ascii_lowercase()),
    ];

    for s in &candidates {
        let p = PathBuf::from(s);
        assert!(
            validate_result_path(&p).is_err(),
            "must reject protected forward-slash result path {s}"
        );
        let args: Vec<String> = vec![
            "--install-service".to_string(),
            "--result-path".to_string(),
            s.clone(),
        ];
        assert!(
            parse_setup_args(&args).is_err(),
            "parse_setup_args must reject {s}"
        );
        assert!(
            write_result_json_pinned(&p, b"{\"should\":\"never-write\"}").is_err(),
            "writer must refuse {s} before any write"
        );

        let scm = MockScm::new();
        let ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        let mut opts = fx.opts(SetupAction::Install);
        opts.result_path = Some(p.clone());
        let rep = run_setup(&opts, &ctx);
        assert_eq!(
            rep.exit_code,
            EXIT_INVALID_ARGS,
            "run_setup must reject {s} with EXIT_INVALID_ARGS (never reaching execution/write): {}",
            rep.json_compact()
        );
        assert!(
            !scm.inner.lock().unwrap().exists,
            "mock SCM must be untouched for {s}"
        );
        assert!(!fx.paths.install_dir.exists(), "no binaries staged for {s}");
        assert!(!p.exists(), "protected target must not be created: {s}");
    }

    let rep = SetupReport {
        exit_code: EXIT_OK,
        value: serde_json::json!({"status": "succeeded"}),
    };
    for s in &candidates {
        emit_report(&rep, Some(PathBuf::from(s).as_path()));
    }
    assert!(!PathBuf::from("C:/Windows/System32/wp05-fslash-hardcoded.json").exists());
    assert!(!PathBuf::from("C:/Program Files/gpui-proxy/wp05-fslash.json").exists());
    assert!(
        !sp.program_data_root
            .join("gpui-proxy")
            .join("wp05-fslash.json")
            .exists()
    );

    // Legal sibling with a protected-root-like prefix plus a safe forward-slash temp path must pass.
    let sibling_like = tmp.path().join("Program Files-sibling").join("result.json");
    assert!(validate_result_path(&sibling_like).is_ok());
    let fwd_safe = tmp
        .path()
        .join("forward-safe")
        .join("result.json")
        .to_string_lossy()
        .replace('\\', "/");
    let fwd_path = PathBuf::from(&fwd_safe);
    assert!(
        validate_result_path(&fwd_path).is_ok(),
        "valid forward-slash temp path should pass"
    );
    write_result_json_pinned(&fwd_path, b"{\"ok\":1}").unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&fwd_path).unwrap()).unwrap()
            ["ok"],
        serde_json::json!(1)
    );
}

#[test]
fn rollback_after_unquoted_scm_repair_restores_exact_unquoted_prior_path() {
    use service_setup::SetupFaultPoint;

    for (action, fault_point) in [
        (SetupAction::Repair, SetupFaultPoint::AfterScmRegister),
        (SetupAction::Upgrade, SetupFaultPoint::AfterScmRegister),
        (SetupAction::Upgrade, SetupFaultPoint::BeforeServiceStart),
    ] {
        let fx = Fixture::new();
        let scm = MockScm::new();
        seed_old_target_and_scm(&fx, &scm, false);
        let original_unquoted = fx.paths.service_exe.to_string_lossy().to_string();
        assert!(!original_unquoted.starts_with('"'));
        scm.inner.lock().unwrap().binary_path = original_unquoted.clone();

        let mut ctx = make_ctx(fx.paths.clone(), &scm, fx.exe_dir.clone());
        ctx.fault_point = Some(fault_point);

        // Mock callbacks that BOTH log calls AND simulate the production quote guard so a mistaken
        // unquoted value passed through set_binary_path_quoted is rejected with Win32 87.
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let upd_calls = calls.clone();
        let upd_scm = scm.inner.clone();
        ctx.update_binary_path = Some(Arc::new(move |bp: &str| {
            if !bp.starts_with('"') || !bp.ends_with('"') {
                return Err(87);
            }
            upd_calls.lock().unwrap().push(format!("update:{bp}"));
            upd_scm.lock().unwrap().binary_path = bp.to_string();
            Ok(())
        }));
        let rst_calls = calls.clone();
        let rst_scm = scm.inner.clone();
        ctx.restore_binary_path = Some(Arc::new(move |bp: &str| {
            rst_calls.lock().unwrap().push(format!("restore:{bp}"));
            rst_scm.lock().unwrap().binary_path = bp.to_string();
            Ok(())
        }));

        let rep = run_setup(&fx.opts(action), &ctx);
        assert_eq!(
            rep.exit_code,
            EXIT_ROLLED_BACK,
            "rollback must succeed after unquoted repair + {fault_point:?}: {}",
            rep.json_compact()
        );
        assert_eq!(rep.value["rolledBack"], serde_json::json!(true));
        assert_eq!(
            scm.inner.lock().unwrap().binary_path,
            original_unquoted,
            "exact unquoted prior binary_path must be restored byte-for-byte"
        );

        let recorded = calls.lock().unwrap().clone();
        let expected_quoted = format!("\"{}\"", fx.paths.service_exe.display());
        assert_eq!(
            recorded.first().map(String::as_str),
            Some(format!("update:{expected_quoted}").as_str()),
            "SCM repair to quoted path must have happened before injected failure: {recorded:?}"
        );
        assert_eq!(
            recorded.last().map(String::as_str),
            Some(format!("restore:{original_unquoted}").as_str()),
            "prior raw unquoted value must be restored via prior-restore path: {recorded:?}"
        );
    }
}
