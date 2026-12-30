use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use service_host::{HostOptions, PersistedServiceState, ServiceHost};
use service_ipc::{
    CoreMethod, OperationState, ServiceCommand, ServiceCoreState, ServiceErrorCode, ServiceRequest,
    ServiceResult,
};
use tokio::process::{Child, Command};
use uuid::Uuid;

use crate::common;
use common::{
    PipeTestClient, basic_semantic_yaml, core_req_cmd, core_snapshot, free_ports,
    process_is_running, start_cmd, test_sid, unique_pipe_name,
};

fn loopback_opts(data_dir: &Path, pipe_name: &str) -> HostOptions {
    let core = common::workspace_core_path().unwrap();
    let mut o =
        HostOptions::for_testing(data_dir, core, pipe_name, test_sid()).with_force_tun(false);
    o.auto_restart = true;
    o.restart_backoffs = vec![Duration::from_millis(300), Duration::from_millis(500)];
    o.max_restarts_per_minute = 5;
    o.startup_timeout = Duration::from_secs(12);
    o
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mihomo_process_crash_auto_restarts_from_lkg_and_stop_disables() {
    let tmp = tempfile::tempdir().unwrap();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let host = ServiceHost::open(loopback_opts(tmp.path(), &unique_pipe_name("autorestart")))
        .await
        .unwrap();
    let started = host
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "crash-prof",
            "rev-1",
            1,
            snap,
        )))
        .await
        .into_result()
        .expect("start ok");
    let (g1, c1) = match started {
        ServiceResult::StartCore(r) => (r.core_generation, r.config_generation),
        _ => unreachable!(),
    };
    let pid1 = host.status().pid.unwrap();

    // Force-kill mihomo process only (service process stays alive).
    force_kill_pid(pid1);
    assert!(!process_is_running(pid1));

    // Supervisor should auto-restart from committed active with a new core_generation.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < deadline {
        let st = host.status();
        if st.state == ServiceCoreState::Running
            && st.core_generation.is_some_and(|g| g != g1)
            && st.pid.is_some_and(|p| p != pid1 && process_is_running(p))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let st = host.status();
    assert_eq!(
        st.state,
        ServiceCoreState::Running,
        "auto-restart running: {:?}",
        st.last_error
    );
    assert_eq!(
        st.active_config_generation,
        Some(c1),
        "restarted on LKG active config"
    );
    assert_ne!(st.core_generation, Some(g1));

    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_mid_apply_and_non_pending_in_progress_recovered_from_persisted_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);

    // First host commits active config, then we simulate crash-time state.json pending + journal InProgress.
    let host1 = ServiceHost::open(loopback_opts(&dir, &unique_pipe_name("sim-pre")))
        .await
        .unwrap();
    let started = host1
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "p",
            "r1",
            1,
            snap.clone(),
        )))
        .await
        .into_result()
        .unwrap();
    let c1 = match started {
        ServiceResult::StartCore(r) => r.config_generation,
        _ => unreachable!(),
    };
    host1.shutdown_for_service_stop().await.unwrap();
    assert!(
        host1.desired_running(),
        "SCM stop preserves desired_running"
    );

    // Use RuntimeStore on data_dir to stage an uncommitted candidate and set desired_running=true.
    let rt_store = core_manager::transaction::RuntimeStore::new(&dir);
    let committed_lkg = rt_store.active_generation_path().unwrap().unwrap();
    let candidate_yaml = basic_semantic_yaml().replace("DIRECT", "REJECT");
    let (cand_gen, _, cand_sha) = rt_store
        .prepare_generation_files(&candidate_yaml, b"rules: [MATCH,DIRECT]\n")
        .unwrap();
    let op_pending = Uuid::new_v4();
    let op_other = Uuid::new_v4();
    rt_store
        .begin_applying(core_manager::transaction::PendingOperation {
            operation_id: op_pending.to_string(),
            op_seq: 2,
            config_generation: cand_gen.clone(),
            previous_active: Some(committed_lkg.0.clone()),
            config_sha256: cand_sha,
            profile_id: Some("p".into()),
            source_revision: Some("r2".into()),
            settings_revision: 2,
            core_settings_snapshot: core_manager::settings::CoreSettingsSnapshot {
                mixed_port: snap.mixed_port,
                controller_port: snap.controller_port,
                allow_lan: false,
                mode: "rule".into(),
                log_level: "info".into(),
                ..Default::default()
            },
            actual_mixed_port: snap.mixed_port,
            actual_controller_port: snap.controller_port,
            merge_hash: None,
            recovery_error: None,
        })
        .unwrap();

    // Inject InProgress records and high watermarks into persisted service-state.json journal,
    // plus desired_running=true to test desired-restore on committed LKG only.
    let state_file = dir.join("control").join("service-state.json");
    let mut ps: PersistedServiceState =
        serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
    ps.desired_running = true;
    ps.last_exit_clean = false;
    ps.journal.highest_received_op_seq = 9;
    ps.journal.entries.push(service_ipc::OperationRecord {
        operation_id: op_pending,
        op_seq: 2,
        request_hash: "a".repeat(64),
        state: OperationState::InProgress,
        result: None,
        error: None,
    });
    ps.journal.entries.push(service_ipc::OperationRecord {
        operation_id: op_other,
        op_seq: 9,
        request_hash: "b".repeat(64),
        state: OperationState::InProgress,
        result: None,
        error: None,
    });
    std::fs::write(&state_file, serde_json::to_vec_pretty(&ps).unwrap()).unwrap();
    assert!(
        !dir.join("runtime").join("service-state.json").exists(),
        "state store must never create legacy runtime/service-state.json"
    );

    let host2 = ServiceHost::open(loopback_opts(&dir, &unique_pipe_name("sim-post")))
        .await
        .unwrap();
    let st = host2.status();
    assert_eq!(
        st.active_config_generation,
        Some(c1),
        "active stays committed LKG"
    );
    assert!(st.active_config_sha256.is_some());
    assert!(
        st.pending.is_none(),
        "uncommitted pending candidate cleared on recovery"
    );
    assert_eq!(
        st.state,
        ServiceCoreState::Running,
        "desired_running=true restored committed active"
    );

    // Pending config op marked RolledBack; ordinary InProgress op marked Interrupted.
    let rep_pending = host2.operation_status(op_pending).await;
    assert_eq!(
        rep_pending.state,
        OperationState::RolledBack,
        "pending op rolled back in journal"
    );
    let rep_other = host2.operation_status(op_other).await;
    assert_eq!(
        rep_other.state,
        OperationState::Interrupted,
        "non-pending in-progress marked Interrupted"
    );
    assert_eq!(
        st.highest_received_op_seq, 9,
        "high-water preserved across restart"
    );

    // Stale replay with op_seq <= 9 rejected.
    let stale = host2
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            5,
            &basic_semantic_yaml(),
            "p",
            "r1",
            1,
            snap,
        )))
        .await;
    assert_eq!(
        stale.error.map(|e| e.code),
        Some(ServiceErrorCode::StaleOperation)
    );

    host2.shutdown_for_service_stop().await.unwrap();
}

fn force_kill_pid(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
    // SAFETY: OpenProcess(PROCESS_TERMINATE) returns an owned non-null handle (asserted); TerminateProcess
    // borrows it and CloseHandle closes that exact handle once on the asserted success path.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        assert!(!h.is_null(), "OpenProcess for terminate failed");
        assert_eq!(TerminateProcess(h, 1), 1, "TerminateProcess failed");
        CloseHandle(h);
    }
}

fn service_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_gpui-proxy-service"))
}

struct BinProc {
    child: Child,
}

impl BinProc {
    async fn spawn(data_dir: &Path, pipe_name: &str, core_exe: &Path) -> Self {
        let mut cmd = Command::new(service_bin_path());
        cmd.arg("--console")
            .arg("--data-dir")
            .arg(data_dir)
            .arg("--core-exe")
            .arg(core_exe)
            .arg("--pipe-name")
            .arg(pipe_name)
            .arg("--authorized-sid")
            .arg(test_sid())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            cmd.creation_flags(0x0800_0000);
        }
        let child = cmd.spawn().expect("spawn service bin");
        Self { child }
    }

    async fn kill_hard(&mut self) {
        let _ = self.child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_service_binary_crash_recovery_watermarks_and_reconnect() {
    let core = common::workspace_core_path().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let pipe_name = unique_pipe_name("bin-crash");
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);

    let mut svc1 = BinProc::spawn(&dir, &pipe_name, &core).await;
    let mut client = PipeTestClient::connect(&pipe_name)
        .await
        .expect("connect to console service");

    let op_start = Uuid::new_v4();
    let start_command = start_cmd(
        op_start,
        10,
        &basic_semantic_yaml(),
        "bin-prof",
        "rev-bin",
        1,
        snap.clone(),
    );
    let started = client
        .call(start_command.clone())
        .await
        .into_result()
        .expect("binary start_core ok");
    let (g1, c1) = match started {
        ServiceResult::StartCore(r) => (r.core_generation, r.config_generation),
        _ => panic!("expected StartCore"),
    };
    let st1 = client
        .call(ServiceCommand::Status { operation_id: None })
        .await
        .into_result()
        .unwrap();
    let core_pid1 = match st1 {
        ServiceResult::Status(s) => s.pid.unwrap(),
        _ => unreachable!(),
    };
    assert!(process_is_running(core_pid1));
    drop(client);

    // Hard-kill service process: Job kill-on-close must terminate mihomo, preventing orphans/dual cores.
    svc1.kill_hard().await;
    assert!(
        !process_is_running(core_pid1),
        "mihomo must not survive killed service process (Job cleanup)"
    );

    // Restart binary with same data_dir and pipe: desired_running=true restores committed active LKG.
    let mut svc2 = BinProc::spawn(&dir, &pipe_name, &core).await;
    let mut client2 = PipeTestClient::connect(&pipe_name)
        .await
        .expect("reconnect after service restart");

    let st2 = client2
        .call(ServiceCommand::Status { operation_id: None })
        .await
        .into_result()
        .unwrap();
    let (g2, s_pid2, ports2) = match st2 {
        ServiceResult::Status(s) => {
            assert_eq!(
                s.state,
                ServiceCoreState::Running,
                "restored Running, last_err={:?}",
                s.last_error
            );
            assert_eq!(s.active_config_generation, Some(c1));
            assert!(s.desired_running);
            (
                s.core_generation.unwrap(),
                s.pid.unwrap(),
                (s.actual_mixed_port, s.actual_controller_port),
            )
        }
        _ => unreachable!(),
    };
    assert_ne!(g2, g1);
    assert_ne!(s_pid2, core_pid1);
    assert!(process_is_running(s_pid2));

    // Persisted last_exit_clean=false while running after crash (and watermarks >= 10 persisted).
    let persisted: PersistedServiceState =
        serde_json::from_slice(&std::fs::read(dir.join("control/service-state.json")).unwrap())
            .unwrap();
    assert!(
        !persisted.last_exit_clean,
        "running/crashed state has last_exit_clean=false"
    );

    // Stale sequence replay rejected after service restart.
    let stale = client2
        .call(start_cmd(
            Uuid::new_v4(),
            5,
            &basic_semantic_yaml(),
            "bin-prof",
            "rev-bin",
            1,
            snap.clone(),
        ))
        .await;
    assert_eq!(
        stale.error.map(|e| e.code),
        Some(ServiceErrorCode::StaleOperation)
    );

    // Original operation_id replay returns original recorded StartCoreResult (idempotency journal persisted).
    let replay = client2.call(start_command).await.into_result().unwrap();
    match replay {
        ServiceResult::StartCore(r) => {
            assert_eq!(
                r.core_generation, g1,
                "journal replay returns recorded original result"
            );
            assert_eq!(r.config_generation, c1);
        }
        _ => panic!("expected replayed StartCore"),
    }

    // Core still serves requests via IPC after recovery.
    let ver = client2
        .call(core_req_cmd(
            Uuid::new_v4(),
            30,
            g2,
            CoreMethod::Get,
            "/version",
            "",
            None,
        ))
        .await
        .into_result()
        .unwrap();
    match ver {
        ServiceResult::CoreRequest(r) => assert_eq!(r.status, 200),
        _ => panic!(),
    }

    // Explicit stop_core writes desired_running=false; killing and restarting service must stay stopped.
    let stop = client2
        .call(ServiceCommand::StopCore {
            operation_id: Uuid::new_v4(),
            op_seq: 40,
        })
        .await;
    assert!(stop.error.is_none());
    assert!(!process_is_running(s_pid2));
    let _ = ports2;
    drop(client2);
    svc2.kill_hard().await;

    let mut svc3 = BinProc::spawn(&dir, &pipe_name, &core).await;
    let mut client3 = PipeTestClient::connect(&pipe_name).await.unwrap();
    let st3 = client3
        .call(ServiceCommand::Status { operation_id: None })
        .await
        .into_result()
        .unwrap();
    match st3 {
        ServiceResult::Status(s) => {
            assert_eq!(s.state, ServiceCoreState::Stopped);
            assert!(!s.desired_running);
        }
        _ => panic!(),
    }
    let _ = Value::Null;
    drop(client3);
    svc3.kill_hard().await;
}

fn recovery_loopback_opts(dir: &std::path::Path, pipe: &str) -> service_host::HostOptions {
    let core = common::workspace_core_path().unwrap();
    let mut o = service_host::HostOptions::for_testing(dir, core, pipe, common::test_sid())
        .with_force_tun(false);
    o.startup_timeout = Duration::from_secs(12);
    o.verify_timeout = Duration::from_secs(6);
    o
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exhausted_manual_restart_publishes_terminal_crashed_and_clears_desired() {
    use service_host::ServiceHost;
    use service_ipc::ServiceRequest;
    use std::sync::atomic::Ordering;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let mut opts = recovery_loopback_opts(&dir, &unique_pipe_name("rexhaust"));
    opts.max_port_attempts = 3;
    let hooks = opts.fault_hooks.clone();
    let host = ServiceHost::open(opts).await.unwrap();

    let ports = free_ports(2);
    let started = host
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "p",
            "r",
            1,
            core_snapshot(ports[0], ports[1]),
        )))
        .await
        .into_result()
        .expect("start ok");
    assert!(matches!(started, ServiceResult::StartCore(_)));
    let old_pid = host.status().pid.unwrap();
    assert!(host.desired_running());

    hooks.fail_lkg_launch_attempts.store(20, Ordering::SeqCst);
    let res = host
        .handle_request(ServiceRequest::new(ServiceCommand::RestartCore {
            operation_id: Uuid::new_v4(),
            op_seq: 2,
        }))
        .await;
    assert!(res.error.is_some() && res.result.is_none());

    for check in 0..2 {
        let st = host.status();
        assert_eq!(st.state, ServiceCoreState::Crashed);
        assert!(st.last_error.as_deref().is_some_and(|e| !e.is_empty()));
        assert!(!st.desired_running);
        assert!(!host.desired_running());
        assert!(st.pid.is_none() && st.core_generation.is_none());
        assert!(!process_is_running(old_pid));
        if check == 0 {
            tokio::time::sleep(Duration::from_millis(800)).await;
        }
    }
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lkg_recovery_ignores_corrupted_semantic_and_fails_closed_on_tampered_final() {
    use common::core_req_cmd;
    use service_host::ServiceHost;
    use service_ipc::{CoreMethod, ServiceRequest, ServiceStatus};

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);

    let host1 = ServiceHost::open(recovery_loopback_opts(&dir, &unique_pipe_name("lkg-orig")))
        .await
        .unwrap();
    let started = host1
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "p",
            "r1",
            1,
            snap.clone(),
        )))
        .await
        .into_result()
        .unwrap();
    let (g1, c1) = match started {
        ServiceResult::StartCore(r) => (r.core_generation, r.config_generation),
        _ => unreachable!(),
    };
    let orig_sha = host1.status().active_config_sha256.clone().unwrap();
    host1.shutdown_for_service_stop().await.unwrap();
    assert!(host1.desired_running());

    let cand_file = dir
        .join("runtime")
        .join("candidates")
        .join(format!("{c1}.yaml"));
    assert!(cand_file.exists());
    std::fs::write(
        &cand_file,
        "proxy-groups:\n  - name: CorruptedGroup\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,CorruptedGroup\n",
    )
    .unwrap();

    let host2 = ServiceHost::open(recovery_loopback_opts(&dir, &unique_pipe_name("lkg-rec")))
        .await
        .unwrap();
    let st2 = host2.status();
    assert_eq!(st2.state, ServiceCoreState::Running);
    assert_eq!(st2.active_config_generation, Some(c1));
    assert_eq!(st2.active_config_sha256.as_deref(), Some(orig_sha.as_str()));

    let g2 = st2.core_generation.unwrap();
    let proxies = host2
        .handle_request(ServiceRequest::new(core_req_cmd(
            Uuid::new_v4(),
            2,
            g2,
            CoreMethod::Get,
            "/proxies",
            "",
            None,
        )))
        .await
        .into_result()
        .unwrap();
    match proxies {
        ServiceResult::CoreRequest(r) => {
            let text = r.body.unwrap().to_string();
            assert!(text.contains("SelectGroup"));
            assert!(!text.contains("CorruptedGroup"));
        }
        _ => panic!(),
    }
    host2.shutdown_for_service_stop().await.unwrap();

    let gen_file = dir
        .join("runtime")
        .join("generations")
        .join(format!("{c1}.yaml"));
    let mut tampered = std::fs::read_to_string(&gen_file).unwrap();
    tampered = tampered.replace("SelectGroup", "TamperedGroup");
    std::fs::write(&gen_file, tampered).unwrap();

    let host3 = ServiceHost::open(recovery_loopback_opts(
        &dir,
        &unique_pipe_name("lkg-tamper"),
    ))
    .await
    .unwrap();
    let st3: ServiceStatus = host3.status();
    assert_ne!(st3.state, ServiceCoreState::Running);
    assert!(st3.pid.is_none());
    assert!(!host3.desired_running());
    host3.shutdown_for_service_stop().await.unwrap();
    let _ = g1;
}
