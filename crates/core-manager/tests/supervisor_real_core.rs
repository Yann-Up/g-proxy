// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Duration;

use core_api::GenerationFilter;
use core_manager::paths::GPUI_PROXY_HOME_ENV;
use core_manager::settings::SettingsStore;
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEventKind, CoreState, CoreSupervisor, SupervisorOptions,
};
use core_manager::transaction::{OperationStatus, RuntimeStore};
use core_manager::{AppPaths, AppSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener as TokioTcpListener;
use uuid::Uuid;

fn workspace_core_path() -> Option<PathBuf> {
    for var in ["GPUI_PROXY_TEST_CORE", "GPUI_PROXY_TEST_CORE_PATH"] {
        if let Some(p) = std::env::var_os(var).filter(|s| !s.is_empty()) {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .join("resources/core/mihomo.exe");
    candidate.is_file().then_some(candidate)
}

async fn http_get_via(connect_port: u16, target: &str) -> (u16, String) {
    let fut = async {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", connect_port))
            .await
            .expect("connect loopback HTTP target");
        let authority = target
            .strip_prefix("http://")
            .and_then(|rest| rest.split('/').next())
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1");
        let req =
            format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write HTTP GET");
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .await
            .expect("read HTTP response");
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status: u16 = text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("HTTP status code");
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .expect("HTTP GET timed out")
}

fn free_port() -> u16 {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Mutex, OnceLock};
    static CURSOR: OnceLock<AtomicU32> = OnceLock::new();
    static USED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let cursor = CURSOR.get_or_init(|| {
        let seed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port() as u32;
        AtomicU32::new(20000 + (seed % 20000))
    });
    let used = USED.get_or_init(|| Mutex::new(HashSet::new()));
    loop {
        let n = cursor.fetch_add(1, Ordering::Relaxed);
        let candidate = 10240 + ((n - 10240) % 50000) as u16;
        let mut guard = used.lock().unwrap();
        if guard.contains(&candidate) {
            continue;
        }
        if std::net::TcpListener::bind(("127.0.0.1", candidate)).is_ok() {
            guard.insert(candidate);
            return candidate;
        }
    }
}

fn long_temp_app_paths(dir: &tempfile::TempDir) -> AppPaths {
    let resolved = core_manager::paths::canonical_or_absolute(dir.path()).unwrap();
    AppPaths::new(resolved)
}

fn settings_with_free_ports() -> AppSettings {
    AppSettings {
        mixed_port: free_port(),
        controller_port: free_port(),
        ..AppSettings::default()
    }
}

fn sample_source_yaml() -> String {
    "mode: rule\nallow-lan: false\nexternal-controller: 0.0.0.0:12345\nproxies:\n  - {name: NodeA, type: direct}\n  - {name: NodeB, type: direct}\nproxy-groups:\n  - name: GroupA\n    type: select\n    proxies: [NodeA, NodeB, DIRECT]\n  - name: \"香港 组 🚀\"\n    type: select\n    proxies: [NodeB, NodeA]\nrules:\n  - MATCH,GroupA\n"
        .to_string()
}

fn input_with(source: Option<String>, merge: Option<String>, s: &AppSettings) -> CandidateInput {
    CandidateInput {
        source_yaml: source,
        merge_yaml: merge,
        global_merge_yaml: None,
        settings: s.core_settings_snapshot(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        op_seq: 1,
    }
}

async fn spawn_local_204_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, handle)
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};
    // SAFETY: OpenProcess(SYNCHRONIZE = 0x0010_0000, inherit=false) returns an owned process handle
    // or null (checked below); WaitForSingleObject only borrows it and CloseHandle closes it once.
    unsafe {
        let h = OpenProcess(0x0010_0000, 0, pid);
        if h.is_null() {
            return false;
        }
        let res = WaitForSingleObject(h, 0);
        CloseHandle(h);
        res == WAIT_TIMEOUT
    }
}

#[cfg(not(windows))]
fn process_alive(_pid: u32) -> bool {
    false
}

#[cfg(windows)]
fn terminate_pid(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
    // SAFETY: OpenProcess(PROCESS_TERMINATE, inherit=false) returns an owned handle or null (checked);
    // TerminateProcess only borrows h and CloseHandle closes that exact handle once on non-null paths.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !h.is_null() {
            TerminateProcess(h, 1);
            CloseHandle(h);
        }
    }
}

async fn wait_until<F>(timeout_d: Duration, mut f: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout_d;
    while tokio::time::Instant::now() < deadline {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    f()
}

fn supervisor_options(core: PathBuf, settings: &AppSettings) -> SupervisorOptions {
    SupervisorOptions::new(core, settings.clone()).with_timeouts(
        Duration::from_secs(15),
        Duration::from_millis(100),
        Duration::from_secs(8),
    )
}

#[test]
fn job_helper_child_host() {
    if std::env::var("GPUI_PROXY_JOB_HELPER").ok().as_deref() != Some("1") {
        return;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let core = PathBuf::from(std::env::var("GPUI_PROXY_JOB_HELPER_CORE").unwrap());
        let home = PathBuf::from(std::env::var("GPUI_PROXY_HOME").unwrap());
        let ready_file = PathBuf::from(std::env::var("GPUI_PROXY_JOB_HELPER_READY").unwrap());
        let settings = AppSettings {
            mixed_port: free_port(),
            controller_port: free_port(),
            ..AppSettings::default()
        };
        let paths = AppPaths::new(&home);
        let mut opts = supervisor_options(core, &settings).with_auto_restart(false);
        opts.max_port_attempts = 3;
        let supervisor = CoreSupervisor::new(paths, opts).unwrap();
        let st = supervisor
            .start(input_with(Some(sample_source_yaml()), None, &settings))
            .await
            .unwrap();
        let body = serde_json::json!({
            "core_pid": st.pid.unwrap(),
            "core_generation": st.last_core_generation,
            "mixed_port": st.mixed_port.unwrap(),
        });
        std::fs::write(&ready_file, serde_json::to_vec(&body).unwrap()).unwrap();
        tokio::time::sleep(Duration::from_secs(600)).await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_switch_delay_hot_reload_failure_preservation_and_restart() {
    let Some(core) = workspace_core_path() else {
        eprintln!("skipping: mihomo binary not found");
        return;
    };
    let home = tempfile::tempdir().unwrap();
    let paths = long_temp_app_paths(&home);
    let settings = settings_with_free_ports();
    let mut opts = supervisor_options(core, &settings);
    opts.auto_restart = false;
    let supervisor = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st = supervisor
        .start(input_with(Some(sample_source_yaml()), None, &settings))
        .await
        .expect("core starts healthy");
    assert!(matches!(st.state, CoreState::Running { .. }));
    let core_gen_1 = st.last_core_generation.clone().unwrap();
    let pid_1 = st.pid.unwrap();
    assert!(process_alive(pid_1));
    let mut apply_settings = settings.clone();
    apply_settings.mixed_port = st.mixed_port.unwrap();
    apply_settings.controller_port = st.controller_port.unwrap();

    // Forced loopback controller and injected secret on disk; source external-controller ignored.
    let runtime_store = RuntimeStore::from_paths(paths.clone());
    let active_gen = st.active_config_generation.clone().unwrap();
    let gen_path = runtime_store.generation_path(&active_gen).unwrap();
    let gen_text = std::fs::read_to_string(&gen_path).unwrap();
    assert!(gen_text.contains(&format!("127.0.0.1:{}", st.controller_port.unwrap())));
    assert!(!gen_text.contains("0.0.0.0:12345"));
    assert!(gen_text.contains(&settings.controller_secret));

    // Unauthorized direct call without bearer token rejected by real mihomo.
    let (unauth_status, _) = http_get_via(st.controller_port.unwrap(), "/version").await;
    assert_eq!(unauth_status, 401);

    let (local_port, http_task) = spawn_local_204_server().await;
    let test_url = format!("http://127.0.0.1:{local_port}/generate_204");

    // Switch node on Unicode/emoji group and verify readback.
    let switched = supervisor
        .switch_node("香港 组 🚀", "NodeA")
        .await
        .expect("switch node with unicode/emoji group");
    assert_eq!(switched.core_generation.to_string(), core_gen_1);
    assert_eq!(
        switched.proxies.proxies["香港 组 🚀"].now.as_deref(),
        Some("NodeA")
    );

    // Switch on main GroupA and run delay test.
    let switched = supervisor.switch_node("GroupA", "NodeB").await.unwrap();
    assert_eq!(
        switched.proxies.proxies["GroupA"].now.as_deref(),
        Some("NodeB")
    );
    let delay = supervisor
        .delay_test("NodeB", &test_url, 5000)
        .await
        .expect("delay test against local loopback 204");
    assert_eq!(delay.core_generation.to_string(), core_gen_1);
    assert!(delay.usable, "expected usable delay, got {delay:?}");
    assert!(delay.delay_ms < 5000);

    // Real proxy data path: HTTP GET through mihomo mixed-port reaches upstream server.
    let proxy_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_clone = proxy_hits.clone();
    let upstream_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = upstream_listener.accept().await else {
                break;
            };
            let h = hits_clone.clone();
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b).await;
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nproxied-ok").await;
                let _ = s.shutdown().await;
            });
        }
    });
    let (proxy_status, proxy_body) = http_get_via(
        st.mixed_port.unwrap(),
        &format!("http://127.0.0.1:{upstream_port}/via-proxy"),
    )
    .await;
    assert_eq!(proxy_status, 200);
    assert_eq!(proxy_body, "proxied-ok");
    assert!(proxy_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    upstream_task.abort();

    // Hot reload via merge changes config_generation while keeping core_generation.
    let merged = supervisor
        .apply(input_with(
            Some(sample_source_yaml()),
            Some("append-rules:\n  - DOMAIN-SUFFIX,example.test,NodeB\n".to_string()),
            &apply_settings,
        ))
        .await
        .expect("hot reload commits");
    let config_gen_2 = merged.active_config_generation.clone().unwrap();
    assert_ne!(config_gen_2, active_gen);
    assert_eq!(
        merged.last_core_generation.as_deref(),
        Some(&core_gen_1[..])
    );
    assert!(runtime_store.generation_path(&active_gen).unwrap().exists());

    // Invalid static reference fails in Prepare; active file & hash unchanged, core still healthy.
    let active_bytes_before =
        std::fs::read(runtime_store.generation_path(&config_gen_2).unwrap()).unwrap();
    let bad_ref = sample_source_yaml().replace("proxies: [NodeB, NodeA]", "proxies: [NoSuchNode]");
    let err = supervisor
        .apply(input_with(Some(bad_ref), None, &apply_settings))
        .await
        .unwrap_err();
    assert!(!err.to_string().contains(&settings.controller_secret));
    let state_after_bad = runtime_store.load_state().unwrap();
    assert_eq!(
        state_after_bad.active_config_generation.as_deref(),
        Some(&config_gen_2[..])
    );
    assert!(state_after_bad.pending.is_none());
    assert_eq!(
        std::fs::read(runtime_store.generation_path(&config_gen_2).unwrap()).unwrap(),
        active_bytes_before
    );

    // Rule target unknown passes static checks but mihomo rejects PUT /configs (non-2xx Reject branch).
    let bad_rule_source =
        sample_source_yaml().replace("MATCH,GroupA", "MATCH,DefinitelyMissingPolicy");
    let err2 = supervisor
        .apply(input_with(Some(bad_rule_source), None, &apply_settings))
        .await
        .unwrap_err();
    assert!(!err2.to_string().contains(&settings.controller_secret));
    let state_after_reject = runtime_store.load_state().unwrap();
    assert_eq!(
        state_after_reject.active_config_generation.as_deref(),
        Some(&config_gen_2[..])
    );
    assert!(state_after_reject.pending.is_none());
    assert_eq!(
        state_after_reject.last_operation.as_ref().unwrap().status,
        OperationStatus::Rejected
    );
    assert_eq!(
        std::fs::read(runtime_store.generation_path(&config_gen_2).unwrap()).unwrap(),
        active_bytes_before
    );
    assert!(matches!(
        supervisor.status().state,
        CoreState::Running { .. }
    ));
    assert!(process_alive(pid_1));

    // Mode change via candidate works and commits settings.
    let mut direct_input = input_with(Some(sample_source_yaml()), None, &apply_settings);
    direct_input.settings.mode = "global".to_string();
    let mode_st = supervisor.apply(direct_input).await.unwrap();
    assert_eq!(
        mode_st.last_core_generation.as_deref(),
        Some(&core_gen_1[..])
    );
    assert_ne!(mode_st.active_config_generation, Some(config_gen_2.clone()));
    assert_eq!(
        SettingsStore::new(home.path()).load().unwrap().mode,
        "global"
    );

    // Restart replaces core_generation with a fresh one, keeps committed last-known-good config.
    let restarted = supervisor.restart().await.expect("restart works");
    assert!(matches!(restarted.state, CoreState::Running { .. }));
    assert_ne!(
        restarted.last_core_generation.as_deref(),
        Some(&core_gen_1[..])
    );
    assert_ne!(restarted.pid, Some(pid_1));
    assert!(
        !process_alive(pid_1),
        "old core process was killed and waited"
    );
    assert_eq!(
        restarted.active_config_generation,
        mode_st.active_config_generation
    );
    let store_state = runtime_store.load_state().unwrap();
    assert_eq!(
        restarted.active_config_generation,
        store_state.active_config_generation
    );
    assert!(runtime_store.active_generation_path().unwrap().is_some());

    let before_stop_gen = restarted.last_core_generation.clone().unwrap();
    let stopped = supervisor.stop().await.unwrap();
    assert_eq!(stopped.state, CoreState::Stopped);
    assert!(stopped.pid.is_none());
    assert_eq!(
        stopped.last_core_generation.as_deref(),
        Some(&before_stop_gen[..])
    );
    assert!(!process_alive(restarted.pid.unwrap_or(0)));

    // Restart from stopped works using committed active, then shutdown.
    let restarted2 = supervisor.restart().await.unwrap();
    assert!(restarted2.pid.is_some());
    let pid2 = restarted2.pid.unwrap();
    supervisor.shutdown().await.unwrap();
    assert!(
        !process_alive(pid2),
        "shutdown killed core before returning"
    );
    http_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slash_and_plus_names_encoded_on_real_core() {
    let Some(core) = workspace_core_path() else {
        eprintln!("skipping: mihomo binary not found");
        return;
    };
    let home = tempfile::tempdir().unwrap();
    let paths = long_temp_app_paths(&home);
    let settings = settings_with_free_ports();
    let supervisor = CoreSupervisor::new(
        paths,
        supervisor_options(core, &settings).with_auto_restart(false),
    )
    .unwrap();

    let yaml = "proxies:\n  - {name: \"plus+node\", type: direct}\n  - {name: \"slash/node+1\", type: direct}\nproxy-groups:\n  - {name: \"Group/Slash + Test\", type: select, proxies: [\"plus+node\", \"slash/node+1\"]}\nrules:\n  - MATCH,Group/Slash + Test\n".to_string();
    supervisor
        .start(input_with(Some(yaml), None, &settings))
        .await
        .expect("start core with slash/plus names");

    let switched = supervisor
        .switch_node("Group/Slash + Test", "slash/node+1")
        .await
        .expect("real mihomo routes %2F and %2B path segments");
    assert_eq!(
        switched.proxies.proxies["Group/Slash + Test"]
            .now
            .as_deref(),
        Some("slash/node+1")
    );

    let (local_port, http_task) = spawn_local_204_server().await;
    let delay = supervisor
        .delay_test(
            "slash/node+1",
            &format!("http://127.0.0.1:{local_port}/generate_204"),
            5000,
        )
        .await
        .expect("delay test for node name containing slash and plus");
    assert!(delay.usable);
    http_task.abort();
    supervisor.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_stop_cancels_inflight_start_and_leaves_no_orphan_core() {
    let Some(core) = workspace_core_path() else {
        eprintln!("skipping: mihomo binary not found");
        return;
    };
    let home = tempfile::tempdir().unwrap();
    let paths = long_temp_app_paths(&home);
    let settings = settings_with_free_ports();
    let mut opts = supervisor_options(core, &settings).with_auto_restart(false);
    opts.max_port_attempts = 10;
    let supervisor = CoreSupervisor::new(paths.clone(), opts).unwrap();

    for round in 0..3 {
        let start_fut = supervisor.start(input_with(Some(sample_source_yaml()), None, &settings));
        let stop_fut = async {
            tokio::time::sleep(Duration::from_millis(round * 15)).await;
            supervisor.stop().await
        };
        let (start_res, stop_res) = tokio::join!(start_fut, stop_fut);
        let _ = start_res;
        stop_res.expect("stop command succeeds");
        let st = supervisor.status();
        assert_eq!(
            st.state,
            CoreState::Stopped,
            "final state after concurrent Stop must be Stopped: {st:?}"
        );
        if let Some(pid) = st.pid {
            assert!(!process_alive(pid));
        }
        // Committed active pointer is never left dangling on a missing file.
        if st.active_config_generation.is_some() {
            assert!(
                RuntimeStore::from_paths(paths.clone())
                    .active_generation_path()
                    .unwrap()
                    .is_some()
            );
        }
    }

    // A subsequent clean start succeeds and runs without orphans after shutdown.
    let final_st = supervisor
        .start(input_with(Some(sample_source_yaml()), None, &settings))
        .await
        .unwrap();
    let final_pid = final_st.pid.unwrap();
    assert!(process_alive(final_pid));
    supervisor.shutdown().await.unwrap();
    assert!(!process_alive(final_pid));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_retry_avoids_occupied_ports_without_touching_occupier() {
    let Some(core) = workspace_core_path() else {
        eprintln!("skipping: mihomo binary not found");
        return;
    };
    let home = tempfile::tempdir().unwrap();
    let paths = long_temp_app_paths(&home);
    let mut settings = settings_with_free_ports();
    let occupied_ctrl = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied_ctrl.local_addr().unwrap().port();
    settings.controller_port = occupied_port;

    let opts = supervisor_options(core, &settings).with_auto_restart(false);
    let supervisor = CoreSupervisor::new(paths.clone(), opts).unwrap();
    let st = supervisor
        .start(input_with(Some(sample_source_yaml()), None, &settings))
        .await
        .expect("starts on alternate controller port");
    assert_ne!(st.controller_port.unwrap(), occupied_port);
    assert_eq!(occupied_ctrl.local_addr().unwrap().port(), occupied_port);
    // Occupier still holds its listener (we did not kill or steal it).
    assert!(
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .is_ok()
    );
    assert!(!core_manager::ports::is_port_bindable(
        st.controller_port.unwrap()
    ));

    let first_actual_mixed = st.mixed_port.unwrap();
    let first_actual_ctrl = st.controller_port.unwrap();
    let first_config_gen = st.active_config_generation.clone().unwrap();
    let first_core_gen = st.last_core_generation.clone().unwrap();

    supervisor.stop().await.unwrap();
    // Now occupy BOTH previously committed actual ports with external listeners, then restart.
    let block_mixed = TcpListener::bind(("127.0.0.1", first_actual_mixed)).unwrap();
    let block_ctrl = TcpListener::bind(("127.0.0.1", first_actual_ctrl)).unwrap();

    let restarted = supervisor
        .restart()
        .await
        .expect("restart with port conflict retries ports");
    assert_ne!(restarted.mixed_port, Some(first_actual_mixed));
    assert_ne!(restarted.controller_port, Some(first_actual_ctrl));
    assert_ne!(
        restarted.controller_port.unwrap(),
        restarted.mixed_port.unwrap()
    );
    assert!(restarted.controller_port.unwrap() >= 1024);
    assert_ne!(restarted.active_config_generation, Some(first_config_gen));
    assert_ne!(restarted.last_core_generation, Some(first_core_gen));

    drop(block_mixed);
    drop(block_ctrl);
    supervisor.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_crash_auto_restarts_with_new_generation_and_filters_old_events() {
    let Some(core) = workspace_core_path() else {
        eprintln!("skipping: mihomo binary not found");
        return;
    };
    let home = tempfile::tempdir().unwrap();
    let paths = long_temp_app_paths(&home);
    let settings = settings_with_free_ports();
    let mut opts = supervisor_options(core, &settings);
    opts.auto_restart = true;
    opts.restart_backoffs = vec![Duration::from_millis(200), Duration::from_millis(300)];
    opts.max_restarts_per_minute = 5;
    let supervisor = CoreSupervisor::new(paths.clone(), opts).unwrap();
    let events_rx = supervisor.events();

    let st = supervisor
        .start(input_with(Some(sample_source_yaml()), None, &settings))
        .await
        .unwrap();
    let old_gen_str = st.last_core_generation.clone().unwrap();
    let old_gen_uuid: Uuid = old_gen_str.parse().unwrap();
    let old_pid = st.pid.unwrap();

    terminate_pid(old_pid);

    let recovered = wait_until(Duration::from_secs(20), || {
        let s = supervisor.status();
        matches!(s.state, CoreState::Running { .. })
            && s.last_core_generation.as_deref() != Some(old_gen_str.as_str())
            && s.pid != Some(old_pid)
    })
    .await;
    assert!(
        recovered,
        "expected auto-restart into Running with new generation, got {:?}",
        supervisor.status()
    );
    let after = supervisor.status();
    assert_ne!(
        after.last_core_generation.as_deref(),
        Some(&old_gen_str[..])
    );
    assert_ne!(after.active_config_generation, None);
    assert!(!process_alive(old_pid));
    assert!(process_alive(after.pid.unwrap()));

    // Collect events and apply GenerationFilter: old core_generation events never modify new state.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut saw_old_exit = false;
    let mut saw_new_started = false;
    let mut filter = GenerationFilter::new(Some(old_gen_uuid));
    let new_gen_uuid: Uuid = after.last_core_generation.clone().unwrap().parse().unwrap();
    filter.set_current(Some(new_gen_uuid));
    while let Ok(ev) = events_rx.try_recv() {
        if ev.core_generation == old_gen_uuid
            && matches!(ev.kind, CoreRuntimeEventKind::Exited { .. })
        {
            saw_old_exit = true;
        }
        if ev.core_generation == new_gen_uuid
            && matches!(ev.kind, CoreRuntimeEventKind::Started { .. })
        {
            saw_new_started = true;
        }
        if filter.accepts(ev.core_generation) {
            assert_eq!(
                ev.core_generation, new_gen_uuid,
                "filter leaked old generation event"
            );
        }
        assert_ne!(ev.core_generation, Uuid::nil());
    }
    assert!(
        saw_old_exit,
        "expected tagged Exited event from old core_generation"
    );
    assert!(
        saw_new_started,
        "expected Started event tagged with new core_generation"
    );

    supervisor.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_bootstrap_config_failure_enters_crashed_without_fabricating_active() {
    let Some(core) = workspace_core_path() else {
        eprintln!("skipping: mihomo binary not found");
        return;
    };
    let home = tempfile::tempdir().unwrap();
    let paths = long_temp_app_paths(&home);
    let settings = settings_with_free_ports();
    let supervisor = CoreSupervisor::new(
        paths.clone(),
        supervisor_options(core.clone(), &settings).with_auto_restart(false),
    )
    .unwrap();

    let bad_for_mihomo = sample_source_yaml().replace("MATCH,GroupA", "MATCH,NoSuchGroup");
    let err = supervisor
        .start(input_with(Some(bad_for_mihomo), None, &settings))
        .await
        .unwrap_err();
    assert!(!err.to_string().contains(&settings.controller_secret));
    assert!(!err.to_string().contains("password"));

    let st = supervisor.status();
    assert!(
        matches!(st.state, CoreState::Crashed { .. }),
        "expected Crashed, got {st:?}"
    );
    assert!(st.pid.is_none());
    let store = RuntimeStore::from_paths(paths.clone());
    let state = store.load_state().unwrap();
    assert_eq!(
        state.active_config_generation, None,
        "no LKG existed; must stay None"
    );
    let pending = state
        .pending
        .as_ref()
        .expect("pending retained with recovery_error");
    assert!(pending.recovery_error.is_some());

    // Second start on same home recovers stale pending and starts a valid config.
    let good = supervisor
        .start(input_with(Some(sample_source_yaml()), None, &settings))
        .await
        .expect("start after bootstrap crash succeeds");
    assert!(good.active_config_generation.is_some());
    assert!(store.load_state().unwrap().pending.is_none());
    supervisor.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn job_kill_on_close_terminates_core_when_host_process_is_killed() {
    let Some(core) = workspace_core_path() else {
        eprintln!("skipping: mihomo binary not found");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("helper-home");
    let ready_file = root.path().join("ready.json");
    let exe = std::env::current_exe().unwrap();

    let child = std::process::Command::new(exe)
        .arg("--exact")
        .arg("job_helper_child_host")
        .arg("--nocapture")
        .env("GPUI_PROXY_JOB_HELPER", "1")
        .env("GPUI_PROXY_JOB_HELPER_CORE", &core)
        .env(GPUI_PROXY_HOME_ENV, &home)
        .env("GPUI_PROXY_JOB_HELPER_READY", &ready_file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    struct HelperGuard(std::process::Child);
    impl Drop for HelperGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut helper_guard = HelperGuard(child);

    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    while !ready_file.exists() && tokio::time::Instant::now() < ready_deadline {
        if let Some(status) = helper_guard.0.try_wait().unwrap() {
            panic!("helper exited before ready: {status}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready_file.exists(), "helper did not become ready in time");
    let ready: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&ready_file).unwrap()).unwrap();
    let core_pid = ready["core_pid"].as_u64().unwrap() as u32;
    assert!(process_alive(core_pid));

    // Force-kill the host process without running its destructors: OS closes last Job handle.
    helper_guard.0.kill().unwrap();
    helper_guard.0.wait().unwrap();

    let exited = wait_until(Duration::from_secs(10), || !process_alive(core_pid)).await;
    assert!(
        exited,
        "mihomo {core_pid} survived UI host kill despite KILL_ON_JOB_CLOSE job"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relative_home_loads_geoip_and_core_becomes_healthy() {
    let Some(core) = workspace_core_path() else {
        eprintln!("skipping: mihomo binary not found");
        return;
    };
    let bundled_geoip = core
        .parent()
        .expect("core path has parent")
        .join("geoip.metadb");
    assert!(
        bundled_geoip.is_file(),
        "bundled geoip.metadb must exist next to mihomo at {}",
        bundled_geoip.display()
    );
    let bundled_geoip_len = std::fs::metadata(&bundled_geoip).unwrap().len();

    let cwd = std::env::current_dir().unwrap();
    let home_tempdir = tempfile::Builder::new()
        .prefix("rel-geo-")
        .tempdir_in(&cwd)
        .unwrap();
    let relative_home = home_tempdir
        .path()
        .strip_prefix(&cwd)
        .expect("temp home is inside cwd")
        .to_path_buf();
    let absolute_home = cwd.join(&relative_home);
    assert!(relative_home.is_relative());
    std::fs::create_dir_all(&absolute_home).unwrap();
    let canonical_home = std::fs::canonicalize(&absolute_home).unwrap();

    let previous_home_env = std::env::var_os(GPUI_PROXY_HOME_ENV);
    // SAFETY: key is a fixed ASCII literal and relative_home is a canonical temp subpath with no NUL;
    // previous_home_env is saved above and restored on both the early-error and normal exit paths.
    unsafe {
        std::env::set_var(GPUI_PROXY_HOME_ENV, &relative_home);
    }
    let paths = AppPaths::from_env().unwrap();
    let settings = settings_with_free_ports();
    let mut opts = supervisor_options(core.clone(), &settings).with_auto_restart(false);
    opts.max_port_attempts = 2;
    let supervisor = match CoreSupervisor::new(paths.clone(), opts) {
        Ok(s) => s,
        Err(e) => {
            // SAFETY: restores the exact previous OsString value (or removes the key) for a fixed
            // ASCII environment variable after supervisor construction failed before spawning work.
            unsafe {
                match &previous_home_env {
                    Some(v) => std::env::set_var(GPUI_PROXY_HOME_ENV, v),
                    None => std::env::remove_var(GPUI_PROXY_HOME_ENV),
                }
            }
            let _ = std::fs::remove_dir_all(&canonical_home);
            panic!("failed to construct supervisor: {e}");
        }
    };
    let sup_for_body = supervisor.clone();
    let paths_for_body = paths.clone();

    let body = tokio::spawn(async move {
        let source = "mode: rule\nallow-lan: false\nproxies:\n  - {name: NodeA, type: direct}\nproxy-groups:\n  - name: GroupA\n    type: select\n    proxies: [NodeA, DIRECT]\nrules:\n  - GEOIP,US,DIRECT\n  - GEOIP,CN,GroupA\n  - MATCH,GroupA\n".to_string();
        let st = sup_for_body
            .start(input_with(Some(source), None, &settings))
            .await
            .map_err(|e| format!("core failed to start from relative home: {e}"))?;
        if !matches!(st.state, CoreState::Running { .. }) {
            return Err(format!("core not running from relative home: {st:?}"));
        }
        if !process_alive(st.pid.expect("running pid")) {
            return Err("core pid not alive after start".to_string());
        }
        let data_geoip = paths_for_body.core_data_dir().join("geoip.metadb");
        if !data_geoip.is_file() {
            return Err(format!(
                "supervisor did not place geoip.metadb in core data dir: {}",
                data_geoip.display()
            ));
        }
        let data_geoip_len = std::fs::metadata(&data_geoip)
            .map_err(|e| format!("stat copied geoip.metadb failed: {e}"))?
            .len();
        if data_geoip_len != bundled_geoip_len {
            return Err(format!(
                "copied geoip.metadb size {data_geoip_len} != bundled size {bundled_geoip_len}"
            ));
        }
        let ctrl_port = st
            .controller_port
            .ok_or_else(|| "missing controller port".to_string())?;
        let transport =
            core_api::LocalTransport::new(ctrl_port, settings.controller_secret.clone())
                .map_err(|e| format!("controller transport failed: {e}"))?;
        let rules = transport
            .rules()
            .await
            .map_err(|e| format!("GET /rules failed: {e}"))?;
        let geoip_rules = rules
            .rules
            .iter()
            .filter(|r| r.rule_type.eq_ignore_ascii_case("GeoIP"))
            .count();
        if geoip_rules < 2 {
            return Err(format!(
                "expected GeoIP rules active in core, got {rules:?}"
            ));
        }
        Ok(st)
    });

    let joined = body.await;
    let _ = supervisor.stop().await;
    let _ = supervisor.shutdown().await;
    // SAFETY: restores the exact previous OsString value (or removes the key) for a fixed ASCII
    // environment variable after supervisor stop/shutdown and body task completion above.
    unsafe {
        match &previous_home_env {
            Some(v) => std::env::set_var(GPUI_PROXY_HOME_ENV, v),
            None => std::env::remove_var(GPUI_PROXY_HOME_ENV),
        }
    }
    let mut remove_err = None;
    for _ in 0..20 {
        match std::fs::remove_dir_all(&canonical_home) {
            Ok(()) => {
                remove_err = None;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                remove_err = None;
                break;
            }
            Err(e) => {
                remove_err = Some(e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    assert!(
        remove_err.is_none(),
        "relative GPUI_PROXY_HOME cleanup failed: {remove_err:?}"
    );
    assert!(
        !canonical_home.exists(),
        "isolated GPUI_PROXY_HOME must be removed"
    );
    let status = match joined {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => panic!("{e}"),
        Err(join_err) if join_err.is_panic() => std::panic::resume_unwind(join_err.into_panic()),
        Err(join_err) => panic!("relative-home core task cancelled: {join_err}"),
    };
    assert!(paths.root().is_absolute());
    assert_eq!(paths.root(), cwd.join(&relative_home).as_path());
    assert!(paths.core_data_dir().is_absolute());
    assert!(paths.generations_dir().is_absolute());
    let pid = status.pid.expect("running pid");
    assert!(
        !process_alive(pid),
        "core process {pid} still alive after shutdown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_core_mixed_port_only_apply_keeps_controller_endpoint() {
    let Some(core) = workspace_core_path() else {
        eprintln!("skipping: mihomo binary not found");
        return;
    };
    let home = tempfile::tempdir().unwrap();
    let paths = long_temp_app_paths(&home);
    let settings = settings_with_free_ports();
    let mut opts = supervisor_options(core, &settings).with_auto_restart(false);
    opts.verify_timeout = Duration::from_secs(8);
    let supervisor = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st0 = supervisor
        .start(input_with(Some(sample_source_yaml()), None, &settings))
        .await
        .expect("initial start");
    let mixed0 = st0.mixed_port.unwrap();
    let ctrl0 = st0.controller_port.unwrap();
    let pid0 = st0.pid.unwrap();
    let core_gen0 = st0.last_core_generation.clone().unwrap();

    let mut new_mixed = free_port();
    while new_mixed == ctrl0 || new_mixed == mixed0 {
        new_mixed = free_port();
    }

    let mut input = input_with(Some(sample_source_yaml()), None, &settings);
    input.settings.mixed_port = new_mixed;
    input.settings.controller_port = ctrl0;

    let st1 = supervisor
        .apply(input)
        .await
        .expect("mixed-port-only hot Apply succeeds");
    assert!(matches!(st1.state, CoreState::Running { .. }));
    assert_eq!(
        st1.last_core_generation.as_deref(),
        Some(&core_gen0[..]),
        "same core_generation reused"
    );
    assert_eq!(
        st1.pid,
        Some(pid0),
        "same child process reused on hot reload"
    );
    assert_eq!(
        st1.controller_port,
        Some(ctrl0),
        "mixed-port-only hot Apply must NOT change controller port"
    );
    assert_eq!(st1.mixed_port, Some(new_mixed));

    // Controller still reachable on original port through supervisor transport and fresh client.
    let switched = supervisor
        .switch_node("GroupA", "NodeB")
        .await
        .expect("switch after mixed-port Apply");
    assert_eq!(switched.core_generation.to_string(), core_gen0);
    let direct_ctrl_client =
        core_api::LocalTransport::new(ctrl0, settings.controller_secret.clone()).unwrap();
    let cfg = direct_ctrl_client.configs().await.unwrap();
    assert_eq!(cfg.mixed_port, new_mixed);
    let rules = direct_ctrl_client
        .rules()
        .await
        .expect("real mihomo GET /rules decodes");
    assert!(!rules.rules.is_empty());
    assert_eq!(cfg.mode, "rule");

    // Real traffic through NEW mixed port works; old mixed port is released.
    let upstream = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = upstream.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                let _ = s.shutdown().await;
            });
        }
    });
    let (proxy_status, _) = http_get_via(
        new_mixed,
        &format!("http://127.0.0.1:{upstream_port}/after-mixed-change"),
    )
    .await;
    assert_eq!(proxy_status, 204);
    upstream_task.abort();

    let store = RuntimeStore::from_paths(paths.clone());
    let state = store.load_state().unwrap();
    let meta = state.committed_metadata.unwrap();
    assert_eq!(meta.actual_controller_port, ctrl0);
    assert_eq!(meta.actual_mixed_port, new_mixed);
    let persisted = SettingsStore::new(home.path()).load().unwrap();
    assert_eq!(persisted.controller_port, ctrl0);
    assert_eq!(persisted.mixed_port, new_mixed);

    supervisor.shutdown().await.unwrap();
    assert!(!process_alive(pid0));
}
