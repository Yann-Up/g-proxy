//! Regressions for metadata host ownership, crash/cancel state machine, and non-blocking delay tests.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use core_manager::ports::PortError;
use core_manager::settings::SettingsStore;
use core_manager::supervisor::{CandidateInput, CoreState, CoreSupervisor, SupervisorOptions};
use core_manager::transaction::{
    CommittedMetadataHost, PendingOperation, RuntimeStore, reconcile_committed_metadata_for_host,
};
use core_manager::{
    AppPaths, AppSettings, ParseLimits, ProfileKind, ProfileStore, SubscriptionMetadata,
    parse_subscription,
};
use serde_json::{Value, json};

fn fake_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fake-mihomo"))
}

fn free_port() -> u16 {
    use std::sync::atomic::AtomicU32;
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
        let n = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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

fn settings_free() -> AppSettings {
    AppSettings {
        mixed_port: free_port(),
        controller_port: free_port(),
        ..AppSettings::default()
    }
}

fn base_yaml() -> String {
    "mode: rule\nallow-lan: false\nproxies:\n  - {name: A, type: direct}\n  - {name: B, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [A, B]}\nrules:\n  - MATCH,Proxy\n".to_string()
}

fn candidate(s: &AppSettings) -> CandidateInput {
    CandidateInput {
        source_yaml: Some(base_yaml()),
        merge_yaml: None,
        settings: s.core_settings_snapshot(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        op_seq: 1,
    }
}

fn make_options(bin: &Path, s: &AppSettings, verify_ms: u64) -> SupervisorOptions {
    SupervisorOptions::new(bin.to_path_buf(), s.clone())
        .with_auto_restart(false)
        .with_max_port_attempts(3)
        .with_timeouts(
            Duration::from_secs(6),
            Duration::from_millis(50),
            Duration::from_millis(verify_ms),
        )
}

fn write_behavior(paths: &AppPaths, v: &Value) {
    std::fs::create_dir_all(paths.core_data_dir()).unwrap();
    let p = paths.core_data_dir().join("fake-behavior.json");
    std::fs::write(&p, serde_json::to_vec_pretty(v).unwrap()).unwrap();
}

fn spawn_log_pids(paths: &AppPaths) -> Vec<u32> {
    let p = paths.core_data_dir().join("fake-spawns.log");
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .collect()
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

#[cfg(not(windows))]
fn terminate_pid(_pid: u32) {}

async fn wait_until<F>(timeout_d: Duration, mut cond: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout_d;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cond()
}

#[test]
fn next_free_port_result_and_udp_tcp_semantics() {
    let occupied_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = occupied_tcp.local_addr().unwrap().port();
    assert_eq!(
        core_manager::ports::next_free_port(tcp_port, 0, &HashSet::new()).map(|p| p != tcp_port),
        Ok(true)
    );
    let excluded: HashSet<u16> = (1024..=65535).collect();
    assert_eq!(
        core_manager::ports::next_free_port(tcp_port, 0, &excluded),
        Err(PortError::NoAvailablePort {
            preferred: tcp_port
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_metadata_host_never_replays_local_state_into_global_files() {
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let store = ProfileStore::new(home.path());
    let norm = parse_subscription(base_yaml().as_bytes(), &ParseLimits::default()).unwrap();

    let service_profile = uuid::Uuid::new_v4().to_string();
    let local_profile = uuid::Uuid::new_v4().to_string();
    let saved_service = store
        .save_source_revision(
            &service_profile,
            "service-sub",
            ProfileKind::Local,
            None,
            &norm,
            &SubscriptionMetadata::default(),
        )
        .unwrap();
    let saved_local = store
        .save_source_revision(
            &local_profile,
            "local-sub",
            ProfileKind::Local,
            None,
            &norm,
            &SubscriptionMetadata::default(),
        )
        .unwrap();
    store
        .commit_active_revision(&service_profile, &saved_service.source_revision, true)
        .unwrap();

    let settings_store = SettingsStore::new(home.path());
    let mut global_settings = settings_store.load().unwrap();
    global_settings.mode = "global".to_string();
    global_settings.mixed_port = 39101;
    global_settings.controller_port = 39102;
    settings_store.save(&global_settings).unwrap();

    let runtime_store = RuntimeStore::from_paths(paths.clone());
    let (cfg_gen, _, sha) = runtime_store
        .prepare_generation_files("mode: rule\n", b"mode: rule\n")
        .unwrap();
    let mut stale_snap = s.core_settings_snapshot();
    stale_snap.mode = "rule".to_string();
    stale_snap.mixed_port = 38001;
    stale_snap.controller_port = 38002;
    let pending = PendingOperation {
        operation_id: uuid::Uuid::new_v4().to_string(),
        op_seq: 3,
        config_generation: cfg_gen.clone(),
        previous_active: None,
        config_sha256: sha,
        profile_id: Some(local_profile.clone()),
        source_revision: Some(saved_local.source_revision.clone()),
        settings_revision: 3,
        core_settings_snapshot: stale_snap,
        actual_mixed_port: 38001,
        actual_controller_port: 38002,
        merge_hash: None,
        recovery_error: None,
    };
    runtime_store.begin_applying(pending.clone()).unwrap();
    runtime_store.commit_active(&cfg_gen).unwrap();

    let settings_before = std::fs::read(paths.settings_json()).unwrap();
    let profiles_before = std::fs::read(paths.profiles_json()).unwrap();

    assert!(
        !reconcile_committed_metadata_for_host(&paths, CommittedMetadataHost::Service).unwrap()
    );
    assert_eq!(
        std::fs::read(paths.settings_json()).unwrap(),
        settings_before
    );
    assert_eq!(
        std::fs::read(paths.profiles_json()).unwrap(),
        profiles_before
    );

    let sup_service = CoreSupervisor::new(
        paths.clone(),
        make_options(&fake_binary(), &s, 2000).with_metadata_host(CommittedMetadataHost::Service),
    )
    .unwrap();
    sup_service.shutdown().await.unwrap();
    assert_eq!(
        std::fs::read(paths.settings_json()).unwrap(),
        settings_before
    );
    assert_eq!(
        std::fs::read(paths.profiles_json()).unwrap(),
        profiles_before
    );

    let sup_unconfirmed = CoreSupervisor::new(
        paths.clone(),
        make_options(&fake_binary(), &s, 2000).with_reconcile_local_metadata_on_init(false),
    )
    .unwrap();
    sup_unconfirmed.shutdown().await.unwrap();
    assert_eq!(
        std::fs::read(paths.settings_json()).unwrap(),
        settings_before
    );
    assert_eq!(
        std::fs::read(paths.profiles_json()).unwrap(),
        profiles_before
    );

    // Local host replay still works when Local is confirmed.
    assert!(reconcile_committed_metadata_for_host(&paths, CommittedMetadataHost::Local).unwrap());
    let reloaded_store = ProfileStore::new(home.path());
    assert_eq!(
        reloaded_store
            .load_profiles()
            .unwrap()
            .active_profile_id
            .as_deref(),
        Some(local_profile.as_str())
    );
    assert_eq!(settings_store.load().unwrap().mode, "rule");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_spawn_restores_stopped_not_starting_and_keeps_lkg_pointer() {
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&fake_binary(), &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();

    write_behavior(&paths, &json!({ "mode": "normal", "ready_delay_ms": 4000 }));
    let mut s2 = s.clone();
    s2.controller_port = free_port();
    let sup_start = sup.clone();
    let input = candidate(&s2);
    let task = tokio::spawn(async move { sup_start.apply(input).await });

    assert!(
        wait_until(Duration::from_secs(4), || {
            matches!(sup.status().state, CoreState::Starting { .. })
        })
        .await
    );
    sup.cancel_inflight_operation();
    let res = tokio::time::timeout(Duration::from_secs(4), task)
        .await
        .expect("cancelled start timed out")
        .unwrap();
    assert!(matches!(res, Err(core_manager::SupervisorError::Cancelled)));

    let st = sup.status();
    assert_eq!(
        st.state,
        CoreState::Stopped,
        "cancelled spawn stuck state: {st:?}"
    );
    assert!(!st.desired_running);
    assert_eq!(st.active_config_generation.as_deref(), Some(&gen0[..]));
    assert!(st.pid.is_none());
    assert!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .pending
            .is_none()
    );
    for pid in spawn_log_pids(&paths) {
        assert!(
            !process_alive(pid),
            "child {pid} leaked after cancelled spawn"
        );
    }

    write_behavior(&paths, &json!({ "mode": "normal" }));
    let restarted = sup.start(candidate(&s)).await.unwrap();
    assert!(matches!(restarted.state, CoreState::Running { .. }));
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_restart_spawn_does_not_stick_starting_or_commit_candidate() {
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&fake_binary(), &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();

    write_behavior(&paths, &json!({ "mode": "normal", "ready_delay_ms": 4000 }));
    let sup_restart = sup.clone();
    let task = tokio::spawn(async move { sup_restart.restart().await });
    assert!(
        wait_until(Duration::from_secs(4), || {
            matches!(sup.status().state, CoreState::Starting { .. })
        })
        .await
    );
    sup.cancel_inflight_operation();
    let res = tokio::time::timeout(Duration::from_secs(4), task)
        .await
        .expect("cancelled restart timed out")
        .unwrap();
    assert!(matches!(res, Err(core_manager::SupervisorError::Cancelled)));
    let st = sup.status();
    assert_eq!(
        st.state,
        CoreState::Stopped,
        "cancelled restart stuck: {st:?}"
    );
    assert_eq!(st.active_config_generation.as_deref(), Some(&gen0[..]));
    for pid in spawn_log_pids(&paths) {
        assert!(
            !process_alive(pid),
            "child {pid} leaked after cancelled restart"
        );
    }

    write_behavior(&paths, &json!({ "mode": "normal" }));
    let ok = sup.restart().await.unwrap();
    assert!(matches!(ok.state, CoreState::Running { .. }));
    sup.shutdown().await.unwrap();
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_restart_token_is_cancellable_via_shared_slot() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 2000).with_auto_restart(true);
    opts.restart_backoffs = vec![Duration::from_secs(15)];
    opts.max_restarts_per_minute = 5;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    let spawns_before_kill = sup
        .fault_hooks()
        .spawn_attempts
        .load(std::sync::atomic::Ordering::SeqCst);
    terminate_pid(st0.pid.unwrap());
    assert!(
        wait_until(Duration::from_secs(5), || matches!(
            sup.status().state,
            CoreState::Restarting { .. }
        ))
        .await,
        "expected auto-restart backoff after external kill"
    );

    sup.cancel_inflight_operation();
    assert!(
        wait_until(Duration::from_secs(3), || {
            matches!(sup.status().state, CoreState::Stopped) && !sup.status().desired_running
        })
        .await,
        "cancel_inflight_operation must cancel auto-restart backoff, status: {:?}",
        sup.status()
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        sup.fault_hooks()
            .spawn_attempts
            .load(std::sync::atomic::Ordering::SeqCst),
        spawns_before_kill,
        "no replacement process spawned after auto-restart cancelled"
    );
    sup.shutdown().await.unwrap();
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mark_crashed_during_auto_restart_is_not_followed_by_more_restarts() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 1500).with_auto_restart(true);
    opts.max_port_attempts = 1;
    opts.restart_backoffs = vec![Duration::from_millis(50)];
    opts.max_restarts_per_minute = 30;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    write_behavior(&paths, &json!({ "mode": "normal", "fail_start": true }));
    terminate_pid(st0.pid.unwrap());

    assert!(
        wait_until(Duration::from_secs(10), || {
            matches!(sup.status().state, CoreState::Crashed { .. })
        })
        .await,
        "expected Crashed after failing auto-restart"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    let spawns_at_crashed = sup
        .fault_hooks()
        .spawn_attempts
        .load(std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        sup.fault_hooks()
            .spawn_attempts
            .load(std::sync::atomic::Ordering::SeqCst),
        spawns_at_crashed,
        "auto-restart kept spawning after mark_crashed"
    );
    assert!(matches!(sup.status().state, CoreState::Crashed { .. }));
    assert!(!sup.status().desired_running);
    for pid in spawn_log_pids(&paths) {
        assert!(
            !process_alive(pid),
            "crashed restart left child {pid} alive"
        );
    }
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delay_tests_do_not_block_actor_loop_and_support_cancel_and_errors() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();
    sup.start(candidate(&s)).await.unwrap();

    write_behavior(
        &paths,
        &json!({ "mode": "normal", "delay_ms": 1200, "delay_value": 37 }),
    );
    let sup_n = sup.clone();
    let sup_g = sup.clone();
    let t0 = tokio::time::Instant::now();
    let node_task = tokio::spawn(async move { sup_n.delay_test("A", "http://t.test", 5000).await });
    let grp_task =
        tokio::spawn(async move { sup_g.group_delay_test("Proxy", "http://t.test", 5000).await });
    let node_res = node_task.await.unwrap().unwrap();
    let grp_res = grp_task.await.unwrap().unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(node_res.delay_ms, 37);
    assert!(node_res.usable);
    assert_eq!(grp_res.get("A").copied(), Some(42));
    assert!(
        elapsed < Duration::from_millis(2200),
        "node and group delay ran serially on actor loop: {elapsed:?}"
    );

    // While a slow delay test is in flight, a subsequent fast delay test completes quickly.
    write_behavior(
        &paths,
        &json!({ "mode": "normal", "delay_ms": 1800, "delay_value": 50 }),
    );
    let sup_slow = sup.clone();
    let slow_task =
        tokio::spawn(async move { sup_slow.delay_test("A", "http://t.test", 5000).await });
    tokio::time::sleep(Duration::from_millis(250)).await;
    write_behavior(
        &paths,
        &json!({ "mode": "normal", "delay_ms": 0, "delay_value": 11 }),
    );
    let fast = tokio::time::timeout(
        Duration::from_millis(1000),
        sup.delay_test("A", "http://t.test", 5000),
    )
    .await
    .expect("fast delay test blocked behind slow delay test")
    .unwrap();
    assert_eq!(fast.delay_ms, 11);
    assert_eq!(slow_task.await.unwrap().unwrap().delay_ms, 50);

    // Error propagation from non-2xx delay responses.
    write_behavior(&paths, &json!({ "mode": "normal", "fail_delay": true }));
    assert!(matches!(
        sup.delay_test("A", "http://t.test", 5000).await,
        Err(core_manager::SupervisorError::Api(_))
    ));
    assert!(matches!(
        sup.group_delay_test("Proxy", "http://t.test", 5000).await,
        Err(core_manager::SupervisorError::Api(_))
    ));

    // Concurrent cancellation of an in-flight delay test without stopping core.
    write_behavior(&paths, &json!({ "mode": "normal", "delay_ms": 4000 }));
    let sup_c = sup.clone();
    let cancel_task =
        tokio::spawn(async move { sup_c.delay_test("A", "http://t.test", 5000).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    sup.cancel_inflight_operation();
    let cancelled = tokio::time::timeout(Duration::from_secs(2), cancel_task)
        .await
        .expect("delay test cancel timed out")
        .unwrap();
    assert!(matches!(
        cancelled,
        Err(core_manager::SupervisorError::Cancelled)
    ));
    assert!(matches!(sup.status().state, CoreState::Running { .. }));
    assert!(
        sup.fault_hooks()
            .spawn_attempts
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 1
    );

    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_hot_apply_with_successful_rollback_stays_running() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(
        paths.clone(),
        make_options(&bin, &s, 2000).with_hot_reload(true),
    )
    .unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    let core_gen0 = st0.last_core_generation.clone().unwrap();
    let pid0 = st0.pid.unwrap();

    write_behavior(&paths, &json!({ "mode": "normal", "delay_put_ms": 350 }));
    let mut input = candidate(&s);
    input.settings.mode = "global".to_string();
    let sup_apply = sup.clone();
    let task = tokio::spawn(async move { sup_apply.apply(input).await });
    tokio::time::sleep(Duration::from_millis(80)).await;
    sup.cancel_inflight_operation();
    let res = tokio::time::timeout(Duration::from_secs(8), task)
        .await
        .expect("hot apply cancel+rollback timed out")
        .unwrap();
    assert!(matches!(res, Err(core_manager::SupervisorError::Cancelled)));

    let st = sup.status();
    assert!(
        matches!(
            &st.state,
            CoreState::Running { core_generation } if core_generation == &core_gen0
        ),
        "rollback succeeded to live core; status must stay Running, got {st:?}"
    );
    assert_eq!(st.pid, Some(pid0));
    assert!(st.desired_running);
    assert_eq!(st.active_config_generation.as_deref(), Some(&gen0[..]));
    assert!(process_alive(pid0));
    assert!(sup.delay_test("A", "http://t.test", 2000).await.is_ok());

    let client =
        core_api::LocalTransport::new(st.controller_port.unwrap(), s.controller_secret.clone())
            .unwrap();
    assert_eq!(client.configs().await.unwrap().mode, "rule");

    let stopped = sup.stop().await.unwrap();
    assert_eq!(stopped.state, CoreState::Stopped);
    assert!(!process_alive(pid0));
    sup.shutdown().await.unwrap();
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_during_auto_restart_backoff_is_not_cancelled() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 2000).with_auto_restart(true);
    opts.restart_backoffs = vec![Duration::from_secs(15)];
    opts.max_restarts_per_minute = 10;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    let pid0 = st0.pid.unwrap();
    terminate_pid(pid0);
    assert!(
        wait_until(Duration::from_secs(5), || matches!(
            sup.status().state,
            CoreState::Restarting { .. }
        ))
        .await
    );

    let sup_r = sup.clone();
    let restart_task = tokio::spawn(async move { sup_r.restart().await });
    let restarted = tokio::time::timeout(Duration::from_secs(8), restart_task)
        .await
        .expect("restart during backoff timed out")
        .unwrap()
        .expect("user restart must not be cancelled by auto-restart token");
    assert!(matches!(restarted.state, CoreState::Running { .. }));
    assert!(restarted.desired_running);
    assert_ne!(restarted.pid, Some(pid0));
    assert!(process_alive(restarted.pid.unwrap()));
    sup.shutdown().await.unwrap();
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_exit_and_queued_lifecycle_command_never_drop_command() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 2000).with_auto_restart(true);
    opts.restart_backoffs = vec![Duration::from_millis(30)];
    opts.max_restarts_per_minute = 30;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let mut st = sup.start(candidate(&s)).await.unwrap();
    for round in 0..6 {
        let pid_before = st.pid.unwrap();
        let sup_r = sup.clone();
        // Enqueue restart and external exit in immediate succession so both become
        // ready for the actor without cancelling the enqueued user token R.
        let restart_task = tokio::spawn(async move { sup_r.restart().await });
        terminate_pid(pid_before);
        let res = tokio::time::timeout(Duration::from_secs(8), restart_task)
            .await
            .expect("queued restart timed out")
            .expect("restart task must not panic")
            .expect("queued restart must succeed, not be cancelled");
        assert!(
            matches!(res.state, CoreState::Running { .. }),
            "round {round}: expected Running after queued restart, got {:?}",
            res.state
        );
        assert!(res.desired_running);
        assert!(process_alive(res.pid.unwrap()));
        assert_eq!(sup.status().pid, res.pid);
        st = res;
    }
    sup.shutdown().await.unwrap();
}
