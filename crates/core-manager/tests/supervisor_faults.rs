//! Deterministic fault-injection regressions driven by the scripted loopback `fake-mihomo` binary.
// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use core_manager::merge::sha256_hex;
use core_manager::settings::SettingsStore;
use core_manager::supervisor::{CandidateInput, CoreState, CoreSupervisor, SupervisorOptions};
use core_manager::transaction::{OperationStatus, RuntimeStore, reconcile_committed_metadata};
use core_manager::{AppPaths, AppSettings};
use serde_json::{Value, json};

fn fake_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fake-mihomo"))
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
        global_merge_yaml: None,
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
        .with_max_port_attempts(4)
        .with_timeouts(
            Duration::from_secs(8),
            Duration::from_millis(50),
            Duration::from_millis(verify_ms),
        )
}

fn behavior_path(paths: &AppPaths) -> PathBuf {
    paths.core_data_dir().join("fake-behavior.json")
}

fn write_behavior(paths: &AppPaths, v: &Value) {
    std::fs::create_dir_all(paths.core_data_dir()).unwrap();
    let p = behavior_path(paths);
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(v).unwrap()).unwrap();
    std::fs::rename(tmp, p).unwrap();
}

fn read_stats(paths: &AppPaths) -> Value {
    let p = paths.core_data_dir().join("fake-stats.json");
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn bind_blocker(port: u16) -> TcpListener {
    for _ in 0..50 {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => return l,
            Err(_) => std::thread::sleep(Duration::from_millis(40)),
        }
    }
    TcpListener::bind(("127.0.0.1", port)).unwrap()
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

fn prev_yaml_path(paths: &AppPaths, generation: &str) -> PathBuf {
    paths.generation_yaml(generation).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_non2xx_unchanged_direct_reject_without_reload() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    let core0 = st0.last_core_generation.clone().unwrap();

    write_behavior(&paths, &json!({ "id": "rej", "mode": "reject_unchanged" }));
    let mut input = candidate(&s);
    input.merge_yaml = Some("prepend-rules:\n  - DOMAIN-SUFFIX,new.example,DIRECT\n".to_string());
    let err = sup.apply(input).await.unwrap_err();
    assert!(!err.to_string().is_empty());

    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.active_config_generation.as_deref(), Some(&gen0[..]));
    assert!(state.pending.is_none(), "pending cleared on direct Reject");
    assert_eq!(
        state.last_operation.as_ref().unwrap().status,
        OperationStatus::Rejected
    );
    let stats = read_stats(&paths);
    assert_eq!(
        stats["puts"].as_u64(),
        Some(1),
        "direct Reject must NOT issue reload PUT"
    );
    assert_eq!(
        stats["loaded_file"].as_str(),
        Some(format!("{gen0}.yaml").as_str())
    );
    assert_eq!(
        sup.status().last_core_generation.as_deref(),
        Some(&core0[..])
    );
    assert!(matches!(sup.status().state, CoreState::Running { .. }));

    sup.stop().await.unwrap();
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_non2xx_partial_effect_rolls_back_previous_generation() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    let core0 = st0.last_core_generation.clone().unwrap();

    // Partial effect changes loaded_file while mixed-port/mode/allow-lan remain equal to previous active.
    write_behavior(
        &paths,
        &json!({ "id": "part", "mode": "reject_partial", "times": 1 }),
    );
    let mut input = candidate(&s);
    input.merge_yaml =
        Some("prepend-rules:\n  - DOMAIN-SUFFIX,partial.example,DIRECT\n".to_string());
    let err = sup.apply(input).await.unwrap_err();
    assert!(
        err.to_string().contains("rolled back"),
        "expected rollback: {err}"
    );

    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.active_config_generation.as_deref(), Some(&gen0[..]));
    assert!(state.pending.is_none());
    assert_eq!(
        state.last_operation.as_ref().unwrap().status,
        OperationStatus::RolledBack,
        "partial non-2xx must be RolledBack, not direct Rejected"
    );
    let stats = read_stats(&paths);
    assert_eq!(
        stats["puts"].as_u64(),
        Some(2),
        "expected candidate PUT + one rollback reload PUT"
    );
    assert_eq!(
        stats["loaded_file"].as_str(),
        Some(format!("{gen0}.yaml").as_str())
    );
    assert_eq!(
        sup.status().last_core_generation.as_deref(),
        Some(&core0[..])
    );

    sup.stop().await.unwrap();
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_204_verify_failure_rolls_back_with_previous_reload() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 1200)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    let core0 = st0.last_core_generation.clone().unwrap();

    // 204 returned but fake ignores candidate mode change -> Verify sees mode mismatch and times out.
    write_behavior(
        &paths,
        &json!({ "id": "noop", "mode": "accept_noop", "times": 1, "after": "normal" }),
    );
    let mut input = candidate(&s);
    input.settings.mode = "global".to_string();
    let err = sup.apply(input).await.unwrap_err();
    assert!(err.to_string().contains("rolled back"), "got: {err}");

    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.active_config_generation.as_deref(), Some(&gen0[..]));
    assert!(state.pending.is_none());
    assert_eq!(
        state.last_operation.as_ref().unwrap().status,
        OperationStatus::RolledBack
    );
    let stats = read_stats(&paths);
    assert_eq!(
        stats["puts"].as_u64(),
        Some(2),
        "post-204 failure must issue previous reload PUT"
    );
    assert_eq!(
        stats["mode"].as_str(),
        Some("rule"),
        "rollback restored previous mode"
    );
    assert_eq!(
        stats["loaded_file"].as_str(),
        Some(format!("{gen0}.yaml").as_str())
    );
    assert_eq!(
        sup.status().last_core_generation.as_deref(),
        Some(&core0[..])
    );

    sup.stop().await.unwrap();
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_reload_failure_restarts_previous_active_with_new_process() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 1500)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    let core0 = st0.last_core_generation.clone().unwrap();
    let pid0 = st0.pid.unwrap();

    write_behavior(
        &paths,
        &json!({ "id": "p", "mode": "reject_partial", "times": 1, "after": "fail_500" }),
    );
    let mut input = candidate(&s);
    input.settings.mode = "direct".to_string();
    let err = sup.apply(input).await.unwrap_err();
    assert!(
        err.to_string().contains("rolled back"),
        "expected rollback: {err}"
    );

    let st1 = sup.status();
    let store = RuntimeStore::from_paths(paths.clone());
    let state = store.load_state().unwrap();
    assert_eq!(
        state.active_config_generation.as_deref(),
        st1.active_config_generation.as_deref()
    );
    assert!(state.pending.is_none());
    assert_eq!(
        state.last_operation.as_ref().unwrap().status,
        OperationStatus::RolledBack
    );
    let st1 = sup.status();
    assert_ne!(st1.last_core_generation.as_deref(), Some(&core0[..]));
    assert_ne!(st1.pid, Some(pid0));
    assert!(!process_alive(pid0), "old process fully killed and waited");
    assert!(process_alive(st1.pid.unwrap()));
    assert!(prev_yaml_path(&paths, &gen0).exists());
    assert_eq!(read_stats(&paths)["mode"].as_str(), Some("rule"));
    assert!(prev_yaml_path(&paths, state.active_config_generation.as_ref().unwrap()).exists());
    store
        .verify_generation(
            state.active_config_generation.as_ref().unwrap(),
            &state.active_config_sha256.clone().unwrap(),
        )
        .unwrap();

    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn total_rollback_failure_keeps_pending_recovery_error_and_crashed() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 1200)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();

    write_behavior(
        &paths,
        &json!({ "id": "f", "mode": "reject_partial", "times": 1, "after": "fail_500", "fail_start": true }),
    );
    let mut input = candidate(&s);
    input.settings.mode = "global".to_string();
    let err = sup.apply(input).await.unwrap_err();
    assert!(!err.to_string().contains(&s.controller_secret));

    let st = sup.status();
    assert!(
        matches!(st.state, CoreState::Crashed { .. }),
        "expected Crashed: {st:?}"
    );
    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(
        state.active_config_generation.as_deref(),
        Some(&gen0[..]),
        "committed active LKG pointer must stay untouched"
    );
    let pending = state
        .pending
        .as_ref()
        .expect("pending kept when recovery failed");
    assert!(
        pending.recovery_error.is_some(),
        "recovery_error recorded on pending"
    );

    // No un-waited or orphan fake child left behind (failed restart child exited itself).
    for pid in spawn_log_pids(&paths) {
        assert!(!process_alive(pid), "orphan fake PID {pid} still running");
    }
    assert!(prev_yaml_path(&paths, &gen0).exists());

    sup.stop().await.unwrap();
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injected_stop_timeout_blocks_restart_and_retains_child_until_wait() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let pid0 = st0.pid.unwrap();

    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(10, Ordering::SeqCst);
    let e1 = sup.restart().await.unwrap_err();
    assert!(
        matches!(e1, core_manager::SupervisorError::CleanupFailed { .. }),
        "got {e1}"
    );
    let e2 = sup.restart().await.unwrap_err();
    assert!(
        matches!(e2, core_manager::SupervisorError::CleanupFailed { .. }),
        "got {e2}"
    );

    // Old child never spawned a replacement, is still tracked (not dropped), and still alive.
    assert_eq!(
        spawn_log_pids(&paths).len(),
        1,
        "no replacement spawned before old child waited"
    );
    assert!(
        process_alive(pid0),
        "old child retained rather than dropped on failed wait"
    );
    assert!(matches!(sup.status().state, CoreState::Crashed { .. }));

    // Clearing fault allows Stop to drain retained failed_cleanup instance and wait it.
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(0, Ordering::SeqCst);
    let stopped = sup.stop().await.unwrap();
    assert_eq!(stopped.state, CoreState::Stopped);
    assert!(!process_alive(pid0));
    assert!(sup.status().pid.is_none());
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_start_cleanup_timeout_blocks_replacement_spawn_and_retains_child() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 1000);
    opts.startup_timeout = Duration::from_millis(350);
    opts.max_port_attempts = 4;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    write_behavior(
        &paths,
        &json!({ "ready_delay_ms": 4000, "id": "slow", "mode": "normal" }),
    );
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(1, Ordering::SeqCst);

    let err = sup.start(candidate(&s)).await.unwrap_err();
    assert!(!err.to_string().is_empty());
    tokio::time::sleep(Duration::from_millis(200)).await;

    let pids = spawn_log_pids(&paths);
    assert_eq!(
        pids.len(),
        1,
        "failed-start cleanup timeout must block replacement spawns/port retries: {pids:?}"
    );
    assert!(
        process_alive(pids[0]),
        "un-waited child retained under supervisor ownership rather than leaked"
    );
    assert!(matches!(sup.status().state, CoreState::Crashed { .. }));

    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(0, Ordering::SeqCst);
    sup.stop().await.unwrap();
    assert!(
        !process_alive(pids[0]),
        "retained failed-start child cleaned by subsequent Stop"
    );
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_only_recovery_preserves_subscription_identity_metadata() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();

    let profile_id = uuid::Uuid::new_v4().to_string();
    let source_revision = "port-only-rev".to_string();
    let active_profile = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
    let active_for_hook = std::sync::Arc::clone(&active_profile);
    let mut opts = make_options(&bin, &s, 2000);
    opts.reconcile_profile = Some(std::sync::Arc::new(move |pid, _rev| {
        *active_for_hook.lock().unwrap() = pid.map(str::to_string);
        Ok(true)
    }));
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let merge_yaml = Some("append-rules:\n  - DOMAIN-SUFFIX,meta.example,DIRECT\n".to_string());
    let input = CandidateInput {
        source_yaml: Some(base_yaml()),
        merge_yaml: merge_yaml.clone(),
        global_merge_yaml: None,
        settings: s.core_settings_snapshot(),
        profile_id: Some(profile_id.clone()),
        source_revision: Some(source_revision.clone()),
        settings_revision: 7,
        op_seq: 42,
    };
    let st0 = sup.start(input).await.unwrap();
    let state0 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    let meta0 = state0.committed_metadata.clone().unwrap();
    assert_eq!(meta0.profile_id.as_deref(), Some(profile_id.as_str()));
    assert_eq!(meta0.settings_revision, 7);
    assert_eq!(meta0.op_seq, 42);
    assert!(meta0.merge_hash.is_some());

    sup.stop().await.unwrap();
    // Occupy both previously committed actual ports so port-only recovery changes both.
    let block_mixed = bind_blocker(st0.mixed_port.unwrap());
    let block_ctrl = bind_blocker(st0.controller_port.unwrap());

    let restarted = sup.restart().await.expect("port-only recovery restart");
    assert_ne!(restarted.mixed_port, st0.mixed_port);
    assert_ne!(restarted.controller_port, st0.controller_port);
    assert_ne!(
        restarted.active_config_generation,
        st0.active_config_generation
    );

    let state1 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    let meta1 = state1.committed_metadata.clone().unwrap();
    assert_eq!(meta1.profile_id.as_deref(), Some(profile_id.as_str()));
    assert_eq!(meta1.source_revision, meta0.source_revision);
    assert_eq!(meta1.merge_hash, meta0.merge_hash);
    assert_eq!(meta1.settings_revision, 7, "settings_revision preserved");
    assert_eq!(meta1.op_seq, 42, "op_seq preserved");
    assert_eq!(meta1.actual_mixed_port, restarted.mixed_port.unwrap());
    assert_eq!(
        meta1.actual_controller_port,
        restarted.controller_port.unwrap()
    );
    assert_eq!(
        active_profile.lock().unwrap().as_deref(),
        Some(profile_id.as_str())
    );
    assert_eq!(
        sha256_hex(
            &std::fs::read(prev_yaml_path(
                &paths,
                restarted.active_config_generation.as_ref().unwrap()
            ))
            .unwrap()
        ),
        state1.active_config_sha256.unwrap()
    );

    drop(block_mixed);
    drop(block_ctrl);
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_to_direct_transition_clears_active_profile_on_commit_and_reconcile() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let profile_id = uuid::Uuid::new_v4().to_string();
    let source_revision = "sub-rev".to_string();
    let active_profile = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
    let active_for_hook = std::sync::Arc::clone(&active_profile);
    let mut opts = make_options(&bin, &s, 2000);
    opts.reconcile_profile = Some(std::sync::Arc::new(move |pid, _rev| {
        *active_for_hook.lock().unwrap() = pid.map(str::to_string);
        Ok(true)
    }));

    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();
    let input = CandidateInput {
        source_yaml: Some(base_yaml()),
        merge_yaml: None,
        global_merge_yaml: None,
        settings: s.core_settings_snapshot(),
        profile_id: Some(profile_id.clone()),
        source_revision: Some(source_revision.clone()),
        settings_revision: 1,
        op_seq: 1,
    };
    sup.start(input).await.unwrap();
    assert_eq!(
        active_profile.lock().unwrap().as_deref(),
        Some(profile_id.as_str())
    );

    // Normal commit of direct/no-profile candidate clears active_profile_id.
    let direct = CandidateInput {
        source_yaml: None,
        merge_yaml: None,
        global_merge_yaml: None,
        settings: s.core_settings_snapshot(),
        profile_id: None,
        source_revision: None,
        settings_revision: 2,
        op_seq: 2,
    };
    sup.apply(direct).await.expect("direct apply commits");
    assert_eq!(
        active_profile.lock().unwrap().clone(),
        None,
        "committed direct/no-profile config clears stale active_profile_id"
    );

    // Crash reconcile path also handles committed profile_id=None.
    *active_profile.lock().unwrap() = Some(profile_id.clone());
    let reconcile_target = std::sync::Arc::clone(&active_profile);
    assert!(
        reconcile_committed_metadata(&paths, move |pid, _rev| {
            let mut guard = reconcile_target.lock().unwrap();
            let changed = *guard != pid.map(str::to_string);
            *guard = pid.map(str::to_string);
            Ok(changed)
        })
        .unwrap()
    );
    assert_eq!(active_profile.lock().unwrap().clone(), None);

    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_commit_metadata_failure_hot_keeps_running_committed_instance() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let pid0 = st0.pid.unwrap();
    let core0 = st0.last_core_generation.clone().unwrap();

    sup.fault_hooks()
        .next_metadata_write_failures
        .store(1, Ordering::SeqCst);
    let mut input = candidate(&s);
    input.settings.mode = "global".to_string();
    let st1 = sup
        .apply(input)
        .await
        .expect("committed hot apply reports Ok despite metadata fault");

    assert!(matches!(st1.state, CoreState::Running { .. }));
    assert_ne!(st1.active_config_generation, st0.active_config_generation);
    assert_eq!(
        st1.last_core_generation.as_deref(),
        Some(&core0[..]),
        "hot reload reuses process"
    );
    assert_eq!(st1.pid, Some(pid0));
    assert!(process_alive(pid0));
    assert!(
        st1.last_error
            .as_deref()
            .unwrap_or("")
            .contains("metadata reconcile pending"),
        "metadata failure surfaced on status.last_error: {st1:?}"
    );
    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.active_config_generation, st1.active_config_generation);
    assert!(state.pending.is_none());
    assert_eq!(
        SettingsStore::new(home.path()).load().unwrap().mode,
        "rule",
        "settings.json not yet updated due to injected fault"
    );
    assert!(reconcile_committed_metadata(&paths, |_, _| Ok(false)).unwrap());
    assert_eq!(
        SettingsStore::new(home.path()).load().unwrap().mode,
        "global",
        "reconcile_committed_metadata heals settings.json from committed snapshot"
    );

    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_commit_metadata_failure_spawn_keeps_running_committed_instance() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();

    sup.fault_hooks()
        .next_metadata_write_failures
        .store(1, Ordering::SeqCst);
    let st1 = sup
        .start(candidate(&s))
        .await
        .expect("committed spawn start returns Ok");
    assert!(matches!(st1.state, CoreState::Running { .. }));
    let pid = st1.pid.expect("installed running pid in status");
    assert!(process_alive(pid));
    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.active_config_generation, st1.active_config_generation);
    assert!(state.committed_metadata.is_some());

    // Instance must be installed in self.running: stop() finds and kills it.
    sup.stop().await.unwrap();
    assert!(
        !process_alive(pid),
        "spawn-committed instance retained in supervisor and stopped"
    );
    sup.shutdown().await.unwrap();
}

// ===================== Round-2 review regressions =====================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_hot_apply_with_rollback_failure_keeps_pending_and_crashed_despite_stop() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();

    // Candidate PUT sleeps 400ms; rollback reload also returns 400 reject_unchanged; restart fails fail_start.
    write_behavior(
        &paths,
        &json!({
            "id": "cancel-fail",
            "mode": "reject_unchanged",
            "delay_put_ms": 400,
            "fail_start": true
        }),
    );
    let mut input = candidate(&s);
    input.settings.mode = "global".to_string();

    let sup_apply = sup.clone();
    let apply_task = tokio::spawn(async move { sup_apply.apply(input).await });
    tokio::time::sleep(Duration::from_millis(60)).await;
    sup.cancel_inflight_operation();

    let apply_res = apply_task.await.unwrap();
    assert!(
        apply_res.is_err(),
        "cancelled apply with failed rollback must not report success/clean cancel"
    );

    let st = sup.status();
    assert!(
        matches!(st.state, CoreState::Crashed { .. }),
        "must be Crashed: {st:?}"
    );
    let state0 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state0.active_config_generation.as_deref(), Some(&gen0[..]));
    let p0 = state0
        .pending
        .as_ref()
        .expect("pending retained on cancel rollback failure");
    assert!(
        p0.recovery_error.is_some(),
        "recovery_error retained on pending"
    );

    // Explicit Stop must stop processes but NEVER overwrite the failed-recovery Crashed or clear pending.
    let stopped = sup.stop().await.unwrap();
    assert!(
        matches!(stopped.state, CoreState::Crashed { .. }),
        "Stop must not overwrite failed-recovery Crashed with Stopped: {stopped:?}"
    );
    let state_after_stop = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    let p_after = state_after_stop
        .pending
        .as_ref()
        .expect("Stop must not clear unrecovered pending");
    assert!(p_after.recovery_error.is_some());
    for pid in spawn_log_pids(&paths) {
        assert!(
            !process_alive(pid),
            "orphan fake PID {pid} still alive after Stop"
        );
    }

    // Subsequent explicit recover clears stale pending and starts LKG cleanly.
    write_behavior(&paths, &json!({ "mode": "normal" }));
    let recovered = sup
        .recover()
        .await
        .expect("recover after failed cancel rollback");
    assert!(matches!(recovered.state, CoreState::Running { .. }));
    assert!(recovered.active_config_generation.is_some());
    assert_eq!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .active_config_generation,
        recovered.active_config_generation
    );
    assert!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .pending
            .is_none()
    );
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_spawn_with_stop_wait_failure_keeps_pending_and_blocks_stop_overwrite() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 1000);
    opts.startup_timeout = Duration::from_secs(5);
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    write_behavior(&paths, &json!({ "ready_delay_ms": 4000, "mode": "normal" }));

    let sup_start = sup.clone();
    let s_start = s.clone();
    let start_task = tokio::spawn(async move { sup_start.start(candidate(&s_start)).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(5, Ordering::SeqCst);
    sup.cancel_inflight_operation();

    let start_res = start_task.await.unwrap();
    assert!(start_res.is_err());

    let st = sup.status();
    assert!(
        matches!(st.state, CoreState::Crashed { .. }),
        "expected Crashed: {st:?}"
    );
    let state0 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state0.active_config_generation, None);
    let p0 = state0
        .pending
        .as_ref()
        .expect("pending kept on spawn cancel cleanup failure");
    assert!(p0.recovery_error.is_some());

    assert_eq!(
        sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst),
        1,
        "no replacement spawned"
    );
    let child_pid = st.pid.expect("retained child pid reported in status");
    assert!(
        process_alive(child_pid),
        "un-waited cancelled child retained and still alive"
    );

    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(0, Ordering::SeqCst);
    let stopped = sup.stop().await.unwrap();
    assert!(
        !process_alive(child_pid),
        "Stop cleaned and waited retained child"
    );
    assert!(
        matches!(stopped.state, CoreState::Crashed { .. }),
        "Stop must not hide retained pending recovery_error by reporting Stopped"
    );
    let state_after = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert!(
        state_after
            .pending
            .as_ref()
            .unwrap()
            .recovery_error
            .is_some()
    );

    write_behavior(&paths, &json!({ "mode": "normal" }));
    let restarted = sup
        .start(candidate(&s))
        .await
        .expect("start recovers stale cancelled pending");
    assert!(matches!(restarted.state, CoreState::Running { .. }));
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_non2xx_rule_only_partial_effect_rolls_back_without_marker() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    let core0 = st0.last_core_generation.clone().unwrap();

    let ctrl = st0.controller_port.unwrap();
    let client = core_api::LocalTransport::new(ctrl, s.controller_secret.clone()).unwrap();
    let cfg = client.configs().await.unwrap();
    assert!(
        !cfg.extra.contains_key("fake-loaded-file"),
        "fake must NOT serve synthetic loaded-file marker via /configs"
    );
    let before_rules = client.rules().await.unwrap();
    assert_eq!(before_rules.rules.len(), 1);

    // Non-2xx partial apply that changes ONLY rules (mixed-port/mode/allow-lan unchanged).
    write_behavior(
        &paths,
        &json!({ "id": "rule-part", "mode": "reject_partial", "times": 1 }),
    );
    let mut input = candidate(&s);
    input.merge_yaml =
        Some("prepend-rules:\n  - DOMAIN-SUFFIX,rule-only.example,DIRECT\n".to_string());
    let err = sup.apply(input).await.unwrap_err();
    assert!(
        err.to_string().contains("rolled back"),
        "expected rollback: {err}"
    );

    let after_rules = client.rules().await.unwrap();
    assert_eq!(
        after_rules, before_rules,
        "rule-only partial effect must be rolled back to previous rules"
    );

    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.active_config_generation.as_deref(), Some(&gen0[..]));
    assert!(state.pending.is_none());
    assert_eq!(
        state.last_operation.as_ref().unwrap().status,
        OperationStatus::RolledBack
    );
    assert_eq!(read_stats(&paths)["puts"].as_u64(), Some(2));
    assert_eq!(
        sup.status().last_core_generation.as_deref(),
        Some(&core0[..])
    );

    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn job_assignment_failure_cleans_child_and_blocks_retry() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();

    sup.fault_hooks()
        .next_job_assignment_failures
        .store(1, Ordering::SeqCst);
    let err = sup.start(candidate(&s)).await.unwrap_err();
    assert!(!err.to_string().is_empty());

    assert_eq!(
        sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst),
        1,
        "Job assignment failure must NOT trigger port-retry replacement spawn"
    );
    assert!(matches!(sup.status().state, CoreState::Crashed { .. }));
    assert!(
        core_manager::ports::is_port_bindable(s.controller_port),
        "assignment-failed child fully waited and released controller port"
    );

    // Clean subsequent start succeeds after confirmed cleanup of prior failed instance.
    let st = sup
        .start(candidate(&s))
        .await
        .expect("clean start after assignment failure");
    assert!(matches!(st.state, CoreState::Running { .. }));
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn job_assignment_failure_with_wait_failure_retains_job_and_child_and_blocks_spawn() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();

    sup.fault_hooks()
        .next_job_assignment_failures
        .store(1, Ordering::SeqCst);
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(8, Ordering::SeqCst);
    let err = sup.start(candidate(&s)).await.unwrap_err();
    assert!(!err.to_string().is_empty());

    assert_eq!(sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst), 1);
    let st0 = sup.status();
    assert!(matches!(st0.state, CoreState::Crashed { .. }));
    let child_pid = st0.pid.expect("retained child pid in status");
    assert!(
        process_alive(child_pid),
        "un-waited assignment-failed child retained (not dropped)"
    );
    let state0 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert!(state0.pending.as_ref().unwrap().recovery_error.is_some());

    // Restart while cleanup still failing must NOT spawn another process.
    let e2 = sup.restart().await.unwrap_err();
    assert!(!e2.to_string().is_empty());
    assert_eq!(
        sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst),
        1,
        "no replacement spawn while assignment-failed child un-waited"
    );
    assert!(
        process_alive(child_pid),
        "retained child still alive after blocked restart"
    );
    let state_after_restart = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert!(
        state_after_restart
            .pending
            .as_ref()
            .and_then(|p| p.recovery_error.as_ref())
            .is_some(),
        "pending recovery_error kept after failed restart cleanup"
    );

    // Clearing fault -> Stop cleans retained child without hiding unrecovered pending recovery_error.
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(0, Ordering::SeqCst);
    let stopped = sup.stop().await.unwrap();
    assert!(!process_alive(child_pid));
    assert!(matches!(stopped.state, CoreState::Crashed { .. }));
    assert!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .pending
            .is_some()
    );

    // Explicit recover restores running state (no active LKG existed -> DIRECT bootstrap).
    let recovered = sup
        .recover()
        .await
        .expect("recover after assignment+wait failure");
    assert!(matches!(recovered.state, CoreState::Running { .. }));
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_failure_is_post_commit_warning_on_hot_commit() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    let pid0 = st0.pid.unwrap();

    sup.fault_hooks()
        .next_prune_failures
        .store(1, Ordering::SeqCst);
    let mut input = candidate(&s);
    input.merge_yaml = Some("prepend-rules:\n  - DOMAIN-SUFFIX,prune.example,DIRECT\n".to_string());
    let st1 = sup
        .apply(input)
        .await
        .expect("prune failure after commit must NOT fail hot apply");

    assert!(matches!(st1.state, CoreState::Running { .. }));
    assert_ne!(st1.active_config_generation.as_deref(), Some(&gen0[..]));
    assert_eq!(
        st1.pid,
        Some(pid0),
        "hot committed instance kept running, not rolled back"
    );
    assert!(process_alive(pid0));
    assert!(
        st1.last_error
            .as_deref()
            .unwrap_or("")
            .contains("maintenance warning"),
        "prune warning surfaced in status.last_error: {st1:?}"
    );
    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.active_config_generation, st1.active_config_generation);
    assert!(state.pending.is_none());
    assert_eq!(
        state.last_operation.as_ref().unwrap().status,
        OperationStatus::Committed
    );

    // Subsequent clean commit clears warning and re-prunes cleanly.
    let mut input2 = candidate(&s);
    input2.merge_yaml =
        Some("prepend-rules:\n  - DOMAIN-SUFFIX,prune2.example,DIRECT\n".to_string());
    let st2 = sup.apply(input2).await.unwrap();
    assert_eq!(st2.last_error, None);

    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_failure_is_post_commit_warning_on_spawn_commit() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();

    sup.fault_hooks()
        .next_prune_failures
        .store(1, Ordering::SeqCst);
    let st1 = sup
        .start(candidate(&s))
        .await
        .expect("prune failure after spawn commit returns Ok");

    assert!(matches!(st1.state, CoreState::Running { .. }));
    assert!(st1.active_config_generation.is_some());
    assert!(
        st1.last_error
            .as_deref()
            .unwrap_or("")
            .contains("maintenance warning")
    );
    let pid = st1.pid.unwrap();
    assert!(process_alive(pid));
    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.active_config_generation, st1.active_config_generation);
    assert_eq!(
        state.last_operation.as_ref().unwrap().status,
        OperationStatus::Committed
    );
    assert!(state.pending.is_none());

    sup.stop().await.unwrap();
    assert!(
        !process_alive(pid),
        "spawn instance installed and cleaned up on stop"
    );
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_failure_is_post_commit_warning_on_restart_commit() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let old_gen = st0.active_config_generation.clone().unwrap();

    sup.stop().await.unwrap();
    // Occupy both committed ports to force restart port-retry to commit a new generation.
    let b1 = bind_blocker(st0.mixed_port.unwrap());
    let b2 = bind_blocker(st0.controller_port.unwrap());

    sup.fault_hooks()
        .next_prune_failures
        .store(1, Ordering::SeqCst);
    let st1 = sup
        .restart()
        .await
        .expect("prune failure after restart commit must return Ok");

    assert!(matches!(st1.state, CoreState::Running { .. }));
    let new_gen = st1
        .active_config_generation
        .clone()
        .expect("committed active gen");
    assert_ne!(
        new_gen, old_gen,
        "restart committed new port-adjusted generation"
    );
    assert!(
        st1.last_error
            .as_deref()
            .unwrap_or("")
            .contains("maintenance warning")
    );
    assert!(process_alive(st1.pid.unwrap()));
    let state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(
        state.active_config_generation.as_deref(),
        Some(&new_gen[..])
    );
    assert_eq!(
        state.last_operation.as_ref().unwrap().status,
        OperationStatus::Committed
    );
    assert!(state.pending.is_none());

    drop(b1);
    drop(b2);
    sup.shutdown().await.unwrap();
}

// ===================== Round-3 review regressions =====================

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_pre_commit_failure_restores_previous_active_and_records_rollback() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 2000).with_hot_reload(false);
    opts.auto_restart = false;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    let _gen0 = st0.active_config_generation.clone().unwrap();
    let pid0 = st0.pid.unwrap();

    sup.fault_hooks()
        .next_state_commit_failures
        .store(1, Ordering::SeqCst);
    let mut input = candidate(&s);
    input.settings.mode = "global".to_string();
    let err = sup.apply(input).await.unwrap_err();
    assert!(!err.to_string().contains(&s.controller_secret));

    let st1 = sup.status();
    assert!(
        matches!(st1.state, CoreState::Running { .. }),
        "LKG must be running after confirmed cleanup: {st1:?}"
    );
    assert!(st1.active_config_generation.is_some());
    assert_ne!(
        st1.pid,
        Some(pid0),
        "new LKG process started after old/candidate waited"
    );
    assert!(!process_alive(pid0));
    assert!(process_alive(st1.pid.unwrap()));
    assert!(sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst) >= 3);
    for old_pid in spawn_log_pids(&paths) {
        if Some(old_pid) != st1.pid {
            assert!(
                !process_alive(old_pid),
                "no non-current fake process leaked: {old_pid}"
            );
        }
    }

    // Running controller reports LKG mode (rule), not failed candidate mode (global).
    let ctrl = st1.controller_port.unwrap();
    let client = core_api::LocalTransport::new(ctrl, s.controller_secret.clone()).unwrap();
    assert_eq!(client.configs().await.unwrap().mode, "rule");

    let store = RuntimeStore::from_paths(paths.clone());
    let state = store.load_state().unwrap();
    assert_eq!(state.active_config_generation, st1.active_config_generation);
    store
        .verify_generation(
            state.active_config_generation.as_ref().unwrap(),
            &state.active_config_sha256.clone().unwrap(),
        )
        .unwrap();
    assert!(state.pending.is_none());
    assert_eq!(
        state.last_operation.as_ref().unwrap().status,
        OperationStatus::RolledBack
    );
    assert!(
        st1.last_error
            .as_deref()
            .unwrap_or("")
            .contains("previous active restored")
    );
    assert_eq!(sup.runtime_store_handle().protected_generations().len(), 1);

    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_pre_commit_failure_with_wait_failure_retains_pending_and_crashed() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 2000).with_hot_reload(false);
    opts.auto_restart = false;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    // Stop initial core first so committed LKG stays on disk and injected wait faults hit candidate cleanup.
    sup.stop().await.unwrap();

    sup.fault_hooks()
        .next_state_commit_failures
        .store(1, Ordering::SeqCst);
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(10, Ordering::SeqCst);
    let mut input = candidate(&s);
    input.settings.mode = "global".to_string();
    let err = sup.apply(input).await.unwrap_err();
    assert!(!err.to_string().is_empty());

    let st1 = sup.status();
    assert!(
        matches!(st1.state, CoreState::Crashed { .. }),
        "must be Crashed: {st1:?}"
    );
    let state0 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(
        state0.active_config_generation.as_deref(),
        Some(&gen0[..]),
        "active LKG pointer unchanged on failed pre-commit"
    );
    let p0 = state0
        .pending
        .as_ref()
        .expect("pending retained with recovery_error");
    assert!(p0.recovery_error.is_some());
    let spawns_at_failure = sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst);
    assert!(spawns_at_failure >= 1);
    let candidate_pid = st1.pid.expect("retained candidate pid reported");
    assert!(
        process_alive(candidate_pid),
        "candidate child retained alive"
    );

    // Stop while wait timeout fault persists also fails and spawns nothing.
    let stop1 = sup.stop().await;
    assert!(stop1.is_err());
    assert!(matches!(sup.status().state, CoreState::Crashed { .. }));
    assert_eq!(
        sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst),
        spawns_at_failure,
        "NO replacement spawned after candidate cleanup failure"
    );

    // After clearing wait fault, Stop reaps retained candidate but keeps Crashed + pending recovery_error.
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(0, Ordering::SeqCst);
    let stopped2 = sup.stop().await.unwrap();
    assert!(
        !process_alive(candidate_pid),
        "retained candidate reaped by Stop"
    );
    assert!(
        matches!(stopped2.state, CoreState::Crashed { .. }),
        "Stop must not overwrite Crashed: {stopped2:?}"
    );
    assert!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .pending
            .as_ref()
            .unwrap()
            .recovery_error
            .is_some()
    );

    // Explicit recover restores previous active LKG (rule mode).
    let recovered = sup.recover().await.expect("recover restores LKG");
    assert!(matches!(recovered.state, CoreState::Running { .. }));
    assert!(recovered.active_config_generation.is_some());
    assert_eq!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .active_config_generation,
        recovered.active_config_generation
    );
    let rctrl = recovered.controller_port.unwrap();
    let client = core_api::LocalTransport::new(rctrl, s.controller_secret.clone()).unwrap();
    assert_eq!(client.configs().await.unwrap().mode, "rule");
    assert!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .pending
            .is_none()
    );

    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_port_adjusted_pre_commit_failure_restores_previous_active() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 2000);
    opts.auto_restart = false;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    sup.stop().await.unwrap();

    // Block both committed ports so restart must create port-adjusted candidate generation.
    let b1 = bind_blocker(st0.mixed_port.unwrap());
    let b2 = bind_blocker(st0.controller_port.unwrap());

    sup.fault_hooks()
        .next_state_commit_failures
        .store(1, Ordering::SeqCst);
    let err = sup.restart().await.unwrap_err();
    assert!(!err.to_string().contains(&s.controller_secret));

    let st1 = sup.status();
    assert!(
        matches!(st1.state, CoreState::Running { .. }),
        "expected LKG restored Running: {st1:?}"
    );
    let active_now = st1.active_config_generation.clone().unwrap();
    assert!(process_alive(st1.pid.unwrap()));
    assert!(
        st1.last_error
            .as_deref()
            .unwrap_or("")
            .contains("previous active restored")
    );
    assert!(sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst) >= 3);
    for old_pid in spawn_log_pids(&paths) {
        if Some(old_pid) != st1.pid {
            assert!(
                !process_alive(old_pid),
                "no non-current fake process leaked: {old_pid}"
            );
        }
    }

    let store = RuntimeStore::from_paths(paths.clone());
    let state = store.load_state().unwrap();
    assert_eq!(
        state.active_config_generation.as_deref(),
        Some(&active_now[..])
    );
    assert!(state.pending.is_none());
    store
        .verify_generation(&active_now, &state.active_config_sha256.clone().unwrap())
        .unwrap();

    // Verify live controller serves committed LKG config.
    let client =
        core_api::LocalTransport::new(st1.controller_port.unwrap(), s.controller_secret.clone())
            .unwrap();
    assert_eq!(client.configs().await.unwrap().mode, "rule");

    drop(b1);
    drop(b2);
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_port_adjusted_pre_commit_failure_with_wait_failure_keeps_crashed() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 2000);
    opts.auto_restart = false;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    let active_gen0 = st0.active_config_generation.clone().unwrap();
    sup.stop().await.unwrap();

    let b1 = bind_blocker(st0.mixed_port.unwrap());
    let b2 = bind_blocker(st0.controller_port.unwrap());

    sup.fault_hooks()
        .next_state_commit_failures
        .store(1, Ordering::SeqCst);
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(12, Ordering::SeqCst);
    let err = sup.restart().await.unwrap_err();
    assert!(!err.to_string().is_empty());
    let spawns_at_failure = sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst);
    assert!(spawns_at_failure >= 2);

    let st1 = sup.status();
    assert!(matches!(st1.state, CoreState::Crashed { .. }));
    assert_eq!(
        sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst),
        spawns_at_failure,
        "NO replacement spawned after candidate cleanup failure"
    );
    let candidate_pid = st1.pid.unwrap();
    assert!(process_alive(candidate_pid));
    let state0 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(
        state0.active_config_generation.as_deref(),
        Some(&active_gen0[..])
    );
    assert!(state0.pending.as_ref().unwrap().recovery_error.is_some());

    // While cleanup fault persists, Stop cannot overwrite Crashed.
    let _ = sup.stop().await;
    assert!(matches!(sup.status().state, CoreState::Crashed { .. }));
    assert_eq!(
        sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst),
        spawns_at_failure,
        "NO replacement spawned after candidate cleanup failure"
    );

    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(0, Ordering::SeqCst);
    let stopped = sup.stop().await.unwrap();
    assert!(!process_alive(candidate_pid));
    assert!(matches!(stopped.state, CoreState::Crashed { .. }));
    assert!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .pending
            .is_some()
    );

    // Release port blockers and recover -> previous active gen0 reused on original ports.
    drop(b1);
    drop(b2);
    let recovered = sup
        .recover()
        .await
        .expect("recover restores original active LKG");
    assert!(matches!(recovered.state, CoreState::Running { .. }));
    assert!(recovered.active_config_generation.is_some());
    assert_eq!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .active_config_generation,
        recovered.active_config_generation
    );

    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_apply_transfers_protection_and_prunes_stale_generations() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    let mut base_settings = s.core_settings_snapshot();
    base_settings.mixed_port = st0.mixed_port.unwrap();
    base_settings.controller_port = st0.controller_port.unwrap();

    for i in 0..6 {
        let mut input = candidate(&s);
        input.settings = base_settings.clone();
        input.merge_yaml = Some(format!(
            "prepend-rules:\n  - DOMAIN-SUFFIX,hot{i}.example,DIRECT\n"
        ));
        let st = sup.apply(input).await.expect("hot apply commits");
        let active = st.active_config_generation.unwrap();
        let protected = sup.runtime_store_handle().protected_generations();
        assert_eq!(
            protected,
            vec![active],
            "exactly one protected generation after hot apply #{i} (transferred cleanly)"
        );
    }

    // Only active + one history are referenced by state; protected set has no stale generations.
    sup.runtime_store_handle().prune_now().unwrap();
    assert!(prev_yaml_path(&paths, &st0_active_or_current(&sup)).exists());
    assert!(
        !prev_yaml_path(&paths, &gen0).exists(),
        "initial unreferenced generation file pruned from disk"
    );

    sup.stop().await.unwrap();
    assert!(
        sup.runtime_store_handle()
            .protected_generations()
            .is_empty(),
        "protected set empty after stop"
    );
    sup.shutdown().await.unwrap();
    assert!(
        sup.runtime_store_handle()
            .protected_generations()
            .is_empty()
    );
}

fn st0_active_or_current(sup: &CoreSupervisor) -> String {
    sup.status().active_config_generation.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_exit_unprotects_and_prunes_cleanly() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(
        paths.clone(),
        make_options(&bin, &s, 2000).with_auto_restart(false),
    )
    .unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    let pid0 = st0.pid.unwrap();
    let mut base_settings = s.core_settings_snapshot();
    base_settings.mixed_port = st0.mixed_port.unwrap();
    base_settings.controller_port = st0.controller_port.unwrap();

    let mut input = candidate(&s);
    input.settings = base_settings.clone();
    input.merge_yaml =
        Some("prepend-rules:\n  - DOMAIN-SUFFIX,preexit.example,DIRECT\n".to_string());
    let st1 = sup.apply(input).await.unwrap();
    let gen1 = st1.active_config_generation.clone().unwrap();
    assert_eq!(
        sup.runtime_store_handle().protected_generations(),
        vec![gen1.clone()]
    );

    // Kill core externally with auto_restart=false -> handle_unexpected_exit unprotects waited instance.
    terminate_pid(pid0);
    assert!(
        wait_until(Duration::from_secs(10), || matches!(
            sup.status().state,
            CoreState::Crashed { .. }
        ))
        .await,
        "supervisor enters Crashed after external kill with auto_restart disabled"
    );
    assert!(
        sup.runtime_store_handle()
            .protected_generations()
            .is_empty(),
        "unexpected exit must unprotect its generation"
    );
    assert!(!process_alive(pid0));

    // Active LKG file on disk must still be retained by state.json active pointer.
    sup.runtime_store_handle().prune_now().unwrap();
    assert!(
        prev_yaml_path(&paths, &gen1).exists(),
        "active LKG file kept on disk"
    );

    // New start commits a new active generation, moving old gen1 to single history; prune removes gen0.
    let mut next_input = candidate(&s);
    next_input.settings = base_settings;
    let st2 = sup.start(next_input).await.unwrap();
    let gen2 = st2.active_config_generation.clone().unwrap();
    assert_ne!(gen2, gen1);
    assert_eq!(
        sup.runtime_store_handle().protected_generations(),
        vec![gen2.clone()]
    );
    sup.runtime_store_handle().prune_now().unwrap();
    assert!(prev_yaml_path(&paths, &gen2).exists());
    assert!(
        !prev_yaml_path(&paths, &gen0).exists(),
        "unreferenced gen0 pruned after rotation"
    );

    sup.shutdown().await.unwrap();
    assert!(
        sup.runtime_store_handle()
            .protected_generations()
            .is_empty()
    );
}

// ===================== Round-4 review regression =====================

async fn crashed_pending_lkg_supervisor() -> (tempfile::TempDir, CoreSupervisor, String, String) {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let s = settings_free();
    let mut opts = make_options(&bin, &s, 2000).with_hot_reload(false);
    opts.auto_restart = false;
    let sup = CoreSupervisor::new(AppPaths::new(home.path()), opts).unwrap();
    let st0 = sup.start(candidate(&s)).await.unwrap();
    let gen0 = st0.active_config_generation.clone().unwrap();
    sup.stop().await.unwrap();

    // Create genuine Crashed state with pending + recovery_error (candidate wait failed after pre-commit failure).
    sup.fault_hooks()
        .next_state_commit_failures
        .store(1, Ordering::SeqCst);
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(5, Ordering::SeqCst);
    let mut input = candidate(&s);
    input.settings.mode = "global".to_string();
    let err = sup.apply(input).await.unwrap_err();
    assert!(err.to_string().contains("cleanup") || !err.to_string().is_empty());
    sup.fault_hooks()
        .next_stop_wait_timeouts
        .store(0, Ordering::SeqCst);
    let _ = sup.stop().await;

    let paths = AppPaths::new(home.path());
    let state = RuntimeStore::from_paths(paths).load_state().unwrap();
    assert_eq!(state.active_config_generation.as_deref(), Some(&gen0[..]));
    assert!(state.pending.as_ref().unwrap().recovery_error.is_some());
    assert!(matches!(sup.status().state, CoreState::Crashed { .. }));
    let secret = s.controller_secret.clone();
    (home, sup, gen0, secret)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_recover_failure_retains_pending_recovery_error_and_stop_stays_crashed() {
    let (_home, sup, gen0, _secret) = crashed_pending_lkg_supervisor().await;
    let paths = AppPaths::new(_home.path());

    // Same-port LKG restart fails at process startup (fail_start before bind -> no port change).
    write_behavior(&paths, &json!({ "mode": "normal", "fail_start": true }));
    let spawns_before = sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst);
    let err = sup.recover().await.unwrap_err();
    assert!(!err.to_string().is_empty());
    assert_eq!(
        sup.fault_hooks().spawn_attempts.load(Ordering::SeqCst) - spawns_before,
        1,
        "failed recovery was a single same-port LKG restart attempt (no port-retry spawn)"
    );

    assert!(
        matches!(sup.status().state, CoreState::Crashed { .. }),
        "must remain Crashed after failed Recover: {:?}",
        sup.status()
    );
    let state1 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state1.active_config_generation.as_deref(), Some(&gen0[..]));
    let p1 = state1
        .pending
        .as_ref()
        .expect("pending must NOT be erased by failed manual Recover");
    assert!(
        p1.recovery_error
            .as_ref()
            .map(|e| !e.is_empty())
            .unwrap_or(false),
        "recovery_error must remain set"
    );

    // Subsequent successful Stop must STILL report Crashed and retain pending + recovery_error.
    let stopped = sup.stop().await.unwrap();
    assert!(
        matches!(stopped.state, CoreState::Crashed { .. }),
        "successful Stop must still report Crashed when failed recovery pending remains: {stopped:?}"
    );
    assert!(matches!(sup.status().state, CoreState::Crashed { .. }));
    let state2 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state2.active_config_generation.as_deref(), Some(&gen0[..]));
    assert!(state2.pending.as_ref().unwrap().recovery_error.is_some());

    for pid in spawn_log_pids(&paths) {
        assert!(!process_alive(pid), "no orphan fake PID {pid} left alive");
    }
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_recover_clears_pending_only_after_verified_restoration() {
    let (home, sup, _gen0, secret) = crashed_pending_lkg_supervisor().await;
    let paths = AppPaths::new(home.path());

    // Slow LKG startup (700ms) so we can observe pending state mid-recovery before verification.
    write_behavior(&paths, &json!({ "mode": "normal", "ready_delay_ms": 700 }));
    let sup_rec = sup.clone();
    let recover_task = tokio::spawn(async move { sup_rec.recover().await });

    let saw_starting = wait_until(Duration::from_secs(3), || {
        matches!(sup.status().state, CoreState::Starting { .. }) && !recover_task.is_finished()
    })
    .await;
    assert!(
        saw_starting,
        "observed recovery in Starting state before completion"
    );

    let mid_state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    let mid_pending = mid_state
        .pending
        .as_ref()
        .expect("pending retained mid-recovery");
    assert!(
        mid_pending.recovery_error.is_some(),
        "recovery_error not cleared before verified success"
    );

    let recovered = recover_task
        .await
        .unwrap()
        .expect("subsequent Recover succeeds");
    assert!(matches!(recovered.state, CoreState::Running { .. }));
    assert!(recovered.active_config_generation.is_some());
    assert_eq!(
        RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap()
            .active_config_generation,
        recovered.active_config_generation
    );
    let final_state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert!(
        final_state.pending.is_none(),
        "pending cleared only after verified LKG restoration"
    );

    let client = core_api::LocalTransport::new(recovered.controller_port.unwrap(), secret).unwrap();
    assert_eq!(client.configs().await.unwrap().mode, "rule");
    assert!(process_alive(recovered.pid.unwrap()));

    // Clean Stop after verified recovery now transitions normally to Stopped.
    let stopped = sup.stop().await.unwrap();
    assert_eq!(stopped.state, CoreState::Stopped);
    sup.shutdown().await.unwrap();
}

// ===================== Round-5 review regression =====================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successful_same_port_restart_clears_pending_and_clean_stop_is_stopped() {
    let (_home, sup, _gen0, _secret) = crashed_pending_lkg_supervisor().await;
    let paths = AppPaths::new(_home.path());

    let before_state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert!(
        before_state
            .pending
            .as_ref()
            .unwrap()
            .recovery_error
            .is_some()
    );
    assert!(matches!(sup.status().state, CoreState::Crashed { .. }));

    // Same-port verified LKG restart (is_new_config == false path: no commit_active to clear pending).
    let restarted = sup
        .restart()
        .await
        .expect("successful same-port Restart on LKG");
    assert!(matches!(restarted.state, CoreState::Running { .. }));
    assert!(restarted.active_config_generation.is_some());

    let mid_state = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert!(
        mid_state.pending.is_none(),
        "stale pending recovery state must be cleared after verified Restart Running"
    );
    assert_eq!(
        mid_state.active_config_generation, restarted.active_config_generation,
        "persisted active matches running LKG"
    );

    // Subsequent clean Stop must now report Stopped (no leftover pending recovery_error).
    let stopped = sup.stop().await.unwrap();
    assert_eq!(
        stopped.state,
        CoreState::Stopped,
        "clean Stop after verified Restart must report Stopped: {stopped:?}"
    );
    assert_eq!(sup.status().state, CoreState::Stopped);
    assert!(stopped.pid.is_none());
    sup.shutdown().await.unwrap();
}

#[test]
fn relative_core_binary_path_still_rejected() {
    let home = tempfile::tempdir().unwrap();
    let opts = SupervisorOptions::new(PathBuf::from("relative/mihomo.exe"), AppSettings::default());
    let err = CoreSupervisor::new(AppPaths::new(home.path()), opts).unwrap_err();
    assert!(matches!(
        err,
        core_manager::SupervisorError::CorePathNotAbsolute { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn layered_global_and_profile_merge_hot_reload_and_reject_preserves_active() {
    let bin = fake_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let sup = CoreSupervisor::new(paths.clone(), make_options(&bin, &s, 2000)).unwrap();

    let mut initial = candidate(&s);
    initial.global_merge_yaml =
        Some("prepend-rules:\n  - DOMAIN-SUFFIX,global-one.example,DIRECT\n".into());
    let st1 = sup.start(initial).await.unwrap();
    let core_gen = st1.last_core_generation.clone().unwrap();
    let gen1 = st1.active_config_generation.clone().unwrap();
    let gen1_text = std::fs::read_to_string(prev_yaml_path(&paths, &gen1)).unwrap();
    assert!(gen1_text.contains("global-one.example"));

    let mut layered = candidate(&s);
    layered.global_merge_yaml =
        Some("prepend-rules:\n  - DOMAIN-SUFFIX,global-two.example,DIRECT\n".into());
    layered.merge_yaml =
        Some("append-rules:\n  - DOMAIN-SUFFIX,profile-tail.example,DIRECT\n".into());
    let st2 = sup
        .apply(layered)
        .await
        .expect("layered hot reload commits");
    let gen2 = st2.active_config_generation.clone().unwrap();
    assert_ne!(gen2, gen1);
    assert_eq!(st2.last_core_generation.as_deref(), Some(core_gen.as_str()));
    assert_eq!(st2.pid, st1.pid, "hot reload reuses core process");
    let gen2_path = prev_yaml_path(&paths, &gen2);
    let gen2_text = std::fs::read_to_string(&gen2_path).unwrap();
    assert!(gen2_text.contains("global-two.example"));
    assert!(gen2_text.contains("profile-tail.example"));
    assert!(!gen2_text.contains("global-one.example"));

    let store = RuntimeStore::from_paths(paths.clone());
    let hash2 = store
        .load_state()
        .unwrap()
        .committed_metadata
        .unwrap()
        .merge_hash
        .unwrap();

    write_behavior(
        &paths,
        &json!({ "id": "rej-layers", "mode": "reject_unchanged" }),
    );
    let mut rejected = candidate(&s);
    rejected.global_merge_yaml =
        Some("prepend-rules:\n  - DOMAIN-SUFFIX,global-rejected.example,DIRECT\n".into());
    rejected.merge_yaml = Some("append-rules:\n  - DOMAIN-SUFFIX,other.example,DIRECT\n".into());
    let err = sup.apply(rejected).await.unwrap_err();
    assert!(!err.to_string().is_empty());

    let state = store.load_state().unwrap();
    assert_eq!(state.active_config_generation.as_deref(), Some(&gen2[..]));
    assert_eq!(
        state.committed_metadata.unwrap().merge_hash.as_deref(),
        Some(hash2.as_str())
    );
    assert!(state.pending.is_none());
    assert_eq!(
        state.last_operation.unwrap().status,
        OperationStatus::Rejected
    );
    assert_eq!(
        std::fs::read_to_string(&gen2_path).unwrap(),
        gen2_text,
        "committed active generation bytes remain untouched"
    );
    assert_eq!(
        sup.status().last_core_generation.as_deref(),
        Some(&core_gen[..])
    );
    assert!(matches!(sup.status().state, CoreState::Running { .. }));

    sup.stop().await.unwrap();
    sup.shutdown().await.unwrap();
}
