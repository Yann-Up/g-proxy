use super::*;
use crate::paths::AppPaths;
use crate::runtime::process::copy_geo_bundle_files;
use crate::settings::AppSettings;
use crate::supervisor::types::CandidatePrepProbe;
use crate::transaction::RuntimeStore;
use std::sync::OnceLock;

fn fake_core_binary() -> PathBuf {
    let exe_name = format!("fake-mihomo{}", std::env::consts::EXE_SUFFIX);
    let find_in_ancestors = || {
        std::env::current_exe().ok().and_then(|exe| {
            exe.ancestors()
                .map(|dir| dir.join(&exe_name))
                .find(|candidate| candidate.is_file())
        })
    };
    if let Some(pb) = find_in_ancestors() {
        return pb;
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_fake-mihomo") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    static BUILD: OnceLock<()> = OnceLock::new();
    BUILD.get_or_init(|| {
        let _ = std::process::Command::new(env!("CARGO"))
            .args(["build", "--bin", "fake-mihomo", "--locked", "--quiet"])
            .status();
    });
    find_in_ancestors().unwrap_or_else(|| PathBuf::from(&exe_name))
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr().map(|a| a.port()))
        .unwrap_or(17890)
}

fn settings_free() -> AppSettings {
    let mixed = free_port();
    let ctrl = loop {
        let c = free_port();
        if c != mixed && c >= 1024 && mixed >= 1024 {
            break c;
        }
    };
    AppSettings {
        mixed_port: mixed,
        controller_port: ctrl,
        ..AppSettings::default()
    }
}

fn base_yaml() -> String {
    "mode: rule\nallow-lan: false\nproxies:\n  - {name: A, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [A]}\nrules:\n  - MATCH,Proxy\n".to_string()
}

fn candidate(s: &AppSettings) -> CandidateInput {
    CandidateInput {
        source_yaml: Some(base_yaml()),
        merge_yaml: None,
        global_merge_yaml: None,
        settings: s.core_settings_snapshot(),
        profile_id: None,
        source_revision: None,
        settings_revision: 0,
        op_seq: 1,
    }
}

fn make_options(bin: &Path, s: &AppSettings) -> SupervisorOptions {
    SupervisorOptions::new(bin, s.clone()).with_timeouts(
        Duration::from_secs(4),
        Duration::from_millis(50),
        Duration::from_secs(4),
    )
}

fn behavior_path(paths: &AppPaths) -> PathBuf {
    paths.core_data_dir().join("fake-behavior.json")
}

fn write_behavior(paths: &AppPaths, json: &str) {
    std::fs::create_dir_all(paths.core_data_dir()).expect("create fake behavior directory");
    std::fs::write(behavior_path(paths), json).expect("write fake behavior json");
}

fn spawn_log_count(paths: &AppPaths) -> usize {
    std::fs::read_to_string(paths.core_data_dir().join("fake-spawns.log"))
        .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

fn terminate_pid(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
    // SAFETY: OpenProcess returns an owned handle or null (checked); TerminateProcess and CloseHandle
    // use that handle only within this scope and close it exactly once on non-null paths.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !h.is_null() {
            TerminateProcess(h, 1);
            CloseHandle(h);
        }
    }
}

async fn wait_until<F: FnMut() -> bool>(dur: Duration, mut cond: F) -> bool {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        sleep(Duration::from_millis(20)).await;
    }
    cond()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_restart_reaches_later_backoff_rounds_instead_of_first_exit_crash() {
    let bin = fake_core_binary();
    assert!(bin.exists(), "fake binary missing: {bin:?}");
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s).with_auto_restart(true);
    opts.max_port_attempts = 1;
    opts.restart_backoffs = vec![
        Duration::from_millis(80),
        Duration::from_millis(400),
        Duration::from_millis(400),
    ];
    opts.max_restarts_per_minute = 20;
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let st0 = sup.start(candidate(&s)).await.unwrap();
    let pid0 = st0.pid.unwrap();
    let gen0 = st0.last_core_generation.clone().unwrap();
    let spawns_before = spawn_log_count(&paths);

    write_behavior(&paths, r#"{"mode":"normal","fail_start":true}"#);
    terminate_pid(pid0);

    let saw_round_2 = wait_until(Duration::from_secs(8), || {
        matches!(
            sup.status().state,
            CoreState::Restarting { attempt, .. } if attempt >= 2
        )
    })
    .await;
    assert!(
        saw_round_2,
        "first failed restart must not mark Crashed before retry round 2: {:?}",
        sup.status()
    );

    write_behavior(&paths, r#"{"mode":"normal","fail_start":false}"#);
    let recovered = wait_until(Duration::from_secs(12), || {
        let st = sup.status();
        matches!(st.state, CoreState::Running { .. })
            && st.pid.is_some()
            && st.pid != Some(pid0)
            && st.last_core_generation.as_deref() != Some(gen0.as_str())
    })
    .await;
    assert!(
        recovered,
        "expected recovery in retry round 2+: {:?}",
        sup.status()
    );
    assert!(spawn_log_count(&paths) >= spawns_before + 2);
    sup.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_profile_revision_uses_atomic_apply_or_start_from_stopped_and_running() {
    let bin = fake_core_binary();
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s).with_auto_restart(false);
    type SeenProfiles = Vec<(Option<String>, Option<String>)>;
    let seen: Arc<Mutex<SeenProfiles>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_hook = Arc::clone(&seen);
    opts.reconcile_profile = Some(Arc::new(move |pid, rev| {
        seen_for_hook
            .lock()
            .unwrap()
            .push((pid.map(str::to_string), rev.map(str::to_string)));
        Ok(true)
    }));
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let profile_id = "11111111-2222-3333-4444-555555555555";
    let source_revision = "rev-1";
    let source_yaml = "proxies:\n  - {name: N1, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1]}\nrules:\n  - MATCH,Proxy\n".to_string();

    let st1 = sup
        .apply_profile_source(profile_id, source_revision, source_yaml.clone())
        .await
        .unwrap();
    assert!(matches!(st1.state, CoreState::Running { .. }));
    let pid1 = st1.pid;

    let st2 = sup
        .apply_profile_source(profile_id, source_revision, source_yaml)
        .await
        .unwrap();
    assert!(matches!(st2.state, CoreState::Running { .. }));
    assert_eq!(st2.pid, pid1, "same port apply keeps running process");

    {
        let guard = seen.lock().unwrap();
        assert!(
            guard.len() >= 2,
            "profile reconcile hook invoked after commits"
        );
        assert!(guard.iter().all(|(pid, rev)| {
            pid.as_deref() == Some(profile_id) && rev.as_deref() == Some(source_revision)
        }));
    }
    let rt = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert!(rt.active_config_generation.is_some());
    assert!(rt.pending.is_none());
    sup.shutdown().await.unwrap();
}

#[tokio::test]
async fn geo_bundle_copy_uses_unique_tmp_names_and_cleans_residue() {
    let home = tempfile::tempdir().unwrap();
    let bundle_dir = home.path().join("bundle");
    let core_data_dir = home.path().join("core");
    std::fs::create_dir_all(&bundle_dir).unwrap();
    std::fs::create_dir_all(&core_data_dir).unwrap();
    let core_path = bundle_dir.join("mihomo.exe");
    std::fs::write(&core_path, b"bin").unwrap();
    std::fs::write(bundle_dir.join("geoip.metadb"), b"geo-bytes").unwrap();

    tokio::join!(
        copy_geo_bundle_files(core_path.clone(), core_data_dir.clone()),
        copy_geo_bundle_files(core_path, core_data_dir.clone())
    );
    assert_eq!(
        std::fs::read(core_data_dir.join("geoip.metadb")).unwrap(),
        b"geo-bytes"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&core_data_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "geo tmp residue: {leftovers:?}");
}

fn large_local_yaml_input(s: &AppSettings, op_seq: u64, tag: &str) -> CandidateInput {
    let mut yaml = String::with_capacity(800_000);
    yaml.push_str("proxies:\n");
    for i in 0..12_000 {
        yaml.push_str(&format!("  - {{name: local-node-{i}, type: direct}}\n"));
    }
    yaml.push_str("proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n");
    for i in 0..12_000 {
        yaml.push_str(&format!("      - local-node-{i}\n"));
    }
    yaml.push_str("rules:\n");
    for i in 0..4_000 {
        yaml.push_str(&format!("  - DOMAIN-SUFFIX,example-{i}.com,Proxy\n"));
    }
    yaml.push_str("  - MATCH,Proxy\n");
    let merge =
        format!("rules:\n  - DOMAIN-SUFFIX,unique-{tag}-{op_seq}.example,Proxy\n  - MATCH,Proxy\n");
    CandidateInput {
        source_yaml: Some(yaml),
        merge_yaml: Some(merge),
        global_merge_yaml: None,
        settings: s.core_settings_snapshot(),
        profile_id: None,
        source_revision: None,
        settings_revision: op_seq,
        op_seq,
    }
}

fn fake_puts(paths: &AppPaths) -> u64 {
    std::fs::read_to_string(paths.core_data_dir().join("fake-stats.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("puts").and_then(|p| p.as_u64()))
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn local_spawn_and_hot_apply_offload_merge_and_candidate_files_off_worker() {
    let bin = fake_core_binary();
    assert!(bin.exists(), "fake core binary missing");
    let home = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(home.path());
    let s = settings_free();
    let mut opts = make_options(&bin, &s)
        .with_auto_restart(false)
        .with_timeouts(
            Duration::from_secs(20),
            Duration::from_millis(50),
            Duration::from_secs(20),
        );
    opts.hot_reload = true;
    opts.max_port_attempts = 3;
    write_behavior(&paths, r#"{"mode":"normal"}"#);

    let probe = CandidatePrepProbe::default();
    Arc::get_mut(&mut opts.fault_hooks)
        .unwrap()
        .candidate_prep_probe = probe.clone();
    let sup = CoreSupervisor::new(paths.clone(), opts).unwrap();

    let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ticks_inner = ticks.clone();
    let ticker = tokio::spawn(async move {
        loop {
            sleep(Duration::from_millis(1)).await;
            ticks_inner.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let spawn_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let spawn_delta = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let calls = spawn_calls.clone();
        let out = spawn_delta.clone();
        let t = ticks.clone();
        *probe.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(move || {
            let baseline = t.load(std::sync::atomic::Ordering::SeqCst);
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < deadline {
                let delta = t
                    .load(std::sync::atomic::Ordering::SeqCst)
                    .saturating_sub(baseline);
                if delta >= 3 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let final_delta = t
                .load(std::sync::atomic::Ordering::SeqCst)
                .saturating_sub(baseline);
            out.store(final_delta, std::sync::atomic::Ordering::SeqCst);
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
    }
    let st1 = tokio::time::timeout(
        Duration::from_secs(30),
        sup.start(large_local_yaml_input(&s, 1, "spawn")),
    )
    .await
    .expect("local spawn candidate finished within timeout")
    .expect("local spawn candidate succeeded");
    assert!(st1.pid.is_some());
    assert_eq!(
        spawn_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "spawn candidate merge/prepare/begin_applying ran exactly once"
    );
    let spawn_tick_delta = spawn_delta.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        spawn_tick_delta >= 3,
        "ticker must advance >=3 within local spawn candidate closure; delta={spawn_tick_delta}"
    );

    let active_gen_1 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap()
        .active_config_generation
        .clone()
        .expect("spawn committed active generation");
    let pid_1 = st1.pid.unwrap();
    let puts_before = fake_puts(&paths);

    let hot_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hot_delta = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let calls = hot_calls.clone();
        let out = hot_delta.clone();
        let t = ticks.clone();
        *probe.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(move || {
            let baseline = t.load(std::sync::atomic::Ordering::SeqCst);
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < deadline {
                let delta = t
                    .load(std::sync::atomic::Ordering::SeqCst)
                    .saturating_sub(baseline);
                if delta >= 3 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let final_delta = t
                .load(std::sync::atomic::Ordering::SeqCst)
                .saturating_sub(baseline);
            out.store(final_delta, std::sync::atomic::Ordering::SeqCst);
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
    }
    let st2 = tokio::time::timeout(
        Duration::from_secs(30),
        sup.apply(large_local_yaml_input(&s, 2, "hot")),
    )
    .await
    .expect("local hot apply finished within timeout")
    .expect("local hot apply succeeded");
    assert_eq!(st2.pid, Some(pid_1), "hot reload kept same core process");
    assert!(
        matches!(st2.state, CoreState::Running { .. }),
        "status running after hot apply"
    );
    assert_eq!(
        hot_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "hot candidate merge/prepare/begin_applying ran exactly once"
    );
    let hot_tick_delta = hot_delta.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        hot_tick_delta >= 3,
        "ticker must advance >=3 within local hot apply candidate closure; delta={hot_tick_delta}"
    );
    assert_eq!(
        fake_puts(&paths),
        puts_before + 1,
        "exactly one PUT /configs reload executed"
    );
    let active_gen_2 = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap()
        .active_config_generation
        .clone()
        .expect("hot committed active generation");
    assert_ne!(
        active_gen_1, active_gen_2,
        "hot apply committed new config generation"
    );

    let bad_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let calls = bad_calls.clone();
        *probe.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(move || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
    }
    let mut bad_input = large_local_yaml_input(&s, 3, "bad");
    bad_input.source_yaml = Some("tun: [unclosed\n".to_string());
    let bad_err = sup.apply(bad_input).await.unwrap_err();
    assert!(
        matches!(bad_err, SupervisorError::Config(_)),
        "local merge error mapping preserved: {bad_err:?}"
    );
    assert_eq!(bad_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    let after_bad = RuntimeStore::from_paths(paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(
        after_bad.active_config_generation.as_deref(),
        Some(active_gen_2.as_str()),
        "failed candidate generation did not replace committed LKG"
    );
    assert_eq!(
        sup.status().pid,
        Some(pid_1),
        "failed merge left running LKG untouched"
    );

    ticker.abort();
    sup.shutdown().await.unwrap();
}
