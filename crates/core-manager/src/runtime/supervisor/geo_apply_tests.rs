use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::geo::{
    BundleRollbackOutcome, CoreRecoveryOutcome, GEO_FILE_NAMES, GeoBundleFailure, GeoCommitHooks,
    GeoError, GeoFailureStage, GeoFileDigest, GeoLocalApplyRequest, GeoProvenance, NoopGeoHooks,
    commit_geo_bundle, rollback_outcome_text_zh,
};
use crate::paths::AppPaths;
use crate::settings::AppSettings;
use crate::supervisor::{
    CandidateInput, CoreState, CoreStatus, CoreSupervisor, SupervisorError, SupervisorOptions,
};
use crate::transaction::RuntimeStore;
use std::sync::mpsc;
use tokio_util::sync::CancellationToken;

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
    static CURSOR: OnceLock<AtomicU32> = OnceLock::new();
    static USED: OnceLock<Mutex<std::collections::HashSet<u16>>> = OnceLock::new();
    let cursor = CURSOR.get_or_init(|| {
        let seed = std::net::TcpListener::bind("127.0.0.1:0")
            .map(|l| l.local_addr().map(|a| u32::from(a.port())).unwrap_or(23456))
            .unwrap_or(23456);
        AtomicU32::new(20000 + (seed % 20000))
    });
    let used = USED.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    for _ in 0..500 {
        let n = cursor.fetch_add(1, Ordering::Relaxed);
        let candidate = 10240 + ((n - 10240) % 50000) as u16;
        let mut guard = used.lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains(&candidate) {
            continue;
        }
        if std::net::TcpListener::bind(("127.0.0.1", candidate)).is_ok() {
            guard.insert(candidate);
            return candidate;
        }
    }
    17891
}

fn settings_free() -> AppSettings {
    let mixed = free_port();
    let ctrl = loop {
        let c = free_port();
        if c != mixed {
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
    "mode: rule\nallow-lan: false\nproxies:\n  - {name: A, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [A]}\nrules:\n  - MATCH,Proxy\n".to_owned()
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

fn make_geo_bytes(name: &str, seed: u8) -> Vec<u8> {
    let len = 12 * 1024usize;
    let mut out = Vec::with_capacity(len);
    let mut state = u32::from(seed).wrapping_add(71);
    for _ in 0..len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push((state >> 24) as u8);
    }
    if name == "geosite.dat" {
        out[0] = 0x0A;
        out[1] = 0x20;
        out[2] = 0x08;
        out[3] = 0x01;
    } else {
        let marker = b"\xab\xcd\xefMaxMind.com";
        let at = len - 256;
        out[at..at + marker.len()].copy_from_slice(marker);
    }
    out
}

fn make_bundle(seed: u8) -> [(String, Vec<u8>); 3] {
    GEO_FILE_NAMES.map(|n| (n.to_owned(), make_geo_bytes(n, seed)))
}

fn make_prov(bundle: &[(String, Vec<u8>); 3], commit_ch: char) -> GeoProvenance {
    GeoProvenance {
        schema_version: 1,
        commit_sha: commit_ch.to_string().repeat(40),
        source_label: "github-meta-rules-dat".to_owned(),
        release_id: Some(700),
        asset_ids: vec![1000, 1001, 1002],
        applied_at_unix: 1_800_000_000,
        files: bundle
            .iter()
            .map(|(n, b)| GeoFileDigest::from_bytes(n, b))
            .collect(),
    }
}

fn running_gen(st: &CoreStatus) -> String {
    match &st.state {
        CoreState::Running { core_generation } => core_generation.clone(),
        other => panic!("expected running core, got {other:?}"),
    }
}

fn spawn_log_count(paths: &AppPaths) -> usize {
    std::fs::read_to_string(paths.core_data_dir().join("fake-spawns.log"))
        .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

fn write_behavior(paths: &AppPaths, json: &str) {
    std::fs::write(paths.core_data_dir().join("fake-behavior.json"), json)
        .expect("write fake behavior file");
}

async fn wait_until<F: FnMut() -> bool>(dur: Duration, mut cond: F) -> bool {
    let deadline = tokio::time::Instant::now() + dur;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cond()
}

struct RunningFixture {
    _tmp: tempfile::TempDir,
    paths: AppPaths,
    settings: AppSettings,
    sup: CoreSupervisor,
    gen1: String,
    v1: [(String, Vec<u8>); 3],
    p1: GeoProvenance,
}

async fn running_fixture() -> RunningFixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = AppPaths::new(tmp.path().join("home"));
    let settings = settings_free();
    let opts = SupervisorOptions::new(fake_core_binary(), settings.clone())
        .with_timeouts(
            Duration::from_secs(5),
            Duration::from_millis(50),
            Duration::from_secs(5),
        )
        .with_max_port_attempts(2)
        .with_hot_reload(false);
    let mut opts = opts;
    opts.auto_restart = false;
    let sup = CoreSupervisor::new(paths.clone(), opts).expect("create supervisor");
    let v1 = make_bundle(11);
    let p1 = make_prov(&v1, 'a');
    commit_geo_bundle(&paths.core_data_dir(), &v1, &p1, &NoopGeoHooks).expect("seed v1 geo");
    let st = sup
        .start(candidate(&settings))
        .await
        .expect("start fake core");
    let gen1 = running_gen(&st);
    RunningFixture {
        _tmp: tmp,
        paths,
        settings,
        sup,
        gen1,
        v1,
        p1,
    }
}

struct PauseAtFirstRename {
    reached: Arc<AtomicBool>,
    release_rx: Mutex<mpsc::Receiver<()>>,
}

impl GeoCommitHooks for PauseAtFirstRename {
    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == 0 {
            self.reached.store(true, Ordering::SeqCst);
            self.release_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv_timeout(Duration::from_secs(15))
                .map_err(|_| GeoError::Io {
                    operation: "test pause hook timed out waiting for release",
                    kind: std::io::ErrorKind::TimedOut,
                })?;
        }
        Ok(())
    }
}

fn pause_hook() -> (Arc<dyn GeoCommitHooks>, Arc<AtomicBool>, mpsc::Sender<()>) {
    let (tx, rx) = mpsc::channel();
    let reached = Arc::new(AtomicBool::new(false));
    let hook = Arc::new(PauseAtFirstRename {
        reached: reached.clone(),
        release_rx: Mutex::new(rx),
    });
    (hook, reached, tx)
}

#[tokio::test]
async fn preexisting_user_stop_and_stale_expected_gen_respected_before_acquire() {
    let fx = running_fixture().await;
    let v2 = make_bundle(22);
    let p2 = make_prov(&v2, 'b');

    // Pre-existing user Stop completed before Geo command acquires actor exclusion.
    fx.sup.stop().await.expect("user stop core");
    assert!(matches!(fx.sup.status().state, CoreState::Stopped));
    let err: GeoBundleFailure = fx
        .sup
        .apply_geo_bundle(
            GeoLocalApplyRequest::new(Some(fx.gen1.clone()), v2.clone(), p2.clone()),
            CancellationToken::new(),
        )
        .await
        .expect_err("must reject stale expected running gen after user stop");
    assert_eq!(err.stage, GeoFailureStage::Precondition);
    assert_eq!(err.rollback, BundleRollbackOutcome::Untouched);
    assert_eq!(err.recovery, CoreRecoveryOutcome::NotAttempted);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        matches!(fx.sup.status().state, CoreState::Stopped),
        "user stop was overridden"
    );
    assert_eq!(
        spawn_log_count(&fx.paths),
        1,
        "unexpected new core process spawned"
    );
    for (name, bytes) in &fx.v1 {
        assert_eq!(
            std::fs::read(fx.paths.core_data_dir().join(name)).unwrap(),
            *bytes
        );
    }

    // Stopped core with v2 files does not spawn/restart on Geo apply.
    let ok_stopped = fx
        .sup
        .apply_geo_bundle(
            GeoLocalApplyRequest::new(None, v2.clone(), p2),
            CancellationToken::new(),
        )
        .await
        .expect("stopped local update applies files without restart");
    assert!(ok_stopped.updated && !ok_stopped.core_reloaded && !ok_stopped.core_running);
    assert!(matches!(fx.sup.status().state, CoreState::Stopped));
    assert_eq!(spawn_log_count(&fx.paths), 1);
    for (name, bytes) in &v2 {
        assert_eq!(
            std::fs::read(fx.paths.core_data_dir().join(name)).unwrap(),
            *bytes
        );
    }
    fx.sup.shutdown().await.ok();
}

#[tokio::test]
async fn start_core_during_geo_apply_cannot_run_on_old_files_and_order_proven() {
    let fx = running_fixture().await;
    let v2 = make_bundle(33);
    let p2 = make_prov(&v2, 'c');
    let (hook, reached, release_tx) = pause_hook();

    let req = GeoLocalApplyRequest::new(Some(fx.gen1.clone()), v2.clone(), p2).with_hooks(hook);
    let sup_geo = fx.sup.clone();
    let geo_task = tokio::spawn(async move {
        sup_geo
            .apply_geo_bundle(req, CancellationToken::new())
            .await
    });
    assert!(wait_until(Duration::from_secs(5), || reached.load(Ordering::SeqCst)).await);
    assert_eq!(
        spawn_log_count(&fx.paths),
        1,
        "core must be stopped before pause point"
    );

    let start_finished = Arc::new(AtomicBool::new(false));
    let sf_flag = start_finished.clone();
    let sup_user = fx.sup.clone();
    let settings_user = fx.settings.clone();
    let start_task = tokio::spawn(async move {
        let r = sup_user.start(candidate(&settings_user)).await;
        sf_flag.store(true, Ordering::SeqCst);
        r
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !start_finished.load(Ordering::SeqCst),
        "StartCore interleaved inside Geo apply"
    );
    assert_eq!(
        spawn_log_count(&fx.paths),
        1,
        "StartCore spawned process during Geo window"
    );
    assert!(!geo_task.is_finished());

    release_tx.send(()).expect("release geo hook");
    let geo_report = geo_task.await.unwrap().expect("geo apply succeeds");
    assert!(geo_report.updated && geo_report.core_reloaded && geo_report.core_running);

    let start_res = start_task.await.unwrap();
    assert!(
        matches!(start_res, Err(SupervisorError::AlreadyRunning)),
        "user Start must run only AFTER geo restarted core: {start_res:?}"
    );
    assert_eq!(
        spawn_log_count(&fx.paths),
        2,
        "only initial + geo restart spawns expected"
    );
    for (name, bytes) in &v2 {
        assert_eq!(
            std::fs::read(fx.paths.core_data_dir().join(name)).unwrap(),
            *bytes
        );
    }
    fx.sup.stop().await.ok();
}

#[tokio::test]
async fn queued_stop_after_geo_is_not_overridden_by_geo_restart() {
    let fx = running_fixture().await;
    let v2 = make_bundle(44);
    let p2 = make_prov(&v2, 'd');
    let (hook, reached, release_tx) = pause_hook();

    let req = GeoLocalApplyRequest::new(Some(fx.gen1.clone()), v2.clone(), p2).with_hooks(hook);
    let sup_geo = fx.sup.clone();
    let geo_task = tokio::spawn(async move {
        sup_geo
            .apply_geo_bundle(req, CancellationToken::new())
            .await
    });
    assert!(wait_until(Duration::from_secs(5), || reached.load(Ordering::SeqCst)).await);

    // Queue user Stop AFTER Geo apply is already inside its commit handler.
    let sup_user = fx.sup.clone();
    let stop_task = tokio::spawn(async move { sup_user.stop().await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !stop_task.is_finished(),
        "queued Stop must wait for Geo handler to finish"
    );
    assert!(!geo_task.is_finished());
    assert_eq!(spawn_log_count(&fx.paths), 1);

    release_tx.send(()).expect("release geo hook");
    let geo_report = geo_task
        .await
        .unwrap()
        .expect("geo restart finished before queued Stop");
    assert!(geo_report.updated && geo_report.core_reloaded);
    let after_stop = stop_task.await.unwrap().expect("queued user stop succeeds");
    assert!(matches!(after_stop.state, CoreState::Stopped));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let final_st = fx.sup.status();
    assert!(
        matches!(final_st.state, CoreState::Stopped),
        "queued Stop was overridden: {final_st:?}"
    );
    assert!(!final_st.desired_running);
    assert_eq!(
        spawn_log_count(&fx.paths),
        2,
        "no extra spawn/restart after user queued Stop"
    );
    for (name, bytes) in &v2 {
        assert_eq!(
            std::fs::read(fx.paths.core_data_dir().join(name)).unwrap(),
            *bytes
        );
    }
}

struct FailCommitAndRollback;

impl GeoCommitHooks for FailCommitAndRollback {
    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == 1 {
            Err(GeoError::Io {
                operation: "injected rename failure after first file committed",
                kind: std::io::ErrorKind::PermissionDenied,
            })
        } else {
            Ok(())
        }
    }

    fn before_rollback(&self) -> Result<(), GeoError> {
        Err(GeoError::Io {
            operation: "injected rollback mechanism failure",
            kind: std::io::ErrorKind::PermissionDenied,
        })
    }
}

#[tokio::test]
async fn local_rollback_failure_is_structured_and_never_claimed_restored() {
    let fx = running_fixture().await;
    let v2 = make_bundle(55);
    let p2 = make_prov(&v2, 'e');
    let req = GeoLocalApplyRequest::new(Some(fx.gen1.clone()), v2.clone(), p2)
        .with_hooks(Arc::new(FailCommitAndRollback));
    let err = fx
        .sup
        .apply_geo_bundle(req, CancellationToken::new())
        .await
        .expect_err("commit must fail");
    assert_eq!(err.stage, GeoFailureStage::Commit);
    match err.rollback {
        BundleRollbackOutcome::RestoreFailed {
            remaining_mismatches,
        } => {
            assert!(remaining_mismatches >= 1, "mismatch count must be nonzero");
        }
        other => panic!("expected RestoreFailed, got {other:?}"),
    }
    assert_eq!(err.recovery, CoreRecoveryOutcome::RestartVerified);
    let msg = err.user_message();
    assert!(
        !msg.contains("已恢复原 Geo 文件"),
        "false restored claim: {msg}"
    );
    assert!(msg.contains("回滚未完成"), "{msg}");
    assert!(
        msg.contains("内核已重启"),
        "recovery restart outcome not surfaced: {msg}"
    );
    // Physical truth: rollback was skipped, so first file is still v2 on disk.
    assert_eq!(
        std::fs::read(fx.paths.core_data_dir().join("geoip.metadb")).unwrap(),
        v2[0].1
    );
    fx.sup.stop().await.ok();
}

struct CancelAndFailRestartHook {
    token: CancellationToken,
    paths: AppPaths,
}

impl GeoCommitHooks for CancelAndFailRestartHook {
    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == 2 {
            write_behavior(&self.paths, "{\"fail_start\": true}");
            self.token.cancel();
        }
        Ok(())
    }
}

#[tokio::test]
async fn local_cancellation_restored_files_but_recovery_restart_failure_distinct() {
    let fx = running_fixture().await;
    let v2 = make_bundle(66);
    let p2 = make_prov(&v2, 'f');
    let token = CancellationToken::new();
    let hook = Arc::new(CancelAndFailRestartHook {
        token: token.clone(),
        paths: fx.paths.clone(),
    });
    let req = GeoLocalApplyRequest::new(Some(fx.gen1.clone()), v2, p2).with_hooks(hook);
    let err = fx
        .sup
        .apply_geo_bundle(req, token)
        .await
        .expect_err("cancelled geo op must return error");
    assert_eq!(err.stage, GeoFailureStage::Cancelled);
    assert_eq!(err.rollback, BundleRollbackOutcome::RestoredVerified);
    assert_eq!(err.recovery, CoreRecoveryOutcome::RestartFailed);
    let msg = err.user_message();
    assert!(msg.contains("已恢复原 Geo 文件（逐字节校验通过）"), "{msg}");
    assert!(msg.contains("内核恢复重启失败"), "{msg}");
    for (name, bytes) in &fx.v1 {
        assert_eq!(
            std::fs::read(fx.paths.core_data_dir().join(name)).unwrap(),
            *bytes
        );
    }
    assert!(matches!(
        fx.sup.status().state,
        CoreState::Crashed { .. } | CoreState::Stopped
    ));
    write_behavior(&fx.paths, "{}");
    fx.sup.shutdown().await.ok();
}

struct ReloadFailThenRecoverHook {
    paths: AppPaths,
}

impl GeoCommitHooks for ReloadFailThenRecoverHook {
    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == 3 {
            write_behavior(&self.paths, "{\"fail_start\": true}");
        }
        Ok(())
    }

    fn before_rollback(&self) -> Result<(), GeoError> {
        write_behavior(&self.paths, "{}");
        Ok(())
    }
}

#[tokio::test]
async fn local_reload_failure_rolls_back_bytes_and_recovers_clean_lkg() {
    let fx = running_fixture().await;
    let v2 = make_bundle(77);
    let p2 = make_prov(&v2, '9');
    let hook = Arc::new(ReloadFailThenRecoverHook {
        paths: fx.paths.clone(),
    });
    let req = GeoLocalApplyRequest::new(Some(fx.gen1.clone()), v2, p2).with_hooks(hook);
    let err = fx
        .sup
        .apply_geo_bundle(req, CancellationToken::new())
        .await
        .expect_err("injected reload failure must return error");
    assert_eq!(err.stage, GeoFailureStage::Reload);
    assert_eq!(err.rollback, BundleRollbackOutcome::RestoredVerified);
    assert_eq!(err.recovery, CoreRecoveryOutcome::RestartVerified);
    for (name, bytes) in &fx.v1 {
        assert_eq!(
            std::fs::read(fx.paths.core_data_dir().join(name)).unwrap(),
            *bytes
        );
    }
    assert!(matches!(fx.sup.status().state, CoreState::Running { .. }));
    let rt_state = RuntimeStore::from_paths(fx.paths.clone())
        .load_state()
        .unwrap();
    let pending_rec_err = rt_state.pending.and_then(|p| p.recovery_error);
    assert!(
        pending_rec_err.is_none(),
        "stale recovery_error left after verified recovery: {pending_rec_err:?}"
    );
    assert_eq!(
        rollback_outcome_text_zh(err.rollback),
        "已恢复原 Geo 文件（逐字节校验通过）"
    );
    fx.sup.stop().await.ok();
}

#[tokio::test]
async fn user_stop_before_mailbox_ordering_preexisting_stopped_not_restarted() {
    let fx = running_fixture().await;
    let v2 = make_bundle(88);
    let p2 = make_prov(&v2, '8');
    // Expect Stopped but core is actually Running -> precondition mismatch leaves core running.
    let err = fx
        .sup
        .apply_geo_bundle(
            GeoLocalApplyRequest::new(None, v2, p2),
            CancellationToken::new(),
        )
        .await
        .expect_err("mismatched stopped expectation must fail");
    assert_eq!(err.stage, GeoFailureStage::Precondition);
    assert!(matches!(fx.sup.status().state, CoreState::Running { .. }));
    for (name, bytes) in &fx.v1 {
        assert_eq!(
            std::fs::read(fx.paths.core_data_dir().join(name)).unwrap(),
            *bytes
        );
    }
    assert_eq!(fx.p1.commit_sha.len(), 40);
    fx.sup.stop().await.ok();
}
