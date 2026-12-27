use super::*;
use crate::atomic_write::temp_write_lock;
use crate::error::{RuntimeError, StoreError};
use crate::paths::AppPaths;
use crate::settings::{CoreSettingsSnapshot, SettingsStore};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

fn sample_pending(id: &str, generation: &str, prev: Option<String>) -> PendingOperation {
    PendingOperation {
        operation_id: id.to_string(),
        op_seq: 1,
        config_generation: generation.to_string(),
        previous_active: prev,
        config_sha256: "ab".repeat(32),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: CoreSettingsSnapshot::default(),
        actual_mixed_port: 7890,
        actual_controller_port: 19090,
        merge_hash: None,
        recovery_error: None,
    }
}

#[test]
fn immutable_files_never_overwrite_and_lkg_survives_reject() {
    let dir = tempfile::tempdir().unwrap();
    let store = RuntimeStore::new(dir.path());
    let semantic = "proxies: []\n";
    let final_bytes = b"proxies: []\nsecret: s1\n";

    let (gen1, path1, hash1) = store
        .prepare_generation_files(semantic, final_bytes)
        .unwrap();
    let (gen2, path2, hash2) = store
        .prepare_generation_files(semantic, final_bytes)
        .unwrap();
    assert_ne!(gen1, gen2);
    assert_ne!(path1, path2);
    assert_eq!(hash1, hash2);

    let mut p1 = sample_pending("op-1", &gen1, None);
    p1.config_sha256 = hash1.clone();
    store.begin_applying(p1).unwrap();
    let committed = store.commit_active(&gen1).unwrap();
    assert_eq!(
        committed.active_config_generation.as_deref(),
        Some(&gen1[..])
    );
    assert!(store.active_generation_path().unwrap().is_some());

    // New candidate rejected -> previous active file and pointer untouched.
    let mut p2 = sample_pending("op-2", &gen2, Some(gen1.clone()));
    p2.config_sha256 = hash2.clone();
    store.begin_applying(p2).unwrap();
    store
        .set_recovery_error(&gen2, "simulated verify failure")
        .unwrap();
    let loaded = store.load_state().unwrap();
    assert_eq!(
        loaded.pending.as_ref().unwrap().recovery_error.as_deref(),
        Some("simulated verify failure")
    );
    assert_eq!(loaded.active_config_generation.as_deref(), Some(&gen1[..]));

    let after_reject = store
        .finish_without_commit(
            "op-2",
            Some(&gen2),
            OperationStatus::Rejected,
            Some("bad config".into()),
        )
        .unwrap();
    assert_eq!(
        after_reject.active_config_generation.as_deref(),
        Some(&gen1[..])
    );
    assert!(after_reject.pending.is_none());
    assert!(!path2.exists(), "rejected unreferenced generation pruned");
    assert_eq!(store.verify_generation(&gen1, &hash1).unwrap(), path1);
    assert_eq!(fs::read(&path1).unwrap(), final_bytes);

    // Corrupt state.json recovers from .bak and preserves active.
    let main = store.paths().runtime_state_json();
    fs::write(&main, b"{corrupt").unwrap();
    let recovered = store.load_state().unwrap();
    assert_eq!(
        recovered.active_config_generation.as_deref(),
        Some(&gen1[..])
    );
}

#[test]
fn reconcile_replays_kernel_fields_only() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(dir.path());
    let store = RuntimeStore::from_paths(paths.clone());
    let (generation, _, hash) = store.prepare_generation_files("a: 1\n", b"a: 1\n").unwrap();
    let mut p = sample_pending("op", &generation, None);
    p.config_sha256 = hash;
    p.profile_id = None;
    p.core_settings_snapshot.mixed_port = 17890;
    p.actual_mixed_port = 17891;
    store.begin_applying(p).unwrap();
    store.commit_active(&generation).unwrap();

    let settings_store = SettingsStore::from_paths(paths.clone());
    let mut s = settings_store.load().unwrap();
    s.mixed_port = 1111;
    s.theme_set_test_pref();
    let secret_before = s.controller_secret.clone();
    settings_store.save(&s).unwrap();

    assert!(reconcile_committed_metadata(&paths, |_, _| Ok(false)).unwrap());
    let after = settings_store.load().unwrap();
    assert_eq!(after.mixed_port, 17891);
    assert_eq!(after.controller_secret, secret_before);
}

#[test]
fn prune_removes_orphan_tmp_and_preserves_active_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = RuntimeStore::new(dir.path());
    let (generation, path, hash) = store.prepare_generation_files("a: 1\n", b"a: 1\n").unwrap();
    let mut p = sample_pending("op", &generation, None);
    p.config_sha256 = hash;
    store.begin_applying(p).unwrap();
    store.commit_active(&generation).unwrap();

    let gen_tmp = store
        .paths()
        .generations_dir()
        .join(".orphan.yaml.deadbeef.tmp");
    let cand_tmp = store
        .paths()
        .candidates_dir()
        .join(".orphan-cand.deadbeef.tmp");
    let state_tmp = store.paths().runtime_dir().join(".state.json.deadbeef.tmp");
    for tmp in [&gen_tmp, &cand_tmp, &state_tmp] {
        fs::write(tmp, b"partial").unwrap();
        backdate_file(tmp, ORPHAN_TMP_MIN_AGE.as_secs() * 5);
    }
    let fresh_tmp = store
        .paths()
        .runtime_dir()
        .join(".state.json.fresh0000.tmp");
    fs::write(&fresh_tmp, b"active-or-cross-process-fresh").unwrap();

    store.prune_now().unwrap();
    for tmp in [&gen_tmp, &cand_tmp, &state_tmp] {
        assert!(!tmp.exists(), "stale orphan tmp left behind: {tmp:?}");
    }
    assert!(
        fresh_tmp.exists(),
        "fresh tmp must never be removed by age-blind prune"
    );
    assert!(path.exists(), "active generation must not be pruned");
    assert_eq!(fs::read(&path).unwrap(), b"a: 1\n");
}

fn backdate_file(path: &Path, secs_ago: u64) {
    let file = OpenOptions::new().write(true).open(path).unwrap();
    let when = SystemTime::now() - Duration::from_secs(secs_ago);
    file.set_times(
        std::fs::FileTimes::new()
            .set_modified(when)
            .set_accessed(when),
    )
    .unwrap();
}

#[test]
fn prune_waits_on_shared_write_lock_and_preserves_renamed_active_temp() {
    let dir = tempfile::tempdir().unwrap();
    let store = RuntimeStore::new(dir.path());
    fs::create_dir_all(store.paths().runtime_dir()).unwrap();
    let tmp = store
        .paths()
        .runtime_dir()
        .join(format!(".state.json.{}.tmp", uuid::Uuid::new_v4().simple()));
    let target = store.paths().runtime_dir().join("committed-state.json");
    fs::write(&tmp, b"active-temporary-payload").unwrap();

    let guard = temp_write_lock();
    let store_for_prune = store.clone();
    let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let finished_flag = Arc::clone(&finished);
    let handle = std::thread::spawn(move || {
        let res = store_for_prune.prune_now();
        finished_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        res
    });

    std::thread::sleep(Duration::from_millis(120));
    assert!(
        !finished.load(std::sync::atomic::Ordering::SeqCst),
        "prune must not run while an in-process writer holds the temp-write lock"
    );
    assert!(
        tmp.exists(),
        "active temp must survive while write is in flight"
    );
    fs::rename(&tmp, &target).unwrap();
    drop(guard);

    handle.join().unwrap().unwrap();
    assert!(!tmp.exists());
    assert_eq!(fs::read(&target).unwrap(), b"active-temporary-payload");
}

#[test]
fn concurrent_prune_and_atomic_or_immutable_writes_never_race_live_temps() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let store = RuntimeStore::new(dir.path());
    store.save_state(&RuntimeState::default()).unwrap();
    let runtime_dir = store.paths().runtime_dir();
    fs::create_dir_all(&runtime_dir).unwrap();

    let stale_tmp = runtime_dir.join(format!(
        ".{}.stale{}.tmp",
        "state.json",
        uuid::Uuid::new_v4().simple()
    ));
    fs::write(&stale_tmp, b"old-orphan").unwrap();
    backdate_file(&stale_tmp, ORPHAN_TMP_MIN_AGE.as_secs() + 600);

    const WRITERS: usize = 6;
    const ROUNDS: usize = 30;
    let finished = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for w in 0..WRITERS {
        let runtime_dir = runtime_dir.clone();
        let finished_flag = Arc::clone(&finished);
        let handle = std::thread::spawn(move || {
            for r in 0..ROUNDS {
                let target = runtime_dir.join(format!("target-{w}-{r}.json"));
                let payload = format!("payload-{w}-{r}-{}", "x".repeat(4096));
                if w % 2 == 0 {
                    crate::atomic_write::atomic_write_bytes(&target, payload.as_bytes()).unwrap();
                } else {
                    write_new_immutable(&target, payload.as_bytes()).unwrap();
                }
                assert_eq!(fs::read(&target).unwrap(), payload.as_bytes());
            }
            finished_flag.fetch_add(1, Ordering::SeqCst);
        });
        handles.push(handle);
    }

    while finished.load(Ordering::SeqCst) < WRITERS {
        store.prune_now().unwrap();
    }
    for h in handles {
        h.join().unwrap();
    }

    assert!(!stale_tmp.exists(), "stale orphan tmp was not cleaned");
    for w in 0..WRITERS {
        for r in 0..ROUNDS {
            let target = runtime_dir.join(format!("target-{w}-{r}.json"));
            let expected = format!("payload-{w}-{r}-{}", "x".repeat(4096));
            assert_eq!(fs::read(&target).unwrap(), expected.as_bytes());
        }
    }
}

#[test]
fn prune_reports_removal_errors_instead_of_silently_succeeding() {
    let dir = tempfile::tempdir().unwrap();
    let store = RuntimeStore::new(dir.path());
    let fake_id = uuid::Uuid::new_v4().to_string();
    let dir_named_yaml = store
        .paths()
        .generations_dir()
        .join(format!("{fake_id}.yaml"));
    fs::create_dir_all(&dir_named_yaml).unwrap();

    let err = store.prune_now().unwrap_err();
    assert!(
        matches!(err, RuntimeError::Store(StoreError::Io { .. })),
        "{err}"
    );
}

#[test]
fn immutable_create_if_absent_conflict_preserves_existing() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("immutable.yaml");
    write_new_immutable(&target, b"first").unwrap();
    let err = write_new_immutable(&target, b"second").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&target).unwrap(), b"first");
}

trait TestPref {
    fn theme_set_test_pref(&mut self);
}
impl TestPref for crate::settings::AppSettings {
    fn theme_set_test_pref(&mut self) {
        self.extra.insert("theme".into(), serde_json::json!("dark"));
    }
}

#[test]
fn immutable_create_hard_link_unsupported_fails_closed_without_target_or_temp() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("diag-unsupported.json");
    let _guard =
        crate::transaction::store::HardLinkFailureGuard::install(std::io::ErrorKind::Unsupported);
    let err = write_new_immutable(&target, b"{\"partial\":false}").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    drop(_guard);

    assert!(
        !target.exists(),
        "unsupported hard-link must never create target"
    );
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "temp file must be removed and no partial target left"
    );

    let cross_target = dir.path().join("diag-cross.json");
    let _cross_guard = crate::transaction::store::HardLinkFailureGuard::install(
        std::io::ErrorKind::CrossesDevices,
    );
    let cross_err = write_new_immutable(&cross_target, b"{\"partial\":false}").unwrap_err();
    assert_eq!(cross_err.kind(), std::io::ErrorKind::Unsupported);
    drop(_cross_guard);
    assert!(!cross_target.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

    // After fault clears, normal atomic creation succeeds and keeps no-clobber semantics.
    write_new_immutable(&target, b"first").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"first");
}
