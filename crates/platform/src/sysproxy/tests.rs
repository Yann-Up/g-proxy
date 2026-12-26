use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, bail};
use serde_json::{Value, json};
use windows_sys::Win32::System::Registry::{
    REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SZ,
};

use super::live::ensure_live_opt_in;
use super::store::write_atomic_file;
use super::win_backend::{decode_value, encode_value};
use super::*;

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gpui-proxy-sysproxy-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn original_snapshot() -> ProxySnapshot {
    ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: None,
        proxy_override: Some(RegistryValue::RegSz("<local>".to_string())),
    }
}

fn populated_original() -> ProxySnapshot {
    ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: Some(RegistryValue::RegSz("127.0.0.1:7897".to_string())),
        proxy_override: None,
    }
}

#[derive(Default)]
struct FakeBackend {
    current: ProxySnapshot,
    refreshes: usize,
    fail_refresh: bool,
    fail_refreshes_remaining: usize,
    write_calls: usize,
    write_order: Vec<ProxyKey>,
    fail_before_write: Option<usize>,
    fail_after_write: Option<usize>,
    external_touch_on_write: Option<(ProxyKey, Option<RegistryValue>)>,
    home_for_journal_check: Option<PathBuf>,
    states_seen_at_write: Vec<SysproxyRecoveryState>,
}

impl FakeBackend {
    fn new(current: ProxySnapshot) -> Self {
        Self {
            current,
            ..Self::default()
        }
    }

    fn with_journal_observation(mut self, home: &Path) -> Self {
        self.home_for_journal_check = Some(home.to_path_buf());
        self
    }

    fn set_external(&mut self, key: ProxyKey, value: Option<RegistryValue>) {
        self.current.set(key, value);
    }
}

impl ProxyBackend for FakeBackend {
    fn read_snapshot(&mut self) -> Result<ProxySnapshot> {
        Ok(self.current.clone())
    }

    fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> Result<()> {
        self.write_calls += 1;
        self.write_order.push(key);
        let call = self.write_calls;
        if let Some(home) = &self.home_for_journal_check {
            let state = SysproxyStateStore::under_home(home).load()?;
            self.states_seen_at_write.push(state);
        }
        if self.fail_before_write == Some(call) {
            bail!("simulated failure before registry write #{call}");
        }
        self.current.set(key, value.clone());
        if let Some((touch_key, touch_value)) = &self.external_touch_on_write
            && *touch_key == key
        {
            self.current.set(*touch_key, touch_value.clone());
        }
        if self.fail_after_write == Some(call) {
            bail!("simulated crash after registry write #{call} before journal flush");
        }
        Ok(())
    }

    fn refresh(&mut self) -> Result<()> {
        self.refreshes += 1;
        if self.fail_refresh {
            bail!("simulated WinInet refresh failure");
        }
        if self.fail_refreshes_remaining > 0 {
            self.fail_refreshes_remaining -= 1;
            bail!("simulated transient WinInet refresh failure");
        }
        Ok(())
    }
}

#[test]
fn typed_snapshot_json_matches_design_shape() {
    let snapshot = ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: None,
        proxy_override: Some(RegistryValue::RegSz("".to_string())),
    };
    let value = serde_json::to_value(&snapshot).unwrap();
    assert_eq!(
        value,
        json!({
            "ProxyEnable": { "type": "REG_DWORD", "value": 0 },
            "ProxyServer": null,
            "ProxyOverride": { "type": "REG_SZ", "value": "" }
        })
    );
    let roundtrip: ProxySnapshot = serde_json::from_value(value).unwrap();
    assert_eq!(roundtrip, snapshot);

    let intent = SysproxyWriteIntent {
        target: snapshot.clone(),
        before: None,
        written_keys: vec![ProxyKey::ProxyEnable, ProxyKey::ProxyOverride],
        kind: WriteIntentKind::Apply,
    };
    let encoded = serde_json::to_value(&intent).unwrap();
    assert_eq!(
        encoded["written_keys"],
        json!(["ProxyEnable", "ProxyOverride"])
    );
    let decoded: SysproxyWriteIntent = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, intent);

    let minimal: SysproxyWriteIntent = serde_json::from_value(json!({
        "target": snapshot,
        "written_keys": []
    }))
    .unwrap();
    assert_eq!(minimal.before, None);
    assert_eq!(minimal.kind, WriteIntentKind::Apply);
}

#[test]
fn bypass_ensures_required_entries_once() {
    let out = ensure_local_bypass("foo.local; LOCALHOST ;");
    assert_eq!(out, "foo.local;LOCALHOST;<local>;127.*");
    let out2 = ensure_local_bypass("");
    assert_eq!(out2, "<local>;localhost;127.*");
    let out3 = ensure_local_bypass("<LOCAL>;localhost;127.*");
    assert_eq!(out3, "<LOCAL>;localhost;127.*");
    // Partial loopback, CIDR text (unsupported by WinINET), and 127.*-prefixed domains
    // must never satisfy the full loopback wildcard requirement.
    for partial in [
        "127.0.0.1",
        "127.0.0.2",
        "127.0.0.0/8",
        "127.evil.example.com",
        "127.example.org",
        "127.1.2.3.example.com",
    ] {
        let out = ensure_local_bypass(partial);
        assert_eq!(
            out,
            format!("{partial};<local>;localhost;127.*"),
            "{partial} must not count as 127.* loopback bypass"
        );
    }
    assert!(ProxySnapshot::for_local_proxy(0, "").is_err());
    let snap = ProxySnapshot::for_local_proxy(7890, "x").unwrap();
    assert_eq!(
        snap.proxy_server,
        Some(RegistryValue::RegSz("127.0.0.1:7890".to_string()))
    );
}

#[test]
fn proxy_write_order_places_enable_last_and_disable_first() {
    let enabled = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    assert_eq!(
        proxy_write_order(&enabled),
        [
            ProxyKey::ProxyServer,
            ProxyKey::ProxyOverride,
            ProxyKey::ProxyEnable
        ]
    );
    let disabled = original_snapshot();
    assert_eq!(
        proxy_write_order(&disabled),
        [
            ProxyKey::ProxyEnable,
            ProxyKey::ProxyServer,
            ProxyKey::ProxyOverride
        ]
    );
    for nonzero in [2u32, 3, 0x8000_0000, u32::MAX] {
        let mut snap = original_snapshot();
        snap.proxy_enable = Some(RegistryValue::Dword(nonzero));
        assert_eq!(
            proxy_write_order(&snap),
            [
                ProxyKey::ProxyServer,
                ProxyKey::ProxyOverride,
                ProxyKey::ProxyEnable
            ],
            "Dword({nonzero}) is enabled and must write ProxyEnable last"
        );
    }

    let before = original_snapshot();
    let rollback_plan =
        plan_intent_recovery(&before, &before, &enabled, IntentRecoveryMode::Complete).unwrap();
    assert_eq!(rollback_plan[0].key, ProxyKey::ProxyServer);
    assert_eq!(rollback_plan[2].key, ProxyKey::ProxyEnable);
}

#[test]
fn reentrant_sysproxy_call_rejected_without_deadlock_or_interleave() {
    struct ReentrantBackend {
        inner: ProxySnapshot,
        manager_ptr: *const SysproxyManager,
        reentered: bool,
    }
    impl ProxyBackend for ReentrantBackend {
        fn read_snapshot(&mut self) -> Result<ProxySnapshot> {
            Ok(self.inner.clone())
        }
        fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> Result<()> {
            self.inner.set(key, value.clone());
            if !self.reentered {
                self.reentered = true;
                // SAFETY: test-only raw pointer was initialized from a live manager reference and remains valid during the callback.
                let mgr = unsafe { &*self.manager_ptr };
                let mut other = FakeBackend::new(self.inner.clone());
                assert!(mgr.apply(&mut other, self.inner.clone()).is_err());
                assert!(mgr.restore(&mut other).is_err());
                assert!(mgr.recover_startup(&mut other).is_err());
            }
            Ok(())
        }
        fn refresh(&mut self) -> Result<()> {
            Ok(())
        }
    }

    let dir = TestDir::new("reentrant");
    let manager = SysproxyManager::under_home(dir.path());
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = ReentrantBackend {
        inner: original,
        manager_ptr: &manager,
        reentered: false,
    };
    let out = manager.apply(&mut backend, target.clone()).unwrap();
    assert_eq!(out, ApplyOutcome::Applied { snapshot: target });
}

#[test]
fn recovery_rejects_restore_intent_mismatching_backup_and_reenters_after_partial_failure() {
    let dir = TestDir::new("recover-reentry");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());
    manager.apply(&mut backend, target).unwrap();

    // Restore intent whose target does not match sysproxy_backup must not write anything.
    let tampered = SysproxyRecoveryState {
        sysproxy_backup: Some(original.clone()),
        sysproxy_applied: Some(ProxySnapshot::for_local_proxy(7890, "").unwrap()),
        sysproxy_write_in_progress: Some(SysproxyWriteIntent {
            target: ProxySnapshot::for_local_proxy(9999, "evil").unwrap(),
            before: None,
            written_keys: vec![],
            kind: WriteIntentKind::Restore,
        }),
        sysproxy_archived_backup: None,
        sysproxy_refresh_pending: false,
    };
    manager.store().save(&tampered).unwrap();
    let writes_before = backend.write_calls;
    assert!(manager.recover_startup(&mut backend).is_err());
    assert_eq!(backend.write_calls, writes_before);

    // Partial failure during recovery writes retains intent; a re-entered recover_startup
    // finishes cleanly and preserves re-entrancy safety.
    let dir2 = TestDir::new("recover-partial-reentry");
    let manager2 = SysproxyManager::under_home(dir2.path());
    let mut crashed = FakeBackend::new(original.clone());
    crashed.fail_before_write = Some(2);
    assert!(
        manager2
            .apply(
                &mut crashed,
                ProxySnapshot::for_local_proxy(7891, "").unwrap()
            )
            .is_err()
    );
    crashed.fail_before_write = Some(crashed.write_calls + 1);
    assert!(manager2.recover_startup(&mut crashed).is_err());
    assert!(
        manager2
            .recovery_state()
            .unwrap()
            .sysproxy_write_in_progress
            .is_some()
    );
    crashed.fail_before_write = None;
    assert!(matches!(
        manager2.recover_startup(&mut crashed).unwrap(),
        RecoveryOutcome::IntentRolledBack { .. }
    ));
    assert_eq!(crashed.current, original);
}

#[test]
fn apply_persists_backup_and_journal_before_writes() {
    let dir = TestDir::new("apply-journal");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "bypass.local").unwrap();
    let mut backend = FakeBackend::new(original.clone()).with_journal_observation(dir.path());
    let manager = SysproxyManager::under_home(dir.path());

    let outcome = manager.apply(&mut backend, target.clone()).unwrap();
    assert_eq!(
        outcome,
        ApplyOutcome::Applied {
            snapshot: target.clone()
        }
    );
    assert_eq!(backend.current, target);
    assert_eq!(backend.refreshes, 1);
    assert_eq!(backend.write_calls, 3);
    assert_eq!(backend.states_seen_at_write.len(), 3);
    assert_eq!(
        backend.states_seen_at_write[0].sysproxy_backup,
        Some(original.clone())
    );
    assert_eq!(
        backend.states_seen_at_write[0]
            .sysproxy_write_in_progress
            .as_ref()
            .unwrap()
            .written_keys,
        Vec::<ProxyKey>::new()
    );
    assert_eq!(
        backend.states_seen_at_write[1]
            .sysproxy_write_in_progress
            .as_ref()
            .unwrap()
            .written_keys,
        vec![ProxyKey::ProxyServer]
    );

    let state = manager.recovery_state().unwrap();
    assert_eq!(state.sysproxy_applied, Some(target));
    assert_eq!(state.sysproxy_backup, Some(original));
    assert!(state.sysproxy_write_in_progress.is_none());

    let raw: Value = serde_json::from_slice(&fs::read(manager.store().path()).unwrap()).unwrap();
    assert!(raw.get("sysproxy_backup").is_some());
    assert!(raw.get("sysproxy_applied").is_some());
    assert!(raw.get("sysproxy_write_in_progress").is_some());
}

#[test]
fn reapply_keeps_original_backup() {
    let dir = TestDir::new("reapply");
    let original = populated_original();
    let t1 = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let t2 = ProxySnapshot::for_local_proxy(7891, "other.local").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, t1).unwrap();
    manager.apply(&mut backend, t2.clone()).unwrap();
    let state = manager.recovery_state().unwrap();
    assert_eq!(state.sysproxy_backup, Some(original));
    assert_eq!(state.sysproxy_applied, Some(t2.clone()));
    assert_eq!(backend.current, t2);
}

#[test]
fn apply_preserves_external_modification() {
    let dir = TestDir::new("apply-external");
    let original = original_snapshot();
    let t1 = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let t2 = ProxySnapshot::for_local_proxy(7891, "").unwrap();
    let mut backend = FakeBackend::new(original);
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, t1.clone()).unwrap();
    let external = RegistryValue::RegSz("external-proxy.example:8080".to_string());
    backend.set_external(ProxyKey::ProxyServer, Some(external.clone()));
    let writes_before = backend.write_calls;
    let refreshes_before = backend.refreshes;

    let outcome = manager.apply(&mut backend, t2).unwrap();
    match outcome {
        ApplyOutcome::ExternalModification {
            current, expected, ..
        } => {
            assert_eq!(
                current.proxy_server,
                Some(external.clone()),
                "external value must be reported"
            );
            assert_eq!(expected.proxy_server, t1.proxy_server);
        }
        other => panic!("expected ExternalModification, got {other:?}"),
    }
    assert_eq!(
        backend.current.proxy_server,
        Some(external),
        "external value must remain in registry"
    );
    assert_eq!(backend.write_calls, writes_before);
    assert_eq!(backend.refreshes, refreshes_before);
    let state = manager.recovery_state().unwrap();
    assert!(state.sysproxy_backup.is_some());
    assert_eq!(
        state.sysproxy_applied.unwrap().proxy_server,
        t1.proxy_server
    );
}

#[test]
fn restore_recovers_exact_types_and_deletes_absent_values() {
    let dir = TestDir::new("restore-exact");
    let original = ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: Some(RegistryValue::ExpandSz("http://127.0.0.1:8888".to_string())),
        proxy_override: None,
    };
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, target).unwrap();
    let outcome = manager.restore(&mut backend).unwrap();
    assert_eq!(
        outcome,
        RestoreOutcome::Restored {
            snapshot: original.clone()
        }
    );
    assert_eq!(backend.current, original);
    assert_eq!(backend.refreshes, 2);

    let state = manager.recovery_state().unwrap();
    assert_eq!(state.sysproxy_backup, None);
    assert_eq!(state.sysproxy_applied, None);
    assert_eq!(state.sysproxy_write_in_progress, None);
    assert_eq!(state.sysproxy_archived_backup, Some(original));

    assert_eq!(
        manager.restore(&mut backend).unwrap(),
        RestoreOutcome::AlreadyRestored {
            snapshot: backend.current.clone()
        }
    );
}

#[test]
fn restore_deletes_values_that_were_originally_absent() {
    let dir = TestDir::new("restore-delete");
    let original = original_snapshot();
    assert!(original.proxy_server.is_none());
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, target).unwrap();
    manager.restore(&mut backend).unwrap();
    assert_eq!(backend.current, original);
}

#[test]
fn restore_preserves_external_modification_and_keeps_snapshots() {
    let dir = TestDir::new("restore-external");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original);
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, target.clone()).unwrap();
    backend.set_external(
        ProxyKey::ProxyOverride,
        Some(RegistryValue::RegSz("changed-by-other-tool".to_string())),
    );
    let writes_before = backend.write_calls;
    let outcome = manager.restore(&mut backend).unwrap();
    assert!(matches!(
        outcome,
        RestoreOutcome::ExternalModification { .. }
    ));
    assert_eq!(backend.write_calls, writes_before);
    assert_eq!(backend.refreshes, 1);

    let status = manager.status(&mut backend).unwrap();
    assert_eq!(status.ownership, SysproxyOwnership::ExternalModification);
    assert!(status.recovery.sysproxy_backup.is_some());
    assert_eq!(status.recovery.sysproxy_applied, Some(target));
}

#[test]
fn apply_and_restore_block_on_pending_intent_or_stale_backup() {
    let dir = TestDir::new("blocked");
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original_snapshot());
    let manager = SysproxyManager::under_home(dir.path());

    let pending = SysproxyRecoveryState {
        sysproxy_write_in_progress: Some(SysproxyWriteIntent {
            target: target.clone(),
            before: Some(original_snapshot()),
            written_keys: vec![],
            kind: WriteIntentKind::Apply,
        }),
        ..SysproxyRecoveryState::default()
    };
    manager.store().save(&pending).unwrap();
    assert!(matches!(
        manager.apply(&mut backend, target.clone()).unwrap(),
        ApplyOutcome::RecoveryRequired(_)
    ));
    assert!(matches!(
        manager.restore(&mut backend).unwrap(),
        RestoreOutcome::RecoveryRequired(_)
    ));
    assert_eq!(backend.write_calls, 0);

    manager
        .store()
        .save(&SysproxyRecoveryState {
            sysproxy_backup: Some(original_snapshot()),
            ..SysproxyRecoveryState::default()
        })
        .unwrap();
    assert!(matches!(
        manager.apply(&mut backend, target).unwrap(),
        ApplyOutcome::RecoveryRequired(_)
    ));
}

#[test]
fn crash_before_second_key_rolls_back_cleanly_on_restart() {
    let dir = TestDir::new("crash-before");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    backend.fail_before_write = Some(2);
    let manager = SysproxyManager::under_home(dir.path());

    assert!(manager.apply(&mut backend, target.clone()).is_err());
    let partial_intent = manager
        .recovery_state()
        .unwrap()
        .sysproxy_write_in_progress
        .unwrap();
    assert_eq!(partial_intent.written_keys, vec![ProxyKey::ProxyServer]);
    assert_eq!(backend.current.proxy_server, target.proxy_server);
    assert_eq!(backend.current.proxy_enable, original.proxy_enable);

    let mut restarted_backend = FakeBackend::new(backend.current.clone());
    let restarted_manager = SysproxyManager::under_home(dir.path());
    let recovered = restarted_manager
        .recover_startup(&mut restarted_backend)
        .unwrap();
    assert_eq!(
        recovered,
        RecoveryOutcome::IntentRolledBack {
            snapshot: original.clone()
        }
    );
    assert_eq!(restarted_backend.current, original);
    assert_eq!(restarted_backend.refreshes, 1);
    let state = restarted_manager.recovery_state().unwrap();
    assert_eq!(state.sysproxy_backup, None);
    assert_eq!(state.sysproxy_applied, None);
    assert_eq!(state.sysproxy_write_in_progress, None);
    assert_eq!(state.sysproxy_archived_backup, Some(original));
    assert_eq!(
        restarted_manager
            .recover_startup(&mut restarted_backend)
            .unwrap(),
        RecoveryOutcome::Clean
    );
}

#[test]
fn crash_after_write_before_journal_flush_still_rolls_back() {
    let dir = TestDir::new("crash-after");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    backend.fail_after_write = Some(2);
    let manager = SysproxyManager::under_home(dir.path());

    assert!(manager.apply(&mut backend, target.clone()).is_err());
    let intent = manager
        .recovery_state()
        .unwrap()
        .sysproxy_write_in_progress
        .unwrap();
    assert_eq!(intent.written_keys, vec![ProxyKey::ProxyServer]);
    assert_eq!(backend.current.proxy_server, target.proxy_server);
    assert_eq!(backend.current.proxy_override, target.proxy_override);

    let recovered = manager.recover_startup(&mut backend).unwrap();
    assert_eq!(
        recovered,
        RecoveryOutcome::IntentRolledBack {
            snapshot: original.clone()
        }
    );
    assert_eq!(backend.current, original);
}

#[test]
fn interrupted_reapply_restores_previous_owned_proxy_and_keeps_backup() {
    let dir = TestDir::new("reapply-crash");
    let original = original_snapshot();
    let t1 = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let t2 = ProxySnapshot::for_local_proxy(7891, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, t1.clone()).unwrap();
    backend.fail_before_write = Some(4); // 3 writes in t1, #4 = first write of t2
    assert!(manager.apply(&mut backend, t2).is_err());

    let recovered = manager.recover_startup(&mut backend).unwrap();
    assert_eq!(
        recovered,
        RecoveryOutcome::IntentRolledBack {
            snapshot: t1.clone()
        }
    );
    assert_eq!(backend.current, t1);
    let state = manager.recovery_state().unwrap();
    assert_eq!(state.sysproxy_applied, Some(t1));
    assert_eq!(state.sysproxy_backup, Some(original.clone()));
    assert!(state.sysproxy_write_in_progress.is_none());

    assert!(matches!(
        manager.restore(&mut backend).unwrap(),
        RestoreOutcome::Restored { .. }
    ));
    assert_eq!(backend.current, original);
}

#[test]
fn third_value_during_recovery_blocks_all_writes() {
    for third_key in ProxyKey::ALL {
        let dir = TestDir::new("third-value");
        let original = original_snapshot();
        let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
        let mut backend = FakeBackend::new(original);
        backend.fail_before_write = Some(2);
        let manager = SysproxyManager::under_home(dir.path());
        assert!(manager.apply(&mut backend, target).is_err());

        let third_value = Some(RegistryValue::RegSz("third-party-change".to_string()));
        backend.set_external(third_key, third_value.clone());
        let writes_before = backend.write_calls;
        let refreshes_before = backend.refreshes;

        let outcome = manager.recover_startup(&mut backend).unwrap();
        assert!(matches!(
            outcome,
            RecoveryOutcome::ExternalModification { .. }
        ));
        assert_eq!(
            backend.current.get(third_key),
            &third_value,
            "third value on {third_key:?} must never be overwritten"
        );
        assert_eq!(backend.write_calls, writes_before);
        assert_eq!(backend.refreshes, refreshes_before);
        assert!(
            manager
                .recovery_state()
                .unwrap()
                .sysproxy_write_in_progress
                .is_some()
        );
    }
}

#[test]
fn external_touch_during_recovery_still_detected_by_preflight_on_next_run() {
    let dir = TestDir::new("external-touch");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    backend.fail_after_write = Some(1);
    backend.external_touch_on_write = Some((
        ProxyKey::ProxyServer,
        Some(RegistryValue::RegSz("external-during-write".to_string())),
    ));
    // Write #2 touches ProxyServer and an external process rewrites it immediately.
    backend.fail_after_write = Some(2);
    let manager = SysproxyManager::under_home(dir.path());
    assert!(manager.apply(&mut backend, target).is_err());

    let before_calls = backend.write_calls;
    let outcome = manager.recover_startup(&mut backend).unwrap();
    assert!(matches!(
        outcome,
        RecoveryOutcome::ExternalModification { .. }
    ));
    assert_eq!(backend.write_calls, before_calls);
}

#[test]
fn interrupted_restore_completes_to_original_backup() {
    let dir = TestDir::new("restore-crash");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, target).unwrap();
    // 3 apply writes done; fail after first restore write.
    backend.fail_after_write = Some(4);
    assert!(manager.restore(&mut backend).is_err());
    assert!(
        manager
            .recovery_state()
            .unwrap()
            .sysproxy_write_in_progress
            .is_some()
    );

    let recovered = manager.recover_startup(&mut backend).unwrap();
    assert_eq!(
        recovered,
        RecoveryOutcome::IntentCompleted {
            snapshot: original.clone()
        }
    );
    assert_eq!(backend.current, original);
    assert_eq!(manager.recovery_state().unwrap().sysproxy_applied, None);
}

#[test]
fn startup_reconciles_clean_or_externally_modified_applied_state() {
    let dir = TestDir::new("startup-applied");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();

    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());
    manager.apply(&mut backend, target.clone()).unwrap();
    // Simulate unclean exit after full apply (no write intent left).
    let mut restarted = FakeBackend::new(backend.current.clone());
    let outcome = manager.recover_startup(&mut restarted).unwrap();
    assert_eq!(
        outcome,
        RecoveryOutcome::BackupRestored {
            snapshot: original.clone()
        }
    );
    assert_eq!(restarted.current, original);

    // Second run: external program changed proxy while app was down.
    let mut backend2 = FakeBackend::new(original.clone());
    manager.apply(&mut backend2, target).unwrap();
    backend2.set_external(
        ProxyKey::ProxyServer,
        Some(RegistryValue::RegSz("someone-else:1080".to_string())),
    );
    let mut restarted2 = FakeBackend::new(backend2.current.clone());
    let outcome2 = manager.recover_startup(&mut restarted2).unwrap();
    assert!(matches!(
        outcome2,
        RecoveryOutcome::ExternalModification { .. }
    ));
    assert_eq!(restarted2.current, backend2.current);
    assert_eq!(restarted2.write_calls, 0);
}

#[test]
fn plan_intent_recovery_pure_logic() {
    let before = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let partial = ProxySnapshot {
        proxy_enable: target.proxy_enable.clone(),
        ..before.clone()
    };

    let rollback =
        plan_intent_recovery(&partial, &before, &target, IntentRecoveryMode::Rollback).unwrap();
    assert_eq!(rollback.len(), 1);
    assert_eq!(rollback[0].key, ProxyKey::ProxyEnable);

    let complete =
        plan_intent_recovery(&partial, &before, &target, IntentRecoveryMode::Complete).unwrap();
    assert_eq!(complete.len(), 2);
    assert!(complete.iter().all(|w| &w.value != before.get(w.key)));

    let third = Some(RegistryValue::Dword(7));
    let mut current_with_third = partial.clone();
    current_with_third.set(ProxyKey::ProxyServer, third);
    let result = plan_intent_recovery(
        &current_with_third,
        &before,
        &target,
        IntentRecoveryMode::Rollback,
    );
    assert_eq!(result.unwrap_err(), vec![ProxyKey::ProxyServer]);

    assert!(
        plan_intent_recovery(&before, &before, &before, IntentRecoveryMode::Rollback)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn store_preserves_other_ui_state_fields_and_writes_bak() {
    let dir = TestDir::new("preserve-fields");
    let manager = SysproxyManager::under_home(dir.path());
    let mut original_root = json!({
        "version": 1,
        "last_exit_clean": false,
        "next_op_seq": 42,
        "host_switch": { "phase": "Prepared", "operation_id": "abc" },
        "custom_actor_field": [1, 2, 3]
    });
    write_atomic_file(
        manager.store().path(),
        serde_json::to_string_pretty(&original_root)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();

    let mut state = manager.recovery_state().unwrap();
    state.sysproxy_backup = Some(original_snapshot());
    manager.store().save(&state).unwrap();

    let on_disk: Value =
        serde_json::from_slice(&fs::read(manager.store().path()).unwrap()).unwrap();
    original_root["sysproxy_backup"] = serde_json::to_value(&state.sysproxy_backup).unwrap();
    original_root["sysproxy_applied"] = Value::Null;
    original_root["sysproxy_write_in_progress"] = Value::Null;
    original_root["sysproxy_refresh_pending"] = json!(false);
    assert_eq!(on_disk, original_root);

    state.sysproxy_applied = Some(ProxySnapshot::for_local_proxy(7890, "").unwrap());
    manager.store().save(&state).unwrap();
    let bak: Value =
        serde_json::from_slice(&fs::read(manager.store().backup_path()).unwrap()).unwrap();
    assert_eq!(bak["sysproxy_applied"], Value::Null);
    assert_eq!(bak["next_op_seq"], json!(42));

    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp") || name.contains(".tmp."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp files left behind: {leftovers:?}"
    );
}

#[test]
fn store_recovers_from_valid_bak_and_refuses_double_corruption() {
    let dir = TestDir::new("bak-recovery");
    let store = SysproxyStateStore::under_home(dir.path());
    let state1 = SysproxyRecoveryState {
        sysproxy_backup: Some(original_snapshot()),
        ..SysproxyRecoveryState::default()
    };
    store.save(&state1).unwrap();

    let state2 = SysproxyRecoveryState {
        sysproxy_backup: Some(populated_original()),
        sysproxy_applied: Some(ProxySnapshot::for_local_proxy(7890, "").unwrap()),
        ..SysproxyRecoveryState::default()
    };
    store.save(&state2).unwrap();

    fs::write(store.path(), b"{ broken json").unwrap();
    let (loaded, from_bak) = store.load_with_origin().unwrap();
    assert!(from_bak);
    assert_eq!(loaded, state1);

    store.save(&state2).unwrap();
    let (after_repair, _) = store.load_with_origin().unwrap();
    assert_eq!(after_repair, state2);

    fs::write(store.path(), b"not json").unwrap();
    fs::write(store.backup_path(), b"also not json").unwrap();
    assert!(store.load().is_err());
    assert!(store.save(&state1).is_err());
    assert_eq!(fs::read(store.path()).unwrap(), b"not json");
}

#[test]
fn refresh_failure_reports_error_without_desyncing_state() {
    let dir = TestDir::new("refresh-fail");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    backend.fail_refresh = true;
    let manager = SysproxyManager::under_home(dir.path());

    assert!(manager.apply(&mut backend, target.clone()).is_err());
    assert_eq!(backend.current, target);
    let state_after_apply = manager.recovery_state().unwrap();
    assert_eq!(state_after_apply.sysproxy_applied, Some(target));
    assert!(state_after_apply.sysproxy_write_in_progress.is_none());

    assert!(manager.restore(&mut backend).is_err());
    assert_eq!(backend.current, original);
    let state_after_restore = manager.recovery_state().unwrap();
    assert_eq!(state_after_restore.sysproxy_applied, None);
    assert_eq!(state_after_restore.sysproxy_backup, None);

    backend.fail_refresh = false;
    assert_eq!(
        manager.recover_startup(&mut backend).unwrap(),
        RecoveryOutcome::Clean
    );
}

#[test]
fn registry_value_codecs_roundtrip_byte_exact() {
    let values = [
        RegistryValue::Dword(1),
        RegistryValue::RegSz("127.0.0.1:7890".to_string()),
        RegistryValue::ExpandSz("%USERPROFILE%\\proxy".to_string()),
        RegistryValue::Qword(99),
        RegistryValue::Binary(vec![1, 2, 0, 3]),
    ];
    for value in values {
        let (ty, bytes) = encode_value(&value);
        assert_eq!(decode_value(ty, &bytes), value);
    }

    assert_eq!(
        decode_value(REG_SZ, &[b'a', 0, 0, 0]),
        RegistryValue::RegSz("a".to_string())
    );
    assert_eq!(
        decode_value(REG_DWORD, &[1, 0]),
        RegistryValue::Raw(RawRegistryValue {
            reg_type: REG_DWORD,
            bytes: vec![1, 0]
        })
    );
    let invalid_utf16 = vec![0x00, 0xD8, 0x00, 0x00]; // unpaired surrogate + trailing NUL
    let decoded = decode_value(REG_SZ, &invalid_utf16);
    assert!(matches!(decoded, RegistryValue::Raw(_)));
    let (_, reencoded) = encode_value(&decoded);
    assert_eq!(reencoded, invalid_utf16);

    let expand_ty = REG_EXPAND_SZ;
    assert_eq!(expand_ty, 2);
    assert_eq!(REG_QWORD, 11);
    assert_eq!(REG_BINARY, 3);
    assert_eq!(REG_DWORD, 4);
}

#[test]
fn live_test_guard_requires_explicit_opt_in() {
    assert!(ensure_live_opt_in(false).is_err());
    assert!(ensure_live_opt_in(true).is_ok());
}

#[test]
fn restore_retry_after_fail_once_refresh_failure_refreshes_wininet() {
    let dir = TestDir::new("restore-refresh-fail-once");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, target).unwrap();
    assert_eq!(backend.refreshes, 1);

    backend.fail_refreshes_remaining = 1;
    let first = manager.restore(&mut backend);
    assert!(first.is_err(), "first restore must report refresh failure");
    assert_eq!(backend.refreshes, 2);
    assert_eq!(
        backend.current, original,
        "registry restore itself succeeded"
    );

    let failed_state = manager.recovery_state().unwrap();
    assert_eq!(failed_state.sysproxy_applied, None);
    assert_eq!(failed_state.sysproxy_backup, None);
    assert!(failed_state.sysproxy_refresh_pending);

    // Retry against a fresh manager instance (simulating an actor restart).
    let retry_manager = SysproxyManager::under_home(dir.path());
    let writes_before_retry = backend.write_calls;
    let retried = retry_manager.restore(&mut backend).unwrap();
    assert_eq!(
        retried,
        RestoreOutcome::AlreadyRestored {
            snapshot: original.clone()
        }
    );
    assert_eq!(
        backend.refreshes, 3,
        "AlreadyRestored retry must actually call WinInet refresh"
    );
    assert_eq!(
        backend.write_calls, writes_before_retry,
        "no registry rewrites needed on retry"
    );
    assert!(!manager.recovery_state().unwrap().sysproxy_refresh_pending);

    let again = retry_manager.restore(&mut backend).unwrap();
    assert_eq!(again, retried);
    assert_eq!(
        backend.refreshes, 3,
        "no pending refresh remains, so no extra broadcast needed"
    );
}

#[test]
fn restore_retry_propagates_repeated_refresh_failure() {
    let dir = TestDir::new("restore-refresh-fail-twice");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, target).unwrap();
    backend.fail_refreshes_remaining = 2;
    assert!(manager.restore(&mut backend).is_err());
    assert!(manager.restore(&mut backend).is_err());
    assert_eq!(
        backend.refreshes, 3,
        "retry attempted second refresh and failed"
    );
    assert!(manager.recovery_state().unwrap().sysproxy_refresh_pending);
    assert_eq!(backend.current, original);

    assert!(manager.restore(&mut backend).is_ok());
    assert_eq!(backend.refreshes, 4);
    assert!(!manager.recovery_state().unwrap().sysproxy_refresh_pending);
}

#[test]
fn recover_startup_retries_pending_refresh_before_reporting_clean() {
    let dir = TestDir::new("recover-refresh-retry");
    let original = original_snapshot();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    manager
        .store()
        .save(&SysproxyRecoveryState {
            sysproxy_refresh_pending: true,
            ..SysproxyRecoveryState::default()
        })
        .unwrap();
    backend.fail_refreshes_remaining = 1;

    let refreshes_before = backend.refreshes;
    assert!(manager.recover_startup(&mut backend).is_err());
    assert_eq!(backend.refreshes, refreshes_before + 1);
    assert!(manager.recovery_state().unwrap().sysproxy_refresh_pending);
    assert_eq!(backend.current, original);

    assert_eq!(
        manager.recover_startup(&mut backend).unwrap(),
        RecoveryOutcome::Clean
    );
    assert_eq!(backend.refreshes, refreshes_before + 2);
    assert!(!manager.recovery_state().unwrap().sysproxy_refresh_pending);
}

#[test]
fn noncanonical_sz_values_roundtrip_byte_exact_as_raw() {
    for ty in [REG_SZ, REG_EXPAND_SZ] {
        let unterminated_cn: Vec<u8> = "代理".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let raw_samples: Vec<Vec<u8>> = vec![Vec::new(), vec![b'a', 0], unterminated_cn];
        for bytes in &raw_samples {
            let decoded = decode_value(ty, bytes);
            match decoded {
                RegistryValue::Raw(ref raw) => {
                    assert_eq!(raw.reg_type, ty);
                    assert_eq!(&raw.bytes, bytes);
                }
                ref other => panic!("expected Raw for {bytes:?}, got {other:?}"),
            }
        }

        for bytes in raw_samples
            .into_iter()
            .chain([vec![0, 0, 0, 0], vec![b'a', 0, 0, 0, 0, 0]])
        {
            let decoded = decode_value(ty, &bytes);
            let (re_ty, re_bytes) = encode_value(&decoded);
            assert_eq!(re_ty, ty);
            assert_eq!(re_bytes, bytes);
        }

        let canonical = vec![b'a', 0, 0, 0];
        let typed = decode_value(ty, &canonical);
        assert!(matches!(
            typed,
            RegistryValue::RegSz(_) | RegistryValue::ExpandSz(_)
        ));
        let (re_ty, re_bytes) = encode_value(&typed);
        assert_eq!((re_ty, re_bytes), (ty, canonical));
    }
}

#[test]
fn restore_recovers_noncanonical_sz_snapshot_bytes() {
    let dir = TestDir::new("restore-noncanonical-sz");
    let original = ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: Some(RegistryValue::Raw(RawRegistryValue {
            reg_type: REG_SZ,
            bytes: vec![b'a', 0],
        })),
        proxy_override: Some(RegistryValue::Raw(RawRegistryValue {
            reg_type: REG_EXPAND_SZ,
            bytes: Vec::new(),
        })),
    };
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    manager.apply(&mut backend, target).unwrap();
    manager.restore(&mut backend).unwrap();
    assert_eq!(backend.current, original);

    let mut simulated_disk = ProxySnapshot::default();
    for key in ProxyKey::ALL {
        if let Some(val) = original.get(key).as_ref() {
            let (ty, bytes) = encode_value(val);
            simulated_disk.set(key, Some(decode_value(ty, &bytes)));
        }
    }
    assert_eq!(simulated_disk, original);
}

#[test]
fn apply_refresh_only_failure_then_recover_startup_restores_backup() {
    let dir = TestDir::new("apply-refresh-only-fail");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());

    backend.fail_refreshes_remaining = 1;
    assert!(manager.apply(&mut backend, target.clone()).is_err());
    assert_eq!(backend.current, target);
    let mid = manager.recovery_state().unwrap();
    assert_eq!(mid.sysproxy_applied, Some(target.clone()));
    assert_eq!(mid.sysproxy_backup, Some(original.clone()));
    assert!(mid.sysproxy_write_in_progress.is_none());
    assert!(mid.sysproxy_refresh_pending);

    // Healthy backend (simulating restarted actor): recover_startup must retry refresh AND
    // continue startup reconciliation to restore the original backup on this single call.
    let mut restarted = FakeBackend::new(backend.current.clone());
    let outcome = manager.recover_startup(&mut restarted).unwrap();
    assert_eq!(
        outcome,
        RecoveryOutcome::BackupRestored {
            snapshot: original.clone()
        }
    );
    assert_eq!(restarted.current, original);
    let after = manager.recovery_state().unwrap();
    assert!(after.sysproxy_applied.is_none());
    assert!(after.sysproxy_backup.is_none());
    assert!(!after.sysproxy_refresh_pending);
    assert!(after.sysproxy_write_in_progress.is_none());

    assert_eq!(
        manager.recover_startup(&mut restarted).unwrap(),
        RecoveryOutcome::Clean
    );

    // Also when pending refresh itself fails once during recover_startup, state is kept and a
    // subsequent healthy recover_startup still restores backup.
    let dir2 = TestDir::new("apply-refresh-retry-fails-again");
    let manager2 = SysproxyManager::under_home(dir2.path());
    let mut backend2 = FakeBackend::new(original.clone());
    backend2.fail_refreshes_remaining = 2;
    assert!(manager2.apply(&mut backend2, target.clone()).is_err());
    assert!(manager2.recover_startup(&mut backend2).is_err());
    assert!(manager2.recovery_state().unwrap().sysproxy_refresh_pending);
    assert_eq!(backend2.current, target);
    let out2 = manager2.recover_startup(&mut backend2).unwrap();
    assert_eq!(
        out2,
        RecoveryOutcome::BackupRestored {
            snapshot: original.clone()
        }
    );
    assert_eq!(backend2.current, original);
}

#[test]
fn restore_intent_missing_or_mismatched_backup_or_before_rejected_with_zero_writes() {
    let original = original_snapshot();
    let applied = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let other = ProxySnapshot::for_local_proxy(7891, "").unwrap();

    for state in [
        // Missing backup entirely.
        SysproxyRecoveryState {
            sysproxy_backup: None,
            sysproxy_applied: Some(applied.clone()),
            sysproxy_write_in_progress: Some(SysproxyWriteIntent {
                target: original.clone(),
                before: Some(applied.clone()),
                written_keys: vec![],
                kind: WriteIntentKind::Restore,
            }),
            ..SysproxyRecoveryState::default()
        },
        // Backup differs from intent target.
        SysproxyRecoveryState {
            sysproxy_backup: Some(other.clone()),
            sysproxy_applied: Some(applied.clone()),
            sysproxy_write_in_progress: Some(SysproxyWriteIntent {
                target: original.clone(),
                before: Some(applied.clone()),
                written_keys: vec![],
                kind: WriteIntentKind::Restore,
            }),
            ..SysproxyRecoveryState::default()
        },
        // before differs from sysproxy_applied.
        SysproxyRecoveryState {
            sysproxy_backup: Some(original.clone()),
            sysproxy_applied: Some(applied.clone()),
            sysproxy_write_in_progress: Some(SysproxyWriteIntent {
                target: original.clone(),
                before: Some(other),
                written_keys: vec![],
                kind: WriteIntentKind::Restore,
            }),
            ..SysproxyRecoveryState::default()
        },
    ] {
        let dir = TestDir::new("restore-bad-intent");
        let manager = SysproxyManager::under_home(dir.path());
        manager.store().save(&state).unwrap();
        let mut backend = FakeBackend::new(applied.clone());
        let writes_before = backend.write_calls;
        let refreshes_before = backend.refreshes;
        assert!(manager.recover_startup(&mut backend).is_err());
        assert_eq!(
            backend.write_calls, writes_before,
            "must not write registry"
        );
        assert_eq!(backend.refreshes, refreshes_before, "must not refresh");
        assert_eq!(backend.current, applied);
        assert!(
            manager
                .recovery_state()
                .unwrap()
                .sysproxy_write_in_progress
                .is_some()
        );
    }
}

#[test]
fn restore_to_nonzero_dword_proxy_enable_writes_enable_last() {
    let dir = TestDir::new("restore-nonzero-enable-order");
    let original = ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(2)),
        proxy_server: Some(RegistryValue::RegSz("127.0.0.1:7777".to_string())),
        proxy_override: Some(RegistryValue::RegSz("<local>".to_string())),
    };
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    let manager = SysproxyManager::under_home(dir.path());
    manager.apply(&mut backend, target).unwrap();

    backend.write_order.clear();
    manager.restore(&mut backend).unwrap();
    assert_eq!(backend.current, original);
    assert_eq!(
        backend.write_order,
        vec![
            ProxyKey::ProxyServer,
            ProxyKey::ProxyOverride,
            ProxyKey::ProxyEnable
        ],
        "restoring Dword(2) ProxyEnable must enable after server and bypass"
    );
}
