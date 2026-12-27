use super::*;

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
