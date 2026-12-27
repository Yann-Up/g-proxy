use super::*;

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
