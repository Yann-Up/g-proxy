use super::*;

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
        written_keys: vec![ProxyField::Enable, ProxyField::Bypass],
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
        [ProxyField::Server, ProxyField::Bypass, ProxyField::Enable]
    );
    let disabled = original_snapshot();
    assert_eq!(
        proxy_write_order(&disabled),
        [ProxyField::Enable, ProxyField::Server, ProxyField::Bypass]
    );
    for nonzero in [2u32, 3, 0x8000_0000, u32::MAX] {
        let mut snap = original_snapshot();
        snap.proxy_enable = Some(RegistryValue::Dword(nonzero));
        assert_eq!(
            proxy_write_order(&snap),
            [ProxyField::Server, ProxyField::Bypass, ProxyField::Enable],
            "Dword({nonzero}) is enabled and must write ProxyEnable last"
        );
    }

    let before = original_snapshot();
    let rollback_plan =
        plan_intent_recovery(&before, &before, &enabled, IntentRecoveryMode::Complete).unwrap();
    assert_eq!(rollback_plan[0].key, ProxyField::Server);
    assert_eq!(rollback_plan[2].key, ProxyField::Enable);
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
            kind: RegistryValueKind::Dword,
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

    let _backend = crate::sysproxy::win_backend::WindowsSystemProxy::new();
    let _refresh_fn: fn() -> anyhow::Result<()> = crate::sysproxy::win_backend::refresh_wininet;
    let raw_sample = RegistryValue::Raw(RawRegistryValue {
        kind: RegistryValueKind::Other(7),
        bytes: vec![1, 2, 3],
    });
    let encoded = serde_json::to_string(&raw_sample).unwrap();
    assert!(encoded.contains("\"reg_type\":7"), "{encoded}");
    let decoded: RegistryValue = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, raw_sample);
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
                    assert_eq!(
                        raw.kind,
                        if ty == REG_SZ {
                            RegistryValueKind::Sz
                        } else {
                            RegistryValueKind::ExpandSz
                        }
                    );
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
            kind: RegistryValueKind::Sz,
            bytes: vec![b'a', 0],
        })),
        proxy_override: Some(RegistryValue::Raw(RawRegistryValue {
            kind: RegistryValueKind::ExpandSz,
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
    for key in ProxyField::ALL {
        if let Some(val) = original.get(key).as_ref() {
            let (ty, bytes) = encode_value(val);
            simulated_disk.set(key, Some(decode_value(ty, &bytes)));
        }
    }
    assert_eq!(simulated_disk, original);
}

#[test]
fn external_touch_during_recovery_still_detected_by_preflight_on_next_run() {
    let dir = TestDir::new("external-touch");
    let original = original_snapshot();
    let target = ProxySnapshot::for_local_proxy(7890, "").unwrap();
    let mut backend = FakeBackend::new(original.clone());
    backend.fail_after_write = Some(1);
    backend.external_touch_on_write = Some((
        ProxyField::Server,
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
    assert_eq!(rollback[0].key, ProxyField::Enable);

    let complete =
        plan_intent_recovery(&partial, &before, &target, IntentRecoveryMode::Complete).unwrap();
    assert_eq!(complete.len(), 2);
    assert!(complete.iter().all(|w| &w.value != before.get(w.key)));

    let third = Some(RegistryValue::Dword(7));
    let mut current_with_third = partial.clone();
    current_with_third.set(ProxyField::Server, third);
    let result = plan_intent_recovery(
        &current_with_third,
        &before,
        &target,
        IntentRecoveryMode::Rollback,
    );
    assert_eq!(result.unwrap_err(), vec![ProxyField::Server]);

    assert!(
        plan_intent_recovery(&before, &before, &before, IntentRecoveryMode::Rollback)
            .unwrap()
            .is_empty()
    );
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
