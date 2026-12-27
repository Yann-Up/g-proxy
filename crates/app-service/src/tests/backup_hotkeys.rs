use super::harness::*;
use crate::*;
use core_manager::backup::{BackupFile, MergeTemplateEntry};
use core_manager::merge::MergeTarget;
use core_manager::settings::SettingsStore;
use gpui_proxy_platform::hotkey::{
    HotkeyAction, HotkeyBinding, HotkeyEventCallback, HotkeyRegistrationState, HotkeyTrigger,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn seed_local_profile(paths: &AppPaths, id: &str) -> String {
    let store = subscription::profile::ProfileStore::new(paths.root().to_path_buf());
    store
        .ensure_profile(
            Some(id),
            "测试订阅",
            subscription::profile::ProfileKind::Local,
        )
        .unwrap();
    let source = "proxies: []\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [DIRECT]}\nrules: [MATCH,Proxy]\n";
    let normalized =
        subscription::normalize::parse_subscription(source.as_bytes(), &Default::default())
            .unwrap();
    let stored = store
        .save_source_revision(
            id,
            "测试订阅",
            subscription::profile::ProfileKind::Local,
            None,
            &normalized,
            &Default::default(),
        )
        .unwrap();
    store
        .commit_active_revision(id, &stored.source_revision, true)
        .unwrap();
    id.to_string()
}

#[derive(Default)]
struct MockHotkeyState {
    callback: Option<HotkeyEventCallback>,
    applies: Vec<(u64, Vec<HotkeyBinding>)>,
    conflict_actions: BTreeSet<HotkeyAction>,
    shutdown_calls: usize,
}

#[derive(Clone, Default)]
struct MockHotkeyRuntime {
    state: Arc<Mutex<MockHotkeyState>>,
}

impl MockHotkeyRuntime {
    fn emit(&self, action: HotkeyAction, generation: u64) {
        let cb = self.state.lock().unwrap().callback.clone();
        if let Some(cb) = cb {
            cb(HotkeyTrigger { action, generation });
        }
    }

    fn apply_count(&self) -> usize {
        self.state.lock().unwrap().applies.len()
    }

    fn current_generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap()
            .applies
            .last()
            .map(|(g, _)| *g)
            .unwrap_or(0)
    }
}

impl gpui_proxy_platform::hotkey::GlobalHotkeyRuntime for MockHotkeyRuntime {
    fn set_event_callback(&self, callback: HotkeyEventCallback) {
        self.state.lock().unwrap().callback = Some(callback);
    }

    fn apply(
        &self,
        generation: u64,
        bindings: Vec<HotkeyBinding>,
    ) -> Result<Vec<gpui_proxy_platform::hotkey::HotkeyActionStatus>, String> {
        let mut st = self.state.lock().unwrap();
        st.applies.push((generation, bindings.clone()));
        Ok(HotkeyAction::ALL
            .into_iter()
            .map(|action| {
                let desired = bindings
                    .iter()
                    .find(|b| b.action == action)
                    .map(|b| b.chord.canonical());
                let state = match &desired {
                    None => HotkeyRegistrationState::Disabled,
                    Some(_) if st.conflict_actions.contains(&action) => {
                        HotkeyRegistrationState::Conflict
                    }
                    Some(_) => HotkeyRegistrationState::Registered,
                };
                gpui_proxy_platform::hotkey::HotkeyActionStatus {
                    action,
                    desired,
                    state,
                    message: if state == HotkeyRegistrationState::Conflict {
                        Some("快捷键已被其他程序占用".into())
                    } else {
                        None
                    },
                }
            })
            .collect())
    }

    fn shutdown(&self) -> Result<(), String> {
        self.state.lock().unwrap().shutdown_calls += 1;
        Ok(())
    }
}

fn spawn_with_hotkeys(env: &TestEnv, hotkeys: MockHotkeyRuntime) -> AppActorHandle {
    let opts = actor_options(env).with_hotkey_runtime(Arc::new(hotkeys));
    AppActor::spawn(&rt().handle(), opts).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_export_excludes_secrets_and_never_clobbers() {
    let env = make_env(original_proxy_snapshot(), false);
    let pid = seed_local_profile(&env.paths, "prof-backup-1");
    let store = SettingsStore::from_paths(env.paths.clone());
    let mut settings = store.load().unwrap();
    let original_secret = settings.controller_secret.clone();
    settings.extra.insert(
        "unknown_internal".into(),
        serde_json::json!("private-extra-value"),
    );
    store.save(&settings).unwrap();
    core_manager::merge::write_merge_file_atomic(
        &env.paths,
        &MergeTarget::Global,
        "append-rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n",
    )
    .unwrap();

    let hotkeys = MockHotkeyRuntime::default();
    let handle = spawn_with_hotkeys(&env, hotkeys.clone());
    let dest = env.paths.root().join("export-test.json");
    let report = handle.export_backup(&dest).await.unwrap();
    assert_eq!(report.schema_version, BACKUP_SCHEMA_VERSION);
    assert_eq!(report.template_count, 1);
    assert!(report.bytes_written > 0 && report.bytes_written <= MAX_BACKUP_BYTES);

    let raw = fs::read_to_string(&dest).unwrap();
    for forbidden in [
        original_secret.as_str(),
        "controller_secret",
        "system_proxy_enabled",
        "tun_enabled",
        "unknown_internal",
        "private-extra-value",
        &pid,
    ] {
        assert!(!raw.contains(forbidden), "backup leaked forbidden text");
    }
    assert!(raw.contains("append-rules"));

    let before = fs::read(&dest).unwrap();
    let err = handle.export_backup(&dest).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::StorageFailed);
    assert!(!err.message.contains("export-test.json"));
    assert_eq!(fs::read(&dest).unwrap(), before);

    let debug_cmd = format!("{:?}", AppCommand::ExportBackup { path: dest.clone() });
    assert!(!debug_cmd.contains("export-test.json"));
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_import_rejects_malformed_oversize_missing_profiles_and_invalid_candidate() {
    let env = make_env(original_proxy_snapshot(), false);
    let pid = seed_local_profile(&env.paths, "prof-existing-1");
    core_manager::merge::write_merge_file_atomic(
        &env.paths,
        &MergeTarget::Global,
        "append-rules:\n  - DOMAIN-SUFFIX,baseline.example,DIRECT\n",
    )
    .unwrap();
    let settings_store = SettingsStore::from_paths(env.paths.clone());
    let mut settings = settings_store.load().unwrap();
    settings
        .extra
        .insert("keep_me".into(), serde_json::json!(42));
    settings_store.save(&settings).unwrap();

    let hotkeys = MockHotkeyRuntime::default();
    let handle = spawn_with_hotkeys(&env, hotkeys);
    let settings_before = fs::read(env.paths.settings_json()).unwrap();
    let merge_before = fs::read(env.paths.global_merge_yaml()).unwrap();

    let bad_json = env.paths.root().join("bad.json");
    fs::write(&bad_json, b"{not valid json").unwrap();
    assert!(handle.import_backup(&bad_json).await.is_err());

    let huge_json = env.paths.root().join("huge.json");
    fs::write(&huge_json, vec![b'x'; MAX_BACKUP_BYTES + 1]).unwrap();
    assert!(handle.import_backup(&huge_json).await.is_err());

    let mut base_settings = settings_store.load().unwrap();
    base_settings.mixed_port = 17895;
    let missing_backup = BackupFile::new(
        core_manager::backup::BackupPreferences::from_settings(&base_settings),
        vec![
            MergeTemplateEntry {
                target: MergeTarget::Global,
                content: "append-rules:\n  - DOMAIN-SUFFIX,imported.example,DIRECT\n".into(),
            },
            MergeTemplateEntry {
                target: MergeTarget::Profile {
                    profile_id: "missing-profile-99".into(),
                },
                content: "append-rules:\n  - DOMAIN-SUFFIX,sub.example,DIRECT\n".into(),
            },
        ],
    );
    let missing_path = env.paths.root().join("missing.json");
    core_manager::backup::export_backup_no_clobber(&missing_path, &missing_backup).unwrap();
    let err = handle.import_backup(&missing_path).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::ProfileNotFound);
    assert!(!err.message.contains("missing-profile-99"));
    assert_eq!(
        fs::read(env.paths.settings_json()).unwrap(),
        settings_before
    );
    assert_eq!(
        fs::read(env.paths.global_merge_yaml()).unwrap(),
        merge_before
    );
    assert!(!env.paths.merge_yaml("missing-profile-99").unwrap().exists());

    let invalid_candidate_backup = BackupFile::new(
        core_manager::backup::BackupPreferences::from_settings(&base_settings),
        vec![MergeTemplateEntry {
            target: MergeTarget::Global,
            content: "proxy-groups:\n  - name: Broken\n    type: select\n    proxies: [DoesNotExistNode]\n".into(),
        }],
    );
    let invalid_path = env.paths.root().join("invalid-candidate.json");
    core_manager::backup::export_backup_no_clobber(&invalid_path, &invalid_candidate_backup)
        .unwrap();
    let err = handle.import_backup(&invalid_path).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::CoreConfigRejected);
    assert_eq!(
        fs::read(env.paths.settings_json()).unwrap(),
        settings_before
    );
    assert_eq!(
        fs::read(env.paths.global_merge_yaml()).unwrap(),
        merge_before
    );

    let skip_report = handle
        .import_backup_with_options(
            &missing_path,
            BackupImportOptions {
                missing_profile_policy: MissingProfilePolicy::SkipMissing,
            },
        )
        .await
        .unwrap();
    assert_eq!(skip_report.skipped_templates, 1);
    assert_eq!(skip_report.imported_templates, 1);
    assert!(skip_report.committed && !skip_report.applied_to_core);
    assert_eq!(skip_report.warnings.len(), 1);
    let after = settings_store.load().unwrap();
    assert_eq!(after.mixed_port, 17895);
    assert_eq!(after.controller_secret, settings.controller_secret);
    assert_eq!(after.extra.get("keep_me"), Some(&serde_json::json!(42)));
    assert!(!env.paths.merge_yaml("missing-profile-99").unwrap().exists());
    assert_eq!(
        core_manager::merge::read_merge_file(&env.paths, &MergeTarget::Profile { profile_id: pid })
            .unwrap(),
        None
    );
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_import_rollback_on_rejected_and_preserves_on_committed_or_uncertain() {
    let env = make_env(original_proxy_snapshot(), true);
    seed_local_profile(&env.paths, "prof-rollback-1");
    let store = SettingsStore::from_paths(env.paths.clone());
    let mut base = store.load().unwrap();
    base.mixed_port = 17880;
    store.save(&base).unwrap();
    core_manager::merge::write_merge_file_atomic(
        &env.paths,
        &MergeTarget::Global,
        "append-rules:\n  - DOMAIN-SUFFIX,old.example,DIRECT\n",
    )
    .unwrap();

    let handle = spawn_with_hotkeys(&env, MockHotkeyRuntime::default());
    assert!(wait_until(|| handle.snapshot().core.is_running(), 3000).await);

    let mut imported = base.clone();
    imported.mixed_port = 17881;
    let file1 = BackupFile::new(
        core_manager::backup::BackupPreferences::from_settings(&imported),
        vec![MergeTemplateEntry {
            target: MergeTarget::Global,
            content: "append-rules:\n  - DOMAIN-SUFFIX,rejected.example,DIRECT\n".into(),
        }],
    );
    let path1 = env.paths.root().join("rejected.json");
    core_manager::backup::export_backup_no_clobber(&path1, &file1).unwrap();

    env.core.shared.lock().unwrap().apply_queue.push_back(Err(
        core_manager::SupervisorError::Config(core_manager::ConfigError::InvalidFieldType {
            field: "mixed-port",
        }),
    ));
    let err = handle.import_backup(&path1).await.unwrap_err();
    assert!(err.message.contains("已恢复原设置与覆写文件") || err.message.contains("已恢复"));
    assert_eq!(store.load().unwrap().mixed_port, 17880);
    assert!(
        fs::read_to_string(env.paths.global_merge_yaml())
            .unwrap()
            .contains("old.example")
    );

    for (fault, port, tag) in [
        (
            crate::backend::CandidateCommitState::Committed,
            17882u16,
            "committed",
        ),
        (
            crate::backend::CandidateCommitState::Uncertain,
            17883u16,
            "uncertain",
        ),
    ] {
        let mut desired = store.load().unwrap();
        desired.mixed_port = port;
        let file = BackupFile::new(
            core_manager::backup::BackupPreferences::from_settings(&desired),
            vec![MergeTemplateEntry {
                target: MergeTarget::Global,
                content: format!("append-rules:\n  - DOMAIN-SUFFIX,{tag}.example,DIRECT\n"),
            }],
        );
        let path = env.paths.root().join(format!("{tag}.json"));
        core_manager::backup::export_backup_no_clobber(&path, &file).unwrap();
        {
            let mut g = env.core.shared.lock().unwrap();
            g.apply_commit_fault = Some(fault);
            g.apply_queue
                .push_back(Err(core_manager::SupervisorError::StartupFailed {
                    attempts: 1,
                    detail: "injected post-commit failure".into(),
                }));
        }
        let err = handle.import_backup(&path).await.unwrap_err();
        assert!(
            err.message.contains("保留新文件且未回滚"),
            "{}",
            err.message
        );
        assert_eq!(store.load().unwrap().mixed_port, port);
        assert!(
            fs::read_to_string(env.paths.global_merge_yaml())
                .unwrap()
                .contains(&format!("{tag}.example"))
        );
    }

    let _ = handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn global_hotkeys_lifecycle_conflict_stale_and_exit_cleanup() {
    let env = make_env(original_proxy_snapshot(), true);
    seed_local_profile(&env.paths, "prof-hotkey-1");
    let mock = MockHotkeyRuntime::default();
    let handle = spawn_with_hotkeys(&env, mock.clone());
    assert!(wait_until(|| handle.snapshot().phase == ActorPhase::Ready, 3000).await);
    assert_eq!(mock.apply_count(), 1);

    let cfg1 = GlobalHotkeys {
        toggle_system_proxy: Some("Ctrl+Shift+P".into()),
        cycle_proxy_mode: Some("Ctrl+Shift+M".into()),
    };
    let snap1 = handle.set_global_hotkeys(cfg1.clone()).await.unwrap();
    assert_eq!(
        snap1.toggle_system_proxy.state,
        HotkeyRegistrationState::Registered
    );
    assert_eq!(mock.apply_count(), 2);
    assert_eq!(
        SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .global_hotkeys,
        cfg1
    );

    let _ = handle.set_global_hotkeys(cfg1.clone()).await.unwrap();
    assert_eq!(
        mock.apply_count(),
        2,
        "unchanged healthy hotkeys must not re-register"
    );

    let gen1 = mock.current_generation();
    mock.emit(HotkeyAction::ToggleSystemProxy, gen1);
    assert!(wait_until(|| handle.snapshot().settings.system_proxy_enabled, 3000).await);

    mock.emit(HotkeyAction::CycleProxyMode, gen1);
    assert!(
        wait_until(
            || handle.snapshot().settings.mode == ProxyMode::Global,
            3000
        )
        .await
    );

    mock.state
        .lock()
        .unwrap()
        .conflict_actions
        .insert(HotkeyAction::CycleProxyMode);
    let cfg2 = GlobalHotkeys {
        toggle_system_proxy: Some("Ctrl+Shift+K".into()),
        cycle_proxy_mode: Some("Ctrl+Shift+M".into()),
    };
    let snap2 = handle.set_global_hotkeys(cfg2.clone()).await.unwrap();
    assert_eq!(
        snap2.toggle_system_proxy.state,
        HotkeyRegistrationState::Registered
    );
    assert_eq!(
        snap2.cycle_proxy_mode.state,
        HotkeyRegistrationState::Conflict
    );
    assert_eq!(
        snap2.cycle_proxy_mode.desired.as_deref(),
        Some("Ctrl+Shift+M")
    );

    let before_proxy = handle.snapshot().settings.system_proxy_enabled;
    mock.emit(HotkeyAction::ToggleSystemProxy, gen1);
    mock.emit(HotkeyAction::ToggleSystemProxy, 999_999);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        handle.snapshot().settings.system_proxy_enabled,
        before_proxy,
        "stale generation hotkey event must be ignored"
    );

    let applies_before_bad = mock.apply_count();
    let bad_dup = GlobalHotkeys {
        toggle_system_proxy: Some("Ctrl+Shift+P".into()),
        cycle_proxy_mode: Some("Ctrl+Shift+P".into()),
    };
    assert_eq!(
        handle.set_global_hotkeys(bad_dup).await.unwrap_err().kind,
        AppErrorKind::SettingsInvalid
    );
    let bad_reserved = GlobalHotkeys {
        toggle_system_proxy: Some("Alt+F4".into()),
        cycle_proxy_mode: None,
    };
    assert!(handle.set_global_hotkeys(bad_reserved).await.is_err());
    assert_eq!(mock.apply_count(), applies_before_bad);

    let report = handle.shutdown().await.unwrap();
    assert!(report.clean_exit, "shutdown errors: {:?}", report.errors);
    assert_eq!(mock.state.lock().unwrap().shutdown_calls, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_settings_without_hotkeys_load_and_cycle_mode_command_cycles() {
    let env = make_env(original_proxy_snapshot(), false);
    let legacy = r#"{"version":2,"controller_secret":"PLACEHOLDER"}"#
        .replace("PLACEHOLDER", &core_manager::generate_local_secret());
    fs::write(env.paths.settings_json(), legacy).unwrap();
    let loaded = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    assert!(loaded.global_hotkeys.is_empty());

    let mock = MockHotkeyRuntime::default();
    let handle = spawn_with_hotkeys(&env, mock);
    let m1 = handle.cycle_proxy_mode().await.unwrap();
    assert_eq!(m1, ProxyMode::Global);
    let m2 = handle.cycle_proxy_mode().await.unwrap();
    assert_eq!(m2, ProxyMode::Direct);
    let m3 = handle.cycle_proxy_mode().await.unwrap();
    assert_eq!(m3, ProxyMode::Rule);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_actor_rejects_sensitive_aliases_userinfo_and_unc_before_io() {
    let env = make_env(original_proxy_snapshot(), false);
    seed_local_profile(&env.paths, "prof-r1-sec");
    let store = SettingsStore::from_paths(env.paths.clone());
    store.load().unwrap();
    let settings_before = fs::read(env.paths.settings_json()).unwrap();

    let marker = "r1-actor-secret-marker-445566";
    let hy2_yaml = format!(
        "append-proxies:\n  - name: hy2\n    type: hysteria2\n    server: 127.0.0.1\n    port: 443\n    auth_str: {marker}\n"
    );
    fs::write(env.paths.global_merge_yaml(), &hy2_yaml).unwrap();
    let export_dest = env.paths.root().join("r1-export-must-not-exist.json");
    let handle = spawn_with_hotkeys(&env, MockHotkeyRuntime::default());
    let export_err = handle.export_backup(&export_dest).await.unwrap_err();
    assert_eq!(export_err.kind, AppErrorKind::CoreConfigRejected);
    assert!(!export_dest.exists());
    assert!(!export_err.message.contains(marker));
    assert!(!format!("{export_err:?}").contains(marker));

    fs::write(
        env.paths.global_merge_yaml(),
        "dns:\n  nameserver:\n    - 'HTTPS://user:pass@example.com/dns-query'\n",
    )
    .unwrap();
    let export_err2 = handle.export_backup(&export_dest).await.unwrap_err();
    assert_eq!(export_err2.kind, AppErrorKind::CoreConfigRejected);
    assert!(!export_dest.exists());

    let settings_for_file = store.load().unwrap();
    for bad_content in [
        format!("custom:\n  refresh_token: {marker}\n"),
        "dns:\n  nameserver:\n    - 'hTtPs://u:import-pass-7788@example.com/dns'\n".to_string(),
    ] {
        let forged = BackupFile::new(
            core_manager::backup::BackupPreferences::from_settings(&settings_for_file),
            vec![MergeTemplateEntry {
                target: MergeTarget::Global,
                content: bad_content,
            }],
        );
        let forged_path = env.paths.root().join("forged-import.json");
        fs::write(&forged_path, serde_json::to_vec(&forged).unwrap()).unwrap();
        let imp_err = handle.import_backup(&forged_path).await.unwrap_err();
        assert_eq!(imp_err.kind, AppErrorKind::CoreConfigRejected);
        assert!(!imp_err.message.contains(marker));
        assert!(!imp_err.message.contains("import-pass-7788"));
        assert!(!format!("{imp_err:?}").contains("import-pass-7788"));
        assert_eq!(
            fs::read(env.paths.settings_json()).unwrap(),
            settings_before
        );
    }

    for unc in [
        r"\nonexistent-m75-actor.invalid\backup-share\out.json",
        r"\?\UNC\nonexistent-m75-actor.invalid\backup-share\out.json",
        "//nonexistent-m75-actor.invalid/backup-share/out.json",
    ] {
        let path = PathBuf::from(unc);
        let exp = handle.export_backup(path.clone()).await.unwrap_err();
        let imp = handle.import_backup(path).await.unwrap_err();
        for err in [exp, imp] {
            assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
            assert!(!err.message.contains("nonexistent-m75-actor"));
            assert!(!format!("{err:?}").contains("nonexistent-m75-actor"));
        }
    }
    assert_eq!(
        fs::read(env.paths.settings_json()).unwrap(),
        settings_before
    );
    let _ = handle.shutdown().await;
}
