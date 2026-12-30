use super::harness::*;
use crate::AppActor;
use crate::AppActorOptions;
use crate::AppErrorKind;
use crate::HostKind;
use crate::HostSwitchPhase;
use crate::HostSwitchRecord;
use crate::SettingsPatch;
use crate::actor::*;
use crate::streams::*;
use crate::*;
use core_manager::AppPaths;
use core_manager::SupervisorError;
use core_manager::settings::AppSettings;
use core_manager::settings::SettingsStore;
use gpui_proxy_platform::sysproxy::ProxyBackend;
use gpui_proxy_platform::sysproxy::ProxySnapshot;
use gpui_proxy_platform::sysproxy::RegistryValue;
use gpui_proxy_platform::sysproxy::SysproxyManager;
use serde_json::Value;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use subscription::profile::ProfileKind;
use tokio::sync::watch;
use uuid::Uuid;

mod actor_publish_perf_tests {
    use super::*;
    use gpui_proxy_platform::sysproxy::{ProxyField, RegistryValue};

    struct NoopProxy;

    impl ProxyBackend for NoopProxy {
        fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
            Ok(ProxySnapshot::default())
        }

        fn write_value(&mut self, _: ProxyField, _: &Option<RegistryValue>) -> anyhow::Result<()> {
            Ok(())
        }

        fn refresh(&mut self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn sample_connection_entry(idx: usize) -> ConnectionEntry {
        ConnectionEntry {
            id: format!("conn-{idx}"),
            network: "tcp".to_string(),
            connection_type: "HTTP".to_string(),
            host: format!("host{idx}.example.com"),
            destination_ip: "127.0.0.1".to_string(),
            destination_port: Some("443".to_string()),
            source_ip: "127.0.0.1".to_string(),
            source_port: Some("50000".to_string()),
            process: "app.exe".to_string(),
            process_path: "C:\\app.exe".to_string(),
            rule: "MATCH".to_string(),
            rule_payload: String::new(),
            chains: vec!["Proxy".to_string()],
            provider_chains: Vec::new(),
            upload: 10,
            download: 20,
            start: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn publish_reuses_arc_tables_without_whole_table_clones() {
        let temp = test_tempdir();
        let paths = AppPaths::new(temp.path().join("home"));
        SettingsStore::from_paths(paths.clone())
            .save(&AppSettings::default())
            .unwrap();
        let options = AppActorOptions {
            paths: Some(paths),
            ..AppActorOptions::default()
        }
        .with_sysproxy_backend(NoopProxy)
        .with_service_installed(false);

        let (event_tx, _event_rx) = async_channel::bounded(64);
        let (snapshot_tx, _snapshot_rx) = watch::channel(initial_placeholder_snapshot());
        let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
        let mut state = ActorState::init(
            options,
            event_tx,
            snapshot_tx,
            streams_rt,
            stream_bus.notices,
        )
        .await
        .unwrap();

        let connections = Arc::new(ConnectionsSnapshot {
            connections: (0..3_000).map(sample_connection_entry).collect(),
            total_count: 3_000,
            ..ConnectionsSnapshot::default()
        });
        let rules = Arc::new(RulesSnapshot {
            rules: (0..65_536)
                .map(|position| RuleEntry {
                    position,
                    index: Some(position as u64),
                    rule_type: "DOMAIN-SUFFIX".to_string(),
                    payload: "example.com".to_string(),
                    proxy: "Proxy".to_string(),
                })
                .collect(),
            total_count: 65_536,
            ..RulesSnapshot::default()
        });
        let proxies = Arc::new(ProxiesSnapshot {
            core_generation: Some("gen-1".to_string()),
            groups: (0..40)
                .map(|g| ProxyGroupSnapshot {
                    name: format!("group-{g}"),
                    group_type: "Selector".to_string(),
                    selected: Some("node-0".to_string()),
                    selection_seq: 0,
                    nodes: (0..80)
                        .map(|n| ProxyNodeSnapshot {
                            name: format!("node-{g}-{n}"),
                            proxy_type: "Vmess".to_string(),
                            delay_ms: Some(50),
                            tested: true,
                        })
                        .collect(),
                })
                .collect(),
            delays: (0..3_200)
                .map(|i| (format!("node-{i}"), Some(50)))
                .collect(),
            delay_meta: std::collections::BTreeMap::new(),
        });
        let profiles = Arc::new(ProfilesSnapshot {
            active_profile_id: Some("profile-0".to_string()),
            profiles: (0..128)
                .map(|i| ProfileSummary {
                    id: format!("profile-{i}"),
                    name: format!("Profile {i}"),
                    kind: ProfileKind::Remote,
                    is_active: i == 0,
                    active_revision: None,
                    has_url: false,
                    url_display: None,
                    auto_update: true,
                    interval_hours: Some(24),
                    last_updated_at: None,
                    userinfo: None,
                    user_agent: None,
                    update_policy: subscription::profile::SubscriptionUpdatePolicy::Auto,
                })
                .collect(),
        });

        state.snapshot.connections = connections.clone();
        state.snapshot.rules = rules.clone();
        state.snapshot.proxies = proxies.clone();
        state.snapshot.profiles = profiles.clone();

        let started = std::time::Instant::now();
        for _ in 0..500 {
            state.publish();
        }
        let elapsed = started.elapsed();

        assert!(
            Arc::ptr_eq(&state.snapshot.connections, &connections),
            "publish must not clone connections table"
        );
        assert!(
            Arc::ptr_eq(&state.snapshot.rules, &rules),
            "publish must not clone rules table"
        );
        assert!(
            Arc::ptr_eq(&state.snapshot.proxies, &proxies),
            "publish must not clone proxies table"
        );
        assert!(
            Arc::ptr_eq(&state.snapshot.profiles, &profiles),
            "publish must not clone profiles table"
        );
        {
            let published = state.snapshot_tx.borrow();
            assert!(Arc::ptr_eq(&published.connections, &connections));
            assert!(Arc::ptr_eq(&published.rules, &rules));
            assert!(Arc::ptr_eq(&published.proxies, &proxies));
            assert!(Arc::ptr_eq(&published.profiles, &profiles));
        }
        assert_eq!(Arc::strong_count(&connections), 3);
        assert_eq!(Arc::strong_count(&rules), 3);
        assert_eq!(Arc::strong_count(&proxies), 3);
        assert_eq!(Arc::strong_count(&profiles), 3);

        state.set_node_delay_in_snapshot("node-0-0", Some(77));
        assert!(
            !Arc::ptr_eq(&state.snapshot.proxies, &proxies),
            "targeted mutation uses copy-on-write only for the mutated table"
        );
        assert!(
            Arc::ptr_eq(&state.snapshot.connections, &connections)
                && Arc::ptr_eq(&state.snapshot.rules, &rules)
                && Arc::ptr_eq(&state.snapshot.profiles, &profiles),
            "untouched heavy tables stay shared even after targeted proxies update"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "500 publishes with 3k connections + 65k rules took {elapsed:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ui_state_cache_serves_checks_without_disk_reads_until_explicit_reload() {
        let temp = test_tempdir();
        let paths = AppPaths::new(temp.path().join("home"));
        SettingsStore::from_paths(paths.clone())
            .save(&AppSettings::default())
            .unwrap();
        let options = AppActorOptions {
            paths: Some(paths.clone()),
            ..AppActorOptions::default()
        }
        .with_sysproxy_backend(NoopProxy)
        .with_service_installed(false);

        let (event_tx, _event_rx) = async_channel::bounded(64);
        let (snapshot_tx, _snapshot_rx) = watch::channel(initial_placeholder_snapshot());
        let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
        let mut state = ActorState::init(
            options,
            event_tx,
            snapshot_tx,
            streams_rt,
            stream_bus.notices,
        )
        .await
        .unwrap();
        assert!(!state.persisted_host_switch_present());

        let external_record = HostSwitchRecord {
            operation_id: Uuid::new_v4().to_string(),
            from_host: HostKind::Local,
            to_host: HostKind::Service,
            phase: HostSwitchPhase::Prepared,
            prev_system_proxy_enabled: false,
        };
        let mut disk_map = serde_json::Map::new();
        disk_map.insert("version".to_string(), json!(1));
        disk_map.insert("next_op_seq".to_string(), json!(999_999));
        disk_map.insert(
            "host_switch".to_string(),
            serde_json::to_value(&external_record).unwrap(),
        );
        std::fs::write(
            paths.root().join("ui-state.json"),
            serde_json::to_vec(&disk_map).unwrap(),
        )
        .unwrap();

        assert!(
            !state.persisted_host_switch_present(),
            "per-command cached check must not re-read ui-state.json from disk"
        );
        state.storage.ui_state.reload().await.unwrap();
        assert!(
            state.persisted_host_switch_present(),
            "explicit async reload refreshes cache from disk via spawn_blocking"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_ui_state_reload_poisons_host_guard_until_valid_reload() {
        let temp = test_tempdir();
        let paths = AppPaths::new(temp.path().join("home"));
        SettingsStore::from_paths(paths.clone())
            .save(&AppSettings::default())
            .unwrap();
        let options = AppActorOptions {
            paths: Some(paths.clone()),
            ..AppActorOptions::default()
        }
        .with_sysproxy_backend(NoopProxy)
        .with_service_installed(false);

        let (event_tx, _event_rx) = async_channel::bounded(64);
        let (snapshot_tx, _snapshot_rx) = watch::channel(initial_placeholder_snapshot());
        let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
        let mut state = ActorState::init(
            options,
            event_tx,
            snapshot_tx,
            streams_rt,
            stream_bus.notices,
        )
        .await
        .unwrap();
        assert!(!state.persisted_host_switch_present());

        let state_path = paths.root().join("ui-state.json");
        let bak_path = core_manager::atomic_write::backup_path(&state_path);
        std::fs::write(&state_path, b"{ unreadable corrupt").unwrap();
        std::fs::write(&bak_path, b"{ unreadable corrupt bak").unwrap();

        assert!(state.storage.ui_state.reload().await.is_err());
        assert!(
            state.persisted_host_switch_present(),
            "persisted_host_switch_present must fail closed after failed reload"
        );
        for command in [
            AppCommand::StartCore,
            AppCommand::AddSubscription {
                url: "http://127.0.0.1:9/x".to_string(),
                name: None,
                activate: false,
            },
            AppCommand::TestNodeDelay {
                name: "NodeA".to_string(),
                test_url: None,
                timeout_ms: Some(500),
            },
            AppCommand::StartStream {
                kind: StreamKind::Traffic,
                log_level: None,
            },
        ] {
            let err = state.guard_command_host_mutex(&command).await.unwrap_err();
            assert_eq!(err.kind, AppErrorKind::HostSwitchInProgress);
        }

        std::fs::write(&state_path, b"{\"version\":1,\"last_exit_clean\":false}\n").unwrap();
        state.storage.ui_state.reload().await.unwrap();
        assert!(!state.persisted_host_switch_present());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commands_serialize_monotonic_op_seq_and_no_dropped_completions() {
    let env = make_env(original_proxy_snapshot(), true);
    let mut opts = actor_options(&env);
    opts.command_capacity = 4;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let mut tasks = Vec::new();
    for i in 0..40 {
        let h = handle.clone();
        let name = format!("Node{}", if i % 2 == 0 { "A" } else { "B" });
        tasks.push(tokio::spawn(async move {
            let sub = h
                .submit(AppCommand::TestNodeDelay {
                    name: name.clone(),
                    test_url: None,
                    timeout_ms: Some(1000),
                })
                .await;
            let op_id = sub.operation_id.clone();
            let completion = sub.await;
            assert_eq!(completion.operation_id, op_id);
            (i, completion.op_seq, completion.result.is_ok())
        }));
    }
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap());
    }
    assert!(results.iter().all(|(_, _, ok)| *ok));
    let mut seqs: Vec<u64> = results.iter().map(|r| r.1).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=40).collect::<Vec<u64>>());
    {
        let g = env.core.shared.lock().unwrap();
        assert_eq!(g.max_in_flight, 1, "mutations must not overlap");
    }
    let high_water = handle.snapshot().core.last_error;
    assert!(high_water.is_none());

    handle.shutdown().await.unwrap();
    let mut opts2 = actor_options(&env);
    opts2.command_capacity = 8;
    let handle2 = AppActor::spawn(&runtime.handle(), opts2).unwrap();
    handle2.start_core().await.unwrap();
    let seq_after = handle2
        .execute(AppCommand::TestNodeDelay {
            name: "NodeA".into(),
            test_url: None,
            timeout_ms: Some(1000),
        })
        .await;
    assert!(seq_after.is_ok());
    let sub = handle2.try_submit(AppCommand::TestNodeDelay {
        name: "NodeA".into(),
        test_url: None,
        timeout_ms: Some(1000),
    });
    let comp = sub.await;
    assert!(
        comp.op_seq >= 42,
        "op_seq must not reuse after restart: {}",
        comp.op_seq
    );
    let ui_state: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert!(ui_state["next_op_seq"].as_u64().unwrap() > comp.op_seq);
    handle2.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_recovery_restores_only_owned_proxy_and_reports_external_changes() {
    let original = original_proxy_snapshot();
    let env = make_env(original.clone(), true);

    let mut backend = env.proxy.clone();
    let manager = SysproxyManager::under_home(env.paths.root());
    let applied_target = ProxySnapshot::for_local_proxy(17890, "bypass.local").unwrap();
    manager.apply(&mut backend, applied_target).unwrap();
    let mut settings = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    settings.system_proxy_enabled = true;
    SettingsStore::from_paths(env.paths.clone())
        .save(&settings)
        .unwrap();
    let ui_state_file = env.paths.root().join("ui-state.json");
    let mut ui_map: serde_json::Map<String, Value> =
        serde_json::from_slice(&std::fs::read(&ui_state_file).unwrap()).unwrap();
    ui_map.insert("last_exit_clean".to_string(), Value::Bool(false));
    let mut ui_bytes = serde_json::to_vec_pretty(&Value::Object(ui_map)).unwrap();
    ui_bytes.push(b'\n');
    std::fs::write(&ui_state_file, ui_bytes).unwrap();
    drop(backend);

    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let report = handle.recover_startup().await.unwrap();
    assert_eq!(report.sysproxy, SysproxyRecoveryStatus::BackupRestored);
    assert!(report.unclean_exit_detected);
    assert_eq!(
        env.proxy.snapshot(),
        original,
        "startup recovery must restore owned stale proxy to backup"
    );
    assert!(!handle.snapshot().settings.system_proxy_enabled);
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        SystemProxyOwnership::Unowned
    );
    handle.shutdown().await.unwrap();

    // Simulate crash where another program changed system proxy after our write.
    let mut backend2 = env.proxy.clone();
    let target2 = ProxySnapshot::for_local_proxy(17890, "bypass.local").unwrap();
    manager.apply(&mut backend2, target2.clone()).unwrap();
    let mut changed_externally = target2.clone();
    changed_externally.proxy_server = Some(RegistryValue::RegSz("192.0.2.55:8080".into()));
    env.proxy.set_snapshot(changed_externally.clone());
    let mut s2 = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    s2.system_proxy_enabled = true;
    SettingsStore::from_paths(env.paths.clone())
        .save(&s2)
        .unwrap();

    let handle2 = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let report2 = handle2.recover_startup().await.unwrap();
    assert_eq!(
        report2.sysproxy,
        SysproxyRecoveryStatus::ExternalModification
    );
    assert_eq!(
        env.proxy.snapshot(),
        changed_externally,
        "external value must be preserved"
    );
    assert_eq!(
        handle2.snapshot().system_proxy.ownership,
        SystemProxyOwnership::ExternalModification
    );
    handle2.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_auto_start_launches_stopped_local_core_after_recovery() {
    let env = make_env(original_proxy_snapshot(), false);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.auto_start_core_after_recovery = true;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let report = handle.recover_startup().await.unwrap();

    assert!(report.core_running);
    assert!(matches!(report.core, CoreRecoveryStatus::NotNeeded));
    assert_eq!(handle.snapshot().core.state, CoreLifecycleState::Running);
    let candidates = env.core.shared.lock().unwrap().candidate_modes.clone();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].1, None);
    assert_eq!(candidates[0].2, None);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_auto_start_does_not_duplicate_running_core() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.auto_start_core_after_recovery = true;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let report = handle.recover_startup().await.unwrap();

    assert!(report.core_running);
    assert!(env.core.shared.lock().unwrap().candidate_modes.is_empty());
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_auto_start_failure_is_reported_and_manual_start_retries() {
    let env = make_env(original_proxy_snapshot(), false);
    env.core
        .shared
        .lock()
        .unwrap()
        .apply_queue
        .push_back(Err(SupervisorError::StartupFailed {
            attempts: 1,
            detail: "injected automatic start failure".to_string(),
        }));
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.auto_start_core_after_recovery = true;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let report = handle.recover_startup().await.unwrap();

    assert!(!report.core_running);
    let CoreRecoveryStatus::Failed(err) = report.core else {
        panic!("automatic start failure must be reported");
    };
    assert_eq!(err.kind, AppErrorKind::CoreLifecycle);
    assert!(err.message.contains("injected automatic start failure"));
    assert_ne!(handle.snapshot().core.state, CoreLifecycleState::Running);

    let status = handle.start_core().await.expect("manual start retries");
    assert!(status.is_running());
    assert_eq!(env.core.shared.lock().unwrap().candidate_modes.len(), 2);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_bounded_event_channel_never_blocks_or_drops_completions() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.event_capacity = 1;
    opts.command_capacity = 8;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    let mut watch_rx = handle.subscribe_snapshots();
    let initial_rev = watch_rx.borrow_and_update().revision;

    let _unread_events = handle.events();
    for i in 0..25 {
        let mode = if i % 2 == 0 {
            ProxyMode::Global
        } else {
            ProxyMode::Direct
        };
        tokio::time::timeout(Duration::from_secs(10), handle.set_mode(mode))
            .await
            .expect("command must not hang when push channel is full")
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(3), watch_rx.changed())
        .await
        .unwrap()
        .unwrap();
    let snap_from_watch = watch_rx.borrow_and_update().clone();
    assert_eq!(snap_from_watch.revision, handle.snapshot().revision);
    assert!(snap_from_watch.revision > initial_rev);
    assert!(
        handle.snapshot().busy.dropped_events > 0,
        "full push channel increments coalesced drop counter"
    );
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);
    handle.shutdown().await.unwrap();
}

#[test]
fn scheduler_flags_active_revision_commit_failure_and_backoff() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("local-flags-token");
        let env = RealtimeTestEnv::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        let added = handle1
            .add_subscription(url, Some("FlagsSub".to_string()), true)
            .await
            .unwrap();
        let pid = added.profile_id.clone();
        let initial_rev = added.active_revision.clone().unwrap();

        handle1
            .set_subscription_auto_update(&pid, false)
            .await
            .unwrap();
        handle1.shutdown().await.unwrap();

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(&env.paths, &pid, now_secs - 48 * 3600);

        env.core.set_running(Uuid::new_v4(), false);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(30);
                opts.auto_refresh_tick_interval = Duration::from_millis(40);
            })
            .await;

        assert_condition_never(
            "auto_update=false profile must not auto refresh",
            Duration::from_millis(200),
            || sub_server.hits() != 1,
        )
        .await;

        handle
            .update_settings(SettingsPatch {
                auto_update_subscriptions: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();
        handle
            .set_subscription_auto_update(&pid, true)
            .await
            .unwrap();
        wait_for(
            "scheduler tick observed global auto_update disabled",
            Duration::from_secs(2),
            || !handle.snapshot().auto_update.enabled,
        )
        .await;
        assert_condition_never(
            "global auto_update_subscriptions=false must disable scheduler",
            Duration::from_millis(200),
            || sub_server.hits() != 1,
        )
        .await;
        assert!(!handle.snapshot().auto_update.enabled);

        env.core.shared.lock().unwrap().apply_fail = true;
        handle
            .update_settings(SettingsPatch {
                auto_update_subscriptions: Some(true),
                ..Default::default()
            })
            .await
            .unwrap();
        wait_for(
            "auto refresh failure recorded",
            Duration::from_secs(3),
            || handle.snapshot().auto_update.failed_refreshes >= 1,
        )
        .await;

        let hits_after_fail = sub_server.hits();
        assert_eq!(hits_after_fail, 2);
        assert_eq!(
            handle
                .snapshot()
                .profiles
                .active_profile()
                .unwrap()
                .active_revision
                .as_deref(),
            Some(initial_rev.as_str()),
            "active_revision must stay on the old committed revision when candidate commit fails"
        );
        assert!(handle.snapshot().busy.refreshing_profiles.is_empty());
        assert!(handle.snapshot().auto_update.last_error.is_some());

        assert_condition_never(
            "failure backoff must prevent retry storm across ticks",
            Duration::from_millis(120),
            || sub_server.hits() != hits_after_fail,
        )
        .await;

        env.core.shared.lock().unwrap().apply_fail = false;
        wait_for(
            "auto refresh succeeds after failure backoff",
            Duration::from_secs(3),
            || handle.snapshot().auto_update.completed_refreshes >= 1,
        )
        .await;
        let rev_after = handle
            .snapshot()
            .profiles
            .active_profile()
            .unwrap()
            .active_revision
            .clone();
        assert!(rev_after.is_some() && rev_after.as_deref() != Some(initial_rev.as_str()));
        assert_eq!(sub_server.max_in_flight(), 1);

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn queued_background_task_revalidates_host_guard_on_promotion() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let env = RealtimeTestEnv::new(true);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.host_switch_timeout = Duration::from_millis(200);
                opts.host_switch_reconcile_timeout = Duration::from_millis(200);
                opts.service_status_timeout = Duration::from_millis(200);
            })
            .await;

        handle
            .add_subscription(
                sub_server.url("seed-refresh"),
                Some("RefreshTarget".to_string()),
                false,
            )
            .await
            .unwrap();
        let base_hits = sub_server.hits();
        let inflight_url = sub_server.url("inflight-add");
        let queued_url = sub_server.url("queued-add");

        sub_server.hold_responses();
        let h1 = handle.clone();
        let first = tokio::spawn(async move {
            h1.add_subscription(inflight_url, Some("InFlight".to_string()), false)
                .await
        });
        wait_for(
            "first non-activating add request reached gated server",
            Duration::from_secs(3),
            || sub_server.hits() > base_hits,
        )
        .await;

        let sub2 = handle
            .submit(AppCommand::AddSubscription {
                url: queued_url,
                name: Some("Queued".to_string()),
                activate: false,
            })
            .await;
        handle.execute(AppCommand::ClearLogs).await.unwrap();
        let second = tokio::spawn(async move { sub2.await.result });
        assert!(
            !second.is_finished(),
            "second add should still be queued behind slot before first finishes"
        );

        inject_unresolved_switch_for_test(&env.paths, &handle).await;
        sub_server.release_responses();

        let first_res = tokio::time::timeout(Duration::from_secs(4), first)
            .await
            .expect("first add completed")
            .unwrap()
            .expect_err("first non-activating add must not persist once switch became pending");
        assert_eq!(first_res.kind, AppErrorKind::HostSwitchInProgress);
        let second_err = tokio::time::timeout(Duration::from_secs(2), second)
            .await
            .expect("promoted second add completed without network wait")
            .unwrap()
            .expect_err("promoted queued add must fail host guard revalidation");
        assert_eq!(second_err.kind, AppErrorKind::HostSwitchInProgress);

        assert_eq!(
            sub_server.hits(),
            base_hits + 1,
            "promoted queued add must never start a network download after guard revalidation"
        );
        assert_eq!(
            env.profiles_file().profiles.len(),
            1,
            "neither in-flight nor promoted non-activating add may persist new profile metadata"
        );

        let _ = tokio::time::timeout(Duration::from_secs(5), handle.force_shutdown()).await;
    });
}
