use super::harness::*;
use crate::AppActor;
use crate::AppActorOptions;
use crate::AppErrorKind;
use crate::*;
use core_api::ApiError;
use core_api::ApiErrorKind;
use core_manager::SupervisorError;
use core_manager::settings::SettingsStore;
use gpui_proxy_platform::sysproxy::RegistryValue;
use serde_json::Value;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscription_lifecycle_and_failed_add_refresh_preserve_active() {
    let env = make_env(original_proxy_snapshot(), true);
    let server = LocalSubServer::start(200, proxies_yaml("Old")).await;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    server.set_response(403, "forbidden".into());
    let fail_url = format!(
        "http://127.0.0.1:{}/denied?token={TOKEN_URL_SECRET}",
        server.url_port()
    );
    let err = handle
        .add_subscription(&fail_url, None, true)
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::ProfileDownload);
    for leaked in [TOKEN_URL_SECRET, "/denied", "token="] {
        assert!(!err.to_string().contains(leaked));
        assert!(!format!("{err:?}").contains(leaked));
        assert!(!format!("{:?}", handle.snapshot().last_notification).contains(leaked));
    }
    assert!(
        handle.snapshot().profiles.profiles.is_empty(),
        "HTTP 403 must not persist a profile"
    );

    server.set_response(200, proxies_yaml("First"));
    env.core
        .shared
        .lock()
        .unwrap()
        .apply_queue
        .push_back(Err(SupervisorError::Api(ApiError::new(
            ApiErrorKind::HttpStatus {
                status: 400,
                message: Some("candidate rejected".into()),
            },
        ))));
    let err = handle
        .add_subscription(&server.url, Some("Airport A".into()), true)
        .await
        .unwrap_err();
    assert!(!err.to_string().contains(TOKEN_URL_SECRET));
    let profiles_after_fail = env.core_profile_file();
    assert_eq!(profiles_after_fail.profiles.len(), 1);
    assert_eq!(profiles_after_fail.profiles[0].active_revision, None);
    assert_eq!(
        profiles_after_fail.active_profile_id, None,
        "uncommitted profile must not become active"
    );
    let first_id = profiles_after_fail.profiles[0].id.clone();

    server.set_response(200, proxies_yaml("Second"));
    let refreshed_while_uncommitted = handle.refresh_subscription(&first_id).await.unwrap();
    assert!(!refreshed_while_uncommitted.is_active_profile);
    assert!(!refreshed_while_uncommitted.applied);
    assert_eq!(refreshed_while_uncommitted.active_revision, None);

    let activated = handle.activate_subscription(&first_id).await.unwrap();
    assert!(activated.is_active_profile && activated.applied);
    let rev_after_activate = activated.active_revision.clone().unwrap();
    assert!(handle.snapshot().core.is_running());

    server.set_response(200, proxies_yaml("Third"));
    let refreshed_active = handle.refresh_subscription(&first_id).await.unwrap();
    assert!(refreshed_active.applied && refreshed_active.is_active_profile);
    let active_rev_after_refresh = refreshed_active.active_revision.clone().unwrap();
    assert_ne!(active_rev_after_refresh, rev_after_activate);
    let info = refreshed_active.userinfo.expect("userinfo header parsed");
    assert_eq!(info.used_bytes(), 300);
    assert!(!info.is_total_unknown());
    assert_eq!(info.expire_unix_timestamp(), Some(1700000000));
    assert_eq!(refreshed_active.skipped_count, 0);

    server.set_response(200, proxies_yaml("Fourth"));
    let second = handle
        .add_subscription(&server.url, Some("Airport B".into()), true)
        .await
        .unwrap();
    assert!(second.is_active_profile);
    assert_eq!(
        handle.snapshot().profiles.active_profile_id.as_deref(),
        Some(second.profile_id.as_str())
    );

    server.set_response(200, proxies_yaml("Fifth"));
    let inactive_refresh = handle.refresh_subscription(&first_id).await.unwrap();
    assert!(!inactive_refresh.applied);
    assert_eq!(
        inactive_refresh.active_revision.as_deref(),
        Some(active_rev_after_refresh.as_str())
    );
    assert_eq!(
        handle.snapshot().profiles.active_profile_id.as_deref(),
        Some(second.profile_id.as_str())
    );

    handle.delete_subscription(&first_id).await.unwrap();
    let after_del_first = handle.snapshot().profiles;
    assert_eq!(after_del_first.profiles.len(), 1);
    assert_eq!(
        after_del_first.active_profile_id.as_deref(),
        Some(second.profile_id.as_str())
    );
    assert!(!env.paths.profile_dir(&first_id).unwrap().exists());

    handle
        .delete_subscription(&second.profile_id)
        .await
        .unwrap();
    let after_del_all = handle.snapshot().profiles;
    assert!(after_del_all.profiles.is_empty());
    assert_eq!(after_del_all.active_profile_id, None);
    let last_cand = env
        .core
        .shared
        .lock()
        .unwrap()
        .candidate_modes
        .last()
        .cloned()
        .unwrap();
    assert_eq!(
        last_cand.1, None,
        "deleting active profile must switch candidate to no-profile bootstrap"
    );

    assert!(server.hits() >= 6);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_core_binary_still_starts_actor_and_profiles_can_be_staged() {
    let env = make_env(original_proxy_snapshot(), false);
    let missing = env.paths.root().join("missing-mihomo.exe");
    let mut opts = AppActorOptions {
        paths: Some(env.paths.clone()),
        core_path: Some(missing),
        ..AppActorOptions::default()
    }
    .with_sysproxy_backend(env.proxy.clone());
    opts.core_factory = None;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.core.state, CoreLifecycleState::Stopped);
    assert!(
        snap.core
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("not found") || e.contains("not found at"))
    );

    let err = handle.start_core().await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::CoreNotFound);

    let staged = handle
        .import_local_links(
            "OfflineNodes",
            "proxies:\n  - {name: N1, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1]}\nrules:\n  - MATCH,Proxy\n",
            false,
        )
        .await
        .unwrap();
    assert!(!staged.applied && !staged.is_active_profile);
    assert_eq!(handle.snapshot().profiles.profiles.len(), 1);

    let report = handle.shutdown().await.unwrap();
    assert!(report.clean_exit);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_active_profile_while_stopped_clears_committed_refs_and_survives_restart() {
    use core_manager::transaction::{CommittedMetadata, RuntimeStore};

    let env = make_env(original_proxy_snapshot(), true);
    let settings = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let profile = handle
        .import_local_links(
            "DeleteWhileStopped",
            "proxies:\n  - {name: N1, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1]}\nrules:\n  - MATCH,Proxy\n",
            true,
        )
        .await
        .unwrap();
    assert!(handle.snapshot().core.is_running());

    // Simulate the committed runtime metadata left by a real supervisor commit for this profile.
    RuntimeStore::from_paths(env.paths.clone())
        .update_state(|state| {
            state.active_config_generation = Some(Uuid::new_v4().to_string());
            state.committed_metadata = Some(CommittedMetadata {
                operation_id: Uuid::new_v4().to_string(),
                op_seq: 1,
                profile_id: Some(profile.profile_id.clone()),
                source_revision: profile.active_revision.clone(),
                settings_revision: 1,
                core_settings_snapshot: settings.core_settings_snapshot(),
                actual_mixed_port: settings.mixed_port,
                actual_controller_port: settings.controller_port,
                merge_hash: None,
            });
            Ok(())
        })
        .unwrap();

    handle.stop_core().await.unwrap();
    assert!(!handle.snapshot().core.is_running());
    handle
        .delete_subscription(&profile.profile_id)
        .await
        .unwrap();

    assert!(handle.snapshot().profiles.profiles.is_empty());
    assert_eq!(handle.snapshot().profiles.active_profile_id, None);
    assert!(!env.paths.profile_dir(&profile.profile_id).unwrap().exists());
    let state = RuntimeStore::from_paths(env.paths.clone())
        .load_state()
        .unwrap();
    assert_eq!(state.committed_metadata.unwrap().profile_id, None);
    assert!(subscription::reconcile_committed_metadata(&env.paths).is_ok());
    assert_eq!(
        subscription::ProfileStore::new(env.paths.root().to_path_buf())
            .load_profiles()
            .unwrap()
            .active_profile_id,
        None
    );

    handle.shutdown().await.unwrap();

    // Fresh actor on the same AppPaths; startup reconciliation must succeed and StartCore uses DIRECT.
    assert!(subscription::reconcile_committed_metadata(&env.paths).is_ok());
    let restarted_core = MockCore::new(Uuid::new_v4());
    restarted_core.force_stopped();
    let core_for_factory = restarted_core.clone();
    let mut opts2 = AppActorOptions {
        paths: Some(env.paths.clone()),
        ..AppActorOptions::default()
    }
    .with_sysproxy_backend(env.proxy.clone());
    opts2.core_factory = Some(Arc::new(move |_p, _s, _o| {
        Ok(Box::new(core_for_factory.clone()) as Box<dyn crate::backend::CoreBackend>)
    }));
    let handle2 = AppActor::spawn(&runtime.handle(), opts2).unwrap();
    let started = handle2.start_core().await.unwrap();
    assert_eq!(started.state, CoreLifecycleState::Running);
    let last_cand = restarted_core
        .shared
        .lock()
        .unwrap()
        .candidate_modes
        .last()
        .cloned()
        .unwrap();
    assert_eq!(last_cand.1, None, "profile_id must be None (bootstrap)");
    assert_eq!(
        last_cand.2, None,
        "source_revision must be None (bootstrap)"
    );
    handle2.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profiles_atomic_write_preserves_valid_bak_and_never_writes_corrupt_backup() {
    use core_manager::atomic_write::{atomic_write_bytes, backup_path};
    use subscription::profile::{ProfileStore, ProfilesFile};

    let env = make_env(original_proxy_snapshot(), true);
    let server = LocalSubServer::start(200, proxies_yaml("First")).await;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let added = handle
        .add_subscription(&server.url, Some("Main".into()), true)
        .await
        .unwrap();
    let url2 = format!("http://127.0.0.1:{}/second", server.url_port());
    let added2 = handle
        .add_subscription(&url2, Some("Second".into()), false)
        .await
        .unwrap();

    handle
        .delete_subscription(&added2.profile_id)
        .await
        .unwrap();
    let main_path = env.paths.profiles_json();
    let bak_path = backup_path(&main_path);
    let main_after_del: ProfilesFile =
        serde_json::from_slice(&std::fs::read(&main_path).unwrap()).unwrap();
    let bak_after_del: ProfilesFile =
        serde_json::from_slice(&std::fs::read(&bak_path).unwrap()).unwrap();
    assert_eq!(main_after_del.profiles.len(), 1);
    assert_eq!(bak_after_del.profiles.len(), 2);

    let mut valid_prev = serde_json::to_vec_pretty(&main_after_del).unwrap();
    valid_prev.push(b'\n');
    atomic_write_bytes(&bak_path, &valid_prev).unwrap();
    std::fs::write(&main_path, b"{ torn main json without close").unwrap();

    handle
        .set_subscription_auto_update(&added.profile_id, false)
        .await
        .unwrap();

    let bak_bytes = std::fs::read(&bak_path).unwrap();
    assert_ne!(bak_bytes, b"{ torn main json without close");
    let _: ProfilesFile = serde_json::from_slice(&bak_bytes).unwrap();
    let main_now: ProfilesFile =
        serde_json::from_slice(&std::fs::read(&main_path).unwrap()).unwrap();
    assert!(!main_now.profiles[0].auto_update);
    assert_eq!(
        ProfileStore::new(env.paths.root())
            .load_profiles()
            .unwrap()
            .profiles
            .len(),
        1
    );

    handle.shutdown().await.unwrap();
}

#[test]
fn scheduler_uses_persisted_intervals_and_refreshes_due_profile_serially() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        sub_server.set_delay(30);
        let url = sub_server.url("local-scheduler-token");

        let env = RealtimeTestEnv::new(true);
        {
            let handle1 = env.spawn_with(&rt, |_| {}).await;
            let added = handle1
                .add_subscription(url.clone(), Some("Scheduled".to_string()), true)
                .await
                .unwrap();
            assert_eq!(sub_server.hits(), 1);

            let p = handle1
                .set_subscription_interval(&added.profile_id, Some(6))
                .await
                .unwrap();
            assert_eq!(p.interval_hours, Some(6));
            let err = handle1
                .set_subscription_interval(&added.profile_id, Some(0))
                .await
                .unwrap_err();
            assert_eq!(err.kind, AppErrorKind::SettingsInvalid);

            handle1
                .set_subscription_auto_update(&added.profile_id, false)
                .await
                .unwrap();
            assert!(!env.profiles_file().profiles[0].auto_update);
            handle1
                .set_subscription_auto_update(&added.profile_id, true)
                .await
                .unwrap();

            let report = handle1.shutdown().await.unwrap();
            assert!(report.clean_exit);
        }

        let store = subscription::profile::ProfileStore::new(env.paths.root());
        let file = store.load_profiles().unwrap();
        assert_eq!(file.profiles[0].interval_override_hours, Some(6));
        assert_eq!(file.profiles[0].interval_hours, Some(6));
        assert!(file.profiles[0].auto_update);
        let pid = file.profiles[0].id.clone();

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(&env.paths, &pid, now_secs - 7 * 3600);

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(40);
                opts.auto_refresh_tick_interval = Duration::from_millis(60);
            })
            .await;
        assert_eq!(
            handle
                .snapshot()
                .profiles
                .profiles
                .iter()
                .find(|p| p.id == pid)
                .unwrap()
                .interval_hours,
            Some(6)
        );

        wait_for(
            "auto refresh completes once due",
            Duration::from_secs(4),
            || {
                handle.snapshot().auto_update.completed_refreshes >= 1
                    && handle.snapshot().auto_update.running_profile_id.is_none()
            },
        )
        .await;
        let hits_after_first = sub_server.hits();
        assert_eq!(hits_after_first, 2, "initial add + one auto refresh");
        let file = store.load_profiles().unwrap();
        let entry = &file.profiles[0];
        assert!(entry.last_updated_at.unwrap() >= now_secs - 10);
        assert_eq!(
            entry.active_revision.as_deref(),
            handle
                .snapshot()
                .profiles
                .profiles
                .iter()
                .find(|p| p.id == pid)
                .unwrap()
                .active_revision
                .as_deref()
        );
        assert_condition_never(
            "no repeat refresh while interval not elapsed",
            Duration::from_millis(250),
            || sub_server.hits() != hits_after_first,
        )
        .await;
        assert_eq!(
            sub_server.max_in_flight(),
            1,
            "subscription refreshes must never overlap"
        );

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn duplicate_queued_profile_refreshes_coalesce_and_never_run_concurrently() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("local-coalesce-token");
        let env = RealtimeTestEnv::new(true);
        let handle = env.spawn_with(&rt, |_| {}).await;
        let added = handle
            .add_subscription(url, Some("CoalesceSub".to_string()), true)
            .await
            .unwrap();
        let pid = added.profile_id;
        let base_hits = sub_server.hits();

        let close_gate = ConnGate::new();
        env.core.shared.lock().unwrap().close_gate = Some(close_gate.clone());
        let h_slow = handle.clone();
        let slow_cmd = tokio::spawn(async move { h_slow.close_all_connections().await });
        close_gate.wait_started().await;

        let sub_a = handle
            .submit_with(
                AppCommand::RefreshSubscription {
                    profile_id: pid.clone(),
                },
                true,
            )
            .await;
        let sub_b = handle
            .submit_with(
                AppCommand::RefreshSubscription {
                    profile_id: pid.clone(),
                },
                true,
            )
            .await;
        let raw = handle.try_submit(AppCommand::RefreshSubscription {
            profile_id: pid.clone(),
        });
        close_gate.release();

        let raw_completion = tokio::time::timeout(Duration::from_secs(5), raw)
            .await
            .unwrap();
        let refresh_from_outcome = |out: Result<CommandOutcome, AppError>| match out {
            Ok(CommandOutcome::SubscriptionRefreshed(result)) => result,
            other => panic!("expected SubscriptionRefreshed outcome, got {other:?}"),
        };
        let ra = refresh_from_outcome(sub_a.await.result);
        let rb = refresh_from_outcome(sub_b.await.result);
        assert_eq!(ra.source_revision, rb.source_revision);
        assert_eq!(
            sub_server.hits(),
            base_hits + 1,
            "queued refreshes for the same profile must coalesce into one download"
        );
        assert_eq!(sub_server.max_in_flight(), 1);
        assert!(matches!(
            raw_completion.result,
            Ok(CommandOutcome::Coalesced { .. }) | Ok(CommandOutcome::SubscriptionRefreshed(_))
        ));
        slow_cmd.await.unwrap().unwrap();
        handle.shutdown().await.unwrap();
    });
}

#[test]
fn deep_link_import_requires_confirmation_never_auto_downloads_and_redacts() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let token = "superSecretToken999888";
        let raw_url = sub_server.url(token);
        let encoded: String = url::form_urlencoded::byte_serialize(raw_url.as_bytes()).collect();
        let deep_link = format!("clash://install-config?url={encoded}");

        let env = RealtimeTestEnv::new(false);
        let handle = env.spawn_with(&rt, |_| {}).await;

        let prompt = handle.request_deep_link_import(&deep_link).await.unwrap();
        assert_eq!(
            sub_server.hits(),
            0,
            "deep link receipt must never trigger download"
        );
        assert!(!prompt.url_display.contains(token));
        assert!(prompt.url_display.starts_with("http://127.0.0.1"));
        assert_eq!(
            handle.snapshot().deep_link.pending_import.as_ref(),
            Some(&prompt)
        );
        assert!(!format!("{:?}", handle.snapshot()).contains(token));
        assert!(
            !format!(
                "{:?}",
                AppCommand::RequestDeepLinkImport {
                    deep_link: deep_link.clone()
                }
            )
            .contains(token)
        );
        assert!(
            !format!(
                "{:?}",
                AppCommand::RequestImportUrl {
                    url: raw_url.clone()
                }
            )
            .contains(token)
        );

        for bad in [
            "clash://other?url=https%3A%2F%2Fexample.test%2Fsub".to_string(),
            format!("clash://install-config?url={encoded}&url={encoded}"),
            "clash://install-config?url=https%3A%2F%2Fuser%3Apw%40example.test%2Fsub".to_string(),
            "file:///etc/passwd".to_string(),
        ] {
            let err = handle.request_deep_link_import(&bad).await.unwrap_err();
            assert_eq!(err.kind, AppErrorKind::DeepLinkInvalid);
        }
        for bad_url in ["ftp://example.test/sub", "https://u:p@example.test/s"] {
            let err = handle.request_import_url(bad_url).await.unwrap_err();
            assert_eq!(err.kind, AppErrorKind::DeepLinkInvalid);
        }

        let err = handle
            .confirm_deep_link_import("wrong-request-id", None, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::DeepLinkConfirmationMismatch);
        assert_eq!(sub_server.hits(), 0);

        let added = handle
            .confirm_deep_link_import(&prompt.request_id, Some("FromDeepLink".to_string()), false)
            .await
            .unwrap();
        assert_eq!(sub_server.hits(), 1, "confirmation triggers one download");
        assert_eq!(added.name, "FromDeepLink");
        assert!(handle.snapshot().deep_link.pending_import.is_none());
        assert!(
            handle
                .snapshot()
                .profiles
                .profiles
                .iter()
                .any(|p| p.id == added.profile_id)
        );

        let err = handle
            .confirm_deep_link_import(&prompt.request_id, None, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::DeepLinkConfirmationMismatch);
        assert_eq!(
            sub_server.hits(),
            1,
            "replayed confirmation must not download twice"
        );

        let second_prompt = handle.request_import_url(&raw_url).await.unwrap();
        handle
            .dismiss_deep_link_import(&second_prompt.request_id)
            .await
            .unwrap();
        assert!(handle.snapshot().deep_link.pending_import.is_none());
        let err = handle
            .confirm_deep_link_import(&second_prompt.request_id, None, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::DeepLinkConfirmationMismatch);
        assert_eq!(sub_server.hits(), 1);

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn scheduler_rearms_after_retryable_failed_shutdown_for_due_profile() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("local-rearm-token");
        let env = RealtimeTestEnv::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        let added = handle1
            .add_subscription(url, Some("RearmSub".to_string()), false)
            .await
            .unwrap();
        assert_eq!(sub_server.hits(), 1);
        let report1 = handle1.shutdown().await.unwrap();
        assert!(report1.clean_exit);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(&env.paths, &added.profile_id, now_secs - 48 * 3600);
        env.core.set_running(Uuid::new_v4(), false);

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_secs(30);
                opts.auto_refresh_tick_interval = Duration::from_millis(60);
            })
            .await;
        handle.set_system_proxy(true).await.unwrap();
        {
            let mut external = env.sysproxy.current.lock().unwrap().clone();
            external.proxy_server = Some(RegistryValue::RegSz("10.9.8.7:3128".into()));
            *env.sysproxy.current.lock().unwrap() = external;
        }

        let failed_report = handle.shutdown().await.unwrap();
        assert!(!failed_report.clean_exit && !failed_report.sysproxy_restored);
        assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
        assert_eq!(
            sub_server.hits(),
            1,
            "initial delay had not fired before shutdown"
        );

        wait_for(
            "scheduler rearmed after failed shutdown",
            Duration::from_secs(3),
            || sub_server.hits() >= 2 && handle.snapshot().auto_update.completed_refreshes >= 1,
        )
        .await;
        assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
        assert_eq!(sub_server.max_in_flight(), 1);
        assert!(handle.snapshot().auto_update.running_profile_id.is_none());

        let forced = handle.force_shutdown().await.unwrap();
        assert!(forced.clean_exit || handle.snapshot().phase == ActorPhase::Stopped);
    });
}

#[test]
fn auto_refresh_tick_respects_persisted_host_switch_lock() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("locked-auto-token");
        let env = RealtimeTestEnv::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        handle1
            .add_subscription(url, Some("LockedAuto".to_string()), true)
            .await
            .unwrap();
        assert!(handle1.shutdown().await.unwrap().clean_exit);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(
            &env.paths,
            &env.profiles_file().profiles[0].id,
            now_secs - 48 * 3600,
        );
        let base_hits = sub_server.hits();

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(120);
                opts.auto_refresh_tick_interval = Duration::from_millis(40);
            })
            .await;

        let state_path = env.paths.root().join("ui-state.json");
        let mut map: serde_json::Map<String, Value> =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        map.insert(
            "host_switch".to_string(),
            json!({
                "operation_id": Uuid::new_v4().to_string(),
                "from_host": "local",
                "to_host": "service",
                "phase": "Prepared",
                "prev_system_proxy_enabled": false,
            }),
        );
        std::fs::write(
            &state_path,
            serde_json::to_vec_pretty(&Value::Object(map)).unwrap(),
        )
        .unwrap();

        assert_condition_never(
            "auto refresh must not run while persisted host_switch exists",
            Duration::from_millis(400),
            || {
                sub_server.hits() > base_hits
                    || handle.snapshot().auto_update.running_profile_id.is_some()
            },
        )
        .await;

        let mut map2: serde_json::Map<String, Value> =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        map2.insert("host_switch".to_string(), Value::Null);
        std::fs::write(
            &state_path,
            serde_json::to_vec_pretty(&Value::Object(map2)).unwrap(),
        )
        .unwrap();
        assert!(handle.shutdown().await.unwrap().clean_exit);
    });
}

#[test]
fn manual_refresh_deleted_during_download_is_not_resurrected() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let env = RealtimeTestEnv::new(true);
        let handle = env.spawn_with(&rt, |_| {}).await;

        handle
            .add_subscription(
                sub_server.url("refresh-delete"),
                Some("ToBeDeleted".to_string()),
                false,
            )
            .await
            .unwrap();
        let pid = env.profiles_file().profiles[0].id.clone();
        let profile_dir = env.paths.profile_dir(&pid).unwrap();
        assert!(profile_dir.exists());

        sub_server.hold_responses();
        let base_hits = sub_server.hits();
        let h_refresh = handle.clone();
        let pid_r = pid.clone();
        let refresh_task =
            tokio::spawn(async move { h_refresh.refresh_subscription(&pid_r).await });
        wait_for(
            "refresh HTTP request reached server before delete",
            Duration::from_secs(3),
            || sub_server.hits() == base_hits + 1,
        )
        .await;

        tokio::time::timeout(Duration::from_secs(2), handle.delete_subscription(&pid))
            .await
            .expect("delete executes on actor while download in flight")
            .expect("delete succeeds");
        assert!(env.profiles_file().profiles.is_empty());
        assert!(
            !profile_dir.exists(),
            "delete removed profile directory before late download finished"
        );
        sub_server.release_responses();

        let err = tokio::time::timeout(Duration::from_secs(6), refresh_task)
            .await
            .expect("late download completed")
            .unwrap()
            .expect_err("refresh persist must fail when profile deleted mid-download");
        assert_eq!(
            err.kind,
            AppErrorKind::ProfileNotFound,
            "caller receives explicit profile-not-found/deleted error, got {err:?}"
        );
        assert!(!err.message.contains("token="));

        assert!(env.profiles_file().profiles.is_empty());
        assert!(
            !profile_dir.exists(),
            "late refresh must not recreate profile directory or revision files"
        );

        assert!(handle.shutdown().await.unwrap().clean_exit);
    });
}

#[test]
fn auto_refresh_fail_closed_on_corrupt_ui_state_and_recovers_after_restore() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("corrupt-auto-token");
        let env = RealtimeTestEnv::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        handle1
            .add_subscription(url, Some("AutoCorrupt".to_string()), true)
            .await
            .unwrap();
        assert!(handle1.shutdown().await.unwrap().clean_exit);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(
            &env.paths,
            &env.profiles_file().profiles[0].id,
            now_secs - 48 * 3600,
        );
        let base_hits = sub_server.hits();

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(100);
                opts.auto_refresh_tick_interval = Duration::from_millis(40);
            })
            .await;

        let state_path = env.paths.root().join("ui-state.json");
        let bak_path = core_manager::atomic_write::backup_path(&state_path);
        let valid_bytes = std::fs::read(&state_path).unwrap();
        std::fs::write(&state_path, b"{ corrupt main").unwrap();
        std::fs::write(&bak_path, b"{ corrupt backup").unwrap();

        assert_condition_never(
            "auto refresh blocked when ui-state.json unreadable/corrupt",
            Duration::from_millis(500),
            || {
                sub_server.hits() > base_hits
                    || handle.snapshot().auto_update.running_profile_id.is_some()
                    || handle.snapshot().auto_update.completed_refreshes > 0
            },
        )
        .await;

        std::fs::write(&state_path, &valid_bytes).unwrap();
        std::fs::write(&bak_path, &valid_bytes).unwrap();
        wait_for(
            "auto refresh resumes once valid ui-state reload succeeds",
            Duration::from_secs(5),
            || sub_server.hits() > base_hits,
        )
        .await;

        let _ = handle.shutdown().await;
    });
}
