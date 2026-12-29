use super::harness::*;
use crate::AppActor;
use crate::AppErrorKind;
use crate::HostKind;
use crate::HostSwitchPhase;
use crate::HostSwitchRecord;
use crate::SettingsPatch;
use crate::host_switch::tun_enabled_setting;
use crate::*;
use core_manager::settings::SettingsStore;
use core_manager::supervisor::CoreState;
use gpui_proxy_platform::sysproxy::RegistryValue;
use serde_json::Value;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_completes_all_commands_and_restores_owned_sysproxy() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.command_capacity = 16;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    handle.set_system_proxy(true).await.unwrap();

    env.core.shared.lock().unwrap().delay_test_delay_ms = 30;
    let mut submissions = Vec::new();
    for _ in 0..12 {
        submissions.push(
            handle
                .submit(AppCommand::TestNodeDelay {
                    name: "NodeA".into(),
                    test_url: None,
                    timeout_ms: Some(1000),
                })
                .await,
        );
    }

    let h_shutdown = handle.clone();
    let shutdown_task = tokio::spawn(async move { h_shutdown.shutdown().await.unwrap() });
    let report = tokio::time::timeout(Duration::from_secs(10), shutdown_task)
        .await
        .unwrap()
        .unwrap();

    for sub in submissions {
        let completion = tokio::time::timeout(Duration::from_secs(3), sub)
            .await
            .unwrap();
        let valid = match &completion.result {
            Ok(CommandOutcome::NodeDelayTested(_)) => true,
            Err(e) if e.kind == AppErrorKind::ShuttingDown => true,
            _ => false,
        };
        assert!(
            valid,
            "unexpected completion during shutdown: {completion:?}"
        );
    }

    assert!(report.clean_exit, "shutdown must be clean: {report:?}");
    assert!(report.core_stopped && report.sysproxy_restored);
    assert_eq!(env.proxy.snapshot(), original_proxy_snapshot());
    {
        let g = env.core.shared.lock().unwrap();
        assert_eq!(g.shutdown_calls, 1);
        assert_eq!(g.status.state, CoreState::Stopped);
    }
    assert!(
        !SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .system_proxy_enabled
    );
    let ui_state: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_state["last_exit_clean"], Value::Bool(true));
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);

    let after = handle
        .execute(AppCommand::SetMode {
            mode: ProxyMode::Global,
        })
        .await;
    assert_eq!(after.unwrap_err().kind, AppErrorKind::ShuttingDown);
    let report_again = handle.shutdown().await.unwrap();
    assert_eq!(report_again, report);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_preserves_external_proxy_and_reports_unclean() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    handle.set_system_proxy(true).await.unwrap();
    let mut external = env.proxy.snapshot();
    external.proxy_server = Some(RegistryValue::RegSz("10.1.2.3:7891".into()));
    env.proxy.set_snapshot(external.clone());

    let report = handle.shutdown().await.unwrap();
    assert!(!report.clean_exit);
    assert!(report.core_stopped);
    assert!(!report.sysproxy_restored);
    assert!(!report.errors.is_empty());
    assert_eq!(env.proxy.snapshot(), external);
    let ui_state: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_state["last_exit_clean"], Value::Bool(false));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_last_handle_still_stops_core_and_restores_sysproxy() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    handle.set_system_proxy(true).await.unwrap();
    drop(handle);

    let cleaned = wait_until(
        || {
            let shutdowns = env.core.shared.lock().unwrap().shutdown_calls;
            shutdowns >= 1 && env.proxy.snapshot() == original_proxy_snapshot()
        },
        4000,
    )
    .await;
    assert!(
        cleaned,
        "dropping last handle must clean up core and owned system proxy"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_shutdown_is_retryable_and_force_shutdown_is_terminal() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    handle.set_system_proxy(true).await.unwrap();
    let applied = env.proxy.snapshot();

    let mut external = applied.clone();
    external.proxy_server = Some(RegistryValue::RegSz("10.9.8.7:3128".into()));
    env.proxy.set_snapshot(external.clone());

    let r1 = handle.shutdown().await.unwrap();
    assert!(!r1.clean_exit && !r1.sysproxy_restored);
    assert!(!r1.errors.is_empty());
    assert!(r1.core_stopped);
    assert_eq!(
        handle.snapshot().phase,
        ActorPhase::Ready,
        "actor must stay alive after failed shutdown"
    );
    assert_eq!(
        env.core.shared.lock().unwrap().shutdown_calls,
        0,
        "core supervisor must not be prematurely joined on a retryable shutdown"
    );
    assert_eq!(env.proxy.snapshot(), external);
    let ui_after_fail: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after_fail["last_exit_clean"], Value::Bool(false));

    // Actor remains usable and accepts commands after a failed shutdown.
    handle.set_mode(ProxyMode::Global).await.unwrap();
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);

    // External condition resolved (registry restored to app-applied values) -> retry succeeds.
    env.proxy.set_snapshot(applied);
    let r2 = handle.shutdown().await.unwrap();
    assert!(
        r2.clean_exit,
        "retry after fixing cause must succeed: {r2:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 1);
    assert_eq!(env.proxy.snapshot(), original_proxy_snapshot());
    let ui_after_clean: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after_clean["last_exit_clean"], Value::Bool(true));
    assert_eq!(handle.shutdown().await.unwrap(), r2);
    let after = handle.set_mode(ProxyMode::Rule).await.unwrap_err();
    assert_eq!(after.kind, AppErrorKind::ShuttingDown);

    // Scenario B: explicit force quit terminates and caches even when external edit blocks restore.
    let env2 = make_env(original_proxy_snapshot(), true);
    let h2 = AppActor::spawn(&runtime.handle(), actor_options(&env2)).unwrap();
    h2.set_system_proxy(true).await.unwrap();
    let mut ext2 = env2.proxy.snapshot();
    ext2.proxy_server = Some(RegistryValue::RegSz("10.7.7.7:9000".into()));
    env2.proxy.set_snapshot(ext2.clone());
    let fr = h2.force_shutdown().await.unwrap();
    assert!(!fr.clean_exit && !fr.sysproxy_restored);
    assert_eq!(
        env2.proxy.snapshot(),
        ext2,
        "force shutdown must still preserve external proxy values"
    );
    assert_eq!(h2.snapshot().phase, ActorPhase::Stopped);
    assert_eq!(h2.force_shutdown().await.unwrap(), fr);
    assert_eq!(h2.shutdown().await.unwrap(), fr);
    let err_after = h2.start_core().await.unwrap_err();
    assert_eq!(err_after.kind, AppErrorKind::ShuttingDown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_exit_false_when_last_exit_clean_write_fails_and_retry_succeeds() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let fault = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut opts = actor_options(&env);
    opts.fail_last_exit_clean_write = fault.clone();
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    handle.set_system_proxy(true).await.unwrap();

    fault.store(true, std::sync::atomic::Ordering::SeqCst);
    let r1 = handle.shutdown().await.unwrap();
    assert!(
        !r1.clean_exit,
        "clean_exit must be recomputed after last_exit_clean write failure"
    );
    assert!(
        r1.errors
            .iter()
            .any(|e| e.kind == AppErrorKind::StorageFailed)
    );
    assert!(r1.core_stopped && r1.sysproxy_restored);
    assert_eq!(
        handle.snapshot().phase,
        ActorPhase::Ready,
        "failed persistence leaves actor retryable"
    );
    let main_json: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(main_json["last_exit_clean"], Value::Bool(false));

    let r2 = handle.shutdown().await.unwrap();
    assert!(
        r2.clean_exit,
        "retry after removing persistence fault must be clean: {r2:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);
    let main_after: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(main_after["last_exit_clean"], Value::Bool(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_rejected_unsequenced_commands_return_op_seq_zero_without_bumping_watermark() {
    let env = make_env(original_proxy_snapshot(), true);
    let stop_gate = MockOpGate::new();
    env.core.shared.lock().unwrap().stop_gate = Some(stop_gate.clone());
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let sh_sub = handle.try_submit(AppCommand::Shutdown);
    stop_gate.wait_started().await;

    let mut rejected_subs = Vec::new();
    for i in 0..8u32 {
        rejected_subs.push(handle.try_submit(AppCommand::SelectNode {
            group: format!("RejectGroup{i}"),
            node: "NodeA".to_string(),
        }));
    }
    stop_gate.release();

    let sh_comp = tokio::time::timeout(Duration::from_secs(5), sh_sub)
        .await
        .expect("shutdown completion");
    let sh_seq = sh_comp.op_seq;
    assert!(sh_seq >= 1, "shutdown itself is sequenced: {sh_comp:?}");
    assert!(
        matches!(&sh_comp.result, Ok(CommandOutcome::Shutdown(r)) if r.clean_exit),
        "shutdown must be clean: {:?}",
        sh_comp.result
    );

    for sub in rejected_subs {
        let comp = tokio::time::timeout(Duration::from_secs(5), sub)
            .await
            .expect("rejected completion");
        assert_eq!(comp.op_seq, 0, "unsequenced rejection must carry op_seq=0");
        assert!(
            matches!(&comp.result, Err(e) if e.kind == AppErrorKind::ShuttingDown),
            "rejected command must fail ShuttingDown: {comp:?}"
        );
    }

    let ui_state: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_state["last_exit_clean"], Value::Bool(true));
    assert_eq!(
        ui_state["next_op_seq"],
        serde_json::json!(sh_seq + 1),
        "shutdown rejection must not overwrite or increment allocated next_op_seq"
    );

    let post = handle
        .submit(AppCommand::SetMode {
            mode: ProxyMode::Rule,
        })
        .await
        .await;
    assert_eq!(post.op_seq, 0);
    assert!(matches!(post.result, Err(e) if e.kind == AppErrorKind::ShuttingDown));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn last_exit_clean_true_not_persisted_before_supervisor_join_succeeds() {
    let env = make_env(original_proxy_snapshot(), true);
    env.core.shared.lock().unwrap().fail_shutdowns = true;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let r1 = handle.shutdown().await.unwrap();
    assert!(
        !r1.clean_exit,
        "supervisor join failure must make shutdown unclean: {r1:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
    let ui_after_fail: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after_fail["last_exit_clean"], Value::Bool(false));
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 1);

    env.core.shared.lock().unwrap().fail_shutdowns = false;
    let r2 = handle.shutdown().await.unwrap();
    assert!(
        r2.clean_exit,
        "retry after fixing supervisor must be clean: {r2:?}"
    );
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 2);
    let ui_after_clean: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after_clean["last_exit_clean"], Value::Bool(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_closed_backend_cleared_before_shutdown_retry() {
    let env = make_env(original_proxy_snapshot(), true);
    env.core.shared.lock().unwrap().close_on_shutdown = true;
    let runtime = rt();
    let opts = actor_options(&env);
    opts.fail_last_exit_clean_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    let r1 = handle.shutdown().await.unwrap();
    assert!(
        !r1.clean_exit && r1.core_stopped && r1.sysproxy_restored,
        "only last_exit_clean persistence should fail: {r1:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
    assert!(env.core.is_closed());
    assert_eq!(env.core.shared.lock().unwrap().stop_calls, 1);
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 1);

    let r2 = handle.shutdown().await.unwrap();
    assert!(
        r2.clean_exit,
        "retry must persist last_exit_clean without touching closed backend: {r2:?}"
    );
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);
    assert_eq!(
        env.core.shared.lock().unwrap().stop_calls,
        1,
        "retry Shutdown must not stop a closed SupervisorCoreBackend"
    );
    assert_eq!(env.core.shared.lock().unwrap().shutdown_calls, 1);
    let ui_after: Value =
        serde_json::from_slice(&std::fs::read(env.paths.root().join("ui-state.json")).unwrap())
            .unwrap();
    assert_eq!(ui_after["last_exit_clean"], Value::Bool(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_closed_backend_lazy_rebuilt_on_start_core_after_failed_shutdown() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let env = make_env(original_proxy_snapshot(), true);
    let first = env.core.clone();
    first.shared.lock().unwrap().close_on_shutdown = true;
    let second = MockCore::new(Uuid::new_v4());
    second.force_stopped();
    let built = Arc::new(AtomicUsize::new(0));

    let mut opts = actor_options(&env);
    opts.fail_last_exit_clean_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let first_factory = first.clone();
    let second_factory = second.clone();
    let built_factory = built.clone();
    opts = opts.with_core_factory_for_test(move |_paths, _settings, _opts| {
        let call = built_factory.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(if call == 0 {
            first_factory.clone()
        } else {
            second_factory.clone()
        }))
    });

    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();
    assert_eq!(built.load(Ordering::SeqCst), 1);

    let r1 = handle.shutdown().await.unwrap();
    assert!(!r1.clean_exit);
    assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
    assert!(first.is_closed());

    let started = handle.start_core().await.unwrap();
    assert!(
        matches!(started.state, CoreLifecycleState::Running),
        "StartCore after supervisor shutdown must run a fresh backend: {started:?}"
    );
    assert_eq!(
        built.load(Ordering::SeqCst),
        2,
        "closed local backend references must not be reused"
    );
    assert!(
        first.shared.lock().unwrap().candidate_modes.is_empty(),
        "closed backend must never receive candidate apply/start"
    );
    assert_eq!(second.shared.lock().unwrap().candidate_modes.len(), 1);

    let r2 = handle.shutdown().await.unwrap();
    assert!(r2.clean_exit, "clean shutdown of rebuilt backend: {r2:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn background_delay_keeps_actor_responsive_and_force_shutdown_preempts() {
    let env = make_env(original_proxy_snapshot(), true);
    let gen1 = Uuid::new_v4();
    env.core.set_running_gen(gen1);
    let gate = MockOpGate::new();
    env.core.shared.lock().unwrap().op_gate = Some(gate.clone());
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let h_delay = handle.clone();
    let delay_task =
        tokio::spawn(async move { h_delay.test_group_delay("Proxy", None, Some(3000)).await });
    gate.wait_started().await;

    let h_node = handle.clone();
    let queued_probe =
        tokio::spawn(async move { h_node.test_node_delay("NodeB", None, Some(3000)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let settings = tokio::time::timeout(
        Duration::from_secs(2),
        handle.update_settings(SettingsPatch {
            close_to_tray: Some(false),
            test_timeout_ms: Some(2345),
            ..SettingsPatch::default()
        }),
    )
    .await
    .expect("update_settings must not block behind an in-flight delay probe")
    .expect("update_settings succeeds while delay probe is in flight");
    assert!(!settings.close_to_tray);
    assert_eq!(settings.test_timeout_ms, 2345);

    let report = tokio::time::timeout(Duration::from_secs(3), handle.force_shutdown())
        .await
        .expect("ForceShutdown preempts background delay probes immediately")
        .expect("force shutdown report");
    assert_eq!(handle.snapshot().phase, ActorPhase::Stopped);
    assert!(report.clean_exit || !report.errors.is_empty());

    let delay_err = tokio::time::timeout(Duration::from_secs(2), delay_task)
        .await
        .expect("in-flight delay task resolved")
        .unwrap()
        .expect_err("cancelled in-flight delay returns error");
    assert_eq!(delay_err.kind, AppErrorKind::ShuttingDown);
    let queued_err = tokio::time::timeout(Duration::from_secs(2), queued_probe)
        .await
        .expect("queued delay task resolved")
        .unwrap()
        .expect_err("queued delay returns error on force shutdown");
    assert_eq!(queued_err.kind, AppErrorKind::ShuttingDown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_subscription_download_cancels_promptly_on_force_shutdown_and_redacts_url() {
    let env = make_env(original_proxy_snapshot(), true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (req_tx, req_rx) = tokio::sync::oneshot::channel::<()>();
    let accept_task = tokio::spawn(async move {
        let mut req_tx = Some(req_tx);
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let tx_once = req_tx.take();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                    .await
                    .unwrap_or(0);
                if n > 0
                    && let Some(tx) = tx_once
                {
                    let _ = tx.send(());
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let secret_query = "token=superSecretQueryValue";
    let url = format!("http://{addr}/subscribe?{secret_query}");
    let h_sub = handle.clone();
    let sub_task = tokio::spawn(async move { h_sub.add_subscription(&url, None, false).await });
    tokio::time::timeout(Duration::from_secs(3), req_rx)
        .await
        .expect("server received HTTP request before shutdown")
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), handle.force_shutdown())
        .await
        .expect("ForceShutdown preempts manual subscription download")
        .unwrap();

    let sub_err = tokio::time::timeout(Duration::from_secs(2), sub_task)
        .await
        .expect("download completion delivered")
        .unwrap()
        .expect_err("stalled download must not succeed after force shutdown");
    assert_eq!(sub_err.kind, AppErrorKind::ShuttingDown);
    assert!(!sub_err.message.contains("superSecretQueryValue"));
    assert!(!sub_err.message.contains("token="));
    accept_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_shutdown_and_mutations_blocked_when_ui_state_unreadable_or_corrupt() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let state_path = env.paths.root().join("ui-state.json");
    let bak_path = core_manager::atomic_write::backup_path(&state_path);
    std::fs::write(&state_path, b"{ corrupt ui state without closing brace").unwrap();
    std::fs::write(&bak_path, b"also corrupt backup bytes").unwrap();

    let shutdown_res = tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("shutdown attempt finishes promptly without clean exit");
    match shutdown_res {
        Err(err) => assert_eq!(
            err.kind,
            AppErrorKind::StorageFailed,
            "propagated storage error"
        ),
        Ok(report) => {
            assert!(
                !report.clean_exit,
                "ordinary shutdown must fail closed when ui-state cannot be read: {report:?}"
            );
            assert!(
                !report.errors.is_empty(),
                "reload/write errors reported: {report:?}"
            );
        }
    }
    assert_eq!(
        handle.snapshot().phase,
        ActorPhase::Ready,
        "actor must remain alive in Ready after blocked ordinary shutdown"
    );
    assert_eq!(
        std::fs::read(&state_path).unwrap(),
        b"{ corrupt ui state without closing brace",
        "corrupt ui-state file must be preserved, not overwritten with stale cache"
    );

    let add_err = handle
        .add_subscription("http://127.0.0.1:9/should-not-download", None, false)
        .await
        .expect_err("mutations blocked under fail-closed corrupt ui-state");
    assert!(
        matches!(
            add_err.kind,
            AppErrorKind::StorageFailed | AppErrorKind::HostSwitchInProgress
        ),
        "unexpected error kind for blocked mutation: {add_err:?}"
    );

    std::fs::write(
        &state_path,
        serde_json::json!({"version": 1, "last_exit_clean": false})
            .to_string()
            .into_bytes(),
    )
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), handle.force_shutdown()).await;
}

#[test]
fn shutdown_stops_active_streams_and_polling_and_cancels_connections() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        let ws = WsTestServer::spawn(REALTIME_TEST_SECRET, false).await;
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.connection_poll_interval = Duration::from_millis(30);
            })
            .await;

        handle.set_connections_visibility(true, true).await.unwrap();
        handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        handle
            .start_stream(StreamKind::Logs, Some(LogLevel::Info))
            .await
            .unwrap();
        wait_for("logs connection registered", Duration::from_secs(3), || {
            !ws.conns_for("/logs").is_empty()
        })
        .await;
        let l_tx = ws.conns_for("/logs").pop().unwrap();
        ws_send(
            &l_tx,
            "{\"type\":\"info\",\"payload\":\"before-shutdown\"}".to_string(),
        )
        .await;
        wait_for("log before shutdown", Duration::from_secs(2), || {
            !handle.logs_snapshot().entries.is_empty()
                && handle.snapshot().visibility.polls_completed > 0
        })
        .await;

        let report = handle.shutdown().await.unwrap();
        assert!(report.clean_exit, "shutdown must be clean: {report:?}");
        let snap = handle.snapshot();
        assert!(!snap.visibility.connection_polling);
        assert!(!snap.streams.traffic.enabled);
        assert!(!snap.streams.logs.enabled);
        assert_eq!(
            snap.streams.traffic.status,
            StreamConnectionStatus::Cancelled
        );
        assert_eq!(snap.streams.logs.status, StreamConnectionStatus::Cancelled);
        let active_ws = ws.accepted_count();
        wait_for(
            "all ws sockets closed on shutdown",
            Duration::from_secs(3),
            || ws.closed_count() >= active_ws,
        )
        .await;

        let sub = handle.try_submit(AppCommand::FetchRules);
        assert_eq!(
            sub.await.result.unwrap_err().kind,
            AppErrorKind::ShuttingDown
        );
    });
}

#[test]
fn background_auto_refresh_download_runs_off_actor_loop_and_cancels_on_shutdown() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("slow-auto-token");
        let env = RealtimeTestEnv::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        handle1
            .add_subscription(url, Some("SlowAuto".to_string()), true)
            .await
            .unwrap();
        assert_eq!(sub_server.hits(), 1);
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
        env.core.set_running(Uuid::new_v4(), false);
        sub_server.set_delay(30_000);

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(40);
                opts.auto_refresh_tick_interval = Duration::from_millis(60);
            })
            .await;

        wait_for(
            "background auto refresh download started",
            Duration::from_secs(3),
            || sub_server.hits() >= 2 && handle.snapshot().auto_update.running_profile_id.is_some(),
        )
        .await;
        assert_eq!(
            handle.snapshot().busy.refreshing_profiles.len(),
            1,
            "background download is tracked as refreshing"
        );

        let ui_cmd = tokio::time::timeout(
            Duration::from_secs(3),
            handle.set_connections_visibility(true, true),
        )
        .await;
        assert!(
            ui_cmd.is_ok() && ui_cmd.unwrap().is_ok(),
            "UI command must not block behind 30s auto refresh download"
        );

        let report = tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
            .await
            .expect("shutdown must not block behind 30s download timeout")
            .unwrap();
        assert!(report.clean_exit, "shutdown should be clean: {report:?}");
        assert_eq!(
            handle.snapshot().auto_update.running_profile_id,
            None,
            "cancelled auto refresh must clear running_profile_id"
        );
        assert!(handle.snapshot().busy.refreshing_profiles.is_empty());
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unresolved_switch_shutdown_live_pid_and_notrunning_stale_pid_retain_flags_and_switch_until_retry()
 {
    for kind in [
        StopFailureKind::Crashed,
        StopFailureKind::StalePidNotRunning,
    ] {
        let (_tmp, paths, world, local, service, _sim) = fixture_env();
        let mut opts = base_options(&paths, &local, &service, &world);
        opts.host_switch_timeout = Duration::from_millis(150);
        opts.service_poll_interval = Duration::from_secs(30);
        let handle = spawn_opts(opts).await;

        let local_initial = handle.start_core().await.unwrap();
        let local_pid = local_initial.pid.unwrap();
        handle.set_system_proxy(true).await.unwrap();
        set_tun_setting_file(&paths, "tun_enabled", json!(true));

        {
            let mut l = local.local.lock().unwrap();
            l.fail_stops = u64::MAX;
            l.stop_failure_state = kind;
        }
        let record = HostSwitchRecord {
            operation_id: Uuid::new_v4().to_string(),
            from_host: HostKind::Local,
            to_host: HostKind::Service,
            phase: HostSwitchPhase::Prepared,
            prev_system_proxy_enabled: true,
        };
        attach_host_switch_preserving_ui_state(&paths, &record);

        let report1 = handle.shutdown().await.unwrap();
        assert!(!report1.clean_exit, "{kind:?}: {report1:?}");
        assert!(!report1.core_stopped, "{kind:?}: {report1:?}");
        assert!(!report1.sysproxy_restored, "{kind:?}: {report1:?}");
        assert!(!report1.errors.is_empty());

        let disk = SettingsStore::from_paths(paths.clone()).load().unwrap();
        assert!(
            disk.system_proxy_enabled,
            "{kind:?}: must not persist system_proxy_enabled=false before confirmed local exit"
        );
        assert!(
            tun_enabled_setting(&disk),
            "{kind:?}: must not persist tun_enabled=false"
        );
        let ui1 = ui_state_json(&paths);
        assert!(
            ui1["host_switch"].is_object(),
            "{kind:?}: host_switch retained"
        );
        assert_eq!(ui1["last_exit_clean"], json!(false));

        let snap1 = handle.snapshot();
        assert!(snap1.host_switch.is_some());
        assert!(snap1.tun.enabled);
        assert!(snap1.settings.system_proxy_enabled);
        assert_eq!(snap1.core.pid, Some(local_pid));
        assert!(snap1.recoverable_error.is_some());
        assert!(local.local.lock().unwrap().status.pid.is_some());
        assert_eq!(
            world.lock().unwrap().proxy.proxy_enable,
            Some(RegistryValue::Dword(1))
        );

        // A second shutdown attempt while the fault persists remains non-clean and idempotent.
        let report_again = handle.shutdown().await.unwrap();
        assert!(!report_again.clean_exit && !report_again.core_stopped);
        assert!(tun_enabled_setting(
            &SettingsStore::from_paths(paths.clone()).load().unwrap()
        ));
        assert!(ui_state_json(&paths)["host_switch"].is_object());

        // Fault clears -> retry confirms exit, coordinates service/proxy, writes false flags and clears.
        local.local.lock().unwrap().fail_stops = 0;
        let report2 = handle.shutdown().await.unwrap();
        assert!(report2.clean_exit, "{kind:?}: {report2:?}");
        assert!(report2.core_stopped && report2.sysproxy_restored && report2.errors.is_empty());
        assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
        assert_eq!(ui_state_json(&paths)["last_exit_clean"], json!(true));
        let disk2 = SettingsStore::from_paths(paths.clone()).load().unwrap();
        assert!(!disk2.system_proxy_enabled && !tun_enabled_setting(&disk2));
        assert_eq!(world.lock().unwrap().proxy.proxy_enable, None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_status_file_tracks_runtime_state_and_flushes_on_shutdown() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let status_path = env.paths.agent_status_json();

    handle.set_system_proxy(true).await.unwrap();
    handle.set_mode(ProxyMode::Global).await.unwrap();

    let mut observed: Option<AgentStatusSnapshot> = None;
    for _ in 0..40 {
        if let Ok(bytes) = std::fs::read(&status_path)
            && let Ok(parsed) = serde_json::from_slice::<AgentStatusSnapshot>(&bytes)
            && parsed.running
            && parsed.mode == "global"
            && parsed.system_proxy
        {
            observed = Some(parsed);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let live = observed.expect("runtime/agent-status.json must reflect live running state");
    assert_eq!(live.schema_version, AGENT_STATUS_SCHEMA_VERSION);
    assert_eq!(live.host, "local");
    assert!(!live.tun);
    assert_eq!(live.no_proxy, DEFAULT_AGENT_NO_PROXY);
    assert!(live.mixed_port > 0);
    assert_eq!(
        live.proxy_url.as_deref(),
        Some(format!("http://127.0.0.1:{}", live.mixed_port).as_str())
    );

    let raw_live = std::fs::read_to_string(&status_path).unwrap();
    let secret = SettingsStore::from_paths(env.paths.clone())
        .load()
        .unwrap()
        .controller_secret;
    assert!(!raw_live.contains(&secret));

    let report = handle.shutdown().await.unwrap();
    assert!(report.clean_exit, "shutdown must be clean: {report:?}");

    let after: AgentStatusSnapshot =
        serde_json::from_slice(&std::fs::read(&status_path).unwrap()).unwrap();
    assert!(!after.running);
    assert_eq!(after.core_state, "stopped");
    assert!(!after.system_proxy);
    assert!(!after.tun);
}
