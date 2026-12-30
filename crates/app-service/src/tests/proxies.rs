use super::harness::*;
use crate::AppActor;
use crate::AppErrorKind;
use crate::*;
use core_api::ApiError;
use core_api::ApiErrorKind;
use core_api::ProxiesResponse;
use core_api::ProxyHistory;
use core_manager::SupervisorError;
use core_manager::settings::SettingsStore;
use core_manager::supervisor::CoreRuntimeEvent;
use core_manager::supervisor::CoreRuntimeEventKind;
use core_manager::supervisor::CoreState;
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_selection_coalesces_and_superseded_completions_are_explicit() {
    let env = make_env(original_proxy_snapshot(), true);
    env.core.shared.lock().unwrap().switch_delay_ms = 200;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let first = handle.try_submit(AppCommand::SelectNode {
        group: "Proxy".into(),
        node: "NodeA".into(),
    });
    let first_op = first.operation_id.clone();
    let first_seq = first.selection_seq.unwrap();
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight == 1, 2000).await);

    let s2 = handle.try_submit(AppCommand::SelectNode {
        group: "Proxy".into(),
        node: "DIRECT".into(),
    });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let s3 = handle.try_submit(AppCommand::SelectNode {
        group: "Proxy".into(),
        node: "NodeB".into(),
    });
    let s_other = handle.try_submit(AppCommand::SelectNode {
        group: "Other".into(),
        node: "NodeB".into(),
    });

    let s2_op = s2.operation_id.clone();
    let s3_op = s3.operation_id.clone();
    let s2_seq = s2.selection_seq.unwrap();
    let s3_seq = s3.selection_seq.unwrap();
    assert!(first_seq < s2_seq && s2_seq < s3_seq);

    let c1 = first.await;
    let c2 = s2.await;
    let c3 = s3.await;
    let co = s_other.await;

    assert_eq!(c1.operation_id, first_op);
    assert!(
        matches!(
            c2.result,
            Ok(CommandOutcome::Coalesced { ref superseded_by_operation_id })
                if superseded_by_operation_id == &s3_op
        ),
        "unexpected s2 outcome: {:?}",
        c2.result
    );
    assert!(matches!(
        c3.result,
        Ok(CommandOutcome::NodeSelected(SelectionResult { ref node, .. })) if node == "NodeB"
    ));
    assert!(matches!(
        co.result,
        Ok(CommandOutcome::NodeSelected(SelectionResult { ref node, .. })) if node == "NodeB"
    ));
    assert!(!s2_op.is_empty());

    let switches = env.core.shared.lock().unwrap().switch_calls.clone();
    assert_eq!(
        switches,
        vec![
            ("Proxy".to_string(), "NodeA".to_string()),
            ("Proxy".to_string(), "NodeB".to_string()),
            ("Other".to_string(), "NodeB".to_string()),
        ]
    );
    let snapshot = handle.snapshot();
    let group = snapshot.proxies.find_group("Proxy").unwrap();
    assert_eq!(group.selection_seq, s3_seq);
    assert!(!snapshot.busy.selecting_groups.contains("Proxy"));
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_selection_and_old_generation_events_ignored() {
    let env = make_env(original_proxy_snapshot(), true);
    let gen1 = Uuid::new_v4();
    let gen2 = Uuid::new_v4();
    env.core.set_running_gen(gen1);
    let gate = MockOpGate::new();
    env.core.shared.lock().unwrap().op_gate = Some(gate.clone());

    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let initial = handle.snapshot();
    assert_eq!(
        initial.proxies.core_generation.as_deref(),
        Some(gen1.to_string().as_str())
    );

    let handle_for_selection = handle.clone();
    let selection_task =
        tokio::spawn(async move { handle_for_selection.select_node("Proxy", "NodeB").await });
    gate.wait_started().await;
    env.core.set_running_gen(gen2);
    gate.release();
    let selection = tokio::time::timeout(Duration::from_secs(5), selection_task)
        .await
        .expect("selection completed")
        .unwrap();
    let selection = selection.unwrap();
    assert_eq!(selection.core_generation, gen1.to_string());

    env.core.shared.lock().unwrap().proxies = sample_proxies("NodeA");
    let snap_after = handle.snapshot();
    assert_eq!(
        snap_after
            .proxies
            .find_group("Proxy")
            .and_then(|g| g.selected.as_deref()),
        Some("NodeA")
    );

    let sentinel = || CoreRuntimeEvent {
        core_generation: gen2,
        kind: CoreRuntimeEventKind::StateChanged(CoreState::Running {
            core_generation: gen2.to_string(),
        }),
    };
    let rev_before = handle.snapshot().revision;
    let stale_crashed = CoreRuntimeEvent {
        core_generation: gen1,
        kind: CoreRuntimeEventKind::Crashed {
            error: "stale crash https://example.invalid/sub?token=StaleToken999".to_string(),
        },
    };
    env.core
        .shared
        .lock()
        .unwrap()
        .event_tx
        .try_send(stale_crashed)
        .unwrap();
    env.core
        .shared
        .lock()
        .unwrap()
        .event_tx
        .try_send(sentinel())
        .unwrap();
    assert!(wait_until(|| handle.snapshot().revision >= rev_before + 2, 2000).await);

    let snap = handle.snapshot();
    assert_eq!(snap.core.state, CoreLifecycleState::Running);
    assert_eq!(
        snap.core.core_generation.as_deref(),
        Some(gen2.to_string().as_str())
    );
    assert!(
        snap.last_notification
            .as_ref()
            .is_none_or(|n| !n.message.contains("stale crash"))
    );

    let rev_before_exit = handle.snapshot().revision;
    env.core
        .shared
        .lock()
        .unwrap()
        .event_tx
        .try_send(CoreRuntimeEvent {
            core_generation: gen1,
            kind: CoreRuntimeEventKind::Exited { code: Some(1) },
        })
        .unwrap();
    env.core
        .shared
        .lock()
        .unwrap()
        .event_tx
        .try_send(sentinel())
        .unwrap();
    assert!(wait_until(|| handle.snapshot().revision >= rev_before_exit + 2, 2000).await);
    assert_eq!(handle.snapshot().core.state, CoreLifecycleState::Running);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selection_failure_redacts_urls_tokens_and_secrets() {
    let env = make_env(original_proxy_snapshot(), true);
    let secret = SettingsStore::from_paths(env.paths.clone())
        .load()
        .unwrap()
        .controller_secret;
    let api_msg = format!(
        "select failed for https://airport.example.com/private/sub?token=SuperSecretToken777 Authorization: Bearer BearerToken999 password=hunter2 pwd=mypass99 secret={secret}"
    );
    env.core
        .shared
        .lock()
        .unwrap()
        .switch_queue
        .push_back(SupervisorError::Api(ApiError::new(
            ApiErrorKind::HttpStatus {
                status: 400,
                message: Some(api_msg),
            },
        )));
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let err = handle.select_node("Proxy", "NodeB").await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SelectionFailed);
    for leaked in [
        "SuperSecretToken777",
        "BearerToken999",
        "hunter2",
        "mypass99",
        &secret,
        "/private/sub",
        "token=",
    ] {
        assert!(
            !err.to_string().contains(leaked),
            "Display leaked {leaked}: {}",
            err
        );
        assert!(
            !format!("{err:?}").contains(leaked),
            "Debug leaked {leaked}"
        );
        let snap_dbg = format!("{:?}", handle.snapshot());
        assert!(!snap_dbg.contains(leaked), "snapshot Debug leaked {leaked}");
    }
    handle.shutdown().await.unwrap();
}

#[test]
fn merged_proxy_group_order_is_stable_with_extras_sorted() {
    let mut response = ProxiesResponse::default();
    response.proxies.insert(
        "Zebra".into(),
        make_proxy_info("Zebra", "Selector", Some("B"), vec!["B"]),
    );
    response.proxies.insert(
        "Auto".into(),
        make_proxy_info("Auto", "URLTest", Some("A"), vec!["A"]),
    );
    response.proxies.insert(
        "Proxy".into(),
        make_proxy_info("Proxy", "Selector", Some("A"), vec!["B", "A"]),
    );
    response
        .proxies
        .insert("A".into(), make_proxy_info("A", "Direct", None, vec![]));
    response
        .proxies
        .insert("B".into(), make_proxy_info("B", "Direct", None, vec![]));
    response
        .proxies
        .get_mut("A")
        .unwrap()
        .history
        .push(ProxyHistory {
            time: "t".into(),
            delay: 0,
        });
    response
        .proxies
        .get_mut("B")
        .unwrap()
        .history
        .push(ProxyHistory {
            time: "t".into(),
            delay: 6500,
        });

    let snap = crate::actor::build_proxies_snapshot(
        response,
        "gen-1".to_string(),
        &["Proxy".to_string(), "Auto".to_string()],
        &HashMap::from([("Proxy".to_string(), 7)]),
        &Default::default(),
        5000,
    );
    let names: Vec<&str> = snap.groups.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, vec!["Proxy", "Auto", "Zebra"]);
    assert_eq!(snap.groups[0].selection_seq, 7);
    assert_eq!(snap.groups[0].nodes[0].name, "B");
    assert_eq!(
        snap.groups[0].nodes[0].delay_ms, None,
        "delay >= timeout displays as timeout per §7"
    );
    assert!(snap.groups[0].nodes[0].tested);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typed_set_mode_and_select_node_follow_winner_outcome_without_fake_success() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    // 1. Typed set_mode with failing winner: both calls must return Err, never fake Ok or ActorClosed.
    env.core.shared.lock().unwrap().restart_delay_ms = 600;
    let blocker = handle.submit(AppCommand::RestartCore).await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight == 1, 2000).await);
    env.core
        .shared
        .lock()
        .unwrap()
        .apply_queue
        .push_back(Err(SupervisorError::Config(
            core_manager::ConfigError::InvalidSettings("winner mode rejected"),
        )));
    let h1 = handle.clone();
    let t1 = tokio::spawn(async move { h1.set_mode(ProxyMode::Global).await });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let h2 = handle.clone();
    let t2 = tokio::spawn(async move { h2.set_mode(ProxyMode::Direct).await });
    let r1 = t1.await.unwrap();
    let r2 = t2.await.unwrap();
    let e1 = r1.unwrap_err();
    let e2 = r2.unwrap_err();
    assert_ne!(e1.kind, AppErrorKind::ActorClosed);
    assert_ne!(e2.kind, AppErrorKind::ActorClosed);
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Rule);
    assert_eq!(
        SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .mode,
        "rule"
    );
    assert!(blocker.await.result.is_ok());
    env.core.shared.lock().unwrap().restart_delay_ms = 600;

    // 2. Typed set_mode with succeeding winner: both resolve Ok once winner commits Direct.
    let blocker2 = handle.submit(AppCommand::RestartCore).await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight >= 1, 2000).await);
    let h3 = handle.clone();
    let t3 = tokio::spawn(async move { h3.set_mode(ProxyMode::Global).await });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let h4 = handle.clone();
    let t4 = tokio::spawn(async move { h4.set_mode(ProxyMode::Direct).await });
    assert!(t3.await.unwrap().is_ok());
    assert!(t4.await.unwrap().is_ok());
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Direct);
    assert!(blocker2.await.result.is_ok());

    // 3. Typed select_node with failing winner: both return Err, never ActorClosed or fake success.
    let blocker3 = handle.submit(AppCommand::RestartCore).await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight >= 1, 2000).await);
    env.core
        .shared
        .lock()
        .unwrap()
        .switch_queue
        .push_back(SupervisorError::Api(ApiError::new(
            ApiErrorKind::HttpStatus {
                status: 400,
                message: Some("winner node rejected".into()),
            },
        )));
    let hn1 = handle.clone();
    let tn1 = tokio::spawn(async move { hn1.select_node("Proxy", "DIRECT").await });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let hn2 = handle.clone();
    let tn2 = tokio::spawn(async move { hn2.select_node("Proxy", "NodeB").await });
    let sr1 = tn1.await.unwrap().unwrap_err();
    let sr2 = tn2.await.unwrap().unwrap_err();
    assert_eq!(sr1.kind, AppErrorKind::SelectionFailed);
    assert_eq!(sr2.kind, AppErrorKind::SelectionFailed);
    assert!(blocker3.await.result.is_ok());

    // 4. Typed select_node with succeeding winner: superseded call gets winner's SelectionResult.
    let blocker4 = handle.submit(AppCommand::RestartCore).await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight >= 1, 2000).await);
    let hn3 = handle.clone();
    let tn3 = tokio::spawn(async move { hn3.select_node("Proxy", "DIRECT").await });
    assert!(wait_until(|| handle.queued_command_count() >= 1, 2000).await);
    let hn4 = handle.clone();
    let tn4 = tokio::spawn(async move { hn4.select_node("Proxy", "NodeB").await });
    let sel1 = tn3.await.unwrap().unwrap();
    let sel2 = tn4.await.unwrap().unwrap();
    assert_eq!(
        sel1.node, "NodeB",
        "superseded call follows winner's applied target"
    );
    assert_eq!(sel2.node, "NodeB");
    assert_eq!(sel1.selection_seq, sel2.selection_seq);
    assert!(blocker4.await.result.is_ok());
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_delay_distinguishes_probe_timeouts_from_system_api_errors() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let initial_delay = handle
        .snapshot()
        .proxies
        .find_node("NodeA")
        .and_then(|n| n.delay_ms);
    assert_eq!(initial_delay, Some(80));

    let system_errors = [
        ApiErrorKind::Transport {
            detail: "connection reset by peer".into(),
        },
        ApiErrorKind::HttpStatus {
            status: 401,
            message: Some("unauthorized".into()),
        },
        ApiErrorKind::InvalidResponse {
            detail: "unexpected html body".into(),
        },
        ApiErrorKind::HttpStatus {
            status: 500,
            message: Some("internal server error".into()),
        },
    ];
    for kind in system_errors {
        env.core.shared.lock().unwrap().delay_test_error =
            Some(SupervisorError::Api(ApiError::new(kind)));
        let err = handle
            .test_node_delay("NodeA", None, Some(5000))
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            AppErrorKind::DelayTestFailed,
            "system error must propagate: {err:?}"
        );
        assert!(!handle.snapshot().busy.testing_nodes.contains("NodeA"));
        assert_eq!(
            handle
                .snapshot()
                .proxies
                .find_node("NodeA")
                .and_then(|n| n.delay_ms),
            initial_delay,
            "system error must not overwrite node delay with fake timeout"
        );
        let notif = handle.snapshot().last_notification.unwrap();
        assert_eq!(notif.level, NotificationLevel::Error);
        assert_eq!(notif.error_kind, Some(AppErrorKind::DelayTestFailed));
    }

    for kind in [
        ApiErrorKind::HttpStatus {
            status: 504,
            message: Some("timeout".into()),
        },
        ApiErrorKind::HttpStatus {
            status: 408,
            message: Some("timeout".into()),
        },
        ApiErrorKind::Timeout,
    ] {
        env.core.shared.lock().unwrap().delay_test_error =
            Some(SupervisorError::Api(ApiError::new(kind)));
        let res = handle
            .test_node_delay("NodeA", None, Some(5000))
            .await
            .unwrap();
        assert!(!res.usable && res.delay_ms.is_none());
        assert_eq!(
            res.core_generation,
            handle.snapshot().core.core_generation.unwrap()
        );
        assert_eq!(
            handle
                .snapshot()
                .proxies
                .find_node("NodeA")
                .unwrap()
                .delay_ms,
            None
        );
        assert!(handle.snapshot().proxies.find_node("NodeA").unwrap().tested);
    }
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_group_delay_never_relabels_delays_with_new_generation() {
    let env = make_env(original_proxy_snapshot(), true);
    let gen1 = Uuid::new_v4();
    let gen2 = Uuid::new_v4();
    env.core.set_running_gen(gen1);
    let gate = MockOpGate::new();
    env.core.shared.lock().unwrap().op_gate = Some(gate.clone());
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let before_delay = handle
        .snapshot()
        .proxies
        .find_node("NodeA")
        .unwrap()
        .delay_ms;

    let handle_for_delay = handle.clone();
    let delay_task = tokio::spawn(async move {
        handle_for_delay
            .test_group_delay("Proxy", None, Some(3000))
            .await
    });
    gate.wait_started().await;
    env.core.set_running_gen(gen2);
    gate.release();
    let res = tokio::time::timeout(Duration::from_secs(5), delay_task)
        .await
        .expect("group delay completed")
        .unwrap()
        .unwrap();
    assert_eq!(
        res.core_generation,
        gen1.to_string(),
        "stale group delays must be labeled with the request generation, not gen_after"
    );
    assert_ne!(res.core_generation, gen2.to_string());
    assert_eq!(
        handle
            .snapshot()
            .proxies
            .find_node("NodeA")
            .unwrap()
            .delay_ms,
        before_delay,
        "stale group delays must not overwrite snapshot for new generation"
    );

    env.core.shared.lock().unwrap().group_delay_delay_ms = 0;
    let fresh = handle
        .test_group_delay("Proxy", None, Some(3000))
        .await
        .unwrap();
    assert_eq!(fresh.core_generation, gen2.to_string());
    assert_eq!(
        handle
            .snapshot()
            .proxies
            .find_node("NodeA")
            .unwrap()
            .delay_ms,
        Some(55)
    );
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn select_node_rejects_stale_selection_seq_without_switching_mihomo() {
    let env = make_env(original_proxy_snapshot(), true);
    env.core.set_running_gen(Uuid::new_v4());
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let s_high = handle.try_submit_selection_seq("Proxy", "NodeB", 20);
    let c_high = tokio::time::timeout(Duration::from_secs(5), s_high)
        .await
        .expect("high selection completes");
    assert!(
        c_high.result.is_ok(),
        "unexpected result: {:?}",
        c_high.result
    );

    let s_low = handle.try_submit_selection_seq("Proxy", "NodeA", 10);
    let c_low = tokio::time::timeout(Duration::from_secs(5), s_low)
        .await
        .expect("stale selection completes");
    let err = c_low.result.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SelectionFailed);

    {
        let g = env.core.shared.lock().unwrap();
        assert_eq!(
            g.switch_calls,
            vec![("Proxy".to_string(), "NodeB".to_string())],
            "stale selection_seq must never reach mihomo switch_node"
        );
        let info = g.proxies.proxies.get("Proxy").unwrap();
        assert_eq!(info.now.as_deref(), Some("NodeB"));
    }
    let snap = handle.snapshot();
    let group = snap.proxies.find_group("Proxy").unwrap();
    assert_eq!(group.selected.as_deref(), Some("NodeB"));
    assert_eq!(group.selection_seq, 20);
    assert!(!snap.busy.selecting_groups.contains("Proxy"));

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn select_node_coalesce_direct_queue_out_of_order_tie_missing_and_routing() {
    use tokio::sync::oneshot;

    async fn completions(
        receivers: Vec<oneshot::Receiver<CommandCompletion>>,
    ) -> Vec<CommandCompletion> {
        let mut out = Vec::new();
        for rx in receivers {
            out.push(
                tokio::time::timeout(Duration::from_secs(2), rx)
                    .await
                    .expect("completion delivered without hang")
                    .expect("completion sender completed"),
            );
        }
        out
    }

    fn assert_node_selected(c: &CommandCompletion, node: &str, seq: u64) {
        match &c.result {
            Ok(CommandOutcome::NodeSelected(r)) => {
                assert_eq!(r.node, node);
                assert_eq!(r.selection_seq, seq);
            }
            other => panic!("expected NodeSelected({node},{seq}), got {other:?}"),
        }
    }

    fn assert_coalesced_by(c: &CommandCompletion, winner_op_id: &str) {
        match &c.result {
            Ok(CommandOutcome::Coalesced {
                superseded_by_operation_id,
            }) => assert_eq!(superseded_by_operation_id, winner_op_id),
            other => panic!("expected Coalesced by {winner_op_id}, got {other:?}"),
        }
    }

    // Direct [SelectNode(seq=2), SelectNode(seq=1)] descending queue must keep seq2 and route completions.
    let (retained, rxs) = crate::actor::coalesce_select_queue_for_test(vec![
        ("seq2-node".to_string(), Some(2), false),
        ("seq1-node".to_string(), Some(1), false),
    ]);
    assert_eq!(retained, vec![("seq2-node".to_string(), Some(2))]);
    let cs = completions(rxs).await;
    assert_eq!(cs[0].operation_id, "op-0");
    assert_eq!(cs[0].op_seq, 1);
    assert_node_selected(&cs[0], "seq2-node", 2);
    assert_eq!(cs[1].operation_id, "op-1");
    assert_eq!(cs[1].op_seq, 2);
    assert_coalesced_by(&cs[1], "op-0");

    // Equal selection_seq ties prefer the later queue entry.
    let (retained, rxs) = crate::actor::coalesce_select_queue_for_test(vec![
        ("tie-first".to_string(), Some(5), false),
        ("tie-later".to_string(), Some(5), false),
    ]);
    assert_eq!(retained, vec![("tie-later".to_string(), Some(5))]);
    let cs = completions(rxs).await;
    assert_coalesced_by(&cs[0], "op-1");
    assert_node_selected(&cs[1], "tie-later", 5);

    // Missing selection_seq ties prefer the later queue entry.
    let (retained, rxs) = crate::actor::coalesce_select_queue_for_test(vec![
        ("none-first".to_string(), None, false),
        ("none-later".to_string(), None, false),
    ]);
    assert_eq!(retained, vec![("none-later".to_string(), None)]);
    let cs = completions(rxs).await;
    assert_coalesced_by(&cs[0], "op-1");
    assert_node_selected(&cs[1], "none-later", 0);

    // Known sequence still beats a later missing sequence.
    let (retained, _) = crate::actor::coalesce_select_queue_for_test(vec![
        ("known-seq".to_string(), Some(4), false),
        ("missing-later".to_string(), None, false),
    ]);
    assert_eq!(retained, vec![("known-seq".to_string(), Some(4))]);

    // follow_winner=true routes winner outcome to the follower's own completion channel.
    let (retained, rxs) = crate::actor::coalesce_select_queue_for_test(vec![
        ("seq2-node".to_string(), Some(2), true),
        ("seq1-node".to_string(), Some(1), true),
    ]);
    assert_eq!(retained, vec![("seq2-node".to_string(), Some(2))]);
    let cs = completions(rxs).await;
    assert_eq!(cs[0].operation_id, "op-0");
    assert_node_selected(&cs[0], "seq2-node", 2);
    assert_eq!(cs[1].operation_id, "op-1");
    assert_eq!(cs[1].op_seq, 2);
    assert_node_selected(&cs[1], "seq2-node", 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_delay_marks_omitted_leaf_nodes_as_timeout_and_records_meta() {
    let env = make_env(original_proxy_snapshot(), true);
    // Give DIRECT a stale delay before group_delay omits it (mihomo omits timed-out nodes).
    env.core
        .shared
        .lock()
        .unwrap()
        .proxies
        .proxies
        .get_mut("DIRECT")
        .unwrap()
        .history
        .push(ProxyHistory {
            time: "t0".into(),
            delay: 42,
        });
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    assert_eq!(
        handle
            .snapshot()
            .proxies
            .find_node("DIRECT")
            .unwrap()
            .delay_ms,
        Some(42)
    );

    let res = handle
        .test_group_delay(
            "Proxy",
            Some("https://cp.cloudflare.com/generate_204?secret=ignore".into()),
            Some(3000),
        )
        .await
        .unwrap();
    assert_eq!(res.group, "Proxy");

    let snap = handle.snapshot();
    let node_a = snap.proxies.find_node("NodeA").unwrap();
    let node_b = snap.proxies.find_node("NodeB").unwrap();
    let direct = snap.proxies.find_node("DIRECT").unwrap();
    assert_eq!(node_a.delay_ms, Some(55));
    assert!(node_a.tested);
    assert_eq!(node_b.delay_ms, None);
    assert!(node_b.tested);
    assert_eq!(
        direct.delay_ms, None,
        "omitted leaf node must not retain stale delay"
    );
    assert!(direct.tested, "omitted leaf node must be marked tested");

    let meta = snap.proxies.delay_meta.get("NodeA").unwrap();
    assert_eq!(meta.test_url, "https://cp.cloudflare.com/generate_204");
    assert!(meta.tested_at_unix > 0);
    assert!(snap.proxies.delay_meta.contains_key("DIRECT"));

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_nodes_delay_dedups_runs_concurrently_and_supports_cancel() {
    let env = make_env(original_proxy_snapshot(), true);
    env.core.shared.lock().unwrap().delay_test_delay_ms = 60;
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    // 1. Deduplication, expected status validation, and sanitized metadata.
    let bad = handle
        .test_nodes_delay(
            "Bad",
            vec!["NodeA".into()],
            Some("https://api.openai.com".into()),
            Some(3000),
            Some("999".into()),
            Some(4),
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(bad.kind, AppErrorKind::SettingsInvalid);

    let summary = handle
        .test_nodes_delay(
            "全部节点",
            vec![
                "NodeA".into(),
                "NodeB".into(),
                "NodeA".into(),
                "  ".into(),
                "DIRECT".into(),
            ],
            Some("https://api.openai.com?token=secret123".into()),
            Some(3000),
            Some("200/204/301/302/401/404".into()),
            Some(4),
            true,
        )
        .await
        .unwrap();
    assert_eq!(summary.total, 3);
    assert_eq!(summary.tested, 3);
    assert_eq!(summary.available, 3);
    assert_eq!(summary.timed_out, 0);
    assert_eq!(summary.failed, 0);
    assert!(!summary.cancelled);
    assert_eq!(summary.test_url, "https://api.openai.com/");

    let snap = handle.snapshot();
    assert!(snap.busy.delay_probe.is_none());
    assert!(snap.busy.testing_nodes.is_empty());
    assert_eq!(snap.proxies.find_node("NodeA").unwrap().delay_ms, Some(123));
    assert_eq!(
        snap.proxies.delay_meta.get("NodeA").unwrap().test_url,
        "https://api.openai.com/"
    );

    // 2. Cancellation immediately aborts an in-flight batch and clears busy state.
    env.core.shared.lock().unwrap().delay_test_delay_ms = 2000;
    let handle_for_batch = handle.clone();
    let batch_task = tokio::spawn(async move {
        handle_for_batch
            .test_nodes_delay(
                "SlowBatch",
                vec!["NodeA".into(), "NodeB".into(), "DIRECT".into()],
                None,
                Some(5000),
                None,
                Some(2),
                true,
            )
            .await
    });
    assert!(
        wait_until(|| handle.snapshot().busy.delay_probe.is_some(), 2000).await,
        "delay_probe should become visible while batch is running"
    );
    let (cancelled_active, _dropped) = handle.cancel_delay_tests().await.unwrap();
    assert!(cancelled_active);

    let cancelled_res = tokio::time::timeout(Duration::from_secs(2), batch_task)
        .await
        .expect("cancelled batch resolves promptly")
        .unwrap()
        .unwrap();
    assert!(cancelled_res.cancelled);
    let after_cancel = handle.snapshot();
    assert!(after_cancel.busy.delay_probe.is_none());
    assert!(after_cancel.busy.testing_nodes.is_empty());

    // 3. test_timeout_ms upper bound check in update_settings.
    let too_high = handle
        .update_settings(SettingsPatch {
            test_timeout_ms: Some(crate::MAX_TEST_TIMEOUT_MS + 1),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(too_high.kind, AppErrorKind::SettingsInvalid);

    let updated = handle
        .update_settings(SettingsPatch {
            test_timeout_ms: Some(8000),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(updated.test_timeout_ms, 8000);

    handle.shutdown().await.unwrap();
}
