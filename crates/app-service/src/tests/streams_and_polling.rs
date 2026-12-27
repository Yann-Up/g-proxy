use super::harness::*;
use crate::AppActor;
use crate::AppErrorKind;
use crate::HostKind;
use crate::SettingsPatch;
use crate::backend::*;
use crate::streams::*;
use crate::*;
use core_api::CancellationToken;
use core_api::LocalTransport;
use core_api::StreamOptions;
use core_manager::settings::SettingsStore;
use gpui_proxy_platform::sysproxy::RegistryValue;
use service_ipc::ServiceCoreState;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

mod stream_epoch_notice_tests {
    use super::*;

    fn notice(epoch: u64, attempt: u32) -> StreamNotice {
        StreamNotice {
            kind: StreamKind::Traffic,
            epoch,
            summary: StreamStateSummary {
                enabled: true,
                status: StreamConnectionStatus::Reconnecting {
                    attempt: (attempt % 100) + 1,
                    error: None,
                },
                core_generation: None,
                dropped_frames: 0,
                invalid_frames: 0,
            },
        }
    }

    #[test]
    fn stale_epoch_notice_emission_is_rejected_after_stop() {
        let (mut rt, _bus) = StreamsRuntime::new(Duration::from_millis(40));
        let stale_epoch = rt.current_epoch_for_test(StreamKind::Traffic);
        assert!(emit_notice_if_current(
            &rt.epoch_gate,
            StreamKind::Traffic,
            stale_epoch,
            &rt.notice_tx,
            &rt.notice_rx,
            notice(stale_epoch, 1),
        ));

        rt.set_enabled_off(StreamKind::Traffic);
        assert_eq!(rt.pending_notice_count_for_test(), 0);
        assert!(!emit_notice_if_current(
            &rt.epoch_gate,
            StreamKind::Traffic,
            stale_epoch,
            &rt.notice_tx,
            &rt.notice_rx,
            notice(stale_epoch, 2),
        ));
        assert_eq!(rt.pending_notice_count_for_test(), 0);
        assert_eq!(
            rt.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Disabled
        );

        let current_epoch = rt.current_epoch_for_test(StreamKind::Traffic);
        assert_ne!(stale_epoch, current_epoch);
        assert!(emit_notice_if_current(
            &rt.epoch_gate,
            StreamKind::Traffic,
            current_epoch,
            &rt.notice_tx,
            &rt.notice_rx,
            notice(current_epoch, 3),
        ));
        assert_eq!(rt.pending_notice_count_for_test(), 1);
    }

    #[test]
    fn concurrent_stale_pump_cannot_enqueue_after_stop_returns() {
        for _ in 0..25 {
            let (mut rt, _bus) = StreamsRuntime::new(Duration::from_millis(40));
            let stale_epoch = rt.current_epoch_for_test(StreamKind::Traffic);
            let gate = Arc::clone(&rt.epoch_gate);
            let tx = rt.notice_tx.clone();
            let rx = rt.notice_rx.clone();

            let pump = std::thread::spawn(move || {
                for attempt in 0..2_000u32 {
                    emit_notice_if_current(
                        &gate,
                        StreamKind::Traffic,
                        stale_epoch,
                        &tx,
                        &rx,
                        notice(stale_epoch, attempt),
                    );
                }
            });

            for _ in 0..100_000 {
                if !rt.notice_rx.is_empty() {
                    break;
                }
                std::thread::yield_now();
            }
            rt.set_enabled_off(StreamKind::Traffic);
            assert_eq!(rt.pending_notice_count_for_test(), 0);
            pump.join().unwrap();
            assert_eq!(rt.pending_notice_count_for_test(), 0);
            assert_eq!(
                rt.summary(StreamKind::Traffic).status,
                StreamConnectionStatus::Disabled
            );
        }
    }
}

mod stream_backlog_and_perf_tests {
    use super::*;
    use crate::snapshot::StreamConnectionStatus;

    fn status_heap_parts(status: &StreamConnectionStatus) -> (usize, usize, usize) {
        match status {
            StreamConnectionStatus::Reconnecting {
                error: Some(text), ..
            } => (text.as_ptr() as usize, text.capacity(), text.len()),
            other => panic!("expected reconnecting status with error, got {other:?}"),
        }
    }

    #[test]
    fn log_flush_borrowed_dirty_compare_is_zero_allocation() {
        let long_error = || "ws reconnect error detail with heap text ".repeat(512);
        let last: LogFlushKey = (
            11,
            4,
            2,
            StreamConnectionStatus::Reconnecting {
                attempt: 3,
                error: Some(long_error()),
            },
        );
        let same_status = StreamConnectionStatus::Reconnecting {
            attempt: 3,
            error: Some(long_error()),
        };
        let changed_status = StreamConnectionStatus::Reconnecting {
            attempt: 4,
            error: Some("different error".to_string()),
        };

        // Compare by borrowed content across distinct heap buffers, and prove the hot-path check
        // never mutates or reallocates the caller's buffers (pointer/capacity identity unchanged).
        let equal_content_other_heap = StreamConnectionStatus::Reconnecting {
            attempt: 3,
            error: Some(long_error()),
        };
        assert_ne!(
            status_heap_parts(&last.3).0,
            status_heap_parts(&equal_content_other_heap).0
        );
        assert!(!log_flush_is_dirty(
            Some(&last),
            11,
            4,
            2,
            &equal_content_other_heap
        ));

        let before_last = status_heap_parts(&last.3);
        let before_same = status_heap_parts(&same_status);
        for _ in 0..10_000 {
            assert!(!log_flush_is_dirty(Some(&last), 11, 4, 2, &same_status));
            assert!(log_flush_is_dirty(Some(&last), 12, 4, 2, &same_status));
            assert!(log_flush_is_dirty(Some(&last), 11, 5, 2, &same_status));
            assert!(log_flush_is_dirty(Some(&last), 11, 4, 3, &same_status));
            assert!(log_flush_is_dirty(Some(&last), 11, 4, 2, &changed_status));
            assert!(!log_flush_is_dirty(
                Some(&last),
                11,
                4,
                2,
                &equal_content_other_heap
            ));
        }
        assert_eq!(status_heap_parts(&last.3), before_last);
        assert_eq!(status_heap_parts(&same_status), before_same);
        assert!(log_flush_is_dirty(None, 11, 4, 2, &same_status));
    }

    fn err_open(kind: StreamKind, epoch: u64, cancel: CancellationToken) -> OpenFinished {
        OpenFinished {
            kind,
            epoch,
            generation: format!("g-{epoch}"),
            transport_gen: Uuid::new_v4(),
            log_level: None,
            cancel,
            result: Err(core_api::ApiError::new(core_api::ApiErrorKind::Timeout)),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn open_queue_overflow_drops_only_stale_and_preserves_live_pending() {
        let (mut rt, _bus) = StreamsRuntime::new(Duration::from_millis(40));
        rt.epochs = [100, 200, 300];
        *rt.epoch_gate.lock().unwrap() = [100, 200, 300];
        rt.enabled = [true, true, true];

        let mem_token = CancellationToken::new();
        rt.open_tx
            .try_send(err_open(StreamKind::Memory, 200, mem_token.clone()))
            .unwrap();
        let mut stale_tokens = Vec::new();
        let kinds = [StreamKind::Traffic, StreamKind::Memory, StreamKind::Logs];
        for i in 0..15u64 {
            let kind = kinds[(i as usize) % 3];
            let token = CancellationToken::new();
            stale_tokens.push(token.clone());
            rt.open_tx
                .try_send(err_open(kind, 9_000 + i, token))
                .unwrap();
        }
        assert_eq!(rt.open_rx.len(), 16);
        rt.pending_opens[1] = Some(PendingOpen {
            epoch: 200,
            generation: "g-mem".to_string(),
            join: tokio::spawn(async {}),
        });
        rt.last_auto_start_gen[1] = Some("g-mem".to_string());

        rt.pending_opens[0] = Some(PendingOpen {
            epoch: 100,
            generation: "g-traffic".to_string(),
            join: tokio::spawn(async {}),
        });
        rt.last_auto_start_gen[0] = Some("g-traffic".to_string());

        // Stale completion offered to producer side is cancelled immediately without enqueueing.
        let stale_extra = CancellationToken::new();
        send_open_finished(
            &rt.open_tx,
            &rt.open_rx,
            &rt.epoch_gate,
            err_open(StreamKind::Traffic, 55, stale_extra.clone()),
        )
        .await;
        assert!(stale_extra.is_cancelled());
        assert_eq!(rt.open_rx.len(), 16);

        let traffic_token = CancellationToken::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            send_open_finished(
                &rt.open_tx,
                &rt.open_rx,
                &rt.epoch_gate,
                err_open(StreamKind::Traffic, 100, traffic_token.clone()),
            ),
        )
        .await
        .expect("overflow send must not block");

        assert_eq!(rt.open_rx.len(), 2, "only current completions remain");
        assert!(
            !mem_token.is_cancelled(),
            "live Memory completion preserved"
        );
        assert!(
            !traffic_token.is_cancelled(),
            "new Traffic completion preserved"
        );
        assert!(stale_tokens.iter().all(CancellationToken::is_cancelled));

        let mut handled = 0;
        while let Ok(open) = rt.open_rx.try_recv() {
            if rt.complete_open(open, "secret") {
                handled += 1;
            }
        }
        assert_eq!(handled, 2);
        assert!(rt.pending_opens.iter().all(Option::is_none));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn automatic_streams_start_after_sixteen_stale_completions_backlog() {
        let secret = "wp06-overflow-secret";
        let ws = crate::tests::harness::WsTestServer::spawn(secret, false).await;
        let (mut rt, _bus) = StreamsRuntime::new(Duration::from_millis(40));
        rt.enable_waiting(StreamKind::Traffic, None);
        rt.enable_waiting(StreamKind::Memory, None);

        let mut stale_tokens = Vec::new();
        let kinds = [StreamKind::Traffic, StreamKind::Memory, StreamKind::Logs];
        for i in 0..16u64 {
            let token = CancellationToken::new();
            stale_tokens.push(token.clone());
            rt.open_tx
                .try_send(err_open(kinds[(i as usize) % 3], 9_000 + i, token))
                .unwrap();
        }
        assert_eq!(rt.open_rx.len(), 16);

        let gen_uuid = Uuid::new_v4();
        let gen_str = gen_uuid.to_string();
        let transport = RealtimeTransport::Local(
            core_api::LocalTransport::new(ws.port, secret)
                .unwrap()
                .with_core_generation(gen_uuid),
        );
        rt.reconcile_with_core(
            Some((gen_uuid, gen_str.clone())),
            Some(transport),
            StreamOptions::default(),
        );

        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                if rt.active_count() == 2 && rt.pending_opens.iter().all(Option::is_none) {
                    break;
                }
                match tokio::time::timeout(Duration::from_secs(3), rt.open_rx.recv()).await {
                    Ok(Ok(open)) => {
                        rt.complete_open(open, secret);
                    }
                    _ => panic!("open completion missing or blocked during overflow recovery"),
                }
            }
        })
        .await
        .expect("automatic streams recover after >16 stale completion backlog");

        assert_eq!(rt.active_count(), 2);
        for kind in [StreamKind::Traffic, StreamKind::Memory] {
            let summary = rt.summary(kind);
            assert_eq!(summary.status, StreamConnectionStatus::Connected);
            assert_eq!(summary.core_generation.as_deref(), Some(gen_str.as_str()));
        }
        assert!(stale_tokens.iter().all(CancellationToken::is_cancelled));
        assert!(!ws.conns_for("/traffic").is_empty());
        assert!(!ws.conns_for("/memory").is_empty());
        rt.stop_all(StreamConnectionStatus::Cancelled);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_backlog_is_capped_and_excess_stays_bounded_in_channel() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let mut opts = actor_options(&env);
    opts.command_capacity = 4;
    let handle = AppActor::spawn(&runtime.handle(), opts).unwrap();

    env.core.shared.lock().unwrap().delay_test_delay_ms = 400;
    let first = handle
        .submit(AppCommand::TestNodeDelay {
            name: "NodeA".into(),
            test_url: None,
            timeout_ms: Some(1000),
        })
        .await;
    assert!(wait_until(|| env.core.shared.lock().unwrap().in_flight == 1, 2000).await);

    let mut accepted = Vec::new();
    let mut queue_full_count = 0usize;
    for _ in 0..100 {
        let sub = handle.try_submit(AppCommand::TestNodeDelay {
            name: "NodeA".into(),
            test_url: None,
            timeout_ms: Some(1000),
        });
        accepted.push(sub);
    }
    let mut completed_ok = 0usize;
    for sub in accepted {
        let completion = tokio::time::timeout(Duration::from_secs(10), sub)
            .await
            .unwrap();
        match completion.result {
            Ok(CommandOutcome::NodeDelayTested(_)) => completed_ok += 1,
            Err(err) if err.kind == AppErrorKind::QueueFull => queue_full_count += 1,
            other => panic!("unexpected completion in backlog test: {other:?}"),
        }
    }
    let first_res = tokio::time::timeout(Duration::from_secs(10), first)
        .await
        .unwrap();
    assert!(first_res.result.is_ok());
    assert!(
        queue_full_count >= 20,
        "excess submissions must be rejected with bounded QueueFull instead of unbounded pending growth (queue_full={queue_full_count}, ok={completed_ok})"
    );
    assert_eq!(env.core.shared.lock().unwrap().max_in_flight, 1);
    handle.shutdown().await.unwrap();
}

#[test]
fn websocket_handshake_sha1_base64_matches_rfc6455_vector() {
    let accept = base64_encode(&sha1_digest(
        b"dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
    ));
    assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

#[test]
fn visibility_gates_connection_polling_and_bounds_and_close() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        {
            let mut g = env.core.shared.lock().unwrap();
            g.connections = RealtimeCoreMock::connections_response_with_count(12);
            g.rules = sample_rules(7);
        }
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.max_connections_snapshot = 5;
                opts.max_rules_snapshot = 3;
            })
            .await;

        assert_condition_never(
            "no polling while both hidden",
            Duration::from_millis(150),
            || {
                env.core.shared.lock().unwrap().conn_calls > 0
                    || handle.snapshot().visibility.connection_polling
            },
        )
        .await;

        handle.set_connections_page_visible(true).await.unwrap();
        assert_condition_never(
            "page visible alone must not poll while window hidden",
            Duration::from_millis(150),
            || {
                env.core.shared.lock().unwrap().conn_calls > 0
                    || handle.snapshot().visibility.connection_polling
            },
        )
        .await;

        let v = handle.set_window_visible(true).await.unwrap();
        assert!(v.connection_polling && v.window_visible && v.connections_page_visible);
        wait_for("three connection polls", Duration::from_secs(2), || {
            handle.snapshot().visibility.polls_completed >= 3
        })
        .await;

        let snap = handle.snapshot();
        assert_eq!(snap.connections.connections.len(), 5);
        assert_eq!(snap.connections.total_count, 12);
        assert!(snap.connections.truncated);
        assert_eq!(snap.connections.core_generation, snap.core.core_generation);
        assert_eq!(
            snap.connections.connections[0].target_display(),
            "conn-0000.example.test:8080"
        );

        let rules = handle.refresh_rules().await.unwrap();
        assert_eq!(rules.rules.len(), 3);
        assert_eq!(rules.total_count, 7);
        assert!(rules.truncated);
        assert!(rules.op_seq > 0);

        let fetched = handle.refresh_connections().await.unwrap();
        assert_eq!(fetched.connections.len(), 5);
        assert!(fetched.op_seq > 0);

        let closed = handle.close_connection("conn-0003").await.unwrap();
        assert_eq!(closed.id.as_deref(), Some("conn-0003"));
        assert!(closed.applied_to_current);
        assert_eq!(closed.core_generation, snap.core.core_generation.unwrap());
        assert!(
            env.core
                .shared
                .lock()
                .unwrap()
                .closed_ids
                .contains(&"conn-0003".to_string())
        );

        env.core.shared.lock().unwrap().fail_close = true;
        let err = handle.close_connection("conn-0001").await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::ConnectionCloseFailed);
        env.core.shared.lock().unwrap().fail_close = false;
        assert!(
            handle
                .close_all_connections()
                .await
                .unwrap()
                .applied_to_current
        );

        let v = handle.set_window_visible(false).await.unwrap();
        assert!(
            !v.connection_polling,
            "must stop polling immediately when window hidden"
        );
        let calls_hidden = env.core.shared.lock().unwrap().conn_calls;
        let polls_hidden = v.polls_completed;
        assert_condition_never(
            "no polls while window hidden",
            Duration::from_millis(180),
            || {
                env.core.shared.lock().unwrap().conn_calls != calls_hidden
                    || handle.snapshot().visibility.polls_completed != polls_hidden
            },
        )
        .await;

        handle.set_window_visible(true).await.unwrap();
        wait_for(
            "polling resumes on window show",
            Duration::from_secs(1),
            || handle.snapshot().visibility.polls_completed > polls_hidden,
        )
        .await;
        handle.set_connections_page_visible(false).await.unwrap();
        let calls_page_hidden = env.core.shared.lock().unwrap().conn_calls;
        assert_condition_never(
            "no polls while page hidden",
            Duration::from_millis(150),
            || env.core.shared.lock().unwrap().conn_calls != calls_page_hidden,
        )
        .await;

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn in_flight_query_and_close_results_are_generation_safe() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        env.core.shared.lock().unwrap().conn_delay_ms = 250;
        let handle = env.spawn_with(&rt, |_| {}).await;
        let old_gen = env.core.gen_uuid();

        let h2 = handle.clone();
        let fetch = tokio::spawn(async move { h2.refresh_connections().await });
        wait_for("connection query started", Duration::from_secs(1), || {
            env.core.shared.lock().unwrap().conn_calls >= 1
        })
        .await;
        let gen_during_query = Uuid::new_v4();
        env.core.set_running(gen_during_query, true);
        let result = fetch.await.unwrap().unwrap();
        assert_eq!(
            result.core_generation.as_deref(),
            Some(old_gen.to_string().as_str())
        );

        env.core.shared.lock().unwrap().close_delay_ms = 200;
        let h3 = handle.clone();
        let close_task = tokio::spawn(async move { h3.close_connection("conn-0000").await });
        wait_for("connection close started", Duration::from_secs(2), || {
            !env.core.shared.lock().unwrap().closed_ids.is_empty()
        })
        .await;
        let newest_gen = Uuid::new_v4();
        env.core.set_running(newest_gen, true);
        let close_res = close_task.await.unwrap().unwrap();
        assert!(!close_res.applied_to_current);
        assert_eq!(close_res.core_generation, gen_during_query.to_string());

        wait_for(
            "actor observes newest generation",
            Duration::from_secs(2),
            || {
                handle.snapshot().core.core_generation.as_deref()
                    == Some(newest_gen.to_string().as_str())
            },
        )
        .await;
        let conn_snap_gen = handle.snapshot().connections.core_generation.clone();
        assert_ne!(conn_snap_gen.as_deref(), Some(old_gen.to_string().as_str()));
        assert!(
            conn_snap_gen.is_none()
                || conn_snap_gen.as_deref() == Some(newest_gen.to_string().as_str())
        );
        handle.shutdown().await.unwrap();
    });
}

#[test]
fn streams_coalesce_bound_logs_and_account_drops() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        let ws = WsTestServer::spawn(REALTIME_TEST_SECRET, false).await;
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.stream_options = StreamOptions::default().with_channel_capacity(4096);
            })
            .await;
        assert_eq!(handle.logs_snapshot().capacity, MAX_LOG_ENTRIES);

        let traffic_summary = handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        assert_eq!(traffic_summary.status, StreamConnectionStatus::Connected);
        let traffic_watch = handle.subscribe_traffic();
        wait_for(
            "server registered /traffic connection",
            Duration::from_secs(3),
            || ws.conns_for("/traffic").len() == 1,
        )
        .await;
        let t_conns = ws.conns_for("/traffic");
        let t_tx = &t_conns[0];
        for i in 0..80u32 {
            ws_send(t_tx, format!("{{\"up\": {i}, \"down\": {}}}", i * 2)).await;
            let expected_up = i as f64;
            wait_for(
                "traffic pump recorded frame sample",
                Duration::from_secs(3),
                || {
                    handle
                        .traffic_snapshot()
                        .samples
                        .last()
                        .is_some_and(|sample| sample.0 == expected_up)
                },
            )
            .await;
        }
        wait_for("traffic latest sample 79", Duration::from_secs(3), || {
            handle.traffic_snapshot().up == 79 && handle.traffic_snapshot().samples.len() == 60
        })
        .await;
        let traffic = handle.traffic_snapshot();
        assert_eq!(traffic.status, StreamConnectionStatus::Connected);
        assert_eq!(traffic.samples.len(), TRAFFIC_SAMPLE_CAPACITY);
        assert!(traffic.samples.windows(2).all(|w| w[1].0 >= w[0].0));
        assert_eq!(traffic.samples.last().copied(), Some((79.0, 158.0)));
        let mut tw = traffic_watch;
        assert!(tw.has_changed().unwrap());
        assert_eq!(tw.borrow_and_update().up, 79);

        let mem_summary = handle.start_stream(StreamKind::Memory, None).await.unwrap();
        assert_eq!(mem_summary.status, StreamConnectionStatus::Connected);
        wait_for(
            "server registered /memory connection",
            Duration::from_secs(3),
            || ws.conns_for("/memory").len() == 1,
        )
        .await;
        let m_conns = ws.conns_for("/memory");
        ws_send(
            &m_conns[0],
            "{\"inuse\": 1048576, \"oslimit\": 2097152}".to_string(),
        )
        .await;
        wait_for("memory sample", Duration::from_secs(2), || {
            handle.memory_snapshot().in_use == 1048576
        })
        .await;
        assert_eq!(handle.memory_snapshot().oslimit, 2097152);

        handle
            .start_stream(StreamKind::Logs, Some(LogLevel::Debug))
            .await
            .unwrap();
        wait_for(
            "logs debug handshake recorded",
            Duration::from_secs(3),
            || {
                ws.shared
                    .lock()
                    .unwrap()
                    .handshakes
                    .iter()
                    .any(|u| u.starts_with("/logs") && u.contains("level=debug"))
            },
        )
        .await;
        let l_conns = ws.conns_for("/logs");
        let l_tx = l_conns.last().unwrap();
        ws_send(l_tx, "this is not json{{{".to_string()).await;
        wait_for("invalid frame counted", Duration::from_secs(2), || {
            handle.logs_snapshot().invalid_frames >= 1
        })
        .await;

        for idx in 0..2300u32 {
            ws_send(
                l_tx,
                format!("{{\"type\":\"info\",\"payload\":\"log-entry-{idx}\"}}"),
            )
            .await;
        }
        wait_for("log ring filled to 2000", Duration::from_secs(4), || {
            let s = handle.logs_snapshot();
            s.received_total >= 2300 && s.entries.len() == 2000
        })
        .await;
        let logs = handle.logs_snapshot();
        assert_eq!(logs.entries.len(), 2000);
        assert_eq!(logs.evicted_oldest, 300);
        assert_eq!(logs.dropped_frames, 0);
        assert_eq!(logs.received_total, 2300);
        assert_eq!(
            logs.evicted_oldest + logs.entries.len() as u64,
            logs.received_total
        );
        assert_eq!(
            logs.total_dropped(),
            logs.evicted_oldest + logs.dropped_frames
        );
        assert_eq!(logs.core_generation, handle.snapshot().core.core_generation);
        assert!(logs.entries.windows(2).all(|w| w[1].seq > w[0].seq));
        assert_eq!(logs.entries.last().unwrap().payload, "log-entry-2299");

        wait_for("streams summary mirror", Duration::from_secs(1), || {
            handle.snapshot().streams.logs.status == StreamConnectionStatus::Connected
                && handle.snapshot().streams.traffic.status == StreamConnectionStatus::Connected
        })
        .await;

        handle.clear_logs().await.unwrap();
        assert!(handle.logs_snapshot().entries.is_empty());

        handle.stop_stream(StreamKind::Traffic).await.unwrap();
        handle.stop_stream(StreamKind::Memory).await.unwrap();
        handle.stop_stream(StreamKind::Logs).await.unwrap();
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Disabled
        );
        assert_eq!(
            handle.traffic_snapshot().status,
            StreamConnectionStatus::Disabled
        );
        assert!(handle.traffic_snapshot().samples.is_empty());
        wait_for(
            "client closed ws sockets after stop",
            Duration::from_secs(2),
            || ws.closed_count() >= 3,
        )
        .await;

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn streams_reconnect_and_rebind_on_generation_and_never_fake_success() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        let ws = WsTestServer::spawn(REALTIME_TEST_SECRET, false).await;
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.stream_options = StreamOptions::default();
            })
            .await;

        handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        wait_for(
            "first /traffic connection registered",
            Duration::from_secs(3),
            || !ws.conns_for("/traffic").is_empty(),
        )
        .await;
        let first_tx = ws.conns_for("/traffic").pop().unwrap();
        ws_send(&first_tx, "{\"up\": 11, \"down\": 22}".to_string()).await;
        wait_for("first traffic sample", Duration::from_secs(2), || {
            handle.traffic_snapshot().up == 11
        })
        .await;

        first_tx.send(WsControl::CloseNow).unwrap();
        drop(first_tx);
        wait_for(
            "stream status reports reconnecting",
            Duration::from_secs(2),
            || {
                matches!(
                    handle.traffic_snapshot().status,
                    StreamConnectionStatus::Reconnecting { .. }
                )
            },
        )
        .await;
        assert_ne!(
            handle.traffic_snapshot().status,
            StreamConnectionStatus::Connected
        );

        wait_for(
            "stream reconnects to ws server",
            Duration::from_secs(5),
            || ws.conns_for("/traffic").len() >= 2,
        )
        .await;
        let second_tx = ws.conns_for("/traffic").pop().unwrap();
        ws_send(&second_tx, "{\"up\": 33, \"down\": 44}".to_string()).await;
        wait_for(
            "post-reconnect traffic sample",
            Duration::from_secs(2),
            || {
                handle.traffic_snapshot().up == 33
                    && handle.traffic_snapshot().status == StreamConnectionStatus::Connected
            },
        )
        .await;

        let closed_before = ws.closed_count();
        let new_gen = Uuid::new_v4();
        env.core.set_running(new_gen, true);
        wait_for(
            "stream rebinds to new core generation",
            Duration::from_secs(3),
            || {
                handle.traffic_snapshot().core_generation.as_deref()
                    == Some(new_gen.to_string().as_str())
                    && handle.traffic_snapshot().status == StreamConnectionStatus::Connected
                    && handle.snapshot().streams.traffic.core_generation.as_deref()
                        == Some(new_gen.to_string().as_str())
            },
        )
        .await;
        assert!(ws.closed_count() > closed_before);

        let unused_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        env.core.shared.lock().unwrap().ws_port = Some(unused_port);
        let err = handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StreamFailed);
        assert!(matches!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Closed { .. }
        ));

        let auth_fail_ws = WsTestServer::spawn(REALTIME_TEST_SECRET, true).await;
        env.core.shared.lock().unwrap().ws_port = Some(auth_fail_ws.port);
        let err = handle
            .start_stream(StreamKind::Memory, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StreamFailed);
        assert!(matches!(
            handle.memory_snapshot().status,
            StreamConnectionStatus::Closed { .. }
        ));

        env.core.set_stopped();
        let waiting = handle.start_stream(StreamKind::Logs, None).await.unwrap();
        assert_eq!(waiting.status, StreamConnectionStatus::WaitingForCore);
        assert_ne!(waiting.status, StreamConnectionStatus::Connected);

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn delayed_poll_is_cancelled_immediately_on_hide_and_generation_change() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        env.core.shared.lock().unwrap().conn_delay_ms = 700;
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.connection_poll_interval = Duration::from_millis(30);
            })
            .await;

        let window_gate = ConnGate::new();
        env.core.shared.lock().unwrap().conn_gate = Some(window_gate.clone());
        handle.set_connections_visibility(true, true).await.unwrap();
        window_gate.wait_started().await;

        let v = handle.set_window_visible(false).await.unwrap();
        assert!(!v.connection_polling);
        assert!(!handle.snapshot().visibility.connection_polling);
        let calls_at_window_hide = env.core.shared.lock().unwrap().conn_calls;
        window_gate.release();
        assert_condition_never(
            "cancelled window poll never publishes after release",
            Duration::from_millis(250),
            || {
                let s = handle.snapshot();
                env.core.shared.lock().unwrap().conn_calls != calls_at_window_hide
                    || s.visibility.polls_completed != 0
                    || !s.connections.connections.is_empty()
                    || s.connections.core_generation.is_some()
            },
        )
        .await;

        let page_gate = ConnGate::new();
        env.core.shared.lock().unwrap().conn_gate = Some(page_gate.clone());
        handle.set_connections_visibility(true, true).await.unwrap();
        page_gate.wait_started().await;

        handle.set_connections_page_visible(false).await.unwrap();
        assert!(!handle.snapshot().visibility.connection_polling);
        let calls_at_page_hide = env.core.shared.lock().unwrap().conn_calls;
        page_gate.release();
        assert_condition_never(
            "cancelled page poll never publishes after release",
            Duration::from_millis(250),
            || {
                env.core.shared.lock().unwrap().conn_calls != calls_at_page_hide
                    || handle.snapshot().visibility.polls_completed != 0
            },
        )
        .await;

        let gen_gate = ConnGate::new();
        env.core.shared.lock().unwrap().conn_gate = Some(gen_gate.clone());
        handle.set_connections_visibility(true, true).await.unwrap();
        gen_gate.wait_started().await;
        let new_gen = Uuid::new_v4();
        env.core.set_running(new_gen, true);
        wait_for(
            "core event handled promptly while poll delayed",
            Duration::from_secs(2),
            || {
                handle.snapshot().core.core_generation.as_deref()
                    == Some(new_gen.to_string().as_str())
            },
        )
        .await;
        handle.set_window_visible(false).await.unwrap();
        let calls_after_gen_hide = env.core.shared.lock().unwrap().conn_calls;
        gen_gate.release();
        assert_condition_never(
            "generation change and hide never publish poll results",
            Duration::from_millis(250),
            || {
                env.core.shared.lock().unwrap().conn_calls != calls_after_gen_hide
                    || handle.snapshot().visibility.polls_completed != 0
                    || !handle.snapshot().connections.connections.is_empty()
            },
        )
        .await;

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn stream_notice_epochs_and_queued_reconnect_notices_never_revive_stopped_stream() {
    run_rt(|rt| async move {
        use crate::streams::{StreamNotice, StreamsRuntime};

        let ws = WsTestServer::spawn(REALTIME_TEST_SECRET, false).await;
        let gen_u = Uuid::new_v4();
        let transport = LocalTransport::new(ws.port, REALTIME_TEST_SECRET)
            .unwrap()
            .with_core_generation(gen_u);

        let (mut rt_stream, _bus) = StreamsRuntime::new(Duration::from_millis(40));
        rt_stream
            .start_kind(
                StreamKind::Traffic,
                transport.clone(),
                StreamOptions::default(),
                REALTIME_TEST_SECRET,
                None,
                true,
            )
            .await
            .unwrap();
        let e1 = rt_stream.current_epoch_for_test(StreamKind::Traffic);
        assert!(e1 > 0);

        let stale_notice = StreamNotice {
            kind: StreamKind::Traffic,
            epoch: e1,
            summary: StreamStateSummary {
                enabled: true,
                status: StreamConnectionStatus::Reconnecting {
                    attempt: 999,
                    error: Some("stale-session".to_string()),
                },
                core_generation: Some(gen_u.to_string()),
                dropped_frames: 0,
                invalid_frames: 0,
            },
        };
        rt_stream.set_enabled_off(StreamKind::Traffic);
        assert_eq!(rt_stream.pending_notice_count_for_test(), 0);
        assert_eq!(
            rt_stream.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Disabled
        );
        assert!(!rt_stream.apply_notice(stale_notice.clone()));
        assert_eq!(
            rt_stream.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Disabled
        );

        rt_stream
            .start_kind(
                StreamKind::Traffic,
                transport.clone(),
                StreamOptions::default(),
                REALTIME_TEST_SECRET,
                None,
                true,
            )
            .await
            .unwrap();
        let e2 = rt_stream.current_epoch_for_test(StreamKind::Traffic);
        assert_ne!(e1, e2);
        rt_stream.push_test_notice(stale_notice);
        while let Some(notice) = rt_stream.take_next_notice_for_test() {
            rt_stream.apply_notice(notice);
        }
        assert!(!matches!(
            rt_stream.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Reconnecting { attempt: 999, .. }
                | StreamConnectionStatus::Disabled
        ));
        assert_eq!(rt_stream.traffic_snapshot_for_test().epoch, e2);

        let current_notice = StreamNotice {
            kind: StreamKind::Traffic,
            epoch: e2,
            summary: StreamStateSummary {
                enabled: true,
                status: StreamConnectionStatus::Reconnecting {
                    attempt: 1,
                    error: Some("current-session".to_string()),
                },
                core_generation: Some(gen_u.to_string()),
                dropped_frames: 0,
                invalid_frames: 0,
            },
        };
        assert!(rt_stream.apply_notice(current_notice));
        assert!(matches!(
            rt_stream.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Reconnecting { attempt: 1, .. }
        ));

        rt_stream.stop_all(StreamConnectionStatus::Disabled);
        assert_eq!(rt_stream.pending_notice_count_for_test(), 0);

        let env = RealtimeTestEnv::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env.spawn_with(&rt, |_| {}).await;
        handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        wait_for(
            "traffic connection before stop registered",
            Duration::from_secs(3),
            || !ws.conns_for("/traffic").is_empty(),
        )
        .await;
        let conns_before_stop = ws.conns_for("/traffic").len();
        let conns = ws.conns_for("/traffic");
        let tx = conns.last().unwrap().clone();
        tx.send(WsControl::CloseNow).unwrap();
        drop(tx);
        wait_for(
            "traffic stream reports reconnecting",
            Duration::from_secs(2),
            || {
                matches!(
                    handle.traffic_snapshot().status,
                    StreamConnectionStatus::Reconnecting { .. }
                )
            },
        )
        .await;
        handle.stop_stream(StreamKind::Traffic).await.unwrap();
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Disabled
        );
        assert_condition_never(
            "stopped stream must not reconnect",
            Duration::from_millis(1400),
            || {
                let snap = handle.snapshot();
                ws.conns_for("/traffic").len() > conns_before_stop
                    || snap.streams.traffic.status != StreamConnectionStatus::Disabled
                    || snap.streams.traffic.enabled
                    || handle.traffic_snapshot().status != StreamConnectionStatus::Disabled
            },
        )
        .await;
        handle.shutdown().await.unwrap();
    });
}

#[test]
fn failed_exit_recovery_restores_enabled_live_streams() {
    run_rt(|rt| async move {
        let ws = WsTestServer::spawn(REALTIME_TEST_SECRET, false).await;
        let env = RealtimeTestEnv::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env.spawn_with(&rt, |_| {}).await;

        handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Connected
        );

        handle.set_system_proxy(true).await.unwrap();
        {
            let mut external = env.sysproxy.current.lock().unwrap().clone();
            external.proxy_server = Some(RegistryValue::RegSz("10.9.8.7:3128".into()));
            *env.sysproxy.current.lock().unwrap() = external;
        }
        let failed = handle.shutdown().await.unwrap();
        assert!(!failed.clean_exit);
        assert_eq!(handle.snapshot().phase, ActorPhase::Ready);

        env.core.set_running(Uuid::new_v4(), true);
        wait_for(
            "enabled traffic stream reconnects after failed-exit recovery",
            Duration::from_secs(5),
            || {
                handle.snapshot().streams.traffic.status == StreamConnectionStatus::Connected
                    && handle.snapshot().streams.traffic.enabled
            },
        )
        .await;

        let _ = handle.force_shutdown().await.unwrap();
    });
}

#[test]
fn idle_log_pump_produces_zero_watch_changes_over_500ms() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        let ws = WsTestServer::spawn(REALTIME_TEST_SECRET, false).await;
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env.spawn_with(&rt, |_opts| {}).await;

        handle
            .start_stream(StreamKind::Logs, Some(LogLevel::Info))
            .await
            .unwrap();
        wait_for("logs connection registered", Duration::from_secs(3), || {
            !ws.conns_for("/logs").is_empty()
        })
        .await;
        let l_tx = ws.conns_for("/logs").pop().unwrap();
        for i in 0..3u32 {
            ws_send(
                &l_tx,
                format!("{{\"type\":\"info\",\"payload\":\"idle-probe-{i}\"}}"),
            )
            .await;
        }
        wait_for("3 log entries flushed", Duration::from_secs(3), || {
            handle.logs_snapshot().received_total >= 3 && handle.logs_snapshot().entries.len() == 3
        })
        .await;

        let mut logs_rx = handle.subscribe_logs();
        assert_eq!(logs_rx.borrow_and_update().received_total, 3);
        assert!(!logs_rx.has_changed().unwrap());

        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !logs_rx.has_changed().unwrap(),
            "idle log pump must not emit watch updates during a quiet 500ms window"
        );
        assert_eq!(logs_rx.borrow().entries.len(), 3);

        handle.clear_logs().await.unwrap();
        wait_for(
            "clear_logs publishes emptied snapshot",
            Duration::from_secs(2),
            || handle.logs_snapshot().entries.is_empty(),
        )
        .await;

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn manual_stream_handshake_cancelled_immediately_on_stop_stream_and_slot_released() {
    run_rt(|rt| async move {
        let stalled = StalledHandshakeServer::spawn().await;
        let real_ws = WsTestServer::spawn(REALTIME_TEST_SECRET, false).await;
        let env = RealtimeTestEnv::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(stalled.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.stream_options.handshake_timeout = Duration::from_secs(30);
            })
            .await;

        let h1 = handle.clone();
        let start1 = tokio::spawn(async move { h1.start_stream(StreamKind::Traffic, None).await });
        tokio::time::timeout(Duration::from_secs(3), stalled.request_read.notified())
            .await
            .expect("server received WS handshake bytes (in-flight handshake)");
        assert_eq!(
            stalled.accepted.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        tokio::time::timeout(
            Duration::from_millis(800),
            handle.stop_stream(StreamKind::Traffic),
        )
        .await
        .expect("stop_stream completes promptly")
        .unwrap();
        let res1 = tokio::time::timeout(Duration::from_millis(800), start1)
            .await
            .expect("in-flight start_stream resolved promptly after stop_stream")
            .unwrap();
        assert!(
            res1.is_err(),
            "cancelled manual handshake must not return Ok success"
        );
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Disabled
        );

        env.core.shared.lock().unwrap().ws_port = Some(real_ws.port);
        let second = tokio::time::timeout(
            Duration::from_secs(3),
            handle.start_stream(StreamKind::Traffic, None),
        )
        .await
        .expect("subsequent start_stream must not queue behind cancelled stalled slot")
        .expect("subsequent start_stream succeeds on healthy server");
        assert_eq!(second.status, StreamConnectionStatus::Connected);

        assert!(handle.shutdown().await.unwrap().clean_exit);
        stalled.task.abort();
    });
}

#[test]
fn manual_stream_handshake_cancelled_on_core_generation_change() {
    run_rt(|rt| async move {
        let stalled = StalledHandshakeServer::spawn().await;
        let real_ws = WsTestServer::spawn(REALTIME_TEST_SECRET, false).await;
        let env = RealtimeTestEnv::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(stalled.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.stream_options.handshake_timeout = Duration::from_secs(30);
            })
            .await;

        let h1 = handle.clone();
        let start1 = tokio::spawn(async move { h1.start_stream(StreamKind::Memory, None).await });
        tokio::time::timeout(Duration::from_secs(3), stalled.request_read.notified())
            .await
            .expect("stalled handshake request reached server");

        env.core.shared.lock().unwrap().ws_port = Some(real_ws.port);
        env.core.set_running(Uuid::new_v4(), true);

        let res1 = tokio::time::timeout(Duration::from_secs(2), start1)
            .await
            .expect("generation change cancels stalled manual handshake promptly")
            .unwrap();
        assert!(
            res1.is_err(),
            "stale-generation manual handshake must not succeed"
        );

        let mem_summary = handle
            .start_stream(StreamKind::Memory, None)
            .await
            .expect("slot released after generation-change cancellation");
        assert_eq!(mem_summary.status, StreamConnectionStatus::Connected);

        assert!(handle.shutdown().await.unwrap().clean_exit);
        stalled.task.abort();
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poll_timer_local_stop_failure_with_live_pid_never_adopts_service_or_leaves_proxy_on() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.service_poll_interval = Duration::from_millis(30);
    opts.host_switch_timeout = Duration::from_millis(120);
    let handle = spawn_opts(opts).await;

    let local_initial = handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Applied
    );
    let local_pid = local_initial.pid.unwrap();

    // Service core starts/recovers externally while local core is live; local stop cannot kill local.
    let cmd = service_start_cmd_fixture(&paths, Uuid::new_v4(), 11);
    service.seed_running(&cmd);
    {
        let mut l = local.local.lock().unwrap();
        l.fail_stops = u64::MAX;
        l.stop_failure_state = StopFailureKind::Crashed;
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let snap = loop {
        let snap = handle.snapshot();
        let ready = snap.active_host == HostKind::Local
            && snap.core.state == crate::CoreLifecycleState::Crashed
            && snap.core.pid == Some(local_pid)
            && snap.service.state == crate::CoreLifecycleState::Running
            && snap.service.connected
            && !snap.tun.active
            && snap
                .recoverable_error
                .as_ref()
                .is_some_and(|e| e.recoverable && e.message.contains("unconfirmed"))
            && snap.system_proxy.ownership == crate::SystemProxyOwnership::Unowned
            && local.local.lock().unwrap().stop_calls > 1;
        if ready || tokio::time::Instant::now() >= deadline {
            break snap;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        snap.active_host,
        HostKind::Local,
        "must not claim service adoption"
    );
    assert_eq!(snap.core.state, crate::CoreLifecycleState::Crashed);
    assert_eq!(
        snap.core.pid,
        Some(local_pid),
        "live local PID must stay visible"
    );
    assert_eq!(snap.service.state, crate::CoreLifecycleState::Running);
    assert!(
        snap.service.connected,
        "service status may be observed without adopting"
    );
    assert!(!snap.tun.active);
    assert!(
        snap.recoverable_error
            .as_ref()
            .is_some_and(|e| e.recoverable)
    );
    assert!(
        snap.recoverable_error
            .as_ref()
            .unwrap()
            .message
            .contains("unconfirmed")
    );
    assert_eq!(
        snap.system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned,
        "owned proxy must be taken off when adoption is refused"
    );
    assert_ne!(
        world.lock().unwrap().proxy.proxy_enable,
        Some(RegistryValue::Dword(1))
    );
    assert!(local.local.lock().unwrap().stop_calls > 1);
    assert_eq!(
        sim.lock().unwrap().start_count,
        0,
        "UI must not start another service core"
    );
    assert!(handle.start_core().await.is_err());
    assert!(handle.set_system_proxy(true).await.is_err());
    assert!(!world.lock().unwrap().double_core || local.local.lock().unwrap().status.pid.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn internal_sysproxy_sync_live_checks_desired_running_and_allows_stopped_service() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();

    // Live service has desired_running=true pending recovery while cached status is Stopped.
    {
        let mut s = sim.lock().unwrap();
        s.status.state = ServiceCoreState::Stopped;
        s.status.pid = None;
        s.status.desired_running = true;
    }
    handle.set_mode(crate::ProxyMode::Global).await.unwrap();
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(world.lock().unwrap().proxy.proxy_server.is_none());
    assert!(
        !SettingsStore::from_paths(paths.clone())
            .load()
            .unwrap()
            .system_proxy_enabled
    );
    assert_eq!(
        handle.snapshot().recoverable_error.as_ref().map(|e| e.kind),
        Some(AppErrorKind::TunSystemProxyConflict)
    );

    // Positive control: live service confirmed Stopped/desired=false allows ordinary sync again.
    {
        let mut s = sim.lock().unwrap();
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
    }
    handle.set_system_proxy(true).await.unwrap();
    handle
        .update_settings(SettingsPatch {
            system_proxy_bypass: Some("127.0.0.1".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Applied
    );
    assert!(handle.snapshot().settings.system_proxy_enabled);
}
