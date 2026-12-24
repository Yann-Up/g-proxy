use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use gpui_proxy_app_service::{
    AppActor, AppActorOptions, AppError, AppErrorKind, AppPaths, AppRuntime, CommandOutcome,
    CoreLifecycleState, NotificationLevel, ProxyMode, SelectionResult, SettingsPatch,
    ShutdownReport,
};

use crate::ui::{
    ExitResolution, NodeSelectionState, SettingsPatchOrigin, accessible_delay_label, format_bytes,
    overview_delay_presentation, resolve_exit_report, resolve_settings_save, validate_http_url,
    validate_port, validate_subscription_url,
};

#[test]
fn subscription_url_validation_accepts_http_and_https_only() {
    assert!(validate_subscription_url("http://127.0.0.1:8080/sub").is_ok());
    assert!(validate_subscription_url("  https://example.com/subscription  ").is_ok());
    assert_eq!(validate_subscription_url("").unwrap_err(), "请输入订阅地址");
    assert!(validate_subscription_url("ftp://example.com/sub").is_err());
    assert!(validate_subscription_url("not-a-url").is_err());
    assert!(validate_subscription_url("https://").is_err());
    assert!(validate_subscription_url("https://exa mple.com/sub").is_err());
    assert!(validate_subscription_url("https://example.com:99999/sub").is_err());
}

#[test]
fn validation_errors_never_echo_input_or_query_tokens() {
    let secret_marker = "fixture-secret-token-987654";
    let input = format!("https://user:{secret_marker}@example.com:99999/sub?token={secret_marker}");
    let err = validate_subscription_url(&input).unwrap_err();
    assert!(!err.contains(secret_marker));
    assert!(!err.contains("user:"));
}

#[test]
fn port_and_http_url_validation_boundaries() {
    assert_eq!(validate_port("7890"), Ok(7890));
    assert_eq!(validate_port("65535"), Ok(65535));
    assert!(validate_port("0").is_err());
    assert!(validate_port("65536").is_err());
    assert!(validate_port("-1").is_err());
    assert!(validate_port("abc").is_err());
    assert!(validate_port("").is_err());
    assert!(validate_http_url("http://localhost:8080/health").is_ok());
    assert!(validate_http_url("socks5://127.0.0.1:1080").is_err());
}

#[test]
fn byte_formatting_is_readable_and_bounded() {
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(2048), "2.0 KB");
    assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
    assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.0 GB");
}

struct FixtureServer {
    url: String,
    port: u16,
    stop: Arc<AtomicBool>,
    fail_next: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

const FIXTURE_YAML: &str = r#"proxies:
  - name: "Fixture-Node-A"
    type: http
    server: 127.0.0.1
    port: 18081
  - name: "Fixture-Node-B"
    type: http
    server: 127.0.0.1
    port: 18082
proxy-groups:
  - name: "FixtureGroup"
    type: select
    proxies:
      - Fixture-Node-A
      - Fixture-Node-B
      - DIRECT
rules:
  - "MATCH,FixtureGroup"
"#;

impl FixtureServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture http server");
        let port = listener.local_addr().unwrap().port();
        listener
            .set_nonblocking(true)
            .expect("set fixture server nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let fail_next = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let fail_thread = fail_next.clone();
        let handle = std::thread::Builder::new()
            .name("fixture-subscription-server".to_owned())
            .spawn(move || {
                while !stop_thread.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let mut buf = [0u8; 8192];
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut read_total = 0usize;
                            loop {
                                match stream.read(&mut buf[read_total..]) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        read_total += n;
                                        if read_total >= 4
                                            || buf[..read_total].windows(4).any(|w| w == b"\r\n\r\n")
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            let fail = fail_thread.swap(false, Ordering::SeqCst);
                            let (status, body) = if fail {
                                ("503 Service Unavailable", "fixture temporary failure")
                            } else {
                                ("200 OK", FIXTURE_YAML)
                            };
                            let response = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\nsubscription-userinfo: upload=1048576; download=2097152; total=10737418240; expire=1893456000\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
            .expect("spawn fixture server thread");
        Self {
            url: format!("http://127.0.0.1:{port}/subscription?token=fixture-redaction-check"),
            port,
            stop,
            fail_next,
            handle: Some(handle),
        }
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn temp_home(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    std::env::temp_dir().join(format!("gpui-proxy-{label}-{}-{nanos}", std::process::id()))
}

fn free_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<_> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind free port"))
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect()
}

fn pinned_core_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("GPUI_PROXY_TEST_CORE")
        .map(PathBuf::from)
        .filter(|p| p.exists())
    {
        return Some(path);
    }
    let candidate =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../resources/core/mihomo.exe");
    candidate.exists().then_some(candidate)
}

#[test]
fn app_actor_profile_proxy_settings_and_shutdown_integration() {
    let runtime = AppRuntime::new(4).expect("create tokio runtime");
    let handle = runtime.handle();
    let home = temp_home("live-ui-it");
    let server = FixtureServer::start();
    let core_path = pinned_core_path();

    handle.tokio_handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(120), async {
            let ports = free_ports(3);
            let (mixed_port, controller_port, delay_node_a) = (ports[0], ports[1], ports[2]);
            let mut options = AppActorOptions::default();
            options.paths = Some(AppPaths::new(&home));
            options.core_path = core_path.clone();
            options.auto_recover_on_start = false;
            let actor = AppActor::spawn(&handle, options).expect("spawn AppActor");
            actor.recover_startup().await.expect("recover startup");

            let patch = SettingsPatch {
                mixed_port: Some(mixed_port),
                controller_port: Some(controller_port),
                test_timeout_ms: Some(1000),
                ..Default::default()
            };
            let settings = actor
                .update_settings(patch)
                .await
                .expect("persist isolated ports");
            assert_eq!(settings.mixed_port, mixed_port);

            let bad_local = actor.add_subscription("not-a-valid-url", None, true).await;
            assert!(bad_local.is_err());

            let marker = "fixture-redaction-check";
            let unreachable = actor
                .add_subscription(
                    format!("http://127.0.0.1:{delay_node_a}/sub?token={marker}"),
                    None,
                    false,
                )
                .await;
            let err = unreachable.expect_err("unreachable subscription should fail");
            assert_eq!(err.kind, AppErrorKind::ProfileDownload);
            assert!(!err.message.contains(marker), "error leaked query token");
            assert!(
                !err.message.contains("token="),
                "error leaked query parameter"
            );
            assert!(actor.snapshot().profiles.profiles.is_empty());

            let added = actor
                .add_subscription(
                    server.url.clone(),
                    Some("本地回环测试订阅".to_owned()),
                    true,
                )
                .await
                .expect("add fixture subscription");
            assert!(added.applied);
            assert!(added.imported_count >= 1);
            {
                let snap = actor.snapshot();
                let profile = snap.profiles.active_profile().expect("active profile");
                assert_eq!(profile.name, "本地回环测试订阅");
                let expected_display = format!("http://127.0.0.1:{}/<redacted>", server.port);
                assert_eq!(
                    profile.url_display.as_deref(),
                    Some(expected_display.as_str())
                );
                let info = profile.userinfo.expect("userinfo parsed from header");
                assert_eq!(info.download, 2_097_152);
            }

            let revision_before_failed_refresh = actor
                .snapshot()
                .profiles
                .active_profile()
                .and_then(|profile| profile.active_revision.clone())
                .expect("profile had committed revision before refresh");
            server.fail_next.store(true, Ordering::SeqCst);
            let failed_refresh = actor.refresh_subscription(&added.profile_id).await;
            let refresh_err = failed_refresh.expect_err("injected 503 refresh must fail");
            assert!(!refresh_err.message.contains("fixture-redaction-check"));
            let after_failed_refresh = actor.snapshot();
            let profile_after_failure = after_failed_refresh
                .profiles
                .active_profile()
                .expect("failed refresh keeps active profile");
            assert_eq!(profile_after_failure.id, added.profile_id);
            assert_eq!(
                profile_after_failure.active_revision.as_deref(),
                Some(revision_before_failed_refresh.as_str()),
                "failed refresh must not advance active revision"
            );
            assert!(profile_after_failure.userinfo.is_some());

            let recovered = actor
                .refresh_subscription(&added.profile_id)
                .await
                .expect("successful refresh recovers after transient 503");
            assert_eq!(recovered.profile_id, added.profile_id);
            assert!(recovered.imported_count >= 1);
            assert_eq!(recovered.skipped_count, 0);
            let snap_after_recovery = actor.snapshot();
            let profile_after_recovery = snap_after_recovery
                .profiles
                .active_profile()
                .expect("active profile still present after recovered refresh");
            assert_eq!(profile_after_recovery.id, added.profile_id);
            assert!(profile_after_recovery.active_revision.is_some());
            let info_after_recovery = profile_after_recovery
                .userinfo
                .expect("userinfo metadata restored on recovered refresh");
            assert_eq!(info_after_recovery.download, 2_097_152);

            if let Some(core_bin) = &core_path {
                assert!(core_bin.exists());
                let mut status = actor.start_core().await.expect("start pinned mihomo");
                for _ in 0..40 {
                    if status.is_running() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    status = actor.snapshot().core;
                }
                assert!(
                    status.is_running(),
                    "core did not reach Running: {:?}",
                    status.state
                );
                assert_eq!(status.mixed_port, Some(mixed_port));

                let snap = actor.snapshot();
                assert!(snap.proxies.core_generation.is_some());
                assert!(
                    snap.proxies.groups.iter().any(|g| g.name == "FixtureGroup"),
                    "expected FixtureGroup in {:?}",
                    snap.proxies
                        .groups
                        .iter()
                        .map(|g| &g.name)
                        .collect::<Vec<_>>()
                );
                assert!(snap.proxies.find_node("Fixture-Node-A").is_some());

                let selected = actor
                    .select_node("FixtureGroup", "Fixture-Node-B")
                    .await
                    .expect("select fixture node B");
                assert_eq!(selected.node, "Fixture-Node-B");
                let after_select = actor.snapshot();
                assert_eq!(
                    after_select
                        .proxies
                        .find_group("FixtureGroup")
                        .and_then(|g| g.selected.as_deref()),
                    Some("Fixture-Node-B")
                );

                let _ = actor
                    .test_node_delay("Fixture-Node-A", None, Some(800))
                    .await;
                let _ = actor
                    .test_group_delay("FixtureGroup", None, Some(800))
                    .await;

                actor
                    .set_mode(ProxyMode::Global)
                    .await
                    .expect("switch to global mode");
                assert_eq!(actor.snapshot().settings.mode, ProxyMode::Global);
                actor
                    .set_mode(ProxyMode::Rule)
                    .await
                    .expect("switch back to rule mode");
            } else {
                eprintln!("SKIP core-dependent steps: pinned mihomo.exe not found");
            }

            actor
                .update_settings(SettingsPatch {
                    close_to_tray: Some(false),
                    auto_update_subscriptions: Some(false),
                    log_level: Some("info".to_owned()),
                    ..Default::default()
                })
                .await
                .expect("update non-network settings");
            assert!(!actor.snapshot().settings.close_to_tray);
            assert!(!actor.snapshot().settings.auto_update_subscriptions);

            actor
                .delete_subscription(&added.profile_id)
                .await
                .expect("delete fixture profile");
            assert!(actor.snapshot().profiles.profiles.is_empty());

            let report = actor.shutdown().await.expect("graceful shutdown");
            assert!(report.clean_exit, "unclean shutdown report: {report:?}");
            assert_eq!(actor.snapshot().core.state, CoreLifecycleState::Stopped);
        })
        .await
        .expect("integration test timed out");
    });

    drop(server);
    drop(runtime);
    let _ = fs::remove_dir_all(&home);
}

fn unclean_report() -> ShutdownReport {
    ShutdownReport {
        core_stopped: true,
        sysproxy_restored: false,
        clean_exit: false,
        errors: vec![AppError::new(
            AppErrorKind::SystemProxyExternalModified,
            "external system proxy change preserved",
        )],
    }
}

#[test]
fn unclean_forced_exit_is_terminal_while_unclean_normal_exit_can_retry() {
    let forced = resolve_exit_report(true, Ok(unclean_report()));
    assert_eq!(forced, ExitResolution::Quit { clean_exit: false });

    match resolve_exit_report(false, Ok(unclean_report())) {
        ExitResolution::KeepOpen { status } => {
            assert!(status.contains("重试安全退出"));
        }
        ExitResolution::Quit { .. } => {
            panic!("unclean normal shutdown must keep window open for retry")
        }
    }

    assert_eq!(
        resolve_exit_report(
            true,
            Err(AppError::new(AppErrorKind::ActorClosed, "closed"))
        ),
        ExitResolution::KeepOpen {
            status: "退出清理请求失败：closed（可重试安全退出）".to_owned()
        }
    );
}

#[test]
fn actor_force_shutdown_is_terminal_and_cached_in_real_actor() {
    let runtime = AppRuntime::new(2).expect("runtime for force shutdown test");
    let handle = runtime.handle();
    let home = temp_home("force-exit");
    handle.tokio_handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut options = AppActorOptions::default();
            options.paths = Some(AppPaths::new(&home));
            let actor = AppActor::spawn(&handle, options).expect("spawn actor");
            let first = actor.force_shutdown().await.expect("first force shutdown");
            assert_eq!(
                resolve_exit_report(true, Ok(first.clone())),
                ExitResolution::Quit {
                    clean_exit: first.clean_exit
                }
            );
            let second = actor
                .force_shutdown()
                .await
                .expect("second force shutdown returns cached report");
            assert_eq!(first, second);
        })
        .await
        .expect("force shutdown timed out");
    });
    drop(runtime);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn settings_completion_preserves_unrelated_dirty_form_and_newer_input() {
    let pref_while_dirty = resolve_settings_save(SettingsPatchOrigin::Preference, None, 4, true);
    assert!(pref_while_dirty.next_dirty);
    assert!(!pref_while_dirty.sync_inputs);

    let form_typed_after_submit =
        resolve_settings_save(SettingsPatchOrigin::Form, Some(4), 5, true);
    assert!(form_typed_after_submit.next_dirty);
    assert!(!form_typed_after_submit.sync_inputs);

    let form_untouched_since_submit =
        resolve_settings_save(SettingsPatchOrigin::Form, Some(4), 4, true);
    assert!(!form_untouched_since_submit.next_dirty);
    assert!(form_untouched_since_submit.sync_inputs);
    assert_eq!(
        form_untouched_since_submit.level,
        NotificationLevel::Success
    );
}

fn selected_outcome(
    group: &str,
    node: &str,
    seq: u64,
    generation: &str,
) -> Result<CommandOutcome, AppError> {
    Ok(CommandOutcome::NodeSelected(SelectionResult {
        group: group.to_owned(),
        node: node.to_owned(),
        selection_seq: seq,
        core_generation: generation.to_owned(),
    }))
}

#[test]
fn superseded_selection_failure_does_not_pollute_latest_success_in_any_order() {
    for reverse_order in [false, true] {
        let generation = Some("gen-1".to_owned());
        let mut state = NodeSelectionState::default();
        state.begin("Proxy", 1, "Node-A", generation.clone());
        state.begin("Proxy", 2, "Node-B", generation.clone());

        let (first_result, second_result) = (
            Err(AppError::new(
                AppErrorKind::SelectionFailed,
                "fixture selection A failed",
            )),
            selected_outcome("Proxy", "Node-B", 2, "gen-1"),
        );

        if reverse_order {
            let b_notice = state
                .complete("Proxy", 2, &generation, "Node-B", second_result)
                .expect("B completion is latest and applied");
            assert_eq!(b_notice.level, NotificationLevel::Success);
            assert!(b_notice.action_error.is_none());
            let stale_a = state.complete("Proxy", 1, &generation, "Node-A", first_result);
            assert!(
                stale_a.is_none(),
                "late failing A must be ignored after B succeeded"
            );
        } else {
            let stale_a = state.complete("Proxy", 1, &generation, "Node-A", first_result);
            assert!(stale_a.is_none(), "superseded A failure must be ignored");
            assert!(state.action_error.is_none());
            assert!(
                state.has_optimistic("Proxy"),
                "B optimistic selection retained"
            );
            let b_notice = state
                .complete("Proxy", 2, &generation, "Node-B", second_result)
                .expect("B completion applied after ignored A");
            assert!(b_notice.action_error.is_none());
        }

        assert!(state.action_error.is_none());
        assert!(!state.has_optimistic("Proxy"));
    }
}

#[test]
fn latest_selection_success_clears_prior_error_and_ignores_old_generation() {
    let gen1 = Some("gen-1".to_owned());
    let mut state = NodeSelectionState::default();
    state.begin("Proxy", 1, "Node-A", gen1.clone());
    let err_notice = state
        .complete(
            "Proxy",
            1,
            &gen1,
            "Node-A",
            Err(AppError::new(
                AppErrorKind::SelectionFailed,
                "fixture A error",
            )),
        )
        .expect("current A failure reported");
    assert!(state.action_error.is_some());
    assert!(err_notice.action_error.is_some());

    state.begin("Proxy", 2, "Node-B", gen1.clone());
    assert!(
        state.action_error.is_none(),
        "newer attempt clears stale error"
    );
    let gen2 = Some("gen-2".to_owned());
    let stale_gen = state.complete(
        "Proxy",
        2,
        &gen2,
        "Node-B",
        selected_outcome("Proxy", "Node-B", 2, "gen-1"),
    );
    assert!(
        stale_gen.is_none(),
        "completion from superseded core generation ignored"
    );

    let mut state2 = NodeSelectionState::default();
    state2.begin("Proxy", 3, "Node-B", gen1.clone());
    let ok_notice = state2
        .complete(
            "Proxy",
            3,
            &gen1,
            "Node-B",
            selected_outcome("Proxy", "Node-B", 3, "gen-1"),
        )
        .expect("matching generation success applied");
    assert!(ok_notice.action_error.is_none());
}

#[test]
fn accessible_delay_label_reports_timeout_for_tested_timeout_node() {
    assert_eq!(accessible_delay_label(None, true), "超时");
    assert_eq!(accessible_delay_label(None, false), "未测速");
    assert_eq!(accessible_delay_label(Some(42), true), "42 毫秒");
}

#[test]
fn selected_overview_distinguishes_tested_timeout_from_untested() {
    let timeout = overview_delay_presentation(None, true);
    assert_eq!(timeout.caption, "超时");
    assert_ne!(timeout.caption, "尚未测速");

    let untested = overview_delay_presentation(None, false);
    assert_eq!(untested.caption, "尚未测速");
    assert_ne!(timeout.color, untested.color);

    let measured = overview_delay_presentation(Some(68), true);
    assert_eq!(measured.value, "68");
    assert_eq!(measured.caption, "ms 延迟");
}
