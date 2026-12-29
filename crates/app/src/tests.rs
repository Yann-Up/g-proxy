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

use crate::state::busy::BusyOp;
use crate::state::exit::{ExitResolution, apply_visibility_flags, resolve_exit_report};
use crate::state::formatting::{
    accessible_delay_label, format_bytes, overview_delay_presentation,
    resolve_notification_message, sanitize_user_message, validate_http_url, validate_port,
    validate_subscription_url,
};
use crate::state::selection::NodeSelectionState;
use crate::state::{SettingsPatchOrigin, resolve_settings_save};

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

fn extract_fn_body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("find function signature");
    let brace = source[start..]
        .find('{')
        .map(|i| start + i)
        .expect("find body open");
    let mut depth = 0usize;
    for (idx, ch) in source[brace..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[brace..brace + idx + 1];
                }
            }
            _ => {}
        }
    }
    panic!("unclosed function body for {signature}");
}

#[test]
fn tray_toggle_visibility_pauses_and_resumes_polling() {
    let mut paused = false;
    apply_visibility_flags(false, &mut paused, true);
    assert!(paused, "tray toggle hide must pause visibility polling");

    apply_visibility_flags(true, &mut paused, false);
    assert!(!paused, "tray toggle show must resume visibility polling");

    apply_visibility_flags(false, &mut paused, false);
    assert!(
        !paused,
        "non-tray minimize visibility note must not permanently pause polling"
    );

    apply_visibility_flags(false, &mut paused, true);
    assert!(paused);
    apply_visibility_flags(true, &mut paused, false);
    assert!(!paused);

    let main_src = [include_str!("main.rs"), include_str!("bootstrap.rs")].concat();
    let toggle_start = main_src
        .find("UiEvent::ToggleWindow =>")
        .expect("toggle window branch");
    let toggle_end = main_src[toggle_start..]
        .find("UiEvent::ExitRequested =>")
        .map(|i| toggle_start + i)
        .expect("exit requested branch");
    let toggle_branch = &main_src[toggle_start..toggle_end];
    assert!(toggle_branch.contains("destroy_window_to_tray"));
    assert!(toggle_branch.contains("open_or_show_window"));
    assert!(main_src.contains("view.note_window_visibility_changed(true, cx)"));
    assert!(main_src.contains("view.note_window_hidden_to_tray(cx)"));
    assert!(main_src.contains("window.remove_window()"));

    let p2_views_src = include_str!("state/exit.rs");
    let hide_body = extract_fn_body(p2_views_src, "fn note_window_hidden_to_tray(");
    assert!(hide_body.contains("self.set_window_visibility(false, true, cx)"));
    let vis_body = extract_fn_body(p2_views_src, "fn set_window_visibility(");
    assert!(vis_body.contains("if hidden_to_tray"));
    assert!(vis_body.contains("actor.stop_stream(kind)"));
    let normal_body = extract_fn_body(p2_views_src, "fn note_window_visibility_changed(");
    assert!(normal_body.contains("self.set_window_visibility(visible, false, cx)"));
}

#[test]
fn snapshot_notification_sanitizes_before_status_log_and_toast() {
    let note = gpui_proxy_app_service::AppNotification {
        seq: 11,
        operation_id: None,
        op_seq: None,
        level: NotificationLevel::Error,
        message:
            "host_switch 提交失败（AppActor ShellExecuteExW runas / Core / IPC，通知 actor 写入）：错误码 1460 pid=4321"
                .to_owned(),
        error_kind: None,
        profile_id: None,
    };
    let (seq, level, message) =
        resolve_notification_message(&note, 10).expect("new notification is resolved");
    assert_eq!(seq, 11);
    assert_eq!(level, NotificationLevel::Error);
    for forbidden in [
        "host_switch",
        "AppActor",
        "ShellExecuteExW",
        "runas",
        "Core",
        "IPC",
        "actor",
    ] {
        assert!(
            !message.contains(forbidden),
            "sanitized notification still leaks {forbidden}: {message}"
        );
    }
    assert!(message.contains("宿主切换保护记录"));
    assert!(message.contains("错误码 1460"));
    assert!(message.contains("pid=4321"));
    assert!(resolve_notification_message(&note, 11).is_none());

    let clean = "订阅更新完成：导入 12 个节点".to_owned();
    assert_eq!(sanitize_user_message(clean.clone()), clean);

    let ui_src = include_str!("state/sync.rs");
    let apply_body = extract_fn_body(ui_src, "pub(crate) fn apply_snapshot(");
    let start = apply_body
        .find("if let Some(note) = &snapshot.last_notification")
        .expect("notification block start");
    let end = apply_body[start..]
        .find("self.tray.update_state(")
        .map(|i| start + i)
        .expect("notification block end");
    let block = &apply_body[start..end];
    assert!(
        block.contains("resolve_notification_message(note, self.lifecycle.last_notification_seq)")
    );
    assert!(block.contains("self.shell.status = message.clone()"));
    assert!(block.contains("self.push_log(log_level_tag(level), message.clone())"));
    assert!(block.contains("self.push_toast(level, message, cx)"));
    assert!(!block.contains("note.message.clone()"));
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
    assert_eq!(format_bytes(2 * 1024 * 1024 * 1024 * 1024), "2.0 TB");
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
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut read_total = 0usize;
                            loop {
                                match stream.read(&mut buf[read_total..]) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        read_total += n;
                                        if read_total >= buf.len()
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
    long_temp_root().join(format!("gpui-proxy-{label}-{}-{nanos}", std::process::id()))
}

fn long_temp_root() -> PathBuf {
    let resolved = std::fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp dir");
    let text = resolved.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with(r"UNC\") => PathBuf::from(rest),
        _ => resolved,
    }
}

fn free_ports(count: usize) -> Vec<u16> {
    let mut bound: Vec<(TcpListener, std::net::UdpSocket)> = Vec::with_capacity(count);
    let max_attempts = count.saturating_mul(256).max(256);
    let mut attempts = 0;
    while bound.len() < count {
        attempts += 1;
        assert!(
            attempts <= max_attempts,
            "unable to allocate {count} ports free on both TCP and UDP"
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind free TCP port");
        let port = listener.local_addr().unwrap().port();
        if let Ok(udp) = std::net::UdpSocket::bind(("0.0.0.0", port)) {
            bound.push((listener, udp));
        }
    }
    bound
        .into_iter()
        .map(|(listener, _udp)| listener.local_addr().unwrap().port())
        .collect()
}

fn pinned_core_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("GPUI_PROXY_TEST_CORE")
        .map(PathBuf::from)
        .filter(|p| p.exists())
    {
        return Some(path);
    }
    let candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .join("resources/core/mihomo.exe");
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
            options.download_options.allow_private_addresses = true;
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
    assert_eq!(timeout.badge_label, "超时");
    assert_ne!(timeout.caption, "尚未测速");

    let untested = overview_delay_presentation(None, false);
    assert_eq!(untested.caption, "尚未测速");
    assert_eq!(untested.badge_label, "未测");
    assert_eq!(untested.quality_percent, 0);
    assert_ne!(timeout.color, untested.color);

    let fast = overview_delay_presentation(Some(68), true);
    assert_eq!(fast.value, "68");
    assert_eq!(fast.unit, "ms");
    assert_eq!(fast.caption, "ms 延迟");
    assert_eq!(fast.badge_label, "极速");

    let good = overview_delay_presentation(Some(210), true);
    assert_eq!(good.badge_label, "良好");
    assert_ne!(good.color, fast.color);

    let slow = overview_delay_presentation(Some(1512), true);
    assert_eq!(slow.value, "1512");
    assert_eq!(slow.badge_label, "较慢");
    assert_ne!(slow.color, fast.color);
    assert!(slow.quality_percent < good.quality_percent);
}

use std::sync::Mutex;
use std::time::Instant;

use gpui_proxy_app_service::{
    ConnectionEntry, LogLevel, LogLine, MAX_LOG_ENTRIES, RuleEntry, StreamConnectionStatus,
    StreamKind, TRAFFIC_SAMPLE_CAPACITY,
};
use gpui_proxy_platform::autolaunch::AutoLaunchBackend;
use gpui_proxy_platform::deeplink::DeepLinkBackend;
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyField, ProxySnapshot, RegistryValue};

use core_manager::preview_share_links;

use crate::pages::connections::model::{
    ConnectionNetworkFilter, ConnectionSort, filter_sort_connections, is_ai_terminal_process,
    reconcile_connection_selection,
};
use crate::pages::connections::traffic_chart::{
    chart_max_y, series_points, traffic_stats, traffic_window_samples,
};
use crate::pages::logs::model::{
    LogLevelFilter, filter_log_indices, log_drop_stats_text, log_snapshot_needs_ui_update,
    normalize_log_level,
};
use crate::pages::rules::model::{RuleSort, filter_sort_rules, rule_position};
use crate::test_support::{MemoryAutoLaunchBackend, MemoryDeepLinkBackend, MemoryProxyBackend};

fn fixture_connection(index: usize) -> ConnectionEntry {
    let host = if index.is_multiple_of(7) {
        format!("special-{index}.example.test")
    } else {
        format!("node-{index}.example.test")
    };
    ConnectionEntry {
        id: format!("conn-id-{index:04}"),
        network: if index.is_multiple_of(3) {
            "udp"
        } else {
            "tcp"
        }
        .to_owned(),
        connection_type: "HTTP".to_owned(),
        host,
        destination_ip: format!("127.0.0.{}", (index % 250) + 1),
        destination_port: Some((8000 + index % 1000).to_string()),
        source_ip: "127.0.0.1".to_owned(),
        source_port: Some("53000".to_owned()),
        process: if index.is_multiple_of(2) {
            "chrome.exe"
        } else {
            "curl.exe"
        }
        .to_owned(),
        process_path: String::new(),
        rule: "DomainSuffix".to_owned(),
        rule_payload: "example.test".to_owned(),
        chains: vec!["Fixture-Node-A".to_owned(), "FixtureGroup".to_owned()],
        provider_chains: Vec::new(),
        upload: (index as u64 % 500) * 1024,
        download: (3000 - index as u64) * 1024,
        start: String::new(),
    }
}

#[test]
fn p2_connections_3000_filter_sort_and_selection_retention() {
    let rows: Vec<ConnectionEntry> = (0..3000).map(fixture_connection).collect();

    let start = Instant::now();
    let iterations = 50;
    let mut last_indices = Vec::new();
    for _ in 0..iterations {
        last_indices = filter_sort_connections(
            &rows,
            "",
            "",
            false,
            ConnectionNetworkFilter::All,
            ConnectionSort::Download,
            false,
        );
    }
    let avg_ms = start.elapsed().as_secs_f64() * 1000.0 / iterations as f64;
    println!("P2_3000_FILTER_SORT_AVG_MS={avg_ms:.3}");
    assert_eq!(last_indices.len(), 3000);
    assert!(avg_ms < 25.0, "filter/sort too slow: {avg_ms:.3}ms");
    assert_eq!(last_indices[0], 0, "highest download must sort first");
    assert_eq!(rows[last_indices[0]].id, "conn-id-0000");

    let filtered = filter_sort_connections(
        &rows,
        "special-2100",
        "",
        false,
        ConnectionNetworkFilter::All,
        ConnectionSort::Target,
        true,
    );
    assert_eq!(filtered.len(), 1);
    assert_eq!(rows[filtered[0]].id, "conn-id-2100");

    let tcp_chrome = filter_sort_connections(
        &rows,
        "chrome",
        "",
        false,
        ConnectionNetworkFilter::Tcp,
        ConnectionSort::Upload,
        true,
    );
    assert!(!tcp_chrome.is_empty());
    assert!(
        tcp_chrome.iter().all(
            |&i| rows[i].network == "tcp" && rows[i].process.eq_ignore_ascii_case("chrome.exe")
        )
    );

    let mut selected = Some("conn-id-1500".to_owned());
    let mut reordered = rows.clone();
    reordered.reverse();
    assert!(!reconcile_connection_selection(&mut selected, &reordered));
    assert_eq!(selected.as_deref(), Some("conn-id-1500"));

    let filtered_indices = filter_sort_connections(
        &reordered,
        "conn-id-1500",
        "",
        false,
        ConnectionNetworkFilter::All,
        ConnectionSort::Target,
        true,
    );
    assert_eq!(filtered_indices.len(), 1, "filter by exact id finds row");
    reordered.retain(|r| r.id != "conn-id-1500");
    assert!(reconcile_connection_selection(&mut selected, &reordered));
    assert_eq!(selected, None);
}

#[test]
fn ai_terminal_process_filter_matches_expected_stems_and_avoids_false_positives() {
    let conn_with_process = |id: &str, process: &str, process_path: &str| ConnectionEntry {
        id: id.to_owned(),
        host: "api.anthropic.com".to_owned(),
        destination_ip: "1.2.3.4".to_owned(),
        destination_port: Some("443".to_owned()),
        source_ip: "127.0.0.1".to_owned(),
        source_port: Some("50000".to_owned()),
        network: "tcp".to_owned(),
        connection_type: "HTTPS".to_owned(),
        process: process.to_owned(),
        process_path: process_path.to_owned(),
        rule: "DOMAIN-SUFFIX".to_owned(),
        rule_payload: "anthropic.com".to_owned(),
        chains: vec!["US-AI".to_owned()],
        provider_chains: Vec::new(),
        upload: 100,
        download: 200,
        start: String::new(),
    };

    for matched in [
        conn_with_process("1", "claude.exe", ""),
        conn_with_process("2", "codex-cli.exe", ""),
        conn_with_process("3", "node.exe", ""),
        conn_with_process("4", "python3.12.exe", ""),
        conn_with_process("5", "pwsh.exe", ""),
        conn_with_process("6", "uv.exe", ""),
        conn_with_process(
            "7",
            "",
            r"C:\Users\dev\AppData\Local\Programs\Cursor\Cursor.exe",
        ),
        conn_with_process("8", "ollama_llama_server.exe", ""),
        conn_with_process("9", "mcp-server.exe", ""),
    ] {
        assert!(
            is_ai_terminal_process(&matched),
            "expected match for {:?} / {:?}",
            matched.process,
            matched.process_path
        );
    }

    for rejected in [
        conn_with_process(
            "10",
            "chrome.exe",
            r"C:\Program Files\Google\Chrome\chrome.exe",
        ),
        conn_with_process("11", "msedge.exe", ""),
        conn_with_process("12", "network.exe", ""),
        conn_with_process("13", "highlight.exe", ""),
        conn_with_process("14", "svchost.exe", ""),
        conn_with_process("15", "", ""),
    ] {
        assert!(
            !is_ai_terminal_process(&rejected),
            "unexpected match for {:?} / {:?}",
            rejected.process,
            rejected.process_path
        );
    }

    let rows = vec![
        conn_with_process("a", "chrome.exe", ""),
        conn_with_process("b", "claude.exe", ""),
        conn_with_process("c", "node.exe", ""),
    ];
    let only_ai = filter_sort_connections(
        &rows,
        "",
        "",
        true,
        ConnectionNetworkFilter::All,
        ConnectionSort::Process,
        true,
    );
    assert_eq!(only_ai.len(), 2);
    assert_eq!(rows[only_ai[0]].id, "b");
    assert_eq!(rows[only_ai[1]].id, "c");

    let narrowed = filter_sort_connections(
        &rows,
        "",
        "node",
        true,
        ConnectionNetworkFilter::All,
        ConnectionSort::Process,
        true,
    );
    assert_eq!(narrowed, vec![2]);
}

#[test]
fn clipboard_import_classifier_and_timeout_node_selector_work() {
    use crate::pages::profiles::{ClipboardImportKind, classify_clipboard_import};
    use crate::pages::proxies::delay::timed_out_node_names;
    use gpui_proxy_app_service::{ProxyGroupSnapshot, ProxyNodeSnapshot};

    assert_eq!(classify_clipboard_import("   "), ClipboardImportKind::Empty);
    assert_eq!(
        classify_clipboard_import("https://sub.example.com/clash?token=abc"),
        ClipboardImportKind::SubscriptionUrl("https://sub.example.com/clash?token=abc".to_owned())
    );
    assert_eq!(
        classify_clipboard_import("just plain text without links"),
        ClipboardImportKind::Unrecognized
    );
    let links = "trojan://pass@t.example.com:443#T1\nwireguard://privKey@wg.example.com:51820?publickey=pubKey&address=10.0.0.2/32#WG1";
    match classify_clipboard_import(links) {
        ClipboardImportKind::ShareLinks { count, .. } => assert_eq!(count, 2),
        other => panic!("expected ShareLinks, got {other:?}"),
    }

    let group = ProxyGroupSnapshot {
        name: "Proxy".to_owned(),
        group_type: "Selector".to_owned(),
        selected: Some("HK-01".to_owned()),
        selection_seq: 1,
        nodes: vec![
            ProxyNodeSnapshot {
                name: "HK-01".to_owned(),
                proxy_type: "SS".to_owned(),
                delay_ms: Some(45),
                tested: true,
            },
            ProxyNodeSnapshot {
                name: "US-Timeout".to_owned(),
                proxy_type: "VLESS".to_owned(),
                delay_ms: None,
                tested: true,
            },
            ProxyNodeSnapshot {
                name: "JP-Untested".to_owned(),
                proxy_type: "Trojan".to_owned(),
                delay_ms: None,
                tested: false,
            },
        ],
    };
    assert_eq!(timed_out_node_names(&group), vec!["US-Timeout".to_owned()]);
}

#[test]
fn p2_traffic_window_samples_and_typed_busy_keys() {
    let samples: Vec<(f64, f64)> = (0..400).map(|i| (i as f64, (i * 2) as f64)).collect();
    let window = traffic_window_samples(&samples);
    let capacity = gpui_proxy_app_service::TRAFFIC_SAMPLE_CAPACITY;
    assert_eq!(window.len(), capacity);
    assert_eq!(window[0].0, (400 - capacity) as f64);
    let window_clone = std::sync::Arc::clone(&window);
    assert!(std::sync::Arc::ptr_eq(&window, &window_clone));
    assert!(traffic_window_samples(&[]).is_empty());

    let mut busy = std::collections::BTreeSet::new();
    let profile_a = BusyOp::Profile {
        id: "a".to_owned(),
        kind: crate::state::busy::ProfileActionKind::Refresh,
    };
    let profile_a_delete = BusyOp::Profile {
        id: "a".to_owned(),
        kind: crate::state::busy::ProfileActionKind::Delete,
    };
    let profile_b = BusyOp::Profile {
        id: "b".to_owned(),
        kind: crate::state::busy::ProfileActionKind::Refresh,
    };
    assert!(busy.insert(profile_a.clone()));
    assert!(!busy.insert(profile_a));
    assert!(busy.insert(profile_a_delete));
    assert!(busy.insert(profile_b));
    assert!(!busy.contains(&BusyOp::TunSwitch));
    assert!(busy.insert(BusyOp::TunSwitch));
    assert!(busy.contains(&BusyOp::TunSwitch));
}

#[test]
fn p2_rules_filter_sort_and_position() {
    let rules: Vec<RuleEntry> = (0..120)
        .map(|i| RuleEntry {
            position: i,
            index: if i == 0 { None } else { Some(i as u64) },
            rule_type: if i % 2 == 0 { "DomainSuffix" } else { "IpCidr" }.to_owned(),
            payload: format!("domain-{i}.example.test"),
            proxy: if i % 10 == 0 { "DIRECT" } else { "Proxy" }.to_owned(),
        })
        .collect();
    assert_eq!(rule_position(&rules[0]), 1);
    let by_proxy = filter_sort_rules(&rules, "DIRECT", RuleSort::Payload, true);
    assert_eq!(by_proxy.len(), 12);
    assert_eq!(rule_position(&rules[by_proxy[0]]), 1);
    let by_type_desc = filter_sort_rules(&rules, "ipcidr", RuleSort::Position, false);
    assert_eq!(by_type_desc.len(), 60);
    assert!(rule_position(&rules[by_type_desc[0]]) > rule_position(&rules[by_type_desc[1]]));
}

#[test]
fn p2_traffic_60_sample_trend_and_points() {
    let rising: Vec<(f64, f64)> = (0..60)
        .map(|i| (10_000.0 + i as f64 * 5_000.0, 20_000.0))
        .collect();
    let stats = traffic_stats(&rising);
    assert_eq!(stats.up_trend, "上升 ↑");
    assert_eq!(stats.down_trend, "平稳 →");
    assert_eq!(stats.current_up, rising[59].0);

    let falling: Vec<(f64, f64)> = rising.iter().rev().copied().collect();
    assert_eq!(traffic_stats(&falling).up_trend, "下降 ↓");

    let mut sixty = rising;
    sixty.extend(vec![(1.0, 2.0); 20]);
    let window: Vec<_> = sixty
        .iter()
        .rev()
        .take(TRAFFIC_SAMPLE_CAPACITY)
        .rev()
        .copied()
        .collect();
    assert_eq!(window.len(), TRAFFIC_SAMPLE_CAPACITY);
    let max_y = chart_max_y(&window);
    let pts = series_points(&window, true, max_y, 10.0, 12.0, 400.0, 150.0);
    assert_eq!(pts.len(), 60);
    assert!(pts.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(pts.iter().all(|(_, y)| *y >= 11.9 && *y <= 162.1));
    assert!(series_points(&[], true, max_y, 0.0, 0.0, 100.0, 100.0).is_empty());
}

#[test]
fn p2_logs_level_search_and_drop_accounting() {
    let entries: Vec<LogLine> = vec![
        LogLine {
            seq: 1,
            log_type: "info".into(),
            payload: "outbound tcp connected".into(),
        },
        LogLine {
            seq: 2,
            log_type: "warning".into(),
            payload: "dns timeout retry".into(),
        },
        LogLine {
            seq: 3,
            log_type: "error".into(),
            payload: "dial failed tcp".into(),
        },
        LogLine {
            seq: 4,
            log_type: "debug".into(),
            payload: "matcher tcp detail".into(),
        },
    ];
    assert_eq!(
        filter_log_indices(&entries, LogLevelFilter::All, "tcp").len(),
        3
    );
    let warns = filter_log_indices(&entries, LogLevelFilter::Warning, "");
    assert_eq!(warns, vec![1]);
    assert_eq!(normalize_log_level("warning"), "WARN");
    let snap = gpui_proxy_app_service::LogSnapshot {
        evicted_oldest: 120,
        dropped_frames: 7,
        capacity: MAX_LOG_ENTRIES,
        ..Default::default()
    };
    assert_eq!(snap.total_dropped(), 127);
    assert_eq!(snap.capacity, 2000);
}

fn encode_base64_test(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[test]
fn p2_share_link_preview_never_leaks_credentials_or_query() {
    let vmess_json =
        r#"{"ps":"VMess-Alpha","add":"127.0.0.1","port":443,"id":"fixture-uuid-secret-901"}"#;
    let text = format!(
        "trojan://fixture-trojan-password@example.test:443?sni=fixture-query-token.example#Trojan%20Alpha\n\
         vless://fixture-uuid-secret-002@example.test:443?type=ws#VLESS-Node\n\
         ss://YWVzLTEyOC1nY206c2VjcmV0LXB3QDEyNy4wLjAuMTo4Mzgw#SS-Node\n\
         vmess://{}\n\
         anytls://fixture-hy-secret@example.test:51820\n\
         not-a-link\n",
        encode_base64_test(vmess_json.as_bytes())
    );
    let preview = preview_share_links(&text);
    assert_eq!(preview.items.len(), 4);
    assert_eq!(preview.skipped.len(), 2);
    assert_eq!(preview.items[0].display_name, "Trojan Alpha");
    assert_eq!(preview.items[1].display_name, "VLESS-Node");
    assert_eq!(preview.items[3].display_name, "VMess-Alpha");

    let rendered = format!("{preview:?}");
    for secret in [
        "fixture-trojan-password",
        "fixture-uuid-secret",
        "fixture-query-token",
        "fixture-hy-secret",
        "sni=x",
        "c2VjcmV0LXB3",
    ] {
        assert!(!rendered.contains(secret), "preview leaked secret {secret}");
    }
}

#[test]
fn p2_memory_registry_backends_and_resource_inspection() {
    let mut autolaunch = MemoryAutoLaunchBackend::default();
    assert!(
        AutoLaunchBackend::read_entry(&mut autolaunch, "GProxy")
            .unwrap()
            .is_none()
    );
    AutoLaunchBackend::write_sz_entry(&mut autolaunch, "GProxy", "\"C:\\fixture\\app.exe\"")
        .unwrap();
    assert!(
        AutoLaunchBackend::read_entry(&mut autolaunch, "GProxy")
            .unwrap()
            .is_some()
    );
    AutoLaunchBackend::delete_entry(&mut autolaunch, "GProxy").unwrap();
    assert!(
        AutoLaunchBackend::read_entry(&mut autolaunch, "GProxy")
            .unwrap()
            .is_none()
    );

    let mut dl = MemoryDeepLinkBackend::default();
    let mut registrar = gpui_proxy_platform::deeplink::DeepLinkRegistrar::for_scheme(
        MemoryDeepLinkBackend::default(),
        "clash",
        r"C:\Program Files\fixture\gpui-proxy.exe",
    )
    .unwrap();
    assert!(!registrar.status().unwrap().registered);
    registrar.register().unwrap();
    let st = registrar.status().unwrap();
    assert!(st.registered && st.matches_current_exe);
    registrar.unregister().unwrap();
    assert!(!registrar.status().unwrap().registered);

    DeepLinkBackend::write_sz_value(&mut dl, r"HKCU\Software\Fixture", "", "v").unwrap();
    DeepLinkBackend::delete_key_if_empty(&mut dl, r"HKCU\Software\Fixture").unwrap();
    assert!(
        DeepLinkBackend::read_value(&mut dl, r"HKCU\Software\Fixture", "")
            .unwrap()
            .is_some()
    );
    DeepLinkBackend::delete_value(&mut dl, r"HKCU\Software\Fixture", "").unwrap();
    DeepLinkBackend::delete_key_if_empty(&mut dl, r"HKCU\Software\Fixture").unwrap();

    let mut proxy = MemoryProxyBackend::default();
    assert!(proxy.read_snapshot().unwrap().proxy_enable.is_none());
    proxy
        .write_value(ProxyField::Enable, &Some(RegistryValue::Dword(1)))
        .unwrap();
    assert_eq!(
        proxy.read_snapshot().unwrap().proxy_enable,
        Some(RegistryValue::Dword(1))
    );
    let empty = ProxySnapshot::default();
    proxy.write_value(ProxyField::Enable, &None).unwrap();
    assert_eq!(
        proxy.read_snapshot().unwrap().proxy_enable,
        empty.proxy_enable
    );
}

struct BlackholeServer {
    port: u16,
    stop: Arc<AtomicBool>,
    held: Arc<Mutex<Vec<std::net::TcpStream>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl BlackholeServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind blackhole listener");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let held = Arc::new(Mutex::new(Vec::new()));
        let stop_thread = stop.clone();
        let held_thread = held.clone();
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        held_thread.lock().unwrap().push(stream);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Self {
            port,
            stop,
            held,
            handle: Some(handle),
        }
    }
}

impl Drop for BlackholeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.held.lock().unwrap().clear();
    }
}

fn open_proxy_tunnels(mixed_port: u16, target_port: u16, count: usize) -> Vec<std::net::TcpStream> {
    let mut streams = Vec::with_capacity(count);
    for _ in 0..count {
        match std::net::TcpStream::connect(("127.0.0.1", mixed_port)) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let req = format!(
                    "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
                );
                let mut buf = [0u8; 64];
                if stream.write_all(req.as_bytes()).is_ok() {
                    let _ = stream.read(&mut buf);
                }
                streams.push(stream);
            }
            Err(_) => break,
        }
    }
    streams
}

#[test]
fn app_actor_p2_live_streams_visibility_deep_link_and_close() {
    let Some(core_bin) = pinned_core_path() else {
        eprintln!("skipping pinned-core P2 integration: mihomo binary not found");
        return;
    };
    let runtime = AppRuntime::new(4).expect("create runtime");
    let handle = runtime.handle();
    let home = temp_home("p2-live-ui-it");
    let server = FixtureServer::start();
    let blackhole = BlackholeServer::start();

    handle.tokio_handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(150), async {
            let ports = free_ports(2);
            let (mixed_port, controller_port) = (ports[0], ports[1]);
            let mut options = AppActorOptions::default()
                .with_paths(AppPaths::new(&home))
                .with_sysproxy_backend(MemoryProxyBackend::default())
                .with_auto_launch_backend(MemoryAutoLaunchBackend::default())
                .with_deep_link_backend(MemoryDeepLinkBackend::default())
                .with_platform_exe_path(r"C:\fixture\gpui-proxy.exe");
            options.core_path = Some(core_bin.clone());
            options.download_options.allow_private_addresses = true;
            options.connection_poll_interval = Duration::from_millis(150);
            options.auto_refresh_initial_delay = Duration::from_secs(30);
            let actor = AppActor::spawn(&handle, options).expect("spawn P2 AppActor");
            actor.recover_startup().await.expect("recover startup");
            actor
                .update_settings(SettingsPatch {
                    mixed_port: Some(mixed_port),
                    controller_port: Some(controller_port),
                    ..Default::default()
                })
                .await
                .expect("set ports");

            let al = actor.set_auto_launch(true).await.expect("enable auto launch");
            assert!(al.enabled && al.entry_present && al.matches_current_exe);
            assert!(actor.snapshot().settings.auto_launch);
            let al_off = actor.set_auto_launch(false).await.expect("disable auto launch");
            assert!(!al_off.enabled && !al_off.entry_present);

            let dl = actor.set_deep_link_registration(true).await.expect("register deep link");
            assert!(dl.registered && dl.matches_current_exe);
            let dl_off = actor.set_deep_link_registration(false).await.expect("unregister");
            assert!(!dl_off.registered);

            let marker = "fixture-redaction-check";
            let prompt = actor
                .request_import_url(&server.url)
                .await
                .expect("stage url confirmation prompt");
            assert!(!prompt.url_display.contains(marker));
            assert_eq!(actor.snapshot().profiles.profiles.len(), 0, "no download before confirm");
            assert!(actor.snapshot().deep_link.pending_import.is_some());

            actor
                .dismiss_deep_link_import(&prompt.request_id)
                .await
                .expect("dismiss staged prompt");
            assert!(actor.snapshot().deep_link.pending_import.is_none());
            assert_eq!(actor.snapshot().profiles.profiles.len(), 0);

            let deep_link = format!(
                "clash://install-config?url={}",
                percent_encode_url_for_test(&server.url)
            );
            let staged = actor
                .request_deep_link_import(&deep_link)
                .await
                .expect("stage clash:// deep link");
            assert!(!staged.url_display.contains(marker));
            let confirmed = actor
                .confirm_deep_link_import(&staged.request_id, Some("深链确认配置".to_owned()), true)
                .await
                .expect("confirm deep link import");
            assert_eq!(confirmed.name, "深链确认配置");
            assert!(confirmed.imported_count >= 1);
            assert!(actor.snapshot().deep_link.pending_import.is_none());
            let replay = actor
                .confirm_deep_link_import(&staged.request_id, None, false)
                .await;
            assert!(replay.is_err(), "replayed request_id must be rejected");

            let local_text = "trojan://fixture-local-pw@127.0.0.1:18090?sni=example.test#LocalFixtureNode\nnot-a-link\n";
            let local_added = actor
                .import_local_links("本地链接测试", local_text, false)
                .await
                .expect("import local share links");
            assert_eq!(local_added.imported_count, 1);
            assert!(local_added.skipped_count >= 1);
            assert!(!format!("{local_added:?}").contains("fixture-local-pw"));

            let profile_id = confirmed.profile_id.clone();
            actor
                .set_subscription_auto_update(&profile_id, false)
                .await
                .expect("disable per-profile auto update");
            let updated_profile = actor
                .set_subscription_interval(&profile_id, Some(12))
                .await
                .expect("set interval");
            assert_eq!(updated_profile.interval_hours, Some(12));
            assert!(!updated_profile.auto_update);

            if actor.snapshot().core.state != CoreLifecycleState::Stopped {
                let _ = actor.stop_core().await;
                for _ in 0..40 {
                    if actor.snapshot().core.state == CoreLifecycleState::Stopped {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            assert_eq!(actor.snapshot().core.state, CoreLifecycleState::Stopped);
            actor
                .set_custom_core_path(Some(core_bin.clone()))
                .await
                .expect("set custom core path while stopped");
            assert_eq!(actor.snapshot().settings.custom_core_path.as_deref(), Some(core_bin.as_path()));
            actor
                .set_custom_core_path(None)
                .await
                .expect("clear custom core path");

            let vis0 = actor
                .set_connections_visibility(true, true)
                .await
                .expect("set visibility visible");
            assert!(vis0.connections_page_visible && vis0.window_visible);

            actor
                .start_stream(StreamKind::Traffic, None)
                .await
                .expect("enable traffic stream (waiting or running)");
            actor
                .start_stream(StreamKind::Logs, Some(LogLevel::Debug))
                .await
                .expect("enable logs stream");

            let mut status = actor.start_core().await.expect("start pinned core");
            for _ in 0..60 {
                if status.is_running() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                status = actor.snapshot().core;
            }
            assert!(status.is_running(), "core must be Running");
            assert!(actor.set_custom_core_path(Some(core_bin.clone())).await.is_err());

            let rules = actor.refresh_rules().await.expect("fetch rules");
            assert_eq!(rules.core_generation.as_deref(), status.core_generation.as_deref());
            assert!(rules.total_count >= 1);

            actor.select_node("FixtureGroup", "DIRECT").await.expect("select DIRECT");

            let polls_before = actor.snapshot().visibility.polls_completed;
            tokio::time::sleep(Duration::from_millis(700)).await;
            let polls_after = actor.snapshot().visibility.polls_completed;
            assert!(polls_after > polls_before, "polling should advance while visible");
            assert!(actor.snapshot().visibility.connection_polling);

            actor.set_connections_visibility(false, true).await.unwrap();
            assert!(!actor.snapshot().visibility.connection_polling);
            let stopped_at = actor.snapshot().visibility.polls_completed;
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(
                actor.snapshot().visibility.polls_completed,
                stopped_at,
                "hidden connections page must not complete polls"
            );
            actor.set_connections_visibility(true, true).await.unwrap();

            let tunnels = open_proxy_tunnels(mixed_port, blackhole.port, 64);
            assert!(tunnels.len() >= 40, "opened {} tunnels", tunnels.len());

            let mut conns = actor.refresh_connections().await.expect("refresh connections");
            for _ in 0..20 {
                if conns.total_count >= 40 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                conns = actor.refresh_connections().await.expect("poll connections");
            }
            assert!(conns.total_count >= 40, "expected >=40 real connections, got {}", conns.total_count);

            let victim_id = conns.connections[0].id.clone();
            let close_res = actor.close_connection(&victim_id).await.expect("close one connection");
            assert!(close_res.applied_to_current);
            let after_one_close = actor.refresh_connections().await.unwrap();
            assert!(!after_one_close.connections.iter().any(|c| c.id == victim_id));

            actor.set_window_visible(false).await.unwrap();
            assert!(!actor.snapshot().visibility.connection_polling);
            actor.set_window_visible(true).await.unwrap();
            assert!(actor.snapshot().visibility.connection_polling);

            let all_close = actor.close_all_connections().await.expect("close all connections");
            assert!(all_close.applied_to_current);
            tokio::time::sleep(Duration::from_millis(300)).await;
            let after_all = actor.refresh_connections().await.unwrap();
            assert!(after_all.total_count < after_one_close.total_count);

            let mut traffic_samples_seen = false;
            for _ in 0..30 {
                let t = actor.traffic_snapshot();
                if !t.samples.is_empty() && t.samples.len() <= TRAFFIC_SAMPLE_CAPACITY {
                    traffic_samples_seen = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert!(traffic_samples_seen, "traffic stream should deliver samples");

            let mut logs_seen = false;
            for _ in 0..25 {
                let logs = actor.logs_snapshot();
                assert_eq!(logs.capacity, MAX_LOG_ENTRIES);
                if !logs.entries.is_empty() || matches!(logs.status, StreamConnectionStatus::Connected) {
                    logs_seen = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert!(logs_seen);
            actor.clear_logs().await.expect("clear logs");

            actor.stop_stream(StreamKind::Traffic).await.unwrap();
            actor.stop_stream(StreamKind::Logs).await.unwrap();
            drop(tunnels);
            let report = actor.shutdown().await.expect("clean shutdown");
            assert!(report.clean_exit, "expected clean exit: {:?}", report.errors);
            assert_eq!(actor.snapshot().core.state, CoreLifecycleState::Stopped);
            let _ = std::fs::remove_dir_all(&home);
        })
        .await
        .expect("P2 live integration timed out");
    });
}

fn percent_encode_url_for_test(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn resource_test_actor_options(home: &std::path::Path) -> AppActorOptions {
    AppActorOptions::default()
        .with_paths(AppPaths::new(home))
        .with_sysproxy_backend(MemoryProxyBackend::default())
        .with_auto_launch_backend(MemoryAutoLaunchBackend::default())
        .with_deep_link_backend(MemoryDeepLinkBackend::default())
}

#[test]
fn actor_inspect_core_resources_via_handle_resolves_custom_explicit_and_user_core() {
    let base = temp_home("actor-resource-inspect");
    let _ = std::fs::remove_dir_all(&base);
    let app_home = base.join("home");
    let user_core = app_home.join("core").join("mihomo.exe");
    std::fs::create_dir_all(user_core.parent().unwrap()).unwrap();
    std::fs::write(&user_core, b"fixture-binary").unwrap();
    std::fs::write(
        user_core.parent().unwrap().join("geoip.metadb"),
        vec![0u8; 1024],
    )
    .unwrap();

    let custom_core = base.join("custom-mihomo.exe");
    std::fs::write(&custom_core, b"custom-binary").unwrap();
    let existing_explicit = base.join("explicit-mihomo.exe");
    std::fs::write(&existing_explicit, b"explicit-bin").unwrap();
    let missing_explicit = base.join("missing-explicit").join("mihomo.exe");

    let runtime = AppRuntime::new(2).expect("create runtime");
    let handle = runtime.handle();
    handle.tokio_handle().block_on(async {
        let mut options_missing = resource_test_actor_options(&app_home);
        options_missing.core_path = Some(missing_explicit.clone());
        let actor_missing = AppActor::spawn(&handle, options_missing).expect("spawn missing actor");
        let st_missing = actor_missing
            .inspect_core_resources()
            .await
            .expect("inspect missing explicit core");
        assert_eq!(st_missing.resolved_core, missing_explicit);
        assert_eq!(st_missing.source_label, "环境变量指定内核");
        assert!(!st_missing.core_exists);
        actor_missing
            .shutdown()
            .await
            .expect("shutdown missing actor");

        let mut options1 = resource_test_actor_options(&app_home);
        options1.core_path = Some(existing_explicit.clone());
        let actor1 = AppActor::spawn(&handle, options1).expect("spawn actor1");

        let st_explicit = actor1
            .inspect_core_resources()
            .await
            .expect("inspect explicit core");
        assert_eq!(st_explicit.resolved_core, existing_explicit);
        assert_eq!(st_explicit.source_label, "环境变量指定内核");
        assert!(st_explicit.core_exists);

        actor1
            .set_custom_core_path(Some(custom_core.clone()))
            .await
            .expect("set custom core path");
        let st_custom = actor1
            .inspect_core_resources()
            .await
            .expect("inspect custom core");
        assert_eq!(st_custom.resolved_core, custom_core);
        assert_eq!(st_custom.source_label, "自定义内核路径");
        assert!(st_custom.core_exists);
        assert_eq!(st_custom.core_bytes, b"custom-binary".len() as u64);

        actor1
            .set_custom_core_path(None)
            .await
            .expect("clear custom core path");
        let st_cleared = actor1
            .inspect_core_resources()
            .await
            .expect("inspect cleared custom core");
        assert_eq!(st_cleared.resolved_core, existing_explicit);
        assert!(st_cleared.core_exists);
        actor1.shutdown().await.expect("shutdown actor1");

        let actor2 =
            AppActor::spawn(&handle, resource_test_actor_options(&app_home)).expect("spawn actor2");
        let st_user = actor2
            .inspect_core_resources()
            .await
            .expect("inspect user core");
        assert_eq!(st_user.resolved_core, user_core);
        assert_eq!(st_user.source_label, "用户 Core 目录（安装器同步）");
        assert!(st_user.core_exists);
        assert_eq!(st_user.core_bytes, b"fixture-binary".len() as u64);
        assert_eq!(st_user.geodata.len(), 3);
        assert!(st_user.geodata[0].present && st_user.geodata[0].bytes == 1024);
        assert!(!st_user.geodata[1].present);
        actor2.shutdown().await.expect("shutdown actor2");

        let mut options3 = resource_test_actor_options(&base.join("home3"));
        options3.core_path = Some(std::path::PathBuf::from("rel-missing-mihomo.exe"));
        let actor3 = AppActor::spawn(&handle, options3).expect("spawn actor3");
        let st_rel = actor3
            .inspect_core_resources()
            .await
            .expect("inspect relative");
        assert_eq!(
            st_rel.resolved_core,
            std::path::absolute("rel-missing-mihomo.exe").unwrap()
        );
        assert!(!st_rel.core_exists);
        actor3.shutdown().await.expect("shutdown actor3");
    });
    drop(runtime);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn actor_refresh_auto_launch_status_updates_actor_snapshot_via_backend() {
    use gpui_proxy_platform::autolaunch::{AutoLaunchBackend, DEFAULT_AUTOLAUNCH_VALUE_NAME};

    let base = temp_home("actor-autolaunch-refresh");
    let _ = std::fs::remove_dir_all(&base);
    let mut backend = MemoryAutoLaunchBackend::default();
    AutoLaunchBackend::write_sz_entry(
        &mut backend,
        DEFAULT_AUTOLAUNCH_VALUE_NAME,
        "\"C:\\fixture\\gpui-proxy.exe\"",
    )
    .unwrap();

    let runtime = AppRuntime::new(2).expect("create runtime");
    let handle = runtime.handle();
    handle.tokio_handle().block_on(async {
        let options = AppActorOptions::default()
            .with_paths(AppPaths::new(&base))
            .with_sysproxy_backend(MemoryProxyBackend::default())
            .with_auto_launch_backend(backend)
            .with_deep_link_backend(MemoryDeepLinkBackend::default())
            .with_platform_exe_path(r"C:\fixture\gpui-proxy.exe");
        let actor = AppActor::spawn(&handle, options).expect("spawn autolaunch actor");
        let status = actor
            .refresh_auto_launch_status()
            .await
            .expect("refresh auto launch status");
        assert!(status.entry_present && status.enabled && status.matches_current_exe);
        assert_eq!(actor.snapshot().auto_launch, status);
        actor.shutdown().await.expect("shutdown autolaunch actor");
    });
    drop(runtime);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn invalid_only_log_batches_update_ui_gate_and_invalid_counter_text() {
    let base = gpui_proxy_app_service::LogSnapshot {
        epoch: 7,
        core_generation: Some("gen-invalid-test".to_owned()),
        status: StreamConnectionStatus::Connected,
        entries: vec![LogLine {
            seq: 41,
            log_type: "info".to_owned(),
            payload: "valid line".to_owned(),
        }],
        capacity: MAX_LOG_ENTRIES,
        evicted_oldest: 3,
        dropped_frames: 1,
        invalid_frames: 0,
        received_total: 50,
    };
    assert!(!log_snapshot_needs_ui_update(&base, &base.clone()));

    let mut invalid_only = base.clone();
    invalid_only.invalid_frames = 4;
    assert!(
        log_snapshot_needs_ui_update(&base, &invalid_only),
        "invalid_frames-only batch must pass UI change gate"
    );

    let mut displayed = base.clone();
    if log_snapshot_needs_ui_update(&displayed, &invalid_only) {
        displayed = invalid_only.clone();
    }
    assert_eq!(displayed.invalid_frames, 4);
    assert_eq!(displayed.received_total, 50);
    assert_eq!(displayed.entries.len(), 1);
    let line = log_drop_stats_text(&displayed, 1);
    assert!(
        line.contains("无效帧 4"),
        "stats text must show updated invalid count: {line}"
    );
    assert!(
        line.contains("累计接收 50"),
        "valid received_total must stay unchanged: {line}"
    );

    let mut second_invalid_only = invalid_only.clone();
    second_invalid_only.invalid_frames = 9;
    assert!(log_snapshot_needs_ui_update(
        &displayed,
        &second_invalid_only
    ));
    displayed = second_invalid_only;
    assert!(log_drop_stats_text(&displayed, 1).contains("无效帧 9"));
}

#[test]
fn vmess_preview_decodes_utf8_and_json_unicode_escapes() {
    let uuid = "11111111-1111-1111-1111-111111111111";
    let utf8_json =
        format!(r#"{{"ps":"香港 节点 🚀","add":"127.0.0.1","port":443,"id":"{uuid}"}}"#);
    let escaped_json = format!(
        r#"{{"ps":"\u9999\u6e2f\u8282\u70b9 \ud83d\ude80 A\"B\\C","add":"127.0.0.1","port":443,"id":"{uuid}"}}"#
    );
    let name_fallback = format!(r#"{{"ps":"  ","add":"127.0.0.1","port":443,"id":"{uuid}"}}"#);
    let text = format!(
        "vmess://{}\nvmess://{}\nvmess://{}",
        encode_base64_test(utf8_json.as_bytes()),
        encode_base64_test(escaped_json.as_bytes()),
        encode_base64_test(name_fallback.as_bytes()),
    );
    let preview = preview_share_links(&text);
    assert!(preview.skipped.is_empty(), "{:?}", preview.skipped);
    assert_eq!(preview.items.len(), 3);
    assert_eq!(preview.items[0].display_name, "香港 节点 🚀");
    assert_eq!(preview.items[1].display_name, "香港节点 🚀 A\"B\\C");
    assert_eq!(preview.items[2].display_name, "127.0.0.1:443");

    let invalid_utf8 = encode_base64_test(&[0xff, 0xfe, 0xfd]);
    let bad = preview_share_links(&format!("vmess://{invalid_utf8}"));
    assert!(bad.items.is_empty());
    assert_eq!(bad.skipped.len(), 1);
    assert!(bad.skipped[0].reason.contains("UTF-8"));
}

#[test]
fn launch_args_and_secondary_actions_match_packaging_contract() {
    use crate::{LaunchArgs, SecondaryAction, parse_launch_args, secondary_action};
    assert_eq!(
        parse_launch_args(["--exit"]),
        LaunchArgs {
            exit: true,
            show_window: false,
            silent_start_to_tray: false,
        }
    );
    assert_eq!(
        parse_launch_args(["gpui-proxy.exe", "--show-window"]),
        LaunchArgs {
            exit: false,
            show_window: true,
            silent_start_to_tray: false,
        }
    );
    assert_eq!(
        parse_launch_args(["--silent-start-to-tray"]),
        LaunchArgs {
            exit: false,
            show_window: false,
            silent_start_to_tray: true,
        }
    );
    assert_eq!(
        secondary_action(
            LaunchArgs {
                exit: true,
                show_window: false,
                silent_start_to_tray: false,
            },
            Some("https://example.com/s")
        ),
        SecondaryAction::Exit
    );
    assert_eq!(
        secondary_action(LaunchArgs::default(), Some("https://example.com/s")),
        SecondaryAction::Import("https://example.com/s".to_owned())
    );
    assert_eq!(
        secondary_action(
            LaunchArgs {
                exit: false,
                show_window: true,
                silent_start_to_tray: false,
            },
            None
        ),
        SecondaryAction::ShowWindow
    );
    assert_eq!(
        secondary_action(LaunchArgs::default(), None),
        SecondaryAction::ShowWindow
    );
    assert_eq!(
        secondary_action(
            LaunchArgs {
                exit: false,
                show_window: false,
                silent_start_to_tray: true,
            },
            None
        ),
        SecondaryAction::IgnoreSilentDuplicate
    );
    assert_eq!(
        secondary_action(
            LaunchArgs {
                exit: false,
                show_window: false,
                silent_start_to_tray: true,
            },
            Some("https://example.com/s")
        ),
        SecondaryAction::Import("https://example.com/s".to_owned())
    );
    assert_eq!(
        serde_json::to_string(&gpui_proxy_platform::single_instance::InstanceCommand::Exit)
            .unwrap(),
        "{\"type\":\"exit\"}"
    );
}

#[test]
fn log_snapshot_clone_gate_only_runs_for_visible_active_log_view() {
    use crate::state::formatting::should_clone_log_snapshot;
    use crate::state::{LogsViewMode, Page};
    assert!(should_clone_log_snapshot(
        false,
        true,
        Page::Logs,
        LogsViewMode::Core
    ));
    assert!(!should_clone_log_snapshot(
        true,
        true,
        Page::Logs,
        LogsViewMode::Core
    ));
    assert!(!should_clone_log_snapshot(
        false,
        false,
        Page::Logs,
        LogsViewMode::Core
    ));
    assert!(!should_clone_log_snapshot(
        false,
        true,
        Page::Proxies,
        LogsViewMode::Core
    ));
    assert!(!should_clone_log_snapshot(
        false,
        true,
        Page::Logs,
        LogsViewMode::UiEvents
    ));
}

#[test]
fn crashed_core_allows_custom_path_change_and_live_auto_launch_uses_registry_state() {
    use crate::state::formatting::{core_path_editable, effective_auto_launch_enabled};
    use gpui_proxy_app_service::AutoLaunchSnapshot;

    assert!(core_path_editable(CoreLifecycleState::Stopped));
    assert!(core_path_editable(CoreLifecycleState::Crashed));
    assert!(!core_path_editable(CoreLifecycleState::Running));
    assert!(!core_path_editable(CoreLifecycleState::Starting));
    assert!(!core_path_editable(CoreLifecycleState::Stopping));
    assert!(!core_path_editable(CoreLifecycleState::Restarting {
        attempt: 1
    }));

    let registry_on_settings_off = AutoLaunchSnapshot {
        enabled: true,
        entry_present: true,
        matches_current_exe: true,
        desired: false,
        expected_command: "exe".into(),
    };
    assert!(effective_auto_launch_enabled(&registry_on_settings_off));
    let wrong_exe = AutoLaunchSnapshot {
        matches_current_exe: false,
        ..registry_on_settings_off.clone()
    };
    assert!(!effective_auto_launch_enabled(&wrong_exe));

    let missing_dir = std::env::temp_dir().join(format!(
        "gpui-proxy-missing-core-check-{}",
        std::process::id()
    ));
    let custom = missing_dir.join("custom-mihomo.exe");
    let pending = crate::pages::settings::core_resources::pending_core_resource_status(
        Some(&custom),
        None,
        &missing_dir,
    );
    assert_eq!(pending.resolved_core, custom);
    assert!(!pending.core_exists);
    assert_eq!(pending.geodata.len(), 3);

    let runtime_conn_widths = crate::pages::connections::table::CONN_COL_WIDTHS.to_vec();
    let runtime_conn_table_width =
        crate::components::table::compute_table_content_width(&runtime_conn_widths, 24.0);
    assert_eq!(
        crate::pages::connections::table::CONN_TABLE_WIDTH,
        runtime_conn_table_width
    );
    assert!(
        runtime_conn_table_width > 1080.0,
        "table content width must exceed min window width so horizontal scroll engages"
    );
    let runtime_rule_widths = crate::pages::rules::model::RULE_COL_WIDTHS.to_vec();
    let runtime_rule_table_width =
        crate::components::table::compute_table_content_width(&runtime_rule_widths, 32.0);
    assert_eq!(
        crate::pages::rules::model::RULE_TABLE_WIDTH,
        runtime_rule_table_width
    );
    assert!(
        runtime_rule_table_width <= 838.0,
        "rules table must fit within min window viewport (1100 - 212 sidebar - 48 padding - 2 border) without horizontal scroll"
    );
}

#[test]
fn single_instance_pipe_delivers_exit_show_window_and_stops_cleanly() {
    use gpui_proxy_platform::single_instance::{
        ClientOptions, InstanceCommand, ServerOptions, send_command, spawn_command_listener,
    };

    let name = format!(r"\\.\pipe\gpui-proxy-m33-test-{}", std::process::id());
    let opts = ServerOptions::named(&name).expect("valid named pipe options");
    let (std_tx, std_rx) = std::sync::mpsc::sync_channel::<InstanceCommand>(8);
    let server = spawn_command_listener(opts, std_tx).expect("spawn command listener");

    let sender = std::thread::spawn(move || {
        let client = ClientOptions::named(&name)
            .unwrap()
            .with_timeouts(Duration::from_secs(5), Duration::from_secs(5));
        send_command(&InstanceCommand::Exit, &client).expect("send Exit command");
        send_command(&InstanceCommand::ShowWindow, &client).expect("send ShowWindow command");
    });

    assert_eq!(
        std_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        InstanceCommand::Exit
    );
    assert_eq!(
        std_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        InstanceCommand::ShowWindow
    );
    sender.join().expect("pipe sender thread finished");
    server.stop();
}

#[test]
fn actor_silent_start_to_tray_updates_run_command_and_persists() {
    use gpui_proxy_platform::autolaunch::SILENT_START_ARG;

    let runtime = AppRuntime::new(2).expect("create runtime");
    let handle = runtime.handle();
    let home = temp_home("silent-start-it");

    handle.tokio_handle().block_on(async {
        let mut options = AppActorOptions::default()
            .with_paths(AppPaths::new(&home))
            .with_sysproxy_backend(MemoryProxyBackend::default())
            .with_auto_launch_backend(MemoryAutoLaunchBackend::default())
            .with_deep_link_backend(MemoryDeepLinkBackend::default())
            .with_platform_exe_path(r"C:\Program Files\gpui proxy\gpui-proxy.exe");
        options.auto_start_core_after_recovery = false;
        let actor = AppActor::spawn(&handle, options).expect("spawn actor");

        let off = actor
            .set_silent_start_to_tray(false)
            .await
            .expect("disable silent");
        assert!(!off.silent_start_to_tray && !off.auto_launch);

        let pre = actor
            .set_silent_start_to_tray(true)
            .await
            .expect("enable silent pref");
        assert!(pre.silent_start_to_tray && !pre.auto_launch);
        assert!(!actor.snapshot().auto_launch.entry_present);

        let al = actor
            .set_auto_launch(true)
            .await
            .expect("enable auto launch");
        assert!(al.enabled && al.matches_current_exe);
        assert!(al.expected_command.contains(SILENT_START_ARG));

        let off_silent = actor
            .set_silent_start_to_tray(false)
            .await
            .expect("disable silent with al");
        assert!(!off_silent.silent_start_to_tray && off_silent.auto_launch);
        assert!(
            !actor
                .snapshot()
                .auto_launch
                .expected_command
                .contains(SILENT_START_ARG)
        );
        assert!(actor.snapshot().auto_launch.matches_current_exe);

        actor.set_silent_start_to_tray(true).await.unwrap();
        let raw = std::fs::read_to_string(home.join("settings.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            json.get("silent_start_to_tray").and_then(|v| v.as_bool()),
            Some(true)
        );

        let al_off = actor
            .set_auto_launch(false)
            .await
            .expect("disable auto launch");
        assert!(!al_off.enabled && !al_off.entry_present);
        assert!(actor.snapshot().settings.silent_start_to_tray);

        actor.shutdown().await.expect("shutdown");
    });
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn actor_local_yaml_import_and_profile_edit_contracts_redact_and_skip_fetch() {
    use gpui_proxy_app_service::{ProfileEditPatch, ProfileKind, SubscriptionUpdatePolicy};

    let runtime = AppRuntime::new(4).expect("create runtime");
    let handle = runtime.handle();
    let home = temp_home("profile-edit-it");
    let server = FixtureServer::start();

    handle.tokio_handle().block_on(async {
        let mut options = AppActorOptions::default()
            .with_paths(AppPaths::new(&home))
            .with_sysproxy_backend(MemoryProxyBackend::default())
            .with_auto_launch_backend(MemoryAutoLaunchBackend::default())
            .with_deep_link_backend(MemoryDeepLinkBackend::default())
            .with_platform_exe_path(r"C:\fixture\gpui-proxy.exe");
        options.download_options.allow_private_addresses = true;
        options.auto_start_core_after_recovery = false;
        let actor = AppActor::spawn(&handle, options).expect("spawn actor");

        let dir = home.join("picked-secret-dir-marker");
        fs::create_dir_all(&dir).unwrap();
        let yaml_file = dir.join("local-fixture.yaml");
        fs::write(
            &yaml_file,
            "proxies:\n  - {name: N1, type: direct}\n  - {name: N2, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1, N2]}\nrules:\n  - MATCH,Proxy\n",
        )
        .unwrap();

        let imported = actor
            .import_local_yaml_file(&yaml_file, Some("本地 YAML A".to_owned()), false)
            .await
            .expect("import local yaml");
        assert_eq!(imported.imported_count, 2);
        let local_summary = actor
            .snapshot()
            .profiles
            .profiles
            .iter()
            .find(|p| p.id == imported.profile_id)
            .cloned()
            .expect("local profile in snapshot");
        assert_eq!(local_summary.kind, ProfileKind::Local);
        assert!(!local_summary.has_url);
        assert_eq!(local_summary.update_policy, SubscriptionUpdatePolicy::Auto);
        assert_eq!(local_summary.user_agent, None);

        let edited_local = actor
            .edit_subscription(
                &local_summary.id,
                ProfileEditPatch {
                    name: Some("改名后的本地配置".to_owned()),
                    user_agent: Some("LocalUA/3.1".to_owned()),
                    update_policy: Some(SubscriptionUpdatePolicy::Proxy),
                    url: None,
                },
            )
            .await
            .expect("edit local profile");
        assert_eq!(edited_local.name, "改名后的本地配置");
        assert_eq!(edited_local.user_agent.as_deref(), Some("LocalUA/3.1"));
        assert_eq!(edited_local.update_policy, SubscriptionUpdatePolicy::Proxy);
        assert_eq!(edited_local.active_revision, local_summary.active_revision);
        assert_eq!(edited_local.last_updated_at, local_summary.last_updated_at);
        assert!(actor.snapshot().core.state != CoreLifecycleState::Running);

        let local_url_err = actor
            .edit_subscription(
                &local_summary.id,
                ProfileEditPatch {
                    url: Some("https://example.com/pathTokenSecret99".to_owned()),
                    ..Default::default()
                },
            )
            .await
            .expect_err("local profile url must be rejected");
        assert!(!local_url_err.message.contains("pathTokenSecret99"));

        let bad_ext = dir.join("not-yaml.txt");
        fs::write(&bad_ext, "proxies: [] # bodySecretToken77").unwrap();
        let bad_err = actor
            .import_local_yaml_file(&bad_ext, None, false)
            .await
            .expect_err("txt file must be rejected");
        assert!(!bad_err.message.contains("not-yaml.txt"));
        assert!(!bad_err.message.contains("picked-secret-dir-marker"));
        assert!(!bad_err.message.contains("bodySecretToken77"));

        let remote_added = actor
            .add_subscription(&server.url, Some("远程配置".to_owned()), false)
            .await
            .expect("add remote fixture subscription");
        let remote_before = actor
            .snapshot()
            .profiles
            .profiles
            .iter()
            .find(|p| p.id == remote_added.profile_id)
            .cloned()
            .expect("remote profile");
        assert_eq!(remote_before.kind, ProfileKind::Remote);
        assert_eq!(remote_before.update_policy, SubscriptionUpdatePolicy::Auto);

        let new_url = "https://example.com/new-sub?token=newTokenSecret888";
        let edited_remote = actor
            .edit_subscription(
                &remote_before.id,
                ProfileEditPatch {
                    name: Some("远程改名".to_owned()),
                    url: Some(new_url.to_owned()),
                    user_agent: Some("RemoteUA/1.0".to_owned()),
                    update_policy: Some(SubscriptionUpdatePolicy::Direct),
                },
            )
            .await
            .expect("edit remote profile");
        assert_eq!(edited_remote.name, "远程改名");
        assert_eq!(edited_remote.user_agent.as_deref(), Some("RemoteUA/1.0"));
        assert_eq!(edited_remote.update_policy, SubscriptionUpdatePolicy::Direct);
        assert_eq!(edited_remote.active_revision, remote_before.active_revision);
        assert_eq!(edited_remote.last_updated_at, remote_before.last_updated_at);
        if let Some(display) = &edited_remote.url_display {
            assert!(!display.contains("newTokenSecret888"), "url_display must redact query: {display}");
        }
        assert!(!format!("{edited_remote:?}").contains("newTokenSecret888"));

        let cred_err = actor
            .edit_subscription(
                &remote_before.id,
                ProfileEditPatch {
                    url: Some("https://user:embeddedCredSecret@example.com/sub".to_owned()),
                    ..Default::default()
                },
            )
            .await
            .expect_err("embedded credentials in URL must be rejected");
        assert!(!cred_err.message.contains("embeddedCredSecret"));

        let stored_after = actor
            .snapshot()
            .profiles
            .profiles
            .iter()
            .find(|p| p.id == remote_before.id)
            .cloned()
            .unwrap();
        assert_eq!(stored_after.name, "远程改名");
        assert_eq!(stored_after.user_agent.as_deref(), Some("RemoteUA/1.0"));

        let _ = actor.shutdown().await;
    });
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn silent_start_cli_precedence_primary_and_secondary_combinations() {
    use crate::{
        LaunchArgs, SecondaryAction, effective_silent_start, parse_launch_args,
        primary_window_visibility, secondary_action,
    };

    let url = "https://example.com/import-token-fixture";
    struct Case {
        label: &'static str,
        args: &'static [&'static str],
        import_url: Option<&'static str>,
        want_silent: bool,
        want_show: bool,
        want_focus: bool,
        want_secondary: SecondaryAction,
    }
    let cases = [
        Case {
            label: "silent-only",
            args: &["--silent-start-to-tray"],
            import_url: None,
            want_silent: true,
            want_show: false,
            want_focus: false,
            want_secondary: SecondaryAction::IgnoreSilentDuplicate,
        },
        Case {
            label: "silent+show-window",
            args: &["--silent-start-to-tray", "--show-window"],
            import_url: None,
            want_silent: false,
            want_show: true,
            want_focus: true,
            want_secondary: SecondaryAction::ShowWindow,
        },
        Case {
            label: "show-window+silent (order independent)",
            args: &["--show-window", "--silent-start-to-tray"],
            import_url: None,
            want_silent: false,
            want_show: true,
            want_focus: true,
            want_secondary: SecondaryAction::ShowWindow,
        },
        Case {
            label: "silent+import",
            args: &["--silent-start-to-tray"],
            import_url: Some(url),
            want_silent: false,
            want_show: true,
            want_focus: true,
            want_secondary: SecondaryAction::Import(url.to_owned()),
        },
        Case {
            label: "silent+show+import",
            args: &["--silent-start-to-tray", "--show-window"],
            import_url: Some(url),
            want_silent: false,
            want_show: true,
            want_focus: true,
            want_secondary: SecondaryAction::Import(url.to_owned()),
        },
        Case {
            label: "exit precedence over silent",
            args: &["--silent-start-to-tray", "--exit"],
            import_url: None,
            want_silent: false,
            want_show: true,
            want_focus: true,
            want_secondary: SecondaryAction::Exit,
        },
        Case {
            label: "exit precedence over silent+show+import",
            args: &["--exit", "--silent-start-to-tray", "--show-window"],
            import_url: Some(url),
            want_silent: false,
            want_show: true,
            want_focus: true,
            want_secondary: SecondaryAction::Exit,
        },
        Case {
            label: "manual default",
            args: &[],
            import_url: None,
            want_silent: false,
            want_show: true,
            want_focus: true,
            want_secondary: SecondaryAction::ShowWindow,
        },
        Case {
            label: "manual show-window only",
            args: &["--show-window"],
            import_url: None,
            want_silent: false,
            want_show: true,
            want_focus: true,
            want_secondary: SecondaryAction::ShowWindow,
        },
        Case {
            label: "deep link without silent",
            args: &[],
            import_url: Some(url),
            want_silent: false,
            want_show: true,
            want_focus: true,
            want_secondary: SecondaryAction::Import(url.to_owned()),
        },
    ];

    for case in cases {
        let launch = parse_launch_args(case.args.iter().copied());
        assert_eq!(
            effective_silent_start(launch, case.import_url),
            case.want_silent,
            "effective silent mismatch for {}",
            case.label
        );
        let vis = primary_window_visibility(launch, case.import_url);
        assert_eq!(
            (vis.show, vis.focus),
            (case.want_show, case.want_focus),
            "primary visibility mismatch for {}",
            case.label
        );
        assert_eq!(
            secondary_action(launch, case.import_url),
            case.want_secondary,
            "secondary action mismatch for {}",
            case.label
        );
    }

    let manual_lit = LaunchArgs {
        exit: false,
        show_window: true,
        silent_start_to_tray: false,
    };
    assert!(!effective_silent_start(manual_lit, None));

    let bootstrap_src = include_str!("bootstrap.rs");
    assert!(
        bootstrap_src.contains("primary_window_visibility(launch, initial_import_url.as_deref())")
    );
    assert!(bootstrap_src.contains("if primary_visibility.show"));
    assert!(bootstrap_src.contains("silent_actor.set_window_visible(false)"));
}

mod geo_panel_reducer_tests {
    use crate::pages::settings::core_resources::GeoUpdatePanelState;
    use gpui_proxy_app_service::{
        AppError, AppErrorKind, GeoUpdateProgress, GeoUpdateReport, GeoUpdateStage,
    };

    fn report(updated: bool, reloaded: bool, already: bool, msg: &str) -> GeoUpdateReport {
        GeoUpdateReport {
            commit_sha: "4f81db400b04d08fc61fe1c525f1cc432fc00fb7".to_owned(),
            updated,
            core_reloaded: reloaded,
            core_running: true,
            already_current: already,
            via_proxy: false,
            message: msg.to_owned(),
        }
    }

    #[test]
    fn progress_never_marks_applied_before_terminal_success() {
        let mut panel = GeoUpdatePanelState::default();
        let seq = panel.begin();
        assert!(panel.running && panel.last_succeeded.is_none());
        let p = GeoUpdateProgress::bounded(GeoUpdateStage::Applying, 85, "正在原子替换文件…");
        assert!(panel.apply_progress(seq, p));
        assert!(
            panel.last_succeeded.is_none(),
            "progress alone claimed success"
        );
        let res = panel.apply_done(
            seq,
            Ok(report(true, true, false, "Geo 数据已更新，内核已重启生效")),
        );
        assert!(res.is_some());
        assert!(!panel.running);
        assert_eq!(panel.last_succeeded, Some(true));
        assert_eq!(panel.progress.as_ref().unwrap().percent, 100);
        assert!(
            panel
                .status_message
                .as_deref()
                .unwrap()
                .contains("内核已重启")
        );
    }

    #[test]
    fn stale_progress_and_done_are_ignored_and_do_not_clear_newer_busy() {
        let mut panel = GeoUpdatePanelState::default();
        let seq1 = panel.begin();
        let seq2 = panel.begin();
        assert_ne!(seq1, seq2);
        assert!(!panel.apply_progress(
            seq1,
            GeoUpdateProgress::bounded(GeoUpdateStage::Downloading, 30, "旧任务进度"),
        ));
        let stale_done = panel.apply_done(seq1, Ok(report(true, true, false, "旧任务已完成")));
        assert!(stale_done.is_none());
        assert!(
            panel.running,
            "stale done cleared newer operation busy state"
        );
        assert_ne!(panel.status_message.as_deref(), Some("旧任务已完成"));
        assert!(panel.apply_progress(
            seq2,
            GeoUpdateProgress::bounded(GeoUpdateStage::Verifying, 45, "新任务校验中"),
        ));
        assert_eq!(panel.status_message.as_deref(), Some("新任务校验中"));
    }

    #[test]
    fn error_and_noop_results_are_truthful() {
        let mut panel = GeoUpdatePanelState::default();
        let seq = panel.begin();
        let prev_pct = panel.progress.as_ref().map(|p| p.percent).unwrap_or(0);
        let err = AppError::new(AppErrorKind::ProfileDownload, "SHA-256 mismatch");
        panel.apply_done(seq, Err(err));
        assert!(!panel.running);
        assert_eq!(panel.last_succeeded, Some(false));
        assert!(panel.status_message.as_deref().unwrap().contains("未生效"));
        assert_eq!(panel.progress.as_ref().unwrap().percent, prev_pct);

        let seq2 = panel.begin();
        panel.apply_done(
            seq2,
            Ok(report(false, false, true, "当前已是最新版本，无需重启")),
        );
        assert_eq!(
            panel.progress.as_ref().unwrap().stage,
            GeoUpdateStage::NoChange
        );
        assert_eq!(panel.last_succeeded, Some(true));
        assert_eq!(
            panel.status_message.as_deref(),
            Some("当前已是最新版本，无需重启")
        );
    }
}
