use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gpui_proxy_app_service::{
    AppActor, AppActorHandle, AppActorOptions, AppErrorKind, AppPaths, AppRuntime, AppSnapshot,
    CoreLifecycleState, HostKind, HostSwitchPhase, HostSwitchRecord, RecoverableErrorSnapshot,
    ServiceConnectionState, ServiceInstallRequirement, SettingsPatch, SystemProxyOwnership,
};
use gpui_proxy_platform::privilege::ElevationError;

use crate::test_support::{
    MemoryAutoLaunchBackend, MemoryDeepLinkBackend, MemoryProxyBackend, ScriptedElevationLauncher,
    default_app_snapshot,
};
use crate::tun::elevation::{ElevatedServiceAction, ElevationLauncher, WindowsElevationLauncher};
use crate::tun::{self, ElevationUiState};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_nanos();
        let resolved = std::fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp dir");
        let text = resolved.to_string_lossy();
        let root = match text.strip_prefix(r"\\?\") {
            Some(rest) if !rest.starts_with(r"UNC\") => PathBuf::from(rest),
            _ => resolved,
        };
        let path = root.join(format!(
            "gpui-proxy-tun-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn unique_pipe_name(tag: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    format!(
        r"\\.\pipe\gpui-proxy-tun-{tag}-{}-{nanos}",
        std::process::id()
    )
}

fn free_ports(count: usize) -> Vec<u16> {
    let mut held = Vec::new();
    let mut out = Vec::new();
    while out.len() < count {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free port");
        let port = listener.local_addr().unwrap().port();
        if !out.contains(&port) {
            out.push(port);
            held.push(listener);
        }
    }
    out
}

fn base_actor_options(paths: &AppPaths) -> AppActorOptions {
    let mut opts = AppActorOptions::default();
    opts.paths = Some(paths.clone());
    opts.service_status_timeout = Duration::from_secs(1);
    opts.host_switch_timeout = Duration::from_secs(30);
    opts.host_switch_reconcile_timeout = Duration::from_secs(5);
    opts.with_sysproxy_backend(MemoryProxyBackend::default())
        .with_auto_launch_backend(MemoryAutoLaunchBackend::default())
        .with_deep_link_backend(MemoryDeepLinkBackend::default())
}

fn spawn_ready_actor(label: &str, installed: bool) -> (AppRuntime, AppActorHandle, TempDirGuard) {
    let tmp = TempDirGuard::new(label);
    let runtime = AppRuntime::new(2).expect("create runtime");
    let rt = runtime.handle();
    let paths = AppPaths::new(tmp.path().join("ui-home"));
    let mut opts = base_actor_options(&paths)
        .with_service_installed(installed)
        .with_service_pipe_name(unique_pipe_name("absent"));
    opts.service_status_timeout = Duration::from_millis(800);
    let actor = AppActor::spawn(&rt, opts).expect("spawn actor");
    (runtime, actor, tmp)
}

fn base_snapshot() -> AppSnapshot {
    let mut snap = default_app_snapshot();
    snap.phase = gpui_proxy_app_service::ActorPhase::Ready;
    snap
}

fn sample_record(phase: HostSwitchPhase, from: HostKind, to: HostKind) -> HostSwitchRecord {
    HostSwitchRecord {
        operation_id: "00000000-1111-2222-3333-444444444444".to_owned(),
        from_host: from,
        to_host: to,
        phase,
        prev_system_proxy_enabled: true,
    }
}

#[test]
fn tun_switch_never_shows_active_before_commit_and_locks_sysproxy() {
    let mut snap = base_snapshot();
    snap.service.installed = true;
    snap.service.install_required = false;
    snap.service.install_requirement = ServiceInstallRequirement::NotRequired;

    let ordinary = tun::presentation::tun_status_presentation(&snap, false);
    assert!(!ordinary.switch_checked);
    assert!(!ordinary.switch_disabled);
    assert_eq!(ordinary.badge_text, "普通本地模式");
    assert!(!tun::presentation::sysproxy_blocked_by_tun(&snap));

    snap.tun.enabled = true;
    snap.active_host = HostKind::Service;
    snap.tun.active = false;
    let pending_flag = tun::presentation::tun_status_presentation(&snap, false);
    assert!(
        !pending_flag.switch_checked,
        "never show TUN on from flag alone"
    );
    assert_ne!(pending_flag.headline, "TUN 模式已启用并已提交");

    snap.tun.active = true;
    snap.host_switch = Some(sample_record(
        HostSwitchPhase::TargetStarted,
        HostKind::Local,
        HostKind::Service,
    ));
    let mid_commit = tun::presentation::tun_status_presentation(&snap, false);
    assert!(
        !mid_commit.switch_checked,
        "uncommitted host_switch must stay off"
    );
    assert!(mid_commit.switch_disabled);

    snap.host_switch = None;
    let committed = tun::presentation::tun_status_presentation(&snap, false);
    assert!(committed.switch_checked);
    assert!(committed.headline.contains("已提交"));
    assert_eq!(committed.tone, tun::BannerTone::Success);
    assert!(tun::presentation::sysproxy_switch_disabled(&snap, false));
    let hint = tun::presentation::system_proxy_mutex_hint(&snap).unwrap();
    assert!(hint.contains("互斥") && hint.contains("HKCU"));

    snap.system_proxy.enabled = true;
    assert!(
        !tun::presentation::sysproxy_switch_disabled(&snap, false),
        "user must still be able to switch OFF an anomalous active sysproxy"
    );
    assert!(tun::presentation::sysproxy_blocked_by_tun(&snap));

    snap.tun.active = false;
    snap.active_host = HostKind::Local;
    snap.tun.enabled = false;
    snap.service.desired_running = true;
    assert!(
        tun::presentation::sysproxy_blocked_by_tun(&snap),
        "service desired_running must also hold sysproxy mutex"
    );
    snap.service.desired_running = false;
    snap.service.state = CoreLifecycleState::Running;
    assert!(tun::presentation::sysproxy_blocked_by_tun(&snap));
}

#[test]
fn host_switch_phases_render_monotonic_progress_and_honest_labels() {
    let phases = HostSwitchPhase::ALL;
    for (idx, phase) in phases.into_iter().enumerate() {
        let rec = sample_record(phase, HostKind::Local, HostKind::Service);
        let view = tun::presentation::host_switch_progress_presentation(&rec);
        assert_eq!(view.fraction_num, (idx + 1) as u32);
        assert_eq!(view.fraction_den, 4);
        assert!(view.step_label.contains(&format!("{}/4", idx + 1)));
        assert!(!view.announcement.is_empty());
        assert!(view.announcement.contains("普通本地") || view.direction.contains("普通本地"));
        assert!(view.announcement.contains("不会显示 TUN 已启用"));

        let mut snap = base_snapshot();
        snap.host_switch = Some(rec);
        snap.tun.switching = true;
        assert!(tun::presentation::tun_switch_disabled(&snap, false));
        assert!(tun::presentation::sysproxy_switch_disabled(&snap, false));
        assert!(
            tun::presentation::system_proxy_mutex_hint(&snap)
                .unwrap()
                .contains("宿主切换进行中")
        );
    }
    let back = tun::presentation::host_switch_progress_presentation(&sample_record(
        HostSwitchPhase::OldStopped,
        HostKind::Service,
        HostKind::Local,
    ));
    assert_eq!(back.direction, "TUN 特权服务 → 普通本地");
}

fn empty_maintenance_context() -> tun::MaintenanceContext {
    let svc = gpui_proxy_app_service::ServiceSnapshot::default();
    tun::MaintenanceContext {
        before: tun::ServiceMaintenanceSnapshot::capture(&svc, None),
        after_hashes: tun::elevation::BinaryHashes::default(),
    }
}

#[test]
fn elevation_results_distinguish_cancel_failure_launch_and_confirmed_install() {
    let launcher = ScriptedElevationLauncher::from_script("cancel,ok,exit:9,fail").unwrap();
    let req = tun::elevation::build_service_elevation_request(
        ElevatedServiceAction::Install,
        Some("C:\\Program Files\\gpui-proxy\\gpui-proxy-service-setup.exe".into()),
        None,
    )
    .expect("build elevation request with resolved current user SID");
    assert_eq!(
        req.exe,
        PathBuf::from("C:\\Program Files\\gpui-proxy\\gpui-proxy-service-setup.exe")
    );
    let current_sid = gpui_proxy_platform::current_user_sid().expect("current user sid");
    assert_eq!(
        req.args,
        vec![
            "--install-service".to_owned(),
            "--authorized-user-sid".to_owned(),
            current_sid,
        ]
    );
    let ctx = empty_maintenance_context();

    let r1 = launcher.run(&req);
    assert_eq!(
        r1,
        Err(gpui_proxy_platform::privilege::ElevationError::UserCancelled)
    );
    let s1 = ElevationUiState::from_elevation_result(ElevatedServiceAction::Install, &r1, &ctx);
    let b1 = s1.banner(false).expect("cancel banner");
    assert_eq!(
        s1,
        ElevationUiState::UacCancelled {
            action: ElevatedServiceAction::Install
        }
    );
    assert_eq!(b1.tone, tun::BannerTone::Warning);
    assert!(b1.title.contains("已取消 UAC"));
    assert!(b1.can_retry_elevation && b1.dismissible);
    assert!(!b1.can_refresh_service);
    assert!(b1.next_step.contains("再次尝试") || b1.next_step.contains("你可以"));

    let r2 = launcher.run(&req);
    assert_eq!(r2, Ok(0));
    let s2 = ElevationUiState::from_elevation_result(ElevatedServiceAction::Install, &r2, &ctx);
    let b2 = s2.banner(false).unwrap();
    assert!(matches!(
        s2,
        ElevationUiState::LaunchedPendingConfirmation {
            action: ElevatedServiceAction::Install,
            exit_code: 0,
            ..
        }
    ));
    assert_eq!(b2.tone, tun::BannerTone::Info);
    assert!(b2.title.contains("等待完成确认"));
    assert!(b2.can_refresh_service);

    let installed_svc = gpui_proxy_app_service::ServiceSnapshot {
        installed: true,
        install_required: false,
        install_requirement: ServiceInstallRequirement::NotRequired,
        ..Default::default()
    };
    let pre_launch =
        tun::confirm_elevation_after_status_refresh(&s2, 1, 1, Some(&installed_svc), None);
    assert_eq!(
        pre_launch, s2,
        "refresh started before launch must never confirm"
    );
    let failed_post = tun::confirm_elevation_after_status_refresh(&s2, 2, 1, None, None);
    assert_eq!(
        failed_post, s2,
        "failed post-launch refresh must stay pending"
    );

    let post_launch =
        tun::confirm_elevation_after_status_refresh(&s2, 2, 1, Some(&installed_svc), None);
    let b3 = post_launch.banner(false).unwrap();
    assert_eq!(
        post_launch,
        ElevationUiState::ConfirmedInstalled {
            action: ElevatedServiceAction::Install
        }
    );
    assert_eq!(b3.tone, tun::BannerTone::Success);
    assert!(b3.detail.contains("日常"));

    let r_code = launcher.run(&req);
    assert_eq!(r_code, Ok(9));
    let s_code =
        ElevationUiState::from_elevation_result(ElevatedServiceAction::Install, &r_code, &ctx);
    assert_eq!(
        s_code,
        ElevationUiState::InstallerFailed {
            action: ElevatedServiceAction::Install,
            exit_code: 9,
        }
    );
    let b_code = s_code.banner(false).unwrap();
    assert_eq!(b_code.tone, tun::BannerTone::Danger);
    assert!(b_code.title.contains('9'));
    assert!(!s_code.needs_post_launch_refresh());

    let r3 = launcher.run(&req);
    let s4 = ElevationUiState::from_elevation_result(ElevatedServiceAction::Install, &r3, &ctx);
    let b4 = s4.banner(false).unwrap();
    assert!(matches!(s4, ElevationUiState::LaunchFailed { .. }));
    assert_eq!(b4.tone, tun::BannerTone::Danger);
    assert!(b4.detail.contains("ShellExecuteExW") || b4.detail.contains("runas"));
    assert!(b4.detail.contains("SE_ERR=2"));
    assert!(b4.can_retry_elevation);
    assert!(b4.next_step.contains("排查建议"));
    assert!(b4.announcement.contains(&b4.title));

    let r4 = launcher.run(&req);
    assert!(r4.is_err(), "queue exhausted repeats last scripted outcome");
    assert_eq!(launcher.calls().len(), 5);
    assert_eq!(launcher.calls()[0].exe, req.exe);
}

#[test]
fn repair_and_upgrade_launch_from_installed_stay_pending_until_post_launch_refresh() {
    for action in [
        ElevatedServiceAction::Install,
        ElevatedServiceAction::Repair,
        ElevatedServiceAction::Upgrade,
    ] {
        let already_ready = gpui_proxy_app_service::ServiceSnapshot {
            installed: true,
            install_required: false,
            install_requirement: ServiceInstallRequirement::NotRequired,
            ..Default::default()
        };
        let mut before =
            tun::ServiceMaintenanceSnapshot::capture(&already_ready, Some("v1".into()));
        before.service_exe_sha256 = Some("svc-v1".into());
        before.core_exe_sha256 = Some("core-v1".into());
        let context = tun::MaintenanceContext {
            before,
            after_hashes: tun::elevation::BinaryHashes {
                service_exe: Some("svc-v1".into()),
                core_exe: Some("core-v1".into()),
            },
        };
        let launched = ElevationUiState::from_elevation_result(action, &Ok(0), &context);
        assert!(launched.needs_post_launch_refresh());
        assert!(matches!(
            launched,
            ElevationUiState::LaunchedPendingConfirmation { .. }
        ));
        assert!(
            launched
                .banner(false)
                .unwrap()
                .title
                .contains("等待完成确认")
        );
        assert_eq!(launched.banner(false).unwrap().tone, tun::BannerTone::Info);

        assert_eq!(
            tun::confirm_elevation_after_status_refresh(
                &launched,
                5,
                5,
                Some(&already_ready),
                Some("v1"),
            ),
            launched,
            "same-sequence pre-launch snapshot must not confirm {action:?}"
        );
        let mut files_incomplete = already_ready.clone();
        files_incomplete.install_requirement = ServiceInstallRequirement::FilesIncomplete;
        assert_eq!(
            tun::confirm_elevation_after_status_refresh(
                &launched,
                6,
                5,
                Some(&files_incomplete),
                Some("v1"),
            ),
            launched
        );
        assert_eq!(
            tun::confirm_elevation_after_status_refresh(&launched, 6, 5, None, None),
            launched
        );

        let after_version = if action == ElevatedServiceAction::Upgrade {
            Some("v2")
        } else {
            Some("v1")
        };
        let confirmed = tun::confirm_elevation_after_status_refresh(
            &launched,
            6,
            5,
            Some(&already_ready),
            after_version,
        );
        if action == ElevatedServiceAction::Upgrade {
            assert_eq!(
                confirmed,
                ElevationUiState::ConfirmedInstalled { action },
                "version change after exit 0 confirms upgrade"
            );
        } else {
            assert_eq!(confirmed, ElevationUiState::ConfirmedInstalled { action });
        }
        assert!(!confirmed.needs_post_launch_refresh());
    }
}

#[test]
fn nonzero_exit_and_unchanged_upgrade_never_report_false_success() {
    let svc_ready = gpui_proxy_app_service::ServiceSnapshot {
        installed: true,
        install_required: false,
        install_requirement: ServiceInstallRequirement::NotRequired,
        ..Default::default()
    };
    let mut before = tun::ServiceMaintenanceSnapshot::capture(&svc_ready, Some("1.19.35".into()));
    before.service_exe_sha256 = Some("svc-a".into());
    before.core_exe_sha256 = Some("core-a".into());

    assert_eq!(
        tun::evaluate_maintenance_check(
            ElevatedServiceAction::Repair,
            1,
            &before,
            Some(&svc_ready),
            Some("1.19.35"),
            &tun::elevation::BinaryHashes {
                service_exe: Some("svc-a".into()),
                core_exe: Some("core-a".into()),
            },
        ),
        tun::MaintenanceCheck::Failed,
        "nonzero exit code fails even when service was already healthy before"
    );

    let unchanged_upgrade = tun::evaluate_maintenance_check(
        ElevatedServiceAction::Upgrade,
        0,
        &before,
        Some(&svc_ready),
        Some("1.19.35"),
        &tun::elevation::BinaryHashes {
            service_exe: Some("svc-a".into()),
            core_exe: Some("core-a".into()),
        },
    );
    assert!(matches!(
        unchanged_upgrade,
        tun::MaintenanceCheck::Unconfirmed(_)
    ));

    let context = tun::MaintenanceContext {
        before: before.clone(),
        after_hashes: tun::elevation::BinaryHashes {
            service_exe: Some("svc-a".into()),
            core_exe: Some("core-a".into()),
        },
    };
    let pending =
        ElevationUiState::from_elevation_result(ElevatedServiceAction::Upgrade, &Ok(0), &context);
    let unconfirmed = tun::confirm_elevation_after_status_refresh(
        &pending,
        10,
        9,
        Some(&svc_ready),
        Some("1.19.35"),
    );
    assert!(matches!(
        unconfirmed,
        ElevationUiState::UnconfirmedOutcome { .. }
    ));
    assert_eq!(
        unconfirmed.banner(false).unwrap().tone,
        tun::BannerTone::Warning
    );

    let bin_changed = tun::MaintenanceContext {
        before,
        after_hashes: tun::elevation::BinaryHashes {
            service_exe: Some("svc-b".into()),
            core_exe: Some("core-a".into()),
        },
    };
    assert_eq!(
        tun::evaluate_maintenance_check(
            ElevatedServiceAction::Upgrade,
            0,
            &bin_changed.before,
            Some(&svc_ready),
            Some("1.19.35"),
            &bin_changed.after_hashes,
        ),
        tun::MaintenanceCheck::Confirmed,
        "protected service binary hash change after exit 0 confirms upgrade"
    );

    let mut local_uninstalled = base_snapshot();
    local_uninstalled.service.installed = false;
    local_uninstalled.recoverable_error = Some(RecoverableErrorSnapshot {
        kind: AppErrorKind::ServiceNotInstalled,
        message: "TUN service is not installed".to_owned(),
        recoverable: true,
        target_host: Some(HostKind::Service),
    });
    let issue = tun::presentation::tun_issue_presentation(
        &local_uninstalled,
        None,
        tun::presentation::IssueBusyState::default(),
        false,
    )
    .unwrap();
    assert!(
        issue.refresh_service,
        "refresh service status must be allowed even when service is not installed"
    );
}

#[test]
fn ots_elevation_request_passes_current_user_sid_and_fails_honestly_without_sid() {
    let current_sid =
        gpui_proxy_platform::current_user_sid().expect("resolve current non-elevated user SID");
    assert!(current_sid.starts_with("S-1-5-"));
    assert_ne!(
        current_sid, "S-1-5-18",
        "never substitute SYSTEM/elevated admin"
    );

    for action in ElevatedServiceAction::ALL {
        let req = tun::elevation::build_service_elevation_request(
            action,
            Some(r"C:\Install Dir With Space\gpui-proxy-service-setup.exe".into()),
            None,
        )
        .expect("build OTS elevation request");
        assert_eq!(
            req.args,
            vec![
                action.verb_arg().to_owned(),
                "--authorized-user-sid".to_owned(),
                current_sid.clone(),
            ]
        );
        let quoted =
            gpui_proxy_platform::privilege::quote_windows_args(req.args.iter().map(String::as_str))
                .expect("quote elevation args");
        assert_eq!(
            quoted,
            format!("{} --authorized-user-sid {current_sid}", action.verb_arg())
        );

        let explicit_sid = "S-1-5-21-1000-2000-3000-1005";
        let explicit_req = tun::elevation::build_service_elevation_request_with_sid(
            action,
            None,
            Some(Path::new(r"D:\Apps\gpui-proxy\gpui-proxy.exe")),
            explicit_sid,
        )
        .expect("build request with explicit pre-elevation SID");
        assert_eq!(
            explicit_req.args,
            vec![
                action.verb_arg().to_owned(),
                "--authorized-user-sid".to_owned(),
                explicit_sid.to_owned(),
            ]
        );

        for bad_sid in ["", "   ", "not-a-sid", "S-1-5-21-x"] {
            assert!(
                tun::elevation::build_service_elevation_request_with_sid(
                    action, None, None, bad_sid
                )
                .is_err(),
                "malformed SID must fail before launching: {bad_sid:?}"
            );
        }
    }
}

#[test]
fn test_core_paths_have_no_hardcoded_developer_fallbacks() {
    let source = include_str!("tests_tun.rs");
    assert!(
        !source.contains(concat!(r"D:\Work", r"\g-proxy")),
        "tests_tun.rs must not embed developer machine absolute paths"
    );
    assert!(source.contains("GPUI_PROXY_TEST_CORE"));
    assert!(source.contains("GPUI_PROXY_TEST_CORE_PATH"));
    assert!(!source.contains(concat!("\"..", "/")));
    assert!(!source.contains(concat!("\"..", "\\")));
    let primary = source.find("\"GPUI_PROXY_TEST_CORE\"").unwrap();
    let alias = source.find("\"GPUI_PROXY_TEST_CORE_PATH\"").unwrap();
    assert!(
        primary < alias,
        "GPUI_PROXY_TEST_CORE must be checked first"
    );
}

#[test]
fn installer_resolution_and_validation_boundaries() {
    let cwd = PathBuf::from("D:\\Tools\\app\\gpui-proxy.exe");
    assert_eq!(
        tun::elevation::resolve_service_installer_exe(None, Some(&cwd)),
        PathBuf::from("D:\\Tools\\app\\gpui-proxy-service-setup.exe")
    );
    assert_eq!(
        tun::elevation::resolve_service_installer_exe(Some("   ".into()), Some(&cwd)),
        PathBuf::from("D:\\Tools\\app\\gpui-proxy-service-setup.exe")
    );
    assert_eq!(
        tun::elevation::resolve_service_installer_exe(
            Some("D:\\setup\\svc.exe".into()),
            Some(&cwd)
        ),
        PathBuf::from("D:\\setup\\svc.exe")
    );
    assert!(tun::elevation::validate_service_installer_exe(Path::new("setup.exe")).is_err());
    assert!(
        tun::elevation::validate_service_installer_exe(Path::new("C:\\tmp\\setup.ps1")).is_err()
    );
    assert!(
        tun::elevation::validate_service_installer_exe(Path::new("C:\\tmp\\setup.EXE")).is_ok()
    );
    assert_eq!(ElevatedServiceAction::Repair.verb_arg(), "--repair-service");
    assert_eq!(
        ElevatedServiceAction::Upgrade.verb_arg(),
        "--upgrade-service"
    );
    assert!(matches!(
        WindowsElevationLauncher.run(
            &tun::elevation::build_service_elevation_request(
                ElevatedServiceAction::Repair,
                Some("relative-setup.exe".into()),
                None,
            )
            .expect("build repair elevation request"),
        ),
        Err(ElevationError::InvalidTarget(_))
    ));
    assert!(matches!(
        WindowsElevationLauncher.run(
            &tun::elevation::build_service_elevation_request(
                ElevatedServiceAction::Upgrade,
                Some(r"D:\nonexistent-m24-test-dir\missing-setup.exe".into()),
                None,
            )
            .expect("build upgrade elevation request"),
        ),
        Err(ElevationError::InvalidTarget(_))
    ));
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
fn elevation_preview_cached_once_and_render_reads_only_cache() {
    let current_exe = Path::new(r"D:\Tools\app\gpui-proxy.exe");
    let installer = Some(std::ffi::OsString::from(
        r"D:\Custom Setup\gpui-proxy-service-setup.exe",
    ));
    let sid = "S-1-5-21-1000-2000-3000-1005";

    for action in ElevatedServiceAction::ALL {
        let built = tun::elevation::build_service_elevation_request_with_sid(
            action,
            installer.clone(),
            Some(current_exe),
            sid,
        );
        let preview = tun::elevation::build_elevation_preview_from_result(action, built);
        assert_eq!(preview.action, action);
        assert!(preview.sid_resolved);
        assert!(
            preview
                .preview_text
                .contains(r"D:\Custom Setup\gpui-proxy-service-setup.exe")
        );
        assert!(preview.preview_text.contains(sid));
        assert!(preview.preview_text.contains("--authorized-user-sid"));
        assert!(!preview.preview_text.contains("runas"));
        assert!(!preview.preview_text.contains("ShellExecute"));

        for bad_sid in ["", "   ", "not-a-sid", "S-1-5-21-x"] {
            let bad_req = tun::elevation::build_service_elevation_request_with_sid(
                action,
                installer.clone(),
                Some(current_exe),
                bad_sid,
            );
            let bad_preview = tun::elevation::build_elevation_preview_from_result(action, bad_req);
            assert!(!bad_preview.sid_resolved);
            assert!(bad_preview.preview_text.contains("SID 解析失败"));
            let trimmed = bad_sid.trim();
            if !trimmed.is_empty() {
                assert!(!bad_preview.preview_text.contains(trimmed));
            }
        }
    }

    let real_preview = tun::elevation::build_elevation_preview(
        ElevatedServiceAction::Install,
        installer,
        Some(current_exe),
    );
    assert!(real_preview.sid_resolved);
    assert!(real_preview.preview_text.contains("S-1-5-"));

    let tun_views_src = [
        include_str!("tun/guide.rs"),
        include_str!("tun/elevation.rs"),
    ]
    .concat();
    let render_body = extract_fn_body(&tun_views_src, "fn render_service_guide_modal(");
    for forbidden in [
        "build_service_elevation_request(",
        "build_service_elevation_request_with_sid(",
        "service_installer_env_override(",
        "current_user_sid(",
        "current_exe(",
        "std::env",
        "std::fs",
    ] {
        assert!(
            !render_body.contains(forbidden),
            "render_service_guide_modal must not contain {forbidden}"
        );
    }
    assert!(render_body.contains(".elevation_preview"));
    assert!(render_body.contains("preview.action == action"));
    assert!(render_body.contains("preview.sid_resolved"));

    let begin_body = extract_fn_body(&tun_views_src, "fn begin_elevation_confirm(");
    assert!(begin_body.contains("tun::build_elevation_preview("));
    assert!(begin_body.contains("tun::service_installer_env_override()"));
    assert!(begin_body.contains("self.tun.elevation_preview = Some("));

    let confirm_body = extract_fn_body(&tun_views_src, "fn confirm_elevation_action(");
    assert!(confirm_body.contains("tun::build_service_elevation_request("));
    assert!(confirm_body.contains("tun::service_installer_env_override()"));
    assert!(confirm_body.contains("self.tun.elevation_preview = None"));
}

#[test]
fn issue_busy_state_uses_only_typed_busy_op_mapping() {
    use crate::state::busy::BusyOp;

    let busy = std::collections::BTreeSet::from([
        BusyOp::TunSwitch,
        BusyOp::ServiceRefresh,
        BusyOp::Core,
        BusyOp::TunStack,
    ]);
    let state = tun::presentation::issue_busy_state(&busy);
    assert_eq!(
        state,
        tun::presentation::IssueBusyState {
            retry_switch: true,
            reconnect_service: false,
            refresh_service: true,
        }
    );
    assert_eq!(
        tun::presentation::issue_busy_state(&std::collections::BTreeSet::new()),
        tun::presentation::IssueBusyState::default()
    );

    let tun_src = [
        include_str!("tun/mod.rs"),
        include_str!("tun/elevation.rs"),
        include_str!("tun/presentation.rs"),
    ]
    .concat();
    for removed in [
        "TUN_BUSY_KEY",
        "TUN_STACK_BUSY_KEY",
        "SERVICE_RECONNECT_BUSY_KEY",
        "SERVICE_REFRESH_BUSY_KEY",
        "ELEVATION_BUSY_KEY",
        "BTreeSet<String>",
    ] {
        assert!(
            !tun_src.contains(removed),
            "legacy busy symbol remains: {removed}"
        );
    }
    let tun_views_src = [
        include_str!("tun/actions.rs"),
        include_str!("tun/overlays.rs"),
        include_str!("tun/widgets.rs"),
        include_str!("tun/guide.rs"),
    ]
    .concat();
    assert!(!tun_views_src.contains("const _:"));
    assert!(tun_views_src.contains("tun::issue_busy_state(&self.busy.ops)"));
    assert!(!tun_views_src.contains("fn issue_busy_state(&self)"));
}

#[test]
fn app_platform_boundaries_and_release_override_guards_hold_in_sources() {
    let tun_src = [
        include_str!("tun/mod.rs"),
        include_str!("tun/elevation.rs"),
        include_str!("tun/presentation.rs"),
    ]
    .concat();
    assert!(!tun_src.contains(concat!("windows", "_sys")));
    assert!(!tun_src.contains(concat!("un", "safe")));

    let main_src = [include_str!("main.rs"), include_str!("bootstrap.rs")].concat();
    assert!(main_src.contains("pub(crate) fn pipe_name_env_override()"));
    assert!(main_src.contains("pub(crate) fn service_pipe_env_override()"));

    let tun_views_src = extract_fn_body(
        include_str!("tun/elevation.rs"),
        "fn confirm_elevation_action(",
    );
    assert!(tun_views_src.contains("tun::service_installer_env_override()"));
    assert!(!tun_views_src.contains("var_os(SERVICE_INSTALLER_ENV)"));

    let win32_src = include_str!("platform_window/win32.rs");
    assert!(win32_src.starts_with("#![cfg(windows)]"));
    assert!(win32_src.contains("ICON_SMALL"));
    assert!(win32_src.contains("SMALL_ICON_PX"));
    let win32_mod_src = include_str!("platform_window/mod.rs");
    assert!(win32_mod_src.contains("#[cfg(windows)]"));

    assert_eq!(tun::elevation::service_installer_env_override(), None);
    assert!(crate::pipe_name_env_override().is_none());
    assert!(crate::service_pipe_env_override().is_none());
}

#[test]
fn persistent_recoverable_issues_expose_retry_return_and_dismiss_truthfully() {
    let mut snap = base_snapshot();
    snap.service.installed = true;
    snap.recoverable_error = Some(RecoverableErrorSnapshot {
        kind: AppErrorKind::ServiceNotInstalled,
        message: "TUN service is not installed".to_owned(),
        recoverable: true,
        target_host: Some(HostKind::Service),
    });
    let issue = tun::presentation::tun_issue_presentation(
        &snap,
        None,
        tun::presentation::IssueBusyState::default(),
        false,
    )
    .unwrap();
    assert_eq!(issue.kind_code, "ServiceNotInstalled");
    assert!(issue.open_install_guide && issue.retry_switch);
    assert!(!issue.return_ordinary, "already on ordinary local host");
    assert!(issue.has_recoverable && !issue.has_local_error);
    assert!(issue.safety_text.contains("当前宿主：普通本地"));
    assert!(issue.announcement.contains("ServiceNotInstalled"));

    let busy_issue = tun::presentation::tun_issue_presentation(
        &snap,
        None,
        tun::presentation::IssueBusyState {
            retry_switch: true,
            ..Default::default()
        },
        false,
    )
    .unwrap();
    assert!(
        !busy_issue.retry_switch,
        "in-flight retry disabled to avoid duplicates"
    );

    snap.recoverable_error = None;
    assert!(
        tun::presentation::tun_issue_presentation(
            &snap,
            None,
            tun::presentation::IssueBusyState::default(),
            false
        )
        .is_none()
    );

    snap.host_switch = Some(sample_record(
        HostSwitchPhase::Prepared,
        HostKind::Local,
        HostKind::Service,
    ));
    snap.tun.switching = true;
    snap.recoverable_error = Some(RecoverableErrorSnapshot {
        kind: AppErrorKind::ServiceUnavailable,
        message: "service unreachable during switch".to_owned(),
        recoverable: true,
        target_host: Some(HostKind::Service),
    });
    let unresolved = tun::presentation::tun_issue_presentation(
        &snap,
        None,
        tun::presentation::IssueBusyState::default(),
        false,
    )
    .unwrap();
    assert!(unresolved.retry_switch && unresolved.reconnect_service);
    assert!(
        !unresolved.return_ordinary,
        "set_tun_enabled is blocked until host_switch reconciles"
    );
    assert_eq!(unresolved.tone, tun::BannerTone::Warning);
    assert!(
        tun::presentation::tun_status_presentation(&snap, false)
            .badge_text
            .contains("待对账")
    );
    assert!(unresolved.safety_text.contains("重试切换"));
    snap.recoverable_error = None;
    snap.host_switch = None;
    snap.tun.switching = false;

    snap.active_host = HostKind::Service;
    snap.tun.enabled = true;
    snap.tun.active = false;
    snap.service.connected = false;
    snap.service.reconnecting = true;
    snap.service.connection = ServiceConnectionState::Reconnecting;
    let disconnected = tun::presentation::tun_issue_presentation(
        &snap,
        None,
        tun::presentation::IssueBusyState::default(),
        false,
    )
    .unwrap();
    assert_eq!(disconnected.tone, tun::BannerTone::Warning);
    assert!(disconnected.reconnect_service && disconnected.return_ordinary);
    assert!(!disconnected.has_recoverable);

    let mut local_snap = base_snapshot();
    let local_issue = tun::presentation::tun_issue_presentation(
        &local_snap,
        Some("系统代理开启未执行：TUN 互斥"),
        tun::presentation::IssueBusyState::default(),
        false,
    )
    .unwrap();
    assert!(local_issue.has_local_error && !local_issue.has_recoverable);
    assert!(
        !local_issue.return_ordinary,
        "already on ordinary local host"
    );
    assert!(local_issue.message.contains("互斥"));

    local_snap.active_host = HostKind::Service;
    assert!(tun::presentation::sysproxy_blocked_by_tun(&local_snap));
}

#[test]
fn service_summary_never_claims_tun_confirmed_before_commit_or_connection() {
    let mut snap = base_snapshot();
    snap.service.installed = false;
    assert!(tun::presentation::service_status_summary(&snap).starts_with("未安装"));

    snap.service = gpui_proxy_app_service::ServiceSnapshot {
        installed: true,
        install_required: false,
        install_requirement: ServiceInstallRequirement::NotRequired,
        tun_active: true,
        state: CoreLifecycleState::Running,
        connection: ServiceConnectionState::Disconnected,
        ..Default::default()
    };
    let disconnected_text = tun::presentation::service_status_summary(&snap);
    assert!(!disconnected_text.contains("已确认运行"));
    assert!(!disconnected_text.contains("等待提交确认"));

    snap.service.connection = ServiceConnectionState::Connected;
    snap.service.connected = true;
    snap.service.pid = Some(4242);
    snap.active_host = HostKind::Local;
    snap.tun.active = false;
    snap.host_switch = Some(sample_record(
        HostSwitchPhase::TargetStarted,
        HostKind::Local,
        HostKind::Service,
    ));
    let target_started = tun::presentation::service_status_summary(&snap);
    assert!(
        target_started.contains("目标内核进程已启动，等待提交确认"),
        "TargetStarted + connected + service.tun_active must use awaiting-commit wording: {target_started}"
    );
    assert!(
        !target_started.contains("已确认运行") && !target_started.contains("已提交运行"),
        "TargetStarted must never claim confirmed/active TUN: {target_started}"
    );
    assert!(!tun::presentation::tun_status_presentation(&snap, false).switch_checked);

    snap.host_switch = Some(sample_record(
        HostSwitchPhase::Committed,
        HostKind::Local,
        HostKind::Service,
    ));
    snap.tun.active = false;
    assert!(!tun::presentation::service_status_summary(&snap).contains("已确认运行"));

    snap.host_switch = None;
    snap.active_host = HostKind::Service;
    snap.tun.active = true;
    let committed_text = tun::presentation::service_status_summary(&snap);
    assert!(
        committed_text.contains("服务 TUN 已提交并确认运行") && committed_text.contains("PID 4242"),
        "committed TUN may show confirmed wording: {committed_text}"
    );
}

#[test]
fn disconnect_incident_dismissal_vs_recovery_and_new_incident() {
    let mut snap = base_snapshot();
    snap.active_host = HostKind::Service;
    snap.tun.enabled = true;
    snap.tun.active = false;
    snap.service.installed = true;
    snap.service.connected = false;
    snap.service.connection = ServiceConnectionState::Disconnected;
    snap.service.reconnecting = false;

    let mut tracker = tun::DisconnectIncidentTracker::default();
    tracker.observe(&snap);
    assert!(tracker.active && !tracker.dismissed);
    assert!(
        tun::presentation::tun_issue_presentation(
            &snap,
            None,
            tun::presentation::IssueBusyState::default(),
            tracker.dismissed
        )
        .is_some()
    );

    tracker.dismiss();
    assert!(tracker.dismissed);
    tracker.observe(&snap);
    assert!(
        tracker.dismissed,
        "observing same incident must not undo dismissal"
    );
    assert!(
        tun::presentation::tun_issue_presentation(
            &snap,
            None,
            tun::presentation::IssueBusyState::default(),
            tracker.dismissed
        )
        .is_none(),
        "dismissed disconnect-only banner must stay hidden during the same incident"
    );

    snap.service.connection = ServiceConnectionState::Reconnecting;
    snap.service.reconnecting = true;
    tracker.observe(&snap);
    assert!(
        tracker.dismissed,
        "Disconnected <-> Reconnecting flip within one incident must not re-pop banner"
    );
    assert!(
        tun::presentation::tun_issue_presentation(
            &snap,
            None,
            tun::presentation::IssueBusyState::default(),
            tracker.dismissed
        )
        .is_none()
    );

    snap.recoverable_error = Some(RecoverableErrorSnapshot {
        kind: AppErrorKind::ServiceReconnectFailed,
        message: "reconnect failed".to_owned(),
        recoverable: true,
        target_host: None,
    });
    assert!(
        tun::presentation::tun_issue_presentation(
            &snap,
            None,
            tun::presentation::IssueBusyState::default(),
            tracker.dismissed
        )
        .is_some(),
        "a real recoverable error still renders even if disconnect-only notice was dismissed"
    );
    snap.recoverable_error = None;

    snap.service.connection = ServiceConnectionState::Connected;
    snap.service.connected = true;
    snap.service.reconnecting = false;
    tracker.observe(&snap);
    assert!(
        !tracker.active && !tracker.dismissed,
        "recovery resets incident state"
    );

    snap.service.connected = false;
    snap.service.connection = ServiceConnectionState::Disconnected;
    tracker.observe(&snap);
    assert!(tracker.active && !tracker.dismissed);
    assert_eq!(
        tracker.incident_seq, 2,
        "new incident after recovery gets new sequence"
    );
    assert!(
        tun::presentation::tun_issue_presentation(
            &snap,
            None,
            tun::presentation::IssueBusyState::default(),
            tracker.dismissed
        )
        .is_some(),
        "new disconnect incident after recovery must show banner again"
    );

    snap.active_host = HostKind::Local;
    snap.tun.enabled = false;
    tracker.observe(&snap);
    assert!(!tracker.active && !tracker.dismissed);
}

#[test]
fn refresh_started_during_running_cannot_confirm_after_launcher_ok() {
    for action in [
        ElevatedServiceAction::Install,
        ElevatedServiceAction::Repair,
        ElevatedServiceAction::Upgrade,
    ] {
        let already_ready = gpui_proxy_app_service::ServiceSnapshot {
            installed: true,
            install_required: false,
            install_requirement: ServiceInstallRequirement::NotRequired,
            ..Default::default()
        };
        let mut query_seq: u64 = 0;
        let mut floor: u64 = 0;

        let running = ElevationUiState::Running(action);
        assert!(!running.needs_post_launch_refresh());

        query_seq += 1;
        let refresh_started_while_running_seq = query_seq;
        assert_eq!(
            floor, 0,
            "floor is not treated as post-launch before launcher Ok"
        );

        let mut before =
            tun::ServiceMaintenanceSnapshot::capture(&already_ready, Some("v1".into()));
        before.service_exe_sha256 = Some("svc-a".into());
        let ctx = tun::MaintenanceContext {
            before,
            after_hashes: tun::elevation::BinaryHashes {
                service_exe: Some("svc-b".into()),
                core_exe: None,
            },
        };
        let (pending, advanced_floor) =
            tun::apply_launcher_result_at_query_seq(action, &Ok(0), &ctx, query_seq, floor);
        floor = advanced_floor;
        assert!(matches!(
            pending,
            ElevationUiState::LaunchedPendingConfirmation { action: a, exit_code: 0, .. } if a == action
        ));
        assert_eq!(
            floor, refresh_started_while_running_seq,
            "installer exit 0 must advance floor to current query seq before exposing pending"
        );

        let after_stale_refresh = tun::confirm_elevation_after_status_refresh(
            &pending,
            refresh_started_while_running_seq,
            floor,
            Some(&already_ready),
            None,
        );
        assert_eq!(
            after_stale_refresh, pending,
            "refresh started during Running must not confirm {action:?} after launcher exit"
        );
        assert_eq!(
            after_stale_refresh.banner(false).unwrap().tone,
            tun::BannerTone::Info
        );

        query_seq += 1;
        let genuine_post_launch_seq = query_seq;
        let confirmed = tun::confirm_elevation_after_status_refresh(
            &pending,
            genuine_post_launch_seq,
            floor,
            Some(&already_ready),
            None,
        );
        assert_eq!(confirmed, ElevationUiState::ConfirmedInstalled { action });
        assert_eq!(
            tun::confirm_elevation_after_status_refresh(
                &confirmed,
                refresh_started_while_running_seq,
                floor,
                Some(&already_ready),
                None,
            ),
            confirmed,
            "late stale refresh completion must not disturb confirmed state"
        );
    }
}

#[test]
fn elevation_ordinary_return_gated_during_unresolved_host_switch() {
    let mut snap = base_snapshot();
    snap.host_switch = Some(sample_record(
        HostSwitchPhase::Prepared,
        HostKind::Service,
        HostKind::Local,
    ));
    snap.tun.switching = true;
    assert!(tun::can_direct_set_tun_enabled(&snap).is_err());

    let states = [
        ElevationUiState::UacCancelled {
            action: ElevatedServiceAction::Install,
        },
        ElevationUiState::LaunchFailed {
            action: ElevatedServiceAction::Repair,
            detail: "launch failed".to_owned(),
        },
        ElevationUiState::LaunchedPendingConfirmation {
            action: ElevatedServiceAction::Upgrade,
            exit_code: 0,
            context: empty_maintenance_context(),
        },
    ];
    for state in states {
        let gated = state.banner(true).unwrap();
        assert!(!gated.can_return_ordinary);
        assert!(gated.show_reconcile);
        assert!(
            gated.next_step.contains("重试切换") && gated.next_step.contains("对账"),
            "gated elevation banner must direct user to retry/reconcile: {}",
            gated.next_step
        );
        assert!(
            !gated.next_step.contains("或点击「返回普通模式」"),
            "gated text must not point at hidden return-ordinary button"
        );

        let ungated = state.banner(false).unwrap();
        assert!(ungated.can_return_ordinary);
        assert!(!ungated.show_reconcile);
    }

    snap.host_switch = None;
    snap.tun.switching = false;
    assert!(tun::can_direct_set_tun_enabled(&snap).is_ok());
}

#[test]
fn actor_not_installed_tun_flow_records_and_clears_recoverable_error() {
    let (runtime, actor, _tmp) = spawn_ready_actor("not-installed", false);
    let rt = runtime.handle();
    rt.tokio_handle().block_on(async {
        let initial = actor.recover_startup().await.expect("recover startup");
        assert_eq!(actor.snapshot().active_host, HostKind::Local);
        assert!(actor.snapshot().service.install_required);
        assert_eq!(
            actor.snapshot().service.install_requirement,
            ServiceInstallRequirement::NotInstalled
        );
        let _ = initial;

        let err = actor.set_tun_enabled(true).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::ServiceNotInstalled);
        let snap = actor.snapshot();
        assert_eq!(
            snap.recoverable_error.as_ref().map(|e| e.kind),
            Some(AppErrorKind::ServiceNotInstalled)
        );
        assert!(!snap.tun.enabled && !snap.tun.active);
        assert!(snap.host_switch.is_none());
        let issue = tun::presentation::tun_issue_presentation(
            &snap,
            None,
            tun::presentation::IssueBusyState::default(),
            false,
        )
        .unwrap();
        assert!(issue.open_install_guide && !issue.return_ordinary);

        actor.clear_recoverable_error().await.expect("clear error");
        assert!(actor.snapshot().recoverable_error.is_none());
        assert!(
            tun::presentation::tun_issue_presentation(
                &actor.snapshot(),
                None,
                tun::presentation::IssueBusyState::default(),
                false
            )
            .is_none()
        );

        actor.set_tun_stack("system").await.expect("set stack");
        assert_eq!(actor.snapshot().tun.stack, "system");
        assert_eq!(
            actor.set_tun_stack("not-a-stack").await.unwrap_err().kind,
            AppErrorKind::SettingsInvalid
        );
        assert_eq!(actor.snapshot().tun.stack, "system");

        actor
            .set_tun_enabled(false)
            .await
            .expect("idempotent local off");
        assert_eq!(actor.snapshot().active_host, HostKind::Local);
        let report = actor.shutdown().await.expect("shutdown");
        assert!(
            report.clean_exit,
            "clean shutdown expected: {:?}",
            report.errors
        );
    });
}

#[test]
fn unreachable_service_switch_failure_stays_persistent_until_safe_return_or_dismiss() {
    let tmp = TempDirGuard::new("unreachable-svc");
    let runtime = AppRuntime::new(2).unwrap();
    let rt = runtime.handle();
    let paths = AppPaths::new(tmp.path().join("ui-home"));
    let mut opts = base_actor_options(&paths)
        .with_service_installed(true)
        .with_service_pipe_name(unique_pipe_name("never-listening"));
    opts.service_status_timeout = Duration::from_millis(600);
    opts.host_switch_reconcile_timeout = Duration::from_secs(1);
    let actor = AppActor::spawn(&rt, opts).expect("spawn actor");
    rt.tokio_handle().block_on(async {
        let _ = actor.recover_startup().await;
        assert_eq!(actor.snapshot().active_host, HostKind::Local);
        let err = actor
            .set_tun_enabled(true)
            .await
            .expect_err("unreachable service cannot enable TUN");
        assert!(
            matches!(
                err.kind,
                AppErrorKind::ServiceUnavailable
                    | AppErrorKind::HostSwitchFailed
                    | AppErrorKind::ServiceReconnectFailed
            ),
            "unexpected kind: {:?}",
            err.kind
        );
        let snap = actor.snapshot();
        assert!(!snap.tun.active);
        assert!(
            snap.recoverable_error.is_some(),
            "failure must persist in snapshot"
        );
        let issue = tun::presentation::tun_issue_presentation(
            &snap,
            None,
            tun::presentation::IssueBusyState::default(),
            false,
        )
        .unwrap();
        assert!(issue.has_recoverable && !issue.message.is_empty());
        assert!(!issue.announcement.is_empty());

        let report = actor.shutdown().await.expect("shutdown after failure");
        let _ = report;
    });
}

fn find_console_service_exe() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(p) = std::env::var_os("GPUI_PROXY_TEST_SERVICE")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
    {
        candidates.push(p);
    }
    if let Ok(current_exe) = std::env::current_exe()
        && let Some(exe_dir) = current_exe.parent()
    {
        candidates.push(exe_dir.join("gpui-proxy-service.exe"));
        if let Some(parent_dir) = exe_dir.parent() {
            candidates.push(parent_dir.join("gpui-proxy-service.exe"));
        }
    }
    candidates.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("workspace root")
            .join("target/debug/gpui-proxy-service.exe"),
    );
    candidates.into_iter().find(|p| p.exists())
}

fn find_mihomo_exe() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    for var in ["GPUI_PROXY_TEST_CORE", "GPUI_PROXY_TEST_CORE_PATH"] {
        if let Some(p) = std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
        {
            candidates.push(p);
        }
    }
    candidates.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("workspace root")
            .join("resources/core/mihomo.exe"),
    );
    candidates.into_iter().find(|p| p.is_file())
}

#[test]
fn real_console_service_switch_ui_restart_reconnect_and_ordinary_return() {
    let Some(service_exe) = find_console_service_exe() else {
        eprintln!("skipping real console service test: gpui-proxy-service.exe not found");
        return;
    };
    let Some(core_exe) = find_mihomo_exe() else {
        eprintln!("skipping real console service test: mihomo.exe not found");
        return;
    };
    let tmp = TempDirGuard::new("real-switch");
    let service_data = tmp.path().join("service-data");
    std::fs::create_dir_all(&service_data).unwrap();
    let stderr_path = tmp.path().join("service-stderr.log");
    let stdout_path = tmp.path().join("service-stdout.log");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let stdout_file = std::fs::File::create(&stdout_path).unwrap();
    let pipe_name = unique_pipe_name("live-svc");

    let child = Command::new(&service_exe)
        .arg("--console")
        .arg("--data-dir")
        .arg(&service_data)
        .arg("--core-exe")
        .arg(&core_exe)
        .arg("--pipe-name")
        .arg(&pipe_name)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn console service child (no --force-tun, no SCM, no UAC)");
    let mut child_guard = ChildGuard(child);

    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        if log.contains("listening on") {
            break;
        }
        if let Some(status) = child_guard.0.try_wait().expect("try_wait service") {
            panic!("console service exited early ({status}): {log}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for service pipe: {log}"
        );
        std::thread::sleep(Duration::from_millis(150));
    }

    let runtime = AppRuntime::new(4).unwrap();
    let rt = runtime.handle();
    let ui_home = tmp.path().join("ui-home");
    let app_paths = AppPaths::new(&ui_home);
    let ports = free_ports(4);

    rt.tokio_handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(180), async {
            let make_opts = || {
                let mut opts = base_actor_options(&app_paths)
                    .with_service_pipe_name(&pipe_name)
                    .with_service_installed(true)
                    .with_core_path(&core_exe);
                opts.service_status_timeout = Duration::from_secs(5);
                opts.service_poll_interval = Duration::from_millis(500);
                opts
            };

            let actor1 = AppActor::spawn(&rt, make_opts()).expect("spawn actor1");
            actor1
                .recover_startup()
                .await
                .expect("actor1 recover startup");
            actor1
                .update_settings(SettingsPatch {
                    mixed_port: Some(ports[0]),
                    controller_port: Some(ports[1]),
                    ..Default::default()
                })
                .await
                .expect("set isolated ports");

            let local_status = actor1.start_core().await.expect("start local core");
            assert_eq!(local_status.state, CoreLifecycleState::Running);
            let local_pid = local_status.pid.expect("local pid");
            actor1
                .set_system_proxy(true)
                .await
                .expect("apply memory sysproxy");
            let before = actor1.snapshot();
            assert_eq!(before.system_proxy.ownership, SystemProxyOwnership::Applied);
            assert!(!tun::presentation::sysproxy_blocked_by_tun(&before));
            assert!(!tun::presentation::sysproxy_switch_disabled(&before, false));

            actor1
                .set_tun_enabled(true)
                .await
                .expect("switch ordinary -> TUN service");
            let on_snap = actor1.snapshot();
            assert_eq!(on_snap.active_host, HostKind::Service);
            assert!(
                on_snap.tun.enabled && on_snap.tun.active,
                "tun.active must be true after commit"
            );
            assert!(on_snap.host_switch.is_none());
            assert!(!on_snap.system_proxy.enabled);
            assert_eq!(
                on_snap.system_proxy.ownership,
                SystemProxyOwnership::Unowned
            );
            assert!(tun::presentation::sysproxy_blocked_by_tun(&on_snap));
            assert!(tun::presentation::sysproxy_switch_disabled(&on_snap, false));
            assert!(tun::presentation::tun_status_presentation(&on_snap, false).switch_checked);
            let service_pid = on_snap.service.pid.expect("service mihomo pid");
            assert_ne!(service_pid, local_pid);

            let mutex_err = actor1.set_system_proxy(true).await.unwrap_err();
            assert_eq!(mutex_err.kind, AppErrorKind::TunSystemProxyConflict);

            actor1
                .set_tun_enabled(true)
                .await
                .expect("idempotent tun on");
            assert_eq!(actor1.snapshot().service.pid, Some(service_pid));
            actor1.reconnect_service().await.expect("reconnect service");
            assert_eq!(actor1.snapshot().service.pid, Some(service_pid));

            let report1 = actor1
                .shutdown()
                .await
                .expect("shutdown ui1 keep service running");
            assert!(
                report1.clean_exit,
                "ui1 clean exit expected: {:?}",
                report1.errors
            );

            let actor2 =
                AppActor::spawn(&rt, make_opts()).expect("spawn actor2 (simulated UI restart)");
            assert_eq!(
                actor2.snapshot().active_host,
                HostKind::Service,
                "startup must adopt running service host before returning handle"
            );
            actor2
                .recover_startup()
                .await
                .expect("actor2 recover startup");
            let re_snap = actor2.snapshot();
            assert!(
                re_snap.tun.active,
                "TUN active preserved after UI restart/reconnect"
            );
            assert_eq!(
                re_snap.service.pid,
                Some(service_pid),
                "reconnects original service core, no duplicate mihomo"
            );
            assert!(tun::presentation::sysproxy_blocked_by_tun(&re_snap));

            actor2
                .set_tun_enabled(false)
                .await
                .expect("safe return to ordinary");
            let off_snap = actor2.snapshot();
            assert_eq!(off_snap.active_host, HostKind::Local);
            assert!(!off_snap.tun.enabled && !off_snap.tun.active);
            assert!(off_snap.core.is_running());
            assert!(off_snap.host_switch.is_none());
            assert!(!off_snap.system_proxy.enabled);
            assert!(!off_snap.service.desired_running);
            assert!(
                tun::presentation::tun_issue_presentation(
                    &off_snap,
                    None,
                    tun::presentation::IssueBusyState::default(),
                    false
                )
                .is_none()
            );

            let report2 = actor2.shutdown().await.expect("shutdown ui2");
            assert!(
                report2.clean_exit,
                "ui2 clean exit expected: {:?}",
                report2.errors
            );
        })
        .await
        .expect("scenario timed out");
    });

    drop(child_guard);
}

#[test]
fn installer_exit_during_inflight_service_refresh_queues_fresh_post_exit_refresh() {
    use gpui_proxy_app_service::ServiceSnapshot;

    fn try_start_refresh(
        query_seq: &mut u64,
        floor: u64,
        busy: &mut bool,
        scheduler: &mut tun::PostExitRefreshScheduler,
    ) -> bool {
        if *busy {
            return false;
        }
        *busy = true;
        *query_seq += 1;
        scheduler.refresh_started(*query_seq, floor);
        true
    }

    for action in [
        ElevatedServiceAction::Install,
        ElevatedServiceAction::Repair,
        ElevatedServiceAction::Upgrade,
    ] {
        let mut context = empty_maintenance_context();
        context.before.core_version = Some("v1".to_owned());
        context.after_hashes.core_exe = None;
        context.before.service_exe_sha256 = Some("svc-before".to_owned());
        context.after_hashes.service_exe = Some("svc-after".to_owned());

        let ready_service = ServiceSnapshot {
            installed: true,
            install_required: false,
            install_requirement: ServiceInstallRequirement::NotRequired,
            ..Default::default()
        };

        for old_refresh_fails in [false, true] {
            let mut query_seq = 0u64;
            let mut floor = 0u64;
            let mut refresh_busy = false;
            let mut elevation_state: ElevationUiState;
            let mut scheduler = tun::PostExitRefreshScheduler::default();

            assert!(try_start_refresh(
                &mut query_seq,
                floor,
                &mut refresh_busy,
                &mut scheduler
            ));
            let inflight_query_seq = query_seq;
            assert_eq!(inflight_query_seq, 1);

            let (next_state, next_floor) =
                tun::apply_launcher_result_at_query_seq(action, &Ok(0), &context, query_seq, floor);
            elevation_state = next_state;
            floor = next_floor;
            assert_eq!(floor, inflight_query_seq);

            let attempt_immediately = scheduler.installer_finished(&Ok(0));
            assert!(attempt_immediately);
            let started_immediately = if attempt_immediately {
                try_start_refresh(&mut query_seq, floor, &mut refresh_busy, &mut scheduler)
            } else {
                false
            };
            assert!(
                !started_immediately,
                "in-flight manual refresh still holds busy slot at installer exit"
            );

            refresh_busy = false;
            if !old_refresh_fails {
                elevation_state = tun::confirm_elevation_after_status_refresh(
                    &elevation_state,
                    inflight_query_seq,
                    floor,
                    Some(&ready_service),
                    Some("v2"),
                );
            }
            assert!(
                elevation_state.needs_post_launch_refresh(),
                "stale pre-exit query_seq must not confirm elevation outcome"
            );

            let run_queued =
                scheduler.after_refresh_completed(elevation_state.needs_post_launch_refresh());
            assert!(
                run_queued,
                "post-exit refresh must be queued and started once in-flight refresh completes (old_refresh_fails={old_refresh_fails})"
            );
            assert!(try_start_refresh(
                &mut query_seq,
                floor,
                &mut refresh_busy,
                &mut scheduler
            ));
            let post_exit_query_seq = query_seq;
            assert!(post_exit_query_seq > floor);

            refresh_busy = false;
            elevation_state = tun::confirm_elevation_after_status_refresh(
                &elevation_state,
                post_exit_query_seq,
                floor,
                Some(&ready_service),
                Some("v2"),
            );
            assert_eq!(
                elevation_state,
                ElevationUiState::ConfirmedInstalled { action },
                "fresh post-exit refresh with seq > floor confirms verified outcome"
            );
            assert!(
                !scheduler.after_refresh_completed(elevation_state.needs_post_launch_refresh(),)
            );
            assert!(!refresh_busy);
        }
    }

    let mut scheduler = tun::PostExitRefreshScheduler::default();
    assert!(!scheduler.installer_finished(&Ok(7)));
    assert!(!scheduler.after_refresh_completed(true));
    assert!(scheduler.installer_finished(&Ok(0)));
    scheduler.cancel();
    assert!(!scheduler.after_refresh_completed(true));
}
