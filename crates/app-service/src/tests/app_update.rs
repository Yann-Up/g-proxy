use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use core_manager::AppPaths;
use core_manager::geo::sha256_hex;
use subscription::app_update::{
    AppUpdateCheckOptions, AppUpdateSourcePreference, ResolvedUpdateSource,
};
use subscription::profile::SubscriptionUpdatePolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use crate::{
    AppActor, AppActorOptions, AppInstallMode, AppUpdateDownloadStatus, AppUpdateLaunchOutcome,
    SettingsPatch,
};

async fn spawn_update_mock(
    routes: Vec<(String, u16, Vec<u8>)>,
) -> (Url, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = Url::parse(&format!("http://127.0.0.1:{}", addr.port())).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_t = Arc::clone(&hits);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            hits_t.fetch_add(1, Ordering::SeqCst);
            let mut req_buf = [0u8; 4096];
            let Ok(n) = sock.read(&mut req_buf).await else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let req_str = String::from_utf8_lossy(&req_buf[..n]);
            let path = req_str
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            let (status, body) = routes
                .iter()
                .find(|(p, _, _)| p == path)
                .map(|(_, s, b)| (*s, b.clone()))
                .unwrap_or((404, b"not found".to_vec()));
            let reason = match status {
                200 => "OK",
                500 => "Internal Server Error",
                _ => "Not Found",
            };
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });
    (origin, hits, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_check_stays_off_by_default_and_runs_when_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let exe_dir = dir.path().join("install");
    std::fs::create_dir_all(&exe_dir).unwrap();
    let fake_exe = exe_dir.join("gpui-proxy.exe");
    std::fs::write(&fake_exe, b"exe").unwrap();
    std::fs::write(exe_dir.join("Uninstall.exe"), b"uninst").unwrap();

    let installer_bytes = b"MZfake-nsis-installer-payload-025".to_vec();
    let installer_sha = sha256_hex(&installer_bytes);
    let sums = format!("{installer_sha}  gpui-proxy-0.2.5-win-x64.exe\r\n").into_bytes();
    let cnb_json = br#"[{"tag_name":"v0.2.5","draft":false,"prerelease":false,"html_url":"","body":"CNB auto release","assets":[{"name":"gpui-proxy-0.2.5-win-x64.exe","size":33,"path":"/dl/gpui-proxy-0.2.5-win-x64.exe"},{"name":"SHA256SUMS.txt","size":96,"path":"/dl/SHA256SUMS.txt"}]}]"#.to_vec();

    let (origin, hits, server) = spawn_update_mock(vec![
        ("/cnb/releases".to_owned(), 200, cnb_json),
        ("/dl/SHA256SUMS.txt".to_owned(), 200, sums),
        (
            "/dl/gpui-proxy-0.2.5-win-x64.exe".to_owned(),
            200,
            installer_bytes.clone(),
        ),
    ])
    .await;

    let check_override = AppUpdateCheckOptions {
        source: AppUpdateSourcePreference::Auto,
        api_url: format!("{}/gh/releases", origin.as_str().trim_end_matches('/')),
        cnb_api_url: Some(format!(
            "{}/cnb/releases",
            origin.as_str().trim_end_matches('/')
        )),
        github_web_prefix: "https://github.com/Yann-Up/g-proxy/releases/".to_owned(),
        cnb_web_prefix: Some("https://cnb.cool/Yann-Up/g-proxy/-/releases/".to_owned()),
        policy: SubscriptionUpdatePolicy::Direct,
        local_proxy_port: None,
        loopback_origin: Some(origin),
    };

    let options = AppActorOptions {
        paths: Some(AppPaths::new(dir.path().join("home"))),
        platform_exe_path: Some(fake_exe),
        app_update_sandbox_mode: true,
        app_update_check_options_override: Some(check_override),
        app_update_initial_delay: Duration::from_millis(50),
        app_update_cooldown: Duration::from_secs(3600),
        app_update_current_version: "0.1.0".to_owned(),
        ..AppActorOptions::default()
    }
    .with_sysproxy_backend(gpui_proxy_platform::sandbox::SandboxProxyBackend::default())
    .with_auto_launch_backend(gpui_proxy_platform::sandbox::SandboxAutoLaunchBackend::default())
    .with_deep_link_backend(gpui_proxy_platform::sandbox::SandboxDeepLinkBackend::default())
    .with_hotkey_runtime(Arc::new(gpui_proxy_platform::sandbox::SandboxHotkeyRuntime))
    .with_service_manager(Arc::new(
        gpui_proxy_platform::sandbox::SandboxServiceManager,
    ))
    .with_service_installed(false);

    let runtime = crate::AppRuntime::new(2).unwrap();
    let actor = AppActor::spawn_async(&runtime.handle(), options)
        .await
        .unwrap();
    let snap = actor.snapshot();
    assert!(!snap.settings.auto_check_app_update);
    assert_eq!(snap.app_update.install_mode, AppInstallMode::NsisInstalled);

    // Default off: wait past initial delay and verify zero outbound requests.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "auto check disabled must not make any network requests"
    );

    // Enable auto check via SettingsPatch and wait for background check to complete.
    actor
        .update_settings(SettingsPatch {
            auto_check_app_update: Some(true),
            ..SettingsPatch::default()
        })
        .await
        .unwrap();

    let mut rx = actor.subscribe_snapshots();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let s = rx.borrow_and_update().clone();
            if s.app_update.latest.is_some() {
                break;
            }
            if let Some(err) = s.app_update.last_error {
                panic!("auto app update check failed: {err}");
            }
            rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "auto app update check timed out; snapshot={:?}",
            actor.snapshot().app_update
        )
    });

    let checked = actor.snapshot();
    let latest = checked.app_update.latest.as_ref().unwrap();
    assert!(latest.has_update);
    assert_eq!(latest.source, ResolvedUpdateSource::Cnb);
    assert_eq!(latest.latest_version, "0.2.5");
    assert!(checked.app_update.has_unignored_update(None));
    assert!(!checked.app_update.has_unignored_update(Some("0.2.5")));

    // Start in-app download and wait until Ready.
    actor
        .start_app_update_download(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let s = rx.borrow_and_update().clone();
            match s.app_update.download {
                AppUpdateDownloadStatus::Ready { .. } => break,
                AppUpdateDownloadStatus::Failed { ref message } => {
                    panic!("in-app update download failed: {message}");
                }
                _ => {}
            }
            rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "in-app update download timed out; snapshot={:?}",
            actor.snapshot().app_update
        )
    });

    let ready_snap = actor.snapshot();
    assert!(matches!(
        ready_snap.app_update.download,
        AppUpdateDownloadStatus::Ready {
            ref sha256,
            size_bytes,
            ..
        } if sha256 == &installer_sha && size_bytes == installer_bytes.len() as u64
    ));

    // Sandbox mode must intercept actual installer launch after re-verifying sha256.
    let launch_err = actor.launch_downloaded_app_update().await.unwrap_err();
    assert!(
        launch_err.message.contains("沙箱"),
        "expected sandbox interception, got: {}",
        launch_err.message
    );

    let _ = actor.shutdown().await;
    server.abort();
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn portable_mode_returns_open_directory_outcome_after_verified_download() {
    let dir = tempfile::tempdir().unwrap();
    let exe_dir = dir.path().join("portable");
    std::fs::create_dir_all(&exe_dir).unwrap();
    let fake_exe = exe_dir.join("gpui-proxy.exe");
    std::fs::write(&fake_exe, b"exe").unwrap();

    let zip_bytes = b"PKfake-portable-bundle-026".to_vec();
    let zip_sha = sha256_hex(&zip_bytes);
    let sums = format!("{zip_sha}  gproxy-0.2.6-win-x64-release-bundle.zip\r\n").into_bytes();
    let gh_json = br#"[{"tag_name":"v0.2.6","draft":false,"prerelease":false,"html_url":"","body":"GH portable","assets":[{"name":"gproxy-0.2.6-win-x64-release-bundle.zip","size":26,"path":"/dl/gproxy-0.2.6-win-x64-release-bundle.zip"},{"name":"SHA256SUMS.txt","size":104,"path":"/dl/SHA256SUMS.txt"}]}]"#.to_vec();

    let (origin, _hits, server) = spawn_update_mock(vec![
        ("/cnb/releases".to_owned(), 500, b"down".to_vec()),
        ("/gh/releases".to_owned(), 200, gh_json),
        ("/dl/SHA256SUMS.txt".to_owned(), 200, sums),
        (
            "/dl/gproxy-0.2.6-win-x64-release-bundle.zip".to_owned(),
            200,
            zip_bytes,
        ),
    ])
    .await;

    let check_override = AppUpdateCheckOptions {
        source: AppUpdateSourcePreference::Auto,
        api_url: format!("{}/gh/releases", origin.as_str().trim_end_matches('/')),
        cnb_api_url: Some(format!(
            "{}/cnb/releases",
            origin.as_str().trim_end_matches('/')
        )),
        github_web_prefix: "https://github.com/Yann-Up/g-proxy/releases/".to_owned(),
        cnb_web_prefix: Some("https://cnb.cool/Yann-Up/g-proxy/-/releases/".to_owned()),
        policy: SubscriptionUpdatePolicy::Direct,
        local_proxy_port: None,
        loopback_origin: Some(origin),
    };

    let options = AppActorOptions {
        paths: Some(AppPaths::new(dir.path().join("home"))),
        platform_exe_path: Some(fake_exe),
        app_update_sandbox_mode: true,
        app_update_check_options_override: Some(check_override),
        ..AppActorOptions::default()
    }
    .with_sysproxy_backend(gpui_proxy_platform::sandbox::SandboxProxyBackend::default())
    .with_auto_launch_backend(gpui_proxy_platform::sandbox::SandboxAutoLaunchBackend::default())
    .with_deep_link_backend(gpui_proxy_platform::sandbox::SandboxDeepLinkBackend::default())
    .with_hotkey_runtime(Arc::new(gpui_proxy_platform::sandbox::SandboxHotkeyRuntime))
    .with_service_manager(Arc::new(
        gpui_proxy_platform::sandbox::SandboxServiceManager,
    ))
    .with_service_installed(false);

    let runtime = crate::AppRuntime::new(2).unwrap();
    let actor = AppActor::spawn_async(&runtime.handle(), options)
        .await
        .unwrap();
    assert_eq!(
        actor.snapshot().app_update.install_mode,
        AppInstallMode::PortableOrDev
    );

    let checked = actor
        .check_app_update("0.1.0", SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap();
    assert_eq!(checked.source, ResolvedUpdateSource::GitHub);
    assert_eq!(checked.fallback_from, Some(ResolvedUpdateSource::Cnb));

    actor
        .start_app_update_download(SubscriptionUpdatePolicy::Direct)
        .await
        .unwrap();
    let mut rx = actor.subscribe_snapshots();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let s = rx.borrow_and_update().clone();
            match s.app_update.download {
                AppUpdateDownloadStatus::Ready { .. } => break,
                AppUpdateDownloadStatus::Failed { ref message } => {
                    panic!("portable download failed: {message}");
                }
                _ => {}
            }
            rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "portable download timed out; snapshot={:?}",
            actor.snapshot().app_update
        )
    });

    let outcome = actor.launch_downloaded_app_update().await.unwrap();
    assert!(matches!(
        outcome,
        AppUpdateLaunchOutcome::OpenDirectory { .. }
    ));

    let _ = actor.shutdown().await;
    server.abort();
    tokio::task::spawn_blocking(move || drop(runtime))
        .await
        .unwrap();
}
