//! Explicit opt-in live test (design §15.2 item 4).
//!
//! Runs ONLY when `GPUI_PROXY_TEST_SUBSCRIPTION_URL` is set (and uses `GPUI_PROXY_TEST_CORE`,
//! `GPUI_PROXY_TEST_CORE_PATH`, or `resources/core/mihomo.exe` fetched by `scripts/fetch-core.ps1`).
//! All files are written under
//! an isolated `GPUI_PROXY_HOME`, which is removed (and the core stopped) even when body assertions
//! panic, before the panic is resumed. Never prints the subscription URL, node credentials, or secret.
// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::future::Future;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

use core_manager::supervisor::{CoreState, CoreSupervisor, SupervisorOptions};
use core_manager::{AppPaths, AppSettings, SettingsStore};
use subscription::service::{RemoteFetchRequest, apply_profile_revision};
use subscription::{DownloadOptions, ProfileService, ProfileStore, SubscriptionDownloader};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn resolve_core_path() -> Option<PathBuf> {
    for var in ["GPUI_PROXY_TEST_CORE", "GPUI_PROXY_TEST_CORE_PATH"] {
        if let Some(p) = std::env::var_os(var).filter(|s| !s.is_empty()) {
            let path = PathBuf::from(p);
            if path.exists() && path.is_absolute() {
                return Some(path);
            }
        }
    }
    let local = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .join("resources/core/mihomo.exe");
    if local.exists() {
        return Some(local);
    }
    None
}

/// Awaits a spawned body to completion or panic; ALWAYS stops the supervisor and removes `GPUI_PROXY_HOME`
/// before returning. Panic payload is returned (not resumed here) so callers resume it only after cleanup.
async fn run_isolated_live<T, F>(
    home_dir: &Path,
    supervisor_for_cleanup: Option<CoreSupervisor>,
    body: F,
) -> std::thread::Result<Result<T, String>>
where
    F: Future<Output = Result<T, String>> + Send + 'static,
    T: Send + 'static,
{
    let joined = tokio::spawn(body).await;

    if let Some(sup) = &supervisor_for_cleanup {
        let _ = sup.stop().await;
        let _ = sup.shutdown().await;
    }
    // SAFETY: removes a fixed ASCII environment key containing no NUL after the spawned supervisor
    // has been stopped and shut down above, restoring the default home lookup for later tests.
    unsafe {
        std::env::remove_var(core_manager::paths::GPUI_PROXY_HOME_ENV);
    }
    let mut remove_err = None;
    for _ in 0..20 {
        match std::fs::remove_dir_all(home_dir) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                remove_err = Some(e.to_string());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    let cleanup_note = remove_err.map(|e| format!("; GPUI_PROXY_HOME cleanup failed: {e}"));

    match joined {
        Ok(Ok(v)) => match cleanup_note {
            Some(note) => Ok(Err(note)),
            None => Ok(Ok(v)),
        },
        Ok(Err(e)) => Ok(Err(match cleanup_note {
            Some(note) => format!("{e}{note}"),
            None => e,
        })),
        Err(join_err) => {
            if join_err.is_panic() {
                Err(join_err.into_panic())
            } else {
                Ok(Err(format!(
                    "live test task cancelled unexpectedly: {join_err}{}",
                    cleanup_note.unwrap_or_default()
                )))
            }
        }
    }
}

fn finish_live_result<T>(
    res: std::thread::Result<Result<T, String>>,
) -> Result<T, Box<dyn std::error::Error>> {
    match res {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e.into()),
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_cleanup_guard_removes_home_before_resume_unwind() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("isolated-home");
    std::fs::create_dir_all(&home).unwrap();
    let secret_file = home.join("profiles.json");
    std::fs::write(&secret_file, b"subscription-credentials").unwrap();

    let home_in_body = home.clone();
    let res = run_isolated_live(&home, None, async move {
        assert!(home_in_body.join("profiles.json").exists());
        panic!("injected panic in live body");
        #[allow(unreachable_code)]
        Ok(())
    })
    .await;

    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = finish_live_result(res);
    }));
    assert!(
        caught.is_err(),
        "panic payload must be resumed after cleanup"
    );
    assert!(
        !home.exists(),
        "GPUI_PROXY_HOME must already be deleted when panic resumes"
    );
    assert!(!secret_file.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_subscription_proxy_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let Ok(sub_url) = std::env::var("GPUI_PROXY_TEST_SUBSCRIPTION_URL") else {
        eprintln!(
            "skipping opt-in live test: set GPUI_PROXY_TEST_SUBSCRIPTION_URL (and GPUI_PROXY_TEST_CORE or run scripts/fetch-core.ps1) to enable"
        );
        return Ok(());
    };
    if sub_url.trim().is_empty() {
        eprintln!("skipping opt-in live test: GPUI_PROXY_TEST_SUBSCRIPTION_URL is empty");
        return Ok(());
    }
    let Some(core_path) = resolve_core_path() else {
        eprintln!(
            "skipping opt-in live test: mihomo binary not found; set GPUI_PROXY_TEST_CORE or run scripts/fetch-core.ps1"
        );
        return Ok(());
    };

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let home_dir = manifest_dir
        .join("../../target/live-test")
        .join(format!("mihomo-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&home_dir)?;

    // SAFETY: key is a fixed ASCII literal and home_dir is a freshly created unique path containing
    // no NUL; set before AppPaths::from_env reads it and removed again in cleanup above.
    unsafe {
        std::env::set_var(core_manager::paths::GPUI_PROXY_HOME_ENV, &home_dir);
    }
    let paths = AppPaths::from_env()?;
    let home_dir = paths.root().to_path_buf();

    let settings = AppSettings {
        mixed_port: free_port(),
        controller_port: free_port(),
        ..AppSettings::default()
    };
    let settings_store = SettingsStore::new(home_dir.clone());
    settings_store.save(&settings)?;

    let mut opts = SupervisorOptions::new(core_path.clone(), settings.clone()).with_timeouts(
        Duration::from_secs(20),
        Duration::from_millis(250),
        Duration::from_secs(15),
    );
    opts.auto_restart = true;
    opts.reconcile_profile = Some(subscription::profile_reconcile_hook(
        paths.root().to_path_buf(),
    ));
    let supervisor = match CoreSupervisor::new(paths.clone(), opts) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&home_dir);
            return Err(format!("failed to construct supervisor: {e}").into());
        }
    };
    let sup_for_body = supervisor.clone();

    let res = run_isolated_live(&home_dir, Some(supervisor), async move {
        let store = ProfileStore::new(paths.root().to_path_buf());
        let downloader = SubscriptionDownloader::new(DownloadOptions::default())
            .map_err(|e| format!("downloader init failed: {e}"))?;
        let profile_service = ProfileService::new(store.clone(), downloader);

        let outcome = profile_service
            .refresh_remote(
                &RemoteFetchRequest {
                    profile_id: None,
                    name_hint: "live-test",
                    url: &sub_url,
                },
                None,
            )
            .await
            .map_err(|e| format!("subscription fetch failed: {e}"))?;
        assert!(
            outcome.imported_count > 0,
            "expected imported nodes from subscription"
        );
        assert_eq!(
            outcome.active_revision, None,
            "active_revision unchanged before config commit"
        );
        println!(
            "live subscription fetched: format={:?}, imported={}, skipped={}",
            outcome.format,
            outcome.imported_count,
            outcome.skipped_count()
        );

        let status = apply_profile_revision(
            &sup_for_body,
            &profile_service,
            &outcome.profile_id,
            &outcome.source_revision,
        )
        .await
        .map_err(|e| format!("core apply failed: {e}"))?;
        if !matches!(status.state, CoreState::Running { .. }) {
            return Err(format!("core not running after apply: {status:?}"));
        }
        let profiles_file = profile_service
            .store()
            .load_profiles()
            .map_err(|e| format!("load profiles.json failed: {e}"))?;
        let entry = profiles_file
            .profiles
            .iter()
            .find(|p| p.id == outcome.profile_id)
            .ok_or("profile missing after commit")?;
        assert_eq!(
            entry.active_revision.as_deref(),
            Some(outcome.source_revision.as_str()),
            "profiles.json active_revision committed after healthy core"
        );

        let core_gen = status
            .last_core_generation
            .clone()
            .ok_or("missing core_generation")?;
        let mixed_port = status.mixed_port.ok_or("missing actual mixed port")?;
        let ctrl_port = status
            .controller_port
            .ok_or("missing actual controller port")?;
        println!(
            "live core running: version={}, mixed_port={}, ctrl_port={}",
            status.version.clone().unwrap_or_default(),
            mixed_port,
            ctrl_port
        );

        let no_auth_client = reqwest::Client::builder().no_proxy().build().unwrap();
        let unauth = no_auth_client
            .get(format!("http://127.0.0.1:{ctrl_port}/version"))
            .send()
            .await
            .map_err(|e| format!("controller probe failed: {e}"))?;
        assert!(
            unauth.status().as_u16() == 401 || unauth.status().as_u16() == 403,
            "controller must require bearer auth"
        );

        let client_url = url::Url::parse(&format!("http://127.0.0.1:{ctrl_port}")).unwrap();
        let transport =
            core_api::LocalTransport::with_base_url(client_url, settings.controller_secret.clone())
                .unwrap();
        let configs = transport.configs().await.unwrap();
        assert!(!configs.allow_lan, "allow_lan must be false");
        assert!(!configs.tun.enable, "ordinary mode must keep tun disabled");
        assert_eq!(configs.mixed_port, mixed_port);

        let proxies = transport.proxies().await.unwrap();
        if proxies.proxies.is_empty() {
            return Err("expected non-empty /proxies from imported subscription".to_string());
        }

        let mut switch_tested = false;
        let candidate_group = proxies.proxies.iter().find(|(_, p)| {
            p.proxy_type.eq_ignore_ascii_case("Selector") && p.all.len() >= 2 && p.now.is_some()
        });
        if let Some((group_name, info)) = candidate_group {
            let current = info.now.clone().unwrap_or_default();
            if let Some(target) = info.all.iter().find(|n| **n != current) {
                let outcome_sw = sup_for_body
                    .switch_node(group_name, target)
                    .await
                    .map_err(|e| format!("switch_node failed: {e}"))?;
                assert_eq!(
                    outcome_sw.proxies.proxies[group_name].now.as_deref(),
                    Some(target.as_str()),
                    "selector now readback must match chosen node"
                );
                switch_tested = true;

                match sup_for_body
                    .delay_test(target, &settings.test_url, settings.test_timeout_ms)
                    .await
                {
                    Ok(d) => {
                        println!(
                            "live node delay test: delay_ms={} usable={}",
                            d.delay_ms, d.usable
                        )
                    }
                    Err(core_manager::SupervisorError::Api(ref api)) => println!(
                        "live node delay test returned error (node may be offline): status={:?}",
                        api.status()
                    ),
                    Err(e) => println!("live node delay test failed: {e}"),
                }
            }
        }
        println!("live selector switch tested={switch_tested}");

        let proxy_client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{mixed_port}")).unwrap())
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap();
        let proxy_resp = proxy_client
            .get(&settings.test_url)
            .send()
            .await
            .map_err(|e| format!("HTTP GET via local mixed proxy port failed: {e}"))?;
        println!(
            "live proxy HTTP status via mixed-port: {}",
            proxy_resp.status()
        );
        if !proxy_resp.status().is_success() {
            return Err(format!(
                "expected 2xx via local mixed proxy port, got {}",
                proxy_resp.status()
            ));
        }

        let restarted = sup_for_body
            .restart()
            .await
            .map_err(|e| format!("restart failed: {e}"))?;
        assert_ne!(
            restarted.last_core_generation.as_deref(),
            Some(&core_gen[..])
        );
        assert_eq!(
            restarted.active_config_generation,
            status.active_config_generation
        );
        Ok(())
    })
    .await;

    finish_live_result(res)?;
    Ok(())
}
