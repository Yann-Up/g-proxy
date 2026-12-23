//! Explicit opt-in live test (design §15.2 item 4).
//!
//! Runs ONLY when `GPUI_PROXY_TEST_SUBSCRIPTION_URL` is set (and uses `GPUI_PROXY_TEST_CORE_PATH`
//! or `resources/core/mihomo.exe` fetched by `scripts/fetch-core.ps1`). All files are written under
//! an isolated `GPUI_PROXY_HOME`, which is removed after the core is stopped. Never prints the
//! subscription URL, node credentials, or the local controller secret.

use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Duration;

use core_manager::service::RemoteFetchRequest;
use core_manager::{
    AppPaths, AppSettings, DownloadOptions, ProfileService, ProfileStore, SettingsStore,
    SubscriptionDownloader,
    supervisor::{CoreState, CoreSupervisor, SupervisorOptions},
};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn resolve_core_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("GPUI_PROXY_TEST_CORE_PATH").filter(|s| !s.is_empty()) {
        let path = PathBuf::from(p);
        if path.exists() && path.is_absolute() {
            return Some(path);
        }
    }
    let local = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../resources/core/mihomo.exe");
    if local.exists() {
        return Some(local);
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_subscription_proxy_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let Ok(sub_url) = std::env::var("GPUI_PROXY_TEST_SUBSCRIPTION_URL") else {
        eprintln!(
            "skipping opt-in live test: set GPUI_PROXY_TEST_SUBSCRIPTION_URL (and GPUI_PROXY_TEST_CORE_PATH or run scripts/fetch-core.ps1) to enable"
        );
        return Ok(());
    };
    if sub_url.trim().is_empty() {
        eprintln!("skipping opt-in live test: GPUI_PROXY_TEST_SUBSCRIPTION_URL is empty");
        return Ok(());
    }
    let Some(core_path) = resolve_core_path() else {
        eprintln!(
            "skipping opt-in live test: mihomo binary not found; set GPUI_PROXY_TEST_CORE_PATH or run scripts/fetch-core.ps1"
        );
        return Ok(());
    };

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let home_dir = manifest_dir
        .join("../../target/live-test")
        .join(format!("mihomo-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&home_dir)?;

    // Safe in this isolated single-test binary: set GPUI_PROXY_HOME so every path derives from it.
    unsafe {
        std::env::set_var(core_manager::paths::GPUI_PROXY_HOME_ENV, &home_dir);
    }
    let paths = AppPaths::from_env()?;
    assert_eq!(paths.root(), home_dir.as_path());

    let settings = AppSettings {
        mixed_port: free_port(),
        controller_port: free_port(),
        ..AppSettings::default()
    };
    let settings_store = SettingsStore::new(home_dir.clone());
    settings_store.save(&settings)?;

    let store = ProfileStore::new(home_dir.clone());
    let downloader = SubscriptionDownloader::new(DownloadOptions::default())?;
    let profile_service = ProfileService::new(store.clone(), downloader);

    let run_result =
        run_live_inner(&sub_url, &core_path, &paths, &settings, &profile_service).await;

    // Always remove GPUI_PROXY_HOME (after core stop) so URL/node credentials do not persist.
    unsafe {
        std::env::remove_var(core_manager::paths::GPUI_PROXY_HOME_ENV);
    }
    let remove_res = std::fs::remove_dir_all(&home_dir);

    run_result?;
    remove_res?;
    Ok(())
}

async fn run_live_inner(
    sub_url: &str,
    core_path: &std::path::Path,
    paths: &AppPaths,
    settings: &AppSettings,
    profile_service: &ProfileService,
) -> Result<(), Box<dyn std::error::Error>> {
    let outcome = profile_service
        .refresh_remote(
            &RemoteFetchRequest {
                profile_id: None,
                name_hint: "live-test",
                url: sub_url,
            },
            None,
        )
        .await?;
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

    let mut opts = SupervisorOptions::new(core_path.to_path_buf(), settings.clone()).with_timeouts(
        Duration::from_secs(20),
        Duration::from_millis(250),
        Duration::from_secs(15),
    );
    opts.auto_restart = true;
    let supervisor = CoreSupervisor::new(paths.clone(), opts)?;

    let lifecycle_res = async {
        let status = supervisor
            .apply_profile_revision(
                profile_service,
                &outcome.profile_id,
                &outcome.source_revision,
            )
            .await?;
        if !matches!(status.state, CoreState::Running { .. }) {
            return Err(format!("core not running after apply: {status:?}").into());
        }
        let profiles_file = profile_service.store().load_profiles()?;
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

        // Verify bearer auth enforced on real controller.
        let no_auth_client = reqwest::Client::builder().no_proxy().build()?;
        let unauth = no_auth_client
            .get(format!("http://127.0.0.1:{ctrl_port}/version"))
            .send()
            .await?;
        assert!(unauth.status().as_u16() == 401 || unauth.status().as_u16() == 403);

        let client_url = url::Url::parse(&format!("http://127.0.0.1:{ctrl_port}"))?;
        let transport = core_api::LocalTransport::with_base_url(
            client_url,
            settings.controller_secret.clone(),
        )?;
        let configs = transport.configs().await?;
        assert!(!configs.allow_lan, "allow_lan must be false");
        assert!(!configs.tun.enable, "ordinary mode must keep tun disabled");
        assert_eq!(configs.mixed_port, mixed_port);

        let proxies = transport.proxies().await?;
        if proxies.proxies.is_empty() {
            return Err("expected non-empty /proxies from imported subscription".into());
        }

        // Switch selection in a Selector group that has at least two options.
        let mut switch_tested = false;
        let candidate_group = proxies.proxies.iter().find(|(_, p)| {
            p.proxy_type.eq_ignore_ascii_case("Selector") && p.all.len() >= 2 && p.now.is_some()
        });
        if let Some((group_name, info)) = candidate_group {
            let current = info.now.clone().unwrap_or_default();
            if let Some(target) = info.all.iter().find(|n| **n != current) {
                let outcome_sw = supervisor.switch_node(group_name, target).await?;
                assert_eq!(
                    outcome_sw.proxies.proxies[group_name].now.as_deref(),
                    Some(target.as_str()),
                    "selector now readback must match chosen node"
                );
                switch_tested = true;

                // Delay test on selected node (node reachability depends on live upstream).
                match supervisor
                    .delay_test(target, &settings.test_url, settings.test_timeout_ms)
                    .await
                {
                    Ok(d) => println!(
                        "live node delay test: delay_ms={} usable={}",
                        d.delay_ms, d.usable
                    ),
                    Err(core_manager::SupervisorError::Api(ref api)) => println!(
                        "live node delay test returned error (node may be offline): status={:?}",
                        api.status()
                    ),
                    Err(e) => println!("live node delay test failed: {e}"),
                }
            }
        }
        println!("live selector switch tested={switch_tested}");

        // Real proxy path: HTTP GET via mihomo mixed-port without system proxy.
        let proxy_client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(format!(
                "http://127.0.0.1:{mixed_port}"
            ))?)
            .timeout(Duration::from_secs(20))
            .build()?;
        let proxy_resp = proxy_client.get(&settings.test_url).send().await?;
        println!(
            "live proxy HTTP status via mixed-port: {}",
            proxy_resp.status()
        );
        if !proxy_resp.status().is_success() {
            return Err(format!(
                "expected 2xx via local mixed proxy port, got {}",
                proxy_resp.status()
            )
            .into());
        }

        // Restart must preserve committed active config and switch core_generation.
        let restarted = supervisor.restart().await?;
        assert_ne!(
            restarted.last_core_generation.as_deref(),
            Some(&core_gen[..])
        );
        assert_eq!(
            restarted.active_config_generation,
            status.active_config_generation
        );
        Ok(())
    }
    .await;

    let stop_res = supervisor.stop().await;
    let status_after_stop = supervisor.status();
    let shutdown_res = supervisor.shutdown().await;
    assert!(
        matches!(
            status_after_stop.state,
            CoreState::Stopped | CoreState::Crashed { .. }
        ),
        "core must be stopped before test completion: {status_after_stop:?}"
    );
    let _ = shutdown_res;
    stop_res?;

    lifecycle_res
}
