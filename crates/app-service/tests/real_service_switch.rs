//! Locked real-core cross-host switching checks over real `ServiceTransport` named-pipe IPC and the
//! real local `CoreSupervisor` sidecar. Runs the in-process `ServiceHost` with `force_tun=false` so
//! service configuration compilation, IPC idempotency and host lifecycle are real while Windows TUN
//! adapter creation/routes and SCM installation/UAC are never invoked. System proxy uses an in-memory
//! backend (never HKCU). Requires `mihomo.exe` from `GPUI_PROXY_TEST_CORE`,
//! `GPUI_PROXY_TEST_CORE_PATH` (compatibility alias), or `resources/core`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use core_api::ServiceTransport;
use core_manager::AppPaths;
use core_manager::profile::{ProfileKind, ProfileStore};
use core_manager::settings::SettingsStore;
use core_manager::subscription::{ParseLimits, parse_subscription};
use gpui_proxy_app_service::{
    AppActor, AppActorOptions, CoreLifecycleState, HostKind, StreamConnectionStatus, StreamKind,
    SystemProxyOwnership,
};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};
use gpui_proxy_service::{HostOptions, ServiceHost};

struct InMemorySysproxy {
    current: Arc<Mutex<ProxySnapshot>>,
    writes: Arc<Mutex<u32>>,
}

impl ProxyBackend for InMemorySysproxy {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.current.lock().unwrap().clone())
    }

    fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> anyhow::Result<()> {
        self.current.lock().unwrap().set(key, value.clone());
        *self.writes.lock().unwrap() += 1;
        Ok(())
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

fn find_mihomo_exe() -> Option<PathBuf> {
    for var in ["GPUI_PROXY_TEST_CORE", "GPUI_PROXY_TEST_CORE_PATH"] {
        if let Some(p) = std::env::var_os(var).filter(|s| !s.is_empty()) {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let local = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .join("resources/core/mihomo.exe");
    local.is_file().then_some(local)
}

fn free_ports(n: usize) -> Vec<u16> {
    let mut listeners = Vec::new();
    let mut ports = Vec::new();
    while ports.len() < n {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        if p >= 1024 && !ports.contains(&p) {
            ports.push(p);
            listeners.push(l);
        }
    }
    drop(listeners);
    ports
}

fn unique_pipe_name() -> String {
    format!(r"\\.\pipe\gpui-proxy-m23-{}", uuid::Uuid::new_v4().simple())
}

#[cfg(windows)]
fn pid_alive(pid: u32) -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetExitCodeProcess(handle: *mut c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    // SAFETY: OpenProcess with limited query access returns an owned process handle (or null, checked
    // below); code points to a valid stack u32, and handle is closed exactly once with CloseHandle.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code);
        let _ = CloseHandle(handle);
        ok != 0 && code == 259
    }
}

#[cfg(not(windows))]
fn pid_alive(_pid: u32) -> bool {
    false
}

async fn wait_pid_exited(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if !pid_alive(pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("process {pid} still alive after host switch");
}

fn seed_profile(paths: &AppPaths) -> String {
    let store = ProfileStore::new(paths.root().to_path_buf());
    let pid = "real-p3-profile".to_string();
    store
        .ensure_profile(Some(&pid), "Real P3", ProfileKind::Local)
        .unwrap();
    let yaml = r#"proxies: []
proxy-groups:
  - name: SourceGroup
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,SourceGroup
"#;
    let normalized = parse_subscription(yaml.as_bytes(), &ParseLimits::default()).unwrap();
    let stored = store
        .save_source_revision(
            &pid,
            "Real P3",
            ProfileKind::Local,
            None,
            &normalized,
            &Default::default(),
        )
        .unwrap();
    store
        .commit_active_revision(&pid, &stored.source_revision, true)
        .unwrap();
    let merge_path = paths.merge_yaml(&pid).unwrap();
    std::fs::create_dir_all(merge_path.parent().unwrap()).unwrap();
    std::fs::write(
        merge_path,
        "prepend-proxy-groups:\n  - name: MergeFreshGroup\n    type: select\n    proxies: [DIRECT]\n",
    )
    .unwrap();
    stored.source_revision
}

async fn run_real_switch_scenario(
    core_exe: PathBuf,
    ui_dir: &Path,
    service_data: &Path,
) -> anyhow::Result<()> {
    let sid = gpui_proxy_platform::current_user_sid()?;
    let pipe_name = unique_pipe_name();
    let mut host_opts = HostOptions::for_testing(service_data, &core_exe, pipe_name.clone(), sid)
        .with_force_tun(false);
    host_opts.startup_timeout = Duration::from_secs(20);
    host_opts.verify_timeout = Duration::from_secs(10);
    host_opts.stop_timeout = Duration::from_secs(8);
    let host = ServiceHost::open(host_opts).await?;
    let pipe = host.start_pipe_server().await?;

    let scenario = async {
        let app_paths = AppPaths::new(ui_dir);
        std::fs::create_dir_all(app_paths.root())?;
        let ports = free_ports(2);
        let settings = core_manager::settings::AppSettings {
            mixed_port: ports[0],
            controller_port: ports[1],
            ..Default::default()
        };
        SettingsStore::from_paths(app_paths.clone()).save(&settings)?;
        let source_rev = seed_profile(&app_paths);

        let proxy_state = Arc::new(Mutex::new(ProxySnapshot::default()));
        let proxy_writes = Arc::new(Mutex::new(0u32));
        let mut opts = AppActorOptions::default()
            .with_paths(app_paths.clone())
            .with_core_path(&core_exe)
            .with_sysproxy_backend(InMemorySysproxy {
                current: proxy_state.clone(),
                writes: proxy_writes.clone(),
            })
            .with_service_pipe_name(&pipe_name)
            .with_service_installed(true);
        let mut svc_opts = opts.service_transport_options.clone().unwrap_or_default();
        svc_opts.pipe_name = pipe_name.clone();
        svc_opts.request_timeout = Duration::from_secs(15);
        svc_opts.reconcile_timeout = Duration::from_secs(15);
        opts.service_transport_options = Some(svc_opts);
        opts.host_switch_timeout = Duration::from_secs(30);
        opts.host_switch_reconcile_timeout = Duration::from_secs(5);
        opts.host_switch_poll_interval = Duration::from_millis(25);
        opts.service_status_timeout = Duration::from_secs(4);
        opts.service_poll_interval = Duration::from_secs(5);

        let handle = AppActor::spawn_with_tokio_handle(tokio::runtime::Handle::current(), opts)?;
        let local_status = handle.start_core().await?;
        assert_eq!(local_status.state, CoreLifecycleState::Running);
        let local_pid = local_status.pid.expect("real local mihomo pid");
        assert!(pid_alive(local_pid));
        handle.set_system_proxy(true).await?;
        assert!(handle.snapshot().system_proxy.ownership == SystemProxyOwnership::Applied);

        // Ordinary -> TUN service forward switch over real IPC + real mihomo.
        handle.set_tun_enabled(true).await?;
        let service_snap = handle.snapshot();
        assert_eq!(service_snap.active_host, HostKind::Service);
        assert!(service_snap.tun.enabled);
        assert!(service_snap.tun.active);
        assert!(service_snap.host_switch.is_none());
        assert!(service_snap.settings.tun_enabled);
        assert!(!service_snap.settings.system_proxy_enabled);
        assert_eq!(
            service_snap.system_proxy.ownership,
            SystemProxyOwnership::Unowned
        );
        let service_pid = service_snap.service.pid.expect("real service mihomo pid");
        assert_ne!(service_pid, local_pid);
        assert!(pid_alive(service_pid));
        wait_pid_exited(local_pid).await;

        // Forward target candidate included active profile source + latest Merge + forced TUN intent;
        // verify via a separate ServiceTransport client without reading any service secret.
        let probe_transport = ServiceTransport::connect_pipe(&pipe_name).await?;
        let service_proxies = probe_transport.proxies().await?;
        let group_names: Vec<&str> = service_proxies
            .proxies
            .values()
            .map(|p| p.name.as_str())
            .collect();
        assert!(
            group_names.contains(&"SourceGroup"),
            "groups: {group_names:?}"
        );
        assert!(
            group_names.contains(&"MergeFreshGroup"),
            "groups: {group_names:?}"
        );
        probe_transport.close().await;

        // Hard mutex on real service active state.
        let err = handle.set_system_proxy(true).await.unwrap_err();
        assert_eq!(
            err.kind,
            gpui_proxy_app_service::AppErrorKind::TunSystemProxyConflict
        );

        // Secret boundary: service secret never appears in UI state/settings or snapshot Debug.
        let service_secret = std::fs::read_to_string(host.secret_file_path())?;
        let settings_text = std::fs::read_to_string(app_paths.root().join("settings.json"))?;
        let ui_state_text = std::fs::read_to_string(app_paths.root().join("ui-state.json"))?;
        let snapshot_debug = format!("{:?}", handle.snapshot());
        for text in [&settings_text, &ui_state_text, &snapshot_debug] {
            assert!(!text.contains(service_secret.trim()));
        }
        assert_ne!(service_secret.trim(), settings.controller_secret);

        // Reconnect IPC after pipe close: status/operation queries reconnect, no duplicate start_core.
        let ops_before_reconnect = host.tracked_operation_count();
        let pid_before_reconnect = handle.snapshot().service.pid;
        let mixed_before_reconnect = handle.snapshot().settings.mixed_port;
        handle.reconnect_service().await?;
        assert_eq!(handle.snapshot().service.pid, pid_before_reconnect);
        assert_eq!(
            handle.snapshot().settings.mixed_port,
            mixed_before_reconnect
        );
        assert_eq!(host.tracked_operation_count(), ops_before_reconnect);

        // Service transport streams operate over IPC without the service secret.
        let stream_summary = handle.start_stream(StreamKind::Traffic, None).await?;
        assert!(
            !matches!(stream_summary.status, StreamConnectionStatus::Closed { .. }),
            "traffic stream failed to open on service transport: {stream_summary:?}"
        );
        handle.stop_stream(StreamKind::Traffic).await?;

        // TUN service -> ordinary: explicit stop (desired=false), fresh local candidate, sysproxy off.
        handle.set_tun_enabled(false).await?;
        wait_pid_exited(service_pid).await;
        let back_snap = handle.snapshot();
        assert_eq!(back_snap.active_host, HostKind::Local);
        assert!(back_snap.core.is_running());
        assert!(!back_snap.tun.enabled && !back_snap.tun.active);
        assert!(back_snap.host_switch.is_none());
        assert!(!back_snap.settings.system_proxy_enabled);
        assert_eq!(
            back_snap.system_proxy.ownership,
            SystemProxyOwnership::Unowned
        );
        let local_pid2 = back_snap.core.pid.expect("second real local pid");
        assert_ne!(local_pid2, service_pid);
        assert!(pid_alive(local_pid2));
        assert_eq!(host.status().state, service_ipc::ServiceCoreState::Stopped);
        assert!(!host.desired_running());

        // Clean shutdown writes last_exit_clean=true and stops the local sidecar.
        let report = handle.shutdown().await?;
        assert!(report.clean_exit, "clean exit errors: {:?}", report.errors);
        assert!(report.core_stopped);
        wait_pid_exited(local_pid2).await;
        let ui_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(app_paths.root().join("ui-state.json"))?)?;
        assert_eq!(ui_json["last_exit_clean"], serde_json::json!(true));
        assert_eq!(ui_json["host_switch"], serde_json::Value::Null);
        assert_eq!(source_rev.len(), 36);

        host.shutdown_for_service_stop().await?;
        assert!(host.last_exit_clean());
        Ok::<(), anyhow::Error>(())
    };

    let result = tokio::time::timeout(Duration::from_secs(180), scenario).await;
    pipe.shutdown().await;
    match result {
        Ok(inner) => inner,
        Err(_) => Err(anyhow::anyhow!("real host-switch scenario timed out")),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_mihomo_and_service_transport_switch_without_duplicate_process_or_secret_leak() {
    let Some(core_exe) = find_mihomo_exe() else {
        eprintln!(
            "skipping: mihomo.exe not found (set GPUI_PROXY_TEST_CORE or GPUI_PROXY_TEST_CORE_PATH)"
        );
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    run_real_switch_scenario(
        core_exe,
        &tmp.path().join("ui"),
        &tmp.path().join("service-data"),
    )
    .await
    .expect("real service/local switch scenario failed");
}
