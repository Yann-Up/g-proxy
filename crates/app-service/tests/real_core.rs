//! Opt-in real-core end-to-end coverage using the actual `mihomo.exe` sidecar and loopback-only HTTP.
//! Requires `--ignored` and `GPUI_PROXY_APP_ACTOR_REAL_CORE_TEST=1` plus `GPUI_PROXY_TEST_CORE` (or
//! `GPUI_PROXY_TEST_CORE_PATH` or a `resources/core/mihomo.exe` checkout). Uses a mock system-proxy
//! backend, so automated runs
//! never touch HKCU and never connect to a real subscription URL.
// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::net::TcpListener as StdTcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use gpui_proxy_app_service::{
    AppActor, AppActorOptions, AppPaths, AppRuntime, CoreLifecycleState, ProxyMode,
    SystemProxyOwnership,
};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyField, ProxySnapshot, RegistryValue};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const REAL_CORE_OPT_IN_ENV: &str = "GPUI_PROXY_APP_ACTOR_REAL_CORE_TEST";

#[derive(Clone)]
struct InMemorySysproxy {
    current: Arc<Mutex<ProxySnapshot>>,
    writes: Arc<Mutex<u32>>,
}

impl ProxyBackend for InMemorySysproxy {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.current.lock().unwrap().clone())
    }

    fn write_value(
        &mut self,
        key: ProxyField,
        value: &Option<RegistryValue>,
    ) -> anyhow::Result<()> {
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
            if path.exists() {
                return Some(path);
            }
        }
    }
    let mut candidates = vec![
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("workspace root")
            .join("resources/core/mihomo.exe"),
        PathBuf::from("resources/core/mihomo.exe"),
    ];
    for ancestor in std::path::Path::new(env!("CARGO_MANIFEST_DIR")).ancestors() {
        candidates.push(ancestor.join("resources/core/mihomo.exe"));
    }
    candidates.into_iter().find(|p| p.exists())
}

fn free_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn distinct_free_ports() -> (u16, u16) {
    let a = free_port();
    let mut b = free_port();
    while b == a || b < 1024 || a < 1024 {
        b = free_port();
    }
    (a, b)
}

async fn spawn_loopback_http<F>(responder: F) -> (u16, tokio::task::JoinHandle<()>)
where
    F: Fn(&str) -> (u16, String, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let responder_ref = &responder;
            let target = async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, content_type, body) = responder_ref(first_line);
                let reason = match status {
                    200 => "OK",
                    204 => "No Content",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            };
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), target).await;
        }
    });
    (port, task)
}

#[test]
#[ignore = "opt-in real mihomo.exe test: run with --ignored and GPUI_PROXY_APP_ACTOR_REAL_CORE_TEST=1"]
fn real_core_end_to_end_opt_in() {
    if std::env::var(REAL_CORE_OPT_IN_ENV).ok().as_deref() != Some("1") {
        eprintln!("skipping: set {REAL_CORE_OPT_IN_ENV}=1 to opt into the real mihomo test");
        return;
    }
    let Some(core_exe) = find_mihomo_exe() else {
        panic!("mihomo.exe not found; pass GPUI_PROXY_TEST_CORE or GPUI_PROXY_TEST_CORE_PATH");
    };
    let core_exe = std::fs::canonicalize(&core_exe).unwrap_or(core_exe);

    let runtime = AppRuntime::new(2).unwrap();
    let rt_handle = runtime.handle();
    let rt_handle_inner = rt_handle.clone();
    rt_handle.tokio_handle().block_on(async move {
        let temp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(temp.path().join("home"));
        let (mixed_port, ctrl_port) = distinct_free_ports();

        let sub_yaml = "proxies:\n  - {name: NodeA, type: direct}\n  - {name: NodeB, type: direct}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [NodeA, NodeB, DIRECT]\nrules:\n  - MATCH,Proxy\n".to_string();
        let (sub_port, sub_task) = spawn_loopback_http(move |_| {
            (200, "application/yaml".to_string(), sub_yaml.clone())
        })
        .await;
        let (probe_port, probe_task) = spawn_loopback_http(|first_line| {
            if first_line.contains("generate_204") {
                (204, "text/plain".to_string(), String::new())
            } else {
                (200, "text/plain".to_string(), "ok".to_string())
            }
        })
        .await;

        let settings_store = core_manager::settings::SettingsStore::from_paths(paths.clone());
        let mut settings = settings_store.load().unwrap();
        settings.mixed_port = mixed_port;
        settings.controller_port = ctrl_port;
        settings.test_url = format!("http://127.0.0.1:{probe_port}/generate_204");
        settings.test_timeout_ms = 5000;
        settings_store.save(&settings).unwrap();

        let initial_sysproxy = ProxySnapshot {
            proxy_enable: Some(RegistryValue::Dword(0)),
            proxy_server: Some(RegistryValue::RegSz("127.0.0.1:65530".into())),
            proxy_override: None,
        };
        let sysproxy = InMemorySysproxy {
            current: Arc::new(Mutex::new(initial_sysproxy.clone())),
            writes: Arc::new(Mutex::new(0)),
        };

        let mut options = AppActorOptions::default()
            .with_paths(paths.clone())
            .with_core_path(&core_exe)
            .with_sysproxy_backend(sysproxy.clone());
        options.auto_start_core_after_recovery = true;
        options.download_options.allow_private_addresses = true;
        options.supervisor_options = Some({
            let mut s = core_manager::supervisor::SupervisorOptions::new(
                core_exe.clone(),
                settings.clone(),
            );
            s.startup_timeout = std::time::Duration::from_secs(15);
            s
        });

        let handle = AppActor::spawn(&rt_handle_inner, options).expect("actor spawn");

        let recovery = handle.recover_startup().await.expect("startup recovery");
        assert!(recovery.core_running);
        assert_eq!(handle.snapshot().core.state, CoreLifecycleState::Running);

        let sub_url = format!("http://127.0.0.1:{sub_port}/sub?token=local-test-token");
        let added = handle
            .add_subscription(sub_url, Some("Local loopback sub".to_string()), true)
            .await
            .expect("add and activate subscription on real core");
        assert!(added.applied && added.is_active_profile);
        assert_eq!(added.skipped_count, 0, "valid subscription has no skipped nodes");
        assert!(added.source_revision.len() > 8);

        let snap = handle.snapshot();
        assert_eq!(snap.core.state, CoreLifecycleState::Running);
        assert!(snap.core.version.is_some());
        let group = snap.proxies.find_group("Proxy").expect("Proxy group present");
        let node_names: Vec<&str> = group.nodes.iter().map(|n| n.name.as_str()).collect();
        assert!(node_names.contains(&"NodeA") && node_names.contains(&"NodeB"));

        let sel = handle
            .select_node("Proxy", "NodeB")
            .await
            .expect("select NodeB via real PUT");
        assert_eq!(sel.group, "Proxy");
        assert_eq!(sel.core_generation, handle.snapshot().core.core_generation.unwrap());
        let group_after = handle.snapshot().proxies.find_group("Proxy").unwrap().clone();
        assert_eq!(group_after.selected.as_deref(), Some("NodeB"));

        let node_delay = handle
            .test_node_delay("NodeA", None, Some(3000))
            .await
            .expect("node delay via real core");
        assert_eq!(node_delay.core_generation, sel.core_generation);
        assert!(node_delay.usable, "loopback 204 delay should be usable: {node_delay:?}");

        let group_delay = handle
            .test_group_delay("Proxy", None, Some(3000))
            .await
            .expect("group delay via real core");
        assert!(group_delay.delays.get("NodeA").copied().unwrap_or(0) > 0);

        handle.set_mode(ProxyMode::Global).await.expect("mode commit");
        assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);

        handle.set_system_proxy(true).await.expect("enable mock sysproxy");
        let actual_mixed = handle.snapshot().core.mixed_port.unwrap();
        assert_eq!(
            sysproxy.current.lock().unwrap().proxy_server,
            Some(RegistryValue::RegSz(format!("127.0.0.1:{actual_mixed}")))
        );
        assert_eq!(
            handle.snapshot().system_proxy.ownership,
            SystemProxyOwnership::Applied
        );

        let report = handle.shutdown().await.expect("graceful shutdown");
        assert!(report.clean_exit, "real core shutdown not clean: {report:?}");
        assert_eq!(*sysproxy.current.lock().unwrap(), initial_sysproxy);

        let ctrl_addr = format!("127.0.0.1:{ctrl_port}");
        let after_connect = tokio::net::TcpStream::connect(&ctrl_addr).await;
        assert!(after_connect.is_err(), "mihomo controller must be closed after shutdown");
        let stored_settings = settings_store.load().unwrap();
        assert_eq!(stored_settings.mode, "global");
        assert!(!stored_settings.system_proxy_enabled);

        sub_task.abort();
        probe_task.abort();
    });
    drop(runtime);
}

#[test]
#[ignore = "opt-in real mihomo.exe test: run with --ignored and GPUI_PROXY_APP_ACTOR_REAL_CORE_TEST=1"]
fn real_core_delete_active_while_stopped_restart_opt_in() {
    if std::env::var(REAL_CORE_OPT_IN_ENV).ok().as_deref() != Some("1") {
        eprintln!("skipping: set {REAL_CORE_OPT_IN_ENV}=1 to opt into the real mihomo test");
        return;
    }
    let Some(core_exe) = find_mihomo_exe() else {
        panic!("mihomo.exe not found; pass GPUI_PROXY_TEST_CORE or GPUI_PROXY_TEST_CORE_PATH");
    };
    let core_exe = std::fs::canonicalize(&core_exe).unwrap_or(core_exe);

    let runtime = AppRuntime::new(2).unwrap();
    let rt_handle = runtime.handle();
    let rt_handle_inner = rt_handle.clone();
    rt_handle.tokio_handle().block_on(async move {
        let temp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(temp.path().join("home"));
        let (mixed_port, ctrl_port) = distinct_free_ports();

        let settings_store = core_manager::settings::SettingsStore::from_paths(paths.clone());
        let mut settings = settings_store.load().unwrap();
        settings.mixed_port = mixed_port;
        settings.controller_port = ctrl_port;
        settings_store.save(&settings).unwrap();

        let initial_sysproxy = ProxySnapshot {
            proxy_enable: Some(RegistryValue::Dword(0)),
            proxy_server: None,
            proxy_override: None,
        };
        let sysproxy = InMemorySysproxy {
            current: Arc::new(Mutex::new(initial_sysproxy.clone())),
            writes: Arc::new(Mutex::new(0)),
        };

        let mut options = AppActorOptions::default()
            .with_paths(paths.clone())
            .with_core_path(&core_exe)
            .with_sysproxy_backend(sysproxy.clone());
        options.supervisor_options = Some({
            let mut s = core_manager::supervisor::SupervisorOptions::new(
                core_exe.clone(),
                settings_store.load().unwrap(),
            );
            s.startup_timeout = std::time::Duration::from_secs(15);
            s
        });

        let handle = AppActor::spawn(&rt_handle_inner, options).expect("first actor spawn");
        let profile = handle
            .import_local_links(
                "RealDeleteRestart",
                "proxies:\n  - {name: NodeA, type: direct}\n  - {name: NodeB, type: direct}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [NodeA, NodeB]\nrules:\n  - MATCH,Proxy\n",
                true,
            )
            .await
            .expect("activate profile on real core");
        assert!(handle.snapshot().core.is_running());

        handle.stop_core().await.expect("stop real core");
        assert!(!handle.snapshot().core.is_running());
        handle
            .delete_subscription(&profile.profile_id)
            .await
            .expect("delete active profile while stopped");
        assert!(handle.snapshot().profiles.profiles.is_empty());
        assert!(!paths.profile_dir(&profile.profile_id).unwrap().exists());

        let runtime_state = core_manager::transaction::RuntimeStore::from_paths(paths.clone())
            .load_state()
            .unwrap();
        assert_eq!(
            runtime_state.committed_metadata.and_then(|m| m.profile_id),
            None,
            "committed runtime metadata must not reference deleted profile"
        );

        let r1 = handle.shutdown().await.unwrap();
        assert!(r1.clean_exit, "first shutdown clean: {r1:?}");

        // Respawn: CoreSupervisor::new runs reconcile_committed_metadata; it must not fail on deleted profile.
        let mut options2 = AppActorOptions::default()
            .with_paths(paths.clone())
            .with_core_path(&core_exe)
            .with_sysproxy_backend(sysproxy.clone());
        options2.supervisor_options = Some({
            let mut s = core_manager::supervisor::SupervisorOptions::new(
                core_exe.clone(),
                settings_store.load().unwrap(),
            );
            s.startup_timeout = std::time::Duration::from_secs(15);
            s
        });
        let handle2 = AppActor::spawn(&rt_handle_inner, options2).expect("respawn actor");
        handle2.recover_startup().await.expect("startup recovery");
        let started = handle2
            .start_core()
            .await
            .expect("start core after deleting active profile while stopped");
        assert_eq!(started.state, CoreLifecycleState::Running);
        assert_eq!(handle2.snapshot().profiles.active_profile_id, None);

        let r2 = handle2.shutdown().await.unwrap();
        assert!(r2.clean_exit, "second shutdown clean: {r2:?}");
        assert_eq!(
            *sysproxy.current.lock().unwrap(),
            initial_sysproxy
        );
    });
    drop(runtime);
}

#[test]
#[ignore = "opt-in real mihomo.exe test: run with --ignored and GPUI_PROXY_APP_ACTOR_REAL_CORE_TEST=1"]
fn real_core_live_views_streams_and_restart_rebind_opt_in() {
    if std::env::var(REAL_CORE_OPT_IN_ENV).ok().as_deref() != Some("1") {
        eprintln!("skipping: set {REAL_CORE_OPT_IN_ENV}=1 to opt into the real mihomo test");
        return;
    }
    let Some(core_exe) = find_mihomo_exe() else {
        panic!("mihomo.exe not found; pass GPUI_PROXY_TEST_CORE or GPUI_PROXY_TEST_CORE_PATH");
    };
    let core_exe = std::fs::canonicalize(&core_exe).unwrap_or(core_exe);

    let runtime = AppRuntime::new(4).unwrap();
    let rt_handle = runtime.handle();
    let rt_handle_inner = rt_handle.clone();
    rt_handle.tokio_handle().block_on(async move {
        use gpui_proxy_app_service::{
            LogLevel, StreamConnectionStatus, StreamKind, TRAFFIC_SAMPLE_CAPACITY,
        };

        let temp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(temp.path().join("home"));
        let (mixed_port, ctrl_port) = distinct_free_ports();

        let sub_yaml = "proxies:\n  - {name: LocalDirect, type: direct}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [LocalDirect, DIRECT]\nrules:\n  - DOMAIN-SUFFIX,example.test,Proxy\n  - MATCH,Proxy\n".to_string();
        let (sub_port, sub_task) = spawn_loopback_http(move |_| {
            (200, "application/yaml".to_string(), sub_yaml.clone())
        })
        .await;

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let target_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    let body = b"real-core-live-payload";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let settings_store = core_manager::settings::SettingsStore::from_paths(paths.clone());
        let mut settings = settings_store.load().unwrap();
        settings.mixed_port = mixed_port;
        settings.controller_port = ctrl_port;
        settings_store.save(&settings).unwrap();

        let sysproxy = InMemorySysproxy {
            current: Arc::new(Mutex::new(ProxySnapshot {
                proxy_enable: Some(RegistryValue::Dword(0)),
                proxy_server: None,
                proxy_override: None,
            })),
            writes: Arc::new(Mutex::new(0)),
        };

        let mut options = AppActorOptions::default()
            .with_paths(paths.clone())
            .with_core_path(&core_exe)
            .with_sysproxy_backend(sysproxy.clone());
        options.connection_poll_interval = std::time::Duration::from_millis(60);
        options.log_flush_interval = std::time::Duration::from_millis(50);
        options.supervisor_options = Some({
            let mut s = core_manager::supervisor::SupervisorOptions::new(
                core_exe.clone(),
                settings.clone(),
            );
            s.startup_timeout = std::time::Duration::from_secs(15);
            s
        });

        let handle = AppActor::spawn(&rt_handle_inner, options).unwrap();
        let sub_url = format!("http://127.0.0.1:{sub_port}/sub?token=local-live-token");
        handle
            .add_subscription(sub_url, Some("RealViewSub".to_string()), true)
            .await
            .expect("activate local subscription on real core");
        assert!(handle.snapshot().core.is_running());
        let gen1 = handle.snapshot().core.core_generation.clone().unwrap();

        let rules = handle.refresh_rules().await.expect("GET /rules on real core");
        assert_eq!(rules.core_generation.as_deref(), Some(gen1.as_str()));
        assert!(rules.rules.len() >= 2, "expected at least 2 real rules: {rules:?}");
        assert!(rules.rules.iter().any(|r| r.proxy == "Proxy"));
        assert_eq!(
            handle.snapshot().rules.rules.len(),
            rules.rules.len(),
            "shared rules snapshot updated"
        );

        assert!(!handle.snapshot().visibility.connection_polling);
        assert_eq!(
            handle
                .refresh_connections()
                .await
                .unwrap()
                .core_generation
                .as_deref(),
            Some(gen1.as_str())
        );

        handle
            .set_connections_visibility(true, true)
            .await
            .unwrap();
        assert!(handle.snapshot().visibility.connection_polling);

        handle.start_stream(StreamKind::Traffic, None).await.unwrap();
        handle.start_stream(StreamKind::Memory, None).await.unwrap();
        handle
            .start_stream(StreamKind::Logs, Some(LogLevel::Info))
            .await
            .unwrap();
        assert_eq!(
            handle.traffic_snapshot().status,
            StreamConnectionStatus::Connected
        );
        assert_eq!(handle.logs_snapshot().capacity, 2000);

        let actual_mixed = handle.snapshot().core.mixed_port.unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        let mut saw_connections = false;
        while std::time::Instant::now() < deadline {
            let mut handles = Vec::new();
            for _ in 0..12 {
                let req = format!(
                    "GET http://127.0.0.1:{target_port}/slow HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"
                );
                handles.push(tokio::spawn(async move {
                    if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", actual_mixed)).await
                    {
                        let _ = s.write_all(req.as_bytes()).await;
                        let mut b = [0u8; 256];
                        let _ = s.read(&mut b).await;
                    }
                }));
            }
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            let snap = handle.snapshot();
            if !snap.connections.connections.is_empty()
                && snap.connections.core_generation.as_deref() == Some(gen1.as_str())
            {
                saw_connections = true;
            }
            for h in handles {
                let _ = h.await;
            }
            let traffic = handle.traffic_snapshot();
            let logs = handle.logs_snapshot();
            let mem = handle.memory_snapshot();
            if saw_connections
                && traffic.total_samples >= 2
                && mem.in_use > 0
                && !logs.entries.is_empty()
                && handle.snapshot().visibility.polls_completed >= 3
            {
                break;
            }
        }
        assert!(saw_connections, "expected real active connections in bounded snapshot");
        let traffic = handle.traffic_snapshot();
        assert!(traffic.samples.len() <= TRAFFIC_SAMPLE_CAPACITY);
        assert!(!traffic.samples.is_empty());
        assert_eq!(traffic.status, StreamConnectionStatus::Connected);
        assert!(handle.memory_snapshot().in_use > 0);
        assert!(handle.logs_snapshot().entries.len() <= 2000);

        let closed_all = handle.close_all_connections().await.unwrap();
        assert!(closed_all.applied_to_current);
        assert_eq!(closed_all.core_generation, gen1);

        handle
            .set_connections_visibility(true, false)
            .await
            .unwrap();
        assert!(!handle.snapshot().visibility.connection_polling);
        let polls_hidden = handle.snapshot().visibility.polls_completed;
        tokio::time::sleep(std::time::Duration::from_millis(220)).await;
        assert_eq!(
            handle.snapshot().visibility.polls_completed,
            polls_hidden,
            "window hide stops real-core connection polling"
        );

        handle
            .restart_core()
            .await
            .expect("restart real core while streams enabled");
        let gen2 = handle.snapshot().core.core_generation.clone().unwrap();
        assert_ne!(gen2, gen1);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            let t = handle.traffic_snapshot();
            if t.core_generation.as_deref() == Some(gen2.as_str())
                && t.status == StreamConnectionStatus::Connected
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(
            handle.traffic_snapshot().core_generation.as_deref(),
            Some(gen2.as_str()),
            "traffic stream rebinds to new real core generation"
        );
        assert_eq!(handle.traffic_snapshot().status, StreamConnectionStatus::Connected);

        handle.stop_stream(StreamKind::Traffic).await.unwrap();
        handle.stop_stream(StreamKind::Memory).await.unwrap();
        handle.stop_stream(StreamKind::Logs).await.unwrap();
        assert_eq!(handle.traffic_snapshot().status, StreamConnectionStatus::Disabled);

        let report = handle.shutdown().await.expect("graceful real-core shutdown");
        assert!(report.clean_exit, "real core shutdown not clean: {report:?}");

        sub_task.abort();
        target_task.abort();
    });
    drop(runtime);
}
