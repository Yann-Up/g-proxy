// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use gpui_proxy_app_service::{
    AppActor, AppActorOptions, AppPaths, AppRuntime, ProxyMode, UiEvent, bounded_events,
};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyField, ProxySnapshot, RegistryValue};

#[derive(Clone)]
struct ExternalMockSysproxy {
    state: Arc<Mutex<ProxySnapshot>>,
}

impl ProxyBackend for ExternalMockSysproxy {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn write_value(
        &mut self,
        key: ProxyField,
        value: &Option<RegistryValue>,
    ) -> anyhow::Result<()> {
        self.state.lock().unwrap().set(key, value.clone());
        Ok(())
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

#[test]
fn existing_p0_runtime_and_window_events_are_source_compatible() {
    let runtime = AppRuntime::new(2).unwrap();
    let runtime_handle = runtime.handle();
    let (tx, rx) = bounded_events();
    let tx_clone = tx.clone();
    let spawned = runtime_handle.spawn(async move {
        tx_clone.send(UiEvent::HideWindow).await.unwrap();
        tx.send(UiEvent::ExitRequested).await.unwrap();
    });
    runtime_handle.tokio_handle().block_on(spawned).unwrap();
    assert!(matches!(rx.try_recv(), Ok(UiEvent::HideWindow)));
    assert!(matches!(rx.try_recv(), Ok(UiEvent::ExitRequested)));
    drop(rx);
    drop(runtime);
}

#[test]
fn external_crate_can_inject_mock_sysproxy_and_use_public_api_without_core() {
    let runtime = AppRuntime::new(2).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let initial = ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: None,
        proxy_override: None,
    };
    let proxy = ExternalMockSysproxy {
        state: Arc::new(Mutex::new(initial.clone())),
    };
    let handle = AppActor::spawn(
        &runtime.handle(),
        AppActorOptions::default()
            .with_paths(AppPaths::new(temp.path().join("home")))
            .with_core_path(temp.path().join("nonexistent-mihomo.exe"))
            .with_sysproxy_backend(proxy.clone()),
    )
    .unwrap();

    let runtime_handle = runtime.handle();
    let report = runtime_handle
        .tokio_handle()
        .block_on(async {
            handle.recover_startup().await?;
            let staged = handle
                .import_local_links(
                    "ExternalTest",
                    "proxies:\n  - {name: N1, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1]}\nrules:\n  - MATCH,Proxy\n",
                    false,
                )
                .await?;
            assert_eq!(handle.snapshot().profiles.profiles.len(), 1);
            assert_eq!(staged.imported_count, 1);
            handle.set_mode(ProxyMode::Global).await?;
            assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);
            handle.shutdown().await
        })
        .unwrap();
    assert!(report.clean_exit);
    assert_eq!(*proxy.state.lock().unwrap(), initial);
    drop(runtime);
}
