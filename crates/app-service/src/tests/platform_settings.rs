use super::harness::*;
use crate::AppActor;
use crate::AppActorOptions;
use crate::AppError;
use crate::AppErrorKind;
use crate::SettingsPatch;
use crate::backend::CoreBackend;
use crate::backend::ServiceClient;
use crate::backend::ServiceFut;
use crate::backend::ServiceUnitFut;
use crate::backend::*;
use crate::*;
use core_api::ApiError;
use core_api::ApiErrorKind;
use core_manager::AppPaths;
use core_manager::SupervisorError;
use core_manager::settings::AppSettings;
use core_manager::settings::SettingsStore;
use core_manager::supervisor::CandidateInput;
use core_manager::supervisor::CoreRuntimeEvent;
use core_manager::supervisor::CoreRuntimeEventKind;
use core_manager::supervisor::CoreState;
use gpui_proxy_platform::autolaunch::AutoLaunchBackend;
use gpui_proxy_platform::autolaunch::RegistryValueKind;
use gpui_proxy_platform::autolaunch::RunValueEntry;
use gpui_proxy_platform::sysproxy::ProxyBackend;
use gpui_proxy_platform::sysproxy::ProxySnapshot;
use gpui_proxy_platform::sysproxy::RegistryValue;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use uuid::Uuid;

mod log_capture {
    use std::fmt;
    use std::sync::{OnceLock, PoisonError};
    use tracing::field::{Field, Visit};
    use tracing::level_filters::LevelFilter;
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Level, Metadata, Subscriber};

    use super::*;

    struct CaptureSubscriber {
        lines: Arc<Mutex<Vec<String>>>,
    }

    struct FieldVisitor(Vec<String>);

    impl Visit for FieldVisitor {
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.push(format!("{}={value}", field.name()));
        }

        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            self.0.push(format!("{}={value:?}", field.name()));
        }
    }

    impl Subscriber for CaptureSubscriber {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            *metadata.level() <= Level::WARN
        }

        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            if *event.metadata().level() > Level::WARN {
                return;
            }
            let mut visitor = FieldVisitor(Vec::new());
            event.record(&mut visitor);
            self.lines
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(visitor.0.join(" "));
        }

        fn enter(&self, _span: &Id) {}

        fn exit(&self, _span: &Id) {}

        fn max_level_hint(&self) -> Option<LevelFilter> {
            Some(LevelFilter::WARN)
        }
    }

    fn captured_lines() -> &'static Arc<Mutex<Vec<String>>> {
        static CELL: OnceLock<Arc<Mutex<Vec<String>>>> = OnceLock::new();
        CELL.get_or_init(|| {
            let lines = Arc::new(Mutex::new(Vec::new()));
            tracing::subscriber::set_global_default(CaptureSubscriber {
                lines: Arc::clone(&lines),
            })
            .expect("install global tracing capture for app-service tests");
            lines
        })
    }

    fn assert_redacted_marker_lines(marker: &str, forbidden: &[&str]) -> Vec<String> {
        let lines: Vec<String> = captured_lines()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|line| line.contains(marker))
            .cloned()
            .collect();
        assert!(
            !lines.is_empty(),
            "expected production warning containing {marker} to be captured"
        );
        for line in &lines {
            for item in forbidden {
                assert!(!line.contains(item), "log leaked {item}: {line}");
            }
        }
        lines
    }

    struct FailingStatusClient {
        detail: String,
    }

    impl ServiceClient for FailingStatusClient {
        fn status(&self) -> ServiceFut<'_, service_ipc::ServiceStatus> {
            Box::pin(async move {
                Err(ApiError::new(ApiErrorKind::Transport {
                    detail: self.detail.clone(),
                }))
            })
        }

        fn operation_status(
            &self,
            _operation_id: Uuid,
        ) -> ServiceFut<'_, service_ipc::OperationStatusReport> {
            Box::pin(async move { Err(ApiError::new(ApiErrorKind::Timeout)) })
        }

        fn start_core(
            &self,
            _cmd: service_ipc::StartCoreCommand,
        ) -> ServiceFut<'_, service_ipc::StartCoreResult> {
            Box::pin(async move { Err(ApiError::new(ApiErrorKind::Timeout)) })
        }

        fn apply_config(
            &self,
            _cmd: service_ipc::ApplyConfigCommand,
        ) -> ServiceFut<'_, service_ipc::ApplyConfigResult> {
            Box::pin(async move { Err(ApiError::new(ApiErrorKind::Timeout)) })
        }

        fn stop_core(&self) -> ServiceUnitFut<'_> {
            Box::pin(async move { Ok(()) })
        }

        fn restart_core(&self) -> ServiceUnitFut<'_> {
            Box::pin(async move { Ok(()) })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn supervisor_store_and_service_errors_do_not_leak_secret_or_credentialed_url() {
        const MARKER_SUPERVISOR: &str = "markerSupervisorLogAlpha";
        const MARKER_API: &str = "markerServiceApiLogBeta";
        let secret = "0123456789abcdef".repeat(4);
        let url_pw = "UrlPasswordSecret987";
        let query_secret = "QueryTokenSecret654";
        let credentialed_url = format!(
            "http://proxyuser:{url_pw}@proxy.example.test:8080/sub/path?token={query_secret}"
        );
        captured_lines();

        let runtime = rt();
        let env = make_env(original_proxy_snapshot(), true);
        let store = SettingsStore::from_paths(env.paths.clone());
        let mut settings = store.load().unwrap();
        settings.controller_secret = secret.clone();
        store.save(&settings).unwrap();
        env.core.shared.lock().unwrap().stop_error_detail = Some(format!(
            "{MARKER_SUPERVISOR} controller={secret} proxy={credentialed_url} password={secret}"
        ));
        let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
        let report = handle.shutdown().await.unwrap();
        assert!(!report.clean_exit);
        assert!(
            report.errors.iter().all(|e| !e.message.contains(&secret)
                && !e.message.contains(url_pw)
                && !e.message.contains(query_secret)),
            "report errors must also be redacted: {report:?}"
        );
        assert_redacted_marker_lines(
            MARKER_SUPERVISOR,
            &[&secret, url_pw, query_secret, "proxyuser:"],
        );
        env.core.shared.lock().unwrap().stop_error_detail = None;
        let clean = handle.shutdown().await.unwrap();
        assert!(clean.clean_exit);

        let detail =
            format!("{MARKER_API} proxy={credentialed_url} password={secret} token={query_secret}");
        let service_backend = crate::backend::ServiceCoreBackend::new(
            Arc::new(FailingStatusClient { detail }),
            service_ipc::ServiceStatus::default(),
            "mixed".to_string(),
            false,
        );
        let make_input = || CandidateInput {
            source_yaml: Some(proxies_yaml("LogNode")),
            merge_yaml: None,
            global_merge_yaml: None,
            settings: AppSettings::default().core_settings_snapshot(),
            profile_id: None,
            source_revision: None,
            settings_revision: 1,
            op_seq: 1,
        };
        let _start_res = service_backend.start(make_input()).await;
        let _apply_res = service_backend.apply(make_input()).await;
        assert_redacted_marker_lines(MARKER_API, &[&secret, url_pw, query_secret, "proxyuser:"]);

        let store_err = core_manager::StoreError::Io {
            operation: "open",
            path: std::path::PathBuf::from(credentialed_url),
            source: std::io::Error::other(format!("io failed password={secret}")),
        };
        let converted = AppError::from_store(&store_err, &secret);
        assert!(!converted.message.contains(&secret));
        assert!(!converted.message.contains(url_pw));
        assert!(!converted.message.contains(query_secret));
        assert!(!format!("{converted:?}").contains(&secret));
    }
}

mod snapshot_redaction_tests {
    use super::*;

    #[test]
    fn service_status_last_error_is_redacted_before_snapshot() {
        let raw = "core failed Authorization: Basic dXNlcjpwYXNz password=hunter2\nBearer\u{00A0}tokenSecret";
        let status = service_ipc::ServiceStatus {
            last_error: Some(raw.to_string()),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&status);
        let last_error = snap.last_error.expect("last_error");
        for leaked in ["dXNlcjpwYXNz", "Basic", "hunter2", "tokenSecret"] {
            assert!(
                !last_error.contains(leaked),
                "{leaked} leaked in {last_error}"
            );
        }
        assert!(!last_error.contains('\n'));

        let structured = service_ipc::ServiceStatus {
            last_error: Some(
                "Authorization: Digest username=\"snapUserSecret\", response=\"snapRespSecret\" status=502"
                    .to_string(),
            ),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&structured);
        assert_eq!(
            snap.last_error.as_deref(),
            Some("Authorization: <redacted> status=502")
        );

        let nested = service_ipc::ServiceStatus {
            last_error: Some(
                r#"{"ctx":"Authorization: Digest username=\"ali\\\"ce\", response=\"deadbeef\"", "keep":42}"#
                    .to_string(),
            ),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&nested);
        assert_eq!(
            snap.last_error.as_deref(),
            Some(r#"{"ctx":"Authorization: <redacted>", "keep":42}"#)
        );

        let tab = service_ipc::ServiceStatus {
            last_error: Some(
                r#"{"ctx":"Authorization:\tBearer\t\"snapTabSecret words\"","keep":42}"#
                    .to_string(),
            ),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&tab);
        assert_eq!(
            snap.last_error.as_deref(),
            Some(r#"{"ctx":"Authorization:\t<redacted>","keep":42}"#)
        );

        let esc_scheme = service_ipc::ServiceStatus {
            last_error: Some(
                r#"{"ctx":"Proxy-Authorization: Be\u0061rer snapEscSchemeSecret","keep":42}"#
                    .to_string(),
            ),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&esc_scheme);
        assert_eq!(
            snap.last_error.as_deref(),
            Some(r#"{"ctx":"Proxy-Authorization: <redacted>","keep":42}"#)
        );

        let no_tok = service_ipc::ServiceStatus {
            last_error: Some(r#"{"ctx":"trailing Bearer ","keep":42}"#.to_string()),
            ..service_ipc::ServiceStatus::default()
        };
        assert_eq!(
            CoreStatusSnapshot::from_service_status(&no_tok)
                .last_error
                .as_deref(),
            Some(r#"{"ctx":"trailing Bearer ","keep":42}"#)
        );

        let long_tok = service_ipc::ServiceStatus {
            last_error: Some(format!("Bearer {}SnapTailSecret", "A".repeat(17000))),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&long_tok);
        assert!(
            snap.last_error
                .is_some_and(|s| !s.contains("SnapTailSecret"))
        );
    }
}

mod actor_boundary_tests {
    use super::*;
    use core_manager::settings::SettingsStore;
    use gpui_proxy_platform::autolaunch::RegistryValueKind;
    use gpui_proxy_platform::autolaunch::format_autolaunch_command;
    use gpui_proxy_platform::privilege::{
        PrivilegedServiceManager, ServiceError, ServiceStartType, ServiceStatusInfo, StartOutcome,
        StopOutcome,
    };
    use gpui_proxy_platform::sysproxy::{ProxyField, RegistryValue};

    struct NoopProxy;

    impl ProxyBackend for NoopProxy {
        fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
            Ok(ProxySnapshot::default())
        }

        fn write_value(&mut self, _: ProxyField, _: &Option<RegistryValue>) -> anyhow::Result<()> {
            Ok(())
        }

        fn refresh(&mut self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct MemAutoLaunch {
        entry: Arc<std::sync::Mutex<Option<RunValueEntry>>>,
    }

    impl AutoLaunchBackend for MemAutoLaunch {
        fn read_entry(&mut self, _: &str) -> anyhow::Result<Option<RunValueEntry>> {
            Ok(self.entry.lock().unwrap().clone())
        }

        fn write_sz_entry(&mut self, _: &str, data: &str) -> anyhow::Result<()> {
            *self.entry.lock().unwrap() = Some(RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: data.to_string(),
            });
            Ok(())
        }

        fn delete_entry(&mut self, _: &str) -> anyhow::Result<()> {
            *self.entry.lock().unwrap() = None;
            Ok(())
        }
    }

    struct MockServiceManager {
        queries: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl PrivilegedServiceManager for MockServiceManager {
        fn query_status(&self, _: &str) -> Result<Option<ServiceStatusInfo>, ServiceError> {
            self.queries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        }

        fn query_config(
            &self,
            _: &str,
        ) -> Result<Option<gpui_proxy_platform::privilege::ServiceConfigInfo>, ServiceError>
        {
            Ok(None)
        }

        fn start_service(&self, _: &str) -> Result<StartOutcome, ServiceError> {
            Ok(StartOutcome::Started)
        }

        fn stop_service(&self, _: &str) -> Result<StopOutcome, ServiceError> {
            Ok(StopOutcome::AlreadyStopped)
        }

        fn change_service_start_type(
            &self,
            _: &str,
            _: ServiceStartType,
        ) -> Result<(), ServiceError> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn actor_handle_exposes_auto_launch_refresh_and_core_resource_inspection() {
        let temp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(temp.path().join("home"));
        let mut settings = AppSettings::default();
        let custom_core = temp.path().join("custom-core-bin.exe");
        std::fs::write(&custom_core, b"MZ-custom-core").unwrap();
        settings.custom_core_path = Some(custom_core.clone());
        settings.system_proxy_bypass = "custom-bypass".to_string();
        SettingsStore::from_paths(paths.clone())
            .save(&settings)
            .unwrap();

        let exe_path = temp.path().join("gpui-proxy-test.exe");
        let expected_cmd = format_autolaunch_command(&exe_path).unwrap();
        let auto = MemAutoLaunch {
            entry: Arc::new(std::sync::Mutex::new(Some(RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: expected_cmd.clone(),
            }))),
        };
        let queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let opts = AppActorOptions {
            paths: Some(paths.clone()),
            service_installed_override: Some(false),
            service_manager: Some(Arc::new(MockServiceManager {
                queries: queries.clone(),
            })),
            auto_launch_backend: Some(Box::new(PlainAutoLaunchRestore(Box::new(auto.clone())))),
            sysproxy_backend: Some(Box::new(NoopProxy)),
            ..AppActorOptions::default()
        };
        let handle = AppActor::spawn_with_tokio_handle(
            tokio::runtime::Handle::current(),
            opts.with_platform_exe_path(exe_path),
        )
        .expect("spawn isolated actor");

        let auto_snap = handle.refresh_auto_launch_status().await.unwrap();
        assert!(auto_snap.entry_present && auto_snap.matches_current_exe);
        assert_eq!(auto_snap.expected_command, expected_cmd);
        assert_eq!(handle.snapshot().auto_launch, auto_snap);

        let resources = handle.inspect_core_resources().await.unwrap();
        assert_eq!(resources.resolved_core, custom_core);
        assert!(resources.core_exists);
        assert_eq!(resources.core_bytes, b"MZ-custom-core".len() as u64);
        assert_eq!(resources.source_label, "自定义内核路径");
        assert_eq!(resources.geodata.len(), 3);
        assert!(resources.geodata.iter().all(|g| !g.present));

        assert_eq!(queries.load(std::sync::atomic::Ordering::SeqCst), 0);
        let _ = handle.force_shutdown().await;
    }
}

#[test]
fn command_and_error_debug_redact_urls_and_share_links() {
    let cmd = AppCommand::AddSubscription {
        url: "https://alice:password99@example.invalid/path-token?token=QuerySecret123".to_string(),
        name: Some("My sub".into()),
        activate: true,
    };
    let dbg = format!("{cmd:?}");
    for secret in [
        "alice",
        "password99",
        "path-token",
        "QuerySecret123",
        "example.invalid",
    ] {
        assert!(
            !dbg.contains(secret),
            "command Debug leaked {secret}: {dbg}"
        );
    }

    let import_cmd = AppCommand::ImportLocalLinks {
        name: "links".into(),
        text: "ss://YWVzLTI1Ni1nY206c3VwZXJzZWNyZXRwYXNzd29yZA==@example.com:8388#node".into(),
        activate: true,
    };
    let import_dbg = format!("{import_cmd:?}");
    assert!(!import_dbg.contains("YWVz") && !import_dbg.contains("c3VwZXI"));

    let err = AppError::with_secrets(
        AppErrorKind::ProfileParse,
        "parse failed at ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@h:1 and vmess://eyJhZGQiOiJ4In0",
        &[],
    );
    assert!(
        !err.message.contains("YWVz")
            && !err.message.contains("cGFzc3dvcmQ")
            && !err.message.contains("eyJh")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mode_and_settings_use_candidate_commit_and_preserve_lkg_on_failure() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let profile = handle
        .import_local_links(
            "LocalSub",
            "proxies:\n  - {name: NodeA, type: direct}\n  - {name: NodeB, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [NodeA, NodeB]}\nrules:\n  - MATCH,Proxy\n",
            true,
        )
        .await
        .unwrap();
    assert!(profile.applied && profile.is_active_profile);
    assert_eq!(
        profile.active_revision.as_deref(),
        Some(profile.source_revision.as_str())
    );

    handle.set_mode(ProxyMode::Global).await.unwrap();
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);
    let stored = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    assert_eq!(stored.mode, "global");
    assert_eq!(stored.controller_secret, settings_secret(&env));

    let active_before = handle.snapshot().core.active_config_generation.clone();
    env.core
        .shared
        .lock()
        .unwrap()
        .apply_queue
        .push_back(Err(SupervisorError::Config(
            core_manager::ConfigError::InvalidSettings("rejected candidate"),
        )));
    let err = handle.set_mode(ProxyMode::Direct).await.unwrap_err();
    assert!(err.message.len() <= 601);
    assert_eq!(handle.snapshot().settings.mode, ProxyMode::Global);
    assert_eq!(
        SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .mode,
        "global"
    );
    assert_eq!(
        handle.snapshot().core.active_config_generation,
        active_before
    );
    assert_eq!(
        handle.snapshot().profiles.active_profile_id.as_deref(),
        Some(profile.profile_id.as_str())
    );

    let invalid_cases = [
        SettingsPatch {
            mixed_port: Some(80),
            ..Default::default()
        },
        SettingsPatch {
            mixed_port: Some(19090),
            ..Default::default()
        },
        SettingsPatch {
            log_level: Some("verbose".into()),
            ..Default::default()
        },
        SettingsPatch {
            test_timeout_ms: Some(5),
            ..Default::default()
        },
        SettingsPatch {
            test_url: Some("ftp://example.invalid/x".into()),
            ..Default::default()
        },
    ];
    for patch in invalid_cases {
        let err = handle.update_settings(patch).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
    }

    env.core.shared.lock().unwrap().bump_actual_mixed_by = 10;
    handle.set_system_proxy(true).await.unwrap();
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        SystemProxyOwnership::Applied
    );

    handle
        .update_settings(SettingsPatch {
            mixed_port: Some(17888),
            allow_lan: Some(true),
            auto_update_subscriptions: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    let snap = handle.snapshot();
    assert_eq!(
        snap.settings.mixed_port, 17898,
        "committed actual port must be reconciled"
    );
    assert_eq!(snap.settings.actual_mixed_port, Some(17898));
    assert!(snap.settings.allow_lan);
    assert!(!snap.settings.auto_update_subscriptions);
    assert_eq!(snap.system_proxy.server.as_deref(), Some("127.0.0.1:17898"));

    let secret = settings_secret(&env);
    let debug_all = format!("{snap:?}");
    assert!(
        !debug_all.contains(&secret),
        "controller secret leaked in snapshot Debug"
    );
    assert_eq!(
        SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .controller_secret,
        secret
    );
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn system_proxy_compare_restore_and_external_modification_protection() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    handle.set_system_proxy(true).await.unwrap();
    let applied = env.proxy.snapshot();
    assert_eq!(applied.proxy_enable, Some(RegistryValue::Dword(1)));
    let mixed_port = handle.snapshot().core.mixed_port.unwrap();
    assert_eq!(
        applied.proxy_server,
        Some(RegistryValue::RegSz(format!("127.0.0.1:{mixed_port}")))
    );
    assert!(handle.snapshot().settings.system_proxy_enabled);

    let mut external = applied.clone();
    external.proxy_server = Some(RegistryValue::RegSz("10.9.8.7:3128".to_string()));
    env.proxy.set_snapshot(external.clone());

    let writes_before = env.proxy.writes().len();
    let err_off = handle.set_system_proxy(false).await.unwrap_err();
    assert_eq!(err_off.kind, AppErrorKind::SystemProxyExternalModified);
    assert_eq!(
        env.proxy.writes().len(),
        writes_before,
        "refused restore must not write any registry key"
    );
    assert_eq!(
        env.proxy.snapshot(),
        external,
        "external modification must not be overwritten"
    );
    let err_on = handle.set_system_proxy(true).await.unwrap_err();
    assert_eq!(err_on.kind, AppErrorKind::SystemProxyExternalModified);
    assert_eq!(env.proxy.snapshot(), external);

    env.proxy.set_snapshot(applied.clone());
    let crash_gen =
        Uuid::parse_str(&handle.snapshot().core.core_generation.clone().unwrap()).unwrap();
    {
        let mut g = env.core.shared.lock().unwrap();
        g.status.state = CoreState::Crashed {
            last_core_generation: Some(crash_gen.to_string()),
        };
        g.status.last_error = Some("core crashed".into());
        g.event_tx
            .try_send(CoreRuntimeEvent {
                core_generation: crash_gen,
                kind: CoreRuntimeEventKind::Crashed {
                    error: "core crashed".into(),
                },
            })
            .unwrap();
    }
    assert!(
        wait_until(
            || handle.snapshot().system_proxy.ownership == SystemProxyOwnership::Unowned,
            2000
        )
        .await,
        "proxy ownership did not become Unowned: core={:?}, sysproxy={:?}, settings_proxy={}, proxy_now={:?}, last_notif={:?}",
        handle.snapshot().core.state,
        handle.snapshot().system_proxy,
        handle.snapshot().settings.system_proxy_enabled,
        env.proxy.snapshot(),
        handle.snapshot().last_notification
    );
    assert_eq!(
        env.proxy.snapshot(),
        original_proxy_snapshot(),
        "owned sysproxy restored after crash"
    );
    assert!(!handle.snapshot().settings.system_proxy_enabled);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn toggle_system_proxy_serializes_and_updates_both_flags() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    assert!(!handle.snapshot().settings.system_proxy_enabled);

    let first = handle.toggle_system_proxy().await.unwrap();
    assert!(first);
    assert!(handle.snapshot().settings.system_proxy_enabled);
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        SystemProxyOwnership::Applied
    );

    let second = handle.toggle_system_proxy().await.unwrap();
    assert!(!second);
    assert!(!handle.snapshot().settings.system_proxy_enabled);
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        SystemProxyOwnership::Unowned
    );
    assert_eq!(env.proxy.snapshot(), original_proxy_snapshot());
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typed_settings_commands_return_their_own_snapshot_without_shared_slot_race() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let mut joins = Vec::new();
    for i in 0..16u32 {
        let h = handle.clone();
        let expected_timeout = 1500 + i;
        joins.push(tokio::spawn(async move {
            let settings = h
                .update_settings(SettingsPatch {
                    test_timeout_ms: Some(expected_timeout),
                    ..SettingsPatch::default()
                })
                .await
                .expect("concurrent update_settings succeeds");
            (expected_timeout, settings.test_timeout_ms)
        }));
    }
    for join in joins {
        let (expected, actual) = join.await.unwrap();
        assert_eq!(
            actual, expected,
            "typed update_settings must return the snapshot produced by its own command, not a later concurrent write"
        );
    }

    let err = handle
        .update_settings(SettingsPatch {
            test_timeout_ms: Some(10),
            ..SettingsPatch::default()
        })
        .await
        .expect_err("invalid timeout must fail");
    assert_eq!(err.kind, AppErrorKind::SettingsInvalid);

    handle.stop_core().await.unwrap();
    let core_file = env.paths.root().join("custom-mihomo.exe");
    std::fs::write(&core_file, b"MZ-test").unwrap();
    let path_settings = handle
        .set_custom_core_path(Some(core_file.clone()))
        .await
        .expect("set_custom_core_path succeeds while core stopped or running check");
    assert_eq!(
        path_settings.custom_core_path.as_deref(),
        Some(core_file.as_path())
    );

    handle.shutdown().await.unwrap();
}

#[test]
fn auto_launch_custom_core_path_and_deeplink_registration_commands() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        let handle = env.spawn_with(&rt, |_| {}).await;

        let auto = handle.set_auto_launch(true).await.unwrap();
        assert!(auto.enabled && auto.matches_current_exe && auto.desired);
        assert!(
            auto.expected_command.starts_with('"') && auto.expected_command.contains("gpui proxy")
        );
        assert!(handle.snapshot().settings.auto_launch);
        let stored = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
        assert!(stored.auto_launch);

        env.auto_launch.inner.lock().unwrap().fail_writes = true;
        let err = handle.set_auto_launch(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::AutoLaunchFailed);
        assert!(
            handle.snapshot().settings.auto_launch,
            "failed registry write must not fake settings update"
        );
        assert_eq!(env.auto_launch.inner.lock().unwrap().entries.len(), 1);
        env.auto_launch.inner.lock().unwrap().fail_writes = false;

        let auto = handle.set_auto_launch(false).await.unwrap();
        assert!(!auto.enabled && !auto.entry_present && !auto.desired);
        assert!(!handle.snapshot().settings.auto_launch);

        let custom_exe = env.paths.root().join("core-bin").join("custom-mihomo.exe");
        std::fs::write(&custom_exe, b"MZ-custom").unwrap();
        let err = handle
            .set_custom_core_path(Some(custom_exe.clone()))
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            AppErrorKind::CoreLifecycle,
            "refuse path change while core running"
        );
        assert!(handle.snapshot().settings.custom_core_path.is_none());

        handle.stop_core().await.unwrap();
        handle
            .set_custom_core_path(Some(custom_exe.clone()))
            .await
            .unwrap();
        let expected_abs = std::path::absolute(&custom_exe).unwrap();
        assert_eq!(
            handle.snapshot().settings.custom_core_path.as_deref(),
            Some(expected_abs.as_path())
        );
        let stored = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
        assert_eq!(
            stored.custom_core_path.as_deref(),
            Some(expected_abs.as_path())
        );
        assert_eq!(
            env.factory_paths.lock().unwrap().last().cloned(),
            Some(expected_abs.clone())
        );

        let missing = env.paths.root().join("missing-core.exe");
        let err = handle
            .set_custom_core_path(Some(missing))
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::CoreNotFound);
        assert_eq!(
            SettingsStore::from_paths(env.paths.clone())
                .load()
                .unwrap()
                .custom_core_path,
            Some(expected_abs.clone())
        );

        handle.set_custom_core_path(None).await.unwrap();
        assert!(handle.snapshot().settings.custom_core_path.is_none());
        let last_factory_path = env.factory_paths.lock().unwrap().last().cloned();
        assert_ne!(last_factory_path, Some(expected_abs));

        let reg = handle.set_deep_link_registration(true).await.unwrap();
        assert!(reg.registered && reg.matches_current_exe);
        assert!(handle.snapshot().deep_link.registered);
        {
            let values = &env.deep_link.inner.lock().unwrap().values;
            let cmd_key = (
                r"Software\Classes\clash\shell\open\command".to_string(),
                "".to_string(),
            );
            let cmd = &values.get(&cmd_key).unwrap().data;
            assert!(cmd.starts_with("\"C:\\Program Files\\gpui proxy\\gpui-proxy.exe\""));
            assert!(cmd.ends_with("\"%1\""));
        }
        env.deep_link.inner.lock().unwrap().fail_writes = true;
        let err = handle.set_deep_link_registration(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::DeepLinkRegistrationFailed);
        env.deep_link.inner.lock().unwrap().fail_writes = false;
        let reg = handle.set_deep_link_registration(false).await.unwrap();
        assert!(!reg.registered);
        assert!(env.deep_link.inner.lock().unwrap().values.is_empty());

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn auto_launch_settings_failure_restores_exact_prior_entry_type_and_data() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(false);
        let handle = env.spawn_with(&rt, |_| {}).await;
        let key_name = "gpui-proxy".to_string();

        env.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle.set_auto_launch(true).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert!(
            !env.auto_launch
                .inner
                .lock()
                .unwrap()
                .entries
                .contains_key(&key_name)
        );
        assert!(!handle.snapshot().auto_launch.entry_present);
        assert!(!handle.snapshot().settings.auto_launch);

        let stale_sz = RunValueEntry {
            kind: RegistryValueKind::Sz,
            data: r#""C:\Old App\gpui-proxy-old.exe""#.to_string(),
        };
        env.auto_launch
            .inner
            .lock()
            .unwrap()
            .entries
            .insert(key_name.clone(), stale_sz.clone());
        env.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle.set_auto_launch(true).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert_eq!(
            env.auto_launch.inner.lock().unwrap().entries.get(&key_name),
            Some(&stale_sz)
        );
        assert!(!handle.snapshot().auto_launch.matches_current_exe);
        assert!(!handle.snapshot().settings.auto_launch);

        let non_sz = RunValueEntry {
            kind: RegistryValueKind::ExpandSz,
            data: r"%LOCALAPPDATA%\old-proxy.exe".to_string(),
        };
        env.auto_launch
            .inner
            .lock()
            .unwrap()
            .entries
            .insert(key_name.clone(), non_sz.clone());
        env.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle.set_auto_launch(true).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert_eq!(
            env.auto_launch.inner.lock().unwrap().entries.get(&key_name),
            Some(&non_sz)
        );

        env.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle.set_auto_launch(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert_eq!(
            env.auto_launch.inner.lock().unwrap().entries.get(&key_name),
            Some(&non_sz)
        );

        let ok = handle.set_auto_launch(false).await.unwrap();
        assert!(!ok.enabled && !ok.entry_present);
        assert!(
            !env.auto_launch
                .inner
                .lock()
                .unwrap()
                .entries
                .contains_key(&key_name)
        );
        handle.shutdown().await.unwrap();

        let env_plain = RealtimeTestEnv::new(false);
        let handle_plain = env_plain
            .spawn_with(&rt, |opts| {
                opts.auto_launch_backend = Some(Box::new(crate::backend::PlainAutoLaunchRestore(
                    Box::new(MockAutoLaunch::default()),
                )));
            })
            .await;
        let _ = handle_plain.set_auto_launch(true).await.unwrap();
        env_plain.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle_plain.set_auto_launch(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert!(handle_plain.snapshot().auto_launch.enabled);
        assert!(handle_plain.snapshot().auto_launch.matches_current_exe);
        handle_plain.shutdown().await.unwrap();
    });
}

#[test]
fn custom_core_path_change_clears_cached_local_core_backend() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        let core_a = env.paths.root().join("custom-a-mihomo.exe");
        let core_b = env.paths.root().join("custom-b-mihomo.exe");
        std::fs::write(&core_a, b"exe-a").unwrap();
        std::fs::write(&core_b, b"exe-b").unwrap();
        let built_paths = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
        let bp = built_paths.clone();

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.core_path = Some(core_a.clone());
                opts.core_factory = Some(Arc::new(move |_paths, _settings, sup_opts| {
                    bp.lock().unwrap().push(sup_opts.core_path.clone());
                    let core = RealtimeCoreMock::new(Uuid::new_v4(), false);
                    core.shared.lock().unwrap().status.version =
                        Some(sup_opts.core_path.to_string_lossy().to_string());
                    Ok(Box::new(core) as Box<dyn CoreBackend>)
                }));
            })
            .await;

        handle.start_core().await.unwrap();
        assert!(
            handle
                .snapshot()
                .core
                .version
                .as_deref()
                .is_some_and(|v| v.contains("custom-a-mihomo.exe")),
            "initial core should use core_a: {:?}",
            handle.snapshot().core.version
        );
        handle.stop_core().await.unwrap();

        handle
            .set_custom_core_path(Some(core_b.clone()))
            .await
            .unwrap();
        handle.recover_startup().await.unwrap();
        handle.start_core().await.unwrap();
        assert!(
            handle
                .snapshot()
                .core
                .version
                .as_deref()
                .is_some_and(|v| v.contains("custom-b-mihomo.exe")),
            "after custom_core_path change and recover, core must be rebuilt backend for core_b, not stale local_core: {:?}",
            handle.snapshot().core.version
        );
        assert!(
            built_paths.lock().unwrap().iter().any(|p| p == &core_b),
            "new custom path must be used to construct backend"
        );

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn silent_start_to_tray_updates_run_args_persists_and_rolls_back() {
    use gpui_proxy_platform::autolaunch::SILENT_START_ARG;

    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(false);
        let handle = env.spawn_with(&rt, |_| {}).await;
        let key_name = "gpui-proxy".to_string();
        let stored_silent = || {
            SettingsStore::from_paths(env.paths.clone())
                .load()
                .unwrap()
                .silent_start_to_tray
        };

        let initial = handle.set_silent_start_to_tray(false).await.unwrap();
        assert!(!initial.silent_start_to_tray);
        assert!(env.auto_launch.inner.lock().unwrap().entries.is_empty());

        let enabled_no_al = handle.set_silent_start_to_tray(true).await.unwrap();
        assert!(enabled_no_al.silent_start_to_tray);
        assert!(stored_silent());
        assert!(
            env.auto_launch.inner.lock().unwrap().entries.is_empty(),
            "toggling silent preference must not create a Run entry when auto-launch is off"
        );

        let al = handle.set_auto_launch(true).await.unwrap();
        assert!(al.enabled && al.matches_current_exe);
        let cmd = al.expected_command;
        assert!(
            cmd.contains(SILENT_START_ARG),
            "expected silent arg in {cmd}"
        );

        let disabled_silent = handle.set_silent_start_to_tray(false).await.unwrap();
        assert!(!disabled_silent.silent_start_to_tray && disabled_silent.auto_launch);
        assert!(!stored_silent());
        let entry_data = env.auto_launch.inner.lock().unwrap().entries[&key_name]
            .data
            .clone();
        assert!(!entry_data.contains(SILENT_START_ARG));

        handle.set_silent_start_to_tray(true).await.unwrap();
        assert!(stored_silent());
        assert!(
            env.auto_launch.inner.lock().unwrap().entries[&key_name]
                .data
                .contains(SILENT_START_ARG)
        );
        assert!(handle.snapshot().auto_launch.matches_current_exe);

        env.auto_launch.inner.lock().unwrap().fail_writes = true;
        let err = handle.set_silent_start_to_tray(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::AutoLaunchFailed);
        assert!(
            stored_silent(),
            "failed Run update must keep prior persisted silent preference"
        );
        assert!(
            env.auto_launch.inner.lock().unwrap().entries[&key_name]
                .data
                .contains(SILENT_START_ARG)
        );
        env.auto_launch.inner.lock().unwrap().fail_writes = false;

        env.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle.set_silent_start_to_tray(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert!(
            stored_silent(),
            "failed settings save must roll back silent preference"
        );
        assert!(
            env.auto_launch.inner.lock().unwrap().entries[&key_name]
                .data
                .contains(SILENT_START_ARG),
            "failed settings save must restore prior Run command including silent arg"
        );
        assert!(handle.snapshot().settings.silent_start_to_tray);
        assert!(handle.snapshot().auto_launch.matches_current_exe);

        handle.set_auto_launch(false).await.unwrap();
        handle.set_silent_start_to_tray(false).await.unwrap();
        assert!(!stored_silent());
        assert!(!handle.snapshot().auto_launch.entry_present);

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn silent_start_to_tray_only_rewrites_enabled_matching_old_registration() {
    use gpui_proxy_platform::autolaunch::{RegistryValueKind, SILENT_START_ARG};

    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(false);
        let handle = env.spawn_with(&rt, |_| {}).await;
        let key = "gpui-proxy".to_string();
        let stored_silent = || {
            SettingsStore::from_paths(env.paths.clone())
                .load()
                .unwrap()
                .silent_start_to_tray
        };

        let initial_al = handle.set_auto_launch(true).await.unwrap();
        assert!(initial_al.enabled && initial_al.matches_current_exe);
        let plain_expected = initial_al.expected_command.clone();
        assert!(!plain_expected.contains(SILENT_START_ARG));

        // 1. Absent actual Run entry while persisted settings.auto_launch == true: no creation.
        env.auto_launch.inner.lock().unwrap().entries.clear();
        let (writes_before, snapshot_entries) = {
            let s = env.auto_launch.inner.lock().unwrap();
            assert!(s.entries.is_empty());
            (s.writes, s.entries.clone())
        };
        env.auto_launch.inner.lock().unwrap().fail_writes = true;
        let snap = handle.set_silent_start_to_tray(true).await.unwrap();
        assert!(snap.silent_start_to_tray && snap.auto_launch);
        assert!(stored_silent());
        {
            let s = env.auto_launch.inner.lock().unwrap();
            assert_eq!(s.entries, snapshot_entries);
            assert!(s.entries.is_empty());
            assert_eq!(s.writes, writes_before);
        }
        assert!(!handle.snapshot().auto_launch.entry_present);
        assert!(!handle.snapshot().auto_launch.enabled);
        assert!(handle.snapshot().auto_launch.desired);
        assert!(!handle.snapshot().auto_launch.matches_current_exe);
        env.auto_launch.inner.lock().unwrap().fail_writes = false;

        // Reset preference to false while entry still absent (no write attempted either).
        handle.set_silent_start_to_tray(false).await.unwrap();
        assert!(!stored_silent());

        // 2. Disabled entries (non-REG_SZ carrying exact old text, and empty REG_SZ): no rewrite.
        for disabled_entry in [
            RunValueEntry {
                kind: RegistryValueKind::ExpandSz,
                data: plain_expected.clone(),
            },
            RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: String::new(),
            },
        ] {
            {
                let mut s = env.auto_launch.inner.lock().unwrap();
                s.entries.clear();
                s.entries.insert(key.clone(), disabled_entry.clone());
            }
            let (writes_before, before_map) = {
                let s = env.auto_launch.inner.lock().unwrap();
                (s.writes, s.entries.clone())
            };
            env.auto_launch.inner.lock().unwrap().fail_writes = true;
            let target = !stored_silent();
            handle.set_silent_start_to_tray(target).await.unwrap();
            {
                let s = env.auto_launch.inner.lock().unwrap();
                assert_eq!(
                    s.entries, before_map,
                    "disabled entry must stay byte-identical"
                );
                assert_eq!(
                    s.entries.get(&key),
                    Some(&disabled_entry),
                    "disabled entry kind/data must not be converted or repaired"
                );
                assert_eq!(s.writes, writes_before);
            }
            assert!(handle.snapshot().auto_launch.entry_present);
            assert!(!handle.snapshot().auto_launch.enabled);
            assert!(!handle.snapshot().auto_launch.matches_current_exe);
            assert_eq!(stored_silent(), target);
            env.auto_launch.inner.lock().unwrap().fail_writes = false;
        }

        // 3. Stale/mismatched entries: enabled SZ but different exe or wrong args -> unchanged.
        let stale_variants = [
            r#""C:\Old App\gpui-proxy.exe""#.to_string(),
            format!("{plain_expected} --unexpected-arg"),
        ];
        for stale_cmd in stale_variants {
            let stale_entry = RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: stale_cmd,
            };
            {
                let mut s = env.auto_launch.inner.lock().unwrap();
                s.entries.clear();
                s.entries.insert(key.clone(), stale_entry.clone());
            }
            let target = !stored_silent();
            let (writes_before, before_map) = {
                let s = env.auto_launch.inner.lock().unwrap();
                (s.writes, s.entries.clone())
            };
            env.auto_launch.inner.lock().unwrap().fail_writes = true;
            handle.set_silent_start_to_tray(target).await.unwrap();
            {
                let s = env.auto_launch.inner.lock().unwrap();
                assert_eq!(s.entries, before_map, "stale entry must stay unchanged");
                assert_eq!(s.entries.get(&key), Some(&stale_entry));
                assert_eq!(s.writes, writes_before);
            }
            assert!(handle.snapshot().auto_launch.entry_present);
            assert!(handle.snapshot().auto_launch.enabled);
            assert!(!handle.snapshot().auto_launch.matches_current_exe);
            assert!(handle.snapshot().auto_launch.desired);
            assert_eq!(stored_silent(), target);
            env.auto_launch.inner.lock().unwrap().fail_writes = false;
        }

        // Explicit set_auto_launch(true) remains the intentional repair/enable action.
        handle.set_silent_start_to_tray(true).await.unwrap();
        assert!(stored_silent());
        assert!(!handle.snapshot().auto_launch.matches_current_exe);
        let repaired = handle.set_auto_launch(true).await.unwrap();
        assert!(repaired.enabled && repaired.matches_current_exe);
        assert!(
            repaired.expected_command.contains(SILENT_START_ARG),
            "explicit enable must apply current silent preference"
        );
        assert!(stored_silent() && handle.snapshot().settings.auto_launch);

        handle.shutdown().await.unwrap();
    });
}

#[derive(Clone, Default)]
struct PostWriteFailAutoLaunch {
    inner: Arc<Mutex<PostWriteFailState>>,
}

#[derive(Default)]
struct PostWriteFailState {
    entries: HashMap<String, RunValueEntry>,
    next_write_seen: bool,
    reads_after_write: usize,
    fail_read_at_after_write: Option<usize>,
    corrupt_read_at_after_write: Option<usize>,
    fail_restore: bool,
    restore_calls: usize,
}

impl AutoLaunchBackend for PostWriteFailAutoLaunch {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        let mut s = self.inner.lock().unwrap();
        if s.next_write_seen {
            let idx = s.reads_after_write;
            s.reads_after_write += 1;
            if s.fail_read_at_after_write == Some(idx) {
                s.fail_read_at_after_write = None;
                anyhow::bail!("injected post-write registry readback failure");
            }
            if s.corrupt_read_at_after_write == Some(idx) {
                s.corrupt_read_at_after_write = None;
                return Ok(Some(RunValueEntry {
                    kind: RegistryValueKind::Sz,
                    data: r#""C:\Simulated Corruption\other.exe""#.to_string(),
                }));
            }
        }
        Ok(s.entries.get(value_name).cloned())
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        let mut s = self.inner.lock().unwrap();
        s.next_write_seen = true;
        s.reads_after_write = 0;
        s.entries.insert(
            value_name.to_string(),
            RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: data.to_string(),
            },
        );
        Ok(())
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        let mut s = self.inner.lock().unwrap();
        s.next_write_seen = false;
        s.reads_after_write = 0;
        s.entries.remove(value_name);
        Ok(())
    }
}

impl AutoLaunchRestoreBackend for PostWriteFailAutoLaunch {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        let mut s = self.inner.lock().unwrap();
        if s.fail_restore {
            anyhow::bail!("injected rollback restore failure");
        }
        s.restore_calls += 1;
        s.next_write_seen = false;
        s.reads_after_write = 0;
        s.entries.insert(value_name.to_string(), entry.clone());
        Ok(())
    }
}

#[test]
fn silent_start_to_tray_post_write_failures_roll_back_exact_prior_entry() {
    use gpui_proxy_platform::autolaunch::SILENT_START_ARG;

    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(false);
        let scripted = PostWriteFailAutoLaunch::default();
        let state = scripted.inner.clone();
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_launch_backend = Some(Box::new(scripted.clone()));
            })
            .await;
        let key = "gpui-proxy".to_string();

        handle.set_auto_launch(true).await.unwrap();
        let prior_entry = state.lock().unwrap().entries[&key].clone();
        assert!(!prior_entry.data.contains(SILENT_START_ARG));

        // Also verify exact rollback with a non-plain SZ data string via stored exact RunValueEntry.
        let prior_map = state.lock().unwrap().entries.clone();

        for mode in 0..3 {
            // Ensure starting preference is false without failure knobs armed.
            handle.set_silent_start_to_tray(false).await.unwrap();
            assert!(!state.lock().unwrap().fail_restore);
            {
                let mut s = state.lock().unwrap();
                assert_eq!(s.entries, prior_map);
                s.next_write_seen = false;
                s.reads_after_write = 0;
                match mode {
                    // enable() internal readback read fails after accepted write.
                    0 => s.fail_read_at_after_write = Some(0),
                    // enable() internal readback returns mismatched command after accepted write.
                    1 => s.corrupt_read_at_after_write = Some(0),
                    // enable() succeeds (read idx 0), subsequent mgr.status() read (idx 1) fails.
                    2 => s.fail_read_at_after_write = Some(1),
                    _ => unreachable!(),
                }
            }
            let restore_calls_before = state.lock().unwrap().restore_calls;

            let err = handle.set_silent_start_to_tray(true).await.unwrap_err();
            assert_eq!(
                err.kind,
                AppErrorKind::AutoLaunchFailed,
                "mode {mode}: {err}"
            );
            assert!(
                state.lock().unwrap().fail_read_at_after_write.is_none()
                    && state.lock().unwrap().corrupt_read_at_after_write.is_none(),
                "mode {mode}: failure injection must have been triggered"
            );
            {
                let s = state.lock().unwrap();
                assert_eq!(
                    s.entries, prior_map,
                    "mode {mode}: exact prior Run entry must be restored"
                );
                assert_eq!(
                    s.restore_calls,
                    restore_calls_before + 1,
                    "mode {mode}: exact restore path used"
                );
            }
            assert!(!handle.snapshot().settings.silent_start_to_tray);
            assert!(
                !SettingsStore::from_paths(env.paths.clone())
                    .load()
                    .unwrap()
                    .silent_start_to_tray,
                "mode {mode}: persisted settings must remain unchanged"
            );
            assert!(handle.snapshot().auto_launch.enabled);
            assert!(
                handle.snapshot().auto_launch.matches_current_exe,
                "mode {mode}: refreshed snapshot must match restored prior entry"
            );
        }

        // Rollback failure itself is surfaced honestly while settings stay unchanged.
        {
            let mut s = state.lock().unwrap();
            s.next_write_seen = false;
            s.reads_after_write = 0;
            s.fail_read_at_after_write = Some(0);
            s.fail_restore = true;
        }
        let err = handle.set_silent_start_to_tray(true).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::AutoLaunchFailed);
        assert!(
            err.message.contains("rollback failed") || err.message.contains("rollback"),
            "rollback failure must be surfaced in message: {}",
            err.message
        );
        {
            let mut s = state.lock().unwrap();
            s.fail_restore = false;
        }
        assert!(!handle.snapshot().settings.silent_start_to_tray);
        assert!(
            !SettingsStore::from_paths(env.paths.clone())
                .load()
                .unwrap()
                .silent_start_to_tray
        );

        // Actor remains healthy and an explicit enable can repair again.
        let recovered = handle.set_auto_launch(true).await.unwrap();
        assert!(recovered.enabled && recovered.matches_current_exe);
        handle.shutdown().await.unwrap();
    });
}
