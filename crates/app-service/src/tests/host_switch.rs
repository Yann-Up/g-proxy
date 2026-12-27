use super::harness::*;
use crate::AppError;
use crate::AppErrorKind;
use crate::HostKind;
use crate::HostSwitchPhase;
use crate::HostSwitchRecord;
use crate::SettingsPatch;
use crate::backend::CoreBackend;
use crate::backend::ServiceClient;
use crate::backend::ServiceFut;
use crate::backend::ServiceUnitFut;
use crate::backend::*;
use crate::host_switch::tun_enabled_setting;
use crate::*;
use core_api::ApiError;
use core_api::ApiErrorKind;
use core_manager::AppPaths;
use core_manager::ConfigError;
use core_manager::SupervisorError;
use core_manager::settings::CoreSettingsSnapshot;
use core_manager::settings::SettingsStore;
use core_manager::subscription::ParseLimits;
use core_manager::supervisor::CandidateInput;
use core_manager::supervisor::CoreState;
use core_manager::transaction::RuntimeStore;
use gpui_proxy_platform::sysproxy::ProxySnapshot;
use gpui_proxy_platform::sysproxy::RegistryValue;
use serde_json::Value;
use serde_json::json;
use service_ipc::ApplyConfigCommand;
use service_ipc::ApplyConfigResult;
use service_ipc::OperationState;
use service_ipc::OperationStatusReport;
use service_ipc::ServiceCoreState;
use service_ipc::ServiceError;
use service_ipc::ServiceErrorCode;
use service_ipc::ServiceResult;
use service_ipc::ServiceStatus;
use service_ipc::StartCoreCommand;
use service_ipc::StartCoreResult;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use subscription::profile::ProfileStore;
use uuid::Uuid;

mod service_yaml_offload_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::{oneshot, watch};

    struct GateServiceClient {
        status: ServiceStatus,
        status_calls: AtomicUsize,
        start_calls: AtomicUsize,
        apply_calls: AtomicUsize,
        last_semantic_bytes: AtomicUsize,
        ticks: Arc<AtomicUsize>,
        ticks_at_first_status: Arc<AtomicUsize>,
        first_status_tx: std::sync::Mutex<Option<oneshot::Sender<()>>>,
        release_rx: watch::Receiver<bool>,
    }

    impl ServiceClient for GateServiceClient {
        fn status(&self) -> ServiceFut<'_, ServiceStatus> {
            let idx = self.status_calls.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                self.ticks_at_first_status
                    .store(self.ticks.load(Ordering::SeqCst), Ordering::SeqCst);
                if let Some(tx) = self
                    .first_status_tx
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
                {
                    let _ = tx.send(());
                }
            }
            let mut release_rx = self.release_rx.clone();
            let st = self.status.clone();
            Box::pin(async move {
                while !*release_rx.borrow_and_update() {
                    if release_rx.changed().await.is_err() {
                        break;
                    }
                }
                Ok(st)
            })
        }

        fn operation_status(&self, _: Uuid) -> ServiceFut<'_, OperationStatusReport> {
            Box::pin(async { Err(ApiError::new(ApiErrorKind::Timeout)) })
        }

        fn start_core(&self, cmd: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            self.last_semantic_bytes
                .store(cmd.semantic_yaml.len(), Ordering::SeqCst);
            let gen_id = self.status.core_generation.unwrap_or_else(Uuid::new_v4);
            Box::pin(async move {
                Ok(StartCoreResult {
                    core_generation: gen_id,
                    config_generation: Uuid::new_v4(),
                    already_running: false,
                })
            })
        }

        fn apply_config(&self, cmd: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
            self.apply_calls.fetch_add(1, Ordering::SeqCst);
            self.last_semantic_bytes
                .store(cmd.semantic_yaml.len(), Ordering::SeqCst);
            let gen_id = self.status.core_generation.unwrap_or_else(Uuid::new_v4);
            Box::pin(async move {
                Ok(ApplyConfigResult {
                    core_generation: gen_id,
                    config_generation: Uuid::new_v4(),
                })
            })
        }

        fn stop_core(&self) -> ServiceUnitFut<'_> {
            Box::pin(async { Ok(()) })
        }

        fn restart_core(&self) -> ServiceUnitFut<'_> {
            Box::pin(async { Ok(()) })
        }
    }

    fn large_candidate_input() -> CandidateInput {
        let mut source = String::with_capacity(700_000);
        source.push_str("proxies:\n");
        for i in 0..12_000 {
            source.push_str(&format!("  - {{name: node-{i}, type: direct}}\n"));
        }
        source.push_str("proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n");
        for i in 0..12_000 {
            source.push_str(&format!("      - node-{i}\n"));
        }
        source.push_str("rules:\n");
        for i in 0..4_000 {
            source.push_str(&format!("  - DOMAIN-SUFFIX,example{i}.com,Proxy\n"));
        }
        source.push_str("  - MATCH,Proxy\n");

        CandidateInput {
            source_yaml: Some(source),
            merge_yaml: Some("rules:\n  - MATCH,Proxy\n".to_string()),
            global_merge_yaml: None,
            settings: core_manager::settings::CoreSettingsSnapshot {
                mixed_port: 7890,
                controller_port: 19090,
                allow_lan: false,
                mode: "rule".to_string(),
                log_level: "info".to_string(),
                ..Default::default()
            },
            profile_id: Some(Uuid::new_v4().to_string()),
            source_revision: Some(Uuid::new_v4().to_string()),
            settings_revision: 1,
            op_seq: 7,
        }
    }

    fn initial_status(gen_id: Uuid) -> ServiceStatus {
        ServiceStatus {
            state: service_ipc::ServiceCoreState::Running,
            desired_running: true,
            core_generation: Some(gen_id),
            pid: Some(4242),
            ..ServiceStatus::default()
        }
    }

    struct CaseEnv {
        backend: Arc<ServiceCoreBackend>,
        client: Arc<GateServiceClient>,
        release_tx: watch::Sender<bool>,
        first_status_rx: oneshot::Receiver<()>,
        ticks: Arc<AtomicUsize>,
        ticker: tokio::task::JoinHandle<()>,
    }

    fn setup_case() -> CaseEnv {
        let (release_tx, release_rx) = watch::channel(false);
        let (first_tx, first_status_rx) = oneshot::channel();
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_for_ticker = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1)).await;
                ticks_for_ticker.fetch_add(1, Ordering::SeqCst);
            }
        });
        let gen_id = Uuid::new_v4();
        let st = initial_status(gen_id);
        let client = Arc::new(GateServiceClient {
            status: st.clone(),
            status_calls: AtomicUsize::new(0),
            start_calls: AtomicUsize::new(0),
            apply_calls: AtomicUsize::new(0),
            last_semantic_bytes: AtomicUsize::new(0),
            ticks: ticks.clone(),
            ticks_at_first_status: Arc::new(AtomicUsize::new(0)),
            first_status_tx: std::sync::Mutex::new(Some(first_tx)),
            release_rx,
        });
        let backend = Arc::new(ServiceCoreBackend::new(
            client.clone(),
            st,
            "mixed".to_string(),
            true,
        ));
        CaseEnv {
            backend,
            client,
            release_tx,
            first_status_rx,
            ticks,
            ticker,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn service_backend_start_and_apply_generate_yaml_without_blocking_worker() {
        // Start path on single Tokio worker: concurrent timer ticks during large YAML merge.
        let env = setup_case();
        let input = large_candidate_input();
        let h = {
            let b = env.backend.clone();
            tokio::spawn(async move { b.start(input).await })
        };
        tokio::time::timeout(Duration::from_secs(30), env.first_status_rx)
            .await
            .expect("start reached service status query after candidate generation")
            .unwrap();
        let ticks_at_gen_done = env.client.ticks_at_first_status.load(Ordering::SeqCst);
        assert!(
            ticks_at_gen_done >= 5,
            "expected concurrent Tokio timer ticks during service start YAML merge; got {ticks_at_gen_done}"
        );
        wait_for(
            "concurrent timer ticks while service start awaits gated client",
            Duration::from_secs(3),
            || env.ticks.load(Ordering::SeqCst) > ticks_at_gen_done,
        )
        .await;
        assert!(
            env.ticks.load(Ordering::SeqCst) > ticks_at_gen_done,
            "concurrent runtime tasks continue while service start awaits client"
        );
        env.release_tx.send(true).unwrap();
        let start_res = tokio::time::timeout(Duration::from_secs(10), h)
            .await
            .expect("start completed after releasing gate")
            .unwrap();
        assert!(start_res.is_ok(), "service start succeeded: {start_res:?}");
        assert_eq!(env.client.start_calls.load(Ordering::SeqCst), 1);
        assert!(env.client.last_semantic_bytes.load(Ordering::SeqCst) > 0);
        env.ticker.abort();

        // Apply path on single Tokio worker.
        let env = setup_case();
        let input = large_candidate_input();
        let h = {
            let b = env.backend.clone();
            tokio::spawn(async move { b.apply(input).await })
        };
        tokio::time::timeout(Duration::from_secs(30), env.first_status_rx)
            .await
            .expect("apply reached service status query after candidate generation")
            .unwrap();
        let ticks_at_gen_done = env.client.ticks_at_first_status.load(Ordering::SeqCst);
        assert!(
            ticks_at_gen_done >= 5,
            "expected concurrent Tokio timer ticks during service apply YAML merge; got {ticks_at_gen_done}"
        );
        wait_for(
            "concurrent timer ticks while service apply awaits gated client",
            Duration::from_secs(3),
            || env.ticks.load(Ordering::SeqCst) > ticks_at_gen_done,
        )
        .await;
        assert!(
            env.ticks.load(Ordering::SeqCst) > ticks_at_gen_done,
            "concurrent runtime tasks continue while service apply awaits client"
        );
        env.release_tx.send(true).unwrap();
        let apply_res = tokio::time::timeout(Duration::from_secs(10), h)
            .await
            .expect("apply completed after releasing gate")
            .unwrap();
        assert!(apply_res.is_ok(), "service apply succeeded: {apply_res:?}");
        assert_eq!(env.client.apply_calls.load(Ordering::SeqCst), 1);
        assert!(env.client.last_semantic_bytes.load(Ordering::SeqCst) > 0);
        env.ticker.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_backend_candidate_error_mapping_preserved_and_generated_once() {
        let (_tx, rx) = watch::channel(false);
        let (first_tx, _first_rx) = oneshot::channel();
        let gen_id = Uuid::new_v4();
        let client = Arc::new(GateServiceClient {
            status: initial_status(gen_id),
            status_calls: AtomicUsize::new(0),
            start_calls: AtomicUsize::new(0),
            apply_calls: AtomicUsize::new(0),
            last_semantic_bytes: AtomicUsize::new(0),
            ticks: Arc::new(AtomicUsize::new(0)),
            ticks_at_first_status: Arc::new(AtomicUsize::new(0)),
            first_status_tx: std::sync::Mutex::new(Some(first_tx)),
            release_rx: rx,
        });
        drop(_tx);
        let backend = ServiceCoreBackend::new(
            client.clone(),
            initial_status(gen_id),
            "mixed".to_string(),
            true,
        );
        let mut bad = large_candidate_input();
        bad.source_yaml = Some("tun: [unclosed\n".to_string());

        let err1 = backend.start(bad.clone()).await.unwrap_err();
        assert_eq!(err1.commit, crate::backend::CandidateCommitState::Rejected);
        assert!(
            matches!(
                err1.source,
                SupervisorError::Config(ConfigError::InvalidSettings(
                    "invalid service semantic candidate"
                ))
            ),
            "start error mapping preserved: {err1:?}"
        );
        assert_eq!(
            AppError::from_supervisor(&err1.source, "").kind,
            AppErrorKind::CoreConfigRejected
        );

        let err2 = backend.apply(bad).await.unwrap_err();
        assert_eq!(err2.commit, crate::backend::CandidateCommitState::Rejected);
        assert!(
            matches!(
                err2.source,
                SupervisorError::Config(ConfigError::InvalidSettings(
                    "invalid service semantic candidate"
                ))
            ),
            "apply error mapping preserved: {err2:?}"
        );
        assert_eq!(
            AppError::from_supervisor(&err2.source, "").kind,
            AppErrorKind::CoreConfigRejected
        );
        assert_eq!(
            client.status_calls.load(Ordering::SeqCst),
            0,
            "invalid candidate never triggers service status refresh"
        );
        assert_eq!(client.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(client.apply_calls.load(Ordering::SeqCst), 0);
    }
}

mod host_switch_guard_tests {
    use std::time::Duration;

    use core_manager::AppPaths;
    use core_manager::settings::{AppSettings, SettingsStore};
    use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyField, ProxySnapshot, RegistryValue};
    use tokio::sync::watch;

    use crate::actor::{ActorState, initial_placeholder_snapshot};
    use crate::host_switch::{HostKind, HostSwitchPhase, HostSwitchRecord};
    use crate::streams::StreamsRuntime;
    use crate::{AppActorOptions, AppError, AppErrorKind};

    struct NoopProxy;

    impl ProxyBackend for NoopProxy {
        fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
            Ok(ProxySnapshot::default())
        }

        fn write_value(
            &mut self,
            _key: ProxyField,
            _value: &Option<RegistryValue>,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        fn refresh(&mut self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn invalid_persisted_operation_id_returns_storage_failed_without_logging_raw_id() {
        let temp = crate::tests::harness::test_tempdir();
        let paths = AppPaths::new(temp.path().join("home"));
        SettingsStore::from_paths(paths.clone())
            .save(&AppSettings::default())
            .unwrap();
        let options = AppActorOptions {
            paths: Some(paths),
            ..AppActorOptions::default()
        }
        .with_sysproxy_backend(NoopProxy)
        .with_service_installed(false);

        let (event_tx, _event_rx) = async_channel::bounded(64);
        let (snapshot_tx, _snapshot_rx) = watch::channel(initial_placeholder_snapshot());
        let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
        let mut state = ActorState::init(
            options,
            event_tx,
            snapshot_tx,
            streams_rt,
            stream_bus.notices,
        )
        .await
        .unwrap();

        let invalid_id = format!("not-a-uuid-{}", "0123456789abcdef".repeat(4));
        for (from_host, to_host) in [
            (HostKind::Service, HostKind::Local),
            (HostKind::Local, HostKind::Service),
        ] {
            let record = HostSwitchRecord {
                operation_id: invalid_id.clone(),
                from_host,
                to_host,
                phase: HostSwitchPhase::Prepared,
                prev_system_proxy_enabled: false,
            };
            let err = state
                .reconcile_persisted_host_switch(record)
                .await
                .unwrap_err();
            assert_eq!(
                err,
                AppError::new(
                    AppErrorKind::StorageFailed,
                    "host_switch operation_id is invalid",
                )
            );
            assert!(!err.message.contains(&invalid_id));
        }
    }

    #[tokio::test]
    async fn malformed_local_candidate_fails_before_proxy_close_or_service_stop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use uuid::Uuid;

        use service_ipc::{
            ApplyConfigCommand, ApplyConfigResult, OperationStatusReport, ServiceStatus,
            StartCoreCommand, StartCoreResult,
        };
        use subscription::profile::{ProfileEntry, ProfilesFile};

        use crate::backend::{ServiceClient, ServiceFut, ServiceUnitFut};

        struct CountingProxy {
            writes: Arc<AtomicUsize>,
        }

        impl ProxyBackend for CountingProxy {
            fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
                Ok(ProxySnapshot::default())
            }

            fn write_value(
                &mut self,
                _: ProxyField,
                _: &Option<RegistryValue>,
            ) -> anyhow::Result<()> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn refresh(&mut self) -> anyhow::Result<()> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        struct CountingServiceClient {
            stop_calls: Arc<AtomicUsize>,
        }

        impl ServiceClient for CountingServiceClient {
            fn status(&self) -> ServiceFut<'_, ServiceStatus> {
                Box::pin(async { Ok(ServiceStatus::default()) })
            }

            fn operation_status(&self, _: Uuid) -> ServiceFut<'_, OperationStatusReport> {
                Box::pin(async { Err(core_api::ApiError::new(core_api::ApiErrorKind::Timeout)) })
            }

            fn start_core(&self, _: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
                Box::pin(async { Err(core_api::ApiError::new(core_api::ApiErrorKind::Timeout)) })
            }

            fn apply_config(&self, _: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
                Box::pin(async { Err(core_api::ApiError::new(core_api::ApiErrorKind::Timeout)) })
            }

            fn stop_core(&self) -> ServiceUnitFut<'_> {
                self.stop_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }

            fn restart_core(&self) -> ServiceUnitFut<'_> {
                self.stop_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
        }

        let temp = crate::tests::harness::test_tempdir();
        let paths = AppPaths::new(temp.path().join("home"));
        let settings = AppSettings {
            system_proxy_enabled: true,
            tun_enabled: true,
            ..AppSettings::default()
        };
        SettingsStore::from_paths(paths.clone())
            .save(&settings)
            .unwrap();

        let entry = ProfileEntry {
            id: "p1".to_string(),
            name: "p1".to_string(),
            active_revision: Some("rev-1".to_string()),
            ..ProfileEntry::default()
        };
        let profiles = ProfilesFile {
            active_profile_id: Some("p1".to_string()),
            profiles: vec![entry],
            ..ProfilesFile::default()
        };
        std::fs::write(
            paths.profiles_json(),
            serde_json::to_vec_pretty(&profiles).unwrap(),
        )
        .unwrap();
        let revision_path = paths.revision_yaml("p1", "rev-1").unwrap();
        std::fs::create_dir_all(revision_path.parent().unwrap()).unwrap();
        std::fs::write(&revision_path, b"tun: [unclosed\n").unwrap();

        let proxy_writes = Arc::new(AtomicUsize::new(0));
        let service_stops = Arc::new(AtomicUsize::new(0));
        let options = AppActorOptions {
            paths: Some(paths.clone()),
            service_client: Some(Arc::new(CountingServiceClient {
                stop_calls: service_stops.clone(),
            })),
            service_installed_override: Some(true),
            sysproxy_backend: Some(Box::new(CountingProxy {
                writes: proxy_writes.clone(),
            })),
            ..AppActorOptions::default()
        };
        let (event_tx, _event_rx) = async_channel::bounded(64);
        let (snapshot_tx, _snapshot_rx) =
            tokio::sync::watch::channel(initial_placeholder_snapshot());
        let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
        let mut state = ActorState::init(
            options,
            event_tx,
            snapshot_tx,
            streams_rt,
            stream_bus.notices,
        )
        .await
        .unwrap();
        state.host.active_host = HostKind::Service;

        let record = HostSwitchRecord {
            operation_id: Uuid::new_v4().to_string(),
            from_host: HostKind::Service,
            to_host: HostKind::Local,
            phase: HostSwitchPhase::Prepared,
            prev_system_proxy_enabled: true,
        };
        let mut forward = crate::actor::ForwardContext::default();
        let err = state
            .run_forward_switch(&record, 1, &mut forward)
            .await
            .expect_err("malformed on-disk candidate must fail validation");

        assert_eq!(err.kind, AppErrorKind::CoreConfigRejected);
        assert_eq!(proxy_writes.load(Ordering::SeqCst), 0);
        assert_eq!(service_stops.load(Ordering::SeqCst), 0);
        assert!(state.storage.settings.system_proxy_enabled);
        assert!(
            SettingsStore::from_paths(paths)
                .load()
                .unwrap()
                .system_proxy_enabled
        );
    }
}

#[test]
fn background_all_variants_rejected_under_unresolved_switch_without_side_effects() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let ws = WsTestServer::spawn(REALTIME_TEST_SECRET, false).await;
        let env = RealtimeTestEnv::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.host_switch_timeout = Duration::from_millis(200);
                opts.host_switch_reconcile_timeout = Duration::from_millis(200);
                opts.service_status_timeout = Duration::from_millis(200);
            })
            .await;

        handle
            .add_subscription(
                sub_server.url("seed-token"),
                Some("SeedProfile".to_string()),
                false,
            )
            .await
            .unwrap();
        let files_before = env.profiles_file();
        assert_eq!(files_before.profiles.len(), 1);
        let existing_pid = files_before.profiles[0].id.clone();
        let active_rev_before = files_before.profiles[0].active_revision.clone();
        let prompt = handle
            .request_import_url(&sub_server.url("confirm-token"))
            .await
            .unwrap();
        assert!(handle.snapshot().deep_link.pending_import.is_some());
        let base_hits = sub_server.hits();
        let ws_before = ws.accepted_count();

        inject_unresolved_switch_for_test(&env.paths, &handle).await;

        let add_false_err = handle
            .add_subscription(sub_server.url("add-false"), Some("A".to_string()), false)
            .await
            .expect_err("non-activating add rejected during unresolved switch");
        assert_eq!(add_false_err.kind, AppErrorKind::HostSwitchInProgress);
        let add_true_err = handle
            .add_subscription(sub_server.url("add-true"), Some("B".to_string()), true)
            .await
            .expect_err("activating add rejected during unresolved switch");
        assert_eq!(add_true_err.kind, AppErrorKind::HostSwitchInProgress);
        let refresh_err = handle
            .refresh_subscription(&existing_pid)
            .await
            .expect_err("refresh rejected during unresolved switch");
        assert_eq!(refresh_err.kind, AppErrorKind::HostSwitchInProgress);
        let confirm_err = handle
            .confirm_deep_link_import(&prompt.request_id, None, false)
            .await
            .expect_err("confirm deep link rejected before consuming prompt");
        assert_eq!(confirm_err.kind, AppErrorKind::HostSwitchInProgress);
        assert!(
            handle.snapshot().deep_link.pending_import.is_some(),
            "pending deep-link prompt must not be consumed when guard rejects command"
        );

        let node_err = handle
            .test_node_delay("NodeA", None, Some(500))
            .await
            .expect_err("node delay rejected under host switch guard");
        assert_eq!(node_err.kind, AppErrorKind::HostSwitchInProgress);
        let group_err = handle
            .test_group_delay("Proxy", None, Some(500))
            .await
            .expect_err("group delay rejected under host switch guard");
        assert_eq!(group_err.kind, AppErrorKind::HostSwitchInProgress);

        let stream_err = handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .expect_err("start_stream rejected under host switch guard");
        assert_eq!(stream_err.kind, AppErrorKind::HostSwitchInProgress);

        assert_eq!(
            sub_server.hits(),
            base_hits,
            "no subscription download may hit server while host switch unresolved"
        );
        assert_eq!(
            env.core.shared.lock().unwrap().delay_calls,
            0,
            "no delay probe may run while host switch unresolved"
        );
        assert_eq!(
            ws.accepted_count(),
            ws_before,
            "no websocket stream handshake may start while host switch unresolved"
        );
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Disabled
        );
        assert!(handle.snapshot().busy.testing_nodes.is_empty());
        assert!(handle.snapshot().busy.testing_groups.is_empty());
        let files_after = env.profiles_file();
        assert_eq!(files_after.profiles.len(), 1);
        assert_eq!(files_after.profiles[0].id, existing_pid);
        assert_eq!(files_after.profiles[0].active_revision, active_rev_before);

        let _ = tokio::time::timeout(Duration::from_secs(5), handle.force_shutdown()).await;
    });
}

#[test]
fn forward_candidate_forces_tun_template_and_ordinary_non_tun() {
    let input = CandidateInput {
        source_yaml: Some(
            r#"tun:
  stack: system
  mtu: 9000
dns:
  enable: false
  custom-field: source-value
proxies: []
rules:
  - MATCH,DIRECT
"#
            .to_string(),
        ),
        global_merge_yaml: None,
        merge_yaml: Some(
            r#"dns:
  custom-field: merge-value
  nameserver:
    - 1.1.1.1
"#
            .to_string(),
        ),
        settings: CoreSettingsSnapshot {
            mixed_port: 17891,
            controller_port: 19191,
            allow_lan: false,
            mode: "global".to_string(),
            log_level: "debug".to_string(),
            ..Default::default()
        },
        profile_id: Some("p1".to_string()),
        source_revision: Some("r1".to_string()),
        settings_revision: 3,
        op_seq: 9,
    };
    let service_yaml = crate::host_switch::generate_forward_semantic_candidate(
        &input,
        HostKind::Service,
        "gvisor",
    )
    .unwrap();
    let parsed =
        core_manager::merge::parse_yaml_mapping(&service_yaml, "test", &ParseLimits::default())
            .unwrap();
    assert_eq!(
        parsed
            .get("tun")
            .unwrap()
            .get("enable")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        parsed
            .get("tun")
            .unwrap()
            .get("stack")
            .and_then(|v| v.as_str()),
        Some("gvisor")
    );
    assert_eq!(
        parsed
            .get("tun")
            .unwrap()
            .get("mtu")
            .and_then(|v| v.as_u64()),
        Some(9000)
    );
    assert_eq!(
        parsed
            .get("dns")
            .unwrap()
            .get("enable")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        parsed
            .get("dns")
            .unwrap()
            .get("custom-field")
            .and_then(|v| v.as_str()),
        Some("merge-value")
    );
    assert!(
        parsed
            .get("dns")
            .unwrap()
            .get("nameserver")
            .and_then(|v| v.as_sequence())
            .is_some_and(|s| s.first().and_then(|v| v.as_str()) == Some("1.1.1.1"))
    );
    assert!(
        parsed
            .get("tun")
            .unwrap()
            .get("dns-hijack")
            .and_then(|v| v.as_sequence())
            .is_some_and(|s| !s.is_empty())
    );

    let local_yaml =
        crate::host_switch::generate_forward_semantic_candidate(&input, HostKind::Local, "gvisor")
            .unwrap();
    let local_parsed =
        core_manager::merge::parse_yaml_mapping(&local_yaml, "test", &ParseLimits::default())
            .unwrap();
    assert_eq!(
        local_parsed
            .get("tun")
            .unwrap()
            .get("enable")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        local_parsed.get("mode").and_then(|v| v.as_str()),
        Some("global")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_to_tun_and_back_persists_exact_phases_and_mutex() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (_pid, _rev) = seed_profile(&paths);
    let phases = Arc::new(Mutex::new(Vec::new()));
    let mut opts = base_options(&paths, &local, &service, &world);
    let phase_log = phases.clone();
    opts.host_switch_phase_observer = Some(Arc::new(move |phase| {
        phase_log.lock().unwrap().push(phase);
    }));
    let handle = spawn_opts(opts).await;

    let local_initial = handle.start_core().await.unwrap();
    assert_eq!(local_initial.state, crate::CoreLifecycleState::Running);
    handle.set_system_proxy(true).await.unwrap();
    assert!(handle.snapshot().settings.system_proxy_enabled);
    let requested_mixed = handle.snapshot().settings.mixed_port;
    let merge_path = paths.merge_yaml("profile-host-main").unwrap();
    std::fs::write(
        &merge_path,
        "prepend-proxy-groups:\n  - name: FreshMergeGroup\n    type: select\n    proxies: [DIRECT]\n",
    )
    .unwrap();

    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(
        *phases.lock().unwrap(),
        vec![
            HostSwitchPhase::Prepared,
            HostSwitchPhase::OldStopped,
            HostSwitchPhase::TargetStarted,
            HostSwitchPhase::Committed,
        ]
    );
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(!snap.tun.switching);
    assert!(snap.host_switch.is_none());
    assert_eq!(
        snap.system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(!snap.settings.system_proxy_enabled);
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert_eq!(ui_state_json(&paths)["tun_enabled"], Value::Null);
    assert!(sim.lock().unwrap().status.committed.is_some());
    {
        let s = sim.lock().unwrap();
        assert_eq!(s.start_count, 1);
        let cmd = &s.start_commands[0];
        assert_eq!(cmd.profile_id.as_deref(), Some("profile-host-main"));
        assert_eq!(cmd.source_revision, Some(_rev.clone()));
        let parsed = core_manager::merge::parse_yaml_mapping(
            &cmd.semantic_yaml,
            "test",
            &ParseLimits::default(),
        )
        .unwrap();
        assert_eq!(
            parsed
                .get("tun")
                .unwrap()
                .get("enable")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(s.start_commands[0].op_seq > 0);
        assert!(
            s.start_commands[0]
                .semantic_yaml
                .contains("FreshMergeGroup")
        );
        assert!(s.start_commands[0].semantic_yaml.contains("NodeA"));
        assert!(!s.start_commands[0].semantic_yaml.contains("MergeOnlyGroup"));
    }

    // Repeating TUN-on is idempotent: no new start_core and no port/generation churn.
    let service_gen = snap.core.core_generation.clone();
    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(sim.lock().unwrap().start_count, 1);
    assert_eq!(handle.snapshot().core.core_generation, service_gen);

    // Hard sysproxy mutex on explicit set and toggle paths.
    let proxy_writes_before = world.lock().unwrap().proxy_writes;
    let err = handle.set_system_proxy(true).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::TunSystemProxyConflict);
    let err = handle
        .execute(crate::AppCommand::SetSystemProxy { enabled: true })
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::TunSystemProxyConflict);
    let err = handle
        .execute(crate::AppCommand::ToggleSystemProxy)
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::TunSystemProxyConflict);
    assert_eq!(world.lock().unwrap().proxy_writes, proxy_writes_before);

    handle.set_tun_enabled(false).await.unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Local);
    assert!(!snap.tun.enabled && !snap.tun.active);
    assert!(snap.core.is_running());
    assert!(!snap.settings.system_proxy_enabled);
    assert!(snap.host_switch.is_none());
    assert_eq!(snap.settings.mixed_port, requested_mixed);
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Stopped);
    assert!(!sim.lock().unwrap().status.desired_running);
    assert!(!world.lock().unwrap().double_core);

    handle.set_system_proxy(true).await.unwrap();
    assert!(handle.snapshot().system_proxy.enabled);
    handle.set_system_proxy(false).await.unwrap();
    let report = handle.shutdown().await.unwrap();
    assert!(report.clean_exit);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_to_local_stop_failure_keeps_service_host_and_blocks_sysproxy() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    handle.set_tun_enabled(true).await.unwrap();
    let local_starts_before = local.local.lock().unwrap().start_calls;

    sim.lock().unwrap().fail_stops = 30;
    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::HostSwitchFailed);
    sim.lock().unwrap().fail_stops = 0;

    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(snap.host_switch.is_none());
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert!(!snap.system_proxy.enabled);
    assert!(snap.recoverable_error.is_some());
    assert_eq!(local.local.lock().unwrap().start_calls, local_starts_before);
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Running);
    assert!(sim.lock().unwrap().status.desired_running);

    let err = handle.set_system_proxy(true).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::TunSystemProxyConflict);

    handle.set_tun_enabled(false).await.unwrap();
    assert_eq!(handle.snapshot().active_host, HostKind::Local);
    assert!(handle.snapshot().recoverable_error.is_none());
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_to_local_failed_candidate_restores_previous_active_and_direct_bootstrap() {
    // Existing local active is restored.
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    seed_profile(&paths);
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    handle.start_core().await.unwrap();
    let original_active = local_committed_snapshot(&paths).active_generation;
    handle.set_tun_enabled(true).await.unwrap();

    local.local.lock().unwrap().fail_starts = 1;
    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert!(matches!(
        err.kind,
        AppErrorKind::HostSwitchFailed | AppErrorKind::CoreConfigRejected
    ));
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Local);
    assert!(snap.core.is_running());
    assert_eq!(
        local_committed_snapshot(&paths).active_generation,
        original_active
    );
    assert!(!snap.tun.enabled && !snap.tun.active);
    assert!(!snap.settings.system_proxy_enabled);
    assert!(snap.host_switch.is_none());
    assert!(snap.recoverable_error.is_some());
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;

    // No previous local active falls back to DIRECT-only bootstrap after service stopped.
    let (_tmp2, paths2, world2, local2, service2, sim2) = fixture_env();
    seed_profile(&paths2);
    let opts2 = base_options(&paths2, &local2, &service2, &world2);
    let handle2 = spawn_opts(opts2).await;
    handle2.set_tun_enabled(true).await.unwrap();
    assert!(
        RuntimeStore::from_paths(paths2.clone())
            .load_state()
            .unwrap()
            .active_config_generation
            .is_none()
    );

    local2.local.lock().unwrap().fail_starts = 1;
    let err = handle2.set_tun_enabled(false).await.unwrap_err();
    assert!(matches!(
        err.kind,
        AppErrorKind::HostSwitchFailed | AppErrorKind::CoreConfigRejected
    ));
    let snap2 = handle2.snapshot();
    assert_eq!(snap2.active_host, HostKind::Local);
    assert!(snap2.core.is_running());
    assert!(snap2.host_switch.is_none());
    assert!(!snap2.settings.system_proxy_enabled);
    let last_local_input = local2
        .local
        .lock()
        .unwrap()
        .last_inputs
        .last()
        .cloned()
        .unwrap();
    assert!(
        last_local_input.source_yaml.is_none(),
        "bootstrap must be DIRECT-only"
    );
    assert_eq!(sim2.lock().unwrap().status.state, ServiceCoreState::Stopped);
    assert!(!world2.lock().unwrap().double_core);
    let _ = handle2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_compensation_keeps_host_switch_then_retry_recovers_forward() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(350);
    let handle = spawn_opts(opts).await;
    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();

    let local_starts = local.local.lock().unwrap().start_calls;
    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 1;
        s.leave_running_on_failed_start = true;
        s.fail_stops = 100;
    }
    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert!(err.message.contains("compensation"));
    assert_eq!(
        local.local.lock().unwrap().start_calls,
        local_starts,
        "local restore must not run while service instance exit is unconfirmed"
    );
    let local_starts_after_fail = local.local.lock().unwrap().start_calls;
    let snap = handle.snapshot();
    assert!(snap.host_switch.is_some());
    assert!(snap.tun.switching && !snap.tun.enabled);
    assert!(
        snap.recoverable_error
            .as_ref()
            .is_some_and(|e| e.recoverable)
    );
    assert_ne!(
        snap.system_proxy.ownership,
        crate::SystemProxyOwnership::Applied
    );
    assert!(ui_state_json(&paths)["host_switch"].is_object());
    assert!(handle.set_system_proxy(true).await.is_err());
    assert!(handle.start_core().await.is_err());
    assert_eq!(
        local.local.lock().unwrap().start_calls,
        local_starts_after_fail
    );
    assert!(!world.lock().unwrap().double_core);

    // External service state becomes stoppable and target can start on retry.
    {
        let mut s = sim.lock().unwrap();
        s.fail_stops = 0;
        s.fail_starts = 0;
        s.leave_running_on_failed_start = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
        world.lock().unwrap().service_running = false;
    }
    handle.retry_host_switch().await.unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(snap.host_switch.is_none());
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert!(snap.recoverable_error.is_none());
    assert_eq!(sim.lock().unwrap().start_count, 2);
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_at_prepared_oldstopped_and_uncommitted_targetstarted_roll_back_to_local() {
    for phase in [
        HostSwitchPhase::Prepared,
        HostSwitchPhase::OldStopped,
        HostSwitchPhase::TargetStarted,
    ] {
        for prev_proxy in [false, true] {
            let (_tmp, paths, world, local, service, sim) = fixture_env();
            seed_crashed_local_active(&paths);
            // Simulate sysproxy closed after Prepared or still off; registry starts unowned.
            set_tun_setting_file(&paths, "tun_enabled", json!(false));
            let mut settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
            settings.system_proxy_enabled = prev_proxy;
            SettingsStore::from_paths(paths.clone())
                .save(&settings)
                .unwrap();

            let op_id = Uuid::new_v4();
            let record = HostSwitchRecord {
                operation_id: op_id.to_string(),
                from_host: HostKind::Local,
                to_host: HostKind::Service,
                phase,
                prev_system_proxy_enabled: prev_proxy,
            };
            write_host_switch_file(&paths, &record);

            let opts = base_options(&paths, &local, &service, &world);
            let handle = spawn_opts(opts).await;
            let report = handle.recover_startup().await.unwrap();
            assert!(!matches!(
                report.sysproxy,
                crate::SysproxyRecoveryStatus::SkippedHostSwitchUnresolved
            ));
            let snap = handle.snapshot();
            assert!(
                snap.host_switch.is_none(),
                "phase {phase:?} switch left pending"
            );
            assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
            assert_eq!(snap.active_host, HostKind::Local);
            assert!(snap.core.is_running(), "local active should be restored");
            assert!(!snap.tun.enabled && !snap.tun.active);
            assert_eq!(snap.settings.system_proxy_enabled, prev_proxy);
            assert_eq!(sim.lock().unwrap().start_count, 0);
            assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Stopped);
            assert!(!world.lock().unwrap().double_core);
            let _ = handle.shutdown().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_in_progress_target_waits_for_commit_and_committed_phase_is_idempotent() {
    // InProgress target operation completes during bounded startup wait -> complete target switch.
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_crashed_local_active(&paths);
    let op_id = Uuid::new_v4();
    let snapshot = SettingsStore::from_paths(paths.clone())
        .load()
        .unwrap()
        .core_settings_snapshot();
    let cmd = StartCoreCommand {
        operation_id: op_id,
        op_seq: 7,
        semantic_yaml: "proxies: []\nrules:\n  - MATCH,DIRECT\n".to_string(),
        profile_id: Some("profile-host-main".to_string()),
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
            mixed_port: snapshot.mixed_port,
            controller_port: snapshot.controller_port,
            allow_lan: snapshot.allow_lan,
            mode: snapshot.mode,
            log_level: snapshot.log_level,
            ..Default::default()
        },
    };
    {
        let mut s = sim.lock().unwrap();
        s.highest_seq = 7;
        s.journal.insert(
            op_id,
            JournalSim {
                op_seq: 7,
                state: OperationState::InProgress,
                result: None,
                error: None,
                auto_complete_polls: Some(2),
                start_cmd: Some(cmd),
            },
        );
    }
    let record = HostSwitchRecord {
        operation_id: op_id.to_string(),
        from_host: HostKind::Local,
        to_host: HostKind::Service,
        phase: HostSwitchPhase::TargetStarted,
        prev_system_proxy_enabled: true,
    };
    write_host_switch_file(&paths, &record);
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(snap.host_switch.is_none());
    assert!(!snap.settings.system_proxy_enabled);
    assert_eq!(
        sim.lock().unwrap().start_count,
        0,
        "reconcile must not issue a duplicate start_core"
    );
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    let _ = tokio::time::timeout(Duration::from_secs(5), handle.shutdown()).await;

    // Persisted Committed phase completes settings/transport/clear using operation_status/status.
    let (_tmp2, paths2, world2, local2, service2, sim2) = fixture_env();
    seed_crashed_local_active(&paths2);
    let cmd2_id = Uuid::new_v4();
    let snapshot2 = SettingsStore::from_paths(paths2.clone())
        .load()
        .unwrap()
        .core_settings_snapshot();
    let cmd2 = StartCoreCommand {
        operation_id: cmd2_id,
        op_seq: 12,
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: Some("profile-host-main".to_string()),
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
            mixed_port: snapshot2.mixed_port,
            controller_port: snapshot2.controller_port,
            allow_lan: snapshot2.allow_lan,
            mode: snapshot2.mode,
            log_level: snapshot2.log_level,
            ..Default::default()
        },
    };
    let result2 = service2.seed_running(&cmd2);
    {
        let mut s = sim2.lock().unwrap();
        s.highest_seq = 12;
        s.journal.insert(
            cmd2_id,
            JournalSim {
                op_seq: 12,
                state: OperationState::Committed,
                result: serde_json::to_value(ServiceResult::StartCore(result2)).ok(),
                error: None,
                auto_complete_polls: None,
                start_cmd: Some(cmd2),
            },
        );
        s.start_count = 0;
    }
    write_host_switch_file(
        &paths2,
        &HostSwitchRecord {
            operation_id: cmd2_id.to_string(),
            from_host: HostKind::Local,
            to_host: HostKind::Service,
            phase: HostSwitchPhase::Committed,
            prev_system_proxy_enabled: false,
        },
    );
    let handle2 = spawn_opts(base_options(&paths2, &local2, &service2, &world2)).await;
    assert_eq!(handle2.snapshot().active_host, HostKind::Service);
    assert!(handle2.snapshot().tun.active);
    assert!(handle2.snapshot().host_switch.is_none());
    assert_eq!(sim2.lock().unwrap().start_count, 0);
    let _ = handle2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_with_installed_service_queries_status_even_when_tun_flag_false() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let cmd = StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 3,
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
            mixed_port: settings.mixed_port,
            controller_port: settings.controller_port,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
            ..Default::default()
        },
    };
    service.seed_running(&cmd);
    {
        let mut s = sim.lock().unwrap();
        s.start_count = 0;
        // Simulate a desired_running=true recovery pending state even with state not Running.
        s.status.desired_running = true;
    }
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    let snap = handle.snapshot();
    assert!(snap.service.connected && snap.service.desired_running);
    assert_eq!(snap.active_host, HostKind::Service);
    assert_eq!(local.local.lock().unwrap().start_calls, 0);

    // desired_running=true pending restore rejects sysproxy even if core state reports Stopped.
    {
        let mut s = sim.lock().unwrap();
        s.status.state = ServiceCoreState::Stopped;
        s.status.pid = None;
        s.status.core_generation = None;
        s.status.desired_running = true;
        world.lock().unwrap().service_running = false;
    }
    assert_eq!(
        handle.set_system_proxy(true).await.unwrap_err().kind,
        AppErrorKind::TunSystemProxyConflict
    );
    assert_eq!(sim.lock().unwrap().start_count, 0);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_service_during_host_switch_retains_record_and_never_spawns_local_or_sysproxy()
{
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_crashed_local_active(&paths);
    let record = HostSwitchRecord {
        operation_id: Uuid::new_v4().to_string(),
        from_host: HostKind::Local,
        to_host: HostKind::Service,
        phase: HostSwitchPhase::OldStopped,
        prev_system_proxy_enabled: true,
    };
    write_host_switch_file(&paths, &record);
    sim.lock().unwrap().unreachable = true;
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    let snap = handle.snapshot();
    assert!(snap.host_switch.is_some());
    assert!(!snap.service.install_required);
    assert!(snap.service.reconnecting);
    assert!(snap.recoverable_error.is_some());
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    assert_eq!(local.local.lock().unwrap().restart_calls, 0);

    assert!(handle.set_system_proxy(true).await.is_err());
    assert!(handle.start_core().await.is_err());
    let report = handle.recover_startup().await.unwrap();
    assert_eq!(
        report.sysproxy,
        crate::SysproxyRecoveryStatus::SkippedHostSwitchUnresolved
    );
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    assert!(!world.lock().unwrap().double_core);

    // UI reconnect after pipe recovers reconciles the retained switch.
    sim.lock().unwrap().unreachable = false;
    handle.reconnect_service().await.unwrap();
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(handle.snapshot().active_host, HostKind::Local);
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_restart_reconnect_does_not_duplicate_core_or_ports_and_ui_restart_adopts_service()
{
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    handle.set_tun_enabled(true).await.unwrap();
    let port_before = handle.snapshot().settings.mixed_port;
    let pid_before = handle.snapshot().service.pid;
    assert_eq!(sim.lock().unwrap().start_count, 1);

    // Simulate SCM/service restart: service restores its own active LKG under a new PID/core generation.
    let old_pid = pid_before.unwrap();
    {
        let mut s = sim.lock().unwrap();
        let meta = s.status.committed.clone().unwrap();
        s.status.pid = Some(old_pid + 50_000);
        s.status.core_generation = Some(Uuid::new_v4());
        s.status.actual_mixed_port = Some(meta.actual_mixed_port);
        s.status.desired_running = true;
        s.status.state = ServiceCoreState::Running;
    }
    sim.lock().unwrap().status_failures = 1;
    handle.reconnect_service().await.unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.service.connected && snap.tun.active);
    assert_ne!(snap.service.pid, pid_before);
    assert_eq!(snap.settings.mixed_port, port_before);
    assert_eq!(sim.lock().unwrap().start_count, 1);
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    assert!(!world.lock().unwrap().double_core);

    // Clean UI exit with keep_running leaves service running and records last_exit_clean=true.
    let report = handle.shutdown().await.unwrap();
    assert!(report.clean_exit);
    assert!(
        !report.core_stopped,
        "service core intentionally kept running"
    );
    assert_eq!(ui_state_json(&paths)["last_exit_clean"], json!(true));
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Running);

    // Fresh AppActor (UI restart) reconnects and adopts the running service without starting a core.
    let handle2 = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    assert_eq!(handle2.snapshot().active_host, HostKind::Service);
    assert!(handle2.snapshot().core.is_running());
    assert_eq!(sim.lock().unwrap().start_count, 1);
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    let _ = handle2.recover_startup().await;
    assert!(!handle2.snapshot().settings.system_proxy_enabled);

    // Change keep_running=false -> clean exit explicitly stops service and confirms TUN off.
    set_tun_setting_file(&paths, "service_keep_running_on_ui_exit", json!(false));
    let report2 = handle2.shutdown().await.unwrap();
    assert!(report2.clean_exit && report2.core_stopped);
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Stopped);
    assert!(!sim.lock().unwrap().status.desired_running);
    assert_eq!(ui_state_json(&paths)["last_exit_clean"], json!(true));
    assert!(!world.lock().unwrap().double_core);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_local_active_restore_enters_safe_stopped_and_clears_via_explicit_action() {
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    seed_profile(&paths);
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    handle.start_core().await.unwrap();
    handle.set_tun_enabled(true).await.unwrap();

    {
        let mut l = local.local.lock().unwrap();
        l.fail_starts = 1;
        l.fail_restarts = 1;
    }
    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert!(matches!(
        err.kind,
        AppErrorKind::HostSwitchFailed | AppErrorKind::CoreConfigRejected
    ));
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Local);
    assert_eq!(snap.core.state, crate::CoreLifecycleState::Stopped);
    assert!(!snap.tun.enabled && !snap.tun.active);
    assert!(!snap.settings.system_proxy_enabled);
    assert!(snap.host_switch.is_none());
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert!(snap.recoverable_error.is_some());
    assert!(!world.lock().unwrap().double_core);

    handle.clear_recoverable_error().await.unwrap();
    assert!(handle.snapshot().recoverable_error.is_none());
    assert!(handle.snapshot().tun.last_error.is_none());
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uninstalled_service_reports_install_requirement_and_never_starts_switch() {
    let tmp = test_tempdir();
    let paths = AppPaths::new(tmp.path().join("ui-home"));
    std::fs::create_dir_all(paths.root()).unwrap();
    let (_tmp, _aux_path, world, local, service, _sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.service_installed_override = Some(false);
    opts.service_client = None;
    let handle = spawn_opts(opts).await;
    assert!(handle.snapshot().service.install_required);
    assert_eq!(
        handle.snapshot().service.install_requirement,
        crate::ServiceInstallRequirement::NotInstalled
    );
    assert_eq!(
        handle.set_tun_enabled(true).await.unwrap_err().kind,
        AppErrorKind::ServiceNotInstalled
    );
    assert!(!handle.snapshot().tun.enabled);
    assert!(handle.snapshot().host_switch.is_none());
    assert!(ui_state_json(&paths)["host_switch"].is_null());
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn next_op_seq_high_water_advances_and_never_reuses_across_restart() {
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;
    let first = handle
        .submit(crate::AppCommand::RefreshServiceStatus)
        .await
        .await;
    assert!(first.result.is_ok());
    let seq1 = first.op_seq;
    let next_persisted = ui_state_json(&paths)["next_op_seq"].as_u64().unwrap();
    assert!(next_persisted > seq1);
    let _ = handle.shutdown().await;

    let handle2 = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    let second = handle2
        .submit(crate::AppCommand::RefreshServiceStatus)
        .await
        .await;
    assert!(second.op_seq >= next_persisted && second.op_seq > seq1);
    let _ = handle2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_to_local_persisted_phases_reconcile_with_service_and_local_status() {
    // Prepared with healthy service still running -> keep ServiceTransport, tun_enabled=true, sysproxy off.
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    seed_crashed_local_active(&paths);
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let cmd = StartCoreCommand {
        operation_id: Uuid::new_v4(),
        op_seq: 4,
        semantic_yaml: "proxies: []\n".to_string(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        core_settings_snapshot: service_ipc::CoreSettingsSnapshot {
            mixed_port: settings.mixed_port,
            controller_port: settings.controller_port,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
            ..Default::default()
        },
    };
    service.seed_running(&cmd);
    set_tun_setting_file(&paths, "tun_enabled", json!(true));
    write_host_switch_file(
        &paths,
        &HostSwitchRecord {
            operation_id: Uuid::new_v4().to_string(),
            from_host: HostKind::Service,
            to_host: HostKind::Local,
            phase: HostSwitchPhase::Prepared,
            prev_system_proxy_enabled: false,
        },
    );
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    assert_eq!(handle.snapshot().active_host, HostKind::Service);
    assert!(handle.snapshot().tun.enabled && handle.snapshot().tun.active);
    assert!(handle.snapshot().host_switch.is_none());
    assert!(!handle.snapshot().settings.system_proxy_enabled);
    assert_eq!(local.local.lock().unwrap().start_calls, 0);
    let _ = handle.shutdown().await;

    // OldStopped / TargetStarted / Committed all avoid starting both hosts and end ordinary with sysproxy off.
    for phase in [
        HostSwitchPhase::OldStopped,
        HostSwitchPhase::TargetStarted,
        HostSwitchPhase::Committed,
    ] {
        let (_tmp, paths, world, local, service, sim) = fixture_env();
        seed_crashed_local_active(&paths);
        sim.lock().unwrap().status.state = ServiceCoreState::Stopped;
        sim.lock().unwrap().status.desired_running = false;
        set_tun_setting_file(&paths, "tun_enabled", json!(true));
        write_host_switch_file(
            &paths,
            &HostSwitchRecord {
                operation_id: Uuid::new_v4().to_string(),
                from_host: HostKind::Service,
                to_host: HostKind::Local,
                phase,
                prev_system_proxy_enabled: true,
            },
        );
        let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
        let snap = handle.snapshot();
        assert_eq!(snap.active_host, HostKind::Local, "phase {phase:?}");
        assert!(snap.core.is_running(), "phase {phase:?}");
        assert!(!snap.tun.enabled && !snap.tun.active, "phase {phase:?}");
        assert!(!snap.settings.system_proxy_enabled, "phase {phase:?}");
        assert!(snap.host_switch.is_none(), "phase {phase:?}");
        assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Stopped);
        assert!(!world.lock().unwrap().double_core);
        let _ = handle.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_target_operation_recovers_to_previous_local_without_reissuing_start() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_crashed_local_active(&paths);
    let op_id = Uuid::new_v4();
    {
        let mut s = sim.lock().unwrap();
        s.highest_seq = 99;
        s.journal.insert(
            op_id,
            JournalSim {
                op_seq: 99,
                state: OperationState::Interrupted,
                result: None,
                error: Some(ServiceError::new(ServiceErrorCode::Internal, "interrupted")),
                auto_complete_polls: None,
                start_cmd: None,
            },
        );
    }
    write_host_switch_file(
        &paths,
        &HostSwitchRecord {
            operation_id: op_id.to_string(),
            from_host: HostKind::Local,
            to_host: HostKind::Service,
            phase: HostSwitchPhase::OldStopped,
            prev_system_proxy_enabled: false,
        },
    );
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    assert_eq!(handle.snapshot().active_host, HostKind::Local);
    assert!(handle.snapshot().core.is_running());
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(sim.lock().unwrap().start_count, 0);
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deterministic_adoption_proxy_disable_failure_keeps_unresolved_and_recovers_on_retry() {
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.service_poll_interval = Duration::from_secs(30);
    opts.host_switch_timeout = Duration::from_millis(200);
    let handle = spawn_opts(opts).await;
    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();

    world.lock().unwrap().fail_proxy_writes_remaining = u64::MAX;
    let cmd = service_start_cmd_fixture(&paths, Uuid::new_v4(), 12);
    service.seed_running(&cmd);

    let err = handle.refresh_service_status().await.unwrap_err();
    assert!(matches!(
        err.kind,
        AppErrorKind::SystemProxyFailed | AppErrorKind::SystemProxyRecoveryRequired
    ));
    let snap = handle.snapshot();
    assert_eq!(
        snap.active_host,
        HostKind::Local,
        "proxy failure forbids adoption claim"
    );
    assert!(!snap.tun.active);
    assert!(snap.recoverable_error.is_some());
    assert!(
        SettingsStore::from_paths(paths.clone())
            .load()
            .unwrap()
            .system_proxy_enabled,
        "failed proxy restore must not persist system_proxy_enabled=false"
    );
    assert_eq!(
        world.lock().unwrap().proxy.proxy_enable,
        Some(RegistryValue::Dword(1))
    );
    // Unresolved ownership blocks local start attempts too.
    assert!(handle.start_core().await.is_err());

    world.lock().unwrap().fail_proxy_writes_remaining = 0;
    handle.refresh_service_status().await.unwrap();
    let recovered = handle.snapshot();
    assert_eq!(recovered.active_host, HostKind::Service);
    assert_eq!(
        recovered.system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(!recovered.settings.system_proxy_enabled);
    assert!(recovered.recoverable_error.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safe_stopped_fails_closed_for_crashed_and_transitional_live_pid_states() {
    for kind in [
        StopFailureKind::Crashed,
        StopFailureKind::Stopping,
        StopFailureKind::Restarting,
    ] {
        let (_tmp, paths, world, local, service, _sim) = fixture_env();
        let gate = MockOpGate::new();
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut opts = base_options(&paths, &local, &service, &world);
        opts.host_switch_timeout = Duration::from_millis(150);
        let observer_gate = gate.clone();
        let observer_armed = armed.clone();
        opts.host_switch_phase_observer = Some(Arc::new(move |phase| {
            if phase == HostSwitchPhase::TargetStarted
                && observer_armed.load(std::sync::atomic::Ordering::SeqCst)
            {
                observer_gate.release();
            }
        }));
        let handle = spawn_opts(opts).await;
        handle.start_core().await.unwrap();
        handle.set_tun_enabled(true).await.unwrap();
        assert!(handle.snapshot().tun.enabled);

        {
            let mut l = local.local.lock().unwrap();
            l.fail_starts = 1;
            l.fail_restarts = 1;
            l.fail_stops = u64::MAX;
            l.stop_failure_state = kind;
            l.start_gate = Some(gate);
        }
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        let err = handle.set_tun_enabled(false).await.unwrap_err();
        assert!(err.message.contains("compensation"), "{kind:?}: {err:?}");
        let snap = handle.snapshot();
        assert!(
            snap.host_switch.is_some(),
            "{kind:?} must retain in-memory host_switch"
        );
        assert_eq!(
            ui_state_json(&paths)["host_switch"]["phase"],
            json!("TargetStarted"),
            "{kind:?}: err={err:?} snap_switch={:?}",
            snap.host_switch
        );
        assert!(
            snap.tun.enabled,
            "{kind:?} must not persist tun_enabled=false"
        );
        assert!(snap.recoverable_error.is_some());
        assert!(
            snap.recoverable_error
                .as_ref()
                .unwrap()
                .message
                .contains("retaining host_switch"),
            "{kind:?}: {:?}",
            snap.recoverable_error
        );
        let on_disk = SettingsStore::from_paths(paths.clone()).load().unwrap();
        assert!(tun_enabled_setting(&on_disk));
        assert!(!on_disk.system_proxy_enabled);
        let live_pid = local.local.lock().unwrap().status.pid;
        assert!(live_pid.is_some());

        // Retry while the stop timeout persists must also keep the transaction.
        assert!(handle.retry_host_switch().await.is_err());
        assert!(handle.snapshot().host_switch.is_some());
        assert_eq!(
            ui_state_json(&paths)["host_switch"]["phase"],
            json!("TargetStarted")
        );
        assert!(tun_enabled_setting(
            &SettingsStore::from_paths(paths.clone()).load().unwrap()
        ));

        // Once the stop fault clears, retry reconciles and clears cleanly with proxy off.
        local.local.lock().unwrap().fail_stops = 0;
        handle.retry_host_switch().await.unwrap();
        assert!(handle.snapshot().host_switch.is_none());
        assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
        assert!(!handle.snapshot().tun.enabled);
        assert_eq!(
            handle.snapshot().system_proxy.ownership,
            crate::SystemProxyOwnership::Unowned
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safe_stopped_proxy_restore_failure_retains_host_switch_and_prior_flags() {
    use gpui_proxy_platform::sysproxy::SysproxyManager;

    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(400);
    let handle = spawn_opts(opts).await;
    handle.start_core().await.unwrap();
    handle.set_tun_enabled(true).await.unwrap();
    assert!(handle.snapshot().tun.enabled);

    // App-owned proxy is present in registry/store while settings flag is still false.
    let mixed = SettingsStore::from_paths(paths.clone())
        .load()
        .unwrap()
        .mixed_port;
    let target =
        ProxySnapshot::for_local_proxy(mixed, core_manager::settings::DEFAULT_SYSTEM_PROXY_BYPASS)
            .unwrap();
    SysproxyManager::under_home(paths.root())
        .apply(
            &mut InMemorySysproxy {
                world: world.clone(),
            },
            target,
        )
        .unwrap();
    assert_eq!(
        world.lock().unwrap().proxy.proxy_enable,
        Some(RegistryValue::Dword(1))
    );

    {
        let mut l = local.local.lock().unwrap();
        l.fail_starts = 1;
        l.fail_restarts = 1;
        l.proxy_fail_on_failed_start = Some(u64::MAX);
    }
    assert!(handle.set_tun_enabled(false).await.is_err());
    let snap = handle.snapshot();
    assert!(snap.host_switch.is_some());
    assert_eq!(
        ui_state_json(&paths)["host_switch"]["phase"],
        json!("TargetStarted")
    );
    assert!(snap.tun.enabled);
    assert!(snap.recoverable_error.is_some());
    assert_eq!(
        snap.recoverable_error.as_ref().unwrap().kind,
        AppErrorKind::SystemProxyFailed
    );
    let on_disk = SettingsStore::from_paths(paths.clone()).load().unwrap();
    assert!(
        tun_enabled_setting(&on_disk),
        "tun_enabled must not be rewritten"
    );
    assert!(
        !on_disk.system_proxy_enabled,
        "prior system_proxy flag kept"
    );
    let ui = ui_state_json(&paths);
    assert!(
        ui["sysproxy_applied"].is_object() || ui["sysproxy_write_in_progress"].is_object(),
        "proxy recovery state must remain durable for retry: {ui}"
    );

    // Clearing the registry fault allows retry/reconciliation to finish safely.
    world.lock().unwrap().fail_proxy_writes_remaining = 0;
    handle.retry_host_switch().await.unwrap();
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(!handle.snapshot().settings.system_proxy_enabled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn internal_sysproxy_sync_live_checks_running_service_despite_stopped_cache() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();
    assert_eq!(
        handle.snapshot().service.state,
        crate::CoreLifecycleState::Stopped
    );

    let cmd = service_start_cmd_fixture(&paths, Uuid::new_v4(), 21);
    service.seed_running(&cmd);
    assert_eq!(
        handle.snapshot().service.state,
        crate::CoreLifecycleState::Stopped,
        "cache is intentionally stale before internal sync"
    );

    handle
        .update_settings(SettingsPatch {
            system_proxy_bypass: Some("localhost".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();

    let snap = handle.snapshot();
    assert_eq!(
        snap.system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert_ne!(
        world.lock().unwrap().proxy.proxy_enable,
        Some(RegistryValue::Dword(1))
    );
    assert!(world.lock().unwrap().proxy.proxy_server.is_none());
    assert!(
        !SettingsStore::from_paths(paths.clone())
            .load()
            .unwrap()
            .system_proxy_enabled
    );
    assert!(snap.recoverable_error.is_some());
    assert_eq!(
        snap.recoverable_error.as_ref().unwrap().kind,
        AppErrorKind::TunSystemProxyConflict
    );
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Running);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bootstrap_compensation_proxy_failure_does_not_persist_false_mode_flags() {
    use gpui_proxy_platform::sysproxy::SysproxyManager;

    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_secs(1);
    let handle = spawn_opts(opts).await;
    // Switch to TUN without any prior local committed active so fallback uses DIRECT bootstrap.
    handle.set_tun_enabled(true).await.unwrap();

    let mixed = SettingsStore::from_paths(paths.clone())
        .load()
        .unwrap()
        .mixed_port;
    let target =
        ProxySnapshot::for_local_proxy(mixed, core_manager::settings::DEFAULT_SYSTEM_PROXY_BYPASS)
            .unwrap();
    SysproxyManager::under_home(paths.root())
        .apply(
            &mut InMemorySysproxy {
                world: world.clone(),
            },
            target,
        )
        .unwrap();

    local.local.lock().unwrap().fail_starts = 1;
    local.local.lock().unwrap().proxy_fail_on_failed_start = Some(u64::MAX);
    assert!(handle.set_tun_enabled(false).await.is_err());

    assert!(handle.snapshot().host_switch.is_some());
    assert!(ui_state_json(&paths)["host_switch"].is_object());
    let disk = SettingsStore::from_paths(paths.clone()).load().unwrap();
    assert!(tun_enabled_setting(&disk));
    assert!(handle.snapshot().tun.enabled);
    assert_eq!(
        handle.snapshot().recoverable_error.as_ref().map(|e| e.kind),
        Some(AppErrorKind::SystemProxyFailed)
    );

    world.lock().unwrap().fail_proxy_writes_remaining = 0;
    handle.retry_host_switch().await.unwrap();
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(
        handle.snapshot().system_proxy.ownership,
        crate::SystemProxyOwnership::Unowned
    );
    assert!(!handle.snapshot().tun.enabled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_unreachable_when_enabling_tun_clears_host_switch_and_stays_commandable() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(250);
    opts.service_status_timeout = Duration::from_millis(100);
    let handle = spawn_opts(opts).await;

    handle.start_core().await.unwrap();
    handle.set_system_proxy(true).await.unwrap();
    sim.lock().unwrap().unreachable = true;

    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert_ne!(err.kind, AppErrorKind::HostSwitchInProgress);
    let snap = handle.snapshot();
    assert!(
        snap.host_switch.is_none(),
        "unreachable service compensation must clear in-memory host_switch"
    );
    assert!(!snap.tun.switching);
    assert_eq!(
        ui_state_json(&paths)["host_switch"],
        Value::Null,
        "unreachable service compensation must clear persisted host_switch"
    );
    assert!(snap.recoverable_error.is_some());
    assert!(
        local.local.lock().unwrap().status.pid.is_some(),
        "local core was never stopped and should remain running"
    );
    assert!(!world.lock().unwrap().double_core);

    let err_again = handle.set_tun_enabled(true).await.unwrap_err();
    assert_ne!(
        err_again.kind,
        AppErrorKind::HostSwitchInProgress,
        "actor must remain commandable after compensation"
    );
    assert!(
        handle.stop_core().await.is_ok(),
        "non-host-switch commands must pass mutex guard"
    );

    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
    }
    handle.reconnect_service().await.unwrap();
    handle.set_tun_enabled(true).await.unwrap();
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.enabled && snap.tun.active);
    assert!(snap.host_switch.is_none());
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_and_local_target_start_failures_propagate_real_errors() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let opts = base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;

    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 1;
        s.leave_running_on_failed_start = false;
        s.start_delay_ms = 50;
    }
    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert!(
        err.message.contains("injected service start failure"),
        "must propagate real service start_core error, got: {}",
        err.message
    );
    assert!(
        !err.message.contains("without a confirmed running process"),
        "must not mask real error with stale status snapshot error: {}",
        err.message
    );
    assert!(handle.snapshot().host_switch.is_none());

    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 0;
        s.start_delay_ms = 0;
    }
    handle.set_tun_enabled(true).await.unwrap();
    local.local.lock().unwrap().fail_starts = 1;
    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert_eq!(
        err.kind,
        AppErrorKind::CoreConfigRejected,
        "real local start SupervisorError::Config must propagate, got {err:?}"
    );
    assert!(
        !err.message.contains("without a confirmed process"),
        "must not mask local start error with stale pid check: {}",
        err.message
    );
    assert!(handle.snapshot().host_switch.is_none());
    assert!(!world.lock().unwrap().double_core);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_startup_does_not_build_local_replaying_supervisor_before_host_known() {
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let (_pid, _rev) = seed_profile(&paths);

    let stale_local_snap = CoreSettingsSnapshot {
        mixed_port: 14567,
        controller_port: 14568,
        allow_lan: false,
        mode: "global".to_string(),
        log_level: "info".to_string(),
        ..Default::default()
    };
    let stale_input = CandidateInput {
        source_yaml: None,
        merge_yaml: None,
        global_merge_yaml: None,
        settings: stale_local_snap.clone(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        op_seq: 1,
    };
    write_mock_committed(
        &paths,
        &stale_input,
        stale_local_snap.mixed_port,
        stale_local_snap.controller_port,
    );

    let service_snap = service_ipc::CoreSettingsSnapshot {
        mixed_port: 14591,
        controller_port: 14592,
        allow_lan: false,
        mode: "rule".to_string(),
        log_level: "info".to_string(),
        ..Default::default()
    };
    let mut service_cmd = service_start_cmd_fixture(&paths, Uuid::new_v4(), 7);
    service_cmd.core_settings_snapshot = service_snap;
    service.seed_running(&service_cmd);

    let seen_policies = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = seen_policies.clone();
    let inner_factory = local.factory();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.core_factory = Some(Arc::new(move |p, s, sup_opts| {
        seen_clone.lock().unwrap().push((
            sup_opts.metadata_host,
            sup_opts.reconcile_local_metadata_on_init,
            sup_opts.core_path.clone(),
        ));
        inner_factory(p, s, sup_opts)
    }));

    let handle = spawn_opts(opts).await;
    let snap = handle.snapshot();
    assert_eq!(snap.active_host, HostKind::Service);
    assert!(snap.tun.active);
    {
        let policies = seen_policies.lock().unwrap();
        assert!(
            policies.is_empty() || policies.iter().all(|(_, on_init, _)| !*on_init),
            "no Local metadata-replaying local supervisor may be built before Service host confirmed: {policies:?}"
        );
    }
    let disk_settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    assert_ne!(
        disk_settings.mixed_port, stale_local_snap.mixed_port,
        "Service startup must not overwrite settings.json with stale Local committed metadata"
    );
    assert_eq!(snap.profiles.profiles.len(), 1);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_core_backend_forwards_input_op_seq_and_fresh_generation() {
    let (_tmp, paths, _world, _local, service, sim) = fixture_env();
    let (pid, rev) = seed_profile(&paths);
    let source_yaml = ProfileStore::new(paths.root().to_path_buf())
        .read_source_revision(&pid, &rev)
        .unwrap();
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let input = CandidateInput {
        source_yaml: Some(source_yaml),
        merge_yaml: None,
        global_merge_yaml: None,
        settings: settings.core_settings_snapshot(),
        profile_id: Some(pid),
        source_revision: Some(rev),
        settings_revision: 1,
        op_seq: 50_001,
    };

    {
        let mut s = sim.lock().unwrap();
        s.highest_seq = 50_000;
    }
    let initial = sim.lock().unwrap().status.clone();
    let backend = crate::backend::ServiceCoreBackend::new(
        Arc::new(service.clone()),
        initial,
        "mixed".to_string(),
        true,
    );

    let started = CoreBackend::start(&backend, input.clone()).await;
    assert!(
        started.is_ok(),
        "start must succeed with forwarded op_seq above watermark: {started:?}"
    );
    assert_eq!(
        sim.lock().unwrap().start_commands.last().unwrap().op_seq,
        50_001,
        "ServiceCoreBackend must forward input.op_seq into start_core"
    );

    let applied = CoreBackend::apply(&backend, input.clone()).await;
    assert!(
        applied.is_ok(),
        "apply must use fresh core_generation and forwarded op_seq: {applied:?}"
    );
    {
        let s = sim.lock().unwrap();
        assert_eq!(s.apply_count, 1);
        assert_eq!(s.status.committed.as_ref().unwrap().op_seq, 50_001);
    }

    {
        let mut s = sim.lock().unwrap();
        s.status.core_generation = None;
        s.status.state = ServiceCoreState::Stopped;
        s.status.pid = None;
    }
    let err = CoreBackend::apply(&backend, input).await.unwrap_err();
    assert!(
        matches!(err.source, SupervisorError::NotRunning),
        "missing service generation must return NotRunning, never Uuid::nil: {err:?}"
    );
    assert_eq!(sim.lock().unwrap().apply_count, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_core_backend_maps_semantic_failures_and_missing_gen_without_nil_or_random() {
    let (_tmp, paths, _world, _local, _service, _sim) = fixture_env();
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let base_input = CandidateInput {
        source_yaml: Some("proxies: []\nrules:\n  - MATCH,DIRECT\n".to_string()),
        merge_yaml: None,
        global_merge_yaml: None,
        settings: settings.core_settings_snapshot(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        op_seq: 77,
    };

    let rejecting_client = Arc::new(StubServiceClient {
        status: ServiceStatus {
            state: ServiceCoreState::Stopped,
            ..ServiceStatus::default()
        },
        start_err: Some(service_api_err(
            ServiceErrorCode::InvalidRequest,
            "semantic yaml rejected by service",
        )),
        apply_err: Some(service_api_err(
            ServiceErrorCode::InvalidRequest,
            "apply semantic yaml rejected",
        )),
        apply_calls: Arc::new(Mutex::new(0)),
    });
    let backend = crate::backend::ServiceCoreBackend::new(
        rejecting_client.clone(),
        rejecting_client.status.clone(),
        "mixed".to_string(),
        true,
    );
    let start_err = CoreBackend::start(&backend, base_input.clone())
        .await
        .unwrap_err();
    assert_eq!(
        AppError::from_supervisor(&start_err.source, "").kind,
        AppErrorKind::CoreConfigRejected,
        "start InvalidRequest must map to CoreConfigRejected: {start_err:?}"
    );

    let apply_gen = Uuid::new_v4();
    let apply_client = Arc::new(StubServiceClient {
        status: ServiceStatus {
            state: ServiceCoreState::Running,
            core_generation: Some(apply_gen),
            ..ServiceStatus::default()
        },
        start_err: None,
        apply_err: Some(service_api_err(
            ServiceErrorCode::InvalidRequest,
            "apply semantic yaml rejected",
        )),
        apply_calls: Arc::new(Mutex::new(0)),
    });
    let apply_client_calls = apply_client.apply_calls.clone();
    let apply_backend = crate::backend::ServiceCoreBackend::new(
        apply_client.clone(),
        apply_client.status.clone(),
        "mixed".to_string(),
        true,
    );
    let rejected_apply = CoreBackend::apply(&apply_backend, base_input.clone())
        .await
        .unwrap_err();
    assert_eq!(*apply_client_calls.lock().unwrap(), 1);
    assert_eq!(
        AppError::from_supervisor(&rejected_apply.source, "").kind,
        AppErrorKind::CoreConfigRejected,
        "apply InvalidRequest must map to CoreConfigRejected: {rejected_apply:?}"
    );

    let no_gen_client = Arc::new(StubServiceClient {
        status: ServiceStatus::default(),
        start_err: None,
        apply_err: None,
        apply_calls: Arc::new(Mutex::new(0)),
    });
    let apply_calls = no_gen_client.apply_calls.clone();
    let no_gen_backend = crate::backend::ServiceCoreBackend::new(
        no_gen_client,
        ServiceStatus::default(),
        "mixed".to_string(),
        true,
    );
    let apply_err = CoreBackend::apply(&no_gen_backend, base_input.clone())
        .await
        .unwrap_err();
    assert!(matches!(apply_err.source, SupervisorError::NotRunning));
    assert_eq!(*apply_calls.lock().unwrap(), 0);

    let sel_err = CoreBackend::switch_node(&no_gen_backend, "Proxy", "A")
        .await
        .unwrap_err();
    assert!(matches!(sel_err, SupervisorError::NotRunning));
    let delay_err = CoreBackend::delay_test(&no_gen_backend, "A", "http://example.invalid", 1000)
        .await
        .unwrap_err();
    assert!(matches!(delay_err, SupervisorError::NotRunning));

    let invalid_yaml_input = CandidateInput {
        source_yaml: Some("proxies: [unclosed".to_string()),
        ..base_input.clone()
    };
    let sem_err = CoreBackend::start(&backend, invalid_yaml_input)
        .await
        .unwrap_err();
    assert!(
        matches!(sem_err.source, SupervisorError::Config(_)),
        "semantic yaml build failure must be Config error: {sem_err:?}"
    );
    assert_eq!(
        AppError::from_supervisor(&sem_err.source, "").kind,
        AppErrorKind::CoreConfigRejected
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervisor_core_backend_transport_errors_core_not_running_without_core() {
    let tmp = test_tempdir();
    let paths = AppPaths::new(tmp.path().join("home"));
    std::fs::create_dir_all(paths.root()).unwrap();
    let settings = SettingsStore::from_paths(paths.clone()).load().unwrap();
    let opts = core_manager::supervisor::SupervisorOptions::new(fake_core_path(), settings);
    let backend = crate::backend::SupervisorCoreBackend::new(&paths, opts).unwrap();
    let err = backend.realtime_transport().unwrap_err();
    assert_eq!(err.kind, AppErrorKind::CoreNotRunning);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_disable_with_unconfirmed_ownership_requires_trusted_service_stop() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (pid, _rev) = seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(300);
    opts.service_status_timeout = Duration::from_millis(100);
    opts.service_poll_interval = Duration::from_secs(30);
    opts.download_options.allow_private_addresses = true;
    let handle = spawn_opts(opts).await;

    handle.start_core().await.unwrap();
    make_remote_due_profile(&paths, &pid);
    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 1;
        s.leave_running_on_failed_start = false;
        s.disconnect_on_failed_start = true;
    }
    handle.set_tun_enabled(true).await.unwrap_err();
    assert_eq!(handle.snapshot().active_host, HostKind::Local);
    assert!(
        handle.snapshot().recoverable_error.is_some(),
        "failed switch with unconfirmed ownership records recoverable_error"
    );

    // While service is still unreachable, set_tun_enabled(false) must not fake no-op success
    // or clear recoverable_error.
    let stop_before = sim.lock().unwrap().stop_count;
    let err1 = handle.set_tun_enabled(false).await.unwrap_err();
    assert_ne!(err1.kind, AppErrorKind::ShuttingDown);
    assert!(handle.snapshot().recoverable_error.is_some());
    assert!(
        sim.lock().unwrap().stop_count > stop_before,
        "unconfirmed disable must attempt trusted service stop rather than no-op fast path"
    );

    // Reachable status but running service that refuses to stop: still cannot clear error.
    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Running;
        s.status.desired_running = true;
        s.status.pid = Some(4242);
        s.status.core_generation = Some(Uuid::new_v4());
        s.fail_stops = 50;
    }
    let err2 = handle.set_tun_enabled(false).await.unwrap_err();
    assert_ne!(err2.kind, AppErrorKind::ShuttingDown);
    assert!(handle.snapshot().recoverable_error.is_some());
    assert_eq!(sim.lock().unwrap().status.state, ServiceCoreState::Running);

    // Once service genuinely stops, disable reconciles trusted stop and only then clears error.
    {
        let mut s = sim.lock().unwrap();
        s.fail_stops = 0;
    }
    handle.set_tun_enabled(false).await.unwrap();
    assert!(handle.snapshot().recoverable_error.is_none());
    {
        let s = sim.lock().unwrap();
        assert_eq!(s.status.state, ServiceCoreState::Stopped);
        assert!(!s.status.desired_running);
        assert!(s.status.pid.is_none());
    }
    assert_eq!(local.local.lock().unwrap().status.state, CoreState::Stopped);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_to_service_unreachable_comp_keeps_ownership_unconfirmed_for_refresh() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (pid, _rev) = seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(250);
    opts.service_status_timeout = Duration::from_millis(100);
    opts.auto_refresh_initial_delay = Duration::from_millis(40);
    opts.auto_refresh_tick_interval = Duration::from_millis(40);
    opts.download_options.allow_private_addresses = true;
    let handle = spawn_opts(opts).await;

    handle.start_core().await.unwrap();
    {
        let mut s = sim.lock().unwrap();
        s.fail_starts = 1;
        s.leave_running_on_failed_start = false;
        s.disconnect_on_failed_start = true;
    }

    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert_ne!(err.kind, AppErrorKind::HostSwitchInProgress);
    let snap = handle.snapshot();
    assert!(snap.host_switch.is_none());
    assert_eq!(snap.active_host, HostKind::Local);
    assert_eq!(local.local.lock().unwrap().status.state, CoreState::Stopped);
    assert!(local.local.lock().unwrap().status.pid.is_none());
    make_remote_due_profile(&paths, &pid);

    let start_calls = local.local.lock().unwrap().start_calls;
    let refresh_err = handle.refresh_subscription(&pid).await.unwrap_err();
    assert_eq!(
        refresh_err.kind,
        AppErrorKind::HostSwitchInProgress,
        "{refresh_err:?}"
    );
    assert_eq!(local.local.lock().unwrap().start_calls, start_calls);
    assert_condition_holds_for(
        "neither manual nor auto refresh may start local core while ownership unconfirmed",
        Duration::from_millis(300),
        || {
            let snap = handle.snapshot();
            local.local.lock().unwrap().start_calls == start_calls
                && local.local.lock().unwrap().status.pid.is_none()
                && snap.auto_update.running_profile_id.is_none()
                && snap.auto_update.completed_refreshes == 0
                && snap.auto_update.failed_refreshes == 0
        },
    )
    .await;

    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
    }
    handle.refresh_service_status().await.unwrap();
    assert!(
        handle.start_core().await.is_ok(),
        "live service status confirmation should clear ownership-unconfirmed guard"
    );
    handle.stop_core().await.unwrap();
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_to_local_unreachable_comp_keeps_ownership_unconfirmed_for_refresh() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (pid, _rev) = seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(250);
    opts.service_status_timeout = Duration::from_millis(100);
    opts.auto_refresh_initial_delay = Duration::from_millis(40);
    opts.auto_refresh_tick_interval = Duration::from_millis(40);
    opts.download_options.allow_private_addresses = true;
    let handle = spawn_opts(opts).await;

    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(handle.snapshot().active_host, HostKind::Service);
    sim.lock().unwrap().unreachable = true;

    let err = handle.set_tun_enabled(false).await.unwrap_err();
    assert_ne!(err.kind, AppErrorKind::HostSwitchInProgress);
    assert!(handle.snapshot().host_switch.is_none());
    assert_eq!(local.local.lock().unwrap().status.state, CoreState::Stopped);
    assert!(local.local.lock().unwrap().status.pid.is_none());
    make_remote_due_profile(&paths, &pid);

    let start_calls = local.local.lock().unwrap().start_calls;
    let refresh_err = handle.refresh_subscription(&pid).await.unwrap_err();
    assert_eq!(
        refresh_err.kind,
        AppErrorKind::HostSwitchInProgress,
        "{refresh_err:?}"
    );
    assert_eq!(local.local.lock().unwrap().start_calls, start_calls);
    assert_condition_holds_for(
        "service-to-local rollback with unreachable service must block refresh local starts",
        Duration::from_millis(300),
        || {
            let snap = handle.snapshot();
            local.local.lock().unwrap().start_calls == start_calls
                && local.local.lock().unwrap().status.pid.is_none()
                && snap.auto_update.running_profile_id.is_none()
                && snap.auto_update.completed_refreshes == 0
                && snap.auto_update.failed_refreshes == 0
        },
    )
    .await;

    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
    }
    handle.refresh_service_status().await.unwrap();
    let after_recover_err = handle.refresh_subscription(&pid).await.unwrap_err();
    assert_ne!(
        after_recover_err.kind,
        AppErrorKind::HostSwitchInProgress,
        "live service confirmation must clear ownership-unconfirmed refresh guard: {after_recover_err:?}"
    );
    assert_eq!(local.local.lock().unwrap().status.pid, None);
    let _ = handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_switch_clear_write_failure_never_relocks_commands_and_retries_clear() {
    use std::sync::atomic::Ordering;

    for fault_count in [1usize, 50usize] {
        let (_tmp, paths, world, local, service, sim) = fixture_env();
        seed_profile(&paths);
        let mut opts = base_options(&paths, &local, &service, &world);
        opts.host_switch_timeout = Duration::from_millis(200);
        opts.service_status_timeout = Duration::from_millis(80);
        opts.fail_host_switch_clears
            .store(fault_count, Ordering::SeqCst);
        let clear_fault = opts.fail_host_switch_clears.clone();
        let handle = spawn_opts(opts).await;

        handle.start_core().await.unwrap();
        sim.lock().unwrap().unreachable = true;

        assert!(handle.set_tun_enabled(true).await.is_err());
        assert!(handle.snapshot().host_switch.is_none());
        assert!(
            ui_state_json(&paths)["host_switch"].is_object(),
            "fault_count={fault_count}: injected clear fault should leave stale disk record before retry"
        );

        if fault_count > 1 {
            handle.stop_core().await.expect(
                "ordinary StopCore must not be locked by stale disk record whose clear is failing",
            );
            assert!(ui_state_json(&paths)["host_switch"].is_object());
        }

        clear_fault.store(0, Ordering::SeqCst);

        handle.stop_core().await.unwrap();
        assert_eq!(
            ui_state_json(&paths)["host_switch"],
            Value::Null,
            "fault_count={fault_count}: persisted stale record must be cleared once disk writes recover"
        );
        assert!(!world.lock().unwrap().double_core);
        let _ = handle.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_clear_disk_record_is_still_reconciled_after_restart() {
    use std::sync::atomic::Ordering;

    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(200);
    opts.service_status_timeout = Duration::from_millis(80);
    opts.fail_host_switch_clears.store(1000, Ordering::SeqCst);
    let handle1 = spawn_opts(opts).await;
    handle1.start_core().await.unwrap();
    sim.lock().unwrap().unreachable = true;

    assert!(handle1.set_tun_enabled(true).await.is_err());
    assert!(handle1.snapshot().host_switch.is_none());
    assert!(ui_state_json(&paths)["host_switch"].is_object());

    // Fresh actor process state has no in-memory cleared marker: must reconcile persisted record.
    let mut opts2 = base_options(&paths, &local, &service, &world);
    opts2.host_switch_timeout = Duration::from_millis(200);
    opts2.service_status_timeout = Duration::from_millis(80);
    let handle2 = spawn_opts(opts2).await;
    assert!(
        handle2.snapshot().host_switch.is_some(),
        "restart must not ignore a persisted host_switch record just because previous process compensated it"
    );

    let _ = handle1.force_shutdown().await;
    {
        let mut s = sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
    }
    let _ = handle2.recover_startup().await;
    assert!(
        handle2.snapshot().host_switch.is_none(),
        "restart reconciliation should resolve persisted record once service reachable"
    );
    assert_eq!(ui_state_json(&paths)["host_switch"], Value::Null);
    let _ = handle2.force_shutdown().await;
}
