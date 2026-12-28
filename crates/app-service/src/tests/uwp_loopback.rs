use super::harness::{actor_options, make_env, original_proxy_snapshot, spawn_opts};
use crate::UwpLoopbackCapability;
use crate::backend::{ServiceClient, ServiceFut, ServiceUnitFut, service_client_from_transport};
use crate::error::AppErrorKind;
use core_api::{ApiError, ApiErrorKind, ServiceTransport, ServiceTransportOptions};
use service_ipc::{
    ApplyConfigCommand, ApplyConfigResult, ListUwpLoopbackResult, OperationStatusReport,
    ServiceErrorCode, ServiceStatus, SetUwpLoopbackCommand, SetUwpLoopbackResult, StartCoreCommand,
    StartCoreResult, UwpLoopbackContainer,
};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

const APP_A: &str =
    "S-1-15-2-101010101-202020202-303030303-404040404-505050505-606060606-707070707";
const APP_B: &str =
    "S-1-15-2-111111111-222222222-333333333-444444444-555555555-666666666-777777777";
const APP_C: &str =
    "S-1-15-2-131313131-141414141-151515151-161616161-171717171-181818181-191919191";

fn container(sid: &str, name: &str) -> UwpLoopbackContainer {
    UwpLoopbackContainer {
        sid: sid.to_string(),
        name: name.to_string(),
        display_name: Some(format!("{name} Display")),
        exempt: false,
        capability_flags: 1,
    }
}

struct FakeUwpState {
    containers: Vec<UwpLoopbackContainer>,
    exempt: BTreeSet<String>,
    list_delay_ms: u64,
    set_delay_ms: u64,
    set_error: Option<ServiceErrorCode>,
    list_error: bool,
    list_calls: usize,
    set_calls: usize,
}

struct FakeUwpClient {
    state: Arc<Mutex<FakeUwpState>>,
}

impl FakeUwpClient {
    fn new() -> (Arc<Self>, Arc<Mutex<FakeUwpState>>) {
        let state = Arc::new(Mutex::new(FakeUwpState {
            containers: vec![
                container(APP_A, "StoreApp"),
                container(APP_B, "XboxApp"),
                container(APP_C, "OtherApp"),
            ],
            exempt: [APP_A.to_string()].into_iter().collect(),
            list_delay_ms: 0,
            set_delay_ms: 0,
            set_error: None,
            list_error: false,
            list_calls: 0,
            set_calls: 0,
        }));
        (
            Arc::new(Self {
                state: state.clone(),
            }),
            state,
        )
    }
}

fn api_err_code(code: ServiceErrorCode) -> ApiError {
    ApiError::new(ApiErrorKind::Service {
        code,
        message: format!("fake service error {code}"),
    })
}

impl ServiceClient for FakeUwpClient {
    fn status(&self) -> ServiceFut<'_, ServiceStatus> {
        Box::pin(async { Ok(ServiceStatus::default()) })
    }

    fn operation_status(&self, operation_id: Uuid) -> ServiceFut<'_, OperationStatusReport> {
        Box::pin(async move {
            Ok(OperationStatusReport {
                operation_id,
                op_seq: None,
                state: service_ipc::OperationState::NotFound,
                result: None,
                error: None,
                highest_received_op_seq: 0,
                last_completed_op_seq: 0,
            })
        })
    }

    fn start_core(&self, _cmd: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
        Box::pin(async { Err(api_err_code(ServiceErrorCode::MethodDenied)) })
    }

    fn apply_config(&self, _cmd: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
        Box::pin(async { Err(api_err_code(ServiceErrorCode::MethodDenied)) })
    }

    fn stop_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async { Err(api_err_code(ServiceErrorCode::MethodDenied)) })
    }

    fn restart_core(&self) -> ServiceUnitFut<'_> {
        Box::pin(async { Err(api_err_code(ServiceErrorCode::MethodDenied)) })
    }

    fn list_uwp_loopback(&self) -> ServiceFut<'_, ListUwpLoopbackResult> {
        Box::pin(async move {
            let (containers_base, exempt, delay, fail) = {
                let mut st = self.state.lock().unwrap();
                st.list_calls += 1;
                (
                    st.containers.clone(),
                    st.exempt.clone(),
                    st.list_delay_ms,
                    st.list_error,
                )
            };
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if fail {
                return Err(ApiError::new(ApiErrorKind::Transport {
                    detail: "fake pipe disconnected".to_string(),
                }));
            }
            let containers = containers_base
                .into_iter()
                .map(|mut c| {
                    c.exempt = exempt.contains(&c.sid);
                    c
                })
                .collect::<Vec<_>>();
            Ok(ListUwpLoopbackResult {
                containers,
                configured_exempt_sid_count: exempt.len() as u32,
                elevated: true,
            })
        })
    }

    fn set_uwp_loopback_exemption(
        &self,
        cmd: SetUwpLoopbackCommand,
    ) -> ServiceFut<'_, SetUwpLoopbackResult> {
        Box::pin(async move {
            let (delay, err, known) = {
                let st = self.state.lock().unwrap();
                (
                    st.set_delay_ms,
                    st.set_error,
                    st.containers.iter().any(|c| c.sid == cmd.app_container_sid),
                )
            };
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if let Some(code) = err {
                self.state.lock().unwrap().set_calls += 1;
                return Err(api_err_code(code));
            }
            if !known {
                self.state.lock().unwrap().set_calls += 1;
                return Err(api_err_code(ServiceErrorCode::UwpContainerNotFound));
            }
            let mut st = self.state.lock().unwrap();
            st.set_calls += 1;
            if cmd.enabled {
                st.exempt.insert(cmd.app_container_sid.clone());
            } else {
                st.exempt.remove(&cmd.app_container_sid);
            }
            let mut target = st
                .containers
                .iter()
                .find(|c| c.sid == cmd.app_container_sid)
                .cloned()
                .unwrap();
            target.exempt = st.exempt.contains(&target.sid);
            Ok(SetUwpLoopbackResult {
                container: target,
                configured_exempt_sid_count: st.exempt.len() as u32,
            })
        })
    }
}

async fn shutdown_handle(handle: &crate::AppActorHandle) {
    let _ = handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_mode_returns_service_required_capability_and_never_toggles_locally() {
    let env = make_env(original_proxy_snapshot(), false);
    let opts = actor_options(&env);
    let handle = spawn_opts(opts).await;

    let q = handle.query_uwp_loopback_exemptions().await.unwrap();
    assert_eq!(q.capability, UwpLoopbackCapability::ServiceRequired);
    assert!(q.requires_service());
    assert!(!q.elevation_required());
    assert!(q.containers.is_empty());
    assert!(q.last_request_id.is_some());
    assert_eq!(
        handle.snapshot().uwp_loopback.capability,
        UwpLoopbackCapability::ServiceRequired
    );

    let err = handle
        .set_uwp_loopback_exemption(APP_A, true)
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::ServiceNotInstalled);
    let s = handle.snapshot().uwp_loopback;
    assert_eq!(s.capability, UwpLoopbackCapability::ServiceRequired);
    assert!(!s.in_flight);
    assert!(s.last_error.is_some());

    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_query_toggle_and_input_validation_track_actual_readback() {
    let env = make_env(original_proxy_snapshot(), false);
    let (client, state) = FakeUwpClient::new();
    let opts = actor_options(&env).with_service_client(client);
    let handle = spawn_opts(opts).await;

    let q = handle.query_uwp_loopback_exemptions().await.unwrap();
    assert_eq!(q.capability, UwpLoopbackCapability::Available);
    assert_eq!(q.containers.len(), 3);
    assert!(q.containers.iter().find(|c| c.sid == APP_A).unwrap().exempt);
    assert_eq!(q.exempt_container_count(), 1);
    assert_eq!(q.configured_exempt_sid_count, 1);

    let enabled = handle
        .set_uwp_loopback_exemption(APP_B, true)
        .await
        .unwrap();
    assert!(
        enabled
            .containers
            .iter()
            .find(|c| c.sid == APP_B)
            .unwrap()
            .exempt
    );
    assert_eq!(enabled.capability, UwpLoopbackCapability::Available);
    assert_eq!(enabled.exempt_container_count(), 2);
    assert!(enabled.last_error.is_none());

    let disabled = handle
        .set_uwp_loopback_exemption(APP_A, false)
        .await
        .unwrap();
    assert!(
        !disabled
            .containers
            .iter()
            .find(|c| c.sid == APP_A)
            .unwrap()
            .exempt
    );
    assert_eq!(disabled.exempt_container_count(), 1);

    let bad = handle
        .set_uwp_loopback_exemption("S-1-5-18", true)
        .await
        .unwrap_err();
    assert_eq!(bad.kind, AppErrorKind::SettingsInvalid);
    assert_eq!(state.lock().unwrap().set_calls, 2);

    let unknown_sid =
        "S-1-15-2-121212121-232323232-343434343-454545454-565656565-676767676-787878787";
    let unknown = handle
        .set_uwp_loopback_exemption(unknown_sid, true)
        .await
        .unwrap_err();
    assert_eq!(unknown.kind, AppErrorKind::SettingsInvalid);
    let s = handle.snapshot().uwp_loopback;
    assert_eq!(s.capability, UwpLoopbackCapability::Available);
    assert!(s.last_error.is_some());
    assert_eq!(s.exempt_container_count(), 1);
    assert_eq!(state.lock().unwrap().set_calls, 3);

    let dbg = format!("{:?}", handle.snapshot().uwp_loopback);
    assert!(!dbg.contains("StoreApp"));
    assert!(!dbg.contains("Display"));
    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn elevation_access_denied_and_transport_failures_map_truthfully() {
    let env = make_env(original_proxy_snapshot(), false);
    let (client, state) = FakeUwpClient::new();
    let opts = actor_options(&env).with_service_client(client);
    let handle = spawn_opts(opts).await;

    state.lock().unwrap().set_error = Some(ServiceErrorCode::ElevationRequired);
    let e1 = handle
        .set_uwp_loopback_exemption(APP_B, true)
        .await
        .unwrap_err();
    assert_eq!(e1.kind, AppErrorKind::SystemProxyFailed);
    assert_eq!(
        handle.snapshot().uwp_loopback.capability,
        UwpLoopbackCapability::ElevationRequired
    );
    assert!(handle.snapshot().uwp_loopback.elevation_required());

    state.lock().unwrap().set_error = Some(ServiceErrorCode::AccessDenied);
    let e2 = handle
        .set_uwp_loopback_exemption(APP_B, true)
        .await
        .unwrap_err();
    assert_eq!(e2.kind, AppErrorKind::SystemProxyFailed);
    assert_eq!(
        handle.snapshot().uwp_loopback.capability,
        UwpLoopbackCapability::AccessDenied
    );

    state.lock().unwrap().set_error = Some(ServiceErrorCode::InvalidRequest);
    let e3 = handle
        .set_uwp_loopback_exemption(APP_B, true)
        .await
        .unwrap_err();
    assert_eq!(e3.kind, AppErrorKind::SettingsInvalid);

    state.lock().unwrap().set_error = None;
    state.lock().unwrap().list_error = true;
    let qerr = handle.query_uwp_loopback_exemptions().await.unwrap_err();
    assert_eq!(qerr.kind, AppErrorKind::ServiceUnavailable);
    assert_eq!(
        handle.snapshot().uwp_loopback.capability,
        UwpLoopbackCapability::Unavailable
    );
    assert!(!handle.snapshot().uwp_loopback.in_flight);
    shutdown_handle(&handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_results_discarded_actor_not_blocked_and_core_gen_change_irrelevant() {
    let env = make_env(original_proxy_snapshot(), true);
    let (client, state) = FakeUwpClient::new();
    state.lock().unwrap().list_delay_ms = 0;
    let opts = actor_options(&env).with_service_client(client);
    let handle = spawn_opts(opts).await;
    let initial = handle.query_uwp_loopback_exemptions().await.unwrap();
    let initial_req_id = initial.last_request_id;

    // Slow first query captures delay 400ms; after h1 started, set delay 0 for h2 so h2 commits first.
    state.lock().unwrap().list_delay_ms = 400;
    let h1 = {
        let h = handle.clone();
        tokio::spawn(async move { h.query_uwp_loopback_exemptions().await })
    };
    tokio::time::sleep(Duration::from_millis(40)).await;
    state.lock().unwrap().list_delay_ms = 0;
    // Change running core generation mid-flight: UWP result must NOT become stale due to core gen.
    env.core.set_running_gen(Uuid::new_v4());
    let q2 = handle.query_uwp_loopback_exemptions().await.unwrap();
    assert_eq!(q2.capability, UwpLoopbackCapability::Available);
    assert_ne!(Some(q2.last_request_id.unwrap()), initial_req_id);
    let r1 = h1.await.unwrap();
    assert_eq!(
        r1.unwrap_err().kind,
        AppErrorKind::SystemProxyFailed,
        "superseded slow query must return stale error"
    );
    assert_eq!(
        handle.snapshot().uwp_loopback.last_request_id,
        q2.last_request_id
    );
    assert!(!handle.snapshot().uwp_loopback.in_flight);

    // While a slow UWP toggle is in flight, actor loop answers other queries immediately.
    state.lock().unwrap().set_delay_ms = 1500;
    let ht = {
        let h = handle.clone();
        tokio::spawn(async move { h.set_uwp_loopback_exemption(APP_B, true).await })
    };
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(handle.snapshot().uwp_loopback.in_flight);
    // Pure in-memory actor-loop query (no filesystem or spawn_blocking variance): if the actor
    // loop were blocked on the 1500 ms UWP future, this probe could not complete before it ends.
    let t_actor = Instant::now();
    let (probe_tx, probe_rx) = tokio::sync::oneshot::channel();
    handle
        .inner
        .query_tx
        .send(crate::actor::ActorQuery::TestProviderReconcile(probe_tx))
        .await
        .unwrap();
    probe_rx.await.unwrap();
    assert!(
        t_actor.elapsed() < Duration::from_millis(800),
        "actor loop must not block on UWP pipe I/O (took {:?})",
        t_actor.elapsed()
    );
    let t_done = ht.await.unwrap().unwrap();
    assert!(
        t_done
            .containers
            .iter()
            .find(|c| c.sid == APP_B)
            .unwrap()
            .exempt
    );
    assert!(!handle.snapshot().uwp_loopback.in_flight);

    shutdown_handle(&handle).await;
}

struct ServiceHostUwpBackend {
    containers: Vec<gpui_proxy_platform::uwp_loopback::AppContainerInfo>,
    exempt: Mutex<Vec<String>>,
}

impl gpui_proxy_platform::uwp_loopback::UwpLoopbackBackend for ServiceHostUwpBackend {
    fn enumerate_app_containers(
        &self,
    ) -> Result<
        Vec<gpui_proxy_platform::uwp_loopback::AppContainerInfo>,
        gpui_proxy_platform::uwp_loopback::UwpLoopbackError,
    > {
        Ok(self.containers.clone())
    }

    fn get_loopback_exemptions(
        &self,
    ) -> Result<Vec<String>, gpui_proxy_platform::uwp_loopback::UwpLoopbackError> {
        Ok(self.exempt.lock().unwrap().clone())
    }

    fn set_loopback_exemptions(
        &self,
        sids: &[String],
    ) -> Result<(), gpui_proxy_platform::uwp_loopback::UwpLoopbackError> {
        *self.exempt.lock().unwrap() = sids.to_vec();
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_service_transport_client_talks_to_real_service_pipe_and_actor() {
    use gpui_proxy_service::{HostOptions, ServiceHost};
    let tmp = tempfile::tempdir().unwrap();
    let resolved_tmp = std::fs::canonicalize(tmp.path()).unwrap();
    let resolved_text = resolved_tmp.to_string_lossy();
    let service_root = match resolved_text.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with(r"UNC\") => std::path::PathBuf::from(rest),
        _ => resolved_tmp,
    };
    let pipe_name = format!(
        r"\\.\pipe\gpui-proxy-app-svc-uwp-{}",
        Uuid::new_v4().simple()
    );
    let sid = gpui_proxy_platform::current_user_sid().unwrap_or_else(|_| "S-1-5-18".to_string());
    let s_opts = HostOptions::for_testing(
        &service_root,
        std::env::current_exe().unwrap(),
        &pipe_name,
        sid,
    );
    let s_host = ServiceHost::open(s_opts).await.unwrap();
    s_host.set_uwp_loopback_backend(Arc::new(ServiceHostUwpBackend {
        containers: vec![
            gpui_proxy_platform::uwp_loopback::AppContainerInfo {
                sid: APP_A.to_string(),
                name: "StoreFamily".to_string(),
                display_name: Some("Store".to_string()),
                capability_flags: 1,
            },
            gpui_proxy_platform::uwp_loopback::AppContainerInfo {
                sid: APP_B.to_string(),
                name: "XboxFamily".to_string(),
                display_name: None,
                capability_flags: 1,
            },
        ],
        exempt: Mutex::new(Vec::new()),
    }));
    let _server = s_host.start_named_pipe_server(&pipe_name, 4).await.unwrap();

    // Seed service journal high-water via raw pipe request with op_seq 5000.
    {
        let client = gpui_proxy_platform::privilege::connect_service_pipe_client_tokio(
            &pipe_name,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let mut client = client;
        let seed_cmd = SetUwpLoopbackCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 5000,
            app_container_sid: APP_A.to_string(),
            enabled: true,
        };
        let seed_req =
            service_ipc::ServiceRequest::new(service_ipc::ServiceCommand::SetUwpLoopback(seed_cmd));
        service_ipc::write_request(&mut client, &seed_req, Duration::from_secs(3))
            .await
            .unwrap();
        let seed_resp = service_ipc::read_response(&mut client, Duration::from_secs(3))
            .await
            .unwrap();
        assert!(seed_resp.error.is_none());
    }

    let transport = ServiceTransport::with_options(ServiceTransportOptions {
        pipe_name: pipe_name.clone(),
        ..ServiceTransportOptions::default()
    })
    .unwrap();
    let client = service_client_from_transport(transport);
    // Verify ServiceClient methods directly on production ServiceTransportClient.
    let direct = client.list_uwp_loopback().await.unwrap();
    assert_eq!(direct.containers.len(), 2);
    assert!(direct.containers.iter().any(|c| c.sid == APP_A && c.exempt));

    let env = make_env(original_proxy_snapshot(), false);
    let opts = actor_options(&env).with_service_client(client);
    let handle = spawn_opts(opts).await;
    // AppActor toggle op_seq is small (1/2), well below server's 5000 high-water; pipe helper
    // reconciles sequence above server watermark and journal replay remains conflict-free.
    let toggled = handle
        .set_uwp_loopback_exemption(APP_B, true)
        .await
        .unwrap();
    assert_eq!(toggled.capability, UwpLoopbackCapability::Available);
    assert!(
        toggled
            .containers
            .iter()
            .any(|c| c.sid == APP_B && c.exempt)
    );
    assert!(
        toggled
            .containers
            .iter()
            .any(|c| c.sid == APP_A && c.exempt)
    );
    assert_eq!(toggled.configured_exempt_sid_count, 2);

    let removed = handle
        .set_uwp_loopback_exemption(APP_A, false)
        .await
        .unwrap();
    assert!(
        !removed
            .containers
            .iter()
            .any(|c| c.sid == APP_A && c.exempt)
    );

    shutdown_handle(&handle).await;
    s_host.shutdown_for_service_stop().await.unwrap();
}
