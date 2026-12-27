//! Service-side handlers for selective UWP AppContainer loopback exemptions.
//!
//! Authentication and authorization: pipe requests reach [`crate::ServiceHost`] dispatch only after
//! `pipe::auth::verify_pipe_client_sid` has verified the connected client token SID (pipe DACL plus
//! authorized user SID / Administrators / SYSTEM allowlist) before reading the JSON body. All
//! mutation operations additionally pass through the shared persisted `OperationJournal`
//! admission (`operation_id`, non-zero `op_seq`, request SHA-256 hash) so replays return the stored
//! result without re-applying and conflicting or stale sequences fail closed.
//!
//! State isolation: operations touch only `NetworkIsolation*` host state through the injected
//! [`UwpLoopbackBackend`] seam, never HKCU or per-user registry keys, never expose the core secret,
//! never acquire the core lifecycle `config_lock` and never require a `core_generation`. A dedicated
//! `uwp_lock` serializes read-modify-write sequences and lists against each other inside this service.
//! The guard is moved into the blocking worker closure so that even if the caller-facing timeout
//! fires, the mutex is held until the underlying Win32 sequence actually returns.

use std::sync::Arc;
use std::time::Duration;

use gpui_proxy_platform::uwp_loopback::{
    UwpLoopbackBackend, UwpLoopbackError, is_current_process_elevated, list_app_container_loopback,
    set_app_container_loopback_exemption,
};
use service_ipc::{
    ListUwpLoopbackResult, ServiceError, ServiceErrorCode, ServiceResult, SetUwpLoopbackCommand,
    SetUwpLoopbackResult, UwpLoopbackContainer,
};
use tokio::sync::OwnedMutexGuard;

use crate::host::ServiceHost;

pub const UWP_LIST_TIMEOUT: Duration = Duration::from_secs(8);
pub const UWP_SET_TIMEOUT: Duration = Duration::from_secs(8);

fn map_platform_error(err: UwpLoopbackError) -> ServiceError {
    match err {
        UwpLoopbackError::InvalidTargetSid => ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            "app_container_sid is not a valid AppContainer SID",
        ),
        UwpLoopbackError::ContainerNotFound => ServiceError::new(
            ServiceErrorCode::UwpContainerNotFound,
            "AppContainer SID is not present in fresh enumeration; refusing arbitrary SID write",
        ),
        UwpLoopbackError::AccessDenied => ServiceError::new(
            ServiceErrorCode::AccessDenied,
            "loopback exemption configuration was denied by Windows",
        ),
        UwpLoopbackError::ElevationRequired => ServiceError::new(
            ServiceErrorCode::ElevationRequired,
            "loopback exemption configuration requires elevated privileges",
        ),
        other => ServiceError::new(ServiceErrorCode::Internal, other.to_string()),
    }
}

fn to_wire_container(
    c: gpui_proxy_platform::uwp_loopback::AppContainerLoopback,
) -> UwpLoopbackContainer {
    UwpLoopbackContainer {
        sid: c.sid,
        name: c.name,
        display_name: c.display_name,
        exempt: c.exempt,
        capability_flags: c.capability_flags,
    }
}

/// Synchronous bounded list handler (runs on a blocking worker in async contexts).
pub fn run_list_uwp_loopback(
    backend: &dyn UwpLoopbackBackend,
) -> Result<ListUwpLoopbackResult, ServiceError> {
    let list = list_app_container_loopback(backend).map_err(map_platform_error)?;
    let result = ListUwpLoopbackResult {
        containers: list.containers.into_iter().map(to_wire_container).collect(),
        configured_exempt_sid_count: list.configured_exempt_sid_count,
        elevated: is_current_process_elevated(),
    };
    result.validate()?;
    Ok(result)
}

/// Synchronous selective read-modify-write handler with readback verification.
pub fn run_set_uwp_loopback(
    backend: &dyn UwpLoopbackBackend,
    cmd: &SetUwpLoopbackCommand,
) -> Result<SetUwpLoopbackResult, ServiceError> {
    cmd.validate()?;
    let mutation =
        set_app_container_loopback_exemption(backend, &cmd.app_container_sid, cmd.enabled)
            .map_err(map_platform_error)?;
    let result = SetUwpLoopbackResult {
        container: to_wire_container(mutation.container),
        configured_exempt_sid_count: mutation.configured_exempt_sid_count,
    };
    result.validate()?;
    Ok(result)
}

async fn run_blocking_with_uwp_lock<T, F>(
    host: &ServiceHost,
    timeout: Duration,
    f: F,
) -> Result<T, ServiceError>
where
    T: Send + 'static,
    F: FnOnce(Arc<dyn UwpLoopbackBackend>) -> Result<T, ServiceError> + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let lock_fut = host.uwp_serialization_lock().lock_owned();
    let guard: OwnedMutexGuard<()> =
        tokio::time::timeout_at(deadline, lock_fut)
            .await
            .map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::Timeout,
                    "timed out waiting for UWP loopback operation slot",
                )
            })?;
    let backend = host.uwp_loopback_backend_snapshot();
    let join = tokio::task::spawn_blocking(move || {
        // Guard is held by this blocking worker until `f` returns, even if caller times out.
        let _guard = guard;
        f(backend)
    });
    match tokio::time::timeout_at(deadline, join).await {
        Ok(Ok(Ok(value))) => Ok(value),
        Ok(Ok(Err(e))) => Err(e),
        Ok(Err(_join_err)) => Err(ServiceError::new(
            ServiceErrorCode::Internal,
            "UWP loopback worker task failed unexpectedly",
        )),
        Err(_) => Err(ServiceError::new(
            ServiceErrorCode::Timeout,
            "UWP loopback operation timed out before verified completion",
        )),
    }
}

pub(crate) async fn execute_list_uwp_loopback(
    host: &ServiceHost,
) -> Result<ServiceResult, ServiceError> {
    let r = run_blocking_with_uwp_lock(host, UWP_LIST_TIMEOUT, |backend| {
        run_list_uwp_loopback(&*backend)
    })
    .await?;
    Ok(ServiceResult::ListUwpLoopback(r))
}

pub(crate) async fn execute_set_uwp_loopback(
    host: &ServiceHost,
    cmd: &SetUwpLoopbackCommand,
) -> Result<ServiceResult, ServiceError> {
    cmd.validate()?;
    let cmd_c = cmd.clone();
    let r = run_blocking_with_uwp_lock(host, UWP_SET_TIMEOUT, move |backend| {
        run_set_uwp_loopback(&*backend, &cmd_c)
    })
    .await?;
    Ok(ServiceResult::SetUwpLoopback(r))
}

#[cfg(test)]
pub(crate) async fn execute_set_uwp_with_timeout(
    host: &ServiceHost,
    cmd: &SetUwpLoopbackCommand,
    timeout: Duration,
) -> Result<ServiceResult, ServiceError> {
    cmd.validate()?;
    let cmd_c = cmd.clone();
    let r = run_blocking_with_uwp_lock(host, timeout, move |backend| {
        run_set_uwp_loopback(&*backend, &cmd_c)
    })
    .await?;
    Ok(ServiceResult::SetUwpLoopback(r))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use gpui_proxy_platform::uwp_loopback::{AppContainerInfo, UwpLoopbackError};
    use std::sync::Mutex;

    pub(crate) const APP_A: &str =
        "S-1-15-2-101010101-202020202-303030303-404040404-505050505-606060606-707070707";
    pub(crate) const APP_B: &str =
        "S-1-15-2-111111111-222222222-333333333-444444444-555555555-666666666-777777777";
    pub(crate) const UNRELATED: &str =
        "S-1-15-2-999999999-888888888-777777777-666666666-555555555-444444444-333333333";

    pub(crate) struct MockState {
        pub(crate) exempt: Vec<String>,
        pub(crate) set_calls: usize,
        pub(crate) last_set: Vec<String>,
        pub(crate) fail_set: Option<UwpLoopbackError>,
    }

    pub(crate) struct MockLoopbackBackend {
        pub(crate) containers: Vec<AppContainerInfo>,
        pub(crate) state: Mutex<MockState>,
    }

    impl MockLoopbackBackend {
        pub(crate) fn new() -> Self {
            Self {
                containers: vec![
                    AppContainerInfo {
                        sid: APP_A.to_string(),
                        name: "Microsoft.WindowsStore_8wekyb3d8bbwe".to_string(),
                        display_name: Some("Microsoft Store".to_string()),
                        capability_flags: 1,
                    },
                    AppContainerInfo {
                        sid: APP_B.to_string(),
                        name: "Microsoft.XboxApp_8wekyb3d8bbwe".to_string(),
                        display_name: Some("Xbox".to_string()),
                        capability_flags: 3,
                    },
                ],
                state: Mutex::new(MockState {
                    exempt: vec![UNRELATED.to_string(), APP_A.to_string()],
                    set_calls: 0,
                    last_set: Vec::new(),
                    fail_set: None,
                }),
            }
        }

        pub(crate) fn set_call_count(&self) -> usize {
            self.state.lock().unwrap().set_calls
        }

        pub(crate) fn exempt_now(&self) -> Vec<String> {
            self.state.lock().unwrap().exempt.clone()
        }
    }

    impl UwpLoopbackBackend for MockLoopbackBackend {
        fn enumerate_app_containers(&self) -> Result<Vec<AppContainerInfo>, UwpLoopbackError> {
            Ok(self.containers.clone())
        }

        fn get_loopback_exemptions(&self) -> Result<Vec<String>, UwpLoopbackError> {
            Ok(self.exempt_now())
        }

        fn set_loopback_exemptions(&self, sids: &[String]) -> Result<(), UwpLoopbackError> {
            let mut st = self.state.lock().unwrap();
            st.set_calls += 1;
            if let Some(ref err) = st.fail_set {
                return Err(err.clone());
            }
            st.last_set = sids.to_vec();
            st.exempt = sids.to_vec();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_uwp_helpers::{open_uwp_test_host, sample_set_cmd};
    use service_ipc::{ServiceCommand, ServiceRequest};
    use test_support::{APP_A, APP_B, MockLoopbackBackend, UNRELATED};
    use uuid::Uuid;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn list_and_set_via_host_are_selective_journal_safe_and_redacted() {
        let (_tmp, host) = crate::test_uwp_helpers::open_uwp_test_host("list-set").await;
        let mock = Arc::new(MockLoopbackBackend::new());
        host.set_uwp_loopback_backend(mock.clone());

        let before_status = host.status();
        assert_eq!(before_status.state, service_ipc::ServiceCoreState::Stopped);

        let list_req = ServiceRequest::new(ServiceCommand::ListUwpLoopback { operation_id: None });
        let list_resp = host.handle_request(list_req).await;
        let list_env_dbg = format!("{list_resp:?}");
        assert!(!list_env_dbg.contains("Microsoft.WindowsStore_8wekyb3d8bbwe"));
        assert!(!list_env_dbg.contains("Microsoft Store"));
        let Some(ServiceResult::ListUwpLoopback(list)) = list_resp.result else {
            panic!("expected ListUwpLoopback result: {list_resp:?}");
        };
        assert_eq!(list.containers.len(), 2);
        assert!(list.containers[0].exempt);
        assert!(!list.containers[1].exempt);
        assert_eq!(list.configured_exempt_sid_count, 2);
        assert_eq!(
            list.elevated,
            gpui_proxy_platform::uwp_loopback::is_current_process_elevated()
        );

        let cmd = sample_set_cmd(1, APP_B, true);
        let op_id = cmd.operation_id;
        let req = ServiceRequest::new(ServiceCommand::SetUwpLoopback(cmd));
        let resp1 = host.handle_request(req.clone()).await;
        assert_eq!(resp1.operation_id, Some(op_id));
        assert_eq!(resp1.op_seq, Some(1));
        let Some(ServiceResult::SetUwpLoopback(res1)) = resp1.result.clone() else {
            panic!("expected SetUwpLoopback result");
        };
        assert!(res1.container.exempt);
        assert_eq!(res1.container.sid, APP_B);
        assert_eq!(res1.configured_exempt_sid_count, 3);
        assert_eq!(mock.set_call_count(), 1);

        // Exact replay returns stored result without a second backend set.
        let replay = host.handle_request(req).await;
        assert_eq!(replay.result, Some(ServiceResult::SetUwpLoopback(res1)));
        assert_eq!(mock.set_call_count(), 1);

        // Same operation_id with different payload is an IdempotencyConflict, never applied.
        let mut conflict_cmd = sample_set_cmd(2, APP_B, false);
        conflict_cmd.operation_id = op_id;
        let conflict = host
            .handle_request(ServiceRequest::new(ServiceCommand::SetUwpLoopback(
                conflict_cmd,
            )))
            .await;
        assert_eq!(
            conflict.error.map(|e| e.code),
            Some(ServiceErrorCode::IdempotencyConflict)
        );
        assert_eq!(mock.set_call_count(), 1);

        // Stale op_seq on a new operation_id is rejected by high-water admission.
        let stale = host
            .handle_request(ServiceRequest::new(ServiceCommand::SetUwpLoopback(
                sample_set_cmd(1, APP_B, false),
            )))
            .await;
        assert_eq!(
            stale.error.map(|e| e.code),
            Some(ServiceErrorCode::StaleOperation)
        );
        assert_eq!(mock.set_call_count(), 1);

        let status = host.status();
        assert_eq!(status.state, service_ipc::ServiceCoreState::Stopped);
        assert_eq!(status.core_generation, None);
        let after_list = host
            .handle_request(ServiceRequest::new(ServiceCommand::ListUwpLoopback {
                operation_id: None,
            }))
            .await;
        let Some(ServiceResult::ListUwpLoopback(l2)) = after_list.result else {
            panic!("expected list result");
        };
        assert_eq!(l2.containers.len(), 2);
        assert!(l2.containers.iter().all(|c| c.exempt));
        assert!(mock.exempt_now().contains(&UNRELATED.to_string()));
        assert!(mock.exempt_now().contains(&APP_A.to_string()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn validation_unknown_sid_and_backend_failures_are_truthful() {
        let (_tmp, host) = open_uwp_test_host("errors").await;
        let mock = Arc::new(MockLoopbackBackend::new());
        host.set_uwp_loopback_backend(mock.clone());

        let bad_req = ServiceRequest::new(ServiceCommand::SetUwpLoopback(SetUwpLoopbackCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 1,
            app_container_sid: "S-1-5-18".to_string(),
            enabled: true,
        }));
        assert!(bad_req.validate().is_err());
        let resp_bad = host.handle_request(bad_req).await;
        assert_eq!(
            resp_bad.error.map(|e| e.code),
            Some(ServiceErrorCode::InvalidRequest)
        );

        let unknown_sid =
            "S-1-15-2-121212121-232323232-343434343-454545454-565656565-676767676-787878787";
        let unknown_resp = host
            .handle_request(ServiceRequest::new(ServiceCommand::SetUwpLoopback(
                sample_set_cmd(2, unknown_sid, true),
            )))
            .await;
        assert_eq!(
            unknown_resp.error.map(|e| e.code),
            Some(ServiceErrorCode::UwpContainerNotFound)
        );

        for (seq, (p_err, expected_code)) in [
            (
                UwpLoopbackError::AccessDenied,
                ServiceErrorCode::AccessDenied,
            ),
            (
                UwpLoopbackError::ElevationRequired,
                ServiceErrorCode::ElevationRequired,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            mock.state.lock().unwrap().fail_set = Some(p_err);
            let r = host
                .handle_request(ServiceRequest::new(ServiceCommand::SetUwpLoopback(
                    sample_set_cmd(3 + seq as u64, APP_B, true),
                )))
                .await;
            assert_eq!(r.error.as_ref().map(|e| e.code), Some(expected_code));
        }
        assert_eq!(mock.set_call_count(), 2);
        assert!(mock.exempt_now().contains(&APP_A.to_string()));
        assert!(!mock.exempt_now().contains(&APP_B.to_string()));
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;
    use gpui_proxy_platform::uwp_loopback::AppContainerInfo;
    use std::sync::{Condvar, Mutex, mpsc};

    const APP_A: &str =
        "S-1-15-2-101010101-202020202-303030303-404040404-505050505-606060606-707070707";
    const APP_B: &str =
        "S-1-15-2-111111111-222222222-333333333-444444444-555555555-666666666-777777777";

    struct BlockingMock {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        gate: (Mutex<bool>, Condvar),
        containers: Vec<AppContainerInfo>,
        exempt: Mutex<Vec<String>>,
    }

    impl UwpLoopbackBackend for BlockingMock {
        fn enumerate_app_containers(&self) -> Result<Vec<AppContainerInfo>, UwpLoopbackError> {
            Ok(self.containers.clone())
        }
        fn get_loopback_exemptions(&self) -> Result<Vec<String>, UwpLoopbackError> {
            Ok(self.exempt.lock().unwrap().clone())
        }
        fn set_loopback_exemptions(&self, sids: &[String]) -> Result<(), UwpLoopbackError> {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
                let mut released = self.gate.0.lock().unwrap();
                while !*released {
                    released = self.gate.1.wait(released).unwrap();
                }
            }
            *self.exempt.lock().unwrap() = sids.to_vec();
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timed_out_write_keeps_uwp_mutex_until_worker_finishes() {
        let (_tmp, host) = crate::test_uwp_helpers::open_uwp_test_host("timeout-lock").await;
        let (tx, rx) = mpsc::channel();
        let mock = Arc::new(BlockingMock {
            entered_tx: Mutex::new(Some(tx)),
            gate: (Mutex::new(false), Condvar::new()),
            containers: vec![
                AppContainerInfo {
                    sid: APP_A.to_string(),
                    name: "A".to_string(),
                    display_name: None,
                    capability_flags: 1,
                },
                AppContainerInfo {
                    sid: APP_B.to_string(),
                    name: "B".to_string(),
                    display_name: None,
                    capability_flags: 1,
                },
            ],
            exempt: Mutex::new(vec![APP_B.to_string()]),
        });
        host.set_uwp_loopback_backend(mock.clone());

        let cmd_a = SetUwpLoopbackCommand {
            operation_id: uuid::Uuid::new_v4(),
            op_seq: 1,
            app_container_sid: APP_A.to_string(),
            enabled: true,
        };
        let h1 = {
            let host = host.clone();
            tokio::spawn(async move {
                execute_set_uwp_with_timeout(&host, &cmd_a, Duration::from_millis(300)).await
            })
        };
        let entered =
            tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(3)).is_ok())
                .await
                .unwrap();
        assert!(entered);
        assert_eq!(
            h1.await.unwrap().unwrap_err().code,
            ServiceErrorCode::Timeout
        );

        let cmd_b = SetUwpLoopbackCommand {
            operation_id: uuid::Uuid::new_v4(),
            op_seq: 2,
            app_container_sid: APP_B.to_string(),
            enabled: false,
        };
        let res2 = execute_set_uwp_with_timeout(&host, &cmd_b, Duration::from_millis(80)).await;
        assert_eq!(res2.unwrap_err().code, ServiceErrorCode::Timeout);

        *mock.gate.0.lock().unwrap() = true;
        mock.gate.1.notify_all();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if mock.exempt.lock().unwrap().contains(&APP_A.to_string()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(mock.exempt.lock().unwrap().contains(&APP_B.to_string()));
        host.shutdown_for_service_stop().await.unwrap();
    }
}
