// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::Ordering;
use std::time::Duration;

use gpui_proxy_platform::privilege::{
    ADMINISTRATORS_SID, AceEntry, AclSnapshot, AclTarget, AclViolation, SYSTEM_SID,
    evaluate_protected_acl, read_path_acl,
};
use service_host::{HostOptions, ServiceHost, service_runtime_acl_policy};
use service_ipc::{
    CoreMethod, OperationState, ServiceCommand, ServiceCoreState, ServiceErrorCode, ServiceRequest,
    ServiceResult, ServiceStatus,
};
use uuid::Uuid;

mod common;
use common::{
    PipeTestClient, basic_semantic_yaml, core_req_cmd, core_snapshot, free_ports, start_cmd,
    subscribe_cmd, test_sid, unique_pipe_name,
};

fn real_loopback_opts(dir: &std::path::Path, pipe: &str) -> HostOptions {
    let core = common::workspace_core_path().unwrap();
    let mut o = HostOptions::for_testing(dir, core, pipe, test_sid()).with_force_tun(false);
    o.startup_timeout = Duration::from_secs(12);
    o.verify_timeout = Duration::from_secs(6);
    o
}

#[test]
fn strict_owner_policy_rejects_user_owned_objects_and_core() {
    let policy = service_runtime_acl_policy();
    assert!(policy.require_admin_owner);
    assert!(policy.require_protected_dacl);

    let user_sid = "S-1-5-21-1000-2000-3000-1005";
    let mut snap = AclSnapshot {
        owner_sid: Some(user_sid.to_string()),
        dacl_present: true,
        dacl_protected: true,
        dacl_defaulted: false,
        entries: vec![
            AceEntry::allowed(SYSTEM_SID, 0x001F_FFFF),
            AceEntry::allowed(ADMINISTRATORS_SID, 0x001F_FFFF),
        ],
    };
    for target in [AclTarget::Directory, AclTarget::File] {
        assert!(matches!(
            evaluate_protected_acl(&snap, policy, target),
            Err(AclViolation::UntrustedOwner { .. })
        ));
    }

    // Even with Administrators/SYSTEM-only DACL, user ownership retains implicit WRITE_DAC.
    let tmp = tempfile::tempdir().unwrap();
    let real_snap = read_path_acl(tmp.path()).unwrap();
    if let Some(owner) = real_snap.owner_sid.as_deref()
        && !owner.eq_ignore_ascii_case(ADMINISTRATORS_SID)
        && !owner.eq_ignore_ascii_case(SYSTEM_SID)
    {
        assert!(matches!(
            evaluate_protected_acl(&real_snap, policy, AclTarget::Directory),
            Err(AclViolation::UntrustedOwner { .. })
        ));
        // Production runtime dir preparation under strict ACL validation rejects user-owned temp root.
        let core_copy = tmp.path().join("mihomo.exe");
        std::fs::copy(common::workspace_core_path().unwrap(), &core_copy).unwrap();
        let opts =
            HostOptions::for_testing(tmp.path(), &core_copy, unique_pipe_name("own"), test_sid())
                .with_enforce_binary_boundary(true)
                .with_enforce_acl(true);
        assert!(opts.verify_runtime_core_boundary().is_err());
    }

    // Trusted owner accepted; untrusted write ACE rejected even with trusted owner.
    snap.owner_sid = Some(SYSTEM_SID.to_string());
    assert!(evaluate_protected_acl(&snap, policy, AclTarget::Directory).is_ok());
    snap.entries.push(AceEntry::allowed(user_sid, 0x0000_0002));
    assert!(evaluate_protected_acl(&snap, policy, AclTarget::Directory).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_subscription_finishes_failed_journal_and_allows_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = real_loopback_opts(tmp.path(), &unique_pipe_name("subfail"));
    let pipe_name = opts.pipe_name.clone();
    let hooks = opts.fault_hooks.clone();
    let host = ServiceHost::open(opts).await.unwrap();
    let pipe = host.start_named_pipe_server(&pipe_name, 4).await.unwrap();
    let mut client = PipeTestClient::connect(&pipe_name).await.unwrap();

    // 1. Subscribe while core is stopped -> error + journal Failed (never InProgress).
    let sub_op = Uuid::new_v4();
    let stopped_target_gen = Uuid::new_v4();
    let failed = client
        .call(subscribe_cmd(sub_op, 1, stopped_target_gen))
        .await;
    let code = failed.error.as_ref().map(|e| e.code);
    assert!(code.is_some(), "subscribe on stopped core fails");

    let rep = host.operation_status(sub_op).await;
    assert_eq!(
        rep.state,
        OperationState::Failed,
        "failed subscribe terminal state"
    );
    assert!(rep.error.is_some() && rep.result.is_none());
    assert!(
        host.status().last_completed_op_seq >= 1,
        "last_completed advanced"
    );

    // Same-ID same-hash retry replays recorded error, not InProgress and not new execution.
    let again = client
        .call(subscribe_cmd(sub_op, 1, stopped_target_gen))
        .await;
    assert_eq!(again.error.as_ref().map(|e| e.code), code);
    assert!(again.result.is_none());
    let rep2 = host.operation_status(sub_op).await;
    assert_eq!(rep2.state, OperationState::Failed);
    assert_eq!(
        host.status().last_completed_op_seq,
        host.status().highest_received_op_seq
    );

    // 2. Start real core and inject WS-open failure -> also Failed in journal.
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);
    let started = client
        .call(start_cmd(
            Uuid::new_v4(),
            2,
            &basic_semantic_yaml(),
            "p",
            "r",
            1,
            snap,
        ))
        .await
        .into_result()
        .unwrap();
    let core_gen = match started {
        ServiceResult::StartCore(r) => r.core_generation,
        _ => unreachable!(),
    };

    hooks.fail_ws_open_attempts.store(1, Ordering::SeqCst);
    let ws_op = Uuid::new_v4();
    let ws_failed = client.call(subscribe_cmd(ws_op, 3, core_gen)).await;
    assert!(
        ws_failed.error.is_some(),
        "injected WS-open failure returned error"
    );
    assert_eq!(
        host.operation_status(ws_op).await.state,
        OperationState::Failed
    );

    // Retry with a new operation ID after injected failure cleared succeeds cleanly.
    let retry_ok = client
        .call(subscribe_cmd(Uuid::new_v4(), 4, core_gen))
        .await
        .into_result()
        .expect("retry after WS failure succeeds");
    assert!(matches!(retry_ok, ServiceResult::SubscribeEvents(_)));

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_write_failure_surfaces_reconciliation_and_terminal_marker() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let pipe_name = unique_pipe_name("compfail");
    let opts = real_loopback_opts(&dir, &pipe_name);
    let hooks = opts.fault_hooks.clone();
    let host = ServiceHost::open(opts).await.unwrap();

    // One-shot completion disk write failure: side effect runs, caller must NOT get hidden success.
    let started = host
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "p",
            "r",
            1,
            core_snapshot(19080, 19081),
        )))
        .await
        .into_result()
        .expect("initial start ok");
    let g = match started {
        ServiceResult::StartCore(r) => r.core_generation,
        _ => unreachable!(),
    };

    hooks
        .fail_journal_completion_writes
        .store(1, Ordering::SeqCst);
    let op_one = Uuid::new_v4();
    let resp = host
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: op_one,
            op_seq: 2,
        }))
        .await;
    assert!(
        resp.result.is_none(),
        "completion persistence failure must not return hidden success result"
    );
    let err = resp.error.expect("reconciliation error envelope");
    assert_eq!(err.code, ServiceErrorCode::Internal);
    assert!(err.status.is_some());
    assert_eq!(
        host.operation_status(op_one).await.state,
        OperationState::Failed
    );
    assert!(host.status().last_completed_op_seq >= 2);

    // Same-ID retry replays recorded terminal Failed reconciliation error.
    let replay = host
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: op_one,
            op_seq: 2,
        }))
        .await;
    assert_eq!(
        replay.error.map(|e| e.code),
        Some(ServiceErrorCode::Internal)
    );

    // Inner finish failure hook: Failed record persisted after one-shot failure.
    hooks.fail_journal_finishes.store(1, Ordering::SeqCst);
    let op_two = Uuid::new_v4();
    let r2 = host
        .handle_request(ServiceRequest::new(ServiceCommand::StopCore {
            operation_id: op_two,
            op_seq: 3,
        }))
        .await;
    assert!(r2.error.is_some() && r2.result.is_none());
    assert_eq!(
        host.operation_status(op_two).await.state,
        OperationState::Failed
    );

    // Double failure (initial completion finish fails AND follow-up marker persistence fails):
    // still never hidden success, status.last_error exposes persistence failure; after reopen it recovers to Interrupted.
    let pipe = host.start_named_pipe_server(&pipe_name, 4).await.unwrap();
    let mut client = PipeTestClient::connect(&pipe_name).await.unwrap();
    let op_three = Uuid::new_v4();
    hooks.fail_journal_finishes.store(2, Ordering::SeqCst);
    let _ = g;
    let op_three_req = core_req_cmd(
        op_three,
        4,
        Uuid::new_v4(),
        CoreMethod::Get,
        "/version",
        "",
        None,
    );
    let r3 = client.call(op_three_req).await;
    assert!(
        r3.error.is_some() && r3.result.is_none(),
        "persistent completion failure surfaces error"
    );
    assert!(
        host.status().last_error.is_some(),
        "status.last_error exposes persistence failure"
    );

    pipe.shutdown().await;
    host.shutdown_for_service_stop().await.unwrap();
    // Reopen host from same dir -> InProgress left by double persistence failure reconciles to Interrupted.
    let host2 = ServiceHost::open(real_loopback_opts(&dir, &unique_pipe_name("compfail2")))
        .await
        .unwrap();
    assert_eq!(
        host2.operation_status(op_three).await.state,
        OperationState::Interrupted
    );
    host2.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exhausted_manual_restart_publishes_terminal_crashed_and_clears_desired() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let mut opts = real_loopback_opts(&dir, &unique_pipe_name("rexhaust"));
    opts.max_port_attempts = 3;
    let hooks = opts.fault_hooks.clone();
    let host = ServiceHost::open(opts).await.unwrap();

    let ports = free_ports(2);
    let started = host
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "p",
            "r",
            1,
            core_snapshot(ports[0], ports[1]),
        )))
        .await
        .into_result()
        .expect("start ok");
    assert!(matches!(started, ServiceResult::StartCore(_)));
    let old_pid = host.status().pid.unwrap();
    assert!(host.desired_running());

    // Exhaust every LKG launch attempt via fault hook.
    hooks.fail_lkg_launch_attempts.store(20, Ordering::SeqCst);
    let res = host
        .handle_request(ServiceRequest::new(ServiceCommand::RestartCore {
            operation_id: Uuid::new_v4(),
            op_seq: 2,
        }))
        .await;
    assert!(res.error.is_some() && res.result.is_none());

    for check in 0..2 {
        let st = host.status();
        assert_eq!(
            st.state,
            ServiceCoreState::Crashed,
            "terminal Crashed after restart exhaustion"
        );
        assert!(st.last_error.as_deref().is_some_and(|e| !e.is_empty()));
        assert!(!st.desired_running, "desired_running false in status");
        assert!(!host.desired_running(), "desired_running false persisted");
        assert!(st.pid.is_none() && st.core_generation.is_none());
        assert!(
            !common::process_is_running(old_pid),
            "old core not running and no replacement spawned"
        );
        if check == 0 {
            tokio::time::sleep(Duration::from_millis(800)).await;
        }
    }
    host.shutdown_for_service_stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lkg_recovery_ignores_corrupted_semantic_and_fails_closed_on_tampered_final() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let ports = free_ports(2);
    let snap = core_snapshot(ports[0], ports[1]);

    let host1 = ServiceHost::open(real_loopback_opts(&dir, &unique_pipe_name("lkg-orig")))
        .await
        .unwrap();
    let started = host1
        .handle_request(ServiceRequest::new(start_cmd(
            Uuid::new_v4(),
            1,
            &basic_semantic_yaml(),
            "p",
            "r1",
            1,
            snap.clone(),
        )))
        .await
        .into_result()
        .unwrap();
    let (g1, c1) = match started {
        ServiceResult::StartCore(r) => (r.core_generation, r.config_generation),
        _ => unreachable!(),
    };
    let orig_sha = host1.status().active_config_sha256.clone().unwrap();
    host1.shutdown_for_service_stop().await.unwrap();
    assert!(host1.desired_running());

    // Corrupt semantic candidate file with a DIFFERENT parseable config (and group name).
    let cand_file = dir
        .join("runtime")
        .join("candidates")
        .join(format!("{c1}.yaml"));
    assert!(cand_file.exists());
    std::fs::write(
        &cand_file,
        "proxy-groups:\n  - name: CorruptedGroup\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,CorruptedGroup\n",
    )
    .unwrap();

    let host2 = ServiceHost::open(real_loopback_opts(&dir, &unique_pipe_name("lkg-rec")))
        .await
        .unwrap();
    let st2 = host2.status();
    assert_eq!(
        st2.state,
        ServiceCoreState::Running,
        "recovery from active final succeeded: {:?}",
        st2.last_error
    );
    assert_eq!(st2.active_config_generation, Some(c1));
    assert_eq!(st2.active_config_sha256.as_deref(), Some(orig_sha.as_str()));

    let g2 = st2.core_generation.unwrap();
    let proxies = host2
        .handle_request(ServiceRequest::new(core_req_cmd(
            Uuid::new_v4(),
            2,
            g2,
            CoreMethod::Get,
            "/proxies",
            "",
            None,
        )))
        .await
        .into_result()
        .unwrap();
    match proxies {
        ServiceResult::CoreRequest(r) => {
            let text = r.body.unwrap().to_string();
            assert!(
                text.contains("SelectGroup"),
                "committed LKG group running: {text}"
            );
            assert!(
                !text.contains("CorruptedGroup"),
                "corrupted semantic group must NOT run"
            );
        }
        _ => panic!(),
    }
    host2.shutdown_for_service_stop().await.unwrap();

    // Now also tamper with the committed final generation file bytes -> fail closed (no launch).
    let gen_file = dir
        .join("runtime")
        .join("generations")
        .join(format!("{c1}.yaml"));
    let mut tampered = std::fs::read_to_string(&gen_file).unwrap();
    tampered = tampered.replace("SelectGroup", "TamperedGroup");
    std::fs::write(&gen_file, tampered).unwrap();

    let host3 = ServiceHost::open(real_loopback_opts(&dir, &unique_pipe_name("lkg-tamper")))
        .await
        .unwrap();
    let st3: ServiceStatus = host3.status();
    assert_ne!(
        st3.state,
        ServiceCoreState::Running,
        "tampered active final must fail closed"
    );
    assert!(st3.pid.is_none(), "no child spawned from tampered final");
    assert!(!host3.desired_running());
    host3.shutdown_for_service_stop().await.unwrap();
    let _ = g1;
}
