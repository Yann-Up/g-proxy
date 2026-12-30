use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_manager::settings::{CoreSettingsSnapshot, SettingsStore};
use core_manager::transaction::{
    CommittedMetadata as LocalCommittedMetadata, RuntimeState, RuntimeStore,
};
use service_ipc::{PendingOperation, ServiceCoreState};
use subscription::profile::ProfileStore;
use uuid::Uuid;

use super::harness::{base_options, fixture_env, seed_profile};
use crate::streams::StreamsRuntime;
use crate::{AppActor, AppActorHandle, AppErrorKind, AppPaths, ProxyMode, SettingsPatch};

struct ServiceTunEnv {
    _tmp: tempfile::TempDir,
    paths: AppPaths,
    handle: AppActorHandle,
    sim: Arc<Mutex<super::harness::ServiceSim>>,
    pid: Option<String>,
}

fn disk_filter(paths: &AppPaths) -> Vec<String> {
    SettingsStore::from_paths(paths.clone())
        .load()
        .unwrap()
        .custom_fake_ip_filter
}

fn write_local_trap_lkg(paths: &AppPaths, tag: &str) {
    RuntimeStore::from_paths(paths.clone())
        .save_state(&RuntimeState {
            active_config_generation: Some(format!("local-trap-{tag}-cfg")),
            committed_metadata: Some(LocalCommittedMetadata {
                operation_id: Uuid::new_v4().to_string(),
                op_seq: 999,
                profile_id: None,
                source_revision: None,
                settings_revision: 999,
                core_settings_snapshot: CoreSettingsSnapshot {
                    mixed_port: 17781,
                    controller_port: 17782,
                    tun_strict_route: false,
                    custom_fake_ip_filter: vec![format!("local.lkg.{tag}.trap.example")],
                    upstream_dns: vec![],
                    ..Default::default()
                },
                actual_mixed_port: 17781,
                actual_controller_port: 17782,
                merge_hash: None,
            }),
            ..Default::default()
        })
        .unwrap();
}

async fn spawn_service_tun_env(
    with_profile: bool,
    baseline_filter: &str,
    trap_tag: Option<&str>,
) -> ServiceTunEnv {
    let (tmp, paths, world, local, service, sim) = fixture_env();
    let pid = if with_profile {
        Some(seed_profile(&paths).0)
    } else {
        None
    };
    let opts = base_options(&paths, &local, &service, &world);
    let handle =
        AppActor::spawn_with_tokio_handle(tokio::runtime::Handle::current(), opts).unwrap();
    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(
        handle.snapshot().active_host,
        crate::host_switch::HostKind::Service
    );
    if let Some(expected_pid) = pid.as_deref() {
        assert_eq!(
            handle.snapshot().profiles.active_profile_id.as_deref(),
            Some(expected_pid)
        );
    }
    assert!(handle.snapshot().core.is_running());

    handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(false),
            dns_ipv6: Some(false),
            dns_enhanced_mode: Some("fake-ip".into()),
            custom_fake_ip_filter: Some(vec![baseline_filter.to_string()]),
            upstream_dns: Some(vec!["223.5.5.5".into()]),
            ..Default::default()
        })
        .await
        .unwrap();

    if let Some(tag) = trap_tag {
        write_local_trap_lkg(&paths, tag);
    }

    ServiceTunEnv {
        _tmp: tmp,
        paths,
        handle,
        sim,
        pid,
    }
}

async fn induce_after_commit_timeout(
    env: &ServiceTunEnv,
    baseline_filter: &str,
    candidate_filter: &str,
) -> String {
    {
        let mut s = env.sim.lock().unwrap();
        s.unreachable = true;
        s.apply_timeout_after_commit = true;
    }
    let err = env
        .handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(true),
            custom_fake_ip_filter: Some(vec![candidate_filter.to_string()]),
            upstream_dns: Some(vec!["https://doh.pub/dns-query".into()]),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_ne!(err.kind, AppErrorKind::CoreConfigRejected);
    assert!(env.handle.snapshot().settings.apply_outcome_unknown);
    assert_eq!(
        disk_filter(&env.paths),
        vec![baseline_filter.to_string()],
        "unverifiable timeout leaves uncommitted candidate out of settings.json"
    );
    candidate_filter.to_string()
}

async fn induce_timeout_with_old_committed_and_pending(
    env: &ServiceTunEnv,
    baseline_filter: &str,
    old_committed_filter: &str,
    pending_filter: &str,
) {
    induce_after_commit_timeout(env, baseline_filter, pending_filter).await;

    let pending_snap = CoreSettingsSnapshot {
        tun_strict_route: true,
        dns_enhanced_mode: "fake-ip".into(),
        custom_fake_ip_filter: vec![pending_filter.to_string()],
        upstream_dns: vec!["https://doh.pub/dns-query".to_string()],
        ..Default::default()
    };
    let mut s = env.sim.lock().unwrap();
    s.unreachable = false;
    let (mixed, ctrl) = (s.status.actual_mixed_port, s.status.actual_controller_port);
    let prev_active = s.status.active_config_generation;
    let mut old_meta = s.status.committed.clone().unwrap();
    old_meta.core_settings_snapshot.custom_fake_ip_filter = vec![old_committed_filter.to_string()];
    old_meta.core_settings_snapshot.tun_strict_route = false;
    old_meta.core_settings_snapshot.upstream_dns = vec!["223.5.5.5".to_string()];
    old_meta.actual_mixed_port = mixed.unwrap_or(old_meta.actual_mixed_port);
    old_meta.actual_controller_port = ctrl.unwrap_or(old_meta.actual_controller_port);
    s.status.committed = Some(old_meta);
    s.status.state = ServiceCoreState::Running;
    s.status.pending = Some(PendingOperation {
        operation_id: Uuid::new_v4(),
        op_seq: 500,
        config_generation: Uuid::new_v4(),
        previous_active: prev_active,
        config_sha256: "a".repeat(64),
        profile_id: None,
        source_revision: None,
        settings_revision: 500,
        core_settings_snapshot: crate::host_switch::to_service_core_snapshot(&pending_snap),
        merge_hash: None,
        recovery_error: None,
    });
}

async fn init_direct_actor_state() -> (
    tempfile::TempDir,
    AppPaths,
    Arc<Mutex<super::harness::ServiceSim>>,
    crate::actor::ActorState,
) {
    let (tmp, paths, world, local, service, sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.auto_recover_on_start = false;
    let (event_tx, _event_rx) = async_channel::bounded(64);
    let (snapshot_tx, _snapshot_rx) =
        tokio::sync::watch::channel(crate::actor::initial_placeholder_snapshot());
    let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
    let state =
        crate::actor::ActorState::init(opts, event_tx, snapshot_tx, streams_rt, stream_bus.notices)
            .await
            .unwrap();
    (tmp, paths, sim, state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_after_commit_timeout_reachable_safe_stop_start_reconciles_before_start() {
    let env = spawn_service_tun_env(false, "baseline.example", None).await;
    let hidden_filter =
        induce_after_commit_timeout(&env, "baseline.example", "hidden.stopstart.example").await;

    env.sim.lock().unwrap().unreachable = false;
    env.handle.stop_core().await.unwrap();
    assert_eq!(
        env.sim.lock().unwrap().status.state,
        ServiceCoreState::Stopped
    );
    assert!(
        env.handle.snapshot().settings.apply_outcome_unknown,
        "safe stop must not fabricate settings reconciliation"
    );
    assert_eq!(
        disk_filter(&env.paths),
        vec!["baseline.example".to_string()]
    );

    let start_count_before = env.sim.lock().unwrap().start_commands.len();
    env.handle.start_core().await.unwrap();
    assert!(env.handle.snapshot().core.is_running());
    assert_eq!(
        env.sim.lock().unwrap().start_commands.len(),
        start_count_before + 1,
        "exactly one service start command submitted"
    );

    {
        let s = env.sim.lock().unwrap();
        let start_cmd = s.start_commands.last().unwrap();
        assert_eq!(
            start_cmd.core_settings_snapshot.custom_fake_ip_filter,
            vec![hidden_filter.clone()],
            "StartCoreCommand must carry fresh committed TUN/DNS values, never stale disk values"
        );
        assert!(start_cmd.core_settings_snapshot.tun_strict_route);
        assert!(start_cmd.semantic_yaml.contains(&hidden_filter));
        assert!(!start_cmd.semantic_yaml.contains("baseline.example"));
        let committed = s.status.committed.as_ref().unwrap();
        assert_eq!(
            committed.core_settings_snapshot.custom_fake_ip_filter,
            vec![hidden_filter.clone()],
            "service committed LKG was not overwritten by stale disk settings on start"
        );
    }

    let disk = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    assert_eq!(disk.custom_fake_ip_filter, vec![hidden_filter.clone()]);
    assert!(disk.tun_strict_route);
    let snap = env.handle.snapshot();
    assert_eq!(snap.settings.custom_fake_ip_filter, vec![hidden_filter]);
    assert!(snap.settings.tun_strict_route);
    assert!(!snap.settings.apply_outcome_unknown);
    assert!(snap.settings.apply_outcome_note.is_none());

    let _ = env.handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_unknown_central_guard_covers_set_mode_candidate() {
    let env = spawn_service_tun_env(false, "baseline.example", None).await;
    let hidden_filter =
        induce_after_commit_timeout(&env, "baseline.example", "hidden.mode.example").await;
    env.sim.lock().unwrap().unreachable = false;
    assert!(env.handle.snapshot().settings.apply_outcome_unknown);

    env.handle.set_mode(ProxyMode::Direct).await.unwrap();

    let disk = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    assert_eq!(disk.mode, "direct");
    assert_eq!(disk.custom_fake_ip_filter, vec![hidden_filter.clone()]);
    assert!(disk.tun_strict_route);
    let snap = env.handle.snapshot();
    assert_eq!(snap.settings.mode, ProxyMode::Direct);
    assert_eq!(
        snap.settings.custom_fake_ip_filter,
        vec![hidden_filter.clone()]
    );
    assert!(!snap.settings.apply_outcome_unknown);
    {
        let s = env.sim.lock().unwrap();
        let committed = s.status.committed.as_ref().unwrap();
        assert_eq!(committed.core_settings_snapshot.mode, "direct");
        assert_eq!(
            committed.core_settings_snapshot.custom_fake_ip_filter,
            vec![hidden_filter]
        );
    }

    let _ = env.handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn central_candidate_input_bootstrap_offline_and_stale_refusal_direct_test() {
    let (_tmp, paths, sim, mut state) = init_direct_actor_state().await;

    sim.lock().unwrap().unreachable = true;
    state.mark_unknown_settings_note();
    let stale_settings = CoreSettingsSnapshot {
        mixed_port: 17890,
        controller_port: 19091,
        tun_strict_route: true,
        custom_fake_ip_filter: vec!["stale.disk.filter.example".into()],
        upstream_dns: vec!["https://stale.example/dns-query".into()],
        ..Default::default()
    };

    let boot1 = state
        .candidate_input(
            crate::actor::CandidateTarget::LocalEmergencyBootstrap,
            stale_settings.clone(),
            1,
        )
        .await
        .expect(
            "BootstrapDirect offline emergency path must not be blocked by unknown flag or network",
        );
    assert!(boot1.profile_id.is_none());
    assert!(boot1.settings.custom_fake_ip_filter.is_empty());
    assert!(boot1.settings.upstream_dns.is_empty());
    assert!(!boot1.settings.tun_strict_route);
    assert_eq!(boot1.settings.mixed_port, 17890);

    RuntimeStore::from_paths(paths.clone())
        .save_state(&RuntimeState {
            active_config_generation: Some("cfg-verified".into()),
            committed_metadata: Some(LocalCommittedMetadata {
                operation_id: Uuid::new_v4().to_string(),
                op_seq: 3,
                profile_id: None,
                source_revision: None,
                settings_revision: 3,
                core_settings_snapshot: CoreSettingsSnapshot {
                    mixed_port: 17891,
                    controller_port: 19092,
                    tun_strict_route: false,
                    custom_fake_ip_filter: vec!["verified.local.example".into()],
                    upstream_dns: vec!["223.5.5.5".into()],
                    ..Default::default()
                },
                actual_mixed_port: 17891,
                actual_controller_port: 19092,
                merge_hash: None,
            }),
            ..Default::default()
        })
        .unwrap();

    let boot2 = state
        .candidate_input(
            crate::actor::CandidateTarget::LocalEmergencyBootstrap,
            stale_settings.clone(),
            2,
        )
        .await
        .unwrap();
    assert_eq!(
        boot2.settings.custom_fake_ip_filter,
        vec!["verified.local.example".to_string()]
    );
    assert_eq!(boot2.settings.mixed_port, 17891);

    state.host.active_host = crate::host_switch::HostKind::Service;
    let rev_before = state.storage.settings_revision;
    let err = state
        .candidate_input(
            crate::actor::CandidateTarget::ActiveProfileOrBootstrap,
            stale_settings,
            3,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
    assert_eq!(state.storage.settings_revision, rev_before);
    assert!(state.snapshot.settings.apply_outcome_unknown);
}

#[test]
fn merge_caller_intent_over_reconciled_keeps_only_caller_changes() {
    let before = CoreSettingsSnapshot::default();
    let mut requested = before.clone();
    requested.mode = "direct".to_string();
    requested.dns_enhanced_mode = "redir-host".to_string();

    let reconciled = CoreSettingsSnapshot {
        mixed_port: 17899,
        tun_strict_route: true,
        custom_fake_ip_filter: vec!["verified.example".into()],
        upstream_dns: vec!["https://doh.pub/dns-query".into()],
        ..Default::default()
    };
    let merged = crate::actor::settings_reconcile::merge_caller_intent_over_reconciled(
        &before,
        &requested,
        &reconciled,
    );
    assert_eq!(merged.mode, "direct");
    assert_eq!(merged.dns_enhanced_mode, "redir-host");
    assert_eq!(merged.mixed_port, 17899);
    assert!(merged.tun_strict_route);
    assert_eq!(
        merged.custom_fake_ip_filter,
        vec!["verified.example".to_string()]
    );
    assert_eq!(
        merged.upstream_dns,
        vec!["https://doh.pub/dns-query".to_string()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_after_commit_timeout_reachable_delete_active_profile_uses_service_committed() {
    let env = spawn_service_tun_env(true, "baseline.example", Some("delete")).await;
    let pid = env.pid.as_deref().unwrap();
    induce_after_commit_timeout(&env, "baseline.example", "hidden.delete.example").await;

    env.sim.lock().unwrap().unreachable = false;
    let apply_count_before = env.sim.lock().unwrap().apply_count;
    env.handle.delete_subscription(pid).await.unwrap();

    assert!(
        ProfileStore::new(env.paths.root().to_path_buf())
            .find_profile(pid)
            .unwrap()
            .is_none(),
        "verified delete must remove the active profile"
    );
    {
        let s = env.sim.lock().unwrap();
        assert_eq!(
            s.apply_count,
            apply_count_before + 1,
            "verified delete must apply the pure DIRECT candidate exactly once"
        );
        let committed = s.status.committed.as_ref().unwrap();
        assert_eq!(
            committed.core_settings_snapshot.custom_fake_ip_filter,
            vec!["hidden.delete.example".to_string()],
            "applied candidate must use Service committed TUN/DNS filter, never local LKG or cleared defaults"
        );
        assert!(committed.core_settings_snapshot.tun_strict_route);
        assert_eq!(
            committed.core_settings_snapshot.upstream_dns,
            vec!["https://doh.pub/dns-query".to_string()]
        );
    }

    let on_disk = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    assert_eq!(
        on_disk.custom_fake_ip_filter,
        vec!["hidden.delete.example".to_string()]
    );
    assert!(on_disk.tun_strict_route);
    assert_eq!(
        on_disk.upstream_dns,
        vec!["https://doh.pub/dns-query".to_string()]
    );
    assert!(!env.handle.snapshot().settings.apply_outcome_unknown);
    assert!(env.handle.snapshot().settings.apply_outcome_note.is_none());

    let _ = env.handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_unreachable_active_profile_delete_refuses_without_applying_or_substituting() {
    let env = spawn_service_tun_env(true, "baseline.example", Some("unreach")).await;
    let pid = env.pid.as_deref().unwrap();
    induce_after_commit_timeout(&env, "baseline.example", "hidden.unreachable.example").await;

    let settings_path = env.paths.settings_json();
    let disk_bytes_before = std::fs::read(&settings_path).unwrap();
    let apply_count_before = env.sim.lock().unwrap().apply_count;

    let err = env.handle.delete_subscription(pid).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
    assert!(
        err.message.contains("未确认"),
        "unexpected refusal message: {}",
        err.message
    );
    assert_eq!(
        env.sim.lock().unwrap().apply_count,
        apply_count_before,
        "unverifiable delete must not submit any candidate to Service"
    );
    assert!(
        ProfileStore::new(env.paths.root().to_path_buf())
            .find_profile(pid)
            .unwrap()
            .is_some(),
        "unverifiable delete must not delete the subscription"
    );
    assert_eq!(
        std::fs::read(&settings_path).unwrap(),
        disk_bytes_before,
        "settings.json must remain untouched (no local LKG or default substitution)"
    );
    assert!(env.handle.snapshot().settings.apply_outcome_unknown);

    let _ = env.handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_bootstrap_direct_on_service_never_uses_local_lkg_offline_bypass() {
    let (_tmp, paths, sim, mut state) = init_direct_actor_state().await;

    state.host.active_host = crate::host_switch::HostKind::Service;
    write_local_trap_lkg(&paths, "bootstrap");

    let svc_snap = CoreSettingsSnapshot {
        mixed_port: 17893,
        controller_port: 19093,
        tun_strict_route: true,
        dns_enhanced_mode: "fake-ip".into(),
        custom_fake_ip_filter: vec!["svc.committed.bootstrap.example".to_string()],
        upstream_dns: vec!["https://doh.pub/dns-query".to_string()],
        ..Default::default()
    };
    let svc_settings_revision = state.storage.settings_revision.saturating_add(10);
    {
        let mut s = sim.lock().unwrap();
        s.status.state = ServiceCoreState::Running;
        s.status.desired_running = true;
        s.status.core_generation = Some(Uuid::new_v4());
        s.status.active_config_generation = Some(Uuid::new_v4());
        s.status.actual_mixed_port = Some(17893);
        s.status.actual_controller_port = Some(19093);
        s.status.pending = None;
        s.status.committed = Some(service_ipc::CommittedMetadata {
            operation_id: Uuid::new_v4(),
            op_seq: 50,
            profile_id: None,
            source_revision: None,
            settings_revision: svc_settings_revision,
            core_settings_snapshot: crate::host_switch::to_service_core_snapshot(&svc_snap),
            actual_mixed_port: 17893,
            actual_controller_port: 19093,
            merge_hash: None,
        });
        s.unreachable = true;
    }
    state.mark_unknown_settings_note();

    let disk_before = state
        .load_settings_from_disk()
        .await
        .unwrap()
        .core_settings_snapshot();
    let caller_snap = disk_before.clone();
    assert_ne!(
        caller_snap.custom_fake_ip_filter,
        vec!["svc.committed.bootstrap.example".to_string()]
    );

    let err = state
        .candidate_input(
            crate::actor::CandidateTarget::BootstrapDirect,
            caller_snap.clone(),
            51,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
    assert!(state.snapshot.settings.apply_outcome_unknown);
    assert_eq!(
        SettingsStore::from_paths(paths.clone())
            .load()
            .unwrap()
            .core_settings_snapshot(),
        disk_before,
        "unreachable plain BootstrapDirect must not write local LKG or defaults"
    );

    sim.lock().unwrap().unreachable = false;
    let input = state
        .candidate_input(
            crate::actor::CandidateTarget::BootstrapDirect,
            caller_snap,
            52,
        )
        .await
        .unwrap();
    assert!(
        input.source_yaml.is_none(),
        "BootstrapDirect must remain pure DIRECT source"
    );
    assert_eq!(
        input.settings.custom_fake_ip_filter,
        vec!["svc.committed.bootstrap.example".to_string()]
    );
    assert!(input.settings.tun_strict_route);
    assert_eq!(
        input.settings.upstream_dns,
        vec!["https://doh.pub/dns-query".to_string()]
    );
    assert!(!state.snapshot.settings.apply_outcome_unknown);
    assert_eq!(
        disk_filter(&paths),
        vec!["svc.committed.bootstrap.example".to_string()],
        "verified disk alignment must complete before candidate apply"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reachable_pending_blocks_delete_refresh_and_updates_then_commit_new_resolves() {
    let env = spawn_service_tun_env(true, "baseline.pending.example", Some("pending")).await;
    let pid = env.pid.as_deref().unwrap();
    induce_timeout_with_old_committed_and_pending(
        &env,
        "baseline.pending.example",
        "old.service.lkg.example",
        "pending.new.example",
    )
    .await;

    let apply_before = env.sim.lock().unwrap().apply_count;
    let disk_before = std::fs::read(env.paths.settings_json()).unwrap();

    let del_err = env.handle.delete_subscription(pid).await.unwrap_err();
    assert_eq!(del_err.kind, AppErrorKind::SettingsInvalid);
    assert!(del_err.message.contains("pending"), "{}", del_err.message);
    assert!(del_err.message.contains("未确认"), "{}", del_err.message);
    assert_eq!(env.sim.lock().unwrap().apply_count, apply_before);
    assert!(
        ProfileStore::new(env.paths.root().to_path_buf())
            .find_profile(pid)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        std::fs::read(env.paths.settings_json()).unwrap(),
        disk_before
    );
    assert!(env.handle.snapshot().settings.apply_outcome_unknown);

    let upd_err = env
        .handle
        .update_settings(SettingsPatch {
            custom_fake_ip_filter: Some(vec!["must.not.apply.example".into()]),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(upd_err.kind, AppErrorKind::SettingsInvalid);
    assert!(upd_err.message.contains("pending"), "{}", upd_err.message);
    assert_eq!(env.sim.lock().unwrap().apply_count, apply_before);

    env.handle.refresh_service_status().await.unwrap();
    let pending_snap = env.handle.snapshot();
    assert!(
        pending_snap.settings.apply_outcome_unknown,
        "refresh during pending must not clear unknown"
    );
    let note = pending_snap.settings.apply_outcome_note.unwrap_or_default();
    assert!(note.contains("pending"), "{note}");
    assert_eq!(
        pending_snap.settings.custom_fake_ip_filter,
        vec!["baseline.pending.example".to_string()]
    );
    assert_eq!(
        std::fs::read(env.paths.settings_json()).unwrap(),
        disk_before,
        "refresh during pending must not persist old committed snapshot to settings.json"
    );

    let new_actual_filter = "committed.new.after.pending.example".to_string();
    let new_upstream = vec!["https://doh.pub/dns-query".to_string()];
    {
        let mut s = env.sim.lock().unwrap();
        let meta = s.status.committed.as_mut().unwrap();
        meta.core_settings_snapshot.custom_fake_ip_filter = vec![new_actual_filter.clone()];
        meta.core_settings_snapshot.tun_strict_route = true;
        meta.core_settings_snapshot.upstream_dns = new_upstream.clone();
        s.status.active_config_generation = Some(Uuid::new_v4());
        s.status.pending = None;
        s.status.state = ServiceCoreState::Running;
    }

    env.handle.refresh_service_status().await.unwrap();
    assert!(!env.handle.snapshot().settings.apply_outcome_unknown);
    assert!(env.handle.snapshot().settings.apply_outcome_note.is_none());
    assert_eq!(disk_filter(&env.paths), vec![new_actual_filter.clone()]);

    let apply_before_delete = env.sim.lock().unwrap().apply_count;
    env.handle.delete_subscription(pid).await.unwrap();
    assert!(
        ProfileStore::new(env.paths.root().to_path_buf())
            .find_profile(pid)
            .unwrap()
            .is_none()
    );
    {
        let s = env.sim.lock().unwrap();
        assert_eq!(s.apply_count, apply_before_delete + 1);
        let committed = s.status.committed.as_ref().unwrap();
        assert_eq!(
            committed.core_settings_snapshot.custom_fake_ip_filter,
            vec![new_actual_filter.clone()]
        );
        assert!(committed.core_settings_snapshot.tun_strict_route);
        assert_eq!(committed.core_settings_snapshot.upstream_dns, new_upstream);
    }
    assert_eq!(disk_filter(&env.paths), vec![new_actual_filter]);
    assert!(!env.handle.snapshot().settings.apply_outcome_unknown);

    let _ = env.handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reachable_pending_rollback_to_previous_lkg_reconciles_old_values_safely() {
    let env = spawn_service_tun_env(true, "baseline.rollback.example", Some("rollback")).await;
    let pid = env.pid.as_deref().unwrap();
    induce_timeout_with_old_committed_and_pending(
        &env,
        "baseline.rollback.example",
        "baseline.rollback.example",
        "rolled.back.candidate.example",
    )
    .await;

    let apply_before = env.sim.lock().unwrap().apply_count;
    let disk_before = std::fs::read(env.paths.settings_json()).unwrap();

    env.handle.refresh_service_status().await.unwrap();
    assert!(env.handle.snapshot().settings.apply_outcome_unknown);
    assert_eq!(
        std::fs::read(env.paths.settings_json()).unwrap(),
        disk_before
    );
    let del_err = env.handle.delete_subscription(pid).await.unwrap_err();
    assert_eq!(del_err.kind, AppErrorKind::SettingsInvalid);
    assert_eq!(env.sim.lock().unwrap().apply_count, apply_before);
    assert_eq!(
        std::fs::read(env.paths.settings_json()).unwrap(),
        disk_before
    );

    let expected_ports = {
        let s = env.sim.lock().unwrap();
        let snap = &s.status.committed.as_ref().unwrap().core_settings_snapshot;
        (snap.mixed_port, snap.controller_port)
    };
    {
        let mut s = env.sim.lock().unwrap();
        s.status.pending = None;
        s.status.state = ServiceCoreState::Running;
        s.status.active_config_generation = Some(Uuid::new_v4());
        s.status.core_generation = Some(Uuid::new_v4());
    }

    env.handle.refresh_service_status().await.unwrap();
    let snap = env.handle.snapshot();
    assert!(!snap.settings.apply_outcome_unknown);
    assert!(snap.settings.apply_outcome_note.is_none());
    assert_eq!(
        snap.settings.custom_fake_ip_filter,
        vec!["baseline.rollback.example".to_string()]
    );
    assert!(!snap.settings.tun_strict_route);
    assert_eq!(snap.settings.upstream_dns, vec!["223.5.5.5".to_string()]);

    let on_disk = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    assert_eq!(
        on_disk.custom_fake_ip_filter,
        vec!["baseline.rollback.example".to_string()]
    );
    assert!(!on_disk.tun_strict_route);
    assert_eq!(on_disk.upstream_dns, vec!["223.5.5.5".to_string()]);
    assert_eq!(
        (on_disk.mixed_port, on_disk.controller_port),
        expected_ports
    );

    let _ = env.handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn candidate_input_refuses_pending_without_unknown_and_requires_stable_running_committed() {
    let (_tmp, _paths, sim, mut state) = init_direct_actor_state().await;

    state.host.active_host = crate::host_switch::HostKind::Service;
    state.refresh_settings_snapshot_clear_unknown();
    assert!(!state.snapshot.settings.apply_outcome_unknown);

    let svc_snap = CoreSettingsSnapshot {
        mixed_port: 17901,
        controller_port: 19095,
        tun_strict_route: true,
        dns_enhanced_mode: "fake-ip".into(),
        custom_fake_ip_filter: vec!["svc.stable.example".to_string()],
        upstream_dns: vec!["https://doh.pub/dns-query".to_string()],
        ..Default::default()
    };
    {
        let mut s = sim.lock().unwrap();
        s.status.state = ServiceCoreState::Running;
        s.status.core_generation = Some(Uuid::new_v4());
        s.status.active_config_generation = Some(Uuid::new_v4());
        s.status.actual_mixed_port = Some(17901);
        s.status.actual_controller_port = Some(19095);
        s.status.committed = Some(service_ipc::CommittedMetadata {
            operation_id: Uuid::new_v4(),
            op_seq: 20,
            profile_id: None,
            source_revision: None,
            settings_revision: 20,
            core_settings_snapshot: crate::host_switch::to_service_core_snapshot(&svc_snap),
            actual_mixed_port: 17901,
            actual_controller_port: 19095,
            merge_hash: None,
        });
        let prev_gen = s.status.active_config_generation;
        s.status.pending = Some(PendingOperation {
            operation_id: Uuid::new_v4(),
            op_seq: 21,
            config_generation: Uuid::new_v4(),
            previous_active: prev_gen,
            config_sha256: "b".repeat(64),
            profile_id: None,
            source_revision: None,
            settings_revision: 21,
            core_settings_snapshot: crate::host_switch::to_service_core_snapshot(&svc_snap),
            merge_hash: None,
            recovery_error: None,
        });
    }

    let rev_before = state.storage.settings_revision;
    let caller_snap = state
        .load_settings_from_disk()
        .await
        .unwrap()
        .core_settings_snapshot();
    let err = state
        .candidate_input(
            crate::actor::CandidateTarget::BootstrapDirect,
            caller_snap.clone(),
            21,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
    assert!(err.message.contains("pending"), "{}", err.message);
    assert_eq!(state.storage.settings_revision, rev_before);

    {
        let mut s = sim.lock().unwrap();
        s.status.pending = None;
        s.status.state = ServiceCoreState::Starting;
    }
    state.mark_unknown_settings_note();
    let err2 = state
        .candidate_input(
            crate::actor::CandidateTarget::BootstrapDirect,
            caller_snap.clone(),
            22,
        )
        .await
        .unwrap_err();
    assert_eq!(err2.kind, AppErrorKind::SettingsInvalid);
    assert!(state.snapshot.settings.apply_outcome_unknown);

    sim.lock().unwrap().status.state = ServiceCoreState::Running;
    let input = state
        .candidate_input(
            crate::actor::CandidateTarget::BootstrapDirect,
            caller_snap,
            23,
        )
        .await
        .unwrap();
    assert!(input.source_yaml.is_none());
    assert_eq!(
        input.settings.custom_fake_ip_filter,
        vec!["svc.stable.example".to_string()]
    );
    assert!(input.settings.tun_strict_route);
    assert!(!state.snapshot.settings.apply_outcome_unknown);
}
