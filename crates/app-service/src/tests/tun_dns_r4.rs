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
use crate::{AppActor, AppActorHandle, AppErrorKind, AppPaths, SettingsPatch};

struct PendingEnv {
    _tmp: tempfile::TempDir,
    paths: AppPaths,
    handle: AppActorHandle,
    sim: Arc<Mutex<super::harness::ServiceSim>>,
    pid: String,
}

fn write_local_trap_lkg(paths: &AppPaths) {
    RuntimeStore::from_paths(paths.clone())
        .save_state(&RuntimeState {
            active_config_generation: Some("local-trap-r4-cfg".to_string()),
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
                    custom_fake_ip_filter: vec!["local.lkg.r4.trap.example".to_string()],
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

async fn spawn_pending_env() -> PendingEnv {
    let (tmp, paths, world, local, service, sim) = fixture_env();
    let (pid, _) = seed_profile(&paths);
    let opts = base_options(&paths, &local, &service, &world);
    let handle =
        AppActor::spawn_with_tokio_handle(tokio::runtime::Handle::current(), opts).unwrap();
    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(
        handle.snapshot().profiles.active_profile_id.as_deref(),
        Some(pid.as_str())
    );
    assert!(handle.snapshot().core.is_running());

    handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(false),
            dns_enhanced_mode: Some("fake-ip".into()),
            custom_fake_ip_filter: Some(vec!["baseline.r4.example".into()]),
            upstream_dns: Some(vec!["223.5.5.5".into()]),
            ..Default::default()
        })
        .await
        .unwrap();

    write_local_trap_lkg(&paths);

    PendingEnv {
        _tmp: tmp,
        paths,
        handle,
        sim,
        pid,
    }
}

fn disk_filter(paths: &AppPaths) -> Vec<String> {
    SettingsStore::from_paths(paths.clone())
        .load()
        .unwrap()
        .custom_fake_ip_filter
}

async fn induce_timeout_with_old_committed_and_pending(
    env: &PendingEnv,
    old_committed_filter: &str,
    pending_filter: &str,
) {
    {
        let mut s = env.sim.lock().unwrap();
        s.unreachable = true;
        s.apply_timeout_after_commit = true;
    }
    let err = env
        .handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(true),
            custom_fake_ip_filter: Some(vec![pending_filter.to_string()]),
            upstream_dns: Some(vec!["https://doh.pub/dns-query".into()]),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_ne!(err.kind, AppErrorKind::CoreConfigRejected);
    assert!(env.handle.snapshot().settings.apply_outcome_unknown);
    assert_eq!(
        disk_filter(&env.paths),
        vec!["baseline.r4.example".to_string()]
    );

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reachable_pending_blocks_delete_refresh_and_updates_then_commit_new_resolves() {
    let env = spawn_pending_env().await;
    induce_timeout_with_old_committed_and_pending(
        &env,
        "old.service.lkg.example",
        "pending.new.r4.example",
    )
    .await;

    let apply_before = env.sim.lock().unwrap().apply_count;
    let disk_before = std::fs::read(env.paths.settings_json()).unwrap();

    let del_err = env.handle.delete_subscription(&env.pid).await.unwrap_err();
    assert_eq!(del_err.kind, AppErrorKind::SettingsInvalid);
    assert!(del_err.message.contains("pending"), "{}", del_err.message);
    assert!(del_err.message.contains("未确认"), "{}", del_err.message);
    assert_eq!(env.sim.lock().unwrap().apply_count, apply_before);
    assert!(
        ProfileStore::new(env.paths.root().to_path_buf())
            .find_profile(&env.pid)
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
            custom_fake_ip_filter: Some(vec!["must.not.apply.r4.example".into()]),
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
        vec!["baseline.r4.example".to_string()]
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
    env.handle.delete_subscription(&env.pid).await.unwrap();
    assert!(
        ProfileStore::new(env.paths.root().to_path_buf())
            .find_profile(&env.pid)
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
    let env = spawn_pending_env().await;
    induce_timeout_with_old_committed_and_pending(
        &env,
        "baseline.r4.example",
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
    let del_err = env.handle.delete_subscription(&env.pid).await.unwrap_err();
    assert_eq!(del_err.kind, AppErrorKind::SettingsInvalid);
    assert_eq!(env.sim.lock().unwrap().apply_count, apply_before);
    assert_eq!(
        std::fs::read(env.paths.settings_json()).unwrap(),
        disk_before
    );

    let expected_ports = {
        let s = env.sim.lock().unwrap();
        (
            s.status
                .committed
                .as_ref()
                .unwrap()
                .core_settings_snapshot
                .mixed_port,
            s.status
                .committed
                .as_ref()
                .unwrap()
                .core_settings_snapshot
                .controller_port,
        )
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
        vec!["baseline.r4.example".to_string()]
    );
    assert!(!snap.settings.tun_strict_route);
    assert_eq!(snap.settings.upstream_dns, vec!["223.5.5.5".to_string()]);

    let on_disk = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
    assert_eq!(
        on_disk.custom_fake_ip_filter,
        vec!["baseline.r4.example".to_string()]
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
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.auto_recover_on_start = false;
    let (event_tx, _event_rx) = async_channel::bounded(64);
    let (snapshot_tx, _snapshot_rx) =
        tokio::sync::watch::channel(crate::actor::initial_placeholder_snapshot());
    let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
    let mut state =
        crate::actor::ActorState::init(opts, event_tx, snapshot_tx, streams_rt, stream_bus.notices)
            .await
            .unwrap();

    state.host.active_host = crate::host_switch::HostKind::Service;
    state.refresh_settings_snapshot_clear_unknown();
    assert!(!state.snapshot.settings.apply_outcome_unknown);

    let svc_snap = CoreSettingsSnapshot {
        mixed_port: 17901,
        controller_port: 19095,
        tun_strict_route: true,
        dns_enhanced_mode: "fake-ip".into(),
        custom_fake_ip_filter: vec!["svc.stable.r4.example".to_string()],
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
        vec!["svc.stable.r4.example".to_string()]
    );
    assert!(input.settings.tun_strict_route);
    assert!(!state.snapshot.settings.apply_outcome_unknown);
}
