use std::time::Duration;

use core_manager::settings::{CoreSettingsSnapshot, SettingsStore};
use core_manager::transaction::{
    CommittedMetadata as LocalCommittedMetadata, RuntimeState, RuntimeStore,
};
use subscription::profile::ProfileStore;
use uuid::Uuid;

use super::harness::{base_options, fixture_env, seed_profile};
use crate::streams::StreamsRuntime;
use crate::{AppActor, AppErrorKind, SettingsPatch};

fn write_local_trap_lkg(paths: &crate::AppPaths) {
    RuntimeStore::from_paths(paths.clone())
        .save_state(&RuntimeState {
            active_config_generation: Some("local-trap-cfg".to_string()),
            committed_metadata: Some(LocalCommittedMetadata {
                operation_id: Uuid::new_v4().to_string(),
                op_seq: 999,
                profile_id: None,
                source_revision: None,
                settings_revision: 999,
                core_settings_snapshot: CoreSettingsSnapshot {
                    mixed_port: 17771,
                    controller_port: 17772,
                    tun_strict_route: false,
                    custom_fake_ip_filter: vec!["local.lkg.trap.example".to_string()],
                    upstream_dns: vec![],
                    ..Default::default()
                },
                actual_mixed_port: 17771,
                actual_controller_port: 17772,
                merge_hash: None,
            }),
            ..Default::default()
        })
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_after_commit_timeout_reachable_delete_active_profile_uses_service_committed() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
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
            custom_fake_ip_filter: Some(vec!["baseline.example".into()]),
            upstream_dns: Some(vec!["223.5.5.5".into()]),
            ..Default::default()
        })
        .await
        .unwrap();

    write_local_trap_lkg(&paths);

    {
        let mut s = sim.lock().unwrap();
        s.unreachable = true;
        s.apply_timeout_after_commit = true;
    }
    let timeout_err = handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(true),
            custom_fake_ip_filter: Some(vec!["hidden.delete.example".into()]),
            upstream_dns: Some(vec!["https://doh.pub/dns-query".into()]),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_ne!(timeout_err.kind, AppErrorKind::CoreConfigRejected);
    assert!(handle.snapshot().settings.apply_outcome_unknown);
    assert_eq!(
        SettingsStore::from_paths(paths.clone())
            .load()
            .unwrap()
            .custom_fake_ip_filter,
        vec!["baseline.example".to_string()]
    );

    sim.lock().unwrap().unreachable = false;
    let apply_count_before = sim.lock().unwrap().apply_count;
    handle.delete_subscription(&pid).await.unwrap();

    assert!(
        ProfileStore::new(paths.root().to_path_buf())
            .find_profile(&pid)
            .unwrap()
            .is_none(),
        "verified delete must remove the active profile"
    );
    {
        let s = sim.lock().unwrap();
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

    let on_disk = SettingsStore::from_paths(paths.clone()).load().unwrap();
    assert_eq!(
        on_disk.custom_fake_ip_filter,
        vec!["hidden.delete.example".to_string()]
    );
    assert!(on_disk.tun_strict_route);
    assert_eq!(
        on_disk.upstream_dns,
        vec!["https://doh.pub/dns-query".to_string()]
    );
    assert!(!handle.snapshot().settings.apply_outcome_unknown);
    assert!(handle.snapshot().settings.apply_outcome_note.is_none());

    let _ = handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_unreachable_active_profile_delete_refuses_without_applying_or_substituting() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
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
            custom_fake_ip_filter: Some(vec!["baseline.example".into()]),
            upstream_dns: Some(vec!["223.5.5.5".into()]),
            ..Default::default()
        })
        .await
        .unwrap();

    write_local_trap_lkg(&paths);

    {
        let mut s = sim.lock().unwrap();
        s.unreachable = true;
        s.apply_timeout_after_commit = true;
    }
    let timeout_err = handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(true),
            custom_fake_ip_filter: Some(vec!["hidden.unreachable.example".into()]),
            upstream_dns: Some(vec!["https://doh.pub/dns-query".into()]),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_ne!(timeout_err.kind, AppErrorKind::CoreConfigRejected);
    assert!(handle.snapshot().settings.apply_outcome_unknown);

    let settings_path = paths.settings_json();
    let disk_bytes_before = std::fs::read(&settings_path).unwrap();
    let apply_count_before = sim.lock().unwrap().apply_count;

    let err = handle.delete_subscription(&pid).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
    assert!(
        err.message.contains("未确认"),
        "unexpected refusal message: {}",
        err.message
    );
    assert_eq!(
        sim.lock().unwrap().apply_count,
        apply_count_before,
        "unverifiable delete must not submit any candidate to Service"
    );
    assert!(
        ProfileStore::new(paths.root().to_path_buf())
            .find_profile(&pid)
            .unwrap()
            .is_some(),
        "unverifiable delete must not delete the subscription"
    );
    assert_eq!(
        std::fs::read(&settings_path).unwrap(),
        disk_bytes_before,
        "settings.json must remain untouched (no local LKG or default substitution)"
    );
    assert!(handle.snapshot().settings.apply_outcome_unknown);

    let _ = handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_bootstrap_direct_on_service_never_uses_local_lkg_offline_bypass() {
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
    write_local_trap_lkg(&paths);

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
        s.status.state = service_ipc::ServiceCoreState::Running;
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
        SettingsStore::from_paths(paths.clone())
            .load()
            .unwrap()
            .custom_fake_ip_filter,
        vec!["svc.committed.bootstrap.example".to_string()],
        "verified disk alignment must complete before candidate apply"
    );
}
