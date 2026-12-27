use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_manager::settings::{CoreSettingsSnapshot, SettingsStore};
use core_manager::transaction::{CommittedMetadata, RuntimeState, RuntimeStore};
use uuid::Uuid;

use super::harness::{base_options, fixture_env};
use crate::streams::StreamsRuntime;
use crate::{AppActor, AppActorHandle, AppErrorKind, AppPaths, ProxyMode, SettingsPatch};

struct ServiceTunEnv {
    _tmp: tempfile::TempDir,
    paths: AppPaths,
    handle: AppActorHandle,
    sim: Arc<Mutex<super::harness::ServiceSim>>,
}

async fn spawn_service_tun_env() -> ServiceTunEnv {
    let (tmp, paths, world, local, service, sim) = fixture_env();
    let opts = base_options(&paths, &local, &service, &world);
    let handle =
        AppActor::spawn_with_tokio_handle(tokio::runtime::Handle::current(), opts).unwrap();
    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(
        handle.snapshot().active_host,
        crate::host_switch::HostKind::Service
    );
    assert!(handle.snapshot().core.is_running());
    handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(false),
            dns_ipv6: Some(false),
            dns_enhanced_mode: Some("fake-ip".into()),
            custom_fake_ip_filter: Some(vec!["baseline.example".into()]),
            upstream_dns: Some(vec!["223.5.5.5".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    ServiceTunEnv {
        _tmp: tmp,
        paths,
        handle,
        sim,
    }
}

async fn induce_hidden_after_commit_timeout(env: &ServiceTunEnv, filter: &str) -> String {
    {
        let mut s = env.sim.lock().unwrap();
        s.unreachable = true;
        s.apply_timeout_after_commit = true;
    }
    let err = env
        .handle
        .update_settings(SettingsPatch {
            tun_strict_route: Some(true),
            custom_fake_ip_filter: Some(vec![filter.to_string()]),
            upstream_dns: Some(vec!["https://doh.pub/dns-query".into()]),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_ne!(err.kind, AppErrorKind::CoreConfigRejected);
    assert!(env.handle.snapshot().settings.apply_outcome_unknown);
    assert_eq!(
        SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .custom_fake_ip_filter,
        vec!["baseline.example".to_string()],
        "unverifiable timeout leaves uncommitted candidate out of settings.json"
    );
    filter.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_after_commit_timeout_reachable_safe_stop_start_reconciles_before_start() {
    let env = spawn_service_tun_env().await;
    let hidden_filter = induce_hidden_after_commit_timeout(&env, "hidden.stopstart.example").await;

    // Service reachable again; safe stop is allowed even while outcome unknown remains set.
    env.sim.lock().unwrap().unreachable = false;
    env.handle.stop_core().await.unwrap();
    assert_eq!(
        env.sim.lock().unwrap().status.state,
        service_ipc::ServiceCoreState::Stopped
    );
    assert!(
        env.handle.snapshot().settings.apply_outcome_unknown,
        "safe stop must not fabricate settings reconciliation"
    );
    assert_eq!(
        SettingsStore::from_paths(env.paths.clone())
            .load()
            .unwrap()
            .custom_fake_ip_filter,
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
    let env = spawn_service_tun_env().await;
    let hidden_filter = induce_hidden_after_commit_timeout(&env, "hidden.mode.example").await;
    env.sim.lock().unwrap().unreachable = false;
    assert!(env.handle.snapshot().settings.apply_outcome_unknown);

    // SetMode does NOT go through update_settings_inner; central candidate_input guard must cover it.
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

    // Service unreachable throughout: LocalEmergencyBootstrap must never make network calls or block.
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

    // With no local committed metadata, pure DIRECT bootstrap uses safe TUN/DNS defaults on caller ports.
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

    // Persist verified local committed metadata offline; bootstrap uses that verified snapshot instead.
    RuntimeStore::from_paths(paths.clone())
        .save_state(&RuntimeState {
            active_config_generation: Some("cfg-verified".into()),
            committed_metadata: Some(CommittedMetadata {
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

    // Non-bootstrap candidate_input with Service host unreachable and still unknown refuses and builds nothing.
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
