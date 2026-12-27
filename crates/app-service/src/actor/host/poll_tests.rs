use super::*;
use crate::backend::{ServiceFut, ServiceUnitFut};
use crate::streams::StreamsRuntime;
use crate::tests::harness::{
    MockAutoLaunch, MockDeepLink, MockServiceClient, ServiceSim, base_options, fixture_env,
    seed_profile,
};
use service_ipc::{ApplyConfigCommand, ApplyConfigResult, OperationStatusReport, StartCoreResult};

const STALE_PORT: u16 = 59111;
const FRESH_PORT: u16 = 59222;
const DEADLOCK_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_TIMEOUT: Duration = Duration::from_secs(60);

struct GatedStatusPlan {
    status: ServiceStatus,
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[derive(Clone)]
struct GatedPollServiceClient {
    inner: MockServiceClient,
    plan: Arc<Mutex<Option<GatedStatusPlan>>>,
}

impl GatedPollServiceClient {
    fn new(inner: MockServiceClient) -> Self {
        Self {
            inner,
            plan: Arc::new(Mutex::new(None)),
        }
    }

    fn arm(&self, status: ServiceStatus) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.plan.lock().unwrap() = Some(GatedStatusPlan {
            status,
            started: started.clone(),
            release: release.clone(),
        });
        (started, release)
    }

    async fn wait_started(started: &tokio::sync::Notify) {
        tokio::time::timeout(DEADLOCK_TIMEOUT, started.notified())
            .await
            .expect("pre-switch service poll must enter gated status call");
    }
}

impl ServiceClient for GatedPollServiceClient {
    fn status(&self) -> ServiceFut<'_, ServiceStatus> {
        let plan = self.plan.lock().unwrap().take();
        match plan {
            Some(plan) => Box::pin(async move {
                plan.started.notify_one();
                plan.release.notified().await;
                Ok(plan.status)
            }),
            None => self.inner.status(),
        }
    }

    fn operation_status(&self, operation_id: Uuid) -> ServiceFut<'_, OperationStatusReport> {
        self.inner.operation_status(operation_id)
    }

    fn start_core(&self, cmd: StartCoreCommand) -> ServiceFut<'_, StartCoreResult> {
        self.inner.start_core(cmd)
    }

    fn apply_config(&self, cmd: ApplyConfigCommand) -> ServiceFut<'_, ApplyConfigResult> {
        self.inner.apply_config(cmd)
    }

    fn stop_core(&self) -> ServiceUnitFut<'_> {
        self.inner.stop_core()
    }

    fn restart_core(&self) -> ServiceUnitFut<'_> {
        self.inner.restart_core()
    }

    fn close<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.inner.close()
    }
}

struct PollTestContext {
    _tmp: tempfile::TempDir,
    sim: Arc<Mutex<ServiceSim>>,
    state: ActorState,
    _event_rx: async_channel::Receiver<AppEvent>,
    _snapshot_rx: watch::Receiver<AppSnapshot>,
}

async fn init_state(
    opts: AppActorOptions,
    tmp: tempfile::TempDir,
    sim: Arc<Mutex<ServiceSim>>,
) -> PollTestContext {
    let opts = opts
        .with_auto_launch_backend(MockAutoLaunch::default())
        .with_deep_link_backend(MockDeepLink::default());
    let (event_tx, event_rx) = async_channel::bounded(64);
    let (snapshot_tx, snapshot_rx) = watch::channel(initial_placeholder_snapshot());
    let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
    let mut state = ActorState::init(opts, event_tx, snapshot_tx, streams_rt, stream_bus.notices)
        .await
        .unwrap();
    state.snapshot.phase = ActorPhase::Ready;
    state.host.host_ownership_unconfirmed = false;
    PollTestContext {
        _tmp: tmp,
        sim,
        state,
        _event_rx: event_rx,
        _snapshot_rx: snapshot_rx,
    }
}

async fn local_to_service_context() -> (PollTestContext, GatedPollServiceClient) {
    let (tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let gated = GatedPollServiceClient::new(service);
    let mut opts = base_options(&paths, &local, &gated.inner, &world);
    opts.host_switch_timeout = Duration::from_millis(250);
    opts.service_status_timeout = POLL_TIMEOUT;
    opts.service_poll_interval = Duration::from_secs(30);
    opts = opts.with_service_client(Arc::new(gated.clone()));
    let mut ctx = init_state(opts, tmp, sim).await;
    ctx.state.start_local_core_inner(1).await.unwrap();
    assert_eq!(ctx.state.host.active_host, HostKind::Local);
    assert!(!ctx.state.host.host_ownership_unconfirmed);
    (ctx, gated)
}

fn set_failed_service_start(sim: &Arc<Mutex<ServiceSim>>) {
    let mut s = sim.lock().unwrap();
    s.fail_starts = 1;
    s.leave_running_on_failed_start = false;
    s.disconnect_on_failed_start = true;
}

async fn finish_active_poll(state: &mut ActorState) -> ServicePollFinished {
    tokio::time::timeout(
        DEADLOCK_TIMEOUT,
        next_service_poll_output(&mut state.host.active_service_poll),
    )
    .await
    .expect("active service poll must produce its held outcome")
}

async fn assert_refresh_blocked(state: &mut ActorState) {
    let manual_err = match state.prepare_manual_refresh("profile-host-main").await {
        Ok(_) => panic!("manual refresh must stay blocked while ownership is unconfirmed"),
        Err(err) => err,
    };
    assert_eq!(
        manual_err.kind,
        AppErrorKind::HostSwitchInProgress,
        "{manual_err:?}"
    );
    assert!(!state.auto_refresh_can_apply());
    state.run_auto_refresh_tick().await;
    assert!(state.polling.active_auto_refresh.is_none());
    assert!(state.snapshot.auto_update.running_profile_id.is_none());
    assert_eq!(state.snapshot.auto_update.completed_refreshes, 0);
    assert_eq!(state.snapshot.auto_update.failed_refreshes, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_switch_poll_held_until_failed_rollback_cannot_clear_ownership() {
    let (mut ctx, gated) = local_to_service_context().await;
    let mut stale_status = ctx.sim.lock().unwrap().status.clone();
    stale_status.state = ServiceCoreState::Stopped;
    stale_status.desired_running = false;
    stale_status.pid = None;
    stale_status.actual_mixed_port = Some(STALE_PORT);
    let (started, release) = gated.arm(stale_status.clone());
    ctx.state.start_service_poll();
    GatedPollServiceClient::wait_started(&started).await;
    let stale_poll_id = ctx.state.host.active_service_poll.as_ref().unwrap().id;
    let stale_epoch = ctx.state.host.service_poll_epoch;

    set_failed_service_start(&ctx.sim);
    let err = ctx.state.switch_tun_inner(true, 2).await.unwrap_err();
    assert_ne!(err.kind, AppErrorKind::HostSwitchInProgress);
    assert!(ctx.state.host.host_switch.is_none());
    assert_eq!(ctx.state.host.active_host, HostKind::Local);
    assert!(ctx.state.host.host_ownership_unconfirmed);
    assert!(ctx.state.host.active_service_poll.is_some());
    assert_refresh_blocked(&mut ctx.state).await;

    release.notify_one();
    let finished = finish_active_poll(&mut ctx.state).await;
    assert!(matches!(finished.outcome, Some(Ok(_))));
    ctx.state.complete_service_poll_from(finished).await;

    assert!(
        ctx.state.host.host_ownership_unconfirmed,
        "stale pre-switch Ok poll must not clear ownership uncertainty after failed rollback"
    );
    assert_eq!(ctx.state.host.active_host, HostKind::Local);
    assert_ne!(ctx.state.snapshot.service.mixed_port, Some(STALE_PORT));
    assert_ne!(
        ctx.state
            .host
            .service_status_cache
            .as_ref()
            .and_then(|s| s.actual_mixed_port),
        Some(STALE_PORT)
    );
    assert_refresh_blocked(&mut ctx.state).await;

    {
        let mut s = ctx.sim.lock().unwrap();
        s.unreachable = false;
        s.status.state = ServiceCoreState::Stopped;
        s.status.desired_running = false;
        s.status.pid = None;
        s.status.core_generation = None;
        s.status.actual_mixed_port = Some(FRESH_PORT);
    }
    ctx.state.start_service_poll();
    let current = finish_active_poll(&mut ctx.state).await;
    ctx.state.complete_service_poll_from(current).await;
    assert!(!ctx.state.host.host_ownership_unconfirmed);
    assert_eq!(ctx.state.snapshot.service.mixed_port, Some(FRESH_PORT));
    assert!(ctx.state.auto_refresh_can_apply());
    assert!(ctx.state.ensure_local_start_allowed().await.is_ok());

    ctx.state
        .complete_service_poll_from(ServicePollFinished {
            id: stale_poll_id,
            epoch: stale_epoch,
            outcome: Some(Ok(stale_status.clone())),
        })
        .await;
    assert!(!ctx.state.host.host_ownership_unconfirmed);
    assert_eq!(ctx.state.snapshot.service.mixed_port, Some(FRESH_PORT));
    ctx.state
        .apply_service_poll_outcome(stale_epoch, Some(Ok(stale_status)))
        .await;
    assert!(!ctx.state.host.host_ownership_unconfirmed);
    assert_eq!(ctx.state.snapshot.service.mixed_port, Some(FRESH_PORT));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_switch_poll_released_mid_switch_cannot_re_adopt_after_service_to_local_rollback() {
    let (tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let mut opts = base_options(&paths, &local, &service, &world);
    opts.host_switch_timeout = Duration::from_millis(250);
    opts.service_status_timeout = POLL_TIMEOUT;
    opts.service_poll_interval = Duration::from_secs(30);

    let stale_status = ServiceStatus {
        state: ServiceCoreState::Running,
        desired_running: true,
        pid: Some(4321),
        core_generation: Some(Uuid::new_v4()),
        actual_mixed_port: Some(STALE_PORT),
        ..ServiceStatus::default()
    };
    let release_slot: Arc<Mutex<Option<Arc<tokio::sync::Notify>>>> = Arc::new(Mutex::new(None));
    let release_for_observer = release_slot.clone();
    opts.host_switch_phase_observer = Some(Arc::new(move |phase| {
        if phase == HostSwitchPhase::Prepared
            && let Some(release) = release_for_observer.lock().unwrap().take()
        {
            release.notify_one();
        }
    }));
    let gated = GatedPollServiceClient::new(service.clone());
    opts = opts.with_service_client(Arc::new(gated.clone()));
    let mut ctx = init_state(opts, tmp, sim).await;
    ctx.sim.lock().unwrap().status = stale_status.clone();
    ctx.state
        .install_service_backend(stale_status.clone())
        .unwrap();
    set_tun_enabled_setting(&mut ctx.state.storage.settings, true);
    ctx.state
        .save_settings_to_disk(ctx.state.storage.settings.clone())
        .await
        .unwrap();

    let (started, release) = gated.arm(stale_status.clone());
    *release_slot.lock().unwrap() = Some(release);
    ctx.state.start_service_poll();
    GatedPollServiceClient::wait_started(&started).await;

    ctx.sim.lock().unwrap().unreachable = true;
    let err = ctx.state.switch_tun_inner(false, 2).await.unwrap_err();
    assert_ne!(err.kind, AppErrorKind::HostSwitchInProgress);
    assert!(ctx.state.host.host_switch.is_none());
    assert_eq!(ctx.state.host.active_host, HostKind::Local);
    assert!(ctx.state.host.host_ownership_unconfirmed);
    let baseline_mixed_port = ctx.state.snapshot.service.mixed_port;
    let baseline_service_state = ctx.state.snapshot.service.state;
    let baseline_core_gen = ctx.state.snapshot.service.core_generation.clone();
    let baseline_cache_gen = ctx
        .state
        .host
        .service_status_cache
        .as_ref()
        .and_then(|s| s.core_generation);

    let finished = finish_active_poll(&mut ctx.state).await;
    assert!(matches!(finished.outcome, Some(Ok(_))));
    ctx.state.complete_service_poll_from(finished).await;

    assert_eq!(
        ctx.state.host.active_host,
        HostKind::Local,
        "stale pre-switch running poll must not re-adopt service host after rollback to local"
    );
    assert!(ctx.state.host.host_ownership_unconfirmed);
    assert_eq!(ctx.state.snapshot.service.mixed_port, baseline_mixed_port);
    assert_eq!(ctx.state.snapshot.service.state, baseline_service_state);
    assert_eq!(
        ctx.state.snapshot.service.core_generation,
        baseline_core_gen
    );
    assert_eq!(
        ctx.state
            .host
            .service_status_cache
            .as_ref()
            .and_then(|s| s.core_generation),
        baseline_cache_gen
    );
    assert_refresh_blocked(&mut ctx.state).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_stale_poll_after_slot_cleared_or_replaced_is_ignored() {
    let (mut ctx, gated) = local_to_service_context().await;
    let mut stale_status = ctx.sim.lock().unwrap().status.clone();
    stale_status.actual_mixed_port = Some(STALE_PORT);
    let (started, _release) = gated.arm(stale_status.clone());
    ctx.state.start_service_poll();
    GatedPollServiceClient::wait_started(&started).await;
    let (old_id, old_epoch) = {
        let poll = ctx.state.host.active_service_poll.as_ref().unwrap();
        (poll.id, poll.epoch)
    };
    ctx.state.cancel_active_service_poll();
    assert!(ctx.state.host.active_service_poll.is_none());

    set_failed_service_start(&ctx.sim);
    ctx.state.switch_tun_inner(true, 2).await.unwrap_err();
    assert!(ctx.state.host.host_switch.is_none());
    assert!(ctx.state.host.host_ownership_unconfirmed);

    ctx.state
        .complete_service_poll_from(ServicePollFinished {
            id: old_id,
            epoch: old_epoch,
            outcome: Some(Ok(stale_status.clone())),
        })
        .await;
    assert!(ctx.state.host.host_ownership_unconfirmed);
    assert_ne!(ctx.state.snapshot.service.mixed_port, Some(STALE_PORT));

    let mut current_status = stale_status.clone();
    current_status.actual_mixed_port = Some(FRESH_PORT);
    let (second_started, second_release) = gated.arm(current_status);
    ctx.state.start_service_poll();
    let new_id = ctx.state.host.active_service_poll.as_ref().unwrap().id;
    assert_ne!(new_id, old_id);
    GatedPollServiceClient::wait_started(&second_started).await;

    ctx.state
        .complete_service_poll_from(ServicePollFinished {
            id: old_id,
            epoch: old_epoch,
            outcome: Some(Ok(stale_status)),
        })
        .await;
    assert_eq!(
        ctx.state.host.active_service_poll.as_ref().map(|p| p.id),
        Some(new_id)
    );
    assert!(ctx.state.host.host_ownership_unconfirmed);

    second_release.notify_one();
    let current = finish_active_poll(&mut ctx.state).await;
    ctx.state.complete_service_poll_from(current).await;
    assert!(!ctx.state.host.host_ownership_unconfirmed);
    assert_eq!(ctx.state.snapshot.service.mixed_port, Some(FRESH_PORT));
}
