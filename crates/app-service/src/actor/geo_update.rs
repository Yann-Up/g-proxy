use std::path::{Path, PathBuf};
use std::sync::Arc;

use core_manager::atomic_write::atomic_write_bytes;
use core_manager::geo::{
    GeoCommitHooks, GeoError, GeoProvenance, commit_geo_bundle, read_verified_provenance,
    restore_geo_bundle, sha256_hex, validate_geo_bytes, write_provenance_sidecar,
};
use core_manager::supervisor::CoreState;
use service_ipc::{ApplyGeoUpdateCommand, GeoUpdateFileSpec, ServiceCoreState};
use subscription::geo_update::{
    DownloadedGeoBundle, GeoFetchStage, GeoSourceEndpoints, GeoUpdateError,
    default_geo_download_options, download_verified_geo_bundle,
};
use subscription::profile::SubscriptionUpdatePolicy;
use tokio::sync::oneshot;
use uuid::Uuid;

use super::*;

const GEO_EVENT_CHANNEL_CAPACITY: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoUpdateStage {
    Idle,
    CheckingSource,
    Downloading,
    Verifying,
    Applying,
    ReloadingCore,
    Succeeded,
    NoChange,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoUpdateProgress {
    pub stage: GeoUpdateStage,
    pub percent: u8,
    pub message: String,
}

impl GeoUpdateProgress {
    pub fn initial() -> Self {
        Self {
            stage: GeoUpdateStage::Idle,
            percent: 0,
            message: "尚未开始 Geo 数据更新".to_owned(),
        }
    }

    pub fn bounded(stage: GeoUpdateStage, percent: u8, msg: impl Into<String>) -> Self {
        let raw: String = msg.into();
        Self {
            stage,
            percent: percent.min(100),
            message: raw.chars().take(200).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoUpdateReport {
    pub commit_sha: String,
    pub updated: bool,
    pub core_reloaded: bool,
    pub core_running: bool,
    pub already_current: bool,
    pub via_proxy: bool,
    pub message: String,
}

impl GeoUpdateReport {
    pub fn short_commit(&self) -> &str {
        &self.commit_sha[..self.commit_sha.len().min(12)]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoUpdateEvent {
    Progress(GeoUpdateProgress),
    Done(Result<GeoUpdateReport, AppError>),
}

#[derive(Debug)]
pub struct GeoUpdateTicket {
    pub events_rx: async_channel::Receiver<GeoUpdateEvent>,
}

impl GeoUpdateTicket {
    pub async fn next_event(&self) -> Option<GeoUpdateEvent> {
        self.events_rx.recv().await.ok()
    }

    pub async fn wait(self) -> Result<GeoUpdateReport, AppError> {
        while let Some(event) = self.next_event().await {
            if let GeoUpdateEvent::Done(result) = event {
                return result;
            }
        }
        Err(AppError::new(
            AppErrorKind::ActorClosed,
            "Geo 更新事件通道在结果到达前关闭",
        ))
    }
}

pub(crate) struct GeoUpdateInFlight {
    pub id: u64,
    pub host: HostKind,
    pub cancel: CancellationToken,
}

pub(crate) struct GeoUpdateDone {
    pub id: u64,
    pub host_at_start: HostKind,
    pub result: Result<GeoUpdateReport, AppError>,
    pub events_tx: async_channel::Sender<GeoUpdateEvent>,
}

pub(crate) struct GeoUpdateActorState {
    pub next_id: u64,
    pub in_flight: Option<GeoUpdateInFlight>,
    pub done_tx: async_channel::Sender<GeoUpdateDone>,
    pub done_rx: async_channel::Receiver<GeoUpdateDone>,
}

impl GeoUpdateActorState {
    pub fn new() -> Self {
        let (done_tx, done_rx) = async_channel::bounded(4);
        Self {
            next_id: 0,
            in_flight: None,
            done_tx,
            done_rx,
        }
    }
}

impl AppActorHandle {
    pub async fn start_geo_update(
        &self,
        policy: SubscriptionUpdatePolicy,
    ) -> Result<GeoUpdateTicket, AppError> {
        if self
            .inner
            .shut_down
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(AppError::shutting_down());
        }
        let (events_tx, events_rx) = async_channel::bounded(GEO_EVENT_CHANNEL_CAPACITY);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(ActorQuery::StartGeoUpdate {
                policy,
                events_tx,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                AppError::new(AppErrorKind::ActorClosed, "actor query channel is closed")
            })?;
        match reply_rx.await {
            Ok(Ok(())) => Ok(GeoUpdateTicket { events_rx }),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(AppError::new(
                AppErrorKind::ActorClosed,
                "actor dropped geo update admission response",
            )),
        }
    }

    pub async fn update_geo_data(
        &self,
        policy: SubscriptionUpdatePolicy,
    ) -> Result<GeoUpdateReport, AppError> {
        let ticket = self.start_geo_update(policy).await?;
        ticket.wait().await
    }
}

fn is_geo_stale_on_actor(state: &ActorState, entry: &GeoUpdateInFlight) -> bool {
    entry.cancel.is_cancelled()
        || state.host.active_host != entry.host
        || state.host.host_switch.is_some()
        || matches!(
            state.snapshot.phase,
            ActorPhase::ShuttingDown | ActorPhase::Stopped
        )
}

impl ActorState {
    pub(crate) fn start_geo_update_from_query(
        &mut self,
        policy: SubscriptionUpdatePolicy,
        events_tx: async_channel::Sender<GeoUpdateEvent>,
        reply: oneshot::Sender<Result<(), AppError>>,
    ) {
        let res = self.admit_geo_update(policy, events_tx);
        let _ = reply.send(res);
    }

    fn admit_geo_update(
        &mut self,
        policy: SubscriptionUpdatePolicy,
        events_tx: async_channel::Sender<GeoUpdateEvent>,
    ) -> Result<(), AppError> {
        if matches!(
            self.snapshot.phase,
            ActorPhase::ShuttingDown | ActorPhase::Stopped
        ) {
            return Err(AppError::shutting_down());
        }
        if self.geo_update.in_flight.is_some() {
            return Err(AppError::new(
                AppErrorKind::QueueFull,
                "已有 Geo 数据更新正在进行，请等待当前任务完成",
            ));
        }
        if self.host.host_switch.is_some() || self.persisted_host_switch_present() {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "宿主切换进行中，拒绝启动 Geo 数据更新",
            ));
        }
        let mixed_port = self.storage.settings.mixed_port;
        if matches!(policy, SubscriptionUpdatePolicy::Proxy)
            && !(1024..=65535).contains(&mixed_port)
        {
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "本地代理端口无效：必须处于 1024..=65535 范围内",
            ));
        }

        self.geo_update.next_id = self.geo_update.next_id.saturating_add(1);
        let id = self.geo_update.next_id;
        let host_at_start = self.host.active_host;
        let cancel = CancellationToken::new();
        self.geo_update.in_flight = Some(GeoUpdateInFlight {
            id,
            host: host_at_start,
            cancel: cancel.clone(),
        });

        let local_gen_at_start = self
            .host
            .core
            .as_ref()
            .and_then(|c| running_core_gen(&c.status()));
        let paths = self.storage.paths.clone();
        let core_backend = self.host.core.clone();
        let service_client = self.host.service_client.clone();
        let mut dl_options = default_geo_download_options();
        dl_options.total_timeout = self
            .options
            .download_options
            .total_timeout
            .max(std::time::Duration::from_secs(90))
            .min(std::time::Duration::from_secs(120));
        dl_options.connect_timeout = self.options.download_options.connect_timeout;
        let endpoints = self
            .options
            .geo_source_endpoints
            .clone()
            .unwrap_or_else(GeoSourceEndpoints::fixed_production);
        let done_send = self.geo_update.done_tx.clone();

        tokio::spawn(async move {
            let result = run_geo_update_job(
                host_at_start,
                local_gen_at_start,
                policy,
                mixed_port,
                paths,
                core_backend,
                service_client,
                dl_options,
                endpoints,
                &events_tx,
                &cancel,
            )
            .await;
            let _ = done_send
                .send(GeoUpdateDone {
                    id,
                    host_at_start,
                    result,
                    events_tx,
                })
                .await;
        });
        Ok(())
    }

    pub(crate) fn reconcile_geo_update_guard(&mut self) {
        let stale = match self.geo_update.in_flight.as_ref() {
            Some(entry) => is_geo_stale_on_actor(self, entry),
            None => false,
        };
        if stale && let Some(entry) = self.geo_update.in_flight.as_ref() {
            entry.cancel.cancel();
        }
    }

    pub(crate) async fn handle_geo_update_done(&mut self, done: GeoUpdateDone) {
        let matches_current = self
            .geo_update
            .in_flight
            .as_ref()
            .is_some_and(|g| g.id == done.id);
        if matches_current {
            self.geo_update.in_flight = None;
        }
        let valid = matches_current
            && self.host.active_host == done.host_at_start
            && self.host.host_switch.is_none()
            && !self.persisted_host_switch_present()
            && !matches!(
                self.snapshot.phase,
                ActorPhase::ShuttingDown | ActorPhase::Stopped
            );

        let final_result = if valid {
            done.result
        } else {
            let msg = if matches!(
                self.snapshot.phase,
                ActorPhase::ShuttingDown | ActorPhase::Stopped
            ) {
                "应用正在关闭，Geo 更新结果被忽略".to_owned()
            } else {
                "Geo 更新结果已过期（宿主、代次或任务状态已变化），未作为当前结果采用".to_owned()
            };
            Err(AppError::new(AppErrorKind::CoreLifecycle, msg))
        };

        match &final_result {
            Ok(report) => {
                let stage = if report.already_current {
                    GeoUpdateStage::NoChange
                } else {
                    GeoUpdateStage::Succeeded
                };
                let _ = done
                    .events_tx
                    .send(GeoUpdateEvent::Progress(GeoUpdateProgress::bounded(
                        stage,
                        100,
                        report.message.clone(),
                    )))
                    .await;
            }
            Err(err) => {
                let msg = format!("Geo 更新未完成：{}", err.message);
                let _ = done
                    .events_tx
                    .send(GeoUpdateEvent::Progress(GeoUpdateProgress::bounded(
                        GeoUpdateStage::Failed,
                        100,
                        msg,
                    )))
                    .await;
            }
        }
        let _ = done
            .events_tx
            .send(GeoUpdateEvent::Done(final_result))
            .await;
    }
}

fn send_stage(
    events_tx: &async_channel::Sender<GeoUpdateEvent>,
    stage: GeoUpdateStage,
    percent: u8,
    msg: impl Into<String>,
) {
    let _ = events_tx.try_send(GeoUpdateEvent::Progress(GeoUpdateProgress::bounded(
        stage, percent, msg,
    )));
}

fn geo_err_to_app(err: GeoUpdateError) -> AppError {
    match err {
        GeoUpdateError::Cancelled => {
            AppError::new(AppErrorKind::CoreLifecycle, "Geo 数据更新已取消或被取代")
        }
        other => AppError::new(AppErrorKind::ProfileDownload, other.to_string()),
    }
}

fn running_core_gen(status: &core_manager::CoreStatus) -> Option<String> {
    match &status.state {
        CoreState::Running { core_generation } => Some(core_generation.clone()),
        _ => None,
    }
}

fn on_disk_matches_bundle(dir: &Path, provenance: &GeoProvenance) -> bool {
    provenance.files.iter().all(|expected| {
        std::fs::read(dir.join(&expected.name))
            .ok()
            .is_some_and(|b| b.len() as u64 == expected.size && sha256_hex(&b) == expected.sha256)
    })
}

struct LocalCommitHooks {
    cancel: CancellationToken,
}

impl GeoCommitHooks for LocalCommitHooks {
    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == 0 && self.cancel.is_cancelled() {
            Err(GeoError::Io {
                operation: "cancelled before geo commit",
                kind: std::io::ErrorKind::Interrupted,
            })
        } else {
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_geo_update_job(
    host_kind: HostKind,
    local_gen_at_start: Option<String>,
    policy: SubscriptionUpdatePolicy,
    mixed_port: u16,
    paths: AppPaths,
    core_backend: Option<Arc<dyn CoreBackend>>,
    service_client: Option<Arc<dyn ServiceClient>>,
    dl_options: DownloadOptions,
    endpoints: GeoSourceEndpoints,
    events_tx: &async_channel::Sender<GeoUpdateEvent>,
    cancel: &CancellationToken,
) -> Result<GeoUpdateReport, AppError> {
    send_stage(
        events_tx,
        GeoUpdateStage::CheckingSource,
        5,
        "正在检查上游不可变版本（release 分支 commit 与发布摘要）…",
    );
    let cb_events = events_tx.clone();
    let stage_cb = move |stage: GeoFetchStage| match stage {
        GeoFetchStage::ResolveCommit => send_stage(
            &cb_events,
            GeoUpdateStage::CheckingSource,
            5,
            "正在解析上游 release 分支不可变 commit SHA…",
        ),
        GeoFetchStage::ResolveAssets => send_stage(
            &cb_events,
            GeoUpdateStage::CheckingSource,
            12,
            "正在核对非草稿/非预发布资产的 SHA-256 digest…",
        ),
        GeoFetchStage::Download { index, name } => send_stage(
            &cb_events,
            GeoUpdateStage::Downloading,
            15 + (index as u8).min(2) * 20,
            format!("正在下载 {}（{}/3）…", name, index + 1),
        ),
        GeoFetchStage::Verify { index, name } => send_stage(
            &cb_events,
            GeoUpdateStage::Verifying,
            25 + (index as u8).min(2) * 20,
            format!(
                "正在校验 {} 的 SHA-256、大小与格式（{}/3）…",
                name,
                index + 1
            ),
        ),
    };
    let bundle = download_verified_geo_bundle(
        &endpoints,
        dl_options,
        policy,
        Some(mixed_port),
        Some(&stage_cb),
        Some(cancel),
    )
    .await
    .map_err(geo_err_to_app)?;
    if cancel.is_cancelled() {
        return Err(AppError::new(
            AppErrorKind::CoreLifecycle,
            "Geo 数据更新已取消或被取代",
        ));
    }
    bundle
        .provenance
        .validate()
        .map_err(|_| AppError::new(AppErrorKind::StorageFailed, "Geo provenance 校验失败"))?;
    for (name, bytes) in &bundle.files {
        validate_geo_bytes(name, bytes)
            .map_err(|e| AppError::new(AppErrorKind::ProfileDownload, e.to_string()))?;
    }

    match host_kind {
        HostKind::Local => {
            apply_local_job(
                bundle,
                local_gen_at_start,
                core_backend,
                paths,
                events_tx,
                cancel,
            )
            .await
        }
        HostKind::Service => {
            apply_service_job(bundle, service_client, paths, events_tx, cancel).await
        }
    }
}

async fn apply_local_job(
    bundle: DownloadedGeoBundle,
    local_gen_at_start: Option<String>,
    core_backend: Option<Arc<dyn CoreBackend>>,
    paths: AppPaths,
    events_tx: &async_channel::Sender<GeoUpdateEvent>,
    cancel: &CancellationToken,
) -> Result<GeoUpdateReport, AppError> {
    let core = core_backend.ok_or_else(|| {
        AppError::new(
            AppErrorKind::CoreNotFound,
            "本地内核后端未初始化，无法提交 Geo 更新",
        )
    })?;
    let target_dir = paths.core_data_dir();
    let commit_sha = bundle.provenance.commit_sha.clone();
    let short = commit_sha[..12.min(commit_sha.len())].to_owned();
    let via_proxy = bundle.via_proxy;
    let cur_before = core.status();
    let cur_gen_before = running_core_gen(&cur_before);
    if cur_gen_before != local_gen_at_start {
        return Err(AppError::new(
            AppErrorKind::CoreLifecycle,
            "下载期间内核运行代次已变化，已放弃应用本次 Geo 更新",
        ));
    }
    let was_running = cur_gen_before.is_some();
    if !was_running && !matches!(cur_before.state, CoreState::Stopped) {
        return Err(AppError::new(
            AppErrorKind::CoreLifecycle,
            "内核正处于启动/停止/重启转换中，已放弃 Geo 提交，请稍后重试",
        ));
    }

    let check_dir = target_dir.clone();
    let check_prov = bundle.provenance.clone();
    let hooks: Arc<dyn GeoCommitHooks> = Arc::new(LocalCommitHooks {
        cancel: cancel.clone(),
    });
    let hooks_check = hooks.clone();
    let already_current = tokio::task::spawn_blocking(move || {
        if on_disk_matches_bundle(&check_dir, &check_prov) {
            if read_verified_provenance(&check_dir).as_ref() != Some(&check_prov) {
                write_provenance_sidecar(&check_dir, &check_prov, hooks_check.as_ref())
                    .map_err(|e| AppError::new(AppErrorKind::StorageFailed, e.to_string()))?;
            }
            return Ok(true);
        }
        Ok(false)
    })
    .await
    .map_err(|_| AppError::new(AppErrorKind::StorageFailed, "Geo 本地状态检查任务失败"))??;

    if already_current {
        return Ok(GeoUpdateReport {
            commit_sha,
            updated: false,
            core_reloaded: false,
            core_running: was_running,
            already_current: true,
            via_proxy,
            message: format!("当前 Geo 数据已是最新版本（commit {short}），文件与内核均未改动"),
        });
    }

    if cancel.is_cancelled() {
        return Err(AppError::new(
            AppErrorKind::CoreLifecycle,
            "Geo 数据更新在提交前被取消，未修改本地文件",
        ));
    }

    send_stage(
        events_tx,
        GeoUpdateStage::Applying,
        85,
        "正在停止内核静默并原子提交全部三个 Geo 文件…",
    );
    if was_running {
        core.stop().await.map_err(|e| {
            AppError::new(
                AppErrorKind::CoreLifecycle,
                format!("Geo 更新前停止内核失败，未修改 Geo 文件：{e}"),
            )
        })?;
    }

    let commit_files = bundle.files;
    let commit_prov = bundle.provenance;
    let commit_dir = target_dir.clone();
    let commit_hooks = hooks.clone();
    let commit_out = tokio::task::spawn_blocking(move || {
        commit_geo_bundle(
            &commit_dir,
            &commit_files,
            &commit_prov,
            commit_hooks.as_ref(),
        )
    })
    .await
    .map_err(|_| AppError::new(AppErrorKind::StorageFailed, "Geo 原子提交任务失败"))?;

    let snapshot = match commit_out {
        Ok(snap) => snap,
        Err(commit_err) => {
            let recovery = if was_running {
                core.restart().await.is_ok()
            } else {
                true
            };
            let tail = if recovery {
                "原 Geo 数据已回滚恢复"
            } else {
                "原 Geo 数据已回滚，但内核恢复重启失败，请检查内核状态"
            };
            return Err(AppError::new(
                AppErrorKind::StorageFailed,
                format!("Geo 文件原子提交失败（{commit_err}），{tail}"),
            ));
        }
    };

    if cancel.is_cancelled() {
        let rb_dir = target_dir.clone();
        let rb_hooks = hooks;
        let _ = tokio::task::spawn_blocking(move || {
            restore_geo_bundle(&rb_dir, &snapshot, rb_hooks.as_ref())
        })
        .await;
        if was_running {
            let _ = core.restart().await;
        }
        return Err(AppError::new(
            AppErrorKind::CoreLifecycle,
            "Geo 更新在提交期间被取消，已恢复原 Geo 文件且未应用新数据",
        ));
    }

    if !was_running {
        return Ok(GeoUpdateReport {
            commit_sha,
            updated: true,
            core_reloaded: false,
            core_running: false,
            already_current: false,
            via_proxy,
            message: format!("Geo 数据已更新至 {short}（内核当前未运行，下次启动时生效）"),
        });
    }

    send_stage(
        events_tx,
        GeoUpdateStage::ReloadingCore,
        95,
        "全部 Geo 文件已提交，正在重启内核热重载 Geo 数据…",
    );
    let reload_ok = match core.restart().await {
        Ok(st) => matches!(st.state, CoreState::Running { .. }),
        Err(_) => false,
    };
    if reload_ok {
        let after = core.status();
        if running_core_gen(&after).is_some() {
            return Ok(GeoUpdateReport {
                commit_sha,
                updated: true,
                core_reloaded: true,
                core_running: true,
                already_current: false,
                via_proxy,
                message: format!("Geo 数据已更新至 {short}，内核已重启并重载新 Geo 数据"),
            });
        }
    }

    let rb_dir = target_dir.clone();
    let rb_hooks = hooks;
    let rollback = tokio::task::spawn_blocking(move || {
        restore_geo_bundle(&rb_dir, &snapshot, rb_hooks.as_ref())
    })
    .await;
    let recovery = core.restart().await.is_ok();
    let msg = if matches!(rollback, Ok(Ok(()))) && recovery {
        "Geo 更新后内核重载未进入运行状态，已回滚原 Geo 版本并恢复旧内核".to_owned()
    } else {
        "Geo 更新后内核重载失败，且回滚或恢复重启未完全成功，请检查内核运行状态".to_owned()
    };
    Err(AppError::new(AppErrorKind::CoreLifecycle, msg))
}

async fn apply_service_job(
    bundle: DownloadedGeoBundle,
    service_client: Option<Arc<dyn ServiceClient>>,
    paths: AppPaths,
    events_tx: &async_channel::Sender<GeoUpdateEvent>,
    cancel: &CancellationToken,
) -> Result<GeoUpdateReport, AppError> {
    let client = service_client.ok_or_else(|| {
        AppError::new(
            AppErrorKind::ServiceUnavailable,
            "服务模式客户端未连接，无法执行 Geo 更新",
        )
    })?;
    let st = client
        .status()
        .await
        .map_err(|e| AppError::from_service_api(AppErrorKind::ServiceUnavailable, &e))?;
    if matches!(
        st.state,
        ServiceCoreState::Starting | ServiceCoreState::Restarting | ServiceCoreState::Stopping
    ) {
        return Err(AppError::new(
            AppErrorKind::CoreLifecycle,
            "服务内核正处于启动/重启/停止转换中，请稍后重试 Geo 更新",
        ));
    }
    if cancel.is_cancelled() {
        return Err(AppError::new(
            AppErrorKind::CoreLifecycle,
            "Geo 更新在发送服务请求前被取消",
        ));
    }

    let operation_id = Uuid::new_v4();
    let staging_path: PathBuf = paths
        .root()
        .join(service_ipc::geo::GEO_STAGING_ROOT_LEAF)
        .join(operation_id.simple().to_string());
    let staging_str = staging_path.to_string_lossy().replace('/', "\\");
    let cmd_files: Vec<GeoUpdateFileSpec> = bundle
        .files
        .iter()
        .map(|(name, bytes)| GeoUpdateFileSpec {
            name: name.clone(),
            sha256: sha256_hex(bytes),
            size: bytes.len() as u64,
        })
        .collect();
    let staging_for_write = staging_path.clone();
    let files_for_write = bundle.files.clone();
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        std::fs::create_dir_all(&staging_for_write).map_err(|e| {
            AppError::new(
                AppErrorKind::StorageFailed,
                format!("创建 Geo 用户暂存目录失败：{e}"),
            )
        })?;
        for (name, bytes) in &files_for_write {
            atomic_write_bytes(&staging_for_write.join(name), bytes).map_err(|e| {
                AppError::new(
                    AppErrorKind::StorageFailed,
                    format!("写入 Geo 暂存文件失败：{e}"),
                )
            })?;
        }
        Ok(())
    })
    .await
    .map_err(|_| AppError::new(AppErrorKind::StorageFailed, "写入 Geo 暂存任务失败"))??;

    let cmd = ApplyGeoUpdateCommand {
        operation_id,
        op_seq: 0,
        expected_core_generation: st.core_generation,
        staging_dir: staging_str,
        commit_sha: bundle.provenance.commit_sha.clone(),
        release_id: bundle.provenance.release_id.unwrap_or(1),
        asset_ids: bundle.provenance.asset_ids.clone(),
        files: cmd_files,
    };
    if let Err(err) = cmd.validate() {
        cleanup_service_staging(&staging_path, operation_id).await;
        return Err(AppError::new(
            AppErrorKind::CoreConfigRejected,
            format!("Geo 更新请求校验失败：{}", err.message),
        ));
    }

    send_stage(
        events_tx,
        GeoUpdateStage::Applying,
        88,
        "用户暂存文件已写入，正在由服务二次复核 SHA-256 并原子替换受保护目录…",
    );
    let resp = client.apply_geo_update(cmd).await;
    cleanup_service_staging(&staging_path, operation_id).await;
    let r = resp.map_err(|e| AppError::from_service_api(AppErrorKind::CoreLifecycle, &e))?;

    let short = &r.commit_sha[..12.min(r.commit_sha.len())];
    let (already_current, msg) = if !r.updated {
        (
            true,
            format!("服务当前 Geo 数据已是目标版本（commit {short}），无需重复替换或重启"),
        )
    } else if r.reloaded && r.core_running {
        (
            false,
            format!("Geo 数据已更新至 {short}，服务已完成受保护替换并重启内核生效"),
        )
    } else {
        (
            false,
            format!("Geo 数据已更新至 {short} 的受保护目录（内核未运行，下次启动生效）"),
        )
    };
    Ok(GeoUpdateReport {
        commit_sha: r.commit_sha,
        updated: r.updated,
        core_reloaded: r.updated && r.reloaded && r.core_running,
        core_running: r.core_running,
        already_current,
        via_proxy: bundle.via_proxy,
        message: msg,
    })
}

async fn cleanup_service_staging(staging_path: &Path, operation_id: Uuid) {
    let p = staging_path.to_path_buf();
    let expected_leaf = operation_id.simple().to_string();
    let _ = tokio::task::spawn_blocking(move || {
        let leaf_ok = p
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s == expected_leaf);
        let parent_ok = p
            .parent()
            .and_then(Path::file_name)
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case(service_ipc::geo::GEO_STAGING_ROOT_LEAF));
        let meta_ok = std::fs::symlink_metadata(&p)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if leaf_ok && parent_ok && meta_ok {
            let _ = std::fs::remove_dir_all(&p);
        }
    })
    .await;
}

pub fn source_label_zh(source_label: &str, commit_sha: Option<&str>) -> String {
    if commit_sha.is_none() {
        return "未验证来源/本地已有文件".to_owned();
    }
    match source_label {
        "core-pins-baseline" => "core-pins.json 离线固定基线".to_owned(),
        "github-meta-rules-dat" => "GitHub 上游 digest 已验证更新".to_owned(),
        _ => "已验证来源".to_owned(),
    }
}

pub fn map_ipc_status_to_core_fields(
    status: &mut CoreResourceStatus,
    gs: &service_ipc::GeoStatusResult,
) {
    status.geo_commit_sha = gs.commit_sha.clone();
    status.geo_source_label = source_label_zh(&gs.source_label, gs.commit_sha.as_deref());
    for entry in &gs.files {
        if let Some(g) = status.geodata.iter_mut().find(|g| g.name == entry.name) {
            g.present = entry.present;
            g.bytes = entry.bytes;
        }
    }
}
