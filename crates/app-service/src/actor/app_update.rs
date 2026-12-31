use std::path::PathBuf;
use std::time::Duration;

use gpui_proxy_platform::app_update::{AppInstallMode, launch_verified_installer};
use subscription::app_update::{
    AppUpdateArtifactKind, AppUpdateCheckOptions, AppUpdateCheckResult, AppUpdateDownloadOptions,
    AppUpdateDownloadProgress, AppUpdateDownloadResult, AppUpdateSourcePreference,
    ResolvedUpdateSource, check_app_update, download_verified_app_update,
    verify_downloaded_update_file,
};
use subscription::profile::SubscriptionUpdatePolicy;
use tokio::sync::oneshot;

use super::*;
use crate::snapshot::AppUpdateDownloadStatus;

pub const DEFAULT_APP_UPDATE_INITIAL_DELAY: Duration = Duration::from_secs(45);
pub const DEFAULT_APP_UPDATE_COOLDOWN: Duration = Duration::from_secs(24 * 3600);
const UI_STATE_LAST_APP_UPDATE_CHECK_KEY: &str = "last_app_update_check_unix";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppUpdateLaunchOutcome {
    /// NSIS installer launched as a detached process; caller should exit gracefully.
    InstallerLaunched { file_path: PathBuf },
    /// Portable / dev build: verified archive is ready in staging directory for manual replacement.
    OpenDirectory { dir: PathBuf, file_path: PathBuf },
}

pub(crate) struct AppUpdateCheckDone {
    pub is_auto: bool,
    pub result: Result<AppUpdateCheckResult, AppError>,
    pub reply: Option<oneshot::Sender<Result<AppUpdateCheckResult, AppError>>>,
}

pub(crate) struct AppUpdateDownloadProgressMsg {
    pub id: u64,
    pub version: String,
    pub source: ResolvedUpdateSource,
    pub progress: AppUpdateDownloadProgress,
}

pub(crate) struct AppUpdateDownloadDone {
    pub id: u64,
    pub version: String,
    pub artifact_kind: AppUpdateArtifactKind,
    pub result: Result<AppUpdateDownloadResult, AppError>,
}

pub(crate) struct AppUpdateDownloadInFlight {
    pub id: u64,
    pub cancel: CancellationToken,
}

pub(crate) struct AppUpdateActorState {
    pub next_check_at: Option<TokioInstant>,
    pub check_in_flight: bool,
    pub check_done_tx: async_channel::Sender<AppUpdateCheckDone>,
    pub check_done_rx: async_channel::Receiver<AppUpdateCheckDone>,
    pub next_download_id: u64,
    pub download_in_flight: Option<AppUpdateDownloadInFlight>,
    pub download_progress_tx: async_channel::Sender<AppUpdateDownloadProgressMsg>,
    pub download_progress_rx: async_channel::Receiver<AppUpdateDownloadProgressMsg>,
    pub download_done_tx: async_channel::Sender<AppUpdateDownloadDone>,
    pub download_done_rx: async_channel::Receiver<AppUpdateDownloadDone>,
}

impl AppUpdateActorState {
    pub fn new() -> Self {
        let (check_done_tx, check_done_rx) = async_channel::bounded(4);
        let (download_progress_tx, download_progress_rx) = async_channel::bounded(32);
        let (download_done_tx, download_done_rx) = async_channel::bounded(4);
        Self {
            next_check_at: None,
            check_in_flight: false,
            check_done_tx,
            check_done_rx,
            next_download_id: 0,
            download_in_flight: None,
            download_progress_tx,
            download_progress_rx,
            download_done_tx,
            download_done_rx,
        }
    }
}

impl AppActorHandle {
    /// Checks for a newer GProxy release using an explicit or persisted update source preference.
    pub async fn check_app_update_with_source(
        &self,
        current_version: impl Into<String>,
        policy: SubscriptionUpdatePolicy,
        source_override: Option<AppUpdateSourcePreference>,
    ) -> Result<AppUpdateCheckResult, AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(ActorQuery::CheckAppUpdate {
                current_version: current_version.into(),
                policy,
                source_override,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                AppError::new(AppErrorKind::ActorClosed, "actor query channel is closed")
            })?;
        reply_rx
            .await
            .map_err(|_| AppError::new(AppErrorKind::ActorClosed, "actor dropped query response"))?
    }

    pub async fn start_app_update_download(
        &self,
        policy: SubscriptionUpdatePolicy,
    ) -> Result<(), AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(ActorQuery::StartAppUpdateDownload {
                policy,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                AppError::new(AppErrorKind::ActorClosed, "actor query channel is closed")
            })?;
        reply_rx
            .await
            .map_err(|_| AppError::new(AppErrorKind::ActorClosed, "actor dropped query response"))?
    }

    pub async fn cancel_app_update_download(&self) -> Result<(), AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(ActorQuery::CancelAppUpdateDownload { reply: reply_tx })
            .await
            .map_err(|_| {
                AppError::new(AppErrorKind::ActorClosed, "actor query channel is closed")
            })?;
        reply_rx
            .await
            .map_err(|_| AppError::new(AppErrorKind::ActorClosed, "actor dropped query response"))?
    }

    pub async fn launch_downloaded_app_update(&self) -> Result<AppUpdateLaunchOutcome, AppError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.inner
            .query_tx
            .send(ActorQuery::LaunchDownloadedAppUpdate { reply: reply_tx })
            .await
            .map_err(|_| {
                AppError::new(AppErrorKind::ActorClosed, "actor query channel is closed")
            })?;
        reply_rx
            .await
            .map_err(|_| AppError::new(AppErrorKind::ActorClosed, "actor dropped query response"))?
    }
}

impl ActorState {
    pub(crate) fn compute_next_app_update_check_instant(
        &self,
        initial: bool,
    ) -> Option<TokioInstant> {
        if !self.storage.settings.auto_check_app_update {
            return None;
        }
        let cooldown = self
            .options
            .app_update_cooldown
            .max(Duration::from_millis(50));
        let now_unix = now_unix_seconds();
        let remaining_cooldown = match self.snapshot.app_update.last_checked_at_unix {
            Some(last) if last > 0 && now_unix >= last => {
                let elapsed = Duration::from_secs((now_unix - last) as u64);
                cooldown.saturating_sub(elapsed)
            }
            _ => Duration::ZERO,
        };
        let min_delay = if initial {
            self.options.app_update_initial_delay
        } else {
            Duration::from_millis(50)
        };
        Some(TokioInstant::now() + remaining_cooldown.max(min_delay))
    }

    pub(crate) fn arm_app_update_timer(&mut self, initial: bool) {
        self.app_update.next_check_at = self.compute_next_app_update_check_instant(initial);
    }

    pub(crate) fn reconcile_app_update_guard(&mut self) {
        if matches!(
            self.snapshot.phase,
            ActorPhase::ShuttingDown | ActorPhase::Stopped
        ) {
            self.app_update.next_check_at = None;
            if let Some(in_flight) = self.app_update.download_in_flight.take() {
                in_flight.cancel.cancel();
            }
        }
    }

    fn current_local_proxy_port(&self) -> Option<u16> {
        self.snapshot.core.is_running().then(|| {
            self.snapshot
                .settings
                .actual_mixed_port
                .filter(|&p| p != 0)
                .unwrap_or(self.snapshot.settings.mixed_port)
        })
    }

    fn build_app_update_check_options(
        &self,
        policy: SubscriptionUpdatePolicy,
        source_override: Option<AppUpdateSourcePreference>,
    ) -> AppUpdateCheckOptions {
        let mut opts = self
            .options
            .app_update_check_options_override
            .clone()
            .unwrap_or_default();
        opts.source = source_override.unwrap_or_else(|| {
            AppUpdateSourcePreference::from_setting(&self.storage.settings.app_update_source)
        });
        opts.policy = policy;
        opts.local_proxy_port = self.current_local_proxy_port();
        opts
    }

    pub(crate) fn handle_check_app_update_query(
        &mut self,
        current_version: String,
        policy: SubscriptionUpdatePolicy,
        source_override: Option<AppUpdateSourcePreference>,
        reply: oneshot::Sender<Result<AppUpdateCheckResult, AppError>>,
    ) {
        if self.app_update.check_in_flight {
            let _ = reply.send(Err(AppError::new(
                AppErrorKind::ProfileDownload,
                "已有更新检查正在进行中，请稍候",
            )));
            return;
        }
        let opts = self.build_app_update_check_options(policy, source_override);
        self.spawn_app_update_check_task(current_version, opts, false, Some(reply));
    }

    pub(crate) fn start_auto_app_update_check(&mut self) {
        if !self.storage.settings.auto_check_app_update
            || self.app_update.check_in_flight
            || self.snapshot.phase != ActorPhase::Ready
        {
            self.arm_app_update_timer(false);
            return;
        }
        let current_version = self.options.app_update_current_version.clone();
        let opts = self.build_app_update_check_options(SubscriptionUpdatePolicy::Auto, None);
        self.app_update.next_check_at = None;
        self.spawn_app_update_check_task(current_version, opts, true, None);
    }

    fn spawn_app_update_check_task(
        &mut self,
        current_version: String,
        opts: AppUpdateCheckOptions,
        is_auto: bool,
        reply: Option<oneshot::Sender<Result<AppUpdateCheckResult, AppError>>>,
    ) {
        self.app_update.check_in_flight = true;
        self.snapshot.app_update.checking = true;
        if !is_auto {
            self.snapshot.app_update.last_error = None;
        }
        self.publish();

        let done_tx = self.app_update.check_done_tx.clone();
        tokio::spawn(async move {
            let result = check_app_update(&current_version, &opts)
                .await
                .map_err(|msg| AppError::new(AppErrorKind::ProfileDownload, msg));
            let _ = done_tx
                .send(AppUpdateCheckDone {
                    is_auto,
                    result,
                    reply,
                })
                .await;
        });
    }

    pub(crate) async fn handle_app_update_check_done(&mut self, done: AppUpdateCheckDone) {
        self.app_update.check_in_flight = false;
        self.snapshot.app_update.checking = false;
        let now_unix = now_unix_seconds();
        self.snapshot.app_update.last_checked_at_unix = Some(now_unix);
        let _ = self
            .storage
            .ui_state
            .write_fields(&[(UI_STATE_LAST_APP_UPDATE_CHECK_KEY, json!(now_unix))])
            .await;

        match &done.result {
            Ok(info) => {
                let version_changed = self
                    .snapshot
                    .app_update
                    .latest
                    .as_ref()
                    .is_some_and(|prev| prev.latest_version != info.latest_version);
                if version_changed && !self.snapshot.app_update.download.is_active() {
                    self.snapshot.app_update.download = AppUpdateDownloadStatus::Idle;
                }
                self.snapshot.app_update.latest = Some(info.clone());
                self.snapshot.app_update.last_error = None;

                if done.is_auto
                    && self.snapshot.app_update.has_unignored_update(
                        self.storage.settings.ignored_app_update_version.as_deref(),
                    )
                {
                    self.push_notification(
                        NotificationLevel::Info,
                        format!(
                            "检测到新版本 {}（来源：{}），可前往设置页校验并下载更新",
                            info.tag_name,
                            info.source.display_name()
                        ),
                        None,
                        None,
                        None,
                        None,
                    );
                }
            }
            Err(err) => {
                if !done.is_auto {
                    self.snapshot.app_update.last_error = Some(err.message.clone());
                } else {
                    tracing::debug!(error = %err, "background app update check failed");
                }
            }
        }

        if self.storage.settings.auto_check_app_update {
            let cooldown = self
                .options
                .app_update_cooldown
                .max(Duration::from_millis(50));
            self.app_update.next_check_at = Some(TokioInstant::now() + cooldown);
        } else {
            self.app_update.next_check_at = None;
        }

        self.publish();
        if let Some(reply) = done.reply {
            let _ = reply.send(done.result);
        }
    }

    pub(crate) fn handle_start_app_update_download_query(
        &mut self,
        policy: SubscriptionUpdatePolicy,
        reply: oneshot::Sender<Result<(), AppError>>,
    ) {
        if self.app_update.download_in_flight.is_some() {
            let _ = reply.send(Err(AppError::new(
                AppErrorKind::ProfileDownload,
                "更新包正在下载中，请勿重复启动",
            )));
            return;
        }
        let Some(latest) = self.snapshot.app_update.latest.clone() else {
            let _ = reply.send(Err(AppError::new(
                AppErrorKind::ProfileDownload,
                "请先检查更新获取版本信息",
            )));
            return;
        };
        if !latest.has_update {
            let _ = reply.send(Err(AppError::new(
                AppErrorKind::ProfileDownload,
                "当前已是最新版本，无需下载",
            )));
            return;
        }

        let artifact_kind = match self.snapshot.app_update.install_mode {
            AppInstallMode::NsisInstalled => AppUpdateArtifactKind::Installer,
            AppInstallMode::PortableOrDev => AppUpdateArtifactKind::PortableBundle,
        };
        if latest.asset_for(artifact_kind).is_none() {
            let _ = reply.send(Err(AppError::new(
                AppErrorKind::ProfileDownload,
                match artifact_kind {
                    AppUpdateArtifactKind::Installer => {
                        "该版本发布页未包含对应 Windows 安装包，请使用浏览器打开发布页下载"
                    }
                    AppUpdateArtifactKind::PortableBundle => {
                        "该版本发布页未包含对应便携压缩包，请使用浏览器打开发布页下载"
                    }
                },
            )));
            return;
        }
        if latest.checksums_asset.is_none() {
            let _ = reply.send(Err(AppError::new(
                AppErrorKind::ProfileDownload,
                "该版本发布页缺少 SHA256SUMS.txt，已拒绝无校验下载",
            )));
            return;
        }

        self.app_update.next_download_id = self.app_update.next_download_id.saturating_add(1);
        let id = self.app_update.next_download_id;
        let cancel = CancellationToken::new();
        self.app_update.download_in_flight = Some(AppUpdateDownloadInFlight {
            id,
            cancel: cancel.clone(),
        });

        let version = latest.latest_version.clone();
        let source = latest.source;
        self.snapshot.app_update.download = AppUpdateDownloadStatus::FetchingChecksums {
            version: version.clone(),
            source,
        };
        self.snapshot.app_update.last_error = None;
        self.publish();

        let staging_dir = self.storage.paths.app_update_staging_dir();
        let loopback_origin = self
            .options
            .app_update_check_options_override
            .as_ref()
            .and_then(|o| o.loopback_origin.clone());
        let dl_opts = AppUpdateDownloadOptions {
            policy,
            local_proxy_port: self.current_local_proxy_port(),
            loopback_origin,
        };
        let progress_tx = self.app_update.download_progress_tx.clone();
        let done_tx = self.app_update.download_done_tx.clone();

        tokio::spawn(async move {
            let version_for_cb = version.clone();
            let res = download_verified_app_update(
                &latest,
                artifact_kind,
                &staging_dir,
                &dl_opts,
                Some(&cancel),
                move |progress| {
                    let _ = progress_tx.try_send(AppUpdateDownloadProgressMsg {
                        id,
                        version: version_for_cb.clone(),
                        source,
                        progress,
                    });
                },
            )
            .await
            .map_err(|msg| AppError::new(AppErrorKind::ProfileDownload, msg));

            let _ = done_tx
                .send(AppUpdateDownloadDone {
                    id,
                    version,
                    artifact_kind,
                    result: res,
                })
                .await;
        });

        let _ = reply.send(Ok(()));
    }

    pub(crate) fn handle_cancel_app_update_download_query(
        &mut self,
        reply: oneshot::Sender<Result<(), AppError>>,
    ) {
        if let Some(in_flight) = self.app_update.download_in_flight.take() {
            in_flight.cancel.cancel();
        }
        if self.snapshot.app_update.download.is_active() {
            self.snapshot.app_update.download = AppUpdateDownloadStatus::Idle;
            self.publish();
        }
        let _ = reply.send(Ok(()));
    }

    pub(crate) fn handle_app_update_download_progress(
        &mut self,
        msg: AppUpdateDownloadProgressMsg,
    ) {
        let Some(active) = self.app_update.download_in_flight.as_ref() else {
            return;
        };
        if active.id != msg.id || active.cancel.is_cancelled() {
            return;
        }
        self.snapshot.app_update.download = AppUpdateDownloadStatus::Downloading {
            version: msg.version,
            source: msg.source,
            downloaded_bytes: msg.progress.downloaded_bytes,
            total_bytes: msg.progress.total_bytes,
            percent: msg.progress.percent(),
        };
        self.publish();
    }

    pub(crate) fn handle_app_update_download_done(&mut self, done: AppUpdateDownloadDone) {
        let is_current = self
            .app_update
            .download_in_flight
            .as_ref()
            .is_some_and(|active| active.id == done.id);
        if !is_current {
            return;
        }
        let cancelled = self
            .app_update
            .download_in_flight
            .take()
            .is_some_and(|active| active.cancel.is_cancelled());
        if cancelled {
            self.snapshot.app_update.download = AppUpdateDownloadStatus::Idle;
            self.publish();
            return;
        }

        match done.result {
            Ok(downloaded) => {
                self.snapshot.app_update.download = AppUpdateDownloadStatus::Ready {
                    version: done.version,
                    file_path: downloaded.file_path,
                    file_name: downloaded.file_name,
                    sha256: downloaded.sha256,
                    size_bytes: downloaded.size_bytes,
                    reused_cache: downloaded.reused_cache,
                    source: downloaded.source,
                    artifact_kind: done.artifact_kind,
                };
                self.snapshot.app_update.last_error = None;
            }
            Err(err) => {
                self.snapshot.app_update.download = AppUpdateDownloadStatus::Failed {
                    message: err.message.clone(),
                };
                self.snapshot.app_update.last_error = Some(err.message);
            }
        }
        self.publish();
    }

    pub(crate) async fn handle_launch_downloaded_app_update_query(
        &mut self,
        reply: oneshot::Sender<Result<AppUpdateLaunchOutcome, AppError>>,
    ) {
        let ready = match &self.snapshot.app_update.download {
            AppUpdateDownloadStatus::Ready {
                file_path,
                sha256,
                artifact_kind,
                ..
            } => Some((file_path.clone(), sha256.clone(), *artifact_kind)),
            _ => None,
        };
        let Some((file_path, sha256, artifact_kind)) = ready else {
            let _ = reply.send(Err(AppError::new(
                AppErrorKind::ProfileDownload,
                "尚未准备好已校验的更新文件，请先下载更新",
            )));
            return;
        };

        let staging_dir = self.storage.paths.app_update_staging_dir();
        let install_mode = self.snapshot.app_update.install_mode;
        let sandbox_mode = self.options.app_update_sandbox_mode;

        let res =
            tokio::task::spawn_blocking(move || -> Result<AppUpdateLaunchOutcome, AppError> {
                verify_downloaded_update_file(&file_path, &sha256)
                    .map_err(|msg| AppError::new(AppErrorKind::ProfileDownload, msg))?;

                if install_mode == AppInstallMode::NsisInstalled
                    && artifact_kind == AppUpdateArtifactKind::Installer
                {
                    launch_verified_installer(&file_path, &staging_dir, sandbox_mode).map_err(
                        |e| {
                            AppError::new(
                                AppErrorKind::ProfileDownload,
                                format!("启动安装程序失败：{e}"),
                            )
                        },
                    )?;
                    Ok(AppUpdateLaunchOutcome::InstallerLaunched { file_path })
                } else {
                    Ok(AppUpdateLaunchOutcome::OpenDirectory {
                        dir: staging_dir,
                        file_path,
                    })
                }
            })
            .await
            .map_err(|e| {
                AppError::new(
                    AppErrorKind::ProfileDownload,
                    format!("更新启动任务异常中断：{e}"),
                )
            });

        let final_res = match res {
            Ok(inner) => inner,
            Err(err) => Err(err),
        };
        let _ = reply.send(final_res);
    }
}
