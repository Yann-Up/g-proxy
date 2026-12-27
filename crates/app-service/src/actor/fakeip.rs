use super::*;
use crate::snapshot::FakeIpFlushResult;

pub(crate) struct FakeIpFlushTicket {
    pub(crate) core: Arc<dyn CoreBackend>,
    pub(crate) core_generation: String,
    pub(crate) host: HostKind,
}

impl ActorState {
    pub(crate) async fn prepare_fake_ip_flush_background(
        &mut self,
    ) -> Result<FakeIpFlushTicket, AppError> {
        if self.snapshot.fake_ip_flush.in_flight {
            return Err(AppError::new(
                AppErrorKind::QueueFull,
                "正在清空 Fake-IP 缓存，请勿重复提交",
            ));
        }
        if self.host.host_switch.is_some() || self.persisted_host_switch_present() {
            return Err(AppError::new(
                AppErrorKind::HostSwitchInProgress,
                "宿主切换进行中，暂不能清空 Fake-IP 缓存",
            ));
        }
        let settings = self.load_settings_from_disk().await?;
        if settings.dns_enhanced_mode != "fake-ip" {
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "当前 DNS 模式不是 Fake-IP，Fake-IP 缓存清空仅在 fake-ip 模式可用",
            ));
        }

        let core = self.ensure_core_backend().await?;
        let before = core.status();
        let core_generation = if matches!(before.state, CoreState::Running { .. }) {
            status_core_generation(&before)
        } else {
            None
        };
        let Some(core_generation) = core_generation else {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "内核未运行，无法清空 Fake-IP 缓存",
            ));
        };
        let host = self.host.active_host;

        self.snapshot.fake_ip_flush.in_flight = true;
        self.snapshot.fake_ip_flush.last_error = None;
        self.publish();

        Ok(FakeIpFlushTicket {
            core,
            core_generation,
            host,
        })
    }

    pub(crate) fn complete_fake_ip_flush_background(
        &mut self,
        core_generation: String,
        host_at_start: HostKind,
        call_res: Result<(), AppError>,
    ) -> Result<CommandOutcome, AppError> {
        self.refresh_core_snapshot();
        let after = self
            .host
            .core
            .as_ref()
            .map(|c| c.status())
            .unwrap_or_default();
        let gen_after = if matches!(after.state, CoreState::Running { .. }) {
            status_core_generation(&after)
        } else {
            None
        };
        let still_current = self.host.active_host == host_at_start
            && gen_after.as_deref() == Some(core_generation.as_str());

        self.snapshot.fake_ip_flush.in_flight = false;
        let outcome = match call_res {
            Ok(()) if still_current => {
                let now = super::settings::now_unix_seconds();
                self.snapshot.fake_ip_flush.last_core_generation = Some(core_generation.clone());
                self.snapshot.fake_ip_flush.last_completed_at_unix = Some(now);
                self.snapshot.fake_ip_flush.last_error = None;
                Ok(FakeIpFlushResult {
                    core_generation,
                    completed_at_unix: now,
                })
            }
            Ok(()) => {
                let message = "清空期间内核实例或宿主已变更，结果未确认应用到当前实例".to_string();
                self.snapshot.fake_ip_flush.last_core_generation = None;
                self.snapshot.fake_ip_flush.last_completed_at_unix = None;
                self.snapshot.fake_ip_flush.last_error = Some(message.clone());
                Err(AppError::new(AppErrorKind::CoreLifecycle, message))
            }
            Err(err) => {
                let redacted = AppError::with_secrets(
                    err.kind,
                    &err.message,
                    &[&self.storage.settings.controller_secret],
                );
                self.snapshot.fake_ip_flush.last_error =
                    Some(redacted.message.chars().take(256).collect());
                Err(redacted)
            }
        };
        match outcome {
            Ok(result) => Ok(CommandOutcome::FakeIpCacheFlushed(result)),
            Err(err) => Err(err),
        }
    }
}

impl AppActorHandle {
    /// Flushes Fake-IP cache via bounded background admission; concurrent callers reject with QueueFull.
    pub async fn flush_fake_ip_cache(&self) -> Result<FakeIpFlushResult, AppError> {
        self.execute_typed(AppCommand::FlushFakeIpCache, |out| match out {
            CommandOutcome::FakeIpCacheFlushed(result) => Some(result),
            _ => None,
        })
        .await
    }
}
