#![forbid(unsafe_code)]

use crate::tun::elevation::ElevatedServiceAction;
pub(crate) mod actions;
pub(crate) mod banner;
pub(crate) mod elevation;
pub(crate) mod guide;
pub(crate) mod overlays;
pub(crate) mod presentation;
pub(crate) mod widgets;

pub(crate) use elevation::{
    BinaryHashes, ElevationPreviewData, WindowsElevationLauncher, build_elevation_preview,
    build_service_elevation_request, capture_service_binary_hashes, service_installer_env_override,
};
pub(crate) use presentation::{
    host_kind_label, host_switch_progress_presentation, host_switch_stalled, issue_busy_state,
    retry_or_return_guidance, service_status_summary, sysproxy_blocked_by_tun,
    sysproxy_switch_disabled, system_proxy_mutex_hint, tun_issue_presentation,
    tun_stack_description, tun_stack_label, tun_status_presentation, tun_switch_disabled,
};

use gpui_kit::*;
use gpui_proxy_app_service::{AppSnapshot, HostKind, ServiceInstallRequirement, ServiceSnapshot};

use crate::theme;

use crate::tun::elevation::DEFAULT_SERVICE_INSTALLER_EXE;
use crate::tun::elevation::elevation_error_detail;
use crate::tun::presentation::ElevationBannerPresentation;
use gpui_proxy_platform::privilege::ElevationError;
use gpui_proxy_platform::privilege::is_elevation_user_cancel;

pub(crate) const TUN_STACKS: [&str; 3] = ["mixed", "system", "gvisor"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BannerTone {
    Info,
    Success,
    Warning,
    Danger,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceMaintenanceSnapshot {
    pub(crate) installed: bool,
    pub(crate) install_requirement: ServiceInstallRequirement,
    pub(crate) core_version: Option<String>,
    pub(crate) service_exe_sha256: Option<String>,
    pub(crate) core_exe_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MaintenanceContext {
    pub(crate) before: ServiceMaintenanceSnapshot,
    pub(crate) after_hashes: BinaryHashes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ElevationUiState {
    Idle,
    Running(ElevatedServiceAction),
    UacCancelled {
        action: ElevatedServiceAction,
    },
    LaunchFailed {
        action: ElevatedServiceAction,
        detail: String,
    },
    InstallerFailed {
        action: ElevatedServiceAction,
        exit_code: u32,
    },
    UnconfirmedOutcome {
        action: ElevatedServiceAction,
        detail: String,
    },
    LaunchedPendingConfirmation {
        action: ElevatedServiceAction,
        exit_code: u32,
        context: MaintenanceContext,
    },
    ConfirmedInstalled {
        action: ElevatedServiceAction,
    },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PostExitRefreshScheduler {
    queued: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MaintenanceCheck {
    Confirmed,
    Pending,
    Failed,
    Unconfirmed(String),
}

pub(crate) fn evaluate_maintenance_check(
    action: ElevatedServiceAction,
    exit_code: u32,
    before: &ServiceMaintenanceSnapshot,
    service: Option<&ServiceSnapshot>,
    core_version: Option<&str>,
    after_hashes: &BinaryHashes,
) -> MaintenanceCheck {
    if exit_code != 0 {
        return MaintenanceCheck::Failed;
    }
    let Some(svc) = service else {
        return MaintenanceCheck::Pending;
    };
    if !svc.installed || svc.install_requirement != ServiceInstallRequirement::NotRequired {
        return MaintenanceCheck::Pending;
    }
    if action == ElevatedServiceAction::Upgrade {
        let version_changed = match (before.core_version.as_deref(), core_version) {
            (Some(b), Some(a)) => b != a,
            _ => false,
        };
        let service_bin_changed = match (
            before.service_exe_sha256.as_deref(),
            after_hashes.service_exe.as_deref(),
        ) {
            (Some(b), Some(a)) => b != a,
            _ => false,
        };
        let core_bin_changed = match (
            before.core_exe_sha256.as_deref(),
            after_hashes.core_exe.as_deref(),
        ) {
            (Some(b), Some(a)) => b != a,
            _ => false,
        };
        if !(version_changed || service_bin_changed || core_bin_changed) {
            return MaintenanceCheck::Unconfirmed(format!(
                "安装器退出码为 0 且服务当前已安装并就绪，但前后内核版本（{} → {}）与受保护二进制哈希均未确认变化。不会把未核实的升级误报为成功，请刷新服务状态复核。",
                before.core_version.as_deref().unwrap_or("未知"),
                core_version.unwrap_or("未知"),
            ));
        }
    }
    MaintenanceCheck::Confirmed
}

pub(crate) fn apply_launcher_result_at_query_seq(
    action: ElevatedServiceAction,
    result: &Result<u32, ElevationError>,
    context: &MaintenanceContext,
    current_query_seq: u64,
    previous_floor_seq: u64,
) -> (ElevationUiState, u64) {
    let next_state = ElevationUiState::from_elevation_result(action, result, context);
    let next_floor = if next_state.needs_post_launch_refresh() {
        current_query_seq
    } else {
        previous_floor_seq
    };
    (next_state, next_floor)
}

pub(crate) fn confirm_elevation_after_status_refresh(
    state: &ElevationUiState,
    query_seq: u64,
    launch_floor_seq: u64,
    service: Option<&ServiceSnapshot>,
    core_version: Option<&str>,
) -> ElevationUiState {
    if query_seq <= launch_floor_seq || !state.needs_post_launch_refresh() {
        return state.clone();
    }
    let ElevationUiState::LaunchedPendingConfirmation {
        action,
        exit_code,
        context,
    } = state
    else {
        return state.clone();
    };
    match evaluate_maintenance_check(
        *action,
        *exit_code,
        &context.before,
        service,
        core_version,
        &context.after_hashes,
    ) {
        MaintenanceCheck::Confirmed => ElevationUiState::ConfirmedInstalled { action: *action },
        MaintenanceCheck::Pending => state.clone(),
        MaintenanceCheck::Failed => ElevationUiState::InstallerFailed {
            action: *action,
            exit_code: *exit_code,
        },
        MaintenanceCheck::Unconfirmed(detail) => ElevationUiState::UnconfirmedOutcome {
            action: *action,
            detail,
        },
    }
}

pub(crate) fn can_direct_set_tun_enabled(snapshot: &AppSnapshot) -> Result<(), &'static str> {
    if snapshot.host_switch.is_some() || snapshot.tun.switching {
        Err(
            "存在未完成的宿主切换（host_switch）：请先点击「重试切换 / 对账」完成或回滚切换后再切换 TUN",
        )
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DisconnectIncidentTracker {
    pub(crate) active: bool,
    pub(crate) dismissed: bool,
    pub(crate) incident_seq: u64,
}

impl DisconnectIncidentTracker {
    pub(crate) fn observe(&mut self, snapshot: &AppSnapshot) {
        let incident = snapshot.active_host == HostKind::Service
            && (!snapshot.service.connected || snapshot.service.reconnecting);
        if incident {
            if !self.active {
                self.active = true;
                self.dismissed = false;
                self.incident_seq = self.incident_seq.wrapping_add(1);
            }
        } else {
            self.active = false;
            self.dismissed = false;
        }
    }

    pub(crate) fn dismiss(&mut self) {
        if self.active {
            self.dismissed = true;
        }
    }
}

impl BannerTone {
    pub(crate) fn colors(self) -> (u32, u32) {
        match self {
            Self::Info => (theme::colors().hover, theme::colors().muted_text),
            Self::Success => (theme::colors().accent_soft, theme::colors().accent_text),
            Self::Warning => (theme::colors().warning_soft, theme::colors().warning),
            Self::Danger => (theme::colors().danger_soft, theme::colors().danger),
        }
    }
}

impl ServiceMaintenanceSnapshot {
    pub(crate) fn capture(service: &ServiceSnapshot, core_version: Option<String>) -> Self {
        Self {
            installed: service.installed,
            install_requirement: service.install_requirement,
            core_version,
            service_exe_sha256: None,
            core_exe_sha256: None,
        }
    }

    pub(crate) fn with_hashes(mut self, hashes: &BinaryHashes) -> Self {
        self.service_exe_sha256 = hashes.service_exe.clone();
        self.core_exe_sha256 = hashes.core_exe.clone();
        self
    }
}

impl ElevationUiState {
    pub(crate) fn from_elevation_result(
        action: ElevatedServiceAction,
        result: &Result<u32, ElevationError>,
        context: &MaintenanceContext,
    ) -> Self {
        match result {
            Ok(exit_code) if *exit_code == 0 => Self::LaunchedPendingConfirmation {
                action,
                exit_code: *exit_code,
                context: context.clone(),
            },
            Ok(exit_code) => Self::InstallerFailed {
                action,
                exit_code: *exit_code,
            },
            Err(err) if is_elevation_user_cancel(err) => Self::UacCancelled { action },
            Err(err) => Self::LaunchFailed {
                action,
                detail: elevation_error_detail(err),
            },
        }
    }

    pub(crate) fn needs_post_launch_refresh(&self) -> bool {
        matches!(self, Self::LaunchedPendingConfirmation { .. })
    }

    pub(crate) fn banner(
        &self,
        host_switch_unresolved: bool,
    ) -> Option<ElevationBannerPresentation> {
        let action = match self {
            Self::Idle => return None,
            Self::Running(action) => *action,
            Self::UacCancelled { action }
            | Self::LaunchFailed { action, .. }
            | Self::InstallerFailed { action, .. }
            | Self::UnconfirmedOutcome { action, .. }
            | Self::LaunchedPendingConfirmation { action, .. }
            | Self::ConfirmedInstalled { action } => *action,
        };
        let label = action.label();
        let (tone, title, detail, can_retry_elevation, can_refresh_service) = match self {
            Self::Idle => return None,
            Self::Running(_) => (
                BannerTone::Info,
                format!("正在请求管理员权限以{label}…"),
                "Windows 正在显示 UAC 授权提示。请在系统对话框中选择「是」或「否」；本界面不会代替你确认授权。".to_owned(),
                false,
                false,
            ),
            Self::UacCancelled { .. } => (
                BannerTone::Warning,
                format!("已取消 UAC 授权：{label}未执行"),
                "你在 Windows UAC 提示中选择了取消（或关闭了提示）。服务文件、注册表服务和当前 TUN 运行状态均未被本次操作改变。".to_owned(),
                true,
                false,
            ),
            Self::LaunchFailed { detail, .. } => (
                BannerTone::Danger,
                format!("{label}启动失败（未进入安装）"),
                detail.clone(),
                true,
                false,
            ),
            Self::InstallerFailed { exit_code, .. } => (
                BannerTone::Danger,
                format!("{label}安装器退出码 {exit_code}（未成功完成）"),
                format!("提权安装器进程已运行完毕，但返回非 0 退出码 {exit_code}。即使当前服务仍显示已安装，界面也不会把这次{label}判定为成功。可查看日志后重试或刷新服务状态。"),
                true,
                true,
            ),
            Self::UnconfirmedOutcome { detail, .. } => (
                BannerTone::Warning,
                format!("{label}结果尚未核实"),
                detail.clone(),
                true,
                true,
            ),
            Self::LaunchedPendingConfirmation { exit_code, .. } => (
                BannerTone::Info,
                format!("{label}安装器已退出（退出码 {exit_code}），等待完成确认"),
                "安装器进程已结束且退出码为 0，正在以其退出后的服务状态查询及前后版本/二进制哈希核对结果。核对通过前不会显示成功。".to_owned(),
                false,
                true,
            ),
            Self::ConfirmedInstalled { .. } => (
                BannerTone::Success,
                format!("服务状态已确认：{label}后核对完成"),
                "提权安装器退出码为 0，且其退出后的服务状态查询已确认安装要求满足（升级操作另已核对到版本或二进制变化）。现在可以正常开关 TUN，日常切换不会弹出 UAC。".to_owned(),
                false,
                true,
            ),
        };
        let mut next_step = if can_retry_elevation
            && matches!(self, Self::UacCancelled { .. })
            && !host_switch_unresolved
        {
            "你可以点击「重试」再次尝试，或点击「返回普通模式」继续使用普通本地模式。再次尝试时会重新弹出一次 UAC 授权提示，由你决定是否允许。".to_owned()
        } else if matches!(self, Self::InstallerFailed { .. }) {
            "排查建议：确认安装器未被安全软件拦截、目标二进制未被占用后点击「重试」；也可以先点击「刷新服务状态」查看当前服务实际状态。".to_owned()
        } else if matches!(self, Self::UnconfirmedOutcome { .. }) {
            "请确认目标安装包包含新版本组件；可点击「刷新服务状态」重新拉取最新版本与服务状态，或重试升级。".to_owned()
        } else if tone == BannerTone::Danger {
            format!(
                "排查建议：确认应用目录下存在 {}，磁盘与权限未被限制后点击重试；也可以关闭提示后右键完整安装包以管理员身份运行。重试会重新请求一次 UAC 授权。",
                DEFAULT_SERVICE_INSTALLER_EXE
            )
        } else if tone == BannerTone::Success {
            "服务状态与安装结果来自安装器退出后的实时核对；如需再次同步可点击「刷新服务状态」。"
                .to_owned()
        } else if matches!(self, Self::UacCancelled { .. }) {
            "你可以点击「重试」再次尝试 UAC 授权。".to_owned()
        } else {
            action.next_steps()
        };
        if host_switch_unresolved {
            next_step.push_str(
                " 注意：当前存在未完成的宿主切换（host_switch），请直接点击「重试切换 / 对账」完成或回滚切换；对账完成前不能直接返回/切换 TUN 或开启系统代理。",
            );
        }
        let announcement = format!("{title}。{detail} {next_step}");
        Some(ElevationBannerPresentation {
            action,
            tone,
            title,
            detail,
            next_step,
            can_retry_elevation,
            can_refresh_service,
            can_return_ordinary: !host_switch_unresolved
                && !matches!(self, Self::Idle | Self::ConfirmedInstalled { .. }),
            show_reconcile: host_switch_unresolved,
            dismissible: !matches!(self, Self::Running(_) | Self::Idle),
            announcement,
        })
    }
}

impl PostExitRefreshScheduler {
    pub(crate) fn installer_finished(&mut self, result: &Result<u32, ElevationError>) -> bool {
        if matches!(result, Ok(0)) {
            self.queued = true;
            true
        } else {
            self.queued = false;
            false
        }
    }

    pub(crate) fn refresh_started(&mut self, query_seq: u64, launch_floor: u64) {
        if query_seq > launch_floor {
            self.queued = false;
        }
    }

    pub(crate) fn after_refresh_completed(&mut self, elevation_needs_refresh: bool) -> bool {
        if !elevation_needs_refresh {
            self.queued = false;
            return false;
        }
        self.queued
    }

    pub(crate) fn cancel(&mut self) {
        self.queued = false;
    }
}
