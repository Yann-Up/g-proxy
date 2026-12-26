use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::live_region::LiveRegion;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{
    ActorPhase, HostKind, NotificationLevel, ServiceInstallRequirement, UiEvent,
};

use crate::theme;
use crate::tun::{self, BannerTone, ElevatedServiceAction, ElevationUiState, TUN_STACKS};
use crate::ui::{AppView, BusyOp, card, pill, setting_row};

const _: [&str; 5] = [
    tun::TUN_BUSY_KEY,
    tun::TUN_STACK_BUSY_KEY,
    tun::SERVICE_RECONNECT_BUSY_KEY,
    tun::SERVICE_REFRESH_BUSY_KEY,
    tun::ELEVATION_BUSY_KEY,
];
const _: fn(&std::collections::BTreeSet<String>) -> tun::IssueBusyState = tun::issue_busy_state;

#[derive(Clone, Copy)]
pub(crate) enum GuideFocusTarget {
    TunConfirm,
    ElevationConfirm,
    InstallGuide,
}

impl AppView {
    pub(crate) fn issue_busy_state(&self) -> tun::IssueBusyState {
        tun::IssueBusyState {
            retry_switch: self.local_busy.contains(&BusyOp::TunSwitch),
            reconnect_service: self.local_busy.contains(&BusyOp::ServiceReconnect),
            refresh_service: self.local_busy.contains(&BusyOp::ServiceRefresh),
        }
    }

    pub(crate) fn apply_tun_snapshot_extras(
        &mut self,
        snapshot: &gpui_proxy_app_service::AppSnapshot,
    ) {
        self.disconnect_tracker.observe(snapshot);
    }

    fn focus_handle_in_window(&mut self, target: GuideFocusTarget, cx: &mut Context<Self>) {
        let weak = self.self_weak.clone();
        let _ = self.window_handle.update(cx, move |_, window, _| {
            window.on_next_frame(move |window, app| {
                let _ = weak.update(app, |this, cx| {
                    let valid = match target {
                        GuideFocusTarget::TunConfirm => this.tun_confirm_enable,
                        GuideFocusTarget::ElevationConfirm => this.elevation_confirm.is_some(),
                        GuideFocusTarget::InstallGuide => this.service_guide_open,
                    };
                    if !valid {
                        return;
                    }
                    let handle = match target {
                        GuideFocusTarget::TunConfirm => this.tun_confirm_btn_focus.clone(),
                        GuideFocusTarget::ElevationConfirm => {
                            this.elevation_confirm_btn_focus.clone()
                        }
                        GuideFocusTarget::InstallGuide => this.service_guide_install_focus.clone(),
                    };
                    window.focus(&handle, cx);
                });
            });
        });
    }

    pub(crate) fn has_dismissible_tun_overlay(&self) -> bool {
        self.elevation_confirm.is_some()
            || self.service_guide_open
            || self.tun_confirm_enable
            || self
                .elevation_state
                .banner(self.snapshot.host_switch.is_some())
                .is_some_and(|b| b.dismissible)
            || tun::tun_issue_presentation(
                &self.snapshot,
                self.tun_action_error.as_deref(),
                self.issue_busy_state(),
                self.disconnect_tracker.dismissed,
            )
            .is_some()
    }

    pub(crate) fn handle_tun_escape(&mut self, cx: &mut Context<Self>) {
        if self.snapshot.deep_link.pending_import.is_some() {
            self.dismiss_deep_link_import_action(cx);
            return;
        }
        if self.elevation_confirm.is_some() {
            self.cancel_elevation_confirm(cx);
        } else if self.service_guide_open {
            self.close_service_guide(cx);
        } else if self.tun_confirm_enable {
            self.confirm_tun_enable(false, cx);
        } else if self
            .elevation_state
            .banner(self.snapshot.host_switch.is_some())
            .is_some_and(|b| b.dismissible)
        {
            self.dismiss_elevation_banner(cx);
        } else if tun::tun_issue_presentation(
            &self.snapshot,
            self.tun_action_error.as_deref(),
            self.issue_busy_state(),
            self.disconnect_tracker.dismissed,
        )
        .is_some()
        {
            self.clear_tun_issue_action(cx);
        }
    }

    pub(crate) fn toggle_tun_from_tray(&mut self, cx: &mut Context<Self>) {
        let target = !self.snapshot.tun.active;
        if target && self.tun_enable_needs_prompt() {
            let _ = self.ui_events.try_send(UiEvent::ShowWindow);
        }
        self.request_tun_enabled(target, cx);
    }

    fn tun_enable_needs_prompt(&self) -> bool {
        !self.snapshot.service.installed
            || self.snapshot.service.install_required
            || self.snapshot.system_proxy.enabled
    }

    pub(crate) fn request_tun_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if tun::tun_switch_disabled(&self.snapshot, self.local_busy.contains(&BusyOp::TunSwitch)) {
            if self.snapshot.host_switch.is_some() || self.snapshot.tun.switching {
                self.apply_status(
                    "宿主切换仍在进行中，请等待完成或点击「重试切换/对账」".to_owned(),
                    NotificationLevel::Info,
                    cx,
                );
            }
            return;
        }
        if enabled {
            if !self.snapshot.service.installed || self.snapshot.service.install_required {
                self.tun_confirm_enable = false;
                self.service_guide_open = true;
                self.tun_action_error = None;
                self.apply_status(
                    "开启 TUN 需要先安装一次特权服务（会弹出一次 UAC 管理员授权）；安装后日常开关 TUN 不再触发 UAC。"
                        .to_owned(),
                    NotificationLevel::Warning,
                    cx,
                );
                self.focus_handle_in_window(GuideFocusTarget::InstallGuide, cx);
                return;
            }
            if self.snapshot.system_proxy.enabled {
                self.tun_confirm_enable = true;
                self.apply_status(
                    "开启 TUN 前确认：将先安全关闭当前系统代理并切换到特权服务宿主，系统代理与 TUN 互斥。"
                        .to_owned(),
                    NotificationLevel::Info,
                    cx,
                );
                self.focus_handle_in_window(GuideFocusTarget::TunConfirm, cx);
                return;
            }
        }
        self.tun_confirm_enable = false;
        self.set_tun_enabled_confirmed(enabled, cx);
    }

    pub(crate) fn confirm_tun_enable(&mut self, confirmed: bool, cx: &mut Context<Self>) {
        if !self.tun_confirm_enable {
            return;
        }
        self.tun_confirm_enable = false;
        if confirmed {
            self.set_tun_enabled_confirmed(true, cx);
        } else {
            self.apply_status(
                "已取消开启 TUN：系统代理与当前运行宿主保持不变".to_owned(),
                NotificationLevel::Info,
                cx,
            );
        }
    }

    pub(crate) fn set_tun_enabled_confirmed(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::TunSwitch) || self.snapshot.phase != ActorPhase::Ready
        {
            return;
        }
        if let Err(msg) = tun::can_direct_set_tun_enabled(&self.snapshot) {
            self.apply_status(msg.to_owned(), NotificationLevel::Warning, cx);
            return;
        }
        self.local_busy.insert(BusyOp::TunSwitch);
        self.tun_confirm_enable = false;
        self.tun_action_error = None;
        self.status = if enabled {
            "正在切换为 TUN 特权服务宿主：关闭系统代理、停止普通内核并提交服务 TUN 配置…".to_owned()
        } else {
            "正在关闭 TUN 并返回普通本地模式：显式停止服务、确认路由回收并启动普通内核…".to_owned()
        };
        self.status_level = NotificationLevel::Info;
        self.tray.update_state(
            &self.snapshot,
            self.local_busy.contains(&BusyOp::Core),
            true,
            self.local_busy.contains(&BusyOp::TunSwitch),
        );
        self.push_log(
            "INFO",
            if enabled {
                "用户发起 TUN 开启（普通宿主 → 服务宿主）".to_owned()
            } else {
                "用户发起 TUN 关闭 / 安全返回普通宿主（服务宿主 → 普通宿主）".to_owned()
            },
        );
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_tun_enabled(enabled).await;
            let latest = actor.snapshot();
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::TunSwitch);
                this.apply_snapshot(latest, cx);
                this.tray.update_state(
                    &this.snapshot,
                    this.local_busy.contains(&BusyOp::Core),
                    this.local_busy.contains(&BusyOp::Sysproxy),
                    this.local_busy.contains(&BusyOp::TunSwitch),
                );
                match result {
                    Ok(()) if enabled && this.snapshot.tun.active && this.snapshot.active_host == HostKind::Service => {
                        this.tun_action_error = None;
                        this.apply_status(
                            "TUN 已在特权服务宿主提交并确认活跃：系统代理已安全关闭并保持互斥，日常关闭 TUN 无需 UAC。"
                                .to_owned(),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Ok(()) if enabled => {
                        let msg = "TUN 开启请求已返回，但快照尚未确认服务 TUN 提交（TUN 尚未确认激活）；界面不会提前显示 TUN 已启用，可刷新服务状态或重试。".to_owned();
                        this.tun_action_error = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Warning, cx);
                    }
                    Ok(()) if !this.snapshot.tun.active
                        && this.snapshot.active_host == HostKind::Local =>
                    {
                        this.tun_action_error = None;
                        this.apply_status(
                            "已安全返回普通本地模式：TUN 已关闭，系统代理保持关闭（需要时可在普通模式下开启）。"
                                .to_owned(),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Ok(()) => {
                        let msg = "关闭 TUN 请求已返回，但宿主状态尚未完全收敛到普通模式；可重试切换或再次返回普通模式。"
                            .to_owned();
                        this.tun_action_error = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Warning, cx);
                    }
                    Err(err) => {
                        let message = format!(
                            "{}失败：{}（后台已尝试回退或进入安全状态；可重试、重连服务或安全返回普通模式）",
                            if enabled { "开启 TUN" } else { "关闭 TUN 并返回普通模式" },
                            err.message
                        );
                        this.tun_action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn set_tun_stack_selection(&mut self, stack: &str, cx: &mut Context<Self>) {
        if !TUN_STACKS.contains(&stack) || stack == self.snapshot.tun.stack {
            return;
        }
        if self.local_busy.contains(&BusyOp::TunStack)
            || self.local_busy.contains(&BusyOp::TunSwitch)
            || self.snapshot.tun.switching
            || self.snapshot.host_switch.is_some()
        {
            self.apply_status(
                "宿主切换进行中，不能修改 TUN 协议栈，请切换完成后再试".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        let stack = stack.to_owned();
        self.local_busy.insert(BusyOp::TunStack);
        self.tun_stack_pending = Some(stack.clone());
        self.tun_action_error = None;
        self.apply_status(
            format!("正在保存并应用 TUN 协议栈 {stack}…"),
            NotificationLevel::Info,
            cx,
        );
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_tun_stack(&stack).await;
            let latest = actor.snapshot();
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::TunStack);
                this.tun_stack_pending = None;
                this.apply_snapshot(latest, cx);
                match result {
                    Ok(()) => {
                        this.tun_action_error = None;
                        this.apply_status(
                            format!(
                                "TUN 协议栈已提交为 {stack}（{}）",
                                tun::tun_stack_label(&stack)
                            ),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Err(err) => {
                        let msg = format!("切换 TUN 协议栈为 {stack} 失败：{}", err.message);
                        this.tun_action_error = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn retry_host_switch_action(&mut self, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::TunSwitch) || self.snapshot.phase != ActorPhase::Ready
        {
            return;
        }
        self.local_busy.insert(BusyOp::TunSwitch);
        self.apply_status(
            "正在重试 / 对账未完成的 TUN 宿主切换（会查询服务操作日志，不会重复盲目启动）…"
                .to_owned(),
            NotificationLevel::Info,
            cx,
        );
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.retry_host_switch().await;
            let latest = actor.snapshot();
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::TunSwitch);
                this.apply_snapshot(latest, cx);
                match result {
                    Ok(()) if this.snapshot.host_switch.is_none() && this.snapshot.recoverable_error.is_none() => {
                        this.tun_action_error = None;
                        let msg = if this.snapshot.tun.active {
                            format!("切换重试/对账完成：当前在 {} 宿主且 TUN 已确认活跃", tun::host_kind_label(this.snapshot.active_host))
                        } else {
                            format!("切换重试/对账完成：当前为 {} 宿主，TUN 未确认活跃", tun::host_kind_label(this.snapshot.active_host))
                        };
                        this.apply_status(msg, NotificationLevel::Success, cx);
                    }
                    Ok(()) => {
                        let msg = "重试已执行，但宿主切换保护或错误记录仍存在，请根据下方提示继续处理或安全返回普通模式。".to_owned();
                        this.apply_status(msg, NotificationLevel::Warning, cx);
                    }
                    Err(err) => {
                        let msg = format!("重试宿主切换失败：{}（可使用「安全返回普通模式」尝试恢复本地运行）", err.message);
                        this.tun_action_error = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn reconnect_service_action(&mut self, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::ServiceReconnect)
            || self.snapshot.phase != ActorPhase::Ready
        {
            return;
        }
        self.local_busy.insert(BusyOp::ServiceReconnect);
        self.apply_status(
            "正在重新连接特权服务管道并对账服务内核状态…".to_owned(),
            NotificationLevel::Info,
            cx,
        );
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.reconnect_service().await;
            let latest = actor.snapshot();
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::ServiceReconnect);
                this.apply_snapshot(latest, cx);
                match result {
                    Ok(()) if this.snapshot.service.connected => {
                        let summary = tun::service_status_summary(&this.snapshot);
                        this.apply_status(
                            format!("服务重连成功：{summary}"),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Ok(()) => {
                        let msg = format!(
                            "重连请求已返回，但服务连接状态仍为：{}",
                            tun::service_status_summary(&this.snapshot)
                        );
                        this.apply_status(msg, NotificationLevel::Warning, cx);
                    }
                    Err(err) => {
                        let msg = format!(
                            "重连特权服务失败：{}（可重试或安全返回普通模式）",
                            err.message
                        );
                        this.apply_status(msg, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn refresh_service_status_action(&mut self, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::ServiceRefresh)
            || self.snapshot.phase != ActorPhase::Ready
        {
            return;
        }
        self.local_busy.insert(BusyOp::ServiceRefresh);
        self.service_status_query_seq = self.service_status_query_seq.wrapping_add(1);
        let query_seq = self.service_status_query_seq;
        self.post_exit_refresh
            .refresh_started(query_seq, self.elevation_launch_query_floor);
        self.apply_status(
            "正在刷新特权服务安装与运行状态…".to_owned(),
            NotificationLevel::Info,
            cx,
        );
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.refresh_service_status().await;
            let latest = actor.snapshot();
            let core_version = latest.core.version.clone();
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::ServiceRefresh);
                this.apply_snapshot(latest, cx);
                match result {
                    Ok(service) => {
                        let prev_state = this.elevation_state.clone();
                        this.elevation_state = tun::confirm_elevation_after_status_refresh(
                            &prev_state,
                            query_seq,
                            this.elevation_launch_query_floor,
                            Some(&service),
                            core_version.as_deref(),
                        );
                        let confirmed_now = matches!(
                            this.elevation_state,
                            ElevationUiState::ConfirmedInstalled { .. }
                        ) && prev_state != this.elevation_state;
                        let summary = tun::service_status_summary(&this.snapshot);
                        let level = match &this.elevation_state {
                            ElevationUiState::InstallerFailed { .. }
                            | ElevationUiState::LaunchFailed { .. } => NotificationLevel::Error,
                            ElevationUiState::UnconfirmedOutcome { .. } => {
                                NotificationLevel::Warning
                            }
                            ElevationUiState::ConfirmedInstalled { .. } => {
                                NotificationLevel::Success
                            }
                            _ if confirmed_now || (service.installed && service.connected) => {
                                NotificationLevel::Success
                            }
                            _ => NotificationLevel::Info,
                        };
                        if confirmed_now {
                            this.apply_status(
                                format!("提权后服务状态与版本/文件核对通过：{summary}"),
                                level,
                                cx,
                            );
                        } else if matches!(
                            this.elevation_state,
                            ElevationUiState::InstallerFailed { .. }
                                | ElevationUiState::UnconfirmedOutcome { .. }
                        ) && prev_state != this.elevation_state
                        {
                            let detail = this
                                .elevation_state
                                .banner(false)
                                .map(|b| b.title)
                                .unwrap_or_else(|| summary.clone());
                            this.apply_status(detail, level, cx);
                        } else {
                            this.apply_status(format!("服务状态已刷新：{summary}"), level, cx);
                        }
                    }
                    Err(err) => {
                        let msg = format!("刷新服务状态失败：{}", err.message);
                        this.apply_status(msg, NotificationLevel::Error, cx);
                    }
                }
                if this
                    .post_exit_refresh
                    .after_refresh_completed(this.elevation_state.needs_post_launch_refresh())
                {
                    this.refresh_service_status_action(cx);
                }
            });
        })
        .detach();
    }

    pub(crate) fn clear_tun_issue_action(&mut self, cx: &mut Context<Self>) {
        self.tun_action_error = None;
        if self.snapshot.recoverable_error.is_some()
            || self.snapshot.service.recoverable_error.is_some()
        {
            let actor = self.actor.clone();
            self.status = "正在清除后台可恢复错误记录（不改变当前运行模式）…".to_owned();
            self.status_level = NotificationLevel::Info;
            cx.spawn(async move |this, cx| {
                let result = actor.clear_recoverable_error().await;
                let latest = actor.snapshot();
                let _ = this.update(cx, |this, cx| {
                    if result.is_ok() {
                        this.disconnect_tracker.dismiss();
                    }
                    this.apply_snapshot(latest, cx);
                    match result {
                        Ok(()) => this.apply_status(
                            "已关闭错误提示；当前 TUN 与系统代理运行状态未改变".to_owned(),
                            NotificationLevel::Info,
                            cx,
                        ),
                        Err(err) => this.apply_status(
                            format!("清除错误记录失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        ),
                    }
                });
            })
            .detach();
        } else {
            let was_disconnect = self.disconnect_tracker.active;
            self.disconnect_tracker.dismiss();
            let msg = if was_disconnect {
                "已关闭本次断连提示；断连恢复或发生新断连时会再次提示，当前运行状态与互斥保护未改变"
            } else {
                "已关闭本地操作提示；当前运行状态未改变"
            };
            self.apply_status(msg.to_owned(), NotificationLevel::Info, cx);
            cx.notify();
        }
    }

    pub(crate) fn toggle_service_guide(&mut self, cx: &mut Context<Self>) {
        self.service_guide_open = !self.service_guide_open;
        if !self.service_guide_open {
            self.elevation_confirm = None;
        } else if !self.snapshot.service.installed {
            self.focus_handle_in_window(GuideFocusTarget::InstallGuide, cx);
        }
        cx.notify();
    }

    pub(crate) fn open_service_guide_for(&mut self, cx: &mut Context<Self>) {
        self.service_guide_open = true;
        self.elevation_confirm = None;
        self.focus_handle_in_window(GuideFocusTarget::InstallGuide, cx);
        cx.notify();
    }

    pub(crate) fn close_service_guide(&mut self, cx: &mut Context<Self>) {
        self.service_guide_open = false;
        self.elevation_confirm = None;
        cx.notify();
    }

    pub(crate) fn begin_elevation_confirm(
        &mut self,
        action: ElevatedServiceAction,
        cx: &mut Context<Self>,
    ) {
        self.service_guide_open = true;
        self.post_exit_refresh.cancel();
        self.elevation_exe_path = std::env::current_exe().ok();
        self.elevation_confirm = Some(action);
        self.apply_status(
            format!(
                "请确认{}：下一步将请求一次 Windows UAC 管理员授权，取消 UAC 不会修改服务。",
                action.label()
            ),
            NotificationLevel::Info,
            cx,
        );
        self.focus_handle_in_window(GuideFocusTarget::ElevationConfirm, cx);
        cx.notify();
    }

    pub(crate) fn cancel_elevation_confirm(&mut self, cx: &mut Context<Self>) {
        if self.elevation_confirm.take().is_some() {
            self.apply_status(
                "已取消提权确认，未弹出 UAC，服务状态未改变".to_owned(),
                NotificationLevel::Info,
                cx,
            );
        }
    }

    pub(crate) fn dismiss_elevation_banner(&mut self, cx: &mut Context<Self>) {
        if !matches!(
            self.elevation_state,
            ElevationUiState::Running(_) | ElevationUiState::Idle
        ) {
            self.post_exit_refresh.cancel();
            self.elevation_state = ElevationUiState::Idle;
            cx.notify();
        }
    }

    pub(crate) fn confirm_elevation_action(
        &mut self,
        action: ElevatedServiceAction,
        cx: &mut Context<Self>,
    ) {
        if self.local_busy.contains(&BusyOp::Elevation) {
            return;
        }
        self.elevation_confirm = None;
        self.service_guide_open = false;
        self.local_busy.insert(BusyOp::Elevation);
        self.elevation_state = ElevationUiState::Running(action);
        self.apply_status(
            format!(
                "正在请求 Windows UAC 管理员授权以{}（请在系统授权对话框中确认）…",
                action.label()
            ),
            NotificationLevel::Info,
            cx,
        );
        self.push_log(
            "INFO",
            format!("请求提权{}（目标安装器参数不含用户输入）", action.label()),
        );

        let request = match tun::build_service_elevation_request(
            action,
            tun::service_installer_env_override(),
            self.elevation_exe_path.as_deref(),
        ) {
            Ok(req) => req,
            Err(err) => {
                self.post_exit_refresh.cancel();
                self.local_busy.remove(&BusyOp::Elevation);
                let detail = format!(
                    "无法解析当前非提权用户的 SID，已在弹出 UAC 前终止提权操作（{err}）。未启动安装器，服务状态未改变。"
                );
                self.push_log("ERROR", format!("{}未启动：{detail}", action.label()));
                self.elevation_state = ElevationUiState::LaunchFailed {
                    action,
                    detail: detail.clone(),
                };
                self.apply_status(detail, NotificationLevel::Error, cx);
                cx.notify();
                return;
            }
        };
        let launcher = self.elevation_launcher.clone();
        let exe_display = request.exe.display().to_string();
        let before = tun::ServiceMaintenanceSnapshot::capture(
            &self.snapshot.service,
            self.snapshot.core.version.clone(),
        );
        let before_fallback = before.clone();

        type InstallerOutcome = (
            Result<u32, gpui_proxy_platform::privilege::ElevationError>,
            tun::MaintenanceContext,
        );
        let (tx, rx) = async_channel::bounded::<InstallerOutcome>(1);
        let worker = std::thread::Builder::new()
            .name("service-installer-wait".to_owned())
            .spawn(move || {
                let before_hashes = tun::capture_service_binary_hashes();
                let result = launcher.run(&request);
                let after_hashes = if result.is_ok() {
                    tun::capture_service_binary_hashes()
                } else {
                    tun::BinaryHashes::default()
                };
                let context = tun::MaintenanceContext {
                    before: before.with_hashes(&before_hashes),
                    after_hashes,
                };
                let _ = tx.send_blocking((result, context));
            });
        if let Err(err) = worker {
            self.post_exit_refresh.cancel();
            self.local_busy.remove(&BusyOp::Elevation);
            let msg = format!("{}安装器工作线程启动失败：{err}", action.label());
            self.elevation_state = ElevationUiState::LaunchFailed {
                action,
                detail: msg.clone(),
            };
            self.apply_status(msg, NotificationLevel::Error, cx);
            return;
        }

        cx.spawn(async move |this, cx| {
            let received = rx.recv().await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::Elevation);
                let (result, context) = match received {
                    Ok(pair) => pair,
                    Err(_) => (
                        Err(gpui_proxy_platform::privilege::ElevationError::Failed {
                            shell_error: 0,
                            os_error: 0,
                        }),
                        tun::MaintenanceContext {
                            before: before_fallback,
                            after_hashes: tun::BinaryHashes::default(),
                        },
                    ),
                };
                let (next_state, next_floor) = tun::apply_launcher_result_at_query_seq(
                    action,
                    &result,
                    &context,
                    this.service_status_query_seq,
                    this.elevation_launch_query_floor,
                );
                this.elevation_state = next_state;
                this.elevation_launch_query_floor = next_floor;
                let start_post_exit_check = this.post_exit_refresh.installer_finished(&result);
                match &result {
                    Ok(0) => {
                        this.push_log("INFO", format!("提权安装器已退出（退出码 0，{exe_display}），开始核对服务状态与版本/文件变化"));
                        this.apply_status(
                            format!("{}安装器已正常退出（退出码 0），正在查询服务状态核对结果…", action.label()),
                            NotificationLevel::Info,
                            cx,
                        );
                    }
                    Ok(code) => {
                        this.push_log("WARN", format!("提权{}安装器返回非零退出码 {code}", action.label()));
                        this.apply_status(
                            format!("{}安装器退出码为 {code}（非 0），本次{}未判定为成功。可查看日志后重试或刷新服务状态。", action.label(), action.label()),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                    Err(err) if gpui_proxy_platform::privilege::is_elevation_user_cancel(err) => {
                        this.push_log("WARN", format!("{}被取消：用户取消 UAC，未执行提权操作", action.label()));
                        this.apply_status(
                            format!("已取消 UAC 授权：{}未执行，服务与 TUN 状态保持不变。可重试或返回普通模式。", action.label()),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                    Err(err) => {
                        let msg = format!("{}提权启动失败：{err}", action.label());
                        this.push_log("ERROR", msg.clone());
                        this.apply_status(msg, NotificationLevel::Error, cx);
                    }
                }
                cx.notify();
                if start_post_exit_check {
                    this.refresh_service_status_action(cx);
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_header_tun_switch(&self, cx: &mut Context<Self>) -> AnyElement {
        let presentation = tun::tun_status_presentation(
            &self.snapshot,
            self.local_busy.contains(&BusyOp::TunSwitch),
        );
        let active = presentation.switch_checked;
        h_flex()
            .items_center()
            .gap_2()
            .rounded_full()
            .border_1()
            .border_color(rgb(if active {
                theme::colors().violet
            } else {
                theme::colors().border
            }))
            .bg(rgb(if active {
                theme::colors().violet_soft
            } else {
                theme::colors().surface
            }))
            .px_3()
            .py_1p5()
            .child(
                div()
                    .text_xs()
                    .font_medium()
                    .text_color(rgb(if active {
                        theme::colors().violet_bright
                    } else {
                        theme::colors().text
                    }))
                    .child("TUN"),
            )
            .child(
                Switch::new("header-tun-switch")
                    .checked(presentation.switch_checked)
                    .small()
                    .color(rgb(theme::colors().violet))
                    .disabled(presentation.switch_disabled)
                    .tooltip("TUN 与系统代理互斥 · 快捷键 Ctrl+Shift+T")
                    .accessibility_label(&presentation.accessibility_label)
                    .accessibility_id("header-tun-switch")
                    .on_click(cx.listener(|this, checked, _, cx| {
                        this.request_tun_enabled(*checked, cx);
                    })),
            )
            .into_any_element()
    }

    pub(crate) fn render_tun_issue_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let issue = tun::tun_issue_presentation(
            &self.snapshot,
            self.tun_action_error.as_deref(),
            self.issue_busy_state(),
            self.disconnect_tracker.dismissed,
        )?;
        let (bg, fg) = issue.tone.colors();
        let border_color = if issue.tone == BannerTone::Danger {
            theme::colors().danger
        } else {
            theme::colors().warning
        };
        let live = {
            let r = LiveRegion::new("tun-issue-message-live", issue.message.clone())
                .text_sm()
                .text_color(rgb(theme::colors().text));
            if issue.tone == BannerTone::Danger {
                r.assertive()
            } else {
                r
            }
        };

        let mut actions = h_flex()
            .w_full()
            .flex_wrap()
            .items_center()
            .justify_end()
            .gap_2();
        actions = actions.child(
            Button::new("tun-issue-dismiss")
                .ghost()
                .small()
                .h_9()
                .label("关闭提示")
                .accessibility_label("关闭错误提示（不清除底层运行状态，仅关闭提示弹窗）")
                .accessibility_id("tun-issue-dismiss")
                .on_click(cx.listener(|this, _, _, cx| this.clear_tun_issue_action(cx))),
        );
        if issue.refresh_service {
            actions = actions.child(
                Button::new("tun-issue-refresh-service")
                    .outline()
                    .small()
                    .h_9()
                    .label("刷新服务状态")
                    .accessibility_label("刷新特权服务安装与运行状态")
                    .on_click(cx.listener(|this, _, _, cx| this.refresh_service_status_action(cx))),
            );
        }
        if issue.return_ordinary {
            actions = actions.child(
                Button::new("tun-issue-return-ordinary")
                    .secondary()
                    .small()
                    .h_9()
                    .label("安全返回普通模式")
                    .accessibility_label("安全返回普通模式：显式停止服务并关闭 TUN，切换到普通本地内核，不开启系统代理")
                    .accessibility_id("tun-issue-return-ordinary")
                    .disabled(self.local_busy.contains(&BusyOp::TunSwitch))
                    .loading(self.local_busy.contains(&BusyOp::TunSwitch))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.set_tun_enabled_confirmed(false, cx)
                    })),
            );
        }
        if issue.reconnect_service {
            actions = actions.child(
                Button::new("tun-issue-reconnect-service")
                    .outline()
                    .small()
                    .h_9()
                    .label("重新连接服务")
                    .accessibility_label("重新连接特权服务通信管道并同步状态")
                    .accessibility_id("tun-issue-reconnect-service")
                    .disabled(self.local_busy.contains(&BusyOp::ServiceReconnect))
                    .on_click(cx.listener(|this, _, _, cx| this.reconnect_service_action(cx))),
            );
        }
        if issue.retry_switch {
            actions = actions.child(
                Button::new("tun-issue-retry-switch")
                    .primary()
                    .small()
                    .h_9()
                    .label("重试切换 / 对账")
                    .accessibility_label("重试宿主切换并对账未完成的切换记录")
                    .accessibility_id("tun-issue-retry-switch")
                    .disabled(self.local_busy.contains(&BusyOp::TunSwitch))
                    .on_click(cx.listener(|this, _, _, cx| this.retry_host_switch_action(cx))),
            );
        }
        if issue.open_install_guide {
            actions = actions.child(
                Button::new("tun-issue-open-guide")
                    .primary()
                    .small()
                    .h_9()
                    .label("打开服务安装引导")
                    .accessibility_label("打开特权服务提权安装引导（需要 UAC）")
                    .accessibility_id("tun-issue-open-guide")
                    .on_click(cx.listener(|this, _, _, cx| this.open_service_guide_for(cx))),
            );
        }

        let dialog = card()
            .id("tun-service-error-banner")
            .role(Role::AlertDialog)
            .aria_label(format!("{}：{}", issue.title, issue.kind_code))
            .v_flex()
            .w(px(580.))
            .max_w_full()
            .max_h(px(620.))
            .overflow_y_scroll()
            .gap_4()
            .p_6()
            .bg(rgb(theme::colors().surface_elevated))
            .border_color(rgb(border_color))
            .shadow_lg()
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(pill("持久提示 · 需处理或关闭", bg, fg))
                    .child(
                        div()
                            .text_xs()
                            .font_medium()
                            .text_color(rgb(fg))
                            .child(issue.kind_code.clone()),
                    ),
            )
            .child(
                div()
                    .text_base()
                    .font_semibold()
                    .text_color(rgb(theme::colors().text))
                    .child(issue.title.clone()),
            )
            .child(live)
            .child(
                div()
                    .w_full()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgb(theme::colors().border))
                    .bg(rgb(theme::colors().surface_subtle))
                    .px_3()
                    .py_2p5()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(issue.safety_text.clone()),
            )
            .child(div().w_full().h(px(1.)).bg(rgb(theme::colors().border)))
            .child(actions);

        Some(
            div()
                .id("tun-issue-modal-backdrop")
                .absolute()
                .inset_0()
                .occlude()
                .bg(rgba(theme::colors().modal_backdrop))
                .flex()
                .items_center()
                .justify_center()
                .p_6()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| this.clear_tun_issue_action(cx)),
                )
                .on_key_down({
                    let weak = self.self_weak.clone();
                    move |event: &KeyDownEvent, _, app| {
                        if event.keystroke.key.eq_ignore_ascii_case("escape") {
                            app.stop_propagation();
                            let _ = weak.update(app, |this, cx| {
                                this.handle_tun_escape(cx);
                            });
                        }
                    }
                })
                .child(dialog)
                .into_any_element(),
        )
    }

    pub(crate) fn render_elevation_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let banner = self
            .elevation_state
            .banner(self.snapshot.host_switch.is_some())?;
        let (bg, fg) = banner.tone.colors();
        let border = if banner.tone == BannerTone::Danger {
            theme::colors().danger
        } else if banner.tone == BannerTone::Success {
            theme::colors().accent
        } else if banner.tone == BannerTone::Warning {
            theme::colors().warning
        } else {
            theme::colors().cyan
        };
        let live_title = {
            let r = LiveRegion::new("elevation-banner-live", banner.title.clone())
                .text_base()
                .font_semibold()
                .text_color(rgb(theme::colors().text));
            if matches!(banner.tone, BannerTone::Danger | BannerTone::Warning) {
                r.assertive()
            } else {
                r
            }
        };
        let mut row = h_flex()
            .w_full()
            .flex_wrap()
            .items_center()
            .justify_end()
            .gap_2();
        if banner.dismissible {
            row = row.child(
                Button::new("elevation-banner-dismiss")
                    .ghost()
                    .small()
                    .h_9()
                    .label("关闭提示")
                    .accessibility_label("关闭提权结果提示（不改变当前服务状态）")
                    .accessibility_id("elevation-banner-dismiss")
                    .on_click(cx.listener(|this, _, _, cx| this.dismiss_elevation_banner(cx))),
            );
        }
        if banner.can_return_ordinary {
            row = row.child(
                Button::new("elevation-banner-ordinary")
                    .secondary()
                    .small()
                    .h_9()
                    .label("返回普通模式")
                    .accessibility_label(
                        "放弃提权流程并返回普通模式（关闭 TUN 并保持系统代理关闭）",
                    )
                    .accessibility_id("elevation-banner-ordinary")
                    .disabled(self.local_busy.contains(&BusyOp::TunSwitch))
                    .on_click(
                        cx.listener(|this, _, _, cx| this.set_tun_enabled_confirmed(false, cx)),
                    ),
            );
        }
        if banner.can_refresh_service {
            row = row.child(
                Button::new("elevation-banner-refresh")
                    .outline()
                    .small()
                    .h_9()
                    .label("刷新服务状态")
                    .accessibility_label("刷新服务安装状态以确认提权安装器是否完成")
                    .accessibility_id("elevation-banner-refresh")
                    .loading(self.local_busy.contains(&BusyOp::ServiceRefresh))
                    .disabled(self.local_busy.contains(&BusyOp::ServiceRefresh))
                    .on_click(cx.listener(|this, _, _, cx| this.refresh_service_status_action(cx))),
            );
        }
        if banner.show_reconcile {
            row = row.child(
                Button::new("elevation-banner-reconcile")
                    .primary()
                    .small()
                    .h_9()
                    .label("重试切换 / 对账")
                    .accessibility_label("重试未完成的宿主切换并对账，对账完成前不能直切普通模式")
                    .accessibility_id("elevation-banner-reconcile")
                    .disabled(self.local_busy.contains(&BusyOp::TunSwitch))
                    .loading(self.local_busy.contains(&BusyOp::TunSwitch))
                    .on_click(cx.listener(|this, _, _, cx| this.retry_host_switch_action(cx))),
            );
        }
        if banner.can_retry_elevation {
            row = row.child(
                Button::new("elevation-banner-retry")
                    .primary()
                    .small()
                    .h_9()
                    .label(format!("重试：{}", banner.action.label()))
                    .accessibility_label(format!(
                        "重试{}并再次请求 UAC 授权",
                        banner.action.label()
                    ))
                    .accessibility_id("elevation-banner-retry")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.begin_elevation_confirm(banner.action, cx)
                    })),
            );
        }

        let dialog = card()
            .id("elevation-result-banner")
            .role(Role::AlertDialog)
            .aria_label(banner.announcement.clone())
            .v_flex()
            .w(px(580.))
            .max_w_full()
            .max_h(px(620.))
            .overflow_y_scroll()
            .gap_4()
            .p_6()
            .bg(rgb(theme::colors().surface_elevated))
            .border_color(rgb(border))
            .shadow_lg()
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(pill("UAC / 提权状态", bg, fg))
                    .child(
                        div()
                            .text_xs()
                            .font_medium()
                            .text_color(rgb(fg))
                            .child(format!("目标：{}", banner.action.label())),
                    ),
            )
            .child(live_title)
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::colors().text))
                    .child(banner.detail.clone()),
            )
            .child(
                div()
                    .w_full()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgb(theme::colors().border))
                    .bg(rgb(theme::colors().surface_subtle))
                    .px_3()
                    .py_2p5()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(banner.next_step.clone()),
            )
            .child(div().w_full().h(px(1.)).bg(rgb(theme::colors().border)))
            .child(row);

        let dismissible = banner.dismissible;
        let backdrop = div()
            .id("elevation-result-modal-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(rgba(theme::colors().modal_backdrop))
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .when(dismissible, |el| {
                el.on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| this.dismiss_elevation_banner(cx)),
                )
            })
            .on_key_down({
                let weak = self.self_weak.clone();
                move |event: &KeyDownEvent, _, app| {
                    if dismissible && event.keystroke.key.eq_ignore_ascii_case("escape") {
                        app.stop_propagation();
                        let _ = weak.update(app, |this, cx| {
                            this.handle_tun_escape(cx);
                        });
                    }
                }
            })
            .child(dialog);

        Some(backdrop.into_any_element())
    }

    pub(crate) fn render_tun_confirm_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !self.tun_confirm_enable {
            return None;
        }
        let dialog = card()
            .id("tun-enable-confirm-banner")
            .role(Role::AlertDialog)
            .aria_label("确认开启 TUN：将关闭当前系统代理")
            .v_flex()
            .w(px(540.))
            .max_w_full()
            .gap_4()
            .p_6()
            .bg(rgb(theme::colors().surface_elevated))
            .border_color(rgb(theme::colors().cyan))
            .shadow_lg()
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size_9()
                                    .flex_shrink_0()
                                    .rounded_xl()
                                    .border_1()
                                    .border_color(rgba(theme::colors().cyan_border))
                                    .bg(rgb(theme::colors().cyan_soft))
                                    .child(
                                        Icon::new(IconName::Shield)
                                            .size_4()
                                            .text_color(rgb(theme::colors().cyan)),
                                    ),
                            )
                            .child(
                                div()
                                    .text_base()
                                    .font_semibold()
                                    .text_color(rgb(theme::colors().text))
                                    .child("开启 TUN 前确认"),
                            ),
                    )
                    .child(pill(
                        "与系统代理互斥",
                        theme::colors().warning_soft,
                        theme::colors().warning,
                    )),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::colors().text))
                    .child("确认后将先安全关闭当前系统代理并持久化关闭标志，再停止普通内核并在特权服务中提交 TUN 配置。"),
            )
            .child(
                div()
                    .w_full()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgb(theme::colors().border))
                    .bg(rgb(theme::colors().surface_subtle))
                    .px_3()
                    .py_2p5()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("目标提交成功前不会显示 TUN 已启用；日常跨宿主切换无需 UAC。"),
            )
            .child(div().w_full().h(px(1.)).bg(rgb(theme::colors().border)))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("cancel-tun-enable")
                            .outline()
                            .small()
                            .h_9()
                            .label("取消")
                            .accessibility_label("取消开启 TUN，保持系统代理与当前宿主")
                            .accessibility_id("cancel-tun-enable")
                            .on_click(cx.listener(|this, _, _, cx| this.confirm_tun_enable(false, cx))),
                    )
                    .child(
                        Button::new("confirm-tun-enable")
                            .primary()
                            .small()
                            .h_9()
                            .label("确认开启 TUN（关闭系统代理）")
                            .track_focus(&self.tun_confirm_btn_focus)
                            .accessibility_label("确认开启 TUN 并关闭系统代理")
                            .accessibility_id("confirm-tun-enable")
                            .on_click(cx.listener(|this, _, _, cx| this.confirm_tun_enable(true, cx))),
                    ),
            );

        Some(
            div()
                .id("tun-confirm-modal-backdrop")
                .absolute()
                .inset_0()
                .occlude()
                .bg(rgba(theme::colors().modal_backdrop))
                .flex()
                .items_center()
                .justify_center()
                .p_6()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| this.confirm_tun_enable(false, cx)),
                )
                .on_key_down({
                    let weak = self.self_weak.clone();
                    move |event: &KeyDownEvent, _, app| {
                        if event.keystroke.key.eq_ignore_ascii_case("escape") {
                            app.stop_propagation();
                            let _ = weak.update(app, |this, cx| {
                                this.handle_tun_escape(cx);
                            });
                        }
                    }
                })
                .child(dialog)
                .into_any_element(),
        )
    }

    pub(crate) fn render_host_switch_banner(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let record = self.snapshot.host_switch.as_ref()?;
        let progress = tun::host_switch_progress_presentation(record);
        let stalled = tun::host_switch_stalled(&self.snapshot);
        let live_phase = LiveRegion::new("tun-host-switch-phase-live", progress.phase_text.clone())
            .text_sm()
            .font_medium()
            .text_color(rgb(theme::colors().accent_text));
        let ratio = progress.fraction_num as f32 / progress.fraction_den as f32;
        let steps = ["准备候选", "停旧宿主", "启新提交", "切换通道"];
        Some(
            v_flex()
                .w_full()
                .id("host-switch-progress-banner")
                .role(Role::Status)
                .aria_label(progress.announcement.clone())
                .gap_3()
                .rounded_xl()
                .border_1()
                .border_color(rgb(theme::colors().hero_border))
                .bg(rgb(theme::colors().hero))
                .px_5()
                .py_4()
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .text_sm()
                                .font_semibold()
                                .text_color(rgb(theme::colors().text))
                                .child(if stalled {
                                    "TUN 宿主切换未完成 · 待对账或回滚".to_owned()
                                } else {
                                    progress.title.clone()
                                }),
                        )
                        .child(pill(
                            progress.badge_text.clone(),
                            theme::colors().surface,
                            theme::colors().accent_text,
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(format!(
                            "{} · {}（{}）",
                            progress.direction, progress.step_label, record.operation_id
                        )),
                )
                .child(
                    div()
                        .w_full()
                        .h(px(7.))
                        .rounded_full()
                        .bg(rgb(theme::colors().surface_subtle))
                        .overflow_hidden()
                        .child(
                            div()
                                .h_full()
                                .w(relative(ratio.clamp(0.05, 1.0)))
                                .rounded_full()
                                .bg(linear_gradient(
                                    90.,
                                    linear_color_stop(rgb(theme::colors().cyan), 0.),
                                    linear_color_stop(rgb(theme::colors().violet), 1.),
                                )),
                        ),
                )
                .child(live_phase)
                .child(
                    h_flex()
                        .w_full()
                        .gap_2()
                        .children(steps.into_iter().enumerate().map(|(i, label)| {
                            let active = (i as u8) <= record.phase.order();
                            div()
                                .flex_1()
                                .text_xs()
                                .px_2()
                                .py_1()
                                .rounded_lg()
                                .bg(rgb(if active {
                                    theme::colors().accent_soft
                                } else {
                                    theme::colors().surface_subtle
                                }))
                                .text_color(rgb(if active {
                                    theme::colors().accent_text
                                } else {
                                    theme::colors().muted_text
                                }))
                                .child(format!("{}. {}", i + 1, label))
                                .into_any_element()
                        })),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(format!(
                            "{} TUN 开关与系统代理开关在切换期间已暂时锁定，避免并发冲突。",
                            progress.prev_sysproxy_text
                        )),
                )
                .when(stalled, |col| {
                    col.child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("progress-retry-switch")
                                    .primary()
                                    .small()
                                    .label("立即重试切换 / 对账")
                                    .accessibility_label("重试未完成的宿主切换并核对后台切换记录")
                                    .accessibility_id("progress-retry-switch")
                                    .disabled(self.local_busy.contains(&BusyOp::TunSwitch))
                                    .loading(self.local_busy.contains(&BusyOp::TunSwitch))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.retry_host_switch_action(cx)
                                    })),
                            )
                            .child(
                                Button::new("progress-reconnect-service")
                                    .outline()
                                    .small()
                                    .label("重新连接服务")
                                    .accessibility_label("先重新连接特权服务再重试对账")
                                    .disabled(
                                        !self.snapshot.service.installed
                                            || self.local_busy.contains(&BusyOp::ServiceReconnect),
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.reconnect_service_action(cx)
                                    })),
                            ),
                    )
                })
                .into_any_element(),
        )
    }

    pub(crate) fn render_service_guide_modal(&self, cx: &mut Context<Self>) -> AnyElement {
        if !self.service_guide_open {
            return div().into_any_element();
        }
        let busy_elevation = self.local_busy.contains(&BusyOp::Elevation);
        let service_pill = if self.snapshot.service.installed && self.snapshot.service.connected {
            (
                "服务已连接",
                theme::colors().accent_soft,
                theme::colors().accent_text,
            )
        } else if self.snapshot.service.installed {
            (
                "服务已安装",
                theme::colors().cyan_soft,
                theme::colors().cyan_text,
            )
        } else {
            (
                "服务未安装",
                theme::colors().warning_soft,
                theme::colors().warning,
            )
        };

        let mut dialog = card()
            .id("service-elevation-guide-panel")
            .role(Role::Dialog)
            .aria_label("特权服务安装、修复与升级引导对话框")
            .v_flex()
            .w(px(620.))
            .max_w_full()
            .max_h(px(620.))
            .overflow_y_scroll()
            .gap_4()
            .p_6()
            .bg(rgb(theme::colors().surface_elevated))
            .border_color(rgb(theme::colors().cyan))
            .shadow_lg()
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            });

        dialog = dialog
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size_9()
                                    .flex_shrink_0()
                                    .rounded_xl()
                                    .border_1()
                                    .border_color(rgba(theme::colors().cyan_border))
                                    .bg(rgb(theme::colors().cyan_soft))
                                    .child(
                                        Icon::new(if self.snapshot.service.installed {
                                            IconName::ShieldCheck
                                        } else {
                                            IconName::Shield
                                        })
                                        .size_4()
                                        .text_color(rgb(theme::colors().cyan)),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .flex_wrap()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_semibold()
                                            .text_color(rgb(theme::colors().text))
                                            .child("特权服务安装 / 修复 / 升级引导"),
                                    )
                                    .child(pill(service_pill.0, service_pill.1, service_pill.2)),
                            ),
                    )
                    .child(
                        Button::new("close-service-guide")
                            .ghost()
                            .small()
                            .label("关闭")
                            .accessibility_label("关闭特权服务提权引导对话框")
                            .accessibility_id("close-service-guide")
                            .on_click(cx.listener(|this, _, _, cx| this.close_service_guide(cx))),
                    ),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("仅这三类维护操作需要管理员权限（UAC）。日常开关 TUN 只通过命名管道与服务通信，绝不弹出 UAC；本应用不会静默安装服务。"),
            );

        let mut buttons = h_flex().w_full().flex_wrap().items_center().gap_2p5();
        for action in ElevatedServiceAction::ALL {
            let mut button = Button::new(("service-guide-action", action as usize))
                .small()
                .h_9()
                .px_3p5()
                .label(format!("{}…", action.label()))
                .accessibility_label(format!("{}（查看步骤并确认 UAC）", action.label()))
                .accessibility_id(format!("service-guide-{}", action.tag()))
                .disabled(busy_elevation);
            if action == ElevatedServiceAction::Install {
                button = button.track_focus(&self.service_guide_install_focus);
            }
            let selected = self.elevation_confirm == Some(action);
            let highlight = selected
                || (self.elevation_confirm.is_none()
                    && ((!self.snapshot.service.installed
                        && action == ElevatedServiceAction::Install)
                        || (self.snapshot.service.install_requirement
                            == ServiceInstallRequirement::FilesIncomplete
                            && action == ElevatedServiceAction::Repair)));
            button = if highlight {
                button.primary()
            } else {
                button.outline()
            };
            buttons = buttons.child(button.on_click(
                cx.listener(move |this, _, _, cx| this.begin_elevation_confirm(action, cx)),
            ));
        }

        dialog = dialog.child(buttons);

        if let Some(action) = self.elevation_confirm {
            let req_preview = tun::build_service_elevation_request(
                action,
                tun::service_installer_env_override(),
                self.elevation_exe_path.as_deref(),
            );
            let (preview_text, sid_resolved) = match &req_preview {
                Ok(req) => (
                    format!(
                        "将执行（管理员权限）：\"{}\" {}",
                        req.exe.display(),
                        req.args.join(" ")
                    ),
                    true,
                ),
                Err(_) => (
                    "当前非提权用户 SID 解析失败：确认按钮已禁用，不会弹出 UAC 或启动安装器，避免将服务管道权限授予错误的用户。"
                        .to_owned(),
                    false,
                ),
            };
            dialog = dialog.child(
                v_flex()
                    .id("elevation-confirm-subcard")
                    .w_full()
                    .gap_2p5()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().hero_border))
                    .bg(rgb(theme::colors().surface_subtle))
                    .p_4()
                    .role(Role::AlertDialog)
                    .aria_label(format!("确认提权{}对话框", action.label()))
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text))
                            .child(format!("确认{}？", action.label())),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().text))
                            .child(action.summary()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().text))
                            .child(action.next_steps()),
                    )
                    .child(
                        div()
                            .w_full()
                            .rounded_lg()
                            .border_1()
                            .border_color(rgb(theme::colors().border))
                            .bg(rgb(theme::colors().surface))
                            .px_3()
                            .py_2()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(preview_text),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_end()
                            .gap_2()
                            .pt_1()
                            .child(
                                Button::new("cancel-uac-elevation")
                                    .outline()
                                    .small()
                                    .h_9()
                                    .label("取消（不弹出 UAC）")
                                    .accessibility_label("取消提权操作，不弹出 UAC")
                                    .accessibility_id("cancel-uac-elevation")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.cancel_elevation_confirm(cx)
                                    })),
                            )
                            .child(
                                Button::new("confirm-uac-elevation")
                                    .primary()
                                    .small()
                                    .h_9()
                                    .label(format!("确认并请求 UAC 以{}", action.label()))
                                    .track_focus(&self.elevation_confirm_btn_focus)
                                    .accessibility_label(format!(
                                        "确认运行 UAC 提权以{}",
                                        action.label()
                                    ))
                                    .accessibility_id("confirm-uac-elevation")
                                    .disabled(busy_elevation || !sid_resolved)
                                    .loading(busy_elevation)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.confirm_elevation_action(action, cx)
                                    })),
                            ),
                    ),
            );
        }

        dialog = dialog
            .child(div().w_full().h(px(1.)).bg(rgb(theme::colors().border)))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("安装器位置：固定安装目录中的 gpui-proxy-service-setup.exe（仅允许本机磁盘的程序绝对路径），通过 Windows 管理员授权启动并等待退出结果。按 Esc 或点击遮罩可关闭。"),
            );

        div()
            .id("service-guide-modal-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(rgba(theme::colors().modal_backdrop))
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.close_service_guide(cx)),
            )
            .on_key_down({
                let weak = self.self_weak.clone();
                move |event: &KeyDownEvent, _, app| {
                    if event.keystroke.key.eq_ignore_ascii_case("escape") {
                        app.stop_propagation();
                        let _ = weak.update(app, |this, cx| {
                            this.handle_tun_escape(cx);
                        });
                    }
                }
            })
            .child(dialog)
            .into_any_element()
    }

    pub(crate) fn render_tun_service_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let presentation = tun::tun_status_presentation(
            &self.snapshot,
            self.local_busy.contains(&BusyOp::TunSwitch),
        );
        let (_, badge_fg) = presentation.tone.colors();
        let badge_bg = match presentation.tone {
            BannerTone::Info => theme::colors().hover,
            BannerTone::Success => theme::colors().accent_soft,
            BannerTone::Warning => theme::colors().warning_soft,
            BannerTone::Danger => theme::colors().danger_soft,
        };
        let stack_busy = self.local_busy.contains(&BusyOp::TunStack)
            || self.local_busy.contains(&BusyOp::TunSwitch)
            || self.snapshot.host_switch.is_some()
            || self.snapshot.tun.switching;
        let service_refresh_busy =
            self.local_busy.contains(&BusyOp::ServiceRefresh) || self.snapshot.service.reconnecting;

        let service_pill = if self.snapshot.service.installed && self.snapshot.service.connected {
            (
                "服务已连接",
                theme::colors().accent_soft,
                theme::colors().accent_text,
            )
        } else if self.snapshot.service.installed {
            (
                "服务已安装",
                theme::colors().cyan_soft,
                theme::colors().cyan_text,
            )
        } else {
            (
                "服务未安装",
                theme::colors().surface_subtle,
                theme::colors().dim_text,
            )
        };

        let mut card_body = card().v_flex().w_full().px_5().py_4().gap_3();
        card_body = card_body
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size_9()
                                    .rounded_xl()
                                    .border_1()
                                    .border_color(rgb(if presentation.switch_checked {
                                        theme::colors().violet
                                    } else {
                                        theme::colors().border_strong
                                    }))
                                    .bg(rgb(if presentation.switch_checked {
                                        theme::colors().violet_soft
                                    } else {
                                        theme::colors().surface_subtle
                                    }))
                                    .child(
                                        Icon::new(if presentation.switch_checked {
                                            IconName::ShieldCheck
                                        } else {
                                            IconName::Shield
                                        })
                                        .size_4()
                                        .text_color(rgb(
                                            if presentation.switch_checked {
                                                theme::colors().violet_bright
                                            } else {
                                                theme::colors().cyan
                                            },
                                        )),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_semibold()
                                            .text_color(rgb(theme::colors().text))
                                            .child("TUN 模式"),
                                    )
                                    .child(pill(presentation.badge_text, badge_bg, badge_fg))
                                    .child(pill(service_pill.0, service_pill.1, service_pill.2)),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(if presentation.switch_checked {
                                theme::colors().violet
                            } else {
                                theme::colors().border
                            }))
                            .bg(rgb(if presentation.switch_checked {
                                theme::colors().violet_soft
                            } else {
                                theme::colors().surface_subtle
                            }))
                            .px_3()
                            .py_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(theme::colors().text))
                                    .child("TUN"),
                            )
                            .child(
                                Switch::new("tun-mode-switch")
                                    .checked(presentation.switch_checked)
                                    .small()
                                    .color(rgb(theme::colors().violet))
                                    .disabled(presentation.switch_disabled)
                                    .tooltip(
                                        if presentation.switch_disabled
                                            && presentation.switch_checked
                                        {
                                            "正在切换或提交中，请稍候"
                                        } else {
                                            "切换 TUN 模式（Ctrl+Shift+T），与系统代理互斥"
                                        },
                                    )
                                    .accessibility_label(presentation.accessibility_label.clone())
                                    .accessibility_id("tun-mode-switch")
                                    .on_click(cx.listener(|this, checked, _, cx| {
                                        this.request_tun_enabled(*checked, cx);
                                    })),
                            ),
                    ),
            )
            .when_some(tun::system_proxy_mutex_hint(&self.snapshot), |col, hint| {
                col.child(
                    div()
                        .w_full()
                        .rounded_lg()
                        .bg(rgb(theme::colors().surface_subtle))
                        .px_3()
                        .py_2()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(hint),
                )
            })
            .child(div().w_full().h(px(1.)).bg(rgb(theme::colors().border)))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("协议栈"),
                            )
                            .child(
                                h_flex()
                                    .gap_1()
                                    .rounded_lg()
                                    .border_1()
                                    .border_color(rgb(theme::colors().border))
                                    .bg(rgb(theme::colors().surface_subtle))
                                    .p_1()
                                    .children(TUN_STACKS.into_iter().map(|stack| {
                                        let selected = self.snapshot.tun.stack == stack;
                                        let label = match stack {
                                            "system" => "系统".to_owned(),
                                            "gvisor" => "gvisor".to_owned(),
                                            _ => "混合".to_owned(),
                                        };
                                        let button =
                                            Button::new(("tun-stack-option", stack_id(stack)))
                                                .small()
                                                .h_7()
                                                .px_2p5()
                                                .label(label)
                                                .tooltip(tun::tun_stack_description(stack))
                                                .selected(selected)
                                                .aria_selected(selected)
                                                .accessibility_label(format!(
                                                    "设置 TUN 协议栈为 {stack}"
                                                ))
                                                .accessibility_id(format!("tun-stack-{stack}"))
                                                .loading(
                                                    self.tun_stack_pending.as_deref()
                                                        == Some(stack),
                                                )
                                                .disabled(stack_busy)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.set_tun_stack_selection(stack, cx)
                                                }));
                                        if selected {
                                            button.primary()
                                        } else {
                                            button.ghost()
                                        }
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("service-refresh-btn")
                                    .secondary()
                                    .small()
                                    .h_8()
                                    .label("刷新服务")
                                    .tooltip(tun::service_status_summary(&self.snapshot))
                                    .accessibility_label("刷新特权服务状态")
                                    .accessibility_id("service-refresh-btn")
                                    .disabled(service_refresh_busy)
                                    .loading(self.local_busy.contains(&BusyOp::ServiceRefresh))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.refresh_service_status_action(cx)
                                    })),
                            )
                            .child(
                                Button::new("service-reconnect-btn")
                                    .secondary()
                                    .small()
                                    .h_8()
                                    .label("重连")
                                    .accessibility_label("重新连接特权服务")
                                    .accessibility_id("service-reconnect-btn")
                                    .disabled(
                                        service_refresh_busy || !self.snapshot.service.installed,
                                    )
                                    .loading(self.local_busy.contains(&BusyOp::ServiceReconnect))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.reconnect_service_action(cx)
                                    })),
                            )
                            .child(
                                Button::new("open-service-guide-btn")
                                    .primary()
                                    .small()
                                    .h_8()
                                    .label(if !self.snapshot.service.installed {
                                        "安装服务…"
                                    } else {
                                        "管理服务…"
                                    })
                                    .tooltip(tun::retry_or_return_guidance(&self.snapshot))
                                    .accessibility_label("打开特权服务安装修复升级引导（需 UAC）")
                                    .accessibility_id("open-service-guide-btn")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_service_guide(cx);
                                    })),
                            ),
                    ),
            );

        if let Some(service_err) = self.snapshot.service.last_error.as_deref()
            && self.snapshot.recoverable_error.is_none()
        {
            card_body = card_body.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().warning))
                    .child(format!("服务错误：{service_err}")),
            );
        }
        card_body.into_any_element()
    }

    pub(crate) fn render_settings_tun_rows(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let sysproxy_busy = self.local_busy.contains(&BusyOp::Sysproxy);
        let sysproxy_disabled = tun::sysproxy_switch_disabled(&self.snapshot, sysproxy_busy);
        let base_proxy_desc = super::ui::sysproxy_description(&self.snapshot.system_proxy);
        let proxy_desc = match tun::system_proxy_mutex_hint(&self.snapshot) {
            Some(hint) => format!("{base_proxy_desc}。{hint}"),
            None => base_proxy_desc,
        };
        let presentation = tun::tun_status_presentation(
            &self.snapshot,
            self.local_busy.contains(&BusyOp::TunSwitch),
        );
        vec![
            setting_row(
                "系统代理",
                proxy_desc,
                Switch::new("settings-system-proxy")
                    .checked(self.snapshot.system_proxy.enabled)
                    .small()
                    .color(rgb(theme::colors().accent))
                    .disabled(sysproxy_disabled)
                    .accessibility_label(
                        if sysproxy_disabled && tun::sysproxy_blocked_by_tun(&self.snapshot) {
                            "系统代理开关已禁用：与 TUN 互斥"
                        } else {
                            "切换设置页系统代理"
                        },
                    )
                    .on_click(cx.listener(|this, checked, _, cx| {
                        this.set_system_proxy(*checked, cx);
                    }))
                    .into_any_element(),
                true,
            )
            .into_any_element(),
            setting_row(
                "TUN 模式（特权服务）",
                presentation.headline,
                Switch::new("settings-tun-switch")
                    .checked(presentation.switch_checked)
                    .small()
                    .color(rgb(theme::colors().violet))
                    .disabled(presentation.switch_disabled)
                    .accessibility_label("切换设置页 TUN 模式")
                    .accessibility_id("settings-tun-switch")
                    .on_click(cx.listener(|this, checked, _, cx| {
                        this.request_tun_enabled(*checked, cx);
                    }))
                    .into_any_element(),
                true,
            )
            .into_any_element(),
            setting_row(
                "特权服务安装与状态",
                tun::service_status_summary(&self.snapshot),
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("settings-refresh-service")
                            .outline()
                            .small()
                            .h_9()
                            .label("刷新服务状态")
                            .accessibility_label("在设置页刷新特权服务状态")
                            .accessibility_id("settings-refresh-service")
                            .disabled(self.local_busy.contains(&BusyOp::ServiceRefresh))
                            .loading(self.local_busy.contains(&BusyOp::ServiceRefresh))
                            .on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.refresh_service_status_action(cx)
                                }),
                            ),
                    )
                    .child(
                        Button::new("settings-open-service-guide")
                            .secondary()
                            .small()
                            .h_9()
                            .label("安装 / 修复 / 升级服务…")
                            .accessibility_label("在设置页打开特权服务安装修复升级引导（需 UAC）")
                            .accessibility_id("settings-open-service-guide")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_service_guide_for(cx);
                            })),
                    )
                    .into_any_element(),
                true,
            )
            .into_any_element(),
        ]
    }

    pub(crate) fn render_tun_overlays(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let el = self.render_host_switch_banner(cx)?;
        Some(
            v_flex()
                .id("tun-overlay-stack")
                .w_full()
                .flex_shrink_0()
                .px_6()
                .pt_2()
                .gap_2()
                .child(el)
                .into_any_element(),
        )
    }

    pub(crate) fn render_tun_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if self.service_guide_open {
            return Some(self.render_service_guide_modal(cx));
        }
        if self.tun_confirm_enable {
            return self.render_tun_confirm_modal(cx);
        }
        if let Some(el) = self.render_elevation_modal(cx) {
            return Some(el);
        }
        self.render_tun_issue_modal(cx)
    }
}

fn stack_id(stack: &str) -> usize {
    match stack {
        "system" => 1,
        "gvisor" => 2,
        _ => 0,
    }
}
