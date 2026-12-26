use gpui_kit::*;
use gpui_proxy_app_service::{ActorPhase, HostKind, NotificationLevel, UiEvent};

use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::tun;
use crate::tun::ElevationUiState;
use crate::tun::TUN_STACKS;
use crate::tun::guide::GuideFocusTarget;

impl AppView {
    pub(crate) fn apply_tun_snapshot_extras(
        &mut self,
        snapshot: &gpui_proxy_app_service::AppSnapshot,
    ) {
        self.tun.disconnect_tracker.observe(snapshot);
    }

    pub(crate) fn toggle_tun_from_tray(&mut self, cx: &mut Context<Self>) {
        let target = !self.snapshot.tun.active;
        if target && self.tun_enable_needs_prompt() {
            let _ = self.ui_events.try_send(UiEvent::ShowWindow);
        }
        self.request_tun_enabled(target, cx);
    }

    pub(crate) fn tun_enable_needs_prompt(&self) -> bool {
        !self.snapshot.service.installed
            || self.snapshot.service.install_required
            || self.snapshot.system_proxy.enabled
    }

    pub(crate) fn request_tun_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if tun::tun_switch_disabled(&self.snapshot, self.busy.ops.contains(&BusyOp::TunSwitch)) {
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
                self.tun.tun_confirm_enable = false;
                self.tun.service_guide_open = true;
                self.tun.tun_action_error = None;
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
                self.tun.tun_confirm_enable = true;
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
        self.tun.tun_confirm_enable = false;
        self.set_tun_enabled_confirmed(enabled, cx);
    }

    pub(crate) fn confirm_tun_enable(&mut self, confirmed: bool, cx: &mut Context<Self>) {
        if !self.tun.tun_confirm_enable {
            return;
        }
        self.tun.tun_confirm_enable = false;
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
        if self.busy.ops.contains(&BusyOp::TunSwitch) || self.snapshot.phase != ActorPhase::Ready {
            return;
        }
        if let Err(msg) = tun::can_direct_set_tun_enabled(&self.snapshot) {
            self.apply_status(msg.to_owned(), NotificationLevel::Warning, cx);
            return;
        }
        self.busy.ops.insert(BusyOp::TunSwitch);
        self.tun.tun_confirm_enable = false;
        self.tun.tun_action_error = None;
        self.shell.status = if enabled {
            "正在切换为 TUN 特权服务宿主：关闭系统代理、停止普通内核并提交服务 TUN 配置…".to_owned()
        } else {
            "正在关闭 TUN 并返回普通本地模式：显式停止服务、确认路由回收并启动普通内核…".to_owned()
        };
        self.shell.status_level = NotificationLevel::Info;
        self.tray.update_state(
            &self.snapshot,
            self.busy.ops.contains(&BusyOp::Core),
            true,
            self.busy.ops.contains(&BusyOp::TunSwitch),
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
                this.busy.ops.remove(&BusyOp::TunSwitch);
                this.apply_snapshot(latest, cx);
                this.tray.update_state(
                    &this.snapshot,
                    this.busy.ops.contains(&BusyOp::Core),
                    this.busy.ops.contains(&BusyOp::Sysproxy),
                    this.busy.ops.contains(&BusyOp::TunSwitch),
                );
                match result {
                    Ok(()) if enabled && this.snapshot.tun.active && this.snapshot.active_host == HostKind::Service => {
                        this.tun.tun_action_error = None;
                        this.apply_status(
                            "TUN 已在特权服务宿主提交并确认活跃：系统代理已安全关闭并保持互斥，日常关闭 TUN 无需 UAC。"
                                .to_owned(),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Ok(()) if enabled => {
                        let msg = "TUN 开启请求已返回，但快照尚未确认服务 TUN 提交（TUN 尚未确认激活）；界面不会提前显示 TUN 已启用，可刷新服务状态或重试。".to_owned();
                        this.tun.tun_action_error = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Warning, cx);
                    }
                    Ok(()) if !this.snapshot.tun.active
                        && this.snapshot.active_host == HostKind::Local =>
                    {
                        this.tun.tun_action_error = None;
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
                        this.tun.tun_action_error = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Warning, cx);
                    }
                    Err(err) => {
                        let message = format!(
                            "{}失败：{}（后台已尝试回退或进入安全状态；可重试、重连服务或安全返回普通模式）",
                            if enabled { "开启 TUN" } else { "关闭 TUN 并返回普通模式" },
                            err.message
                        );
                        this.tun.tun_action_error = Some(message.clone());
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
        if self.busy.ops.contains(&BusyOp::TunStack)
            || self.busy.ops.contains(&BusyOp::TunSwitch)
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
        self.busy.ops.insert(BusyOp::TunStack);
        self.tun.tun_stack_pending = Some(stack.clone());
        self.tun.tun_action_error = None;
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
                this.busy.ops.remove(&BusyOp::TunStack);
                this.tun.tun_stack_pending = None;
                this.apply_snapshot(latest, cx);
                match result {
                    Ok(()) => {
                        this.tun.tun_action_error = None;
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
                        this.tun.tun_action_error = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn retry_host_switch_action(&mut self, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::TunSwitch) || self.snapshot.phase != ActorPhase::Ready {
            return;
        }
        self.busy.ops.insert(BusyOp::TunSwitch);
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
                this.busy.ops.remove(&BusyOp::TunSwitch);
                this.apply_snapshot(latest, cx);
                match result {
                    Ok(()) if this.snapshot.host_switch.is_none() && this.snapshot.recoverable_error.is_none() => {
                        this.tun.tun_action_error = None;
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
                        this.tun.tun_action_error = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn reconnect_service_action(&mut self, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::ServiceReconnect)
            || self.snapshot.phase != ActorPhase::Ready
        {
            return;
        }
        self.busy.ops.insert(BusyOp::ServiceReconnect);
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
                this.busy.ops.remove(&BusyOp::ServiceReconnect);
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
        if self.busy.ops.contains(&BusyOp::ServiceRefresh)
            || self.snapshot.phase != ActorPhase::Ready
        {
            return;
        }
        self.busy.ops.insert(BusyOp::ServiceRefresh);
        self.tun.service_status_query_seq = self.tun.service_status_query_seq.wrapping_add(1);
        let query_seq = self.tun.service_status_query_seq;
        self.tun
            .post_exit_refresh
            .refresh_started(query_seq, self.tun.elevation_launch_query_floor);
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
            let _ =
                this.update(cx, |this, cx| {
                    this.busy.ops.remove(&BusyOp::ServiceRefresh);
                    this.apply_snapshot(latest, cx);
                    match result {
                        Ok(service) => {
                            let prev_state = this.tun.elevation_state.clone();
                            this.tun.elevation_state = tun::confirm_elevation_after_status_refresh(
                                &prev_state,
                                query_seq,
                                this.tun.elevation_launch_query_floor,
                                Some(&service),
                                core_version.as_deref(),
                            );
                            let confirmed_now = matches!(
                                this.tun.elevation_state,
                                ElevationUiState::ConfirmedInstalled { .. }
                            ) && prev_state != this.tun.elevation_state;
                            let summary = tun::service_status_summary(&this.snapshot);
                            let level = match &this.tun.elevation_state {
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
                                this.tun.elevation_state,
                                ElevationUiState::InstallerFailed { .. }
                                    | ElevationUiState::UnconfirmedOutcome { .. }
                            ) && prev_state != this.tun.elevation_state
                            {
                                let detail = this
                                    .tun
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
                    if this.tun.post_exit_refresh.after_refresh_completed(
                        this.tun.elevation_state.needs_post_launch_refresh(),
                    ) {
                        this.refresh_service_status_action(cx);
                    }
                });
        })
        .detach();
    }

    pub(crate) fn clear_tun_issue_action(&mut self, cx: &mut Context<Self>) {
        self.tun.tun_action_error = None;
        if self.snapshot.recoverable_error.is_some()
            || self.snapshot.service.recoverable_error.is_some()
        {
            let actor = self.actor.clone();
            self.shell.status = "正在清除后台可恢复错误记录（不改变当前运行模式）…".to_owned();
            self.shell.status_level = NotificationLevel::Info;
            cx.spawn(async move |this, cx| {
                let result = actor.clear_recoverable_error().await;
                let latest = actor.snapshot();
                let _ = this.update(cx, |this, cx| {
                    if result.is_ok() {
                        this.tun.disconnect_tracker.dismiss();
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
            let was_disconnect = self.tun.disconnect_tracker.active;
            self.tun.disconnect_tracker.dismiss();
            let msg = if was_disconnect {
                "已关闭本次断连提示；断连恢复或发生新断连时会再次提示，当前运行状态与互斥保护未改变"
            } else {
                "已关闭本地操作提示；当前运行状态未改变"
            };
            self.apply_status(msg.to_owned(), NotificationLevel::Info, cx);
            cx.notify();
        }
    }

    pub(crate) fn has_dismissible_tun_overlay(&self) -> bool {
        self.tun.elevation_confirm.is_some()
            || self.tun.service_guide_open
            || self.tun.tun_confirm_enable
            || self
                .tun
                .elevation_state
                .banner(self.snapshot.host_switch.is_some())
                .is_some_and(|b| b.dismissible)
            || tun::tun_issue_presentation(
                &self.snapshot,
                self.tun.tun_action_error.as_deref(),
                tun::issue_busy_state(&self.busy.ops),
                self.tun.disconnect_tracker.dismissed,
            )
            .is_some()
    }

    pub(crate) fn dismiss_tun_overlay(&mut self, cx: &mut Context<Self>) {
        if self.tun.elevation_confirm.is_some() {
            self.cancel_elevation_confirm(cx);
        } else if self.tun.service_guide_open {
            self.close_service_guide(cx);
        } else if self.tun.tun_confirm_enable {
            self.confirm_tun_enable(false, cx);
        } else if self
            .tun
            .elevation_state
            .banner(self.snapshot.host_switch.is_some())
            .is_some_and(|b| b.dismissible)
        {
            self.dismiss_elevation_banner(cx);
        } else if tun::tun_issue_presentation(
            &self.snapshot,
            self.tun.tun_action_error.as_deref(),
            tun::issue_busy_state(&self.busy.ops),
            self.tun.disconnect_tracker.dismissed,
        )
        .is_some()
        {
            self.clear_tun_issue_action(cx);
        }
    }
}
