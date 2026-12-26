use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::live_region::LiveRegion;
use gpui_kit::component::{Disableable as _, Icon, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::theme;

use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::tun;
use crate::tun::BannerTone;

impl AppView {
    pub(crate) fn render_tun_issue_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let issue = tun::tun_issue_presentation(
            &self.snapshot,
            self.tun.tun_action_error.as_deref(),
            tun::issue_busy_state(&self.busy.ops),
            self.tun.disconnect_tracker.dismissed,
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
                    .disabled(self.busy.ops.contains(&BusyOp::TunSwitch))
                    .loading(self.busy.ops.contains(&BusyOp::TunSwitch))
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
                    .disabled(self.busy.ops.contains(&BusyOp::ServiceReconnect))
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
                    .disabled(self.busy.ops.contains(&BusyOp::TunSwitch))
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
                                this.dismiss_tun_overlay(cx);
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
            .tun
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
                    .disabled(self.busy.ops.contains(&BusyOp::TunSwitch))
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
                    .loading(self.busy.ops.contains(&BusyOp::ServiceRefresh))
                    .disabled(self.busy.ops.contains(&BusyOp::ServiceRefresh))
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
                    .disabled(self.busy.ops.contains(&BusyOp::TunSwitch))
                    .loading(self.busy.ops.contains(&BusyOp::TunSwitch))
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
                            this.dismiss_tun_overlay(cx);
                        });
                    }
                }
            })
            .child(dialog);

        Some(backdrop.into_any_element())
    }

    pub(crate) fn render_tun_confirm_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !self.tun.tun_confirm_enable {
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
                            .track_focus(&self.tun.tun_confirm_btn_focus)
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
                                this.dismiss_tun_overlay(cx);
                            });
                        }
                    }
                })
                .child(dialog)
                .into_any_element(),
        )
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
        if self.tun.service_guide_open {
            return Some(self.render_service_guide_modal(cx));
        }
        if self.tun.tun_confirm_enable {
            return self.render_tun_confirm_modal(cx);
        }
        if let Some(el) = self.render_elevation_modal(cx) {
            return Some(el);
        }
        self.render_tun_issue_modal(cx)
    }
}
