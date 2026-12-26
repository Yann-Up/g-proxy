use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::live_region::LiveRegion;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::components::primitives::accent_gradient;
use crate::components::primitives::pill;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::theme;
use crate::tun;

impl AppView {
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
                                .bg(accent_gradient(90.)),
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
                                    .disabled(self.busy.ops.contains(&BusyOp::TunSwitch))
                                    .loading(self.busy.ops.contains(&BusyOp::TunSwitch))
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
                                            || self.busy.ops.contains(&BusyOp::ServiceReconnect),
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
}
