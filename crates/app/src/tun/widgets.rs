use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::theme;

use crate::components::controls::capsule_switch;
use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::components::primitives::setting_row;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::tun;
use crate::tun::BannerTone;
use crate::tun::TUN_STACKS;

pub(crate) fn stack_id(stack: &str) -> usize {
    match stack {
        "system" => 1,
        "gvisor" => 2,
        _ => 0,
    }
}

impl AppView {
    pub(crate) fn render_header_tun_switch(&self, cx: &mut Context<Self>) -> AnyElement {
        let presentation = tun::tun_status_presentation(
            &self.snapshot,
            self.busy.ops.contains(&BusyOp::TunSwitch),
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
                capsule_switch(
                    "header-tun-switch",
                    presentation.switch_checked,
                    theme::colors().violet,
                )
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

    pub(crate) fn render_tun_service_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let presentation = tun::tun_status_presentation(
            &self.snapshot,
            self.busy.ops.contains(&BusyOp::TunSwitch),
        );
        let (_, badge_fg) = presentation.tone.colors();
        let badge_bg = match presentation.tone {
            BannerTone::Info => theme::colors().hover,
            BannerTone::Success => theme::colors().accent_soft,
            BannerTone::Warning => theme::colors().warning_soft,
            BannerTone::Danger => theme::colors().danger_soft,
        };
        let stack_busy = self.busy.ops.contains(&BusyOp::TunStack)
            || self.busy.ops.contains(&BusyOp::TunSwitch)
            || self.snapshot.host_switch.is_some()
            || self.snapshot.tun.switching;
        let service_refresh_busy =
            self.busy.ops.contains(&BusyOp::ServiceRefresh) || self.snapshot.service.reconnecting;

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
                                capsule_switch(
                                    "tun-mode-switch",
                                    presentation.switch_checked,
                                    theme::colors().violet,
                                )
                                .disabled(presentation.switch_disabled)
                                .tooltip(
                                    if presentation.switch_disabled && presentation.switch_checked {
                                        "正在切换或提交中，请稍候"
                                    } else {
                                        "切换 TUN 模式（Ctrl+Shift+T），与系统代理互斥"
                                    },
                                )
                                .accessibility_label(presentation.accessibility_label.clone())
                                .accessibility_id("tun-mode-switch")
                                .on_click(cx.listener(
                                    |this, checked, _, cx| {
                                        this.request_tun_enabled(*checked, cx);
                                    },
                                )),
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
                                                    self.tun.tun_stack_pending.as_deref()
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
                                    .loading(self.busy.ops.contains(&BusyOp::ServiceRefresh))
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
                                    .loading(self.busy.ops.contains(&BusyOp::ServiceReconnect))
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
        let sysproxy_busy = self.busy.ops.contains(&BusyOp::Sysproxy);
        let sysproxy_disabled = tun::sysproxy_switch_disabled(&self.snapshot, sysproxy_busy);
        let base_proxy_desc =
            crate::state::formatting::sysproxy_description(&self.snapshot.system_proxy);
        let proxy_desc = match tun::system_proxy_mutex_hint(&self.snapshot) {
            Some(hint) => format!("{base_proxy_desc}。{hint}"),
            None => base_proxy_desc,
        };
        let presentation = tun::tun_status_presentation(
            &self.snapshot,
            self.busy.ops.contains(&BusyOp::TunSwitch),
        );
        vec![
            setting_row(
                "系统代理",
                proxy_desc,
                capsule_switch(
                    "settings-system-proxy",
                    self.snapshot.system_proxy.enabled,
                    theme::colors().accent,
                )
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
                capsule_switch(
                    "settings-tun-switch",
                    presentation.switch_checked,
                    theme::colors().violet,
                )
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
                            .disabled(self.busy.ops.contains(&BusyOp::ServiceRefresh))
                            .loading(self.busy.ops.contains(&BusyOp::ServiceRefresh))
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
}
