use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::label::Label;
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{ActorPhase, CoreLifecycleState, ProxyMode};

use crate::theme;

use crate::components::controls::segmented_bar;
use crate::components::core_state_label;
use crate::components::primitives::accent_gradient;
use crate::components::primitives::card;
use crate::components::primitives::card_top_accent;
use crate::components::primitives::dot;
use crate::components::primitives::overview_line;
use crate::components::primitives::pill;
use crate::state::AppView;
use crate::state::CoreAction;
use crate::state::busy::BusyOp;
use crate::state::formatting::mode_description;
use crate::state::formatting::mode_label;
use crate::state::formatting::overview_delay_presentation;

impl AppView {
    pub(crate) fn render_overview(&self) -> AnyElement {
        let group = self.selected_group_snapshot();
        let selected_name = group.and_then(|g| self.display_selected_node(g));
        let node = selected_name
            .and_then(|name| group.and_then(|g| g.nodes.iter().find(|n| n.name == name)));
        let title = selected_name.unwrap_or(if group.is_some() {
            "未选择节点"
        } else {
            "暂无可用策略组"
        });
        let subtitle = match (group, node) {
            (Some(group), Some(node)) => {
                format!(
                    "{} · {} · 类型 {}",
                    group.name, group.group_type, node.proxy_type
                )
            }
            (Some(group), None) => format!("{} · {}", group.name, group.group_type),
            (None, _) => "内核运行后自动加载策略组与节点".to_owned(),
        };
        let delay_presentation = node.map_or_else(
            || overview_delay_presentation(None, false),
            |n| overview_delay_presentation(n.delay_ms, n.tested),
        );
        let delay_text = delay_presentation.value;
        let delay_color = delay_presentation.color;
        let group_count = self.snapshot.proxies.groups.len();
        let selected_group_nodes = group.map_or(0, |g| g.nodes.len());
        let profile_name = self
            .snapshot
            .profiles
            .active_profile()
            .map_or("内置直连模板", |profile| profile.name.as_str())
            .to_owned();
        let actual_port = self.snapshot.settings.actual_mixed_port.map_or_else(
            || format!("未监听（配置 {}）", self.snapshot.settings.mixed_port),
            |port| port.to_string(),
        );

        h_flex()
            .w_full()
            .gap_4()
            .items_stretch()
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h(px(178.))
                    .overflow_hidden()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().hero_border))
                    .bg(linear_gradient(
                        135.,
                        linear_color_stop(rgb(theme::colors().hero), 0.),
                        linear_color_stop(rgb(theme::colors().hero_end), 1.),
                    ))
                    .shadow_lg()
                    .child(card_top_accent(accent_gradient(90.)))
                    .child(
                        v_flex()
                            .flex_1()
                            .justify_between()
                            .p_5()
                            .child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_1p5()
                                            .rounded_full()
                                            .border_1()
                                            .border_color(rgba(theme::colors().cyan_border_soft))
                                            .bg(rgb(theme::colors().cyan_soft))
                                            .px_2p5()
                                            .py_1()
                                            .child(
                                                Icon::new(IconName::Radio)
                                                    .size_3p5()
                                                    .text_color(rgb(theme::colors().cyan)),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_semibold()
                                                    .text_color(rgb(theme::colors().cyan_text))
                                                    .child("当前出站"),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_2()
                                            .rounded_full()
                                            .border_1()
                                            .border_color(rgba(theme::colors().white_border_soft))
                                            .bg(rgba(theme::colors().glass_dark))
                                            .px_2p5()
                                            .py_1()
                                            .child(dot(if self.snapshot.core.is_running() {
                                                theme::colors().accent_bright
                                            } else {
                                                theme::colors().sidebar_muted
                                            }))
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(theme::colors().text))
                                                    .child(format!(
                                                        "内核 {} · {} 模式",
                                                        core_state_label(self.snapshot.core.state),
                                                        mode_label(self.snapshot.settings.mode)
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .gap_1()
                                    .child(
                                        Label::new(title.to_owned())
                                            .text_2xl()
                                            .font_bold()
                                            .text_color(rgb(theme::colors().text)),
                                    )
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                Icon::new(IconName::Zap)
                                                    .size_3p5()
                                                    .text_color(rgb(theme::colors().violet_bright)),
                                            )
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .text_color(rgb(theme::colors().muted_text))
                                                    .child(subtitle),
                                            ),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .items_end()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .items_baseline()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .text_2xl()
                                                    .font_bold()
                                                    .text_color(rgb(delay_color))
                                                    .child(delay_text),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(theme::colors().muted_text))
                                                    .child(delay_presentation.caption),
                                            ),
                                    )
                                    .child(pill(
                                        format!("当前组 {selected_group_nodes} 个候选"),
                                        theme::colors().surface_subtle,
                                        theme::colors().muted_text,
                                    )),
                            ),
                    ),
            )
            .child(
                v_flex()
                    .w(px(336.))
                    .h(px(178.))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().border))
                    .bg(rgb(theme::colors().surface))
                    .shadow_md()
                    .child(card_top_accent(rgb(theme::colors().border_strong)))
                    .child(
                        v_flex()
                            .flex_1()
                            .justify_between()
                            .p_5()
                            .child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                Icon::new(IconName::Cpu)
                                                    .size_4()
                                                    .text_color(rgb(theme::colors().cyan)),
                                            )
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_semibold()
                                                    .text_color(rgb(theme::colors().text))
                                                    .child("运行概览"),
                                            ),
                                    )
                                    .child(pill(
                                        format!("{group_count} 个策略组"),
                                        theme::colors().cyan_soft,
                                        theme::colors().cyan_text,
                                    )),
                            )
                            .child(
                                v_flex()
                                    .gap_2()
                                    .child(overview_line("混合端口", actual_port))
                                    .child(overview_line("活动配置", profile_name))
                                    .child(overview_line(
                                        "控制器",
                                        self.snapshot
                                            .settings
                                            .actual_controller_port
                                            .map_or("未连接".to_owned(), |port| {
                                                format!("127.0.0.1:{port}")
                                            }),
                                    )),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(theme::colors().dim_text))
                                            .child(if let Some(pid) = self.snapshot.core.pid {
                                                format!("内核进程 PID {pid}")
                                            } else {
                                                "内核未运行".to_owned()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(theme::colors().cyan_text))
                                            .child(
                                                self.snapshot
                                                    .core
                                                    .version
                                                    .clone()
                                                    .unwrap_or_default(),
                                            ),
                                    ),
                            ),
                    ),
            )
            .into_any_element()
    }

    pub(crate) fn render_core_controls(&self, cx: &mut Context<Self>) -> AnyElement {
        let running = self.snapshot.core.is_running();
        card()
            .w_full()
            .h_flex()
            .items_center()
            .justify_between()
            .px_5()
            .py_3p5()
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
                            .border_color(rgb(if running {
                                theme::colors().running_border_alt
                            } else {
                                theme::colors().border
                            }))
                            .bg(rgb(if running {
                                theme::colors().accent_soft
                            } else {
                                theme::colors().surface_subtle
                            }))
                            .child(Icon::new(IconName::Server).size_4().text_color(rgb(
                                if running {
                                    theme::colors().accent_bright
                                } else {
                                    theme::colors().muted_text
                                },
                            ))),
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
                                    .child(format!(
                                        "Mihomo 内核：{}",
                                        core_state_label(self.snapshot.core.state)
                                    )),
                            )
                            .child(dot(if running {
                                theme::colors().accent_bright
                            } else {
                                theme::colors().muted_text
                            }))
                            .when_some(self.snapshot.core.version.clone(), |row, ver| {
                                row.child(pill(
                                    ver,
                                    theme::colors().surface_subtle,
                                    theme::colors().cyan_text,
                                ))
                            }),
                    ),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .children(self.core_action_buttons(cx)),
            )
            .into_any_element()
    }

    pub(crate) fn core_action_buttons(&self, cx: &mut Context<Self>) -> Vec<Button> {
        let core_busy = self.busy.ops.contains(&BusyOp::Core)
            || self.busy.ops.contains(&BusyOp::RecoverStartup)
            || self.proxies.pending_core_action.is_some();
        let running = self.snapshot.core.is_running();
        let ready = self.snapshot.phase == ActorPhase::Ready
            && self.snapshot.host_switch.is_none()
            && !self.snapshot.tun.switching;
        [
            (
                CoreAction::Start,
                "启动内核",
                IconName::Play,
                true,
                !running,
            ),
            (
                CoreAction::Stop,
                "停止内核",
                IconName::Square,
                false,
                running,
            ),
            (
                CoreAction::Restart,
                "重启内核",
                IconName::RotateCw,
                false,
                true,
            ),
            (
                CoreAction::Recover,
                "恢复内核",
                IconName::Wrench,
                false,
                running || self.snapshot.core.state == CoreLifecycleState::Crashed,
            ),
        ]
        .into_iter()
        .map(|(action, label, icon, primary, allowed)| {
            let is_pending = self.proxies.pending_core_action == Some(action);
            let button = Button::new(("core-action", action as usize))
                .small()
                .h_9()
                .px_3()
                .label(if is_pending {
                    format!("{label}…")
                } else {
                    label.to_owned()
                })
                .icon(Icon::new(icon).size_3p5())
                .loading(is_pending)
                .accessibility_label(label)
                .disabled(!allowed || !ready || core_busy)
                .on_click(cx.listener(move |this, _, _, cx| this.run_core_action(action, cx)));
            if primary {
                button.primary()
            } else {
                button.secondary()
            }
        })
        .collect()
    }

    pub(crate) fn render_mode_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        card()
            .h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .px_5()
            .py_3p5()
            .child(
                h_flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size_8()
                            .rounded_lg()
                            .border_1()
                            .border_color(rgba(theme::colors().violet_border_soft))
                            .bg(rgb(theme::colors().violet_soft))
                            .child(
                                Icon::new(IconName::Route)
                                    .size_4()
                                    .text_color(rgb(theme::colors().violet_bright)),
                            ),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text))
                            .child("出站模式"),
                    ),
            )
            .child(
                segmented_bar().children(
                    ProxyMode::ALL
                        .into_iter()
                        .map(|mode| self.mode_button(mode, cx).into_any_element()),
                ),
            )
            .into_any_element()
    }

    pub(crate) fn mode_button(&self, mode: ProxyMode, cx: &mut Context<Self>) -> Button {
        let selected = self.snapshot.settings.mode == mode;
        let mode_busy = self.busy.ops.contains(&BusyOp::Mode);
        let button = Button::new(("mode", mode as usize))
            .small()
            .h_9()
            .w(px(96.))
            .label(mode_label(mode))
            .tooltip(mode_description(mode))
            .selected(selected)
            .aria_selected(selected)
            .accessibility_label(format!("切换为{}模式", mode_label(mode)))
            .loading(self.proxies.pending_mode == Some(mode))
            .disabled(mode_busy)
            .on_click(cx.listener(move |this, _, _, cx| this.set_proxy_mode(mode, cx)));
        if selected {
            button
                .custom(
                    ButtonCustomVariant::new(cx)
                        .color(rgb(theme::colors().primary).into())
                        .foreground(rgb(theme::colors().primary_text).into())
                        .hover(rgb(theme::colors().primary_hover).into())
                        .active(rgb(theme::colors().primary_active).into()),
                )
                .rounded_full()
                .icon(Icon::new(IconName::Check).size_3p5())
        } else {
            button.ghost().rounded_full()
        }
    }
}
