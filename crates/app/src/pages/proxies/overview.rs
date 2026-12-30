use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{
    ActorPhase, CoreLifecycleState, ProxyGroupSnapshot, ProxyMode, ProxyNodeSnapshot,
};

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
use crate::state::formatting::OverviewDelayPresentation;
use crate::state::formatting::mode_description;
use crate::state::formatting::mode_label;
use crate::state::formatting::overview_delay_presentation;

fn metadata_divider() -> Div {
    div()
        .w(px(1.))
        .h(px(12.))
        .flex_shrink_0()
        .bg(rgba(theme::colors().white_border_soft))
}

fn render_outbound_metadata_rail(
    group: Option<&ProxyGroupSnapshot>,
    node: Option<&ProxyNodeSnapshot>,
    selected_group_nodes: usize,
) -> Div {
    let colors = theme::colors();
    let rail = h_flex()
        .max_w_full()
        .min_w_0()
        .items_center()
        .gap_2p5()
        .rounded_lg()
        .border_1()
        .border_color(rgba(colors.white_border_soft))
        .bg(rgba(colors.glass_dark))
        .px_3()
        .py_1p5();

    match group {
        Some(group) => rail
            .child(
                h_flex()
                    .min_w_0()
                    .items_center()
                    .gap_1p5()
                    .child(
                        Icon::new(IconName::Layers)
                            .size_3p5()
                            .text_color(rgb(colors.violet_bright)),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_xs()
                            .font_medium()
                            .text_color(rgb(colors.text))
                            .child(group.name.clone()),
                    ),
            )
            .child(metadata_divider())
            .child(
                div()
                    .flex_shrink_0()
                    .whitespace_nowrap()
                    .text_xs()
                    .text_color(rgb(colors.muted_text))
                    .child(group.group_type.clone()),
            )
            .when_some(node, |row, node| {
                row.child(metadata_divider()).child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .text_xs()
                        .font_semibold()
                        .text_color(rgb(colors.cyan_text))
                        .child(node.proxy_type.clone()),
                )
            })
            .child(metadata_divider())
            .child(
                div()
                    .flex_shrink_0()
                    .whitespace_nowrap()
                    .text_xs()
                    .text_color(rgb(colors.muted_text))
                    .child(format!("{selected_group_nodes} 个候选")),
            ),
        None => rail
            .child(
                Icon::new(IconName::Zap)
                    .size_3p5()
                    .text_color(rgb(colors.violet_bright)),
            )
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .text_xs()
                    .text_color(rgb(colors.muted_text))
                    .child("内核运行后自动加载策略组与节点"),
            ),
    }
}

fn render_outbound_delay_panel(
    delay: &OverviewDelayPresentation,
    testing: bool,
    selected_node_name: Option<String>,
    cx: &mut Context<AppView>,
) -> Stateful<Div> {
    let colors = theme::colors();
    let ratio = f32::from(delay.quality_percent) / 100.0;
    let can_click = selected_node_name.is_some() && !testing;
    let panel = v_flex()
        .id("overview-outbound-delay-panel")
        .w(px(204.))
        .h_full()
        .flex_shrink_0()
        .justify_between()
        .rounded_xl()
        .border_1()
        .border_color(if testing {
            rgba(colors.cyan_border_soft)
        } else {
            rgba(colors.white_border_soft)
        })
        .bg(rgba(colors.glass_dark))
        .px_4()
        .py_3p5()
        .when(can_click, |el| {
            el.cursor_pointer()
                .hover(move |s| s.border_color(rgb(colors.cyan)))
        })
        .when_some(selected_node_name, |el, node_name| {
            el.on_click(cx.listener(move |this, _, _, cx| {
                this.test_single_node_delay(node_name.clone(), cx);
            }))
        });

    panel
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    h_flex()
                        .items_center()
                        .gap_1p5()
                        .child(
                            Icon::new(if testing {
                                IconName::RefreshCw
                            } else {
                                IconName::Gauge
                            })
                            .size_3p5()
                            .text_color(rgb(if testing {
                                colors.cyan
                            } else {
                                colors.muted_text
                            })),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_medium()
                                .text_color(rgb(colors.muted_text))
                                .child("节点延迟"),
                        ),
                )
                .child(
                    div()
                        .h_flex()
                        .flex_shrink_0()
                        .items_center()
                        .rounded_full()
                        .border_1()
                        .border_color(rgba(colors.border_subtle))
                        .bg(rgb(if testing {
                            colors.cyan_soft
                        } else {
                            delay.badge_bg
                        }))
                        .px_2()
                        .py_0p5()
                        .text_xs()
                        .font_semibold()
                        .text_color(rgb(if testing {
                            colors.cyan_text
                        } else {
                            delay.color
                        }))
                        .child(if testing {
                            "测速中"
                        } else {
                            delay.badge_label
                        }),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .items_baseline()
                .gap_1p5()
                .child(
                    div()
                        .text_size(px(28.))
                        .line_height(px(30.))
                        .font_bold()
                        .text_color(rgb(if testing {
                            colors.cyan_text
                        } else {
                            delay.color
                        }))
                        .child(if testing {
                            "…".to_owned()
                        } else {
                            delay.value.clone()
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .font_medium()
                        .text_color(rgb(colors.muted_text))
                        .child(if testing { "探测中" } else { delay.unit }),
                ),
        )
        .child(
            v_flex()
                .w_full()
                .gap_1p5()
                .child(
                    div()
                        .w_full()
                        .h(px(4.))
                        .rounded_full()
                        .bg(rgb(colors.surface_subtle))
                        .border_1()
                        .border_color(rgba(colors.border_subtle))
                        .overflow_hidden()
                        .when(delay.quality_percent > 0 && !testing, |track| {
                            track.child(
                                div()
                                    .h_full()
                                    .w(relative(ratio))
                                    .rounded_full()
                                    .bg(rgb(delay.color)),
                            )
                        }),
                )
                .child(
                    div()
                        .w_full()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_xs()
                        .text_color(rgb(colors.muted_text))
                        .child(if testing {
                            "正在探测当前节点延迟…"
                        } else if can_click {
                            "点击即可单测当前节点"
                        } else {
                            delay.summary
                        }),
                ),
        )
}

impl AppView {
    pub(crate) fn render_overview(&self, cx: &mut Context<Self>) -> AnyElement {
        let group = self.selected_group_snapshot();
        let selected_name = group.and_then(|g| self.display_selected_node(g));
        let node = selected_name
            .and_then(|name| group.and_then(|g| g.nodes.iter().find(|n| n.name == name)));
        let selected_node_testing =
            selected_name.is_some_and(|name| self.snapshot.busy.testing_nodes.contains(name));
        let selected_node_for_probe = if self.snapshot.core.is_running() {
            selected_name.map(str::to_owned)
        } else {
            None
        };
        let has_selected = selected_name.is_some();
        let selecting =
            group.is_some_and(|g| self.snapshot.busy.selecting_groups.contains(&g.name));
        let title = selected_name.unwrap_or(if group.is_some() {
            "未选择节点"
        } else {
            "暂无可用策略组"
        });
        let delay_presentation = node.map_or_else(
            || overview_delay_presentation(None, false),
            |n| overview_delay_presentation(n.delay_ms, n.tested),
        );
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
        let colors = theme::colors();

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
                    .border_color(rgb(colors.hero_border))
                    .bg(linear_gradient(
                        135.,
                        linear_color_stop(rgb(colors.hero), 0.),
                        linear_color_stop(rgb(colors.hero_end), 1.),
                    ))
                    .shadow_lg()
                    .child(card_top_accent(accent_gradient(90.)))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .items_stretch()
                            .gap_5()
                            .p_5()
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .h_full()
                                    .justify_between()
                                    .gap_2p5()
                                    .child(
                                        h_flex()
                                            .w_full()
                                            .min_w_0()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                h_flex()
                                                    .flex_shrink_0()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .rounded_full()
                                                    .border_1()
                                                    .border_color(rgba(colors.cyan_border_soft))
                                                    .bg(rgb(colors.cyan_soft))
                                                    .px_2p5()
                                                    .py_1()
                                                    .child(
                                                        Icon::new(IconName::Radio)
                                                            .size_3p5()
                                                            .text_color(rgb(colors.cyan)),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .font_semibold()
                                                            .text_color(rgb(colors.cyan_text))
                                                            .child("当前出站"),
                                                    ),
                                            )
                                            .child(
                                                h_flex()
                                                    .flex_shrink_0()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .rounded_full()
                                                    .border_1()
                                                    .border_color(rgba(colors.white_border_soft))
                                                    .bg(rgba(colors.glass_dark))
                                                    .px_2p5()
                                                    .py_1()
                                                    .child(dot(
                                                        if self.snapshot.core.is_running() {
                                                            colors.accent_bright
                                                        } else {
                                                            colors.sidebar_muted
                                                        },
                                                    ))
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(rgb(colors.text))
                                                            .child(format!(
                                                                "内核{} · {}模式",
                                                                core_state_label(
                                                                    self.snapshot.core.state
                                                                ),
                                                                mode_label(
                                                                    self.snapshot.settings.mode
                                                                )
                                                            )),
                                                    ),
                                            )
                                            .when(selecting, |row| {
                                                row.child(pill(
                                                    "切换中…",
                                                    colors.cyan_soft,
                                                    colors.cyan_text,
                                                ))
                                            }),
                                    )
                                    .child(
                                        h_flex()
                                            .w_full()
                                            .min_w_0()
                                            .items_center()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_shrink_0()
                                                    .items_center()
                                                    .justify_center()
                                                    .size(px(44.))
                                                    .rounded_xl()
                                                    .border_1()
                                                    .border_color(if has_selected {
                                                        rgba(colors.cyan_border_soft)
                                                    } else {
                                                        rgba(colors.white_border_soft)
                                                    })
                                                    .bg(rgb(if has_selected {
                                                        colors.cyan_soft
                                                    } else {
                                                        colors.surface_subtle
                                                    }))
                                                    .child(
                                                        Icon::new(IconName::Globe)
                                                            .size_5()
                                                            .text_color(rgb(if has_selected {
                                                                colors.cyan
                                                            } else {
                                                                colors.muted_text
                                                            })),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .overflow_hidden()
                                                    .text_ellipsis()
                                                    .whitespace_nowrap()
                                                    .text_2xl()
                                                    .font_bold()
                                                    .text_color(rgb(colors.text))
                                                    .child(title.to_owned()),
                                            ),
                                    )
                                    .child(h_flex().w_full().min_w_0().child(
                                        render_outbound_metadata_rail(
                                            group,
                                            node,
                                            selected_group_nodes,
                                        ),
                                    )),
                            )
                            .child(render_outbound_delay_panel(
                                &delay_presentation,
                                selected_node_testing,
                                selected_node_for_probe,
                                cx,
                            )),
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
