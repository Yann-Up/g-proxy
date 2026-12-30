use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::Icon;
use gpui_kit::component::label::Label;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::ProxyNodeSnapshot;

use crate::components::primitives::{card, dot, pill};
use crate::pages::proxies::model::is_delay_meta_stale;
use crate::pages::settings::test_url_display_label;
use crate::state::AppView;
use crate::state::formatting::{accessible_delay_label, format_delay_age};
use crate::theme;

impl AppView {
    pub(crate) fn render_node_grid(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(group) = self.selected_group_snapshot() else {
            return div().into_any_element();
        };
        let visible = &self.proxies.node_visible_indices;

        if visible.is_empty() {
            return card()
                .v_flex()
                .w_full()
                .items_center()
                .gap_2()
                .py_10()
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(rgb(theme::colors().text))
                        .child("没有匹配当前筛选条件的节点"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child("可清空搜索关键字或切换延迟筛选条件"),
                )
                .into_any_element();
        }

        let group_name = group.name.clone();
        let selected_name = self.display_selected_node(group).map(str::to_owned);
        let selecting = self.snapshot.busy.selecting_groups.contains(&group_name);
        let (active_probe_url, _) = self.effective_probe_target();
        let mut rows = Vec::new();
        for row in visible.chunks(4) {
            let mut row_element = h_flex().w_full().gap_3();
            for node_index in row.iter().copied() {
                let Some(node) = group.nodes.get(node_index) else {
                    continue;
                };
                let mut cell = div().id(("proxy-node-cell", node_index)).flex_1().min_w_0();
                if let Some((anchor_group, anchor_node, anchor)) = &self.proxies.locate_anchor
                    && anchor_group == &group_name
                    && anchor_node == &node.name
                {
                    cell = cell.anchor_scroll(Some(anchor.clone()));
                }
                row_element = row_element.child(cell.child(self.node_card(
                    node_index,
                    group_name.clone(),
                    node,
                    selected_name.as_deref(),
                    selecting,
                    &active_probe_url,
                    cx,
                )));
            }
            for _ in row.len()..4 {
                row_element = row_element.child(div().flex_1());
            }
            rows.push(row_element.into_any_element());
        }
        v_flex().w_full().gap_3().children(rows).into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn node_card(
        &self,
        index: usize,
        group_name: String,
        node: &ProxyNodeSnapshot,
        selected_name: Option<&str>,
        selecting_group: bool,
        active_probe_url: &str,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let selected = selected_name == Some(node.name.as_str());
        let testing = self.snapshot.busy.testing_nodes.contains(&node.name);
        let meta = self.snapshot.proxies.delay_meta.get(&node.name);
        let stale_target = node.tested
            && !testing
            && is_delay_meta_stale(meta.map(|m| m.test_url.as_str()), active_probe_url);

        let (latency_text, latency_background, latency_foreground) = if testing {
            (
                "测速中…".to_owned(),
                theme::colors().cyan_soft,
                theme::colors().cyan_text,
            )
        } else {
            match node.delay_ms {
                Some(ms) if stale_target => (
                    format!("{ms} ms"),
                    theme::colors().surface_subtle,
                    theme::colors().muted_text,
                ),
                Some(ms) if ms < 150 => (
                    format!("{ms} ms"),
                    theme::colors().accent_soft,
                    theme::colors().accent_text,
                ),
                Some(ms) if ms < 300 => (
                    format!("{ms} ms"),
                    theme::colors().cyan_soft,
                    theme::colors().cyan_text,
                ),
                Some(ms) => (
                    format!("{ms} ms"),
                    theme::colors().warning_soft,
                    theme::colors().warning,
                ),
                None if node.tested => (
                    "超时".to_owned(),
                    theme::colors().danger_soft,
                    theme::colors().danger,
                ),
                None => (
                    "测速".to_owned(),
                    theme::colors().surface_subtle,
                    theme::colors().dim_text,
                ),
            }
        };

        let delay_tooltip = if testing {
            "正在测试此节点延迟…".to_owned()
        } else if let Some(meta) = meta {
            let label = test_url_display_label(&meta.test_url);
            let age = format_delay_age(meta.tested_at_unix);
            if stale_target {
                format!("上次测速目标：{label}（{age}），与当前目标不同；点击重新单测")
            } else {
                format!("上次测速：{label} · {age}（点击仅重测此节点）")
            }
        } else {
            "点击仅测试此节点延迟".to_owned()
        };

        let delay_ms_label = accessible_delay_label(node.delay_ms, node.tested);
        let status_note = if selected && selecting_group {
            " · 正在应用切换".to_owned()
        } else if testing {
            " · 正在测速".to_owned()
        } else {
            String::new()
        };
        let target_node = node.name.clone();
        let probe_node_name = node.name.clone();
        let colors = theme::colors();

        let status_text = if selecting_group && selected {
            "切换中…"
        } else if testing {
            "正在测速…"
        } else if stale_target {
            "旧目标 · 点延迟重测"
        } else if node.tested {
            "延迟已测"
        } else {
            "延迟未测"
        };

        let delay_pill = div()
            .id(("proxy-node-delay-btn", index))
            .cursor_pointer()
            .rounded_full()
            .border_1()
            .border_color(if testing {
                rgba(colors.cyan_border_soft)
            } else if stale_target {
                rgb(colors.border_strong)
            } else {
                rgba(colors.border_subtle)
            })
            .bg(rgb(latency_background))
            .px_2p5()
            .py_1()
            .text_xs()
            .font_medium()
            .text_color(rgb(latency_foreground))
            .hover(move |style| style.border_color(rgb(colors.cyan)))
            .tooltip(move |window, cx| {
                gpui_kit::component::tooltip::Tooltip::new(delay_tooltip.clone()).build(window, cx)
            })
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.test_single_node_delay(probe_node_name.clone(), cx);
            }))
            .child(latency_text);

        let card_bg = if selected {
            colors.nav_active
        } else {
            colors.surface
        };
        let card_hover = if selected {
            colors.node_active_hover
        } else {
            colors.surface_elevated
        };
        let card_active = colors.primary_soft;
        let card_border = if selected { colors.cyan } else { colors.border };

        div()
            .id(("proxy-node", index))
            .cursor_pointer()
            .rounded_xl()
            .border_1()
            .border_color(rgb(card_border))
            .bg(rgb(card_bg))
            .hover(move |style| style.bg(rgb(card_hover)))
            .active(move |style| style.bg(rgb(card_active)))
            .h(px(118.))
            .w_full()
            .p_4()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_proxy_node(&group_name, &target_node, cx);
            }))
            .child(
                v_flex()
                    .size_full()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .child(dot(if selected {
                                        colors.cyan
                                    } else {
                                        colors.dim_text
                                    }))
                                    .child(pill(
                                        node.proxy_type.clone(),
                                        if selected {
                                            colors.cyan_soft
                                        } else {
                                            colors.surface_subtle
                                        },
                                        if selected {
                                            colors.cyan_text
                                        } else {
                                            colors.muted_text
                                        },
                                    )),
                            )
                            .when(selected, |this| {
                                this.child(
                                    Icon::new(IconName::CircleCheck)
                                        .size_4()
                                        .text_color(rgb(colors.cyan)),
                                )
                            }),
                    )
                    .child(
                        Label::new(node.name.clone())
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(colors.text)),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_xs()
                                    .text_color(rgb(if stale_target {
                                        colors.warning
                                    } else {
                                        colors.muted_text
                                    }))
                                    .child(status_text),
                            )
                            .child(delay_pill),
                    ),
            )
            .tooltip(move |window, cx| {
                gpui_kit::component::tooltip::Tooltip::new(format!(
                    "选择节点，延迟 {delay_ms_label}{status_note}"
                ))
                .build(window, cx)
            })
            .into_any_element()
    }
}
