use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::label::Label;
use gpui_kit::component::{Icon, Selectable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::ProxyNodeSnapshot;

use crate::theme;

use crate::components::primitives::card;
use crate::components::primitives::dot;
use crate::components::primitives::pill;
use crate::state::AppView;
use crate::state::formatting::accessible_delay_label;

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

    pub(crate) fn node_card(
        &self,
        index: usize,
        group_name: String,
        node: &ProxyNodeSnapshot,
        selected_name: Option<&str>,
        selecting_group: bool,
        cx: &mut Context<Self>,
    ) -> Button {
        let selected = selected_name == Some(node.name.as_str());
        let (latency_text, latency_background, latency_foreground) = match node.delay_ms {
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
                "未测速".to_owned(),
                theme::colors().surface_subtle,
                theme::colors().dim_text,
            ),
        };
        let delay_ms_label = accessible_delay_label(node.delay_ms, node.tested);
        let status_note = if selected && selecting_group {
            " · 正在应用切换".to_owned()
        } else {
            String::new()
        };
        let target_node = node.name.clone();

        Button::new(("proxy-node", index))
            .custom(
                ButtonCustomVariant::new(cx)
                    .color(
                        rgb(if selected {
                            theme::colors().nav_active
                        } else {
                            theme::colors().surface
                        })
                        .into(),
                    )
                    .foreground(rgb(theme::colors().text).into())
                    .hover(
                        rgb(if selected {
                            theme::colors().node_active_hover
                        } else {
                            theme::colors().surface_elevated
                        })
                        .into(),
                    )
                    .active(rgb(theme::colors().primary_soft).into()),
            )
            .selected(selected)
            .aria_selected(selected)
            .accessibility_label(format!(
                "选择节点 {}，{}，延迟 {}{}",
                node.name, node.proxy_type, delay_ms_label, status_note
            ))
            .rounded_xl()
            .border_1()
            .border_color(rgb(if selected {
                theme::colors().cyan
            } else {
                theme::colors().border
            }))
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
                                        theme::colors().cyan
                                    } else {
                                        theme::colors().dim_text
                                    }))
                                    .child(pill(
                                        node.proxy_type.clone(),
                                        if selected {
                                            theme::colors().cyan_soft
                                        } else {
                                            theme::colors().surface_subtle
                                        },
                                        if selected {
                                            theme::colors().cyan_text
                                        } else {
                                            theme::colors().muted_text
                                        },
                                    )),
                            )
                            .when(selected, |this| {
                                this.child(
                                    Icon::new(IconName::CircleCheck)
                                        .size_4()
                                        .text_color(rgb(theme::colors().cyan)),
                                )
                            }),
                    )
                    .child(
                        Label::new(node.name.clone())
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text)),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(if selecting_group && selected {
                                        "切换中…"
                                    } else if node.tested {
                                        "延迟已测"
                                    } else {
                                        "延迟未测"
                                    }),
                            )
                            .child(pill(latency_text, latency_background, latency_foreground)),
                    ),
            )
    }
}
