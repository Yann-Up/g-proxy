use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Selectable, Sizable};
use gpui_kit::*;

use crate::components::feedback::empty_state_box;
use crate::components::primitives::{card, pill, section_heading};
use crate::pages::providers::{
    PROVIDER_UI_ROW_CAP, ProviderUiAction, format_provider_updated, rule_behavior_label,
};
use crate::state::{AppView, RuleViewTab};
use crate::theme;

impl AppView {
    pub(crate) fn render_rules(&self, cx: &mut Context<Self>) -> AnyElement {
        let tab_bar =
            h_flex()
                .w_full()
                .gap_2()
                .items_center()
                .children(RuleViewTab::ALL.into_iter().map(|tab| {
                    let selected = self.rules.rule_view_tab == tab;
                    let label = if tab == RuleViewTab::Providers {
                        format!("规则集合 ({})", self.snapshot.providers.rule_total_count)
                    } else {
                        tab.label().to_string()
                    };
                    let btn = Button::new(("rule-view-tab", tab as usize))
                        .small()
                        .h_9()
                        .label(label)
                        .accessibility_label(format!("切换到{}", tab.label()));
                    let btn = if selected {
                        btn.secondary().selected(true)
                    } else {
                        btn.ghost()
                    };
                    btn.on_click(cx.listener(move |this, _, _, cx| {
                        this.rules.rule_view_tab = tab;
                        cx.notify();
                    }))
                }));

        if self.rules.rule_view_tab == RuleViewTab::Providers {
            return v_flex()
                .w_full()
                .min_w_0()
                .gap_4()
                .child(tab_bar)
                .child(self.render_rule_providers(cx))
                .into_any_element();
        }

        v_flex()
            .w_full()
            .min_w_0()
            .gap_4()
            .child(tab_bar)
            .child(self.render_rules_table(cx))
            .into_any_element()
    }

    fn render_rule_providers(&self, cx: &mut Context<Self>) -> AnyElement {
        let providers = &self.snapshot.providers;
        let running = self.snapshot.core.is_running();
        let fetch_busy = self.providers_fetch_busy();
        let all_refresh_busy = self.rule_batch_refresh_busy();

        let header = h_flex()
            .w_full()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_3()
            .child(
                h_flex()
                    .items_center()
                    .gap_2p5()
                    .child(section_heading("规则集合", ""))
                    .child(pill(
                        format!("{} 个集合", providers.rule_total_count),
                        theme::colors().cyan_soft,
                        theme::colors().cyan_text,
                    )),
            )
            .child(
                h_flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("fetch-rule-provider-list")
                            .secondary()
                            .small()
                            .h_9()
                            .label(if fetch_busy {
                                "读取中…"
                            } else {
                                "读取列表"
                            })
                            .loading(fetch_busy)
                            .disabled(!running || fetch_busy)
                            .accessibility_label("读取代理与规则集合列表")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.fetch_providers_snapshot(cx);
                            })),
                    )
                    .child(
                        Button::new("refresh-all-rule-providers")
                            .secondary()
                            .small()
                            .h_9()
                            .label(if all_refresh_busy {
                                "全部刷新中…"
                            } else {
                                "全部刷新"
                            })
                            .loading(all_refresh_busy)
                            .disabled(!running || all_refresh_busy)
                            .accessibility_label("手动刷新全部规则集合")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.run_provider_ui_action(ProviderUiAction::RefreshAllRule, cx);
                            })),
                    ),
            );

        let mut body = card()
            .v_flex()
            .w_full()
            .min_w_0()
            .p_4()
            .gap_3()
            .child(header)
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("规则集合通过 mihomo 规则集合更新接口手动刷新；mihomo 不提供规则集合健康检查接口，因此规则集合不支持健康检查。若当前服务模式未开放规则接口，会明确提示不支持。"),
            );

        if let Some(err) = providers.rule_last_error.clone() {
            body = body.child(
                div()
                    .rounded_lg()
                    .bg(rgb(theme::colors().warning_soft))
                    .px_3()
                    .py_2()
                    .text_xs()
                    .text_color(rgb(theme::colors().warning))
                    .child(format!("规则集合状态提示：{err}")),
            );
        }

        if providers.rule_providers.is_empty() {
            let empty_msg = if !running {
                "内核未运行。启动内核并点击「读取列表」可查看规则集合。"
            } else {
                "尚未显示规则集合（或当前模式无规则集合）。点击「读取列表」获取最新状态。"
            };
            return body
                .child(empty_state_box().child(empty_msg))
                .into_any_element();
        }

        let shown = providers.rule_providers.len().min(PROVIDER_UI_ROW_CAP);
        body = body.child(
            v_flex().w_full().gap_2().children(
                providers.rule_providers[..shown]
                    .iter()
                    .enumerate()
                    .map(|(idx, entry)| {
                        let name = entry.name.clone();
                        let refresh_busy = self.rule_row_refresh_busy(&entry.name);
                        let updated_text = format_provider_updated(entry.updated_unix);
                        let rule_count_label = format!("{} 条规则", entry.rule_count);
                        let behavior_label = rule_behavior_label(&entry.behavior);
                        let aria_name = entry.name.clone();
                        let format_label = if entry.format.is_empty() {
                            entry.vehicle_type.clone()
                        } else {
                            format!("{} · {}", entry.format, entry.vehicle_type)
                        };

                        div()
                            .w_full()
                            .min_w_0()
                            .rounded_lg()
                            .border_1()
                            .border_color(rgb(theme::colors().border))
                            .bg(rgb(theme::colors().surface_subtle))
                            .p_3()
                            .child(
                                h_flex()
                                    .w_full()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .flex_wrap()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .font_medium()
                                                    .text_color(rgb(theme::colors().text))
                                                    .overflow_hidden()
                                                    .text_ellipsis()
                                                    .child(entry.name.clone()),
                                            )
                                            .child(pill(
                                                rule_count_label,
                                                theme::colors().accent_soft,
                                                theme::colors().accent_text,
                                            )),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_shrink_0()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                Button::new(("refresh-rule-provider", idx))
                                                    .secondary()
                                                    .small()
                                                    .h_8()
                                                    .label(if refresh_busy {
                                                        "刷新中…"
                                                    } else {
                                                        "刷新"
                                                    })
                                                    .disabled(!running || refresh_busy)
                                                    .accessibility_label(format!(
                                                        "手动刷新规则集合 {aria_name}"
                                                    ))
                                                    .on_click(cx.listener(
                                                        move |this, _, _, cx| {
                                                            this.run_provider_ui_action(
                                                                ProviderUiAction::RefreshRule(
                                                                    name.clone(),
                                                                ),
                                                                cx,
                                                            );
                                                        },
                                                    )),
                                            )
                                            .child(
                                                Button::new(("rule-provider-no-hc", idx))
                                                    .ghost()
                                                    .small()
                                                    .h_8()
                                                    .label("不支持健康检查")
                                                    .disabled(true)
                                                    .accessibility_label(format!(
                                                        "规则集合 {aria_name} 不支持健康检查"
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .w_full()
                                    .flex_wrap()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(format!(
                                        "{behavior_label}  ·  {format_label}  ·  {updated_text}"
                                    )),
                            )
                    }),
            ),
        );
        if providers.rule_total_count > shown {
            body = body.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(format!(
                        "仅显示前 {shown} 个规则集合（共 {} 个）；「全部刷新」仍作用于全部规则集合。",
                        providers.rule_total_count
                    )),
            );
        }
        body.into_any_element()
    }
}
