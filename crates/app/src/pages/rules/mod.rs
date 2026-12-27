pub(crate) mod model;
pub(crate) mod providers;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::Input;
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::theme;

use crate::components::feedback::empty_state_box;
use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::components::primitives::section_heading;
use crate::components::table::rule_pill;
use crate::components::table::table_card;
use crate::pages::rules::model::RULE_COL_WIDTHS;
use crate::pages::rules::model::RULE_ROW_H;
use crate::pages::rules::model::RULE_TABLE_H;
use crate::pages::rules::model::RuleSort;
use crate::pages::rules::model::rule_position;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::state::formatting::mode_label;

impl AppView {
    pub(crate) fn render_rules_table(&self, cx: &mut Context<Self>) -> AnyElement {
        let rules = &self.snapshot.rules;
        let filtered = self.rules.rule_filtered_cache.len();
        let sort_cols: [(RuleSort, &str); 4] = [
            (RuleSort::Position, "序号"),
            (RuleSort::RuleType, "类型"),
            (RuleSort::Payload, "匹配内容"),
            (RuleSort::Proxy, "目标策略"),
        ];

        let mut col_header = h_flex()
            .w_full()
            .min_w_0()
            .items_center()
            .h(px(38.))
            .px_4()
            .bg(rgb(theme::colors().surface_subtle))
            .border_b_1()
            .border_color(rgb(theme::colors().border));
        for (i, (sort, label)) in sort_cols.into_iter().enumerate() {
            let text = if self.rules.rule_sort == sort {
                format!(
                    "{label} {}",
                    if self.rules.rule_sort_asc {
                        "↑"
                    } else {
                        "↓"
                    }
                )
            } else {
                label.to_owned()
            };
            let cell = match i {
                2 => h_flex().flex_1().min_w_0().items_center().pr_3(),
                3 => h_flex()
                    .w(px(RULE_COL_WIDTHS[i]))
                    .flex_shrink_0()
                    .items_center(),
                _ => h_flex()
                    .w(px(RULE_COL_WIDTHS[i]))
                    .flex_shrink_0()
                    .items_center()
                    .pr_2(),
            };
            col_header = col_header.child(
                cell.child(
                    Button::new(("rule-sort-header", sort as usize))
                        .ghost()
                        .small()
                        .label(text)
                        .accessibility_label(format!("按{label}排序规则"))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.toggle_rule_sort(sort, cx);
                        })),
                ),
            );
        }

        let sort_bar =
            h_flex()
                .gap_1()
                .items_center()
                .flex_wrap()
                .children(RuleSort::ALL.into_iter().map(|sort| {
                    let selected = self.rules.rule_sort == sort;
                    let label = format!("按{}排序", sort.label());
                    let btn = Button::new(("rule-sort-chip", sort as usize))
                        .small()
                        .h_8()
                        .label(label)
                        .accessibility_label(format!("规则排序：{}", sort.label()))
                        .on_click(
                            cx.listener(move |this, _, _, cx| this.toggle_rule_sort(sort, cx)),
                        );
                    if selected {
                        btn.secondary().selected(true)
                    } else {
                        btn.ghost()
                    }
                }));

        let root = v_flex()
            .w_full()
            .min_w_0()
            .gap_4()
            .child(
                h_flex().w_full().items_center().justify_between().child(
                    h_flex()
                        .items_center()
                        .gap_2p5()
                        .child(section_heading("分流规则", ""))
                        .child(pill(
                            format!(
                                "{} 条 · {}模式",
                                rules.total_count,
                                mode_label(self.snapshot.settings.mode)
                            ),
                            theme::colors().cyan_soft,
                            theme::colors().cyan_text,
                        )),
                ),
            )
            .child(
                card()
                    .v_flex()
                    .w_full()
                    .p_4()
                    .gap_3()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div().flex_1().min_w_0().max_w(px(440.)).child(
                                    Input::new(&self.rules.rule_search_input)
                                        .id("rule-search-input")
                                        .aria_label("过滤规则")
                                        .accessibility_id("rule-search-input")
                                        .cleanable(true)
                                        .h(px(36.)),
                                ),
                            )
                            .child(
                                Button::new("refresh-rules")
                                    .secondary()
                                    .h_10()
                                    .label(if self.busy.ops.contains(&BusyOp::FetchRules) {
                                        "刷新中…"
                                    } else {
                                        "刷新规则"
                                    })
                                    .icon(Icon::new(IconName::RefreshCw).size_4())
                                    .loading(self.busy.ops.contains(&BusyOp::FetchRules))
                                    .disabled(!self.snapshot.core.is_running())
                                    .accessibility_label("刷新实时规则列表")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.refresh_rules_now(cx);
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(sort_bar)
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(format!(
                                        "显示 {filtered} / {} 条匹配规则",
                                        rules.rules.len()
                                    )),
                            ),
                    )
                    .when(rules.truncated, |col| {
                        col.child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::colors().warning))
                                .child(format!("规则快照已截断至前 {} 条", rules.rules.len())),
                        )
                    })
                    .when_some(rules.last_error.clone(), |col, err| {
                        col.child(
                            div()
                                .rounded_lg()
                                .bg(rgb(theme::colors().danger_soft))
                                .px_3()
                                .py_2()
                                .text_xs()
                                .text_color(rgb(theme::colors().danger))
                                .child(format!("规则查询错误：{err}")),
                        )
                    }),
            );

        let mut table = table_card();
        if self.rules.rule_filtered_cache.is_empty() {
            let msg = if !self.snapshot.core.is_running() {
                "内核未运行。启动内核后可读取控制器实时规则列表。"
            } else if rules.rules.is_empty() {
                "当前配置暂无规则或尚未完成首次拉取，可点击「刷新规则」。"
            } else {
                "没有符合当前过滤关键字的规则。"
            };
            table = table.child(empty_state_box().child(msg));
            return root.child(table).into_any_element();
        }

        let rows = self.rules.rule_rows_cache.clone();
        let indices = self.rules.rule_filtered_cache.clone();
        let list = uniform_list(
            "rules-uniform-list",
            self.rules.rule_filtered_cache.len(),
            move |range, _window, _app| {
                let mut items = Vec::with_capacity(range.len());
                for position in range {
                    let Some(&row_idx) = indices.get(position) else {
                        continue;
                    };
                    let Some(rule) = rows.get(row_idx) else {
                        continue;
                    };
                    let pos_text = format!("#{}", rule_position(rule));
                    let (type_bg, type_fg) = if rule.rule_type.to_ascii_uppercase().contains("IP")
                        || rule.rule_type.to_ascii_uppercase().contains("GEO")
                    {
                        (theme::colors().violet_soft, theme::colors().violet_bright)
                    } else if rule.rule_type.eq_ignore_ascii_case("MATCH")
                        || rule.rule_type.eq_ignore_ascii_case("FINAL")
                    {
                        (theme::colors().warning_soft, theme::colors().warning)
                    } else {
                        (theme::colors().cyan_soft, theme::colors().cyan_text)
                    };
                    let (proxy_bg, proxy_fg) = if rule.proxy.eq_ignore_ascii_case("DIRECT") {
                        (theme::colors().accent_soft, theme::colors().accent_text)
                    } else if rule.proxy.to_ascii_uppercase().contains("REJECT")
                        || rule.proxy.to_ascii_uppercase().contains("DROP")
                    {
                        (theme::colors().danger_soft, theme::colors().danger)
                    } else {
                        (theme::colors().primary_soft, theme::colors().cyan_text)
                    };
                    let aria = format!(
                        "第 {} 条规则，类型 {}，匹配内容 {}，目标策略 {}",
                        rule_position(rule),
                        rule.rule_type,
                        rule.payload,
                        rule.proxy
                    );
                    items.push(
                        h_flex()
                            .id(format!("rule-row-{}", rule.position))
                            .role(Role::Row)
                            .aria_label(aria)
                            .w_full()
                            .min_w_0()
                            .h(px(RULE_ROW_H))
                            .px_4()
                            .items_center()
                            .border_b_1()
                            .border_color(rgb(theme::colors().border))
                            .bg(rgb(if position % 2 == 1 {
                                theme::colors().surface_subtle
                            } else {
                                theme::colors().surface
                            }))
                            .child(
                                div()
                                    .w(px(RULE_COL_WIDTHS[0]))
                                    .flex_shrink_0()
                                    .pr_2()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(theme::colors().dim_text))
                                    .child(pos_text),
                            )
                            .child(
                                h_flex()
                                    .w(px(RULE_COL_WIDTHS[1]))
                                    .flex_shrink_0()
                                    .items_center()
                                    .pr_2()
                                    .overflow_hidden()
                                    .child(rule_pill(rule.rule_type.clone(), type_bg, type_fg)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .pr_3()
                                    .text_sm()
                                    .text_color(rgb(theme::colors().text))
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(rule.payload.clone()),
                            )
                            .child(
                                h_flex()
                                    .w(px(RULE_COL_WIDTHS[3]))
                                    .flex_shrink_0()
                                    .items_center()
                                    .overflow_hidden()
                                    .child(rule_pill(rule.proxy.clone(), proxy_bg, proxy_fg)),
                            ),
                    );
                }
                items
            },
        )
        .w_full()
        .h_full()
        .track_scroll(&self.rules.rule_table_scroll);

        table = table.child(
            v_flex()
                .id("rules-table-accessible")
                .role(Role::Table)
                .aria_label(format!("实时分流规则表格，当前显示 {filtered} 条"))
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .child(col_header)
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .h(px(RULE_TABLE_H - 38.))
                        .overflow_hidden()
                        .child(list),
                ),
        );
        root.child(table).into_any_element()
    }

    pub(crate) fn refresh_rules_now(&mut self, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::FetchRules) {
            return;
        }
        self.busy.ops.insert(BusyOp::FetchRules);
        self.shell.status = "正在获取最新分流规则…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        let expect_gen = self.snapshot.core.core_generation.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.refresh_rules().await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::FetchRules);
                match result {
                    Ok(snap) if snap.core_generation == expect_gen => {
                        this.apply_status(
                            format!("规则已刷新：共 {} 条规则", snap.total_count),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Ok(_) => {
                        this.apply_status(
                            "内核实例已变更，已忽略旧实例返回的规则结果".to_owned(),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.apply_status(
                            format!("获取规则失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }
}
