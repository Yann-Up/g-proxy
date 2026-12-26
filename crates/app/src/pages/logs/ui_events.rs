use gpui_kit::base::{StyledExt, h_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Selectable, Sizable};
use gpui_kit::*;

use crate::theme;

use crate::components::primitives::card;
use crate::state::AppView;

impl AppView {
    pub(crate) fn render_ui_events_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let filtered: Vec<_> = self
            .logs
            .ui_logs
            .iter()
            .filter(|entry| {
                self.logs
                    .log_filter
                    .is_none_or(|level| entry.level == level)
            })
            .collect();
        let filters = [
            (None, "全部"),
            (Some("INFO"), "提示"),
            (Some("WARN"), "警告"),
            (Some("ERROR"), "错误"),
        ];
        let mut card_el = card().v_flex().w_full().p_5().gap_3().child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(rgb(theme::colors().text))
                        .child(format!(
                            "界面会话事件：显示 {} / {} 条",
                            filtered.len(),
                            self.logs.ui_logs.len()
                        )),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .children(filters.into_iter().map(|(level, label)| {
                            let selected = self.logs.log_filter == level;
                            let btn = Button::new(format!("ui-log-filter-{label}"))
                                .small()
                                .h_8()
                                .label(label)
                                .selected(selected)
                                .accessibility_label(format!("筛选界面日志等级 {label}"))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.logs.log_filter = level;
                                    cx.notify();
                                }));
                            if selected {
                                btn.primary()
                            } else {
                                btn.secondary()
                            }
                        }))
                        .child(
                            Button::new("clear-ui-logs")
                                .ghost()
                                .small()
                                .h_8()
                                .label("清空界面事件")
                                .accessibility_label("清空界面会话事件")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.logs.ui_logs.clear();
                                    this.shell.status = "已清空界面日志视图".to_owned();
                                    cx.notify();
                                })),
                        ),
                ),
        );

        if filtered.is_empty() {
            card_el = card_el.child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::colors().muted_text))
                    .py_6()
                    .child("当前筛选条件下暂无界面事件记录"),
            );
        } else {
            for entry in filtered {
                card_el = card_el.child(
                    h_flex()
                        .w_full()
                        .items_start()
                        .gap_4()
                        .border_b_1()
                        .border_color(rgb(theme::colors().border))
                        .py_1()
                        .text_sm()
                        .child(
                            div()
                                .w(px(72.))
                                .flex_shrink_0()
                                .text_color(rgb(theme::colors().muted_text))
                                .child(entry.stamp.clone()),
                        )
                        .child(
                            div()
                                .w(px(52.))
                                .flex_shrink_0()
                                .font_medium()
                                .text_color(rgb(match entry.level {
                                    "WARN" => theme::colors().warning,
                                    "ERROR" => theme::colors().danger,
                                    _ => theme::colors().accent_text,
                                }))
                                .child(entry.level),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(rgb(theme::colors().text))
                                .child(entry.message.clone()),
                        ),
                );
            }
        }
        card_el.into_any_element()
    }
}
