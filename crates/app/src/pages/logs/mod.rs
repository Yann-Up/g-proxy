pub(crate) mod diagnostics;
pub(crate) mod model;
pub(crate) mod ui_events;

use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::Input;
use gpui_kit::component::{Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{NotificationLevel, StreamConnectionStatus};

use crate::theme;

use crate::components::controls::capsule_switch;
use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::components::primitives::section_heading;
use crate::pages::logs::model::LOG_ROW_H;
use crate::pages::logs::model::LOG_TABLE_H;
use crate::pages::logs::model::LogLevelFilter;
use crate::pages::logs::model::log_drop_stats_text;
use crate::pages::logs::model::normalize_log_level;
use crate::state::AppView;
use crate::state::LogsViewMode;
use crate::state::formatting::stream_status_text;

impl AppView {
    pub(crate) fn render_logs(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut root = v_flex().w_full().min_w_0().gap_4();

        let mode_switch = h_flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(section_heading(
                if self.logs.logs_view_mode == LogsViewMode::Core {
                    "实时内核日志"
                } else {
                    "界面会话事件"
                },
                "",
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child({
                        let selected = self.logs.logs_view_mode == LogsViewMode::Core;
                        let btn = Button::new("logs-mode-core")
                            .small()
                            .h_9()
                            .label("内核日志流")
                            .selected(selected)
                            .aria_selected(selected)
                            .accessibility_label("切换到内核实时日志")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.logs.logs_view_mode = LogsViewMode::Core;
                                if !this.logs.log_paused {
                                    let snap = this.actor.logs_snapshot();
                                    this.on_log_snapshot_batch(snap, cx);
                                }
                                if this.logs.log_follow {
                                    this.logs.log_table_scroll.scroll_to_bottom();
                                }
                                cx.notify();
                            }));
                        if selected {
                            btn.primary()
                        } else {
                            btn.secondary()
                        }
                    })
                    .child({
                        let selected = self.logs.logs_view_mode == LogsViewMode::UiEvents;
                        let btn = Button::new("logs-mode-ui")
                            .small()
                            .h_9()
                            .label(format!("界面事件 ({})", self.logs.ui_logs.len()))
                            .selected(selected)
                            .aria_selected(selected)
                            .accessibility_label("切换到界面会话事件日志")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.logs.logs_view_mode = LogsViewMode::UiEvents;
                                cx.notify();
                            }));
                        if selected {
                            btn.primary()
                        } else {
                            btn.secondary()
                        }
                    }),
            );
        root = root.child(mode_switch);
        root = root.child(self.render_diagnostic_export_card(cx));

        if self.logs.logs_view_mode == LogsViewMode::UiEvents {
            return root
                .child(self.render_ui_events_panel(cx))
                .into_any_element();
        }

        let level_buttons = LogLevelFilter::ALL.into_iter().map(|level| {
            let selected = self.logs.log_level_filter == level;
            let btn = Button::new(("core-log-level", level as usize))
                .small()
                .h_8()
                .px_3()
                .label(level.label())
                .selected(selected)
                .aria_selected(selected)
                .accessibility_label(format!("筛选内核日志等级 {}", level.label()))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.logs.log_level_filter = level;
                    this.rebuild_log_cache();
                    if this.logs.log_follow {
                        this.logs.log_table_scroll.scroll_to_bottom();
                    }
                    cx.notify();
                }));
            if selected {
                btn.primary()
            } else {
                btn.secondary()
            }
        });

        let status_text = stream_status_text(&self.logs.log_display.status);
        let logs_enabled = self.snapshot.streams.logs.enabled;
        let dropped = self.logs.log_display.total_dropped();

        root = root.child(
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
                            div().w(px(320.)).flex_shrink_0().child(
                                Input::new(&self.logs.log_search_input)
                                    .id("log-search-input")
                                    .aria_label("搜索内核日志")
                                    .accessibility_id("log-search-input")
                                    .cleanable(true)
                                    .h(px(36.)),
                            ),
                        )
                        .child(
                            h_flex()
                                .items_center()
                                .gap_1p5()
                                .flex_wrap()
                                .children(level_buttons),
                        )
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .child(pill(
                                    format!("流：{status_text}"),
                                    if matches!(self.logs.log_display.status, StreamConnectionStatus::Connected) {
                                        theme::colors().accent_soft
                                    } else {
                                        theme::colors().hover
                                    },
                                    if matches!(self.logs.log_display.status, StreamConnectionStatus::Connected) {
                                        theme::colors().accent_text
                                    } else {
                                        theme::colors().muted_text
                                    },
                                ))
                                .child(
                                    Button::new("toggle-log-stream")
                                        .secondary()
                                        .small()
                                        .h_9()
                                        .label(if logs_enabled { "停止流" } else { "启动流" })
                                        .accessibility_label(if logs_enabled {
                                            "停止内核日志流"
                                        } else {
                                            "启动内核日志流"
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.toggle_log_stream(cx);
                                        })),
                                )
                                .child(
                                    Button::new("clear-core-logs")
                                        .ghost()
                                        .small()
                                        .h_9()
                                        .label("清空日志")
                                        .accessibility_label("清空内核日志缓冲")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.clear_core_logs(cx);
                                        })),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            h_flex()
                                .items_center()
                                .gap_3()
                                .child(
                                    Button::new("pause-log-view")
                                        .primary()
                                        .small()
                                        .h_8()
                                        .label(if self.logs.log_paused {
                                            "恢复日志更新"
                                        } else {
                                            "暂停日志更新"
                                        })
                                        .accessibility_label(if self.logs.log_paused {
                                            "恢复日志视图更新"
                                        } else {
                                            "暂停日志视图更新（后台继续缓冲）"
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.logs.log_paused = !this.logs.log_paused;
                                            if !this.logs.log_paused {
                                                let snap = this.actor.logs_snapshot();
                                                this.on_log_snapshot_batch(snap, cx);
                                            }
                                            let msg = if this.logs.log_paused {
                                                "日志视图已暂停更新，后台流继续缓冲"
                                            } else {
                                                "日志视图已恢复更新"
                                            };
                                            this.apply_status(msg.to_owned(), NotificationLevel::Info, cx);
                                        })),
                                )
                                .child(
                                    capsule_switch("log-follow-switch", self.logs.log_follow, theme::colors().accent)
                                        .label("自动跟随最新")
                                        .accessibility_label("自动跟随最新日志")
                                        .on_click(cx.listener(|this, checked, _, cx| {
                                            this.logs.log_follow = *checked;
                                            if this.logs.log_follow {
                                                this.logs.log_table_scroll.scroll_to_bottom();
                                            }
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("scroll-log-bottom")
                                        .secondary()
                                        .small()
                                        .h_8()
                                        .label("回到底部并跟随")
                                        .accessibility_label("滚动到最新日志并恢复自动跟随")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.logs.log_follow = true;
                                            this.logs.log_table_scroll.scroll_to_bottom();
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::colors().muted_text))
                                .child(if self.logs.log_paused {
                                    "已暂停显示（最新日志在后台缓冲，恢复后追平）"
                                } else if self.logs.log_follow {
                                    "实时跟随最新日志；手动向上滚动会自动关闭跟随"
                                } else {
                                    "自动跟随已关闭，正在浏览历史日志"
                                }),
                        ),
                )
                .when(dropped > 0, |col| {
                    col.child(
                        div()
                            .id("log-dropped-banner")
                            .role(Role::Alert)
                            .aria_label(format!(
                                "警告：已有 {dropped} 条日志因缓冲上限或通道背压被丢弃"
                            ))
                            .w_full()
                            .rounded_lg()
                            .bg(rgb(theme::colors().warning_soft))
                            .px_3()
                            .py_2()
                            .text_xs()
                            .font_medium()
                            .text_color(rgb(theme::colors().warning))
                            .child(format!(
                                "⚠ 丢弃指示：共有 {dropped} 条日志未进入或已退出显示缓冲（淘汰最旧 {}，通道丢弃 {}）",
                                self.logs.log_display.evicted_oldest, self.logs.log_display.dropped_frames
                            )),
                    )
                })
                .child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(log_drop_stats_text(
                            &self.logs.log_display,
                            self.logs.log_filtered_cache.len(),
                        )),
                ),
        );

        let entries = self.logs.log_entries_cache.clone();
        let indices = self.logs.log_filtered_cache.clone();
        let weak = self.self_weak.clone();
        let list = uniform_list(
            "core-logs-uniform-list",
            self.logs.log_filtered_cache.len(),
            move |range, _window, _app| {
                let mut items = Vec::with_capacity(range.len());
                for position in range {
                    let Some(&row_idx) = indices.get(position) else {
                        continue;
                    };
                    let Some(entry) = entries.get(row_idx) else {
                        continue;
                    };
                    let tag = normalize_log_level(&entry.log_type);
                    let color = match tag {
                        "DEBUG" => theme::colors().cyan_text,
                        "WARN" => theme::colors().warning,
                        "ERROR" => theme::colors().danger,
                        _ => theme::colors().accent_bright,
                    };
                    let seq = format!("#{}", entry.seq);
                    let payload = entry.payload.clone();
                    items.push(
                        h_flex()
                            .id(format!("core-log-row-{}", entry.seq))
                            .role(Role::ListItem)
                            .aria_label(format!("{tag} 日志 {seq}：{payload}"))
                            .w_full()
                            .h(px(LOG_ROW_H))
                            .px_3()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .w(px(64.))
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().log_muted))
                                    .child(seq),
                            )
                            .child(
                                div()
                                    .w(px(78.))
                                    .flex_shrink_0()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(color))
                                    .child(format!("[{tag}]")),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().table_text))
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(payload),
                            ),
                    );
                }
                items
            },
        )
        .w_full()
        .h_full()
        .track_scroll(&self.logs.log_table_scroll);

        root = root.child(
            v_flex()
                .w_full()
                .h(px(LOG_TABLE_H + 34.))
                .rounded_xl()
                .border_1()
                .border_color(rgb(theme::colors().border_strong))
                .bg(rgb(theme::colors().log_background))
                .shadow_lg()
                .overflow_hidden()
                .child(
                    h_flex()
                        .w_full()
                        .h(px(34.))
                        .flex_shrink_0()
                        .items_center()
                        .justify_between()
                        .px_4()
                        .bg(rgb(theme::colors().surface_subtle))
                        .border_b_1()
                        .border_color(rgb(theme::colors().border))
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .child(div().size_2p5().rounded_full().bg(rgb(theme::colors().danger)))
                                .child(div().size_2p5().rounded_full().bg(rgb(theme::colors().warning)))
                                .child(
                                    div()
                                        .size_2p5()
                                        .rounded_full()
                                        .bg(rgb(theme::colors().accent_bright)),
                                )
                                .child(
                                    div()
                                        .pl_2()
                                        .text_xs()
                                        .font_semibold()
                                        .text_color(rgb(theme::colors().muted_text))
                                        .child("内核实时日志"),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::colors().dim_text))
                                .child(format!("{} 条可见", self.logs.log_filtered_cache.len())),
                        ),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .p_2()
                        .overflow_hidden()
                        .on_scroll(move |_event, _, app| {
                            let _ = weak.update(app, |this, cx| {
                                if this.logs.log_follow {
                                    this.logs.log_follow = false;
                                    cx.notify();
                                }
                            });
                        })
                        .when(self.logs.log_filtered_cache.is_empty(), |col| {
                            col.child(
                                div()
                                    .w_full()
                                    .py_8()
                                    .text_center()
                                    .text_sm()
                                    .text_color(rgb(theme::colors().log_muted))
                                    .child(if logs_enabled {
                                        "当前筛选条件下暂无日志；产生内核事件后会实时追加。"
                                    } else {
                                        "日志流未启动或等待内核运行。内核启动后流会自动连接，也可点击「启动流」。"
                                    }),
                            )
                        })
                        .when(!self.logs.log_filtered_cache.is_empty(), |col| {
                            col.child(
                                div()
                                    .id("core-logs-list-container")
                                    .role(Role::List)
                                    .aria_label("实时内核日志列表，最多 2000 条")
                                    .w_full()
                                    .h_full()
                                    .overflow_hidden()
                                    .child(list),
                            )
                        }),
                ),
        );

        root.into_any_element()
    }
}
