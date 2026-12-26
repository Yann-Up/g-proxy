use std::{path::PathBuf, sync::Arc};

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, Textarea};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{
    LogLevel, LogSnapshot, MemorySnapshot, NotificationLevel, ProfileKind, ProfileSummary,
    StreamConnectionStatus, StreamKind, TRAFFIC_SAMPLE_CAPACITY, TrafficSnapshot,
};

use core_manager::preview_share_links;

use crate::{
    p2::{
        ConnectionNetworkFilter, ConnectionSort, LogLevelFilter, RuleSort, chart_max_y,
        connection_chains, connection_process, connection_rule, filter_log_indices,
        filter_sort_connections, filter_sort_rules, format_rate, log_drop_stats_text,
        log_snapshot_needs_ui_update, normalize_log_level, rule_position, series_points,
        traffic_stats, traffic_window_samples,
    },
    theme,
    ui::{
        AppView, BusyOp, LogsViewMode, Page, PendingClose, apply_visibility_flags, card,
        core_path_editable, format_bytes, label_caption, labeled_input, mode_label, pill,
        section_heading, stat_card_accent, stream_status_text, validate_subscription_url,
    },
};

const CONN_ROW_H: f32 = 44.0;
const RULE_ROW_H: f32 = 36.0;
const LOG_ROW_H: f32 = 26.0;
const CONN_TABLE_H: f32 = 440.0;
const RULE_TABLE_H: f32 = 500.0;
const LOG_TABLE_H: f32 = 460.0;

pub(crate) const CONN_COL_WIDTHS: [f32; 8] = [265., 76., 135., 155., 155., 100., 100., 110.];
pub(crate) const RULE_COL_WIDTHS: [f32; 4] = [76., 148., 220., 176.];

const fn sum_col_widths(widths: &[f32]) -> f32 {
    let mut sum = 0.0;
    let mut i = 0;
    while i < widths.len() {
        sum += widths[i];
        i += 1;
    }
    sum
}

#[cfg(test)]
pub(crate) fn compute_table_content_width(col_widths: &[f32], horizontal_padding: f32) -> f32 {
    col_widths.iter().sum::<f32>() + horizontal_padding
}

pub(crate) const CONN_TABLE_WIDTH: f32 = sum_col_widths(&CONN_COL_WIDTHS) + 24.0;
#[cfg(test)]
pub(crate) const RULE_TABLE_WIDTH: f32 = sum_col_widths(&RULE_COL_WIDTHS) + 32.0;

fn rule_pill(text: impl Into<SharedString>, background: u32, foreground: u32) -> Div {
    let text = text.into();
    div()
        .h_flex()
        .max_w_full()
        .min_w_0()
        .overflow_hidden()
        .items_center()
        .rounded_full()
        .border_1()
        .border_color(rgba(theme::colors().border_subtle))
        .bg(rgb(background))
        .px_2p5()
        .py_1()
        .child(
            div()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .text_xs()
                .font_medium()
                .text_color(rgb(foreground))
                .child(text),
        )
}

fn cell_text(text: String, width: f32) -> Div {
    div()
        .w(px(width))
        .flex_shrink_0()
        .pr_2()
        .text_sm()
        .text_color(rgb(theme::colors().text))
        .whitespace_nowrap()
        .text_ellipsis()
        .child(text)
}

fn header_cell(label: String, width: f32) -> Div {
    div()
        .w(px(width))
        .flex_shrink_0()
        .pr_2()
        .text_xs()
        .font_semibold()
        .text_color(rgb(theme::colors().muted_text))
        .whitespace_nowrap()
        .child(label)
}

impl AppView {
    pub(crate) fn rebuild_connection_cache(&mut self) {
        let rows = self.conn_rows_cache.clone();
        let indices = filter_sort_connections(
            &rows,
            &self.conn_query,
            self.conn_network_filter,
            self.conn_sort,
            self.conn_sort_asc,
        );
        self.conn_filtered_cache = Arc::new(indices);
    }

    pub(crate) fn rebuild_rule_cache(&mut self) {
        let rows = self.rule_rows_cache.clone();
        let indices =
            filter_sort_rules(&rows, &self.rule_query, self.rule_sort, self.rule_sort_asc);
        self.rule_filtered_cache = Arc::new(indices);
    }

    pub(crate) fn rebuild_log_cache(&mut self) {
        let indices = filter_log_indices(
            &self.log_entries_cache,
            self.log_level_filter,
            &self.log_query,
        );
        self.log_filtered_cache = Arc::new(indices);
    }

    fn store_traffic_snapshot(&mut self, traffic: TrafficSnapshot) {
        let samples = traffic_window_samples(&traffic.samples);
        let stats = traffic_stats(&samples);
        self.traffic_display = traffic;
        self.traffic_samples_cache = samples;
        self.traffic_stats_cache = stats;
    }

    pub(crate) fn on_traffic_snapshot(&mut self, traffic: TrafficSnapshot, cx: &mut Context<Self>) {
        if !self.traffic_paused {
            self.store_traffic_snapshot(traffic);
            if self.window_visible {
                cx.notify();
            }
        }
    }

    pub(crate) fn on_memory_snapshot(&mut self, memory: MemorySnapshot, cx: &mut Context<Self>) {
        self.memory_display = memory;
        if self.page == Page::Connections {
            cx.notify();
        }
    }

    pub(crate) fn on_log_snapshot_batch(&mut self, snapshot: LogSnapshot, cx: &mut Context<Self>) {
        if !log_snapshot_needs_ui_update(&self.log_display, &snapshot) {
            return;
        }
        self.log_display = snapshot;
        self.log_entries_cache = Arc::new(self.log_display.entries.clone());
        self.rebuild_log_cache();
        if self.log_follow && self.logs_view_mode == LogsViewMode::Core {
            self.log_table_scroll.scroll_to_bottom();
        }
        if self.page == Page::Logs {
            cx.notify();
        }
    }

    pub(crate) fn toggle_traffic_paused(&mut self, cx: &mut Context<Self>) {
        self.traffic_paused = !self.traffic_paused;
        if !self.traffic_paused {
            let traffic = self.actor.traffic_snapshot();
            self.store_traffic_snapshot(traffic);
        }
        let message = if self.traffic_paused {
            "流量趋势已暂停显示（后台采样继续，按 P 或点击恢复）"
        } else {
            "流量趋势已恢复实时刷新"
        };
        self.apply_status(message.to_owned(), NotificationLevel::Info, cx);
    }

    pub(crate) fn note_window_visibility_changed(&mut self, visible: bool, cx: &mut Context<Self>) {
        self.set_window_visibility(visible, false, cx);
    }

    pub(crate) fn note_window_hidden_to_tray(&mut self, cx: &mut Context<Self>) {
        self.set_window_visibility(false, true, cx);
    }

    fn set_window_visibility(
        &mut self,
        visible: bool,
        hidden_to_tray: bool,
        cx: &mut Context<Self>,
    ) {
        apply_visibility_flags(visible, &mut self.visibility_poll_paused, hidden_to_tray);
        if visible {
            let _ = self.visibility_poll_wake.try_send(());
        }
        if self.window_visible != visible {
            self.window_visible = visible;
            self.status = if visible {
                "窗口已恢复显示".to_owned()
            } else {
                "窗口已隐藏或最小化：已暂停后台连接轮询".to_owned()
            };
            if visible && !self.log_paused && self.page == Page::Logs {
                let snap = self.actor.logs_snapshot();
                self.on_log_snapshot_batch(snap, cx);
            }
            cx.notify();
        }
        let actor = self.actor.clone();
        cx.spawn(async move |_this, _cx| {
            let _ = actor.set_window_visible(visible).await;
        })
        .detach();
    }

    pub(crate) fn handle_page_transition(
        &mut self,
        _previous: Page,
        next: Page,
        cx: &mut Context<Self>,
    ) {
        if next == Page::Logs {
            if !self.log_paused {
                let snap = self.actor.logs_snapshot();
                self.on_log_snapshot_batch(snap, cx);
            }
            if self.log_follow && self.logs_view_mode == LogsViewMode::Core {
                self.log_table_scroll.scroll_to_bottom();
            }
        }
        let actor = self.actor.clone();
        let leave_connections = next != Page::Connections;
        let enter_connections = next == Page::Connections;
        let enter_rules = next == Page::Rules;
        let enter_logs = next == Page::Logs;
        let traffic_enabled = self.snapshot.streams.traffic.enabled;
        let memory_enabled = self.snapshot.streams.memory.enabled;
        let logs_enabled = self.snapshot.streams.logs.enabled;
        let core_running = self.snapshot.core.is_running();
        let expect_gen = self.snapshot.core.core_generation.clone();

        cx.spawn(async move |this, cx| {
            if enter_connections {
                let _ = actor.set_connections_page_visible(true).await;
                if !traffic_enabled {
                    let _ = actor.start_stream(StreamKind::Traffic, None).await;
                }
                if !memory_enabled {
                    let _ = actor.start_stream(StreamKind::Memory, None).await;
                }
                if core_running {
                    let result = actor.refresh_connections().await;
                    let _ = this.update(cx, |this, cx| {
                        match result {
                            Ok(snap) if snap.core_generation == expect_gen => {}
                            Ok(_) => {}
                            Err(err) => {
                                this.status = format!("连接数据刷新失败：{}", err.message);
                                this.status_level = NotificationLevel::Warning;
                            }
                        }
                        cx.notify();
                    });
                }
            } else if leave_connections {
                let _ = actor.set_connections_page_visible(false).await;
            }
            if enter_rules && core_running {
                let result = actor.refresh_rules().await;
                let _ = this.update(cx, |this, cx| {
                    if let Err(err) = result {
                        this.status = format!("规则获取失败：{}", err.message);
                        this.status_level = NotificationLevel::Warning;
                    }
                    cx.notify();
                });
            }
            if enter_logs
                && !logs_enabled
                && let Err(err) = actor
                    .start_stream(StreamKind::Logs, Some(LogLevel::Debug))
                    .await
            {
                let _ = this.update(cx, |this, cx| {
                    this.status = format!("日志流启动失败：{}", err.message);
                    this.status_level = NotificationLevel::Warning;
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub(crate) fn refresh_connections_now(&mut self, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::FetchConnections) {
            return;
        }
        self.local_busy.insert(BusyOp::FetchConnections);
        self.status = "正在获取最新连接列表…".to_owned();
        self.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        let expect_gen = self.snapshot.core.core_generation.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.refresh_connections().await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::FetchConnections);
                match result {
                    Ok(snap) if snap.core_generation == expect_gen => {
                        this.apply_status(
                            format!(
                                "连接已刷新：共 {} 条，当前加载 {} 条",
                                snap.total_count,
                                snap.connections.len()
                            ),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Ok(_) => {
                        this.apply_status(
                            "内核实例已变更，已忽略旧实例返回的连接结果".to_owned(),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.apply_status(
                            format!("获取连接失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn refresh_rules_now(&mut self, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::FetchRules) {
            return;
        }
        self.local_busy.insert(BusyOp::FetchRules);
        self.status = "正在获取最新分流规则…".to_owned();
        self.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        let expect_gen = self.snapshot.core.core_generation.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.refresh_rules().await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::FetchRules);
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

    fn toggle_conn_sort(&mut self, sort: ConnectionSort, cx: &mut Context<Self>) {
        if self.conn_sort == sort {
            self.conn_sort_asc = !self.conn_sort_asc;
        } else {
            self.conn_sort = sort;
            self.conn_sort_asc = !matches!(sort, ConnectionSort::Upload | ConnectionSort::Download);
        }
        self.rebuild_connection_cache();
        cx.notify();
    }

    fn toggle_rule_sort(&mut self, sort: RuleSort, cx: &mut Context<Self>) {
        if self.rule_sort == sort {
            self.rule_sort_asc = !self.rule_sort_asc;
        } else {
            self.rule_sort = sort;
            self.rule_sort_asc = true;
        }
        self.rebuild_rule_cache();
        cx.notify();
    }

    fn select_connection(&mut self, id: String, cx: &mut Context<Self>) {
        if self.selected_connection_id.as_deref() == Some(id.as_str()) {
            return;
        }
        self.selected_connection_id = Some(id);
        cx.notify();
    }

    fn confirm_close_connections(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.confirm_close_target.take() else {
            return;
        };
        let actor = self.actor.clone();
        let expect_gen = self.snapshot.core.core_generation.clone();
        match target {
            PendingClose::Connection(id) => {
                if self.closing_connection_ids.contains(&id) {
                    return;
                }
                self.closing_connection_ids.insert(id.clone());
                self.status = format!("正在关闭连接 {}…", id.chars().take(12).collect::<String>());
                self.status_level = NotificationLevel::Info;
                cx.notify();
                cx.spawn(async move |this, cx| {
                    let result = actor.close_connection(&id).await;
                    let refreshed = actor.refresh_connections().await.ok();
                    let _ = this.update(cx, |this, cx| {
                        this.closing_connection_ids.remove(&id);
                        if let Some(snap) = refreshed
                            && snap.core_generation == expect_gen
                            && this.snapshot.connections != snap
                        {
                            this.conn_rows_cache = Arc::new(snap.connections.clone());
                            this.rebuild_connection_cache();
                        }
                        match result {
                            Ok(res)
                                if res.applied_to_current
                                    && Some(res.core_generation.as_str())
                                        == expect_gen.as_deref() =>
                            {
                                this.apply_status(
                                    "连接已关闭并从当前实例列表移除".to_owned(),
                                    NotificationLevel::Success,
                                    cx,
                                );
                            }
                            Ok(_) => {
                                this.apply_status(
                                    "关闭请求期间内核已重启，结果未应用到当前实例".to_owned(),
                                    NotificationLevel::Warning,
                                    cx,
                                );
                            }
                            Err(err) => {
                                this.apply_status(
                                    format!("关闭连接失败：{}", err.message),
                                    NotificationLevel::Error,
                                    cx,
                                );
                            }
                        }
                    });
                })
                .detach();
            }
            PendingClose::All => {
                if self.close_all_busy {
                    return;
                }
                self.close_all_busy = true;
                self.status = "正在关闭当前实例全部连接…".to_owned();
                self.status_level = NotificationLevel::Info;
                cx.notify();
                cx.spawn(async move |this, cx| {
                    let result = actor.close_all_connections().await;
                    let refreshed = actor.refresh_connections().await.ok();
                    let _ = this.update(cx, |this, cx| {
                        this.close_all_busy = false;
                        if let Some(snap) = refreshed
                            && snap.core_generation == expect_gen
                            && this.snapshot.connections != snap
                        {
                            this.conn_rows_cache = Arc::new(snap.connections.clone());
                            this.rebuild_connection_cache();
                        }
                        match result {
                            Ok(res)
                                if res.applied_to_current
                                    && Some(res.core_generation.as_str())
                                        == expect_gen.as_deref() =>
                            {
                                this.apply_status(
                                    "已请求关闭当前实例的全部连接".to_owned(),
                                    NotificationLevel::Success,
                                    cx,
                                );
                            }
                            Ok(_) => {
                                this.apply_status(
                                    "关闭全部连接期间内核已重启，结果未应用到当前实例".to_owned(),
                                    NotificationLevel::Warning,
                                    cx,
                                );
                            }
                            Err(err) => {
                                this.apply_status(
                                    format!("关闭全部连接失败：{}", err.message),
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
    }

    pub(crate) fn render_connections(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let conns = &self.snapshot.connections;
        let stats = &self.traffic_stats_cache;
        let loaded = conns.connections.len();
        let filtered = self.conn_filtered_cache.len();

        let mut root = v_flex().w_full().min_w_0().gap_4();

        root = root.child(
            h_flex()
                .w_full()
                .gap_4()
                .child(stat_card_accent(
                    "当前上传速率 ↑",
                    format_rate(stats.current_up),
                    format!(
                        "{} · 10点均值 {}",
                        stats.up_trend,
                        format_rate(stats.avg_up)
                    ),
                    IconName::ArrowUp,
                    theme::colors().accent_bright,
                    theme::colors().accent_soft,
                ))
                .child(stat_card_accent(
                    "当前下载速率 ↓",
                    format_rate(stats.current_down),
                    format!(
                        "{} · 10点均值 {}",
                        stats.down_trend,
                        format_rate(stats.avg_down)
                    ),
                    IconName::ArrowDown,
                    theme::colors().cyan,
                    theme::colors().cyan_soft,
                ))
                .child(stat_card_accent(
                    "活动连接数",
                    conns.total_count.to_string(),
                    format!("已加载 {loaded} 条 · 筛选后 {filtered} 条"),
                    IconName::Activity,
                    theme::colors().violet_bright,
                    theme::colors().violet_soft,
                ))
                .child(stat_card_accent(
                    "连接累计流量",
                    format_bytes(conns.upload_total.saturating_add(conns.download_total)),
                    format!(
                        "↑ {} · ↓ {}",
                        format_bytes(conns.upload_total),
                        format_bytes(conns.download_total)
                    ),
                    IconName::Gauge,
                    theme::colors().warning,
                    theme::colors().warning_soft,
                )),
        );

        root = root.child(self.render_traffic_card(window, cx));

        let polling_label = if self.snapshot.visibility.connection_polling {
            format!(
                "轮询中 · 已完成 {} 次",
                self.snapshot.visibility.polls_completed
            )
        } else {
            format!(
                "轮询已停止 · 已完成 {} 次",
                self.snapshot.visibility.polls_completed
            )
        };

        let network_buttons = ConnectionNetworkFilter::ALL.into_iter().map(|filter| {
            let selected = self.conn_network_filter == filter;
            let button = Button::new(("conn-net-filter", filter as usize))
                .small()
                .h_9()
                .px_3()
                .label(filter.label())
                .selected(selected)
                .aria_selected(selected)
                .accessibility_label(format!("连接网络筛选 {}", filter.label()))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.conn_network_filter = filter;
                    this.rebuild_connection_cache();
                    cx.notify();
                }));
            if selected {
                button.primary()
            } else {
                button.secondary()
            }
        });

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
                            div().flex_1().min_w_0().max_w(px(420.)).child(
                                Input::new(&self.conn_search_input)
                                    .id("conn-search-input")
                                    .aria_label("过滤连接")
                                    .accessibility_id("conn-search-input")
                                    .cleanable(true)
                                    .h(px(36.)),
                            ),
                        )
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .children(network_buttons)
                                .child(
                                    Button::new("refresh-connections")
                                        .secondary()
                                        .small()
                                        .h_9()
                                        .label(
                                            if self.local_busy.contains(&BusyOp::FetchConnections) {
                                                "刷新中…"
                                            } else {
                                                "立即刷新"
                                            },
                                        )
                                        .icon(Icon::new(IconName::RefreshCw).size_4())
                                        .loading(
                                            self.local_busy.contains(&BusyOp::FetchConnections),
                                        )
                                        .disabled(!self.snapshot.core.is_running())
                                        .accessibility_label("立即刷新连接列表")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.refresh_connections_now(cx);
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
                                .gap_2()
                                .child(pill(
                                    polling_label,
                                    if self.snapshot.visibility.connection_polling {
                                        theme::colors().accent_soft
                                    } else {
                                        theme::colors().hover
                                    },
                                    if self.snapshot.visibility.connection_polling {
                                        theme::colors().accent_text
                                    } else {
                                        theme::colors().muted_text
                                    },
                                ))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(theme::colors().muted_text))
                                        .child(if self.window_visible {
                                            format!(
                                                "窗口可见 · 显示 {} / {} 个匹配项",
                                                filtered, loaded
                                            )
                                        } else {
                                            format!("窗口隐藏 · 已停止轮询 · 显示 {filtered} 项")
                                        }),
                                ),
                        )
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    Button::new("close-selected-connection")
                                        .secondary()
                                        .small()
                                        .h_9()
                                        .label("关闭选中连接")
                                        .disabled(
                                            self.selected_connection_id.is_none()
                                                || !self.snapshot.core.is_running(),
                                        )
                                        .accessibility_label("请求关闭当前选中的连接")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if let Some(id) = this.selected_connection_id.clone() {
                                                this.confirm_close_target =
                                                    Some(PendingClose::Connection(id));
                                                cx.notify();
                                            }
                                        })),
                                )
                                .child(
                                    Button::new("close-all-connections")
                                        .outline()
                                        .small()
                                        .h_9()
                                        .label("关闭全部连接")
                                        .disabled(loaded == 0 || !self.snapshot.core.is_running())
                                        .accessibility_label("请求关闭全部连接（需二次确认）")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.confirm_close_target = Some(PendingClose::All);
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
                .when_some(conns.last_error.clone(), |col, err| {
                    col.child(
                        div()
                            .w_full()
                            .rounded_lg()
                            .bg(rgb(theme::colors().danger_soft))
                            .px_3()
                            .py_2()
                            .text_xs()
                            .text_color(rgb(theme::colors().danger))
                            .child(format!("控制器连接查询提示：{err}")),
                    )
                })
                .when(conns.truncated, |col| {
                    col.child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().warning))
                            .child(format!(
                                "连接快照已按上限截断，仅展示前 {} 条（总计 {} 条）",
                                loaded, conns.total_count
                            )),
                    )
                }),
        );

        root = root.child(self.render_connections_table(cx));
        root.into_any_element()
    }

    fn render_connections_table(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut card_el = card().v_flex().w_full().min_w_0().overflow_hidden();
        if let Some(target) = &self.confirm_close_target {
            let prompt_text = match target {
                PendingClose::Connection(id) => {
                    let target_label = self
                        .conn_rows_cache
                        .iter()
                        .find(|row| &row.id == id)
                        .map(|row| row.target_display())
                        .unwrap_or_else(|| "已选中的连接".to_owned());
                    format!("确认关闭连接 {target_label}？")
                }
                PendingClose::All => format!(
                    "确认关闭当前全部 {} 条连接？此操作立即生效。",
                    self.snapshot.connections.total_count
                ),
            };
            card_el = card_el.child(
                h_flex()
                    .id("close-connection-confirm-banner")
                    .role(Role::AlertDialog)
                    .aria_label(prompt_text.clone())
                    .w_full()
                    .items_center()
                    .justify_between()
                    .px_4()
                    .py_3()
                    .bg(rgb(theme::colors().warning_soft))
                    .border_b_1()
                    .border_color(rgb(theme::colors().warning))
                    .child(
                        div()
                            .text_sm()
                            .font_medium()
                            .text_color(rgb(theme::colors().text))
                            .child(prompt_text),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("confirm-close-connections")
                                    .primary()
                                    .small()
                                    .label(if self.close_all_busy {
                                        "正在关闭…"
                                    } else {
                                        "确认关闭"
                                    })
                                    .loading(self.close_all_busy)
                                    .accessibility_label("确认执行关闭连接")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.confirm_close_connections(cx);
                                    })),
                            )
                            .child(
                                Button::new("cancel-close-connections")
                                    .ghost()
                                    .small()
                                    .label("取消")
                                    .accessibility_label("取消关闭连接")
                                    .disabled(self.close_all_busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.confirm_close_target = None;
                                        cx.notify();
                                    })),
                            ),
                    ),
            );
        }

        let sort_labels: Vec<String> = [
            (ConnectionSort::Target, "目标地址"),
            (ConnectionSort::Network, "网络"),
            (ConnectionSort::Process, "进程"),
            (ConnectionSort::Rule, "规则"),
            (ConnectionSort::Chains, "出站链"),
            (ConnectionSort::Upload, "上传"),
            (ConnectionSort::Download, "下载"),
        ]
        .into_iter()
        .map(|(sort, label)| {
            if self.conn_sort == sort {
                format!("{label} {}", if self.conn_sort_asc { "↑" } else { "↓" })
            } else {
                label.to_owned()
            }
        })
        .collect();

        let mut header = h_flex()
            .w_full()
            .items_center()
            .h(px(38.))
            .px_3()
            .bg(rgb(theme::colors().surface_subtle))
            .border_b_1()
            .border_color(rgb(theme::colors().border));
        let sort_cols: [(ConnectionSort, &str); 7] = [
            (ConnectionSort::Target, "目标地址"),
            (ConnectionSort::Network, "网络"),
            (ConnectionSort::Process, "进程"),
            (ConnectionSort::Rule, "规则"),
            (ConnectionSort::Chains, "出站链"),
            (ConnectionSort::Upload, "上传"),
            (ConnectionSort::Download, "下载"),
        ];
        for (i, (sort, name)) in sort_cols.into_iter().enumerate() {
            header = header.child(
                div().w(px(CONN_COL_WIDTHS[i])).flex_shrink_0().child(
                    Button::new(("conn-sort-header", sort as usize))
                        .ghost()
                        .small()
                        .label(sort_labels[i].clone())
                        .accessibility_label(format!("按{name}排序连接"))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.toggle_conn_sort(sort, cx);
                        })),
                ),
            );
        }
        header = header.child(header_cell("操作".to_owned(), CONN_COL_WIDTHS[7]));

        let total = self.snapshot.connections.total_count;

        if self.conn_filtered_cache.is_empty() {
            let empty_text = if !self.snapshot.core.is_running() {
                "内核未运行。启动内核并建立代理连接后，此处显示真实活动连接。".to_owned()
            } else if self.snapshot.connections.connections.is_empty() {
                format!("当前暂无活动连接（总数 {total}）。通过代理发起网络请求后可在此查看。")
            } else {
                "当前过滤条件下没有匹配的连接，可清空搜索或切换网络筛选。".to_owned()
            };
            card_el = card_el.child(
                div()
                    .w_full()
                    .h(px(180.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .px_6()
                    .text_sm()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(empty_text),
            );
            return card_el.into_any_element();
        }

        let rows = self.conn_rows_cache.clone();
        let indices = self.conn_filtered_cache.clone();
        let selected_id = self.selected_connection_id.clone();
        let closing_ids = self.closing_connection_ids.clone();
        let weak = self.self_weak.clone();

        let list = uniform_list(
            "connections-uniform-list",
            self.conn_filtered_cache.len(),
            move |range, _window, _app| {
                let mut items = Vec::with_capacity(range.len());
                for position in range {
                    let Some(&row_idx) = indices.get(position) else {
                        continue;
                    };
                    let Some(entry) = rows.get(row_idx) else {
                        continue;
                    };
                    let id = entry.id.clone();
                    let id_for_click = id.clone();
                    let id_for_close = id.clone();
                    let target = entry.target_display();
                    let network = format!("{} {}", entry.network, entry.connection_type)
                        .trim()
                        .to_owned();
                    let process = connection_process(entry);
                    let rule = connection_rule(entry);
                    let chains = connection_chains(entry);
                    let upload = format_bytes(entry.upload);
                    let download = format_bytes(entry.download);
                    let is_selected = selected_id.as_deref() == Some(id.as_str());
                    let is_closing = closing_ids.contains(&id);
                    let short_id: String = id.chars().take(8).collect();
                    let aria = format!(
                        "{}{}（ID {}），网络 {}，进程 {}，规则 {}，出站链 {}，上传 {}，下载 {}",
                        if is_selected {
                            "已选中连接 "
                        } else {
                            "连接 "
                        },
                        target,
                        short_id,
                        network,
                        process,
                        rule,
                        chains,
                        upload,
                        download
                    );
                    let target_label = if is_selected {
                        format!("▸ {target}")
                    } else {
                        target.clone()
                    };
                    let close_weak = weak.clone();
                    let row_weak = weak.clone();
                    items.push(
                        h_flex()
                            .id(format!("conn-row-{id}"))
                            .accessibility_id(format!("conn-row-{id}"))
                            .role(Role::Row)
                            .aria_selected(is_selected)
                            .aria_label(aria)
                            .w_full()
                            .h(px(CONN_ROW_H))
                            .px_3()
                            .items_center()
                            .border_b_1()
                            .border_color(rgb(theme::colors().border))
                            .bg(rgb(if is_selected {
                                theme::colors().primary_soft
                            } else if position % 2 == 1 {
                                theme::colors().surface_subtle
                            } else {
                                theme::colors().surface
                            }))
                            .when(is_selected, |row| {
                                row.border_l_2().border_color(rgb(theme::colors().cyan))
                            })
                            .cursor_pointer()
                            .on_click(move |_, _, app| {
                                let _ = row_weak.update(app, |this, cx| {
                                    this.select_connection(id_for_click.clone(), cx);
                                });
                            })
                            .child(cell_text(target_label, CONN_COL_WIDTHS[0]))
                            .child(cell_text(network, CONN_COL_WIDTHS[1]))
                            .child(cell_text(process, CONN_COL_WIDTHS[2]))
                            .child(cell_text(rule, CONN_COL_WIDTHS[3]))
                            .child(cell_text(chains, CONN_COL_WIDTHS[4]))
                            .child(cell_text(upload, CONN_COL_WIDTHS[5]))
                            .child(cell_text(download, CONN_COL_WIDTHS[6]))
                            .child(
                                div().w(px(CONN_COL_WIDTHS[7])).flex_shrink_0().child(
                                    Button::new(format!("close-conn-btn-{id}"))
                                        .ghost()
                                        .small()
                                        .h_8()
                                        .label(if is_closing { "关闭中…" } else { "关闭" })
                                        .loading(is_closing)
                                        .accessibility_label(format!("关闭连接 {target}"))
                                        .on_click(move |_, _, app| {
                                            let _ = close_weak.update(app, |this, cx| {
                                                this.confirm_close_target = Some(
                                                    PendingClose::Connection(id_for_close.clone()),
                                                );
                                                cx.notify();
                                            });
                                        }),
                                ),
                            ),
                    );
                }
                items
            },
        )
        .w_full()
        .h_full()
        .track_scroll(&self.conn_table_scroll);

        card_el = card_el.child(
            div()
                .id("connections-table-accessible")
                .role(Role::Table)
                .aria_label(format!(
                    "实时连接表格，共 {total} 条连接，当前显示 {} 条；方向键或滚动条滚动，回车选择",
                    self.conn_filtered_cache.len()
                ))
                .w_full()
                .min_w_0()
                .child(
                    div()
                        .id("connections-table-hscroll")
                        .w_full()
                        .min_w_0()
                        .overflow_x_scroll()
                        .track_scroll(&self.conn_h_scroll)
                        .horizontal_scrollbar(&self.conn_h_scroll)
                        .child(
                            v_flex()
                                .min_w(px(CONN_TABLE_WIDTH))
                                .w_full()
                                .flex_shrink_0()
                                .child(header)
                                .child(
                                    div()
                                        .w_full()
                                        .h(px(CONN_TABLE_H - 38.))
                                        .overflow_hidden()
                                        .child(list),
                                ),
                        ),
                ),
        );
        card_el.into_any_element()
    }

    fn render_traffic_card(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let samples = &self.traffic_samples_cache;
        let stats = &self.traffic_stats_cache;
        let max_y = chart_max_y(samples);
        let focus_border = if self.traffic_focus.is_focused(window) {
            theme::colors().cyan
        } else {
            theme::colors().border_strong
        };
        let status_text = stream_status_text(&self.traffic_display.status);
        let stream_enabled = self.snapshot.streams.traffic.enabled;
        let summary_text = format!(
            "流量趋势：{} 个采样点（容量 {}）。当前上传 {}，下载 {}。10点平均上传 {}，下载 {}。峰值上传 {}，下载 {}。上传趋势 {}，下载趋势 {}。连接累计上传 {}，下载 {}。内核内存 {}。{}",
            samples.len(),
            TRAFFIC_SAMPLE_CAPACITY,
            format_rate(stats.current_up),
            format_rate(stats.current_down),
            format_rate(stats.avg_up),
            format_rate(stats.avg_down),
            format_rate(stats.peak_up),
            format_rate(stats.peak_down),
            stats.up_trend,
            stats.down_trend,
            format_bytes(self.snapshot.connections.upload_total),
            format_bytes(self.snapshot.connections.download_total),
            format_bytes(self.memory_display.in_use),
            if self.traffic_paused {
                "当前处于暂停显示状态，后台采样继续。"
            } else {
                "当前处于实时刷新状态，可按 P 键或空格暂停。"
            }
        );

        let paint_samples = Arc::clone(&self.traffic_samples_cache);
        let chart = canvas(
            move |bounds: Bounds<Pixels>, _window, _app| {
                let w = f32::from(bounds.size.width);
                let h = f32::from(bounds.size.height);
                let left = f32::from(bounds.origin.x) + 10.0;
                let top = f32::from(bounds.origin.y) + 12.0;
                let plot_w = (w - 20.0).max(1.0);
                let plot_h = (h - 24.0).max(1.0);
                let up_pts = series_points(&paint_samples, true, max_y, left, top, plot_w, plot_h);
                let down_pts =
                    series_points(&paint_samples, false, max_y, left, top, plot_w, plot_h);
                (up_pts, down_pts, left, top, plot_w, plot_h)
            },
            move |_bounds, prepared, window, _app| {
                let (up_pts, down_pts, left, top, plot_w, plot_h) = prepared;
                for fraction in [0.0_f32, 0.25, 0.5, 0.75, 1.0] {
                    let y = px(top + plot_h * fraction);
                    let mut grid = PathBuilder::stroke(px(1.));
                    grid.move_to(point(px(left), y));
                    grid.line_to(point(px(left + plot_w), y));
                    if let Ok(path) = grid.build() {
                        window.paint_path(path, rgba(theme::colors().traffic_fill_primary));
                    }
                }
                for col in 1..6 {
                    let x = px(left + plot_w * (col as f32 / 6.0));
                    let mut grid = PathBuilder::stroke(px(1.));
                    grid.move_to(point(x, px(top)));
                    grid.line_to(point(x, px(top + plot_h)));
                    if let Ok(path) = grid.build() {
                        window.paint_path(path, rgba(theme::colors().traffic_fill_secondary));
                    }
                }
                if up_pts.len() >= 2 {
                    let mut area = PathBuilder::fill();
                    area.move_to(point(px(left), px(top + plot_h)));
                    for (x, y) in &up_pts {
                        area.line_to(point(px(*x), px(*y)));
                    }
                    area.line_to(point(px(left + plot_w), px(top + plot_h)));
                    area.close();
                    if let Ok(path) = area.build() {
                        window.paint_path(path, rgba(theme::colors().traffic_fill_accent));
                    }
                    let mut line = PathBuilder::stroke(px(2.2));
                    for (i, (x, y)) in up_pts.iter().enumerate() {
                        if i == 0 {
                            line.move_to(point(px(*x), px(*y)));
                        } else {
                            line.line_to(point(px(*x), px(*y)));
                        }
                    }
                    if let Ok(path) = line.build() {
                        window.paint_path(path, rgb(theme::colors().accent_bright));
                    }
                }
                if down_pts.len() >= 2 {
                    let mut area = PathBuilder::fill();
                    area.move_to(point(px(left), px(top + plot_h)));
                    for (x, y) in &down_pts {
                        area.line_to(point(px(*x), px(*y)));
                    }
                    area.line_to(point(px(left + plot_w), px(top + plot_h)));
                    area.close();
                    if let Ok(path) = area.build() {
                        window.paint_path(path, rgba(theme::colors().traffic_fill_cyan));
                    }
                    let mut line = PathBuilder::stroke(px(2.2)).dash_array(&[px(6.), px(4.)]);
                    for (i, (x, y)) in down_pts.iter().enumerate() {
                        if i == 0 {
                            line.move_to(point(px(*x), px(*y)));
                        } else {
                            line.line_to(point(px(*x), px(*y)));
                        }
                    }
                    if let Ok(path) = line.build() {
                        window.paint_path(path, rgb(theme::colors().cyan));
                    }
                }
                let marker_indices: Vec<usize> = (0..up_pts.len())
                    .filter(|i| i % 5 == 0 || *i + 1 == up_pts.len())
                    .collect();
                for i in marker_indices {
                    if let Some((x, y)) = up_pts.get(i) {
                        let s = 3.5_f32;
                        let mut square = PathBuilder::fill();
                        square.move_to(point(px(x - s), px(y - s)));
                        square.line_to(point(px(x + s), px(y - s)));
                        square.line_to(point(px(x + s), px(y + s)));
                        square.line_to(point(px(x - s), px(y + s)));
                        square.close();
                        if let Ok(path) = square.build() {
                            window.paint_path(path, rgb(theme::colors().accent_bright));
                        }
                    }
                    if let Some((x, y)) = down_pts.get(i) {
                        let s = 4.2_f32;
                        let mut diamond = PathBuilder::fill();
                        diamond.move_to(point(px(*x), px(y - s)));
                        diamond.line_to(point(px(x + s), px(*y)));
                        diamond.line_to(point(px(*x), px(y + s)));
                        diamond.line_to(point(px(x - s), px(*y)));
                        diamond.close();
                        if let Ok(path) = diamond.build() {
                            window.paint_path(path, rgb(theme::colors().cyan));
                        }
                    }
                }
            },
        )
        .size_full();

        let stream_toggle_label = if stream_enabled {
            "停止流量流"
        } else {
            "启动流量流"
        };
        let weak = self.self_weak.clone();

        card()
            .v_flex()
            .w_full()
            .p_5()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(section_heading("实时流量趋势", ""))
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(pill(
                                format!("流：{status_text}"),
                                if matches!(
                                    self.traffic_display.status,
                                    StreamConnectionStatus::Connected
                                ) {
                                    theme::colors().accent_soft
                                } else {
                                    theme::colors().hover
                                },
                                if matches!(
                                    self.traffic_display.status,
                                    StreamConnectionStatus::Connected
                                ) {
                                    theme::colors().accent_text
                                } else {
                                    theme::colors().muted_text
                                },
                            ))
                            .child(
                                Button::new("toggle-traffic-stream")
                                    .ghost()
                                    .small()
                                    .h_9()
                                    .label(stream_toggle_label)
                                    .accessibility_label(stream_toggle_label)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_traffic_stream(cx);
                                    })),
                            )
                            .child(
                                Button::new("pause-traffic-chart")
                                    .primary()
                                    .small()
                                    .h_9()
                                    .px_4()
                                    .label(if self.traffic_paused {
                                        "恢复趋势 (P)"
                                    } else {
                                        "暂停趋势 (P)"
                                    })
                                    .accessibility_label(if self.traffic_paused {
                                        "恢复流量趋势显示"
                                    } else {
                                        "暂停流量趋势显示"
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_traffic_paused(cx);
                                    })),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap_6()
                    .items_center()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(pill(
                                "■ 上传",
                                theme::colors().accent_soft,
                                theme::colors().accent_text,
                            ))
                            .child(
                                div()
                                    .text_lg()
                                    .font_bold()
                                    .text_color(rgb(theme::colors().accent_text))
                                    .child(format_rate(stats.current_up)),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(pill(
                                "◆ 下载",
                                theme::colors().cyan_soft,
                                theme::colors().cyan_text,
                            ))
                            .child(
                                div()
                                    .text_lg()
                                    .font_bold()
                                    .text_color(rgb(theme::colors().cyan_text))
                                    .child(format_rate(stats.current_down)),
                            ),
                    ),
            )
            .child(
                div()
                    .id("traffic-chart-focus")
                    .track_focus(&self.traffic_focus)
                    .focusable()
                    .tab_index(0)
                    .role(Role::Image)
                    .aria_label(summary_text.clone())
                    .aria_keyshortcuts("P Space Control+Shift+P")
                    .w_full()
                    .h(px(196.))
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(focus_border))
                    .bg(rgb(theme::colors().log_background))
                    .on_key_down(move |event: &KeyDownEvent, _, app| {
                        let key = event.keystroke.key.to_ascii_lowercase();
                        if !event.keystroke.modifiers.control
                            && !event.keystroke.modifiers.alt
                            && (key == "p" || key == "space" || key == " ")
                        {
                            let _ = weak.update(app, |this, cx| this.toggle_traffic_paused(cx));
                        }
                    })
                    .child(chart),
            )
            .child(
                div()
                    .id("traffic-summary-text")
                    .role(Role::Label)
                    .aria_label(summary_text)
                    .w_full()
                    .text_xs()
                    .text_color(rgb(theme::colors().text))
                    .child(format!(
                        "{} · 样本 {}/{} · 10点均值 ↑ {} / ↓ {} · 峰值 ↑ {} / ↓ {}",
                        if self.traffic_paused {
                            "已暂停显示"
                        } else {
                            "实时刷新中"
                        },
                        samples.len(),
                        TRAFFIC_SAMPLE_CAPACITY,
                        format_rate(stats.avg_up),
                        format_rate(stats.avg_down),
                        format_rate(stats.peak_up),
                        format_rate(stats.peak_down),
                    )),
            )
            .into_any_element()
    }

    fn toggle_traffic_stream(&mut self, cx: &mut Context<Self>) {
        let enabled = self.snapshot.streams.traffic.enabled;
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = if enabled {
                actor.stop_stream(StreamKind::Traffic).await.map(|_| ())
            } else {
                actor
                    .start_stream(StreamKind::Traffic, None)
                    .await
                    .map(|_| ())
            };
            let _ = this.update(cx, |this, cx| match result {
                Ok(()) => this.apply_status(
                    if enabled {
                        "流量流已停止"
                    } else {
                        "流量流已启动或进入等待内核状态"
                    }
                    .to_owned(),
                    NotificationLevel::Success,
                    cx,
                ),
                Err(err) => this.apply_status(
                    format!("流量流操作失败：{}", err.message),
                    NotificationLevel::Error,
                    cx,
                ),
            });
        })
        .detach();
    }

    pub(crate) fn render_rules(&self, cx: &mut Context<Self>) -> AnyElement {
        let rules = &self.snapshot.rules;
        let filtered = self.rule_filtered_cache.len();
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
            let text = if self.rule_sort == sort {
                format!("{label} {}", if self.rule_sort_asc { "↑" } else { "↓" })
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
                    let selected = self.rule_sort == sort;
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
                                    Input::new(&self.rule_search_input)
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
                                    .label(if self.local_busy.contains(&BusyOp::FetchRules) {
                                        "刷新中…"
                                    } else {
                                        "刷新规则"
                                    })
                                    .icon(Icon::new(IconName::RefreshCw).size_4())
                                    .loading(self.local_busy.contains(&BusyOp::FetchRules))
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

        let mut table = card().v_flex().w_full().min_w_0().overflow_hidden();
        if self.rule_filtered_cache.is_empty() {
            let msg = if !self.snapshot.core.is_running() {
                "内核未运行。启动内核后可读取控制器实时规则列表。"
            } else if rules.rules.is_empty() {
                "当前配置暂无规则或尚未完成首次拉取，可点击「刷新规则」。"
            } else {
                "没有符合当前过滤关键字的规则。"
            };
            table = table.child(
                div()
                    .w_full()
                    .h(px(180.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_sm()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(msg),
            );
            return root.child(table).into_any_element();
        }

        let rows = self.rule_rows_cache.clone();
        let indices = self.rule_filtered_cache.clone();
        let list = uniform_list(
            "rules-uniform-list",
            self.rule_filtered_cache.len(),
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
        .track_scroll(&self.rule_table_scroll);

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

    pub(crate) fn render_logs(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut root = v_flex().w_full().min_w_0().gap_4();

        let mode_switch = h_flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(section_heading(
                if self.logs_view_mode == LogsViewMode::Core {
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
                        let selected = self.logs_view_mode == LogsViewMode::Core;
                        let btn = Button::new("logs-mode-core")
                            .small()
                            .h_9()
                            .label("内核日志流")
                            .selected(selected)
                            .aria_selected(selected)
                            .accessibility_label("切换到内核实时日志")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.logs_view_mode = LogsViewMode::Core;
                                if !this.log_paused {
                                    let snap = this.actor.logs_snapshot();
                                    this.on_log_snapshot_batch(snap, cx);
                                }
                                if this.log_follow {
                                    this.log_table_scroll.scroll_to_bottom();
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
                        let selected = self.logs_view_mode == LogsViewMode::UiEvents;
                        let btn = Button::new("logs-mode-ui")
                            .small()
                            .h_9()
                            .label(format!("界面事件 ({})", self.ui_logs.len()))
                            .selected(selected)
                            .aria_selected(selected)
                            .accessibility_label("切换到界面会话事件日志")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.logs_view_mode = LogsViewMode::UiEvents;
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

        if self.logs_view_mode == LogsViewMode::UiEvents {
            return root
                .child(self.render_ui_events_panel(cx))
                .into_any_element();
        }

        let level_buttons = LogLevelFilter::ALL.into_iter().map(|level| {
            let selected = self.log_level_filter == level;
            let btn = Button::new(("core-log-level", level as usize))
                .small()
                .h_8()
                .px_3()
                .label(level.label())
                .selected(selected)
                .aria_selected(selected)
                .accessibility_label(format!("筛选内核日志等级 {}", level.label()))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.log_level_filter = level;
                    this.rebuild_log_cache();
                    if this.log_follow {
                        this.log_table_scroll.scroll_to_bottom();
                    }
                    cx.notify();
                }));
            if selected {
                btn.primary()
            } else {
                btn.secondary()
            }
        });

        let status_text = stream_status_text(&self.log_display.status);
        let logs_enabled = self.snapshot.streams.logs.enabled;
        let dropped = self.log_display.total_dropped();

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
                                Input::new(&self.log_search_input)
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
                                    if matches!(self.log_display.status, StreamConnectionStatus::Connected) {
                                        theme::colors().accent_soft
                                    } else {
                                        theme::colors().hover
                                    },
                                    if matches!(self.log_display.status, StreamConnectionStatus::Connected) {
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
                                        .label(if self.log_paused {
                                            "恢复日志更新"
                                        } else {
                                            "暂停日志更新"
                                        })
                                        .accessibility_label(if self.log_paused {
                                            "恢复日志视图更新"
                                        } else {
                                            "暂停日志视图更新（后台继续缓冲）"
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.log_paused = !this.log_paused;
                                            if !this.log_paused {
                                                let snap = this.actor.logs_snapshot();
                                                this.on_log_snapshot_batch(snap, cx);
                                            }
                                            let msg = if this.log_paused {
                                                "日志视图已暂停更新，后台流继续缓冲"
                                            } else {
                                                "日志视图已恢复更新"
                                            };
                                            this.apply_status(msg.to_owned(), NotificationLevel::Info, cx);
                                        })),
                                )
                                .child(
                                    Switch::new("log-follow-switch")
                                        .checked(self.log_follow)
                                        .small()
                                        .color(rgb(theme::colors().accent))
                                        .label("自动跟随最新")
                                        .accessibility_label("自动跟随最新日志")
                                        .on_click(cx.listener(|this, checked, _, cx| {
                                            this.log_follow = *checked;
                                            if this.log_follow {
                                                this.log_table_scroll.scroll_to_bottom();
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
                                            this.log_follow = true;
                                            this.log_table_scroll.scroll_to_bottom();
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::colors().muted_text))
                                .child(if self.log_paused {
                                    "已暂停显示（最新日志在后台缓冲，恢复后追平）"
                                } else if self.log_follow {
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
                                self.log_display.evicted_oldest, self.log_display.dropped_frames
                            )),
                    )
                })
                .child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(log_drop_stats_text(
                            &self.log_display,
                            self.log_filtered_cache.len(),
                        )),
                ),
        );

        let entries = self.log_entries_cache.clone();
        let indices = self.log_filtered_cache.clone();
        let weak = self.self_weak.clone();
        let list = uniform_list(
            "core-logs-uniform-list",
            self.log_filtered_cache.len(),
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
        .track_scroll(&self.log_table_scroll);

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
                                .child(format!("{} 条可见", self.log_filtered_cache.len())),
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
                                if this.log_follow {
                                    this.log_follow = false;
                                    cx.notify();
                                }
                            });
                        })
                        .when(self.log_filtered_cache.is_empty(), |col| {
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
                        .when(!self.log_filtered_cache.is_empty(), |col| {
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

    fn render_ui_events_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let filtered: Vec<_> = self
            .ui_logs
            .iter()
            .filter(|entry| self.log_filter.is_none_or(|level| entry.level == level))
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
                            self.ui_logs.len()
                        )),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .children(filters.into_iter().map(|(level, label)| {
                            let selected = self.log_filter == level;
                            let btn = Button::new(format!("ui-log-filter-{label}"))
                                .small()
                                .h_8()
                                .label(label)
                                .selected(selected)
                                .accessibility_label(format!("筛选界面日志等级 {label}"))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.log_filter = level;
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
                                    this.ui_logs.clear();
                                    this.status = "已清空界面日志视图".to_owned();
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

    fn toggle_log_stream(&mut self, cx: &mut Context<Self>) {
        let enabled = self.snapshot.streams.logs.enabled;
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = if enabled {
                actor.stop_stream(StreamKind::Logs).await
            } else {
                actor
                    .start_stream(StreamKind::Logs, Some(LogLevel::Debug))
                    .await
                    .map(|_| ())
            };
            let _ = this.update(cx, |this, cx| match result {
                Ok(()) => this.apply_status(
                    if enabled {
                        "内核日志流已停止"
                    } else {
                        "内核日志流已启动"
                    }
                    .to_owned(),
                    NotificationLevel::Success,
                    cx,
                ),
                Err(err) => this.apply_status(
                    format!("日志流操作失败：{}", err.message),
                    NotificationLevel::Error,
                    cx,
                ),
            });
        })
        .detach();
    }

    fn clear_core_logs(&mut self, cx: &mut Context<Self>) {
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.clear_logs().await;
            let _ = this.update(cx, |this, cx| match result {
                Ok(()) => {
                    let snap = this.actor.logs_snapshot();
                    this.log_display = snap.clone();
                    this.log_entries_cache = Arc::new(snap.entries);
                    this.rebuild_log_cache();
                    this.apply_status(
                        "内核日志视图已清空（WebSocket 连接保持）".to_owned(),
                        NotificationLevel::Success,
                        cx,
                    );
                }
                Err(err) => this.apply_status(
                    format!("清空日志失败：{}", err.message),
                    NotificationLevel::Error,
                    cx,
                ),
            });
        })
        .detach();
    }

    pub(crate) fn render_share_link_import_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let importing = self.local_busy.contains(&BusyOp::ImportLinks);
        let preview = self.links_preview.clone().unwrap_or_default();
        let candidate_count = preview.items.len();
        let skipped_count = preview.skipped.len();
        let can_import = candidate_count > 0 && !importing;

        let preview_items: Vec<AnyElement> = preview
            .items
            .iter()
            .take(10)
            .map(|item| {
                pill(
                    format!("#{} {} · {}", item.line, item.scheme, item.display_name),
                    theme::colors().surface_subtle,
                    theme::colors().text,
                )
                .into_any_element()
            })
            .collect();
        let skip_items: Vec<String> = preview
            .skipped
            .iter()
            .take(5)
            .map(|s| format!("第 {} 行 [{}]：{}", s.line, s.scheme, s.reason))
            .collect();

        card()
            .v_flex()
            .w_full()
            .gap_3p5()
            .p_5()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(section_heading("批量导入节点分享链接", ""))
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("导入后立即启用"),
                            )
                            .child(
                                Switch::new("links-activate-switch")
                                    .checked(self.activate_links)
                                    .small()
                                    .color(rgb(theme::colors().primary))
                                    .disabled(importing)
                                    .accessibility_label("分享链接导入后立即启用")
                                    .on_click(cx.listener(|this, checked, _, cx| {
                                        this.activate_links = *checked;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .child(
                Textarea::new(&self.links_input)
                    .aria_label("多行分享链接输入")
                    .accessibility_id("share-links-textarea")
                    .disabled(importing)
                    .h(px(116.)),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div().w(px(280.)).child(
                            Input::new(&self.links_name_input)
                                .id("share-links-name-input")
                                .aria_label("分享链接本地配置名称")
                                .accessibility_id("share-links-name-input")
                                .disabled(importing)
                                .h(px(38.)),
                        ),
                    )
                    .child(
                        Button::new("import-share-links")
                            .primary()
                            .h_10()
                            .px_5()
                            .label(if importing {
                                "正在导入…"
                            } else {
                                "确认导入分享链接"
                            })
                            .icon(Icon::new(IconName::Plus).size_4())
                            .loading(importing)
                            .disabled(!can_import)
                            .accessibility_label(format!(
                                "确认导入 {candidate_count} 个分享链接节点"
                            ))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.submit_local_links(cx);
                            })),
                    ),
            )
            .when(candidate_count > 0 || skipped_count > 0, |col| {
                col.child(
                    v_flex()
                        .w_full()
                        .gap_2()
                        .rounded_lg()
                        .border_1()
                        .border_color(rgb(theme::colors().border))
                        .bg(rgb(theme::colors().surface_subtle))
                        .p_3()
                        .child(
                            div()
                                .id("share-link-preview-summary")
                                .role(Role::Label)
                                .aria_label(format!("分享链接预览：候选 {candidate_count} 个，跳过 {skipped_count} 行"))
                                .text_xs()
                                .font_medium()
                                .text_color(rgb(theme::colors().text))
                                .child(format!(
                                    "导入预览：候选 {candidate_count} 个节点 · 跳过 {skipped_count} 行{}",
                                    if candidate_count > 10 {
                                        "（仅展示前 10 个）".to_string()
                                    } else {
                                        String::new()
                                    }
                                )),
                        )
                        .when(!preview_items.is_empty(), |col| {
                            col.child(h_flex().w_full().gap_2().flex_wrap().children(preview_items))
                        })
                        .children(skip_items.into_iter().map(|text| {
                            div()
                                .text_xs()
                                .text_color(rgb(theme::colors().warning))
                                .child(format!("跳过：{text}"))
                                .into_any_element()
                        })),
                )
            })
            .when_some(self.links_import_summary.clone(), |col, summary| {
                col.child(
                    div()
                        .id("share-link-import-summary")
                        .text_xs()
                        .font_medium()
                        .text_color(rgb(theme::colors().accent_text))
                        .child(summary),
                )
            })
            .when_some(self.links_error.clone(), |col, error| {
                col.child(
                    div()
                        .id("share-links-inline-error")
                        .rounded_lg()
                        .bg(rgb(theme::colors().danger_soft))
                        .px_3()
                        .py_2()
                        .text_sm()
                        .text_color(rgb(theme::colors().danger))
                        .child(error),
                )
            })
            .into_any_element()
    }

    pub(crate) fn submit_local_links(&mut self, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::ImportLinks) {
            return;
        }
        let text = self.links_input.read(cx).value().to_string();
        let preview = preview_share_links(&text);
        if preview.items.is_empty() {
            self.links_error =
                Some("没有可导入的分享链接行，请先粘贴 ss/vmess/trojan/vless 链接".to_owned());
            self.links_preview = Some(preview);
            self.apply_status(
                "分享链接导入预览无可导入项".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        let raw_name = self.links_name_input.read(cx).value().trim().to_string();
        let name = if raw_name.is_empty() {
            "分享链接导入".to_owned()
        } else {
            raw_name
        };
        let activate = self.activate_links;
        self.links_error = None;
        self.local_busy.insert(BusyOp::ImportLinks);
        self.status = format!("正在解析并提交 {} 行分享链接…", preview.items.len());
        self.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        let links_input = self.links_input.clone();
        let window_handle = self.window_handle;
        cx.spawn(async move |this, cx| {
            let result = actor.import_local_links(name, text, activate).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::ImportLinks);
                match result {
                    Ok(res) => {
                        let skipped_note: Vec<String> = res
                            .skipped
                            .iter()
                            .take(3)
                            .map(|s| format!("第{}行：{}", s.line, s.reason))
                            .collect();
                        let mut summary = format!(
                            "已导入「{}」：导入 {} 个节点，跳过 {} 项",
                            res.name, res.imported_count, res.skipped_count
                        );
                        if !skipped_note.is_empty() {
                            summary.push_str(&format!("（{}）", skipped_note.join("；")));
                        }
                        let _ = window_handle.update(cx, |_, window, app| {
                            links_input.update(app, |state, cx| {
                                state.set_value(String::new(), window, cx);
                            });
                        });
                        this.links_preview = None;
                        this.links_import_summary = Some(summary.clone());
                        this.apply_status(summary, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("分享链接导入失败：{}", err.message);
                        this.links_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_profile_schedule_controls(
        &self,
        profile: &ProfileSummary,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        if profile.kind != ProfileKind::Remote {
            return div().into_any_element();
        }
        let profile_id = profile.id.clone();
        let profile_name = profile.name.clone();
        let auto_busy = self
            .local_busy
            .contains(&BusyOp::ProfileAutoUpdate(profile_id.clone()));
        let interval_busy = self
            .local_busy
            .contains(&BusyOp::ProfileInterval(profile_id.clone()))
            || self.snapshot.auto_update.running_profile_id.as_deref() == Some(profile.id.as_str());
        let current_interval = profile.interval_hours;

        let interval_buttons = [24_u64, 72, 168].into_iter().map(|hours| {
            let selected = current_interval == Some(hours);
            let label = match hours {
                24 => "24小时".to_owned(),
                72 => "3天".to_owned(),
                168 => "7天".to_owned(),
                other => format!("{other}h"),
            };
            let btn = Button::new(format!("profile-interval-{profile_id}-{hours}"))
                .small()
                .h_8()
                .label(label)
                .selected(selected)
                .disabled(interval_busy || !profile.auto_update)
                .accessibility_label(format!("设置订阅 {profile_name} 更新间隔为 {hours} 小时"))
                .on_click({
                    let id = profile_id.clone();
                    cx.listener(move |this, _, _, cx| {
                        this.set_profile_interval(id.clone(), Some(hours), cx);
                    })
                });
            if selected {
                btn.primary()
            } else {
                btn.secondary()
            }
        });

        card()
            .v_flex()
            .w_full()
            .gap_2()
            .rounded_lg()
            .bg(rgb(theme::colors().surface_subtle))
            .p_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().text))
                            .child(format!(
                                "单订阅自动更新 · 当前 {} 小时",
                                current_interval.unwrap_or(24)
                            )),
                    )
                    .child(
                        Switch::new(format!("profile-auto-update-{profile_id}"))
                            .checked(profile.auto_update)
                            .small()
                            .color(rgb(theme::colors().accent))
                            .disabled(auto_busy)
                            .accessibility_label(format!("切换订阅 {profile_name} 自动更新"))
                            .on_click({
                                let id = profile_id.clone();
                                cx.listener(move |this, checked, _, cx| {
                                    this.set_profile_auto_update(id.clone(), *checked, cx);
                                })
                            }),
                    ),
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
                            .child("自定义间隔"),
                    )
                    .child(h_flex().gap_1().children(interval_buttons)),
            )
            .into_any_element()
    }

    fn set_profile_auto_update(
        &mut self,
        profile_id: String,
        enabled: bool,
        cx: &mut Context<Self>,
    ) {
        let key = BusyOp::ProfileAutoUpdate(profile_id.clone());
        if self.local_busy.contains(&key) {
            return;
        }
        self.local_busy.insert(key.clone());
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor
                .set_subscription_auto_update(&profile_id, enabled)
                .await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&key);
                match result {
                    Ok(profile) => this.apply_status(
                        format!(
                            "订阅「{}」自动更新已{}",
                            profile.name,
                            if enabled { "开启" } else { "关闭" }
                        ),
                        NotificationLevel::Success,
                        cx,
                    ),
                    Err(err) => this.apply_status(
                        format!("设置订阅自动更新失败：{}", err.message),
                        NotificationLevel::Error,
                        cx,
                    ),
                }
            });
        })
        .detach();
    }

    fn set_profile_interval(
        &mut self,
        profile_id: String,
        hours: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        let key = BusyOp::ProfileInterval(profile_id.clone());
        if self.local_busy.contains(&key) {
            return;
        }
        self.local_busy.insert(key.clone());
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_subscription_interval(&profile_id, hours).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&key);
                match result {
                    Ok(profile) => this.apply_status(
                        format!(
                            "订阅「{}」更新间隔已设为 {} 小时",
                            profile.name,
                            profile.interval_hours.unwrap_or(24)
                        ),
                        NotificationLevel::Success,
                        cx,
                    ),
                    Err(err) => this.apply_status(
                        format!("设置更新间隔失败：{}", err.message),
                        NotificationLevel::Error,
                        cx,
                    ),
                }
            });
        })
        .detach();
    }

    pub(crate) fn set_auto_launch_preference(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::AutoLaunch) {
            return;
        }
        self.local_busy.insert(BusyOp::AutoLaunch);
        self.status = "正在写入并回读验证开机自启设置…".to_owned();
        self.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_auto_launch(enabled).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::AutoLaunch);
                match result {
                    Ok(status) if status.enabled == enabled && status.entry_present == enabled => {
                        this.apply_status(
                            format!(
                                "开机自启已{}（Run 项实时回读一致）",
                                if enabled { "开启" } else { "关闭" }
                            ),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Ok(_) => {
                        this.apply_status(
                            "开机自启状态实时回读与目标不一致，请检查安全软件拦截或外部篡改"
                                .to_owned(),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                    Err(err) => this.apply_status(
                        format!("设置开机自启失败：{}", err.message),
                        NotificationLevel::Error,
                        cx,
                    ),
                }
                this.refresh_auto_launch_live(cx);
            });
        })
        .detach();
    }

    pub(crate) fn set_deep_link_registration_preference(
        &mut self,
        enabled: bool,
        cx: &mut Context<Self>,
    ) {
        if self.local_busy.contains(&BusyOp::DeepLinkRegistration) {
            return;
        }
        self.local_busy.insert(BusyOp::DeepLinkRegistration);
        self.status = "正在更新 clash:// 协议注册并回读…".to_owned();
        self.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_deep_link_registration(enabled).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::DeepLinkRegistration);
                match result {
                    Ok(status) if status.registered == enabled => this.apply_status(
                        if enabled {
                            "clash:// 深链协议注册完成，外部导入仍需确认".to_owned()
                        } else {
                            "clash:// 深链协议注册已移除".to_owned()
                        },
                        NotificationLevel::Success,
                        cx,
                    ),
                    Ok(_) => this.apply_status(
                        "深链协议注册回读与目标不一致".to_owned(),
                        NotificationLevel::Warning,
                        cx,
                    ),
                    Err(err) => this.apply_status(
                        format!("更新深链协议注册失败：{}", err.message),
                        NotificationLevel::Error,
                        cx,
                    ),
                }
            });
        })
        .detach();
    }

    pub(crate) fn apply_custom_core_path(&mut self, clear: bool, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::CustomCore) {
            return;
        }
        if !core_path_editable(self.snapshot.core.state) {
            self.custom_core_error = Some("请先停止内核再修改自定义内核路径".to_owned());
            self.apply_status(
                "修改自定义内核路径被拒绝：内核正在运行或处于启动/停止转换中（异常退出 Crashed 状态可直接修改或重置）".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        let path = if clear {
            None
        } else {
            let raw = self.custom_core_input.read(cx).value().trim().to_string();
            if raw.is_empty() {
                self.custom_core_error =
                    Some("请输入 mihomo.exe 完整路径，或点击「恢复默认路径」".to_owned());
                cx.notify();
                return;
            }
            Some(PathBuf::from(raw))
        };
        self.custom_core_error = None;
        self.local_busy.insert(BusyOp::CustomCore);
        self.status = "正在验证并保存自定义内核路径…".to_owned();
        self.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        let input = self.custom_core_input.clone();
        let window_handle = self.window_handle;
        cx.spawn(async move |this, cx| {
            let result = actor.set_custom_core_path(path.clone()).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::CustomCore);
                match result {
                    Ok(settings) => {
                        let display = settings
                            .custom_core_path
                            .as_ref()
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_default();
                        let _ = window_handle.update(cx, |_, window, app| {
                            input.update(app, |state, cx| {
                                state.set_value(display, window, cx);
                            });
                        });
                        this.refresh_resource_status_async(cx);
                        this.apply_status(
                            if clear {
                                "已恢复默认内核路径查找".to_owned()
                            } else {
                                "自定义内核路径已保存并重建内核后端".to_owned()
                            },
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Err(err) => {
                        let message = format!("设置自定义内核路径失败：{}", err.message);
                        this.custom_core_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_custom_core_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.local_busy.contains(&BusyOp::CustomCore);
        card()
            .v_flex()
            .w_full()
            .gap_3()
            .p_5()
            .child(section_heading("自定义内核路径", ""))
            .child(
                h_flex()
                    .w_full()
                    .items_end()
                    .gap_3()
                    .child(v_flex().flex_1().min_w_0().child(labeled_input(
                        &self.custom_core_input,
                        "custom-core-path-input",
                        "自定义内核路径",
                        520.,
                    )))
                    .child(
                        Button::new("apply-custom-core-path")
                            .primary()
                            .small()
                            .h_10()
                            .px_4()
                            .label(if busy {
                                "应用中…"
                            } else {
                                "应用内核路径"
                            })
                            .loading(busy)
                            .disabled(busy || !core_path_editable(self.snapshot.core.state))
                            .accessibility_label("应用自定义内核路径")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.apply_custom_core_path(false, cx);
                            })),
                    )
                    .child(
                        Button::new("clear-custom-core-path")
                            .secondary()
                            .small()
                            .h_10()
                            .px_4()
                            .label("恢复默认路径")
                            .disabled(busy || !core_path_editable(self.snapshot.core.state))
                            .accessibility_label("清除自定义内核路径恢复默认")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.apply_custom_core_path(true, cx);
                            })),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(match &self.snapshot.settings.custom_core_path {
                        Some(path) => format!("当前持久化自定义路径：{}", path.display()),
                        None => "当前未设置自定义路径，按默认顺序自动查找内核".to_owned(),
                    }),
            )
            .when_some(self.custom_core_error.clone(), |col, err| {
                col.child(
                    div()
                        .id("custom-core-inline-error")
                        .rounded_lg()
                        .bg(rgb(theme::colors().danger_soft))
                        .px_3()
                        .py_2()
                        .text_xs()
                        .text_color(rgb(theme::colors().danger))
                        .child(err),
                )
            })
            .into_any_element()
    }

    pub(crate) fn render_resource_status_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let status = &self.resource_status;
        let geoip = status
            .geodata
            .iter()
            .find(|item| item.name == "geoip.metadb")
            .or_else(|| status.geodata.first());
        let geosite = status
            .geodata
            .iter()
            .find(|item| item.name == "geosite.dat")
            .or_else(|| status.geodata.get(1));
        let geoip_present = geoip.is_some_and(|item| item.present);
        let geosite_present = geosite.is_some_and(|item| item.present);
        let geoip_detail = geoip.filter(|item| item.present).map_or_else(
            || "geoip.metadb 未找到".to_owned(),
            |item| format_bytes(item.bytes),
        );
        let geosite_detail = geosite.filter(|item| item.present).map_or_else(
            || "geosite.dat 未找到".to_owned(),
            |item| format_bytes(item.bytes),
        );
        let core_detail = if status.core_exists {
            format!("文件就绪（{}）", format_bytes(status.core_bytes))
        } else {
            "未找到或为空文件".to_owned()
        };
        let home_core_dir = self.app_home_dir.join("core");
        let logs_dir = self.app_home_dir.join("logs");

        card()
            .v_flex()
            .w_full()
            .gap_3()
            .p_5()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(section_heading("内核与 Geo 资源状态", ""))
                    .child(
                        Button::new("refresh-resource-status")
                            .secondary()
                            .small()
                            .h_9()
                            .label(if self.local_busy.contains(&BusyOp::ResourceCheck) {
                                "检查中…"
                            } else {
                                "重新检查资源"
                            })
                            .loading(self.local_busy.contains(&BusyOp::ResourceCheck))
                            .disabled(self.local_busy.contains(&BusyOp::ResourceCheck))
                            .accessibility_label("重新检查内核与资源文件状态")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.refresh_resource_status_async(cx);
                            })),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap_3()
                    .child(stat_card_accent(
                        "内核来源",
                        status.source_label.as_str(),
                        core_detail,
                        IconName::Cpu,
                        if status.core_exists {
                            theme::colors().cyan
                        } else {
                            theme::colors().danger
                        },
                        if status.core_exists {
                            theme::colors().cyan_soft
                        } else {
                            theme::colors().danger_soft
                        },
                    ))
                    .child(stat_card_accent(
                        "GeoIP 数据库",
                        if geoip_present { "已就绪" } else { "缺失" },
                        geoip_detail,
                        IconName::Globe,
                        if geoip_present {
                            theme::colors().accent_bright
                        } else {
                            theme::colors().warning
                        },
                        if geoip_present {
                            theme::colors().accent_soft
                        } else {
                            theme::colors().warning_soft
                        },
                    ))
                    .child(stat_card_accent(
                        "GeoSite 数据库",
                        if geosite_present {
                            "已就绪"
                        } else {
                            "可选/缺失"
                        },
                        geosite_detail,
                        IconName::HardDrive,
                        if geosite_present {
                            theme::colors().violet_bright
                        } else {
                            theme::colors().warning
                        },
                        if geosite_present {
                            theme::colors().violet_soft
                        } else {
                            theme::colors().warning_soft
                        },
                    )),
            )
            .child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(format!(
                        "当前内核文件：{} · 应用数据目录：{}",
                        status.resolved_core.display(),
                        self.app_home_dir.display()
                    )),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("open-core-data-dir")
                            .secondary()
                            .small()
                            .h_9()
                            .label("打开内核资源目录")
                            .accessibility_label("在资源管理器中打开内核资源目录")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_directory_in_explorer(home_core_dir.clone(), cx);
                            })),
                    )
                    .child(
                        Button::new("open-logs-dir")
                            .secondary()
                            .small()
                            .h_9()
                            .label("打开日志目录")
                            .accessibility_label("在资源管理器中打开日志目录")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_directory_in_explorer(logs_dir.clone(), cx);
                            })),
                    )
                    .child(
                        Button::new("open-app-home-dir")
                            .ghost()
                            .small()
                            .h_9()
                            .label("打开应用配置目录")
                            .accessibility_label("在资源管理器中打开应用配置目录")
                            .on_click(cx.listener(|this, _, _, cx| {
                                let dir = this.app_home_dir.clone();
                                this.open_directory_in_explorer(dir, cx);
                            })),
                    ),
            )
            .into_any_element()
    }

    fn open_directory_in_explorer(&mut self, dir: PathBuf, cx: &mut Context<Self>) {
        match gpui_proxy_platform::shell::open_directory(&dir) {
            Ok(()) => self.apply_status(
                format!("已请求资源管理器打开目录 {}", dir.display()),
                NotificationLevel::Info,
                cx,
            ),
            Err(err) => self.apply_status(
                format!("打开目录失败：{err}"),
                NotificationLevel::Warning,
                cx,
            ),
        }
    }

    pub(crate) fn request_url_confirmation(&mut self, cx: &mut Context<Self>) {
        let url = self.url_input.read(cx).value().trim().to_string();
        if let Err(error) = validate_subscription_url(&url) {
            self.subscription_error = Some(error.to_owned());
            self.apply_status(error.to_owned(), NotificationLevel::Error, cx);
            return;
        }
        self.request_import_url_via_actor(&url, false, cx);
    }

    pub fn request_external_import(&mut self, url: &str, cx: &mut Context<Self>) {
        self.request_import_url_via_actor(url, true, cx);
    }

    fn request_import_url_via_actor(&mut self, url: &str, external: bool, cx: &mut Context<Self>) {
        if self.local_busy.contains(&BusyOp::RequestUrlImport) {
            return;
        }
        self.local_busy.insert(BusyOp::RequestUrlImport);
        self.status = "正在校验导入地址并生成确认请求…".to_owned();
        self.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        let url = url.to_owned();
        cx.spawn(async move |this, cx| {
            let result = actor.request_import_url(&url).await;
            let _ = this.update(cx, |this, cx| {
                this.local_busy.remove(&BusyOp::RequestUrlImport);
                match result {
                    Ok(prompt) => {
                        this.deep_link_error = None;
                        this.apply_status(
                            format!(
                                "{}：等待确认后才下载（地址已脱敏为 {}）",
                                if external {
                                    "收到外部导入请求"
                                } else {
                                    "已生成确认导入请求"
                                },
                                prompt.url_display
                            ),
                            NotificationLevel::Info,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.deep_link_error = Some(err.message.clone());
                        this.apply_status(
                            format!("导入请求校验失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn confirm_deep_link_import_action(&mut self, cx: &mut Context<Self>) {
        if self.deep_link_busy {
            return;
        }
        let Some(prompt) = self.snapshot.deep_link.pending_import.clone() else {
            return;
        };
        let raw_name = self
            .deep_link_name_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let name = if raw_name.is_empty() {
            None
        } else {
            Some(raw_name)
        };
        let activate = self.deep_link_activate;
        self.deep_link_busy = true;
        self.deep_link_error = None;
        self.status = "正在按确认结果下载并导入订阅…".to_owned();
        self.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        let request_id = prompt.request_id;
        let name_input = self.deep_link_name_input.clone();
        let window_handle = self.window_handle;
        cx.spawn(async move |this, cx| {
            let result = actor
                .confirm_deep_link_import(&request_id, name, activate)
                .await;
            let _ = this.update(cx, |this, cx| {
                this.deep_link_busy = false;
                match result {
                    Ok(res) => {
                        let _ = window_handle.update(cx, |_, window, app| {
                            name_input.update(app, |state, cx| {
                                state.set_value(String::new(), window, cx);
                            });
                        });
                        this.apply_status(
                            format!(
                                "确认导入完成：「{}」导入 {} 个节点，跳过 {} 项",
                                res.name, res.imported_count, res.skipped_count
                            ),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.deep_link_error = Some(err.message.clone());
                        this.apply_status(
                            format!("确认导入失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn dismiss_deep_link_import_action(&mut self, cx: &mut Context<Self>) {
        if self.deep_link_busy {
            return;
        }
        let Some(prompt) = self.snapshot.deep_link.pending_import.clone() else {
            return;
        };
        self.deep_link_busy = true;
        self.status = "正在取消导入请求…".to_owned();
        cx.notify();
        let actor = self.actor.clone();
        let request_id = prompt.request_id;
        cx.spawn(async move |this, cx| {
            let result = actor.dismiss_deep_link_import(&request_id).await;
            let _ = this.update(cx, |this, cx| {
                this.deep_link_busy = false;
                match result {
                    Ok(()) => {
                        this.deep_link_error = None;
                        this.apply_status(
                            "已取消该导入请求，未下载任何内容".to_owned(),
                            NotificationLevel::Info,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.deep_link_error = Some(err.message.clone());
                        this.apply_status(
                            format!("取消导入请求失败：{}", err.message),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_deep_link_confirm_dialog(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(prompt) = &self.snapshot.deep_link.pending_import else {
            return div().into_any_element();
        };
        div()
            .id("deep-link-modal-backdrop")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .occlude()
            .bg(rgba(theme::colors().modal_backdrop))
            .flex()
            .items_center()
            .justify_center()
            .on_key_down({
                let weak = self.self_weak.clone();
                move |event: &KeyDownEvent, _, app| {
                    if event.keystroke.key.eq_ignore_ascii_case("escape") {
                        app.stop_propagation();
                        let _ = weak.update(app, |this, cx| {
                            this.dismiss_deep_link_import_action(cx);
                        });
                    }
                }
            })
            .child(
                card()
                    .id("deep-link-confirm-dialog")
                    .role(Role::AlertDialog)
                    .aria_label(format!("确认导入外部订阅 {}", prompt.url_display))
                    .v_flex()
                    .w(px(540.))
                    .gap_4()
                    .p_6()
                    .bg(rgb(theme::colors().surface_elevated))
                    .border_color(rgb(theme::colors().cyan))
                    .shadow_lg()
                    .child(section_heading(
                        "确认导入外部订阅？",
                        "外部深链或二次实例请求不会自动下载。请核对目标主机后确认或取消。",
                    ))
                    .child(
                        v_flex()
                            .w_full()
                            .gap_1p5()
                            .rounded_lg()
                            .bg(rgb(theme::colors().surface_subtle))
                            .p_3()
                            .child(label_caption("目标地址（已脱敏）"))
                            .child(
                                div()
                                    .id("deep-link-url-display")
                                    .text_sm()
                                    .font_medium()
                                    .text_color(rgb(theme::colors().text))
                                    .child(prompt.url_display.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("路径、查询参数与令牌不会展示或写入界面日志"),
                            ),
                    )
                    .child(
                        v_flex()
                            .w_full()
                            .gap_1p5()
                            .child(label_caption("订阅名称（可选）"))
                            .child(
                                Input::new(&self.deep_link_name_input)
                                    .id("deep-link-name-input")
                                    .aria_label("确认导入订阅名称")
                                    .accessibility_id("deep-link-name-input")
                                    .disabled(self.deep_link_busy)
                                    .h(px(40.)),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(theme::colors().text))
                                    .child("导入后立即启用"),
                            )
                            .child(
                                Switch::new("deep-link-activate-switch")
                                    .checked(self.deep_link_activate)
                                    .small()
                                    .color(rgb(theme::colors().accent))
                                    .disabled(self.deep_link_busy)
                                    .accessibility_label("确认导入后立即启用订阅")
                                    .on_click(cx.listener(|this, checked, _, cx| {
                                        this.deep_link_activate = *checked;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .when_some(self.deep_link_error.clone(), |col, error| {
                        col.child(
                            div()
                                .id("deep-link-error-text")
                                .rounded_lg()
                                .bg(rgb(theme::colors().danger_soft))
                                .px_3()
                                .py_2()
                                .text_sm()
                                .text_color(rgb(theme::colors().danger))
                                .child(error),
                        )
                    })
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("dismiss-deep-link-import")
                                    .secondary()
                                    .h_10()
                                    .px_4()
                                    .label("取消导入")
                                    .accessibility_label("取消外部订阅导入")
                                    .disabled(self.deep_link_busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.dismiss_deep_link_import_action(cx);
                                    })),
                            )
                            .child(
                                Button::new("confirm-deep-link-import")
                                    .primary()
                                    .h_10()
                                    .px_5()
                                    .label(if self.deep_link_busy {
                                        "处理中…"
                                    } else {
                                        "确认并导入"
                                    })
                                    .loading(self.deep_link_busy)
                                    .accessibility_label("确认并导入外部订阅")
                                    .disabled(self.deep_link_busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.confirm_deep_link_import_action(cx);
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }
}
