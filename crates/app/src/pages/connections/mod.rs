pub(crate) mod detail;
pub(crate) mod model;
pub(crate) mod table;
pub(crate) mod traffic_chart;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::Input;
use gpui_kit::component::{Disableable as _, Icon, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::theme;

use crate::components::controls::segmented_filter_button;
use crate::components::feedback::error_box;
use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::components::primitives::stat_card_accent;
use crate::i18n;
use crate::pages::connections::model::{
    ConnectionNetworkFilter, format_rate, manual_ingress_hint_needed, polling_context_note,
    polling_status_label,
};
use crate::state::AppView;
use crate::state::PendingClose;
use crate::state::busy::BusyOp;
use crate::state::formatting::format_bytes;

impl AppView {
    pub(crate) fn render_connections(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let conns = &self.snapshot.connections;
        let stats = &self.connections.traffic_stats_cache;
        let loaded = conns.connections.len();
        let filtered = self.connections.conn_filtered_cache.len();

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

        let lang = i18n::current_language();
        let polling_label = polling_status_label(
            self.snapshot.visibility.connection_polling,
            self.snapshot.visibility.polls_completed,
            lang,
        );
        let context_note = polling_context_note(
            self.lifecycle.window_visible,
            filtered,
            loaded,
            manual_ingress_hint_needed(
                self.snapshot.system_proxy.enabled,
                crate::tun::presentation::tun_switch_checked(&self.snapshot),
            ),
            lang,
        );

        let network_buttons = ConnectionNetworkFilter::ALL.into_iter().map(|filter| {
            let selected = self.connections.conn_network_filter == filter;
            segmented_filter_button(
                ("conn-net-filter", filter as usize),
                filter.label(),
                format!("连接网络筛选 {}", filter.label()),
                selected,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.connections.conn_network_filter = filter;
                this.rebuild_connection_cache();
                cx.notify();
            }))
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
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .flex_wrap()
                                .items_center()
                                .gap_3()
                                .child(
                                    div().flex_1().min_w_0().max_w(px(380.)).child(
                                        Input::new(&self.connections.conn_search_input)
                                            .id("conn-search-input")
                                            .aria_label("过滤连接")
                                            .accessibility_id("conn-search-input")
                                            .cleanable(true)
                                            .h(px(36.)),
                                    ),
                                )
                                .child(
                                    div().w(px(250.)).flex_shrink_0().child(
                                        Input::new(&self.connections.conn_process_input)
                                            .id("conn-process-filter-input")
                                            .aria_label("按进程名过滤连接")
                                            .accessibility_id("conn-process-filter-input")
                                            .cleanable(true)
                                            .h(px(36.)),
                                    ),
                                ),
                        )
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    segmented_filter_button(
                                        "conn-ai-terminal-filter",
                                        "仅看终端 / AI",
                                        "仅显示终端与 AI Agent 相关进程的连接",
                                        self.connections.conn_ai_terminal_only,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.connections.conn_ai_terminal_only =
                                                !this.connections.conn_ai_terminal_only;
                                            this.rebuild_connection_cache();
                                            cx.notify();
                                        },
                                    )),
                                )
                                .children(network_buttons)
                                .child(
                                    Button::new("refresh-connections")
                                        .secondary()
                                        .small()
                                        .h_9()
                                        .label(
                                            if self.busy.ops.contains(&BusyOp::FetchConnections) {
                                                "刷新中…"
                                            } else {
                                                "立即刷新"
                                            },
                                        )
                                        .icon(Icon::new(IconName::RefreshCw).size_4())
                                        .loading(self.busy.ops.contains(&BusyOp::FetchConnections))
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
                                .flex_1()
                                .min_w_0()
                                .flex_wrap()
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
                                        .child(context_note),
                                ),
                        )
                        .child(
                            h_flex()
                                .flex_shrink_0()
                                .items_center()
                                .gap_2()
                                .child(
                                    Button::new("close-selected-connection")
                                        .secondary()
                                        .small()
                                        .h_9()
                                        .label("关闭选中连接")
                                        .disabled(
                                            self.connections.selected_connection_id.is_none()
                                                || !self.snapshot.core.is_running(),
                                        )
                                        .accessibility_label("请求关闭当前选中的连接")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if let Some(id) =
                                                this.connections.selected_connection_id.clone()
                                            {
                                                this.connections.confirm_close_target =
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
                                            this.connections.confirm_close_target =
                                                Some(PendingClose::All);
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
                .when_some(conns.last_error.clone(), |col, err| {
                    col.child(
                        error_box()
                            .w_full()
                            .text_xs()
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
        if let Some(drawer) = self.render_connection_detail_drawer(cx) {
            root = root.child(drawer);
        }
        root.into_any_element()
    }

    pub(crate) fn refresh_connections_now(&mut self, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::FetchConnections) {
            return;
        }
        self.busy.ops.insert(BusyOp::FetchConnections);
        self.shell.status = "正在获取最新连接列表…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        let expect_gen = self.snapshot.core.core_generation.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.refresh_connections().await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::FetchConnections);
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
}
