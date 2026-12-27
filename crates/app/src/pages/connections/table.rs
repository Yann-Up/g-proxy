use std::sync::Arc;

use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::theme;

use crate::components::feedback::empty_state_box;
use crate::components::table::cell_text;
use crate::components::table::header_cell;
use crate::components::table::sum_col_widths;
use crate::components::table::table_card;
use crate::components::table::table_header_row;
use crate::pages::connections::model::ConnectionSort;
use crate::pages::connections::model::connection_chains;
use crate::pages::connections::model::connection_process;
use crate::pages::connections::model::connection_rule;
use crate::state::AppView;
use crate::state::PendingClose;
use crate::state::formatting::format_bytes;

pub(crate) const CONN_COL_WIDTHS: [f32; 8] = [265., 76., 135., 155., 155., 100., 100., 164.];

pub(crate) const CONN_TABLE_WIDTH: f32 = sum_col_widths(&CONN_COL_WIDTHS) + 24.0;

pub(crate) const CONN_ROW_H: f32 = 44.0;

pub(crate) const CONN_TABLE_H: f32 = 440.0;

impl AppView {
    pub(crate) fn render_connections_table(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut card_el = table_card();
        if let Some(target) = &self.connections.confirm_close_target {
            let prompt_text = match target {
                PendingClose::Connection(id) => {
                    let target_label = self
                        .connections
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
                                    .label(if self.connections.close_all_busy {
                                        "正在关闭…"
                                    } else {
                                        "确认关闭"
                                    })
                                    .loading(self.connections.close_all_busy)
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
                                    .disabled(self.connections.close_all_busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.connections.confirm_close_target = None;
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
            if self.connections.conn_sort == sort {
                format!(
                    "{label} {}",
                    if self.connections.conn_sort_asc {
                        "↑"
                    } else {
                        "↓"
                    }
                )
            } else {
                label.to_owned()
            }
        })
        .collect();

        let mut header = table_header_row();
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

        if self.connections.conn_filtered_cache.is_empty() {
            let empty_text = if !self.snapshot.core.is_running() {
                "内核未运行。启动内核并建立代理连接后，此处显示真实活动连接。".to_owned()
            } else if self.snapshot.connections.connections.is_empty() {
                format!("当前暂无活动连接（总数 {total}）。通过代理发起网络请求后可在此查看。")
            } else {
                "当前过滤条件下没有匹配的连接，可清空搜索或切换网络筛选。".to_owned()
            };
            card_el = card_el.child(empty_state_box().px_6().child(empty_text));
            return card_el.into_any_element();
        }

        let rows = self.connections.conn_rows_cache.clone();
        let indices = self.connections.conn_filtered_cache.clone();
        let selected_id = self.connections.selected_connection_id.clone();
        let closing_ids = self.connections.closing_connection_ids.clone();
        let weak = self.self_weak.clone();

        let list = uniform_list(
            "connections-uniform-list",
            self.connections.conn_filtered_cache.len(),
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
                                    h_flex()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            Button::new(format!("conn-detail-btn-{id}"))
                                                .ghost()
                                                .small()
                                                .h_8()
                                                .label("详情")
                                                .accessibility_label(format!(
                                                    "查看连接 {target} 的详情"
                                                ))
                                                .on_click({
                                                    let detail_weak = weak.clone();
                                                    let detail_id = id.clone();
                                                    move |_, _, app| {
                                                        let _ =
                                                            detail_weak.update(app, |this, cx| {
                                                                this.open_connection_detail(
                                                                    detail_id.clone(),
                                                                    cx,
                                                                );
                                                            });
                                                    }
                                                }),
                                        )
                                        .child(
                                            Button::new(format!("close-conn-btn-{id}"))
                                                .ghost()
                                                .small()
                                                .h_8()
                                                .label(if is_closing {
                                                    "关闭中…"
                                                } else {
                                                    "关闭"
                                                })
                                                .loading(is_closing)
                                                .accessibility_label(format!("关闭连接 {target}"))
                                                .on_click(move |_, _, app| {
                                                    let _ = close_weak.update(app, |this, cx| {
                                                        this.connections.confirm_close_target =
                                                            Some(PendingClose::Connection(
                                                                id_for_close.clone(),
                                                            ));
                                                        cx.notify();
                                                    });
                                                }),
                                        ),
                                ),
                            ),
                    );
                }
                items
            },
        )
        .w_full()
        .h_full()
        .track_scroll(&self.connections.conn_table_scroll);

        card_el = card_el.child(
            div()
                .id("connections-table-accessible")
                .role(Role::Table)
                .aria_label(format!(
                    "实时连接表格，共 {total} 条连接，当前显示 {} 条；点击行或详情按钮打开连接详情抽屉",
                    self.connections.conn_filtered_cache.len()
                ))
                .w_full()
                .min_w_0()
                .child(
                    div()
                        .id("connections-table-hscroll")
                        .w_full()
                        .min_w_0()
                        .overflow_x_scroll()
                        .track_scroll(&self.connections.conn_h_scroll)
                        .horizontal_scrollbar(&self.connections.conn_h_scroll)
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

    pub(crate) fn confirm_close_connections(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.connections.confirm_close_target.take() else {
            return;
        };
        let actor = self.actor.clone();
        let expect_gen = self.snapshot.core.core_generation.clone();
        match target {
            PendingClose::Connection(id) => {
                if self.connections.closing_connection_ids.contains(&id) {
                    return;
                }
                self.connections.closing_connection_ids.insert(id.clone());
                self.shell.status =
                    format!("正在关闭连接 {}…", id.chars().take(12).collect::<String>());
                self.shell.status_level = NotificationLevel::Info;
                cx.notify();
                cx.spawn(async move |this, cx| {
                    let result = actor.close_connection(&id).await;
                    let refreshed = actor.refresh_connections().await.ok();
                    let _ = this.update(cx, |this, cx| {
                        this.connections.closing_connection_ids.remove(&id);
                        if let Some(snap) = refreshed
                            && snap.core_generation == expect_gen
                            && this.snapshot.connections != snap
                        {
                            this.connections.conn_rows_cache = Arc::new(snap.connections.clone());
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
                if self.connections.close_all_busy {
                    return;
                }
                self.connections.close_all_busy = true;
                self.shell.status = "正在关闭当前实例全部连接…".to_owned();
                self.shell.status_level = NotificationLevel::Info;
                cx.notify();
                cx.spawn(async move |this, cx| {
                    let result = actor.close_all_connections().await;
                    let refreshed = actor.refresh_connections().await.ok();
                    let _ = this.update(cx, |this, cx| {
                        this.connections.close_all_busy = false;
                        if let Some(snap) = refreshed
                            && snap.core_generation == expect_gen
                            && this.snapshot.connections != snap
                        {
                            this.connections.conn_rows_cache = Arc::new(snap.connections.clone());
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
}
