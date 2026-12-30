pub(crate) mod delay;
pub(crate) mod model;
pub(crate) mod node_grid;
pub(crate) mod overview;
pub(crate) mod providers;

use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::Input;
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{ActorPhase, NotificationLevel, ProxyGroupSnapshot, ProxyMode};

use crate::theme;

use crate::components::controls::segmented_filter_button;
use crate::components::core_state_label;
use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::components::primitives::section_heading;
use crate::state::AppView;
use crate::state::CoreAction;
use crate::state::NodeDelayFilter;
use crate::state::busy::BusyOp;
use crate::state::formatting::mode_label;

impl AppView {
    pub(crate) fn cx_notify_search(&mut self, cx: &mut Context<Self>) {
        cx.notify();
    }

    pub(crate) fn run_core_action(&mut self, action: CoreAction, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::Core)
            || self.busy.ops.contains(&BusyOp::RecoverStartup)
            || self.snapshot.phase != ActorPhase::Ready
        {
            return;
        }
        if self.snapshot.host_switch.is_some() || self.snapshot.tun.switching {
            self.apply_status(
                "TUN 宿主切换尚未完成，已暂时锁定普通内核启停；请等待切换结束或点击「重试切换 / 对账」"
                    .to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        self.busy.ops.insert(BusyOp::Core);
        self.proxies.pending_core_action = Some(action);
        self.shell.action_error = None;
        let loading = match action {
            CoreAction::Start => "正在启动 Mihomo 内核…",
            CoreAction::Stop => "正在停止 Mihomo 内核…",
            CoreAction::Restart => "正在重启 Mihomo 内核…",
            CoreAction::Recover => "正在恢复 Mihomo 内核…",
        };
        self.shell.status = loading.to_owned();
        self.shell.status_level = NotificationLevel::Info;
        self.tray.update_state(
            &self.snapshot,
            true,
            self.busy.ops.contains(&BusyOp::Sysproxy),
            self.busy.ops.contains(&BusyOp::TunSwitch),
        );
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = match action {
                CoreAction::Start => actor.start_core().await,
                CoreAction::Stop => actor.stop_core().await,
                CoreAction::Restart => actor.restart_core().await,
                CoreAction::Recover => actor.recover_core().await,
            };
            let _ = this.update(cx, |this, cx| {
                this.clear_pending_core();
                match result {
                    Ok(status) => {
                        let message =
                            format!("内核操作完成：当前状态 {}", core_state_label(status.state));
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("内核操作失败：{}", err.message);
                        this.shell.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub fn toggle_core(&mut self, cx: &mut Context<Self>) {
        let action = if self.snapshot.core.is_running() {
            CoreAction::Stop
        } else {
            CoreAction::Start
        };
        self.run_core_action(action, cx);
    }

    pub(crate) fn set_proxy_mode_from_tray(&mut self, mode: ProxyMode, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::Mode)
            || self.snapshot.phase != ActorPhase::Ready
            || mode == self.snapshot.settings.mode
        {
            return;
        }
        self.set_proxy_mode(mode, cx);
    }

    pub(crate) fn set_proxy_mode(&mut self, mode: ProxyMode, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::Mode) || mode == self.snapshot.settings.mode {
            return;
        }
        self.busy.ops.insert(BusyOp::Mode);
        self.proxies.pending_mode = Some(mode);
        self.shell.status = format!("正在切换为{}模式…", mode_label(mode));
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_mode(mode).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::Mode);
                this.proxies.pending_mode = None;
                match result {
                    Ok(()) => this.apply_status(
                        format!("已切换为{}模式", mode_label(mode)),
                        NotificationLevel::Success,
                        cx,
                    ),
                    Err(err) => {
                        let message = format!("模式切换失败：{}", err.message);
                        this.shell.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn select_proxy_node(&mut self, group: &str, node: &str, cx: &mut Context<Self>) {
        let submission = self
            .actor
            .submit_select_node(group.to_string(), node.to_string());
        let seq = submission.selection_seq.unwrap_or(0);
        self.proxies.selection_state.begin(
            group,
            seq,
            node,
            self.snapshot.proxies.core_generation.clone(),
        );
        self.shell.status = format!("正在切换 {group} 到 {node}…");
        self.shell.status_level = NotificationLevel::Info;
        self.shell.action_error = self.proxies.selection_state.action_error.clone();
        cx.notify();

        let group = group.to_string();
        let node = node.to_string();
        cx.spawn(async move |this, cx| {
            let completion = submission.await;
            let _ = this.update(cx, |this, cx| {
                let current_generation = this.snapshot.proxies.core_generation.clone();
                if let Some(notice) = this.proxies.selection_state.complete(
                    &group,
                    seq,
                    &current_generation,
                    &node,
                    completion.result,
                ) {
                    this.shell.action_error = notice.action_error;
                    this.apply_status(notice.status, notice.level, cx);
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_proxies(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(self.render_overview(cx))
            .child(self.render_core_controls(cx))
            .child(self.render_tun_service_card(cx))
            .child(self.render_mode_bar(cx))
            .child(self.render_nodes(cx))
            .child(self.render_proxy_providers(cx))
            .into_any_element()
    }

    pub(crate) fn render_nodes(&self, cx: &mut Context<Self>) -> AnyElement {
        let groups = &self.snapshot.proxies.groups;
        let any_probe_busy = self.any_delay_probe_busy();
        let (active_probe_url, _) = self.effective_probe_target();
        let probe_target_label = format!(
            "目标：{} · {}s",
            crate::pages::settings::test_url_display_label(&active_probe_url),
            (self.snapshot.settings.test_timeout_ms + 500) / 1000
        );
        let group_header = h_flex()
            .w_full()
            .min_w_0()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_x_3()
            .gap_y_2()
            .child(
                h_flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap_2p5()
                    .child(section_heading("代理节点", ""))
                    .child(pill(
                        format!("{} 组", groups.len()),
                        theme::colors().cyan_soft,
                        theme::colors().cyan_text,
                    ))
                    .child(
                        Button::new("toggle-probe-target-picker")
                            .ghost()
                            .small()
                            .h_8()
                            .px_2p5()
                            .label(probe_target_label)
                            .selected(self.proxies.probe_target_picker_open)
                            .accessibility_label("切换测速目标预设")
                            .tooltip("点击展开/收起测速目标快捷切换（支持 AI API 探测与状态码校验）")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.proxies.probe_target_picker_open =
                                    !this.proxies.probe_target_picker_open;
                                cx.notify();
                            })),
                    ),
            )
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .flex_wrap()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .when_some(self.render_delay_probe_progress(cx), |row, badge| {
                        row.child(badge)
                    })
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("probe-selected-group")
                                    .secondary()
                                    .small()
                                    .h_10()
                                    .px_4()
                                    .label(
                                        if self
                                            .selected_group_name()
                                            .is_some_and(|name| self.group_delay_busy(name))
                                        {
                                            "当前组测速中…"
                                        } else {
                                            "当前组测速"
                                        },
                                    )
                                    .icon(Icon::new(IconName::RefreshCw).size_4())
                                    .loading(
                                        self.selected_group_name()
                                            .is_some_and(|name| self.group_delay_busy(name)),
                                    )
                                    .disabled(
                                        self.selected_group_name().is_none() || any_probe_busy,
                                    )
                                    .accessibility_label("测试当前策略组节点延迟")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(group) = this.selected_group_name() {
                                            let group = group.to_owned();
                                            this.test_group_delay(group, cx);
                                        }
                                    })),
                            )
                            .when_some(
                                self.selected_group_name()
                                    .and_then(|name| self.snapshot.proxies.find_group(name))
                                    .map(|group| {
                                        (
                                            group.name.clone(),
                                            crate::pages::proxies::delay::timed_out_node_names(
                                                group,
                                            )
                                            .len(),
                                        )
                                    })
                                    .filter(|(_, count)| *count > 0),
                                |row, (group_name, timeout_count)| {
                                    row.child(
                                        Button::new("probe-timeout-nodes")
                                            .outline()
                                            .small()
                                            .h_10()
                                            .px_3()
                                            .label(format!("重测超时 ({timeout_count})"))
                                            .disabled(any_probe_busy)
                                            .accessibility_label(format!(
                                                "并发重新测试当前策略组中 {timeout_count} 个超时节点"
                                            ))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.test_group_timeout_nodes(
                                                    group_name.clone(),
                                                    cx,
                                                );
                                            })),
                                    )
                                },
                            )
                            .child(
                                Button::new("probe-nodes")
                                    .primary()
                                    .small()
                                    .h_10()
                                    .px_4()
                                    .label(if self.proxies.testing_all {
                                        "全部测速中…"
                                    } else {
                                        "全部测速"
                                    })
                                    .icon(Icon::new(IconName::RefreshCw).size_4())
                                    .loading(self.proxies.testing_all)
                                    .disabled(
                                        self.snapshot.proxies.groups.is_empty() || any_probe_busy,
                                    )
                                    .accessibility_label("去重并发测试全部策略组节点延迟")
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.test_all_delays(cx)),
                                    ),
                            ),
                    ),
            );

        let group_tabs =
            h_flex()
                .w_full()
                .gap_2()
                .flex_wrap()
                .children(groups.iter().enumerate().map(|(index, group)| {
                    let selected = self.selected_group_name() == Some(group.name.as_str());
                    let group_name = group.name.clone();
                    let button = Button::new(format!("proxy-group-{index}"))
                        .small()
                        .h_9()
                        .px_3()
                        .label(format!("{} ({})", group.name, group.nodes.len()))
                        .selected(selected)
                        .aria_selected(selected)
                        .accessibility_label(format!(
                            "选择策略组 {}，类型 {}，共 {} 个节点",
                            group.name,
                            group.group_type,
                            group.nodes.len()
                        ))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.proxies.selected_group = Some(group_name.clone());
                            this.proxies.filter = NodeDelayFilter::All;
                            this.proxies.locate_anchor = None;
                            this.shell.status = format!("已切换到策略组「{group_name}」");
                            this.shell.status_level = NotificationLevel::Info;
                            cx.notify();
                        }));
                    if selected {
                        button.primary()
                    } else {
                        button.secondary()
                    }
                }));

        let mut body = v_flex().w_full().gap_4().child(group_header);
        if self.proxies.probe_target_picker_open {
            body = body.child(self.render_probe_target_picker(cx));
        }
        if groups.is_empty() {
            body = body.child(
                card()
                    .v_flex()
                    .w_full()
                    .items_center()
                    .gap_3()
                    .py_12()
                    .child(
                        div()
                            .text_base()
                            .font_medium()
                            .text_color(rgb(theme::colors().text))
                            .child("暂无实时策略组数据"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("请先在「订阅」页导入配置并启动内核"),
                    ),
            );
            return body.into_any_element();
        }

        body = body
            .child(group_tabs)
            .child(self.render_group_filter_bar(cx))
            .child(self.render_node_grid(cx));
        body.into_any_element()
    }

    pub(crate) fn render_group_filter_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        let (total, visible) = self.selected_group_snapshot().map_or((0, 0), |group| {
            (group.nodes.len(), self.proxies.node_visible_indices.len())
        });
        let fastest_candidate = self.selected_group_snapshot().and_then(|group| {
            if group.group_type != "Selector" {
                return None;
            }
            let (fastest_name, fastest_ms) = model::fastest_available_node(group)?;
            let current_selected = self.display_selected_node(group);
            if current_selected == Some(fastest_name) {
                return None;
            }
            Some((group.name.clone(), fastest_name.to_owned(), fastest_ms))
        });

        card()
            .v_flex()
            .w_full()
            .px_4()
            .py_3()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div().w(px(340.)).child(
                            Input::new(&self.proxies.search_input)
                                .id("node-search-input")
                                .aria_label("搜索节点")
                                .accessibility_id("node-search-input")
                                .cleanable(true)
                                .h(px(36.)),
                        ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(format!("显示 {visible} / {total} 个节点")),
                            )
                            .child(h_flex().gap_2().children(
                                NodeDelayFilter::ALL.into_iter().map(|filter| {
                                    let selected = self.proxies.filter == filter;
                                    segmented_filter_button(
                                        ("node-filter", filter as usize),
                                        filter.label(),
                                        format!("筛选节点：{}", filter.label()),
                                        selected,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.proxies.filter = filter;
                                            cx.notify();
                                        },
                                    ))
                                }),
                            )),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("排序"),
                            )
                            .children(model::ProxySortOrder::ALL.into_iter().map(|order| {
                                let selected = self.proxies.sort_order == order;
                                segmented_filter_button(
                                    ("node-sort-order", order as usize),
                                    order.label(),
                                    format!("切换节点排序为：{}", order.label()),
                                    selected,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.proxies.sort_order = order;
                                        cx.notify();
                                    },
                                ))
                            })),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                segmented_filter_button(
                                    "node-hide-timeout",
                                    if self.proxies.hide_timeout {
                                        "隐藏超时：开"
                                    } else {
                                        "隐藏超时：关"
                                    },
                                    "切换隐藏测速超时节点（未测速节点不受影响）",
                                    self.proxies.hide_timeout,
                                )
                                .tooltip("隐藏已测速但超时的节点（未测速节点不受影响）")
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.proxies.hide_timeout = !this.proxies.hide_timeout;
                                        cx.notify();
                                    },
                                )),
                            )
                            .when_some(
                                fastest_candidate,
                                |row, (group_name, node_name, delay_ms)| {
                                    row.child(
                                        Button::new("select-fastest-node")
                                            .secondary()
                                            .small()
                                            .h_9()
                                            .px_3()
                                            .label(format!("选最快 ({delay_ms} ms)"))
                                            .icon(Icon::new(IconName::Zap).size_4())
                                            .accessibility_label(format!(
                                                "切换到当前策略组延迟最低节点 {node_name}（{delay_ms} 毫秒）"
                                            ))
                                            .tooltip(format!(
                                                "一键切换到延迟最低节点「{node_name}」（{delay_ms} ms）"
                                            ))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.select_proxy_node(&group_name, &node_name, cx);
                                            })),
                                    )
                                },
                            )
                            .child(
                                Button::new("locate-selected-node")
                                    .secondary()
                                    .small()
                                    .h_9()
                                    .px_3()
                                    .label("定位选中节点")
                                    .icon(Icon::new(IconName::Search).size_4())
                                    .disabled(self.snapshot.proxies.groups.is_empty())
                                    .accessibility_label("定位当前选中节点并滚动到其位置")
                                    .tooltip(
                                        "滚动到当前策略组的选中节点；若被筛选隐藏则先清除筛选条件",
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.locate_selected_node_action(cx);
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }

    pub(crate) fn locate_selected_node_action(&mut self, cx: &mut Context<Self>) {
        let search_lower = self
            .proxies
            .search_input
            .read(cx)
            .value()
            .trim()
            .to_lowercase();
        let current_group = self.selected_group_name().map(str::to_owned);
        let plan = match model::plan_locate_selected_node(
            &self.snapshot.proxies.groups,
            current_group.as_deref(),
            self.proxies.filter,
            self.proxies.hide_timeout,
            &search_lower,
        ) {
            Ok(plan) => plan,
            Err(message) => {
                self.apply_status(message.to_owned(), NotificationLevel::Info, cx);
                return;
            }
        };

        self.proxies.selected_group = Some(plan.group_name.clone());
        if plan.reveal_by_clearing_filters {
            self.proxies.filter = NodeDelayFilter::All;
            self.proxies.hide_timeout = false;
            let search_input = self.proxies.search_input.clone();
            let _ = self.window_handle.update(cx, |_, window, app| {
                search_input.update(app, |state, cx| state.set_value("", window, cx));
            });
        }
        self.refresh_node_filter_cache_if_needed(cx);

        let anchor = ScrollAnchor::for_handle(self.shell.main_scroll_handle.clone());
        self.proxies.locate_anchor = Some((
            plan.group_name.clone(),
            plan.node_name.clone(),
            anchor.clone(),
        ));
        let message = if plan.reveal_by_clearing_filters {
            format!("已清除隐藏筛选条件并定位到选中节点「{}」", plan.node_name)
        } else {
            format!(
                "已定位到当前选中节点「{}」（{}）",
                plan.node_name, plan.group_name
            )
        };
        self.apply_status(message, NotificationLevel::Success, cx);

        let _ = self.window_handle.update(cx, move |_, window, _| {
            window.on_next_frame(move |window, app| {
                anchor.scroll_to(window, app);
            });
        });
    }

    pub(crate) fn refresh_node_filter_cache_if_needed(&mut self, cx: &App) {
        let query = self
            .proxies
            .search_input
            .read(cx)
            .value()
            .trim()
            .to_lowercase();
        let group_name = self.selected_group_name().map(str::to_owned);
        if let Some(cached_proxies) = &self.proxies.node_cache_proxies
            && Arc::ptr_eq(cached_proxies, &self.snapshot.proxies)
            && self.proxies.node_cache_group == group_name
            && self.proxies.node_cache_filter == self.proxies.filter
            && self.proxies.node_cache_sort == self.proxies.sort_order
            && self.proxies.node_cache_hide_timeout == self.proxies.hide_timeout
            && self.proxies.node_cache_query == query
        {
            return;
        }
        let indices = self
            .selected_group_snapshot()
            .map(|group| {
                model::visible_node_indices(
                    group,
                    &query,
                    self.proxies.filter,
                    self.proxies.hide_timeout,
                    self.proxies.sort_order,
                )
            })
            .unwrap_or_default();
        self.proxies.node_visible_indices = Arc::new(indices);
        self.proxies.node_cache_proxies = Some(Arc::clone(&self.snapshot.proxies));
        self.proxies.node_cache_group = group_name;
        self.proxies.node_cache_filter = self.proxies.filter;
        self.proxies.node_cache_sort = self.proxies.sort_order;
        self.proxies.node_cache_hide_timeout = self.proxies.hide_timeout;
        self.proxies.node_cache_query = query;
    }

    pub(crate) fn selected_group_name(&self) -> Option<&str> {
        self.proxies.selected_group.as_deref().or_else(|| {
            self.snapshot
                .proxies
                .groups
                .first()
                .map(|group| group.name.as_str())
        })
    }

    pub(crate) fn selected_group_snapshot(&self) -> Option<&ProxyGroupSnapshot> {
        self.selected_group_name()
            .and_then(|name| self.snapshot.proxies.find_group(name))
    }

    pub(crate) fn display_selected_node<'a>(
        &'a self,
        group: &'a ProxyGroupSnapshot,
    ) -> Option<&'a str> {
        self.proxies
            .selection_state
            .display_selected(group, &self.snapshot.proxies.core_generation)
    }
}
