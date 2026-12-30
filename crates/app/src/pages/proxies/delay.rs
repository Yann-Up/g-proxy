use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Icon, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{NotificationLevel, ProxyGroupSnapshot};

use crate::components::primitives::{accent_gradient, dot};
use crate::pages::proxies::model::{
    collect_all_probe_nodes, collect_group_probe_nodes, is_timeout_node,
};
use crate::pages::settings::{
    TEST_URL_PRESETS, expected_status_for_test_url, test_url_display_label,
};
use crate::state::busy::BusyOp;
use crate::state::{AppView, DelayProbeProgress};
use crate::theme;

pub(crate) fn timed_out_node_names(group: &ProxyGroupSnapshot) -> Vec<String> {
    group
        .nodes
        .iter()
        .filter(|node| is_timeout_node(node))
        .map(|node| node.name.clone())
        .collect()
}

impl AppView {
    pub(crate) fn effective_probe_target(&self) -> (String, Option<&'static str>) {
        let url = self
            .proxies
            .probe_target_override
            .clone()
            .unwrap_or_else(|| self.snapshot.settings.test_url.clone());
        let expected = expected_status_for_test_url(&url);
        (url, expected)
    }

    pub(crate) fn any_delay_probe_busy(&self) -> bool {
        self.proxies.testing_all
            || self.snapshot.busy.delay_probe.is_some()
            || !self.snapshot.busy.testing_groups.is_empty()
            || self
                .busy
                .ops
                .iter()
                .any(|op| matches!(op, BusyOp::GroupDelay(_)))
    }

    pub(crate) fn render_delay_probe_progress(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if let Some(live) = self.snapshot.busy.delay_probe.as_ref() {
            let ratio = if live.total == 0 {
                0.15
            } else {
                (live.finished as f32 / live.total as f32).clamp(0.06, 1.0)
            };
            let count_text = if live.is_group_probe {
                format!("测速中 · {} ({})", live.label, live.total)
            } else {
                format!(
                    "{} / {} 节点 · {} 可用",
                    live.finished, live.total, live.available
                )
            };
            let target_hint = live
                .current_target
                .as_deref()
                .filter(|t| !t.is_empty() && !live.is_group_probe);
            return Some(
                h_flex()
                    .min_w_0()
                    .max_w(px(420.))
                    .h_10()
                    .overflow_hidden()
                    .items_center()
                    .gap_2()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgba(theme::colors().cyan_border_soft))
                    .bg(rgb(theme::colors().surface_subtle))
                    .pl_3()
                    .pr_1p5()
                    .child(dot(theme::colors().cyan))
                    .when(!live.is_group_probe, |row| {
                        row.child(
                            div()
                                .w(px(52.))
                                .h(px(5.))
                                .flex_shrink_0()
                                .rounded_full()
                                .bg(rgb(theme::colors().surface))
                                .border_1()
                                .border_color(rgb(theme::colors().border))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .h_full()
                                        .w(relative(ratio))
                                        .rounded_full()
                                        .bg(accent_gradient(90.)),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .text_xs()
                            .font_semibold()
                            .text_color(rgb(theme::colors().cyan_text))
                            .child(count_text),
                    )
                    .when_some(target_hint, |row, target| {
                        row.child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_xs()
                                .text_color(rgb(theme::colors().muted_text))
                                .child(format!("· {target}")),
                        )
                    })
                    .child(
                        Button::new("cancel-delay-probe")
                            .ghost()
                            .xsmall()
                            .h_7()
                            .px_2()
                            .label("停止")
                            .icon(Icon::new(IconName::Square).size_3())
                            .accessibility_label("停止当前延迟测试")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cancel_delay_probe(cx);
                            })),
                    )
                    .into_any_element(),
            );
        }

        let progress = self.proxies.delay_probe_progress.as_ref()?;
        let badge = match progress {
            DelayProbeProgress::Finished { summary, success } => h_flex()
                .min_w_0()
                .max_w(px(340.))
                .h_10()
                .overflow_hidden()
                .items_center()
                .gap_2()
                .rounded_lg()
                .border_1()
                .border_color(rgb(if *success {
                    theme::colors().running_border_alt
                } else {
                    theme::colors().warning
                }))
                .bg(rgb(if *success {
                    theme::colors().accent_soft
                } else {
                    theme::colors().warning_soft
                }))
                .px_3()
                .child(dot(if *success {
                    theme::colors().accent_bright
                } else {
                    theme::colors().warning
                }))
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_xs()
                        .font_medium()
                        .text_color(rgb(if *success {
                            theme::colors().accent_text
                        } else {
                            theme::colors().warning
                        }))
                        .child(summary.clone()),
                )
                .into_any_element(),
        };
        Some(badge)
    }

    pub(crate) fn render_probe_target_picker(&self, cx: &mut Context<Self>) -> AnyElement {
        let (active_url, active_expected) = self.effective_probe_target();
        let using_default = self.proxies.probe_target_override.is_none();
        let default_label = test_url_display_label(&self.snapshot.settings.test_url);
        let timeout_ms = self.snapshot.settings.test_timeout_ms;

        v_flex()
            .w_full()
            .gap_2()
            .rounded_xl()
            .border_1()
            .border_color(rgb(theme::colors().border))
            .bg(rgb(theme::colors().surface_subtle))
            .px_4()
            .py_3()
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_medium()
                            .text_color(rgb(theme::colors().text))
                            .child(format!(
                                "当前测速目标：{active_url}（超时 {timeout_ms} ms{}）",
                                active_expected
                                    .map(|e| format!(" · 校验状态码 {e}"))
                                    .unwrap_or_default()
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("切换仅作用于当前会话测速，永久修改请前往「设置」"),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child({
                        let btn = Button::new("probe-target-default")
                            .small()
                            .h_8()
                            .px_2p5()
                            .label(format!("跟随设置 ({default_label})"))
                            .accessibility_label("恢复跟随设置页的默认测速目标")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.proxies.probe_target_override = None;
                                this.apply_status(
                                    format!(
                                        "测速目标已恢复为设置默认值（{}）",
                                        test_url_display_label(&this.snapshot.settings.test_url)
                                    ),
                                    NotificationLevel::Info,
                                    cx,
                                );
                            }));
                        if using_default {
                            btn.primary()
                        } else {
                            btn.secondary()
                        }
                    })
                    .children(TEST_URL_PRESETS.into_iter().enumerate().map(
                        |(idx, (label, url))| {
                            let is_active = !using_default && active_url.eq_ignore_ascii_case(url);
                            let expected_tag = match expected_status_for_test_url(url) {
                                Some("204") => format!("{label} · 204"),
                                Some("200") => format!("{label} · 200"),
                                Some(_) => format!("{label} · 防403"),
                                None => label.to_owned(),
                            };
                            let btn = Button::new(("probe-target-preset", idx))
                                .small()
                                .h_8()
                                .px_2p5()
                                .label(expected_tag)
                                .accessibility_label(format!("切换测速目标为 {label}"))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.proxies.probe_target_override = Some(url.to_owned());
                                    this.apply_status(
                                        format!(
                                            "当前测速目标已切换为「{label}」{}",
                                            expected_status_for_test_url(url)
                                                .map(|e| format!("（预期状态码 {e}）"))
                                                .unwrap_or_default()
                                        ),
                                        NotificationLevel::Info,
                                        cx,
                                    );
                                }));
                            if is_active {
                                btn.primary()
                            } else {
                                btn.secondary()
                            }
                        },
                    )),
            )
            .into_any_element()
    }

    pub(crate) fn group_delay_busy(&self, group: &str) -> bool {
        self.busy
            .ops
            .iter()
            .any(|op| matches!(op, BusyOp::GroupDelay(g) if g == group))
            || self.snapshot.busy.testing_groups.contains(group)
    }

    pub(crate) fn schedule_delay_probe_clear(&mut self, seq: u64, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(6)).await;
            let _ = this.update(cx, |this, cx| {
                if this.proxies.delay_probe_seq == seq
                    && matches!(
                        this.proxies.delay_probe_progress,
                        Some(DelayProbeProgress::Finished { .. })
                    )
                {
                    this.proxies.delay_probe_progress = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn cancel_delay_probe(&mut self, cx: &mut Context<Self>) {
        let actor = self.actor.clone();
        self.proxies.delay_probe_seq = self.proxies.delay_probe_seq.wrapping_add(1);
        self.shell.status = "正在停止延迟测试…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = actor.cancel_delay_tests().await;
            let _ = this.update(cx, |this, cx| {
                this.proxies.testing_all = false;
                this.busy
                    .ops
                    .retain(|op| !matches!(op, BusyOp::GroupDelay(_)));
                match result {
                    Ok((cancelled_active, dropped_queued)) => {
                        if cancelled_active || dropped_queued > 0 {
                            this.apply_status(
                                "已停止当前延迟测试".to_owned(),
                                NotificationLevel::Info,
                                cx,
                            );
                        }
                    }
                    Err(err) => {
                        this.apply_status(
                            format!("停止测速失败：{}", err.message),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn test_single_node_delay(&mut self, node: String, cx: &mut Context<Self>) {
        if self.snapshot.busy.testing_nodes.contains(&node) {
            return;
        }
        if !self.snapshot.core.is_running() {
            let message = "内核未运行，请先启动内核再测试节点延迟".to_owned();
            self.shell.action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        let (test_url, expected) = self.effective_probe_target();
        let target_label = test_url_display_label(&test_url);
        let timeout_ms = self.snapshot.settings.test_timeout_ms;
        self.shell.status = format!("正在测试节点「{node}」延迟（{target_label}）…");
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor
                .test_nodes_delay(
                    node.clone(),
                    vec![node.clone()],
                    Some(test_url),
                    Some(timeout_ms),
                    expected.map(str::to_owned),
                    Some(1),
                    false,
                )
                .await;
            let _ = this.update(cx, |this, cx| match result {
                Ok(summary) if summary.cancelled => {
                    this.apply_status(
                        format!("已取消节点「{node}」测速"),
                        NotificationLevel::Info,
                        cx,
                    );
                }
                Ok(summary) => {
                    let delay_ms = this
                        .snapshot
                        .proxies
                        .find_node(&node)
                        .and_then(|n| n.delay_ms);
                    if let Some(ms) = delay_ms {
                        this.apply_status(
                            format!("节点「{node}」延迟 {ms} ms（{target_label}）"),
                            NotificationLevel::Success,
                            cx,
                        );
                    } else if summary.failed > 0 {
                        this.apply_status(
                            format!("节点「{node}」测速异常，请检查内核状态"),
                            NotificationLevel::Warning,
                            cx,
                        );
                    } else {
                        this.apply_status(
                            format!("节点「{node}」测速超时（{target_label}）"),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                }
                Err(err) => {
                    let message = format!("节点「{node}」测速失败：{}", err.message);
                    this.shell.action_error = Some(message.clone());
                    this.apply_status(message, NotificationLevel::Error, cx);
                }
            });
        })
        .detach();
    }

    pub(crate) fn test_group_delay(&mut self, group: String, cx: &mut Context<Self>) {
        if self.group_delay_busy(&group) || self.any_delay_probe_busy() {
            return;
        }
        if !self.snapshot.core.is_running() {
            let message = "内核未运行，请先启动内核再测试节点延迟".to_owned();
            self.shell.action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        let Some(nodes) = self
            .snapshot
            .proxies
            .find_group(&group)
            .map(collect_group_probe_nodes)
            .filter(|nodes| !nodes.is_empty())
        else {
            self.apply_status(
                format!("策略组「{group}」当前没有可测速节点"),
                NotificationLevel::Info,
                cx,
            );
            return;
        };
        let total_nodes = nodes.len();
        let (test_url, expected) = self.effective_probe_target();
        let target_label = test_url_display_label(&test_url);
        let timeout_ms = self.snapshot.settings.test_timeout_ms;

        self.busy.ops.insert(BusyOp::GroupDelay(group.clone()));
        self.proxies.delay_probe_seq = self.proxies.delay_probe_seq.wrapping_add(1);
        let probe_seq = self.proxies.delay_probe_seq;
        self.proxies.delay_probe_progress = None;
        self.shell.status =
            format!("正在并发测试策略组「{group}」的 {total_nodes} 个节点（{target_label}）…");
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor
                .test_nodes_delay(
                    group.clone(),
                    nodes,
                    Some(test_url),
                    Some(timeout_ms),
                    expected.map(str::to_owned),
                    None,
                    true,
                )
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::GroupDelay(group.clone()));
                match result {
                    Ok(summary) if summary.cancelled => {
                        let summary_text = format!(
                            "{group} 已停止：已完成 {} / {}（{} 可用）",
                            summary.tested, summary.total, summary.available
                        );
                        if this.proxies.delay_probe_seq == probe_seq {
                            this.proxies.delay_probe_progress =
                                Some(DelayProbeProgress::Finished {
                                    summary: summary_text.clone(),
                                    success: false,
                                });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.apply_status(summary_text, NotificationLevel::Warning, cx);
                    }
                    Ok(summary) => {
                        let message = format!(
                            "策略组「{group}」测速完成：{} / {} 可用，{} 超时（{target_label}）",
                            summary.available, summary.total, summary.timed_out
                        );
                        let success = summary.available > 0 && summary.failed == 0;
                        if this.proxies.delay_probe_seq == probe_seq {
                            this.proxies.delay_probe_progress =
                                Some(DelayProbeProgress::Finished {
                                    summary: format!(
                                        "{group}：{} / {} 可用",
                                        summary.available, summary.total
                                    ),
                                    success,
                                });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.apply_status(
                            message,
                            if success {
                                NotificationLevel::Success
                            } else {
                                NotificationLevel::Warning
                            },
                            cx,
                        );
                    }
                    Err(err) => {
                        let message = format!("策略组「{group}」测速失败：{}", err.message);
                        if this.proxies.delay_probe_seq == probe_seq {
                            this.proxies.delay_probe_progress =
                                Some(DelayProbeProgress::Finished {
                                    summary: format!("{group} 测速失败"),
                                    success: false,
                                });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.shell.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn test_group_timeout_nodes(&mut self, group: String, cx: &mut Context<Self>) {
        if self.group_delay_busy(&group) || self.any_delay_probe_busy() {
            return;
        }
        if !self.snapshot.core.is_running() {
            let message = "内核未运行，请先启动内核再重测超时节点".to_owned();
            self.shell.action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        let Some(target_nodes) = self
            .snapshot
            .proxies
            .find_group(&group)
            .map(timed_out_node_names)
            .filter(|nodes| !nodes.is_empty())
        else {
            self.apply_status(
                format!("策略组「{group}」当前没有需要重测的超时节点"),
                NotificationLevel::Info,
                cx,
            );
            return;
        };
        let total = target_nodes.len();
        let (test_url, expected) = self.effective_probe_target();
        let target_label = test_url_display_label(&test_url);
        let timeout_ms = self.snapshot.settings.test_timeout_ms;

        self.busy.ops.insert(BusyOp::GroupDelay(group.clone()));
        self.proxies.delay_probe_seq = self.proxies.delay_probe_seq.wrapping_add(1);
        let probe_seq = self.proxies.delay_probe_seq;
        self.proxies.delay_probe_progress = None;
        self.shell.status =
            format!("正在并发重测策略组「{group}」的 {total} 个超时节点（{target_label}）…");
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor
                .test_nodes_delay(
                    format!("{group} 超时节点"),
                    target_nodes,
                    Some(test_url),
                    Some(timeout_ms),
                    expected.map(str::to_owned),
                    None,
                    true,
                )
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::GroupDelay(group.clone()));
                match result {
                    Ok(summary) if summary.cancelled => {
                        let summary_text = format!(
                            "{group} 重测已停止：{} / {} 恢复",
                            summary.available, summary.total
                        );
                        if this.proxies.delay_probe_seq == probe_seq {
                            this.proxies.delay_probe_progress =
                                Some(DelayProbeProgress::Finished {
                                    summary: summary_text.clone(),
                                    success: false,
                                });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.apply_status(summary_text, NotificationLevel::Warning, cx);
                    }
                    Ok(summary) => {
                        let recovered = summary.available;
                        let level = if recovered > 0 {
                            NotificationLevel::Success
                        } else {
                            NotificationLevel::Warning
                        };
                        if this.proxies.delay_probe_seq == probe_seq {
                            this.proxies.delay_probe_progress =
                                Some(DelayProbeProgress::Finished {
                                    summary: format!("{group} 重测：{recovered} / {total} 恢复"),
                                    success: recovered > 0,
                                });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.apply_status(
                            format!(
                                "策略组「{group}」超时节点重测完成：{recovered} / {total} 个恢复可用"
                            ),
                            level,
                            cx,
                        );
                    }
                    Err(err) => {
                        let message = format!("策略组「{group}」超时重测失败：{}", err.message);
                        this.shell.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn test_all_delays(&mut self, cx: &mut Context<Self>) {
        if self.any_delay_probe_busy() {
            return;
        }
        if !self.snapshot.core.is_running() || self.snapshot.proxies.groups.is_empty() {
            let message = "内核未运行或暂无策略组，无法批量测速".to_owned();
            self.shell.action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        let nodes = collect_all_probe_nodes(&self.snapshot.proxies.groups);
        if nodes.is_empty() {
            self.apply_status(
                "当前策略组中没有可测速节点".to_owned(),
                NotificationLevel::Info,
                cx,
            );
            return;
        }
        let total = nodes.len();
        let (test_url, expected) = self.effective_probe_target();
        let target_label = test_url_display_label(&test_url);
        let timeout_ms = self.snapshot.settings.test_timeout_ms;

        self.proxies.testing_all = true;
        self.proxies.delay_probe_seq = self.proxies.delay_probe_seq.wrapping_add(1);
        let probe_seq = self.proxies.delay_probe_seq;
        self.proxies.delay_probe_progress = None;
        self.shell.status = format!("正在去重并发测试全部 {total} 个唯一节点（{target_label}）…");
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor
                .test_nodes_delay(
                    "全部节点".to_owned(),
                    nodes,
                    Some(test_url),
                    Some(timeout_ms),
                    expected.map(str::to_owned),
                    None,
                    true,
                )
                .await;
            let _ = this.update(cx, |this, cx| {
                this.proxies.testing_all = false;
                match result {
                    Ok(summary) if summary.cancelled => {
                        let text = format!(
                            "全部测速已停止：已完成 {} / {} 节点（{} 可用）",
                            summary.tested, summary.total, summary.available
                        );
                        if this.proxies.delay_probe_seq == probe_seq {
                            this.proxies.delay_probe_progress =
                                Some(DelayProbeProgress::Finished {
                                    summary: text.clone(),
                                    success: false,
                                });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.apply_status(text, NotificationLevel::Warning, cx);
                    }
                    Ok(summary) => {
                        let success = summary.available > 0 && summary.failed == 0;
                        let level = if success {
                            NotificationLevel::Success
                        } else {
                            NotificationLevel::Warning
                        };
                        if this.proxies.delay_probe_seq == probe_seq {
                            let summary_text = format!(
                                "全部测速完成：{} / {} 可用（{} 超时）",
                                summary.available, summary.total, summary.timed_out
                            );
                            this.proxies.delay_probe_progress =
                                Some(DelayProbeProgress::Finished {
                                    summary: summary_text,
                                    success,
                                });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.apply_status(
                            format!(
                                "全部测速完成（{target_label}）：{} / {} 可用，{} 超时{}",
                                summary.available,
                                summary.total,
                                summary.timed_out,
                                if summary.failed > 0 {
                                    format!("，{} 异常", summary.failed)
                                } else {
                                    String::new()
                                }
                            ),
                            level,
                            cx,
                        );
                    }
                    Err(err) => {
                        let message = format!("全部测速失败：{}", err.message);
                        if this.proxies.delay_probe_seq == probe_seq {
                            this.proxies.delay_probe_progress =
                                Some(DelayProbeProgress::Finished {
                                    summary: "全部测速失败".to_owned(),
                                    success: false,
                                });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.shell.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }
}
