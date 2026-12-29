use std::time::Duration;

use gpui_kit::base::{StyledExt, h_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{NotificationLevel, ProxyGroupSnapshot};

use crate::theme;

use crate::components::primitives::accent_gradient;
use crate::components::primitives::dot;
use crate::pages::proxies::model::is_timeout_node;
use crate::state::AppView;
use crate::state::DelayProbeProgress;
use crate::state::busy::BusyOp;

pub(crate) fn timed_out_node_names(group: &ProxyGroupSnapshot) -> Vec<String> {
    group
        .nodes
        .iter()
        .filter(|node| is_timeout_node(node))
        .map(|node| node.name.clone())
        .collect()
}

impl AppView {
    pub(crate) fn render_delay_probe_progress(&self) -> Option<AnyElement> {
        let progress = self.proxies.delay_probe_progress.as_ref()?;
        let badge = match progress {
            DelayProbeProgress::Batch {
                current_group,
                finished,
                total,
            } => {
                let ratio = if *total == 0 {
                    0.0
                } else {
                    (*finished as f32 / *total as f32).clamp(0.06, 1.0)
                };
                h_flex()
                    .min_w_0()
                    .max_w(px(340.))
                    .h_10()
                    .overflow_hidden()
                    .items_center()
                    .gap_2()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgba(theme::colors().cyan_border_soft))
                    .bg(rgb(theme::colors().surface_subtle))
                    .px_3()
                    .child(dot(theme::colors().cyan))
                    .child(
                        div()
                            .w(px(56.))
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
                    .child(
                        div()
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .text_xs()
                            .font_semibold()
                            .text_color(rgb(theme::colors().cyan_text))
                            .child(format!("{finished} / {total} 组")),
                    )
                    .when(!current_group.is_empty(), |row| {
                        row.child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_xs()
                                .text_color(rgb(theme::colors().muted_text))
                                .child(format!("· {current_group}")),
                        )
                    })
                    .into_any_element()
            }
            DelayProbeProgress::SingleGroup { group, total_nodes } => h_flex()
                .min_w_0()
                .max_w(px(320.))
                .h_10()
                .overflow_hidden()
                .items_center()
                .gap_2()
                .rounded_lg()
                .border_1()
                .border_color(rgba(theme::colors().cyan_border_soft))
                .bg(rgb(theme::colors().surface_subtle))
                .px_3()
                .child(dot(theme::colors().cyan))
                .child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .text_xs()
                        .font_semibold()
                        .text_color(rgb(theme::colors().cyan_text))
                        .child("测速中"),
                )
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(format!("· {group} ({total_nodes})")),
                )
                .into_any_element(),
            DelayProbeProgress::Finished { summary, success } => h_flex()
                .min_w_0()
                .max_w(px(320.))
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

    pub(crate) fn test_group_delay(&mut self, group: String, cx: &mut Context<Self>) {
        if self.group_delay_busy(&group) || self.proxies.testing_all {
            return;
        }
        if !self.snapshot.core.is_running() {
            let message = "内核未运行，请先启动内核再测试节点延迟".to_owned();
            self.shell.action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        let total_nodes = self
            .snapshot
            .proxies
            .find_group(&group)
            .map_or(0, |g| g.nodes.len());
        self.busy.ops.insert(BusyOp::GroupDelay(group.clone()));
        self.proxies.delay_probe_seq = self.proxies.delay_probe_seq.wrapping_add(1);
        let probe_seq = self.proxies.delay_probe_seq;
        self.proxies.delay_probe_progress = Some(DelayProbeProgress::SingleGroup {
            group: group.clone(),
            total_nodes,
        });
        self.shell.status = format!("正在测试策略组「{group}」的节点延迟…");
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.test_group_delay(&group, None, None).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::GroupDelay(group.clone()));
                match result {
                    Ok(delay) => {
                        let available = delay.delays.len();
                        let message = format!(
                            "策略组「{group}」测速完成：{available} / {total_nodes} 个节点返回延迟"
                        );
                        if this.proxies.delay_probe_seq == probe_seq {
                            this.proxies.delay_probe_progress =
                                Some(DelayProbeProgress::Finished {
                                    summary: format!("{group}：{available} / {total_nodes} 可用"),
                                    success: true,
                                });
                            this.schedule_delay_probe_clear(probe_seq, cx);
                        }
                        this.apply_status(message, NotificationLevel::Success, cx);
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
        if self.group_delay_busy(&group) || self.proxies.testing_all {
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
        let expect_gen = self.snapshot.core.core_generation.clone();
        self.busy.ops.insert(BusyOp::GroupDelay(group.clone()));
        self.proxies.delay_probe_seq = self.proxies.delay_probe_seq.wrapping_add(1);
        let probe_seq = self.proxies.delay_probe_seq;
        self.proxies.delay_probe_progress = Some(DelayProbeProgress::Batch {
            current_group: format!("{group} 超时节点"),
            finished: 0,
            total,
        });
        self.shell.status = format!("正在重测策略组「{group}」的 {total} 个超时节点…");
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let mut recovered = 0usize;
            let mut aborted_by_gen = false;
            for (index, node) in target_nodes.into_iter().enumerate() {
                let current_gen = this
                    .read_with(cx, |this, _| this.snapshot.core.core_generation.clone())
                    .ok();
                if current_gen != Some(expect_gen.clone()) {
                    aborted_by_gen = true;
                    break;
                }
                if let Ok(res) = actor.test_node_delay(&node, None, None).await
                    && res.delay_ms.is_some()
                {
                    recovered += 1;
                }
                let finished = index + 1;
                let _ = this.update(cx, |this, cx| {
                    if this.proxies.delay_probe_seq == probe_seq {
                        this.proxies.delay_probe_progress = Some(DelayProbeProgress::Batch {
                            current_group: node.clone(),
                            finished,
                            total,
                        });
                        cx.notify();
                    }
                });
            }
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::GroupDelay(group.clone()));
                if aborted_by_gen {
                    if this.proxies.delay_probe_seq == probe_seq {
                        this.proxies.delay_probe_progress = None;
                    }
                    this.apply_status(
                        "内核实例已变更，已中止重测超时节点".to_owned(),
                        NotificationLevel::Warning,
                        cx,
                    );
                    return;
                }
                let level = if recovered > 0 {
                    NotificationLevel::Success
                } else {
                    NotificationLevel::Warning
                };
                if this.proxies.delay_probe_seq == probe_seq {
                    this.proxies.delay_probe_progress = Some(DelayProbeProgress::Finished {
                        summary: format!("{group} 重测：{recovered} / {total} 恢复"),
                        success: recovered > 0,
                    });
                    this.schedule_delay_probe_clear(probe_seq, cx);
                }
                this.apply_status(
                    format!("策略组「{group}」超时节点重测完成：{recovered} / {total} 个恢复可用"),
                    level,
                    cx,
                );
            });
        })
        .detach();
    }

    pub(crate) fn test_all_delays(&mut self, cx: &mut Context<Self>) {
        if self.proxies.testing_all {
            return;
        }
        if !self.snapshot.core.is_running() || self.snapshot.proxies.groups.is_empty() {
            let message = "内核未运行或暂无策略组，无法批量测速".to_owned();
            self.shell.action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        let groups: Vec<String> = self
            .snapshot
            .proxies
            .groups
            .iter()
            .map(|group| group.name.clone())
            .collect();
        let total = groups.len();
        self.proxies.testing_all = true;
        self.proxies.delay_probe_seq = self.proxies.delay_probe_seq.wrapping_add(1);
        let probe_seq = self.proxies.delay_probe_seq;
        self.proxies.delay_probe_progress = Some(DelayProbeProgress::Batch {
            current_group: groups.first().cloned().unwrap_or_default(),
            finished: 0,
            total,
        });
        self.shell.status = format!("正在依次测试 {total} 个策略组延迟…");
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let mut succeeded = 0usize;
            let mut failed = 0usize;
            for (index, group) in groups.iter().enumerate() {
                if index > 0 {
                    let finished = succeeded + failed;
                    let current_group = group.clone();
                    let _ = this.update(cx, |this, cx| {
                        if this.proxies.delay_probe_seq == probe_seq {
                            this.proxies.delay_probe_progress = Some(DelayProbeProgress::Batch {
                                current_group,
                                finished,
                                total,
                            });
                            cx.notify();
                        }
                    });
                }
                match actor.test_group_delay(group, None, None).await {
                    Ok(_) => succeeded += 1,
                    Err(_) => failed += 1,
                }
                let finished = succeeded + failed;
                let next_group = groups
                    .get(index + 1)
                    .cloned()
                    .unwrap_or_else(|| group.clone());
                let _ = this.update(cx, |this, cx| {
                    if this.proxies.delay_probe_seq == probe_seq {
                        this.proxies.delay_probe_progress = Some(DelayProbeProgress::Batch {
                            current_group: next_group,
                            finished,
                            total,
                        });
                    }
                    this.shell.status = format!("正在批量测速：{finished} / {total} 组已完成");
                    cx.notify();
                });
            }
            let _ = this.update(cx, |this, cx| {
                this.proxies.testing_all = false;
                let level = if failed == 0 {
                    NotificationLevel::Success
                } else {
                    NotificationLevel::Warning
                };
                if this.proxies.delay_probe_seq == probe_seq {
                    let summary = if failed == 0 {
                        format!("批量测速完成：{succeeded} / {total} 组成功")
                    } else {
                        format!("批量测速完成：{succeeded} 成功，{failed} 失败")
                    };
                    this.proxies.delay_probe_progress = Some(DelayProbeProgress::Finished {
                        summary,
                        success: failed == 0,
                    });
                    this.schedule_delay_probe_clear(probe_seq, cx);
                }
                this.apply_status(
                    format!("批量测速完成：{succeeded} 组成功，{failed} 组失败"),
                    level,
                    cx,
                );
            });
        })
        .detach();
    }
}
