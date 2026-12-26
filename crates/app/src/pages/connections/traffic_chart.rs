use std::sync::Arc;

use gpui_kit::base::{StyledExt, h_flex};
use gpui_kit::component::Sizable;
use gpui_kit::component::button::*;
use gpui_kit::*;
use gpui_proxy_app_service::{
    MemorySnapshot, NotificationLevel, StreamConnectionStatus, StreamKind, TRAFFIC_SAMPLE_CAPACITY,
    TrafficSnapshot,
};

use crate::theme;

use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::components::primitives::section_heading;
use crate::pages::connections::model::format_rate;
use crate::state::AppView;
use crate::state::Page;
use crate::state::formatting::format_bytes;
use crate::state::formatting::stream_status_text;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TrafficStats {
    pub(crate) current_up: f64,
    pub(crate) current_down: f64,
    pub(crate) avg_up: f64,
    pub(crate) avg_down: f64,
    pub(crate) peak_up: f64,
    pub(crate) peak_down: f64,
    pub(crate) up_trend: &'static str,
    pub(crate) down_trend: &'static str,
}

pub(crate) fn rate_trend(samples: &[(f64, f64)], upload: bool) -> &'static str {
    if samples.len() < 4 {
        return "平稳 →";
    }
    let window = samples.len().min(20) / 2;
    let pick = |s: &(f64, f64)| if upload { s.0 } else { s.1 };
    let recent = &samples[samples.len() - window..];
    let prior = &samples[samples.len() - 2 * window..samples.len() - window];
    let recent_avg = recent.iter().map(pick).sum::<f64>() / recent.len() as f64;
    let prior_avg = prior.iter().map(pick).sum::<f64>() / prior.len() as f64;
    let threshold = prior_avg.max(1024.0) * 0.08;
    if recent_avg > prior_avg + threshold {
        "上升 ↑"
    } else if recent_avg + threshold < prior_avg {
        "下降 ↓"
    } else {
        "平稳 →"
    }
}

pub(crate) fn traffic_stats(samples: &[(f64, f64)]) -> TrafficStats {
    let window = samples.iter().rev().take(10);
    let count = window.clone().count().max(1) as f64;
    let (sum_up, sum_down) = window.fold((0.0, 0.0), |(up, down), s| (up + s.0, down + s.1));
    let current_up = samples.last().map_or(0.0, |s| s.0);
    let current_down = samples.last().map_or(0.0, |s| s.1);
    let peak_up = samples.iter().map(|s| s.0).fold(0.0_f64, f64::max);
    let peak_down = samples.iter().map(|s| s.1).fold(0.0_f64, f64::max);
    TrafficStats {
        current_up,
        current_down,
        avg_up: sum_up / count,
        avg_down: sum_down / count,
        peak_up,
        peak_down,
        up_trend: rate_trend(samples, true),
        down_trend: rate_trend(samples, false),
    }
}

pub(crate) fn traffic_window_samples(samples: &[(f64, f64)]) -> std::sync::Arc<[(f64, f64)]> {
    let capacity = gpui_proxy_app_service::TRAFFIC_SAMPLE_CAPACITY;
    let start = samples.len().saturating_sub(capacity);
    std::sync::Arc::from(&samples[start..])
}

pub(crate) fn chart_max_y(samples: &[(f64, f64)]) -> f64 {
    let peak = samples
        .iter()
        .flat_map(|(up, down)| [*up, *down])
        .filter(|v| v.is_finite() && *v >= 0.0)
        .fold(0.0_f64, f64::max);
    (peak * 1.15).max(1024.0)
}

pub(crate) fn series_points(
    samples: &[(f64, f64)],
    upload: bool,
    max_y: f64,
    left: f32,
    top: f32,
    width: f32,
    height: f32,
) -> Vec<(f32, f32)> {
    let count = samples.len();
    if count == 0 {
        return Vec::new();
    }
    let max_y = if max_y > 0.0 && max_y.is_finite() {
        max_y
    } else {
        1.0
    };
    samples
        .iter()
        .enumerate()
        .map(|(index, (up, down))| {
            let raw = if upload { *up } else { *down };
            let value = if raw.is_finite() {
                raw.clamp(0.0, max_y)
            } else {
                0.0
            };
            let x = if count == 1 {
                left + width
            } else {
                left + width * (index as f32 / (count - 1) as f32)
            };
            let y = top + height - height * (value / max_y) as f32;
            (x, y)
        })
        .collect()
}

impl AppView {
    pub(crate) fn store_traffic_snapshot(&mut self, traffic: TrafficSnapshot) {
        let samples = traffic_window_samples(&traffic.samples);
        let stats = traffic_stats(&samples);
        self.connections.traffic_display = traffic;
        self.connections.traffic_samples_cache = samples;
        self.connections.traffic_stats_cache = stats;
    }

    pub(crate) fn on_traffic_snapshot(&mut self, traffic: TrafficSnapshot, cx: &mut Context<Self>) {
        if !self.connections.traffic_paused {
            self.store_traffic_snapshot(traffic);
            if self.lifecycle.window_visible {
                cx.notify();
            }
        }
    }

    pub(crate) fn on_memory_snapshot(&mut self, memory: MemorySnapshot, cx: &mut Context<Self>) {
        self.connections.memory_display = memory;
        if self.shell.page == Page::Connections {
            cx.notify();
        }
    }

    pub(crate) fn toggle_traffic_paused(&mut self, cx: &mut Context<Self>) {
        self.connections.traffic_paused = !self.connections.traffic_paused;
        if !self.connections.traffic_paused {
            let traffic = self.actor.traffic_snapshot();
            self.store_traffic_snapshot(traffic);
        }
        let message = if self.connections.traffic_paused {
            "流量趋势已暂停显示（后台采样继续，按 P 或点击恢复）"
        } else {
            "流量趋势已恢复实时刷新"
        };
        self.apply_status(message.to_owned(), NotificationLevel::Info, cx);
    }

    pub(crate) fn toggle_traffic_stream(&mut self, cx: &mut Context<Self>) {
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

    pub(crate) fn render_traffic_card(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let samples = &self.connections.traffic_samples_cache;
        let stats = &self.connections.traffic_stats_cache;
        let max_y = chart_max_y(samples);
        let focus_border = if self.connections.traffic_focus.is_focused(window) {
            theme::colors().cyan
        } else {
            theme::colors().border_strong
        };
        let status_text = stream_status_text(&self.connections.traffic_display.status);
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
            format_bytes(self.connections.memory_display.in_use),
            if self.connections.traffic_paused {
                "当前处于暂停显示状态，后台采样继续。"
            } else {
                "当前处于实时刷新状态，可按 P 键或空格暂停。"
            }
        );

        let paint_samples = Arc::clone(&self.connections.traffic_samples_cache);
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
                                    self.connections.traffic_display.status,
                                    StreamConnectionStatus::Connected
                                ) {
                                    theme::colors().accent_soft
                                } else {
                                    theme::colors().hover
                                },
                                if matches!(
                                    self.connections.traffic_display.status,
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
                                    .label(if self.connections.traffic_paused {
                                        "恢复趋势 (P)"
                                    } else {
                                        "暂停趋势 (P)"
                                    })
                                    .accessibility_label(if self.connections.traffic_paused {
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
                    .track_focus(&self.connections.traffic_focus)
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
                        if self.connections.traffic_paused {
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
}
