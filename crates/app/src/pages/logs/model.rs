use std::sync::Arc;

use gpui_kit::*;
use gpui_proxy_app_service::{LogLevel, LogLine, LogSnapshot, NotificationLevel, StreamKind};

use crate::state::AppView;
use crate::state::LogsViewMode;
use crate::state::Page;

pub(crate) const LOG_ROW_H: f32 = 26.0;

pub(crate) const LOG_TABLE_H: f32 = 460.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogLevelFilter {
    All,
    Debug,
    Info,
    Warning,
    Error,
}

pub(crate) fn normalize_log_level(log_type: &str) -> &'static str {
    match log_type.to_ascii_lowercase().as_str() {
        "debug" => "DEBUG",
        "warning" | "warn" => "WARN",
        "error" => "ERROR",
        "info" => "INFO",
        _ => "INFO",
    }
}

pub(crate) fn filter_log_indices(
    entries: &[LogLine],
    level: LogLevelFilter,
    query: &str,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            level.matches(&entry.log_type)
                && (q.is_empty() || entry.payload.to_lowercase().contains(&q))
        })
        .map(|(index, _)| index)
        .collect()
}

pub(crate) fn log_snapshot_needs_ui_update(
    current: &gpui_proxy_app_service::LogSnapshot,
    next: &gpui_proxy_app_service::LogSnapshot,
) -> bool {
    next.epoch != current.epoch
        || next.received_total != current.received_total
        || next.entries.len() != current.entries.len()
        || next.evicted_oldest != current.evicted_oldest
        || next.dropped_frames != current.dropped_frames
        || next.invalid_frames != current.invalid_frames
        || next.status != current.status
}

pub(crate) fn log_drop_stats_text(
    snapshot: &gpui_proxy_app_service::LogSnapshot,
    filtered_count: usize,
) -> String {
    let dropped = snapshot.total_dropped();
    format!(
        "缓冲 {} / {} 条 · 当前筛选显示 {} 条（隐藏 {} 条） · 累计接收 {} · 丢弃/淘汰合计 {} · 无效帧 {}",
        snapshot.entries.len(),
        snapshot.capacity,
        filtered_count,
        snapshot.entries.len().saturating_sub(filtered_count),
        snapshot.received_total,
        dropped,
        snapshot.invalid_frames
    )
}

impl LogLevelFilter {
    pub(crate) const ALL: [Self; 5] = [
        Self::All,
        Self::Debug,
        Self::Info,
        Self::Warning,
        Self::Error,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Debug => "调试",
            Self::Info => "提示",
            Self::Warning => "警告",
            Self::Error => "错误",
        }
    }

    pub(crate) fn matches(self, log_type: &str) -> bool {
        let kind = log_type.to_ascii_lowercase();
        match self {
            Self::All => true,
            Self::Debug => kind == "debug",
            Self::Info => kind == "info",
            Self::Warning => kind == "warning" || kind == "warn",
            Self::Error => kind == "error",
        }
    }
}

impl AppView {
    pub(crate) fn rebuild_log_cache(&mut self) {
        let indices = filter_log_indices(
            &self.logs.log_entries_cache,
            self.logs.log_level_filter,
            &self.logs.log_query,
        );
        self.logs.log_filtered_cache = Arc::new(indices);
    }

    pub(crate) fn on_log_snapshot_batch(&mut self, snapshot: LogSnapshot, cx: &mut Context<Self>) {
        if !log_snapshot_needs_ui_update(&self.logs.log_display, &snapshot) {
            return;
        }
        self.logs.log_display = snapshot;
        self.logs.log_entries_cache = Arc::new(self.logs.log_display.entries.clone());
        self.rebuild_log_cache();
        if self.logs.log_follow && self.logs.logs_view_mode == LogsViewMode::Core {
            self.logs.log_table_scroll.scroll_to_bottom();
        }
        if self.shell.page == Page::Logs {
            cx.notify();
        }
    }

    pub(crate) fn toggle_log_stream(&mut self, cx: &mut Context<Self>) {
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

    pub(crate) fn clear_core_logs(&mut self, cx: &mut Context<Self>) {
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.clear_logs().await;
            let _ = this.update(cx, |this, cx| match result {
                Ok(()) => {
                    let snap = this.actor.logs_snapshot();
                    this.logs.log_display = snap.clone();
                    this.logs.log_entries_cache = Arc::new(snap.entries);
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
}
