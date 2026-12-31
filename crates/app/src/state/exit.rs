use std::sync::atomic::Ordering;

use gpui_kit::*;
use gpui_proxy_app_service::{AppError, LogLevel, NotificationLevel, ShutdownReport, StreamKind};

use crate::state::AppView;
use crate::state::LogsViewMode;
use crate::state::Page;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExitResolution {
    Quit { clean_exit: bool },
    KeepOpen { status: String },
}

pub(crate) fn resolve_exit_report(
    force: bool,
    result: Result<ShutdownReport, AppError>,
) -> ExitResolution {
    match result {
        Ok(report) if force || report.clean_exit => ExitResolution::Quit {
            clean_exit: report.clean_exit,
        },
        Ok(report) => {
            let detail = report
                .errors
                .first()
                .map(|err| err.message.clone())
                .unwrap_or_else(|| "部分资源未能确认恢复".to_owned());
            ExitResolution::KeepOpen {
                status: format!("退出清理未完成：{detail}（可重试安全退出，或确认后强制退出）"),
            }
        }
        Err(err) => ExitResolution::KeepOpen {
            status: format!("退出清理请求失败：{}（可重试安全退出）", err.message),
        },
    }
}

pub(crate) fn apply_visibility_flags(visible: bool, poll_paused: &mut bool, hidden_to_tray: bool) {
    if visible {
        *poll_paused = false;
    } else if hidden_to_tray {
        *poll_paused = true;
    }
}

pub(crate) fn connection_streams_wanted(page: Page, window_visible: bool) -> bool {
    page == Page::Connections && window_visible
}

impl AppView {
    pub(crate) fn handle_window_close_request(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.lifecycle.exit_done_flag.load(Ordering::SeqCst) {
            return true;
        }
        if self.lifecycle.close_to_tray_flag.load(Ordering::SeqCst) {
            self.note_window_hidden_to_tray(cx);
            window.defer(cx, |window, _| {
                window.remove_window();
            });
            return false;
        }
        self.request_exit(false, cx);
        false
    }

    pub(crate) fn request_exit(&mut self, force: bool, cx: &mut Context<Self>) {
        if self.lifecycle.shutdown_in_progress {
            return;
        }
        self.lifecycle.shutdown_in_progress = true;
        self.lifecycle.exit_failed = false;
        self.shell.status = if force {
            "正在强制退出并执行可完成的清理…".to_owned()
        } else {
            "正在安全退出：停止内核并恢复系统代理…".to_owned()
        };
        self.shell.status_level = NotificationLevel::Info;
        self.push_log("INFO", self.shell.status.clone());
        cx.notify();

        let actor = self.actor.clone();
        let exit_done = self.lifecycle.exit_done_flag.clone();
        cx.spawn(async move |this, cx| {
            let result = if force {
                actor.force_shutdown().await
            } else {
                actor.shutdown().await
            };
            let decision = resolve_exit_report(force, result);
            let mut should_quit = false;
            let _ = this.update(cx, |this, cx| match decision {
                ExitResolution::Quit { clean_exit } => {
                    should_quit = true;
                    this.lifecycle.shutdown_in_progress = false;
                    this.lifecycle.exit_failed = false;
                    exit_done.store(true, Ordering::SeqCst);
                    if clean_exit {
                        this.push_log("INFO", "优雅退出清理完成，正在关闭窗口".to_owned());
                    } else {
                        this.push_log(
                            "WARN",
                            "强制退出终止：部分清理未完成，异常标记已保留供下次启动恢复".to_owned(),
                        );
                    }
                }
                ExitResolution::KeepOpen { status } => {
                    this.lifecycle.shutdown_in_progress = false;
                    this.lifecycle.exit_failed = true;
                    let _ = this.window_handle.update(cx, |_, window, _| {
                        crate::platform_window::show_and_activate(window);
                    });
                    this.note_window_visibility_changed(true, cx);
                    this.apply_status(status, NotificationLevel::Error, cx);
                }
            });
            if should_quit {
                cx.update(|app| app.quit());
            }
        })
        .detach();
    }

    pub(crate) fn note_window_visibility_changed(&mut self, visible: bool, cx: &mut Context<Self>) {
        self.set_window_visibility(visible, false, cx);
    }

    pub(crate) fn note_window_hidden_to_tray(&mut self, cx: &mut Context<Self>) {
        self.set_window_visibility(false, true, cx);
    }

    fn bump_stream_sync_seq(&mut self) -> u64 {
        self.lifecycle.stream_sync_seq = self.lifecycle.stream_sync_seq.wrapping_add(1);
        self.lifecycle.stream_sync_seq
    }

    fn stream_sync_current(&self, seq: u64) -> bool {
        self.lifecycle.stream_sync_seq == seq
    }

    fn connections_streams_still_wanted(&self, seq: u64) -> bool {
        self.stream_sync_current(seq)
            && connection_streams_wanted(self.shell.page, self.lifecycle.window_visible)
    }

    pub(crate) fn set_window_visibility(
        &mut self,
        visible: bool,
        hidden_to_tray: bool,
        cx: &mut Context<Self>,
    ) {
        apply_visibility_flags(
            visible,
            &mut self.lifecycle.visibility_poll_paused,
            hidden_to_tray,
        );
        if !visible {
            self.bump_stream_sync_seq();
        }
        if visible {
            let _ = self.lifecycle.visibility_poll_wake.try_send(());
        }
        if self.lifecycle.window_visible != visible {
            self.lifecycle.window_visible = visible;
            self.shell.status = if visible {
                "窗口已恢复显示".to_owned()
            } else {
                "窗口已隐藏或最小化：已暂停后台连接轮询".to_owned()
            };
            if visible && !self.logs.log_paused && self.shell.page == Page::Logs {
                let snap = self.actor.logs_snapshot();
                self.on_log_snapshot_batch(snap, cx);
            }
            cx.notify();
        }
        let actor = self.actor.clone();
        cx.spawn(async move |_this, _cx| {
            let _ = actor.set_window_visible(visible).await;
            if !visible {
                let _ = actor.set_connections_page_visible(false).await;
            }
            if hidden_to_tray {
                for kind in StreamKind::ALL {
                    let _ = actor.stop_stream(kind).await;
                }
            }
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
            if !self.logs.log_paused {
                let snap = self.actor.logs_snapshot();
                self.on_log_snapshot_batch(snap, cx);
            }
            if self.logs.log_follow && self.logs.logs_view_mode == LogsViewMode::Core {
                self.logs.log_table_scroll.scroll_to_bottom();
            }
        }
        let actor = self.actor.clone();
        let stream_seq = self.bump_stream_sync_seq();
        let enter_connections = next == Page::Connections;
        let enter_rules = next == Page::Rules;
        let enter_logs = next == Page::Logs;
        let logs_enabled = self.snapshot.streams.logs.enabled;
        let core_running = self.snapshot.core.is_running();
        let expect_gen = self.snapshot.core.core_generation.clone();

        cx.spawn(async move |this, cx| {
            if enter_connections {
                let wanted = this
                    .update(cx, |this, _| {
                        this.connections_streams_still_wanted(stream_seq)
                    })
                    .unwrap_or(false);
                if wanted {
                    let _ = actor.set_connections_page_visible(true).await;
                }
                let traffic_wanted = this
                    .update(cx, |this, _| {
                        this.connections_streams_still_wanted(stream_seq)
                    })
                    .unwrap_or(false);
                if traffic_wanted && !actor.snapshot().streams.traffic.enabled {
                    let _ = actor.start_stream(StreamKind::Traffic, None).await;
                }
                let memory_wanted = this
                    .update(cx, |this, _| {
                        this.connections_streams_still_wanted(stream_seq)
                    })
                    .unwrap_or(false);
                if memory_wanted && !actor.snapshot().streams.memory.enabled {
                    let _ = actor.start_stream(StreamKind::Memory, None).await;
                }
                let refresh_wanted = this
                    .update(cx, |this, _| {
                        this.connections_streams_still_wanted(stream_seq)
                    })
                    .unwrap_or(false);
                if refresh_wanted && core_running {
                    let result = actor.refresh_connections().await;
                    let _ = this.update(cx, |this, cx| {
                        match result {
                            Ok(snap) if snap.core_generation == expect_gen => {}
                            Ok(_) => {}
                            Err(err) => {
                                this.shell.status = format!("连接数据刷新失败：{}", err.message);
                                this.shell.status_level = NotificationLevel::Warning;
                            }
                        }
                        cx.notify();
                    });
                }
            } else {
                let current = this
                    .update(cx, |this, _| this.stream_sync_current(stream_seq))
                    .unwrap_or(false);
                if current {
                    let _ = actor.set_connections_page_visible(false).await;
                }
                let stop_traffic = this
                    .update(cx, |this, _| this.stream_sync_current(stream_seq))
                    .unwrap_or(false);
                if stop_traffic {
                    let _ = actor.stop_stream(StreamKind::Traffic).await;
                }
                let stop_memory = this
                    .update(cx, |this, _| this.stream_sync_current(stream_seq))
                    .unwrap_or(false);
                if stop_memory {
                    let _ = actor.stop_stream(StreamKind::Memory).await;
                }
            }
            if enter_rules && core_running {
                let result = actor.refresh_rules().await;
                let _ = this.update(cx, |this, cx| {
                    if let Err(err) = result {
                        this.shell.status = format!("规则获取失败：{}", err.message);
                        this.shell.status_level = NotificationLevel::Warning;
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
                    this.shell.status = format!("日志流启动失败：{}", err.message);
                    this.shell.status_level = NotificationLevel::Warning;
                    cx.notify();
                });
            }
        })
        .detach();
    }
}
