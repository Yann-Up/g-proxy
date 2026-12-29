use gpui_kit::component::WindowExt as _;
use gpui_kit::component::notification::Notification;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::theme;

use crate::state::AppView;
use crate::state::LogEntry;
use crate::state::MAX_UI_LOGS;
use crate::state::formatting::utc_hms_now;

pub(crate) fn error_box() -> Div {
    div()
        .rounded_lg()
        .bg(rgb(theme::colors().danger_soft))
        .px_3()
        .py_2()
        .text_color(rgb(theme::colors().danger))
}

pub(crate) fn empty_state_box() -> Div {
    div()
        .w_full()
        .h(px(180.))
        .flex()
        .items_center()
        .justify_center()
        .text_sm()
        .text_color(rgb(theme::colors().muted_text))
}

fn build_toast_notification(level: NotificationLevel, message: String) -> Notification {
    match level {
        NotificationLevel::Info => Notification::info(message),
        NotificationLevel::Success => Notification::success(message),
        NotificationLevel::Warning => Notification::warning(message),
        NotificationLevel::Error => Notification::error(message),
    }
    .autohide(true)
    .closable(true)
}

impl AppView {
    pub(crate) fn push_log(&mut self, level: &'static str, message: String) {
        if self.logs.ui_logs.len() >= MAX_UI_LOGS {
            self.logs.ui_logs.pop_front();
        }
        self.logs.ui_logs.push_back(LogEntry {
            stamp: utc_hms_now(),
            level,
            message,
        });
    }

    pub(crate) fn push_toast(&self, level: NotificationLevel, message: String, cx: &mut App) {
        let handle = self.window_handle;
        let deferred_message = message.clone();
        if handle
            .update(cx, move |_, window, app| {
                window.push_notification(build_toast_notification(level, message), app);
            })
            .is_err()
        {
            cx.defer(move |app| {
                let _ = handle.update(app, move |_, window, app| {
                    window
                        .push_notification(build_toast_notification(level, deferred_message), app);
                });
            });
        }
    }
}
