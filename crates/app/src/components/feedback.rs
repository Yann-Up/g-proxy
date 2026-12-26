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
        let _ = handle.update(cx, move |_, window, app| {
            let note = match level {
                NotificationLevel::Info => Notification::info(message.clone()),
                NotificationLevel::Success => Notification::success(message.clone()),
                NotificationLevel::Warning => Notification::warning(message.clone()),
                NotificationLevel::Error => Notification::error(message.clone()),
            }
            .autohide(true)
            .closable(true);
            window.push_notification(note, app);
        });
    }
}
