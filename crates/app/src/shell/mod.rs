pub(crate) mod deep_link_modal;
pub(crate) mod header;
pub(crate) mod sidebar;
pub(crate) mod title_bar;

use gpui_kit::base::{h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::theme;

use crate::components::primitives::pill;
use crate::state::AppView;
use crate::state::formatting::status_badge_label;

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.refresh_node_filter_cache_if_needed(cx);
        if !self.lifecycle.first_render_logged {
            self.lifecycle.first_render_logged = true;
            tracing::info!(
                elapsed_ms = self.lifecycle.started_at.elapsed().as_millis(),
                "ui first render"
            );
        }
        #[cfg(feature = "frame-probe")]
        if let Some(probe) = self.lifecycle.frame_probe.as_mut() {
            probe.push(Instant::now());
        }

        div()
            .id("app-root")
            .relative()
            .size_full()
            .overflow_hidden()
            .on_key_down({
                let weak = self.self_weak.clone();
                move |event: &KeyDownEvent, _, app| {
                    if event.keystroke.key.eq_ignore_ascii_case("escape") {
                        let handled = weak
                            .update(app, |this, cx| this.dismiss_top_overlay(cx))
                            .unwrap_or(false);
                        if handled {
                            app.stop_propagation();
                        }
                    }
                }
            })
            .child(
                v_flex()
                    .size_full()
                    .overflow_hidden()
                    .bg(rgb(theme::colors().canvas))
                    .text_color(rgb(theme::colors().text))
                    .child(self.render_title_bar(cx))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .items_stretch()
                            .overflow_hidden()
                            .child(self.render_navigation(cx))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .h_full()
                                    .min_w_0()
                                    .min_h_0()
                                    .overflow_hidden()
                                    .bg(linear_gradient(
                                        160.,
                                        linear_color_stop(rgb(theme::colors().canvas_top), 0.),
                                        linear_color_stop(rgb(theme::colors().canvas), 1.),
                                    ))
                                    .child(self.render_header(cx))
                                    .when(self.lifecycle.exit_failed, |col| {
                                        col.child(
                                            div()
                                                .w_full()
                                                .flex_shrink_0()
                                                .px_6()
                                                .pt_3()
                                                .child(self.render_exit_recovery(cx)),
                                        )
                                    })
                                    .when_some(self.render_tun_overlays(cx), |col, el| {
                                        col.child(el)
                                    })
                                    .child(self.render_content(window, cx)),
                            ),
                    ),
            )
            .when(self.shell.theme_menu_open, |root| {
                root.child(self.render_theme_popover(cx))
            })
            .when(self.shell.app_update_popover_open, |root| {
                root.child(self.render_app_update_popover(cx))
            })
            .when_some(self.render_tun_modal(cx), |root, modal| root.child(modal))
            .when(self.snapshot.deep_link.pending_import.is_some(), |root| {
                root.child(self.render_deep_link_confirm_dialog(cx))
            })
            .when(self.merge.active.is_some(), |root| {
                root.child(self.render_merge_modal(cx))
            })
            .when_some(self.render_profile_edit_modal(cx), |root, modal| {
                root.child(modal)
            })
    }
}

impl AppView {
    pub fn initial_focus_handle(&self, _cx: &App) -> Option<FocusHandle> {
        Some(self.shell.nav_focus.clone())
    }

    pub(crate) fn render_action_error(&self, cx: &mut Context<Self>) -> AnyElement {
        let message = self.shell.action_error.clone().unwrap_or_default();
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .rounded_lg()
            .border_1()
            .border_color(rgb(theme::colors().danger))
            .bg(rgb(theme::colors().danger_soft))
            .px_4()
            .py_3()
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::colors().danger))
                    .child(message),
            )
            .child(
                Button::new("dismiss-action-error")
                    .ghost()
                    .small()
                    .label("关闭")
                    .accessibility_label("关闭错误提示")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.shell.action_error = None;
                        cx.notify();
                    })),
            )
            .into_any_element()
    }

    pub(crate) fn render_exit_recovery(&self, cx: &mut Context<Self>) -> AnyElement {
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .rounded_lg()
            .border_1()
            .border_color(rgb(theme::colors().warning))
            .bg(rgb(theme::colors().warning_soft))
            .px_4()
            .py_3()
            .child(div().text_sm().text_color(rgb(theme::colors().text)).child(
                "安全退出清理未完成。可修复系统代理后重试，或强制退出（内核由 Job 兜底终止）。",
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("retry-clean-exit")
                            .primary()
                            .small()
                            .label("重试安全退出")
                            .accessibility_label("重试安全退出")
                            .disabled(self.lifecycle.shutdown_in_progress)
                            .loading(self.lifecycle.shutdown_in_progress)
                            .on_click(cx.listener(|this, _, _, cx| this.request_exit(false, cx))),
                    )
                    .child(
                        Button::new("force-exit")
                            .outline()
                            .small()
                            .label("仍然强制退出")
                            .accessibility_label("强制退出应用")
                            .disabled(self.lifecycle.shutdown_in_progress)
                            .on_click(cx.listener(|this, _, _, cx| this.request_exit(true, cx))),
                    ),
            )
            .into_any_element()
    }

    pub(crate) fn render_status_footer(&self) -> AnyElement {
        let (badge_bg, badge_fg) = match self.shell.status_level {
            NotificationLevel::Info => (theme::colors().cyan_soft, theme::colors().cyan_text),
            NotificationLevel::Success => {
                (theme::colors().accent_soft, theme::colors().accent_text)
            }
            NotificationLevel::Warning => (theme::colors().warning_soft, theme::colors().warning),
            NotificationLevel::Error => (theme::colors().danger_soft, theme::colors().danger),
        };
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_4()
            .rounded_xl()
            .border_1()
            .border_color(rgb(theme::colors().border))
            .bg(rgb(theme::colors().surface_subtle))
            .px_4()
            .py_2p5()
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .gap_2p5()
                    .child(pill(
                        status_badge_label(self.shell.status_level),
                        badge_bg,
                        badge_fg,
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(self.shell.status.clone()),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().dim_text))
                    .child(format!("GProxy v{}", env!("CARGO_PKG_VERSION"))),
            )
            .into_any_element()
    }

    pub(crate) fn dismiss_top_overlay(&mut self, cx: &mut Context<Self>) -> bool {
        let had_overlay = self.profiles.edit_form.is_some()
            || self.shell.theme_menu_open
            || self.shell.app_update_popover_open
            || self.snapshot.deep_link.pending_import.is_some()
            || self.merge.active.is_some()
            || self.has_dismissible_tun_overlay();
        if self.profiles.edit_form.is_some() {
            self.close_profile_edit_form(cx);
            return true;
        }
        if self.shell.app_update_popover_open {
            self.shell.app_update_popover_open = false;
            cx.notify();
        }
        if self.shell.theme_menu_open {
            self.shell.theme_menu_open = false;
            cx.notify();
        }
        if self.merge.active.is_some() {
            self.close_merge_dialog(cx);
            return true;
        }
        if self.snapshot.deep_link.pending_import.is_some() {
            self.dismiss_deep_link_import_action(cx);
            return true;
        }
        self.dismiss_tun_overlay(cx);
        had_overlay
    }
}
