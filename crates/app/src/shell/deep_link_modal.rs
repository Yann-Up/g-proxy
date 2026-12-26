use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::Disableable as _;
use gpui_kit::component::button::*;
use gpui_kit::component::input::Input;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::theme;

use crate::components::controls::capsule_switch;
use crate::components::feedback::error_box;
use crate::components::primitives::card;
use crate::components::primitives::label_caption;
use crate::components::primitives::section_heading;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::state::formatting::validate_subscription_url;

impl AppView {
    pub(crate) fn request_url_confirmation(&mut self, cx: &mut Context<Self>) {
        let url = self.profiles.url_input.read(cx).value().trim().to_string();
        if let Err(error) = validate_subscription_url(&url) {
            self.profiles.subscription_error = Some(error.to_owned());
            self.apply_status(error.to_owned(), NotificationLevel::Error, cx);
            return;
        }
        self.request_import_url_via_actor(&url, false, cx);
    }

    pub fn request_external_import(&mut self, url: &str, cx: &mut Context<Self>) {
        self.request_import_url_via_actor(url, true, cx);
    }

    pub(crate) fn request_import_url_via_actor(
        &mut self,
        url: &str,
        external: bool,
        cx: &mut Context<Self>,
    ) {
        if self.busy.ops.contains(&BusyOp::RequestUrlImport) {
            return;
        }
        self.busy.ops.insert(BusyOp::RequestUrlImport);
        self.shell.status = "正在校验导入地址并生成确认请求…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        let url = url.to_owned();
        cx.spawn(async move |this, cx| {
            let result = actor.request_import_url(&url).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::RequestUrlImport);
                match result {
                    Ok(prompt) => {
                        this.deep_link.deep_link_error = None;
                        this.apply_status(
                            format!(
                                "{}：等待确认后才下载（地址已脱敏为 {}）",
                                if external {
                                    "收到外部导入请求"
                                } else {
                                    "已生成确认导入请求"
                                },
                                prompt.url_display
                            ),
                            NotificationLevel::Info,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.deep_link.deep_link_error = Some(err.message.clone());
                        this.apply_status(
                            format!("导入请求校验失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn confirm_deep_link_import_action(&mut self, cx: &mut Context<Self>) {
        if self.deep_link.deep_link_busy {
            return;
        }
        let Some(prompt) = self.snapshot.deep_link.pending_import.clone() else {
            return;
        };
        let raw_name = self
            .deep_link
            .deep_link_name_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let name = if raw_name.is_empty() {
            None
        } else {
            Some(raw_name)
        };
        let activate = self.deep_link.deep_link_activate;
        self.deep_link.deep_link_busy = true;
        self.deep_link.deep_link_error = None;
        self.shell.status = "正在按确认结果下载并导入订阅…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        let request_id = prompt.request_id;
        let name_input = self.deep_link.deep_link_name_input.clone();
        let window_handle = self.window_handle;
        cx.spawn(async move |this, cx| {
            let result = actor
                .confirm_deep_link_import(&request_id, name, activate)
                .await;
            let _ = this.update(cx, |this, cx| {
                this.deep_link.deep_link_busy = false;
                match result {
                    Ok(res) => {
                        let _ = window_handle.update(cx, |_, window, app| {
                            name_input.update(app, |state, cx| {
                                state.set_value(String::new(), window, cx);
                            });
                        });
                        this.apply_status(
                            format!(
                                "确认导入完成：「{}」导入 {} 个节点，跳过 {} 项",
                                res.name, res.imported_count, res.skipped_count
                            ),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.deep_link.deep_link_error = Some(err.message.clone());
                        this.apply_status(
                            format!("确认导入失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn dismiss_deep_link_import_action(&mut self, cx: &mut Context<Self>) {
        if self.deep_link.deep_link_busy {
            return;
        }
        let Some(prompt) = self.snapshot.deep_link.pending_import.clone() else {
            return;
        };
        self.deep_link.deep_link_busy = true;
        self.shell.status = "正在取消导入请求…".to_owned();
        cx.notify();
        let actor = self.actor.clone();
        let request_id = prompt.request_id;
        cx.spawn(async move |this, cx| {
            let result = actor.dismiss_deep_link_import(&request_id).await;
            let _ = this.update(cx, |this, cx| {
                this.deep_link.deep_link_busy = false;
                match result {
                    Ok(()) => {
                        this.deep_link.deep_link_error = None;
                        this.apply_status(
                            "已取消该导入请求，未下载任何内容".to_owned(),
                            NotificationLevel::Info,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.deep_link.deep_link_error = Some(err.message.clone());
                        this.apply_status(
                            format!("取消导入请求失败：{}", err.message),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_deep_link_confirm_dialog(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(prompt) = &self.snapshot.deep_link.pending_import else {
            return div().into_any_element();
        };
        div()
            .id("deep-link-modal-backdrop")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .occlude()
            .bg(rgba(theme::colors().modal_backdrop))
            .flex()
            .items_center()
            .justify_center()
            .on_key_down({
                let weak = self.self_weak.clone();
                move |event: &KeyDownEvent, _, app| {
                    if event.keystroke.key.eq_ignore_ascii_case("escape") {
                        app.stop_propagation();
                        let _ = weak.update(app, |this, cx| {
                            this.dismiss_deep_link_import_action(cx);
                        });
                    }
                }
            })
            .child(
                card()
                    .id("deep-link-confirm-dialog")
                    .role(Role::AlertDialog)
                    .aria_label(format!("确认导入外部订阅 {}", prompt.url_display))
                    .v_flex()
                    .w(px(540.))
                    .gap_4()
                    .p_6()
                    .bg(rgb(theme::colors().surface_elevated))
                    .border_color(rgb(theme::colors().cyan))
                    .shadow_lg()
                    .child(section_heading(
                        "确认导入外部订阅？",
                        "外部深链或二次实例请求不会自动下载。请核对目标主机后确认或取消。",
                    ))
                    .child(
                        v_flex()
                            .w_full()
                            .gap_1p5()
                            .rounded_lg()
                            .bg(rgb(theme::colors().surface_subtle))
                            .p_3()
                            .child(label_caption("目标地址（已脱敏）"))
                            .child(
                                div()
                                    .id("deep-link-url-display")
                                    .text_sm()
                                    .font_medium()
                                    .text_color(rgb(theme::colors().text))
                                    .child(prompt.url_display.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("路径、查询参数与令牌不会展示或写入界面日志"),
                            ),
                    )
                    .child(
                        v_flex()
                            .w_full()
                            .gap_1p5()
                            .child(label_caption("订阅名称（可选）"))
                            .child(
                                Input::new(&self.deep_link.deep_link_name_input)
                                    .id("deep-link-name-input")
                                    .aria_label("确认导入订阅名称")
                                    .accessibility_id("deep-link-name-input")
                                    .disabled(self.deep_link.deep_link_busy)
                                    .h(px(40.)),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(theme::colors().text))
                                    .child("导入后立即启用"),
                            )
                            .child(
                                capsule_switch(
                                    "deep-link-activate-switch",
                                    self.deep_link.deep_link_activate,
                                    theme::colors().accent,
                                )
                                .disabled(self.deep_link.deep_link_busy)
                                .accessibility_label("确认导入后立即启用订阅")
                                .on_click(cx.listener(
                                    |this, checked, _, cx| {
                                        this.deep_link.deep_link_activate = *checked;
                                        cx.notify();
                                    },
                                )),
                            ),
                    )
                    .when_some(self.deep_link.deep_link_error.clone(), |col, error| {
                        col.child(
                            error_box()
                                .id("deep-link-error-text")
                                .text_sm()
                                .child(error),
                        )
                    })
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("dismiss-deep-link-import")
                                    .secondary()
                                    .h_10()
                                    .px_4()
                                    .label("取消导入")
                                    .accessibility_label("取消外部订阅导入")
                                    .disabled(self.deep_link.deep_link_busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.dismiss_deep_link_import_action(cx);
                                    })),
                            )
                            .child(
                                Button::new("confirm-deep-link-import")
                                    .primary()
                                    .h_10()
                                    .px_5()
                                    .label(if self.deep_link.deep_link_busy {
                                        "处理中…"
                                    } else {
                                        "确认并导入"
                                    })
                                    .loading(self.deep_link.deep_link_busy)
                                    .accessibility_label("确认并导入外部订阅")
                                    .disabled(self.deep_link.deep_link_busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.confirm_deep_link_import_action(cx);
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }
}
