pub(crate) mod card;
pub(crate) mod edit_form;
pub(crate) mod local_import;
pub(crate) mod merge;
pub(crate) mod share_links;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::Input;
use gpui_kit::component::{Disableable as _, Icon, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::theme;

use crate::components::controls::capsule_switch;
use crate::components::feedback::error_box;
use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::components::primitives::section_heading;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::state::busy::ProfileActionKind;
use crate::state::formatting::validate_subscription_url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClipboardImportKind {
    SubscriptionUrl(String),
    ShareLinks { text: String, count: usize },
    Empty,
    Unrecognized,
}

pub(crate) fn classify_clipboard_import(raw: &str) -> ClipboardImportKind {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ClipboardImportKind::Empty;
    }
    if !trimmed.contains('\n')
        && !trimmed.contains('\r')
        && validate_subscription_url(trimmed).is_ok()
    {
        return ClipboardImportKind::SubscriptionUrl(trimmed.to_owned());
    }
    let preview = core_manager::preview_share_links(trimmed);
    if !preview.items.is_empty() {
        return ClipboardImportKind::ShareLinks {
            text: trimmed.to_owned(),
            count: preview.items.len(),
        };
    }
    ClipboardImportKind::Unrecognized
}

impl AppView {
    pub(crate) fn import_from_clipboard(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            self.apply_status(
                "剪贴板为空或不包含文本内容".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        };
        match classify_clipboard_import(&text) {
            ClipboardImportKind::SubscriptionUrl(url) => {
                self.profiles.subscription_error = None;
                self.profiles.url_input.update(cx, |input, cx| {
                    input.set_value(url, window, cx);
                });
                self.apply_status(
                    "已从剪贴板填入订阅地址，确认无误后点击「添加订阅」".to_owned(),
                    NotificationLevel::Success,
                    cx,
                );
            }
            ClipboardImportKind::ShareLinks { text, count } => {
                let preview = core_manager::preview_share_links(&text);
                self.profiles.links_error = None;
                self.profiles.links_preview = Some(preview);
                self.profiles.links_input.update(cx, |input, cx| {
                    input.set_value(text, window, cx);
                });
                self.apply_status(
                    format!("已从剪贴板识别 {count} 个节点分享链接，请确认预览后导入"),
                    NotificationLevel::Success,
                    cx,
                );
            }
            ClipboardImportKind::Empty => {
                self.apply_status(
                    "剪贴板为空或不包含文本内容".to_owned(),
                    NotificationLevel::Warning,
                    cx,
                );
            }
            ClipboardImportKind::Unrecognized => {
                self.apply_status(
                    "剪贴板中未识别到有效的 http(s) 订阅地址或节点分享链接".to_owned(),
                    NotificationLevel::Warning,
                    cx,
                );
            }
        }
    }
    pub(crate) fn submit_subscription(&mut self, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::AddSubscription) {
            return;
        }
        let url = self.profiles.url_input.read(cx).value().trim().to_string();
        if let Err(error) = validate_subscription_url(&url) {
            let message = error.to_owned();
            self.profiles.subscription_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Error, cx);
            return;
        }
        let name_value = self.profiles.name_input.read(cx).value().trim().to_string();
        let name = if name_value.is_empty() {
            None
        } else {
            Some(name_value)
        };
        let activate = self.profiles.activate_on_add;
        self.profiles.subscription_error = None;
        self.busy.ops.insert(BusyOp::AddSubscription);
        self.shell.status = "正在下载、解析并应用订阅配置…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        self.push_log("INFO", "开始提交添加订阅请求（地址不写入日志）".to_owned());
        cx.notify();

        let actor = self.actor.clone();
        let url_input = self.profiles.url_input.clone();
        let name_input = self.profiles.name_input.clone();
        let window_handle = self.window_handle;
        cx.spawn(async move |this, cx| {
            let result = actor.add_subscription(url, name, activate).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::AddSubscription);
                match result {
                    Ok(added) => {
                        let message = if added.skipped_count > 0 {
                            format!(
                                "已添加订阅「{}」：导入 {} 个节点，跳过 {} 个不兼容项",
                                added.name, added.imported_count, added.skipped_count
                            )
                        } else {
                            format!(
                                "已添加订阅「{}」：导入 {} 个节点",
                                added.name, added.imported_count
                            )
                        };
                        let _ = window_handle.update(cx, |_, window, app| {
                            url_input.update(app, |state, cx| {
                                state.set_value("", window, cx);
                            });
                            name_input.update(app, |state, cx| {
                                state.set_value("", window, cx);
                            });
                        });
                        this.profiles.subscription_error = None;
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("添加订阅失败：{}", err.message);
                        this.profiles.subscription_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn run_profile_action(
        &mut self,
        profile_id: String,
        kind: ProfileActionKind,
        cx: &mut Context<Self>,
    ) {
        let key = BusyOp::Profile {
            id: profile_id.clone(),
            kind,
        };
        if self.profile_action_busy(&profile_id) {
            return;
        }
        if kind == ProfileActionKind::Delete {
            self.profiles.confirm_delete = None;
        }
        self.busy.ops.insert(key.clone());
        self.profiles.profile_errors.remove(&profile_id);
        let label = match kind {
            ProfileActionKind::Activate => "启用配置",
            ProfileActionKind::Refresh => "更新订阅",
            ProfileActionKind::Delete => "删除配置",
        };
        self.shell.status = format!("正在{label}…");
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = match kind {
                ProfileActionKind::Activate => actor
                    .activate_subscription(&profile_id)
                    .await
                    .map(|r| format!("已启用配置「{}」", r.name)),
                ProfileActionKind::Refresh => {
                    actor.refresh_subscription(&profile_id).await.map(|r| {
                        format!(
                            "订阅「{}」更新完成：导入 {} 个节点",
                            r.name, r.imported_count
                        )
                    })
                }
                ProfileActionKind::Delete => actor
                    .delete_subscription(&profile_id)
                    .await
                    .map(|_| "订阅配置已删除".to_owned()),
            };
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&key);
                match result {
                    Ok(message) => {
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let detail = format!("{label}失败：{}", err.message);
                        this.profiles
                            .profile_errors
                            .insert(profile_id, detail.clone());
                        this.apply_status(detail, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn profile_action_busy(&self, profile_id: &str) -> bool {
        self.busy
            .ops
            .iter()
            .any(|op| matches!(op, BusyOp::Profile { id, .. } if id == profile_id))
            || self.snapshot.busy.refreshing_profiles.contains(profile_id)
            || self
                .snapshot
                .busy
                .active
                .as_ref()
                .and_then(|active| active.profile_id.as_deref())
                == Some(profile_id)
    }

    pub(crate) fn profile_specific_busy(&self, profile_id: &str, kind: ProfileActionKind) -> bool {
        self.busy.ops.iter().any(
            |op| matches!(op, BusyOp::Profile { id, kind: k } if id == profile_id && *k == kind),
        ) || (kind == ProfileActionKind::Refresh
            && self.snapshot.busy.refreshing_profiles.contains(profile_id))
    }

    pub(crate) fn render_profiles(&self, cx: &mut Context<Self>) -> AnyElement {
        let adding = self.busy.ops.contains(&BusyOp::AddSubscription);
        let profiles = &self.snapshot.profiles.profiles;
        let mut list = v_flex().w_full().gap_4().child(
            h_flex()
                .items_center()
                .justify_between()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2p5()
                        .child(section_heading("订阅管理", ""))
                        .child(pill(
                            format!("{} 个配置", profiles.len()),
                            theme::colors().cyan_soft,
                            theme::colors().cyan_text,
                        )),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            Button::new("profiles-import-clipboard")
                                .secondary()
                                .small()
                                .h_8()
                                .label("从剪贴板识别导入")
                                .icon(Icon::new(IconName::Copy).size_4())
                                .disabled(adding)
                                .accessibility_label("从剪贴板识别订阅地址或节点分享链接并填入表单")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.import_from_clipboard(window, cx);
                                })),
                        )
                        .child(pill(
                            if self.snapshot.core.is_running() {
                                "内核运行中"
                            } else {
                                "内核已停止"
                            },
                            if self.snapshot.core.is_running() {
                                theme::colors().accent_soft
                            } else {
                                theme::colors().surface_subtle
                            },
                            if self.snapshot.core.is_running() {
                                theme::colors().accent_text
                            } else {
                                theme::colors().muted_text
                            },
                        )),
                ),
        );

        list = list.child(self.render_subscription_form(cx, adding));
        list = list.child(self.render_local_yaml_import_card(cx));
        list = list.child(self.render_global_merge_card(cx));
        list = list.child(self.render_share_link_import_card(cx));

        if profiles.is_empty() {
            list = list.child(
                card()
                    .v_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .py_10()
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text))
                            .child("尚未添加订阅配置"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("添加远程订阅后，可在这里刷新、切换启用或删除配置。"),
                    ),
            );
        } else {
            let mut rows = Vec::new();
            for chunk in profiles.chunks(2) {
                let mut row = h_flex().w_full().gap_4().items_stretch();
                for profile in chunk {
                    row = row.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(self.profile_card(profile, cx)),
                    );
                }
                for _ in chunk.len()..2 {
                    row = row.child(div().flex_1());
                }
                rows.push(row.into_any_element());
            }
            list = list.child(v_flex().w_full().gap_4().children(rows));
        }
        list.into_any_element()
    }

    pub(crate) fn render_subscription_form(
        &self,
        cx: &mut Context<Self>,
        adding: bool,
    ) -> AnyElement {
        card()
            .v_flex()
            .w_full()
            .gap_3p5()
            .p_5()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(section_heading("导入远程订阅", ""))
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("添加后立即启用"),
                            )
                            .child(
                                capsule_switch(
                                    "activate-on-add",
                                    self.profiles.activate_on_add,
                                    theme::colors().primary,
                                )
                                .disabled(adding)
                                .accessibility_label("添加后立即启用")
                                .on_click(cx.listener(
                                    |this, checked, _, cx| {
                                        this.profiles.activate_on_add = *checked;
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_3()
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&self.profiles.url_input)
                                .id("subscription-url-input")
                                .aria_label("订阅地址 URL")
                                .accessibility_id("subscription-url-input")
                                .disabled(adding)
                                .cleanable(true)
                                .h(px(40.)),
                        ),
                    )
                    .child(
                        div().w(px(230.)).flex_shrink_0().child(
                            Input::new(&self.profiles.name_input)
                                .id("subscription-name-input")
                                .aria_label("订阅名称（可选）")
                                .disabled(adding)
                                .h(px(40.)),
                        ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .flex_shrink_0()
                            .child(
                                Button::new("preview-url-confirm-import")
                                    .secondary()
                                    .h_10()
                                    .px_3()
                                    .label("经确认导入")
                                    .accessibility_label("通过确认对话框导入当前订阅地址")
                                    .disabled(adding || self.deep_link.deep_link_busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.request_url_confirmation(cx);
                                    })),
                            )
                            .child(
                                Button::new("add-subscription")
                                    .primary()
                                    .h_10()
                                    .px_5()
                                    .label(if adding {
                                        "正在添加…"
                                    } else {
                                        "添加订阅"
                                    })
                                    .icon(Icon::new(IconName::Plus).size_4())
                                    .loading(adding)
                                    .disabled(adding)
                                    .accessibility_label("添加订阅")
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.submit_subscription(cx)),
                                    ),
                            ),
                    ),
            )
            .when_some(self.profiles.subscription_error.clone(), |this, error| {
                this.child(
                    error_box()
                        .w_full()
                        .id("subscription-inline-error")
                        .text_sm()
                        .child(error),
                )
            })
            .into_any_element()
    }
}
