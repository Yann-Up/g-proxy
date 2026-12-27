use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{
    NotificationLevel, ProfileEditPatch, ProfileKind, ProfileSummary, SubscriptionUpdatePolicy,
    validate_profile_subscription_url, validate_profile_user_agent,
};

use crate::components::controls::segmented_filter_button;
use crate::components::feedback::error_box;
use crate::components::primitives::{card, label_caption, section_heading};
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::theme;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EditCompletionOutcome {
    pub(crate) close_form: bool,
    pub(crate) reset_saving: bool,
    pub(crate) form_error: Option<String>,
    pub(crate) status_message: String,
    pub(crate) level: NotificationLevel,
}

pub(crate) fn reduce_edit_completion(
    open_form_profile_id: Option<&str>,
    target_profile_id: &str,
    outcome: Result<(ProfileKind, String), String>,
) -> EditCompletionOutcome {
    let open_matches = open_form_profile_id == Some(target_profile_id);
    match outcome {
        Ok((kind, name)) => {
            let status_message = match kind {
                ProfileKind::Remote => format!(
                    "已保存配置「{name}」的资料修改（未自动更新；如需应用新地址或 User-Agent，请单独点击「立即更新」）"
                ),
                ProfileKind::Local => {
                    format!("已保存本地配置「{name}」的名称与资料修改")
                }
            };
            EditCompletionOutcome {
                close_form: open_matches,
                reset_saving: false,
                form_error: None,
                status_message,
                level: NotificationLevel::Success,
            }
        }
        Err(err_message) => {
            let detail = format!("保存配置修改失败：{err_message}");
            EditCompletionOutcome {
                close_form: false,
                reset_saving: open_matches,
                form_error: open_matches.then(|| detail.clone()),
                status_message: detail,
                level: NotificationLevel::Error,
            }
        }
    }
}

pub(crate) fn update_policy_label(policy: SubscriptionUpdatePolicy) -> &'static str {
    match policy {
        SubscriptionUpdatePolicy::Auto => "自动",
        SubscriptionUpdatePolicy::Direct => "直连",
        SubscriptionUpdatePolicy::Proxy => "代理",
    }
}

/// Builds the exact `ProfileEditPatch` for `edit_subscription`. A blank remote URL means "keep the
/// existing URL" (never writes back the redacted `url_display`); local profiles never carry `url`.
pub(crate) fn build_profile_edit_patch(
    kind: ProfileKind,
    current_name: &str,
    current_user_agent: Option<&str>,
    name_input: &str,
    url_input: &str,
    user_agent_input: &str,
    update_policy: SubscriptionUpdatePolicy,
) -> Result<ProfileEditPatch, String> {
    let name = name_input.trim();
    let name_chars = name.chars().count();
    if name.is_empty() || name_chars > 128 || name.chars().any(char::is_control) {
        return Err("配置名称须为 1-128 个字符，且不能包含控制字符".to_owned());
    }
    let name_patch = if name != current_name {
        Some(name.to_owned())
    } else {
        None
    };

    let url_trim = url_input.trim();
    let url_patch = if kind == ProfileKind::Remote {
        if url_trim.is_empty() {
            None
        } else {
            validate_profile_subscription_url(url_trim).map_err(|_| {
                "远程订阅地址无效：须为 1-4096 字节的 http:// 或 https:// 地址，且不能内嵌账号密码".to_owned()
            })?;
            Some(url_trim.to_owned())
        }
    } else {
        if !url_trim.is_empty() {
            return Err("本地导入配置不支持设置远程订阅地址".to_owned());
        }
        None
    };

    let ua_trim = user_agent_input.trim();
    validate_profile_user_agent(ua_trim).map_err(|_| {
        "自定义 User-Agent 须为不超过 256 字节的可见 ASCII 字符（留空则清除自定义值）".to_owned()
    })?;
    let user_agent_patch = if ua_trim != current_user_agent.unwrap_or("") {
        Some(ua_trim.to_owned())
    } else {
        None
    };

    Ok(ProfileEditPatch {
        name: name_patch,
        url: url_patch,
        user_agent: user_agent_patch,
        update_policy: Some(update_policy),
    })
}

pub(crate) struct ProfileEditFormState {
    pub(crate) profile_id: String,
    pub(crate) is_remote: bool,
    pub(crate) url_display_hint: Option<String>,
    pub(crate) current_name: String,
    pub(crate) current_user_agent: Option<String>,
    pub(crate) update_policy: SubscriptionUpdatePolicy,
    pub(crate) name_input: Entity<InputState>,
    pub(crate) url_input: Entity<InputState>,
    pub(crate) user_agent_input: Entity<InputState>,
    pub(crate) error: Option<String>,
    pub(crate) saving: bool,
}

impl AppView {
    pub(crate) fn open_profile_edit_form(
        &mut self,
        profile_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(profile) = self
            .snapshot
            .profiles
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
        else {
            return;
        };
        self.open_profile_edit_form_for_summary(&profile, window, cx);
    }

    pub(crate) fn open_profile_edit_form_for_summary(
        &mut self,
        profile: &ProfileSummary,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let name_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(profile.name.clone())
                .placeholder("输入配置名称")
        });
        let url_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("留空保持当前远程地址不变；输入新 http(s):// 地址以更换")
        });
        let user_agent_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(profile.user_agent.clone().unwrap_or_default())
                .placeholder("留空则使用默认 User-Agent")
        });
        self.profiles.edit_form = Some(ProfileEditFormState {
            profile_id: profile.id.clone(),
            is_remote: profile.kind == ProfileKind::Remote,
            url_display_hint: profile.url_display.clone(),
            current_name: profile.name.clone(),
            current_user_agent: profile.user_agent.clone(),
            update_policy: profile.update_policy,
            name_input,
            url_input,
            user_agent_input,
            error: None,
            saving: false,
        });
        cx.notify();
    }

    pub(crate) fn close_profile_edit_form(&mut self, cx: &mut Context<Self>) {
        if self
            .profiles
            .edit_form
            .as_ref()
            .is_some_and(|form| form.saving)
        {
            return;
        }
        self.profiles.edit_form = None;
        cx.notify();
    }

    pub(crate) fn submit_profile_edit(&mut self, cx: &mut Context<Self>) {
        let Some(form) = self.profiles.edit_form.as_ref() else {
            return;
        };
        if form.saving {
            return;
        }
        let profile_id = form.profile_id.clone();
        if self
            .busy
            .ops
            .contains(&BusyOp::EditProfile(profile_id.clone()))
        {
            return;
        }
        let kind = if form.is_remote {
            ProfileKind::Remote
        } else {
            ProfileKind::Local
        };
        let current_name = form.current_name.clone();
        let current_ua = form.current_user_agent.clone();
        let policy = form.update_policy;
        let name_val = form.name_input.read(cx).value().to_string();
        let url_val = form.url_input.read(cx).value().to_string();
        let ua_val = form.user_agent_input.read(cx).value().to_string();

        let patch = match build_profile_edit_patch(
            kind,
            &current_name,
            current_ua.as_deref(),
            &name_val,
            &url_val,
            &ua_val,
            policy,
        ) {
            Ok(patch) => patch,
            Err(message) => {
                if let Some(form) = self.profiles.edit_form.as_mut() {
                    form.error = Some(message.clone());
                }
                self.apply_status(message, NotificationLevel::Error, cx);
                return;
            }
        };

        if let Some(form) = self.profiles.edit_form.as_mut() {
            form.saving = true;
            form.error = None;
        }
        self.busy
            .ops
            .insert(BusyOp::EditProfile(profile_id.clone()));
        self.shell.status = "正在保存配置资料修改（不会自动下载更新）…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.edit_subscription(&profile_id, patch).await;
            let _ = this.update(cx, |this, cx| {
                this.busy
                    .ops
                    .remove(&BusyOp::EditProfile(profile_id.clone()));
                let open_id = this
                    .profiles
                    .edit_form
                    .as_ref()
                    .map(|form| form.profile_id.as_str());
                let outcome = reduce_edit_completion(
                    open_id,
                    &profile_id,
                    result
                        .map(|updated| (updated.kind, updated.name))
                        .map_err(|err| err.message),
                );
                if outcome.close_form {
                    this.profiles.edit_form = None;
                } else if let Some(form) = this
                    .profiles
                    .edit_form
                    .as_mut()
                    .filter(|form| form.profile_id == profile_id)
                {
                    if outcome.reset_saving {
                        form.saving = false;
                    }
                    if let Some(err) = &outcome.form_error {
                        form.error = Some(err.clone());
                    }
                }
                this.apply_status(outcome.status_message, outcome.level, cx);
            });
        })
        .detach();
    }

    pub(crate) fn render_profile_edit_modal(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let form = self.profiles.edit_form.as_ref()?;
        let saving = form.saving;
        let policy = form.update_policy;
        let url_hint = form
            .url_display_hint
            .clone()
            .unwrap_or_else(|| "未记录".to_owned());

        let mut card_el = card()
            .id("profile-edit-dialog")
            .role(Role::Dialog)
            .aria_label("编辑订阅配置资料")
            .v_flex()
            .w(px(560.))
            .gap_4()
            .p_6()
            .bg(rgb(theme::colors().surface_elevated))
            .border_color(rgb(theme::colors().cyan))
            .shadow_lg()
            .child(section_heading(
                "编辑配置资料",
                "仅保存名称、地址或更新策略资料；保存不会自动抓取订阅或切换启用配置。",
            ))
            .child(
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(label_caption("配置名称"))
                    .child(
                        Input::new(&form.name_input)
                            .id("edit-profile-name-input")
                            .aria_label("编辑配置名称")
                            .accessibility_id("edit-profile-name-input")
                            .disabled(saving)
                            .h(px(40.)),
                    ),
            );

        if form.is_remote {
            card_el = card_el.child(
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(label_caption(format!("当前远程地址（已脱敏）：{url_hint}")))
                    .child(
                        Input::new(&form.url_input)
                            .id("edit-profile-url-input")
                            .aria_label("新的远程订阅地址（留空保持不变）")
                            .accessibility_id("edit-profile-url-input")
                            .disabled(saving)
                            .cleanable(true)
                            .h(px(40.)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("为保护订阅令牌，地址框默认留空；只有输入新地址才会更换 URL"),
                    ),
            );
        } else {
            card_el = card_el.child(
                div()
                    .w_full()
                    .rounded_lg()
                    .bg(rgb(theme::colors().surface_subtle))
                    .px_3()
                    .py_2()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("本地导入配置没有远程订阅地址，不支持设置 URL"),
            );
        }

        card_el = card_el
            .child(
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(label_caption("自定义 User-Agent（可选，留空清除）"))
                    .child(
                        Input::new(&form.user_agent_input)
                            .id("edit-profile-ua-input")
                            .aria_label("自定义订阅 User-Agent")
                            .accessibility_id("edit-profile-ua-input")
                            .disabled(saving)
                            .cleanable(true)
                            .h(px(40.)),
                    ),
            )
            .child(
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(label_caption("订阅更新策略"))
                    .child(
                        h_flex().gap_2().children(
                            [
                                SubscriptionUpdatePolicy::Auto,
                                SubscriptionUpdatePolicy::Direct,
                                SubscriptionUpdatePolicy::Proxy,
                            ]
                            .into_iter()
                            .map(|option| {
                                segmented_filter_button(
                                    format!("edit-profile-policy-{}", option.as_str()),
                                    format!(
                                        "{}（{}）",
                                        update_policy_label(option),
                                        option.as_str()
                                    ),
                                    format!("将更新策略设为{}", update_policy_label(option)),
                                    policy == option,
                                )
                                .disabled(saving)
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if let Some(form) = this.profiles.edit_form.as_mut() {
                                            if !form.saving {
                                                form.update_policy = option;
                                            }
                                            cx.notify();
                                        }
                                    },
                                ))
                            }),
                        ),
                    ),
            )
            .when_some(form.error.clone(), |col, error| {
                col.child(
                    error_box()
                        .id("profile-edit-error-text")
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
                        Button::new("cancel-edit-profile")
                            .ghost()
                            .small()
                            .h_9()
                            .label("取消")
                            .disabled(saving)
                            .accessibility_label("取消编辑配置资料")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.close_profile_edit_form(cx);
                            })),
                    )
                    .child(
                        Button::new("save-edit-profile")
                            .primary()
                            .small()
                            .h_9()
                            .px_4()
                            .label(if saving {
                                "保存中…"
                            } else {
                                "保存资料"
                            })
                            .loading(saving)
                            .disabled(saving)
                            .accessibility_label("保存配置资料修改")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.submit_profile_edit(cx);
                            })),
                    ),
            );

        Some(
            div()
                .id("profile-edit-modal-backdrop")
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
                                this.close_profile_edit_form(cx);
                            });
                        }
                    }
                })
                .child(card_el)
                .into_any_element(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{build_profile_edit_patch, reduce_edit_completion, update_policy_label};
    use gpui_proxy_app_service::{ProfileKind, SubscriptionUpdatePolicy};

    #[test]
    fn edit_patch_blank_url_keeps_secret_url_and_local_rejects_url() {
        let redacted_hint = "https://example.com/<redacted>";
        assert_ne!(redacted_hint, "");
        let patch = build_profile_edit_patch(
            ProfileKind::Remote,
            "旧名称",
            Some("OldUA"),
            " 新名称 ",
            "   ",
            "NewUA/2.0",
            SubscriptionUpdatePolicy::Proxy,
        )
        .unwrap();
        assert_eq!(patch.name.as_deref(), Some("新名称"));
        assert_eq!(patch.url, None);
        assert_eq!(patch.user_agent.as_deref(), Some("NewUA/2.0"));
        assert_eq!(patch.update_policy, Some(SubscriptionUpdatePolicy::Proxy));

        let unchanged_ua = build_profile_edit_patch(
            ProfileKind::Remote,
            "旧名称",
            Some("SameUA"),
            "旧名称",
            "",
            "SameUA",
            SubscriptionUpdatePolicy::Auto,
        )
        .unwrap();
        assert!(
            unchanged_ua.name.is_none()
                && unchanged_ua.url.is_none()
                && unchanged_ua.user_agent.is_none()
        );

        let cleared_ua = build_profile_edit_patch(
            ProfileKind::Local,
            "本地",
            Some("CustomUA"),
            "本地",
            "",
            "",
            SubscriptionUpdatePolicy::Direct,
        )
        .unwrap();
        assert_eq!(cleared_ua.user_agent.as_deref(), Some(""));
        assert_eq!(cleared_ua.url, None);

        let err = build_profile_edit_patch(
            ProfileKind::Local,
            "本地",
            None,
            "本地",
            "https://example.com/tokenSecret",
            "",
            SubscriptionUpdatePolicy::Auto,
        )
        .unwrap_err();
        assert!(!err.contains("tokenSecret"));

        let cred_err = build_profile_edit_patch(
            ProfileKind::Remote,
            "远程",
            None,
            "远程",
            "https://user:credentialSecret99@example.com/sub?token=querySecret",
            "",
            SubscriptionUpdatePolicy::Auto,
        )
        .unwrap_err();
        assert!(!cred_err.contains("credentialSecret99") && !cred_err.contains("querySecret"));

        assert!(
            build_profile_edit_patch(
                ProfileKind::Remote,
                "远程",
                None,
                "",
                "",
                "",
                SubscriptionUpdatePolicy::Auto
            )
            .is_err()
        );
        assert!(
            build_profile_edit_patch(
                ProfileKind::Remote,
                "远程",
                None,
                &"长".repeat(129),
                "",
                "",
                SubscriptionUpdatePolicy::Auto
            )
            .is_err()
        );
        assert!(
            build_profile_edit_patch(
                ProfileKind::Remote,
                "远程",
                None,
                "ok",
                "",
                "中文UA",
                SubscriptionUpdatePolicy::Auto
            )
            .is_err()
        );
        assert_eq!(update_policy_label(SubscriptionUpdatePolicy::Auto), "自动");
        assert_eq!(
            update_policy_label(SubscriptionUpdatePolicy::Direct),
            "直连"
        );
        assert_eq!(update_policy_label(SubscriptionUpdatePolicy::Proxy), "代理");
    }

    #[test]
    fn edit_completion_reducer_only_closes_or_mutates_matching_open_form() {
        use gpui_proxy_app_service::{NotificationLevel, ProfileKind};
        let remote_ok = Ok((ProfileKind::Remote, "远程".to_owned()));
        let same = reduce_edit_completion(Some("p1"), "p1", remote_ok.clone());
        assert!(same.close_form && !same.reset_saving && same.form_error.is_none());
        assert_eq!(same.level, NotificationLevel::Success);
        assert!(same.status_message.contains("未自动更新"));

        let other = reduce_edit_completion(Some("p2"), "p1", remote_ok);
        assert!(
            !other.close_form,
            "late completion for p1 must not close open form p2"
        );
        assert!(other.status_message.contains("远程"));

        let failed_same = reduce_edit_completion(Some("p1"), "p1", Err("校验失败".to_owned()));
        assert!(!failed_same.close_form && failed_same.reset_saving);
        assert_eq!(
            failed_same.form_error.as_deref(),
            Some("保存配置修改失败：校验失败")
        );
        assert_eq!(failed_same.level, NotificationLevel::Error);

        let failed_other = reduce_edit_completion(Some("p2"), "p1", Err("校验失败".to_owned()));
        assert!(
            !failed_other.close_form
                && !failed_other.reset_saving
                && failed_other.form_error.is_none()
        );
        let closed = reduce_edit_completion(None, "p1", Err("校验失败".to_owned()));
        assert!(!closed.close_form && !closed.reset_saving && closed.form_error.is_none());
    }
}
