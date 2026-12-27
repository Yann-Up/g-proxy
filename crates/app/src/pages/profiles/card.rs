use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{MergeTarget, NotificationLevel, ProfileKind, ProfileSummary};

use crate::theme;

use crate::components::controls::capsule_switch;
use crate::components::feedback::error_box;
use crate::components::primitives::accent_gradient;
use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::state::busy::ProfileActionKind;
use crate::state::formatting::format_bytes;
use crate::state::formatting::format_expire_time;
use crate::state::formatting::format_relative_time;

impl AppView {
    pub(crate) fn profile_card(
        &self,
        profile: &ProfileSummary,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let busy = self.profile_action_busy(&profile.id);
        let kind_label = match profile.kind {
            ProfileKind::Remote => "远程订阅",
            ProfileKind::Local => "本地导入",
        };
        let auto_update = if profile.auto_update {
            profile.interval_hours.map_or_else(
                || "自动更新开启".to_owned(),
                |hours| format!("每 {hours} 小时自动更新"),
            )
        } else {
            "自动更新已关闭".to_owned()
        };
        let updated = profile
            .last_updated_at
            .map_or_else(|| "尚未成功更新".to_owned(), format_relative_time);
        let profile_id = profile.id.clone();
        let profile_name = profile.name.clone();

        let mut card_el = card()
            .v_flex()
            .flex_1()
            .gap_3()
            .p_5()
            .when(profile.is_active, |c| {
                c.border_color(rgb(theme::colors().cyan))
                    .bg(linear_gradient(
                        135.,
                        linear_color_stop(rgb(theme::colors().node_gradient_start), 0.),
                        linear_color_stop(rgb(theme::colors().surface), 1.),
                    ))
            })
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Icon::new(if profile.is_active {
                                    IconName::CircleCheck
                                } else {
                                    IconName::Layers
                                })
                                .size_4()
                                .text_color(rgb(
                                    if profile.is_active {
                                        theme::colors().cyan
                                    } else {
                                        theme::colors().muted_text
                                    },
                                )),
                            )
                            .child(
                                div()
                                    .text_lg()
                                    .font_semibold()
                                    .text_color(rgb(theme::colors().text))
                                    .child(profile.name.clone()),
                            ),
                    )
                    .child(pill(
                        if profile.is_active {
                            "当前使用"
                        } else {
                            kind_label
                        },
                        if profile.is_active {
                            theme::colors().cyan_soft
                        } else {
                            theme::colors().surface_subtle
                        },
                        if profile.is_active {
                            theme::colors().cyan_text
                        } else {
                            theme::colors().muted_text
                        },
                    )),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(
                        profile
                            .url_display
                            .clone()
                            .unwrap_or_else(|| format!("来源：{kind_label}")),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(format!(
                                "{auto_update} · 更新策略：{} · {updated}",
                                crate::pages::profiles::edit_form::update_policy_label(
                                    profile.update_policy
                                )
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(match &profile.active_revision {
                                Some(rev) => {
                                    let short: String = rev.chars().take(8).collect();
                                    format!("版本 {short}")
                                }
                                None => "尚未提交有效版本".to_owned(),
                            }),
                    ),
            );

        if let Some(userinfo) = &profile.userinfo {
            let used = userinfo.upload.saturating_add(userinfo.download);
            let ratio = if userinfo.total > 0 {
                (used as f32 / userinfo.total as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let traffic_text = if userinfo.total > 0 {
                format!(
                    "已用 {} / {}",
                    format_bytes(used),
                    format_bytes(userinfo.total)
                )
            } else {
                format!("已用 {}（总量未知）", format_bytes(used))
            };
            let expire_text = userinfo
                .expire_unix_timestamp()
                .map(format_expire_time)
                .unwrap_or_else(|| "未提供到期时间".to_owned());
            card_el = card_el.child(
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(
                        div()
                            .h(px(7.))
                            .w_full()
                            .rounded_full()
                            .bg(rgb(theme::colors().surface_subtle))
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
                        h_flex()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(traffic_text),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(expire_text),
                            ),
                    ),
            );
        }

        card_el = card_el.child(
            h_flex()
                .w_full()
                .gap_2()
                .pt_1()
                .flex_wrap()
                .child(
                    Button::new(format!("profile-activate-{}", profile.id))
                        .primary()
                        .small()
                        .h_9()
                        .label("设为当前")
                        .loading(
                            self.profile_specific_busy(&profile_id, ProfileActionKind::Activate),
                        )
                        .disabled(profile.is_active || busy)
                        .accessibility_label(format!("启用订阅 {profile_name}"))
                        .on_click({
                            let id = profile_id.clone();
                            cx.listener(move |this, _, _, cx| {
                                this.run_profile_action(id.clone(), ProfileActionKind::Activate, cx)
                            })
                        }),
                )
                .child(
                    Button::new(format!("profile-refresh-{}", profile.id))
                        .secondary()
                        .small()
                        .h_9()
                        .label("立即更新")
                        .icon(Icon::new(IconName::RefreshCw).size_4())
                        .loading(
                            self.profile_specific_busy(&profile_id, ProfileActionKind::Refresh),
                        )
                        .disabled(!profile.has_url || busy)
                        .accessibility_label(format!("刷新订阅 {profile_name}"))
                        .on_click({
                            let id = profile_id.clone();
                            cx.listener(move |this, _, _, cx| {
                                this.run_profile_action(id.clone(), ProfileActionKind::Refresh, cx)
                            })
                        }),
                )
                .child(
                    Button::new(format!("profile-edit-{}", profile.id))
                        .ghost()
                        .small()
                        .h_9()
                        .label("编辑资料")
                        .accessibility_label(format!("编辑配置资料 {profile_name}"))
                        .disabled(busy)
                        .on_click({
                            let id = profile_id.clone();
                            cx.listener(move |this, _, window, cx| {
                                this.open_profile_edit_form(&id, window, cx);
                            })
                        }),
                )
                .when(
                    self.profiles.confirm_delete.as_deref() == Some(profile.id.as_str()),
                    |this| {
                        this.child(
                            Button::new(format!("profile-delete-confirm-{}", profile.id))
                                .outline()
                                .small()
                                .h_9()
                                .label("确认删除")
                                .loading(
                                    self.profile_specific_busy(
                                        &profile_id,
                                        ProfileActionKind::Delete,
                                    ),
                                )
                                .disabled(busy)
                                .accessibility_label(format!("确认删除订阅 {profile_name}"))
                                .on_click({
                                    let id = profile_id.clone();
                                    cx.listener(move |this, _, _, cx| {
                                        this.run_profile_action(
                                            id.clone(),
                                            ProfileActionKind::Delete,
                                            cx,
                                        )
                                    })
                                }),
                        )
                        .child(
                            Button::new(format!("profile-delete-cancel-{}", profile.id))
                                .ghost()
                                .small()
                                .h_9()
                                .label("取消")
                                .accessibility_label(format!("取消删除订阅 {profile_name}"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.profiles.confirm_delete = None;
                                    cx.notify();
                                })),
                        )
                    },
                )
                .when(
                    self.profiles.confirm_delete.as_deref() != Some(profile.id.as_str()),
                    |this| {
                        this.child(
                            Button::new(format!("profile-delete-{}", profile.id))
                                .ghost()
                                .small()
                                .h_9()
                                .label("删除")
                                .accessibility_label(format!("删除订阅 {profile_name}"))
                                .disabled(busy)
                                .on_click({
                                    let id = profile_id.clone();
                                    cx.listener(move |this, _, _, cx| {
                                        this.profiles.confirm_delete = Some(id.clone());
                                        cx.notify();
                                    })
                                }),
                        )
                    },
                ),
        );

        card_el = card_el.child(
            h_flex()
                .w_full()
                .gap_2()
                .pt_1()
                .flex_wrap()
                .child(
                    Button::new(format!("profile-merge-edit-{}", profile.id))
                        .secondary()
                        .small()
                        .h_9()
                        .label("覆写配置（Merge）")
                        .accessibility_label(format!("编辑订阅 {} 的 Merge 覆写配置", profile_name))
                        .on_click({
                            let id = profile_id.clone();
                            cx.listener(move |this, _, _, cx| {
                                this.open_merge_editor(
                                    MergeTarget::Profile {
                                        profile_id: id.clone(),
                                    },
                                    cx,
                                );
                            })
                        }),
                )
                .child(
                    Button::new(format!("profile-merge-effective-{}", profile.id))
                        .ghost()
                        .small()
                        .h_9()
                        .label("查看脱敏生效配置")
                        .accessibility_label(format!("查看订阅 {} 的脱敏生效配置", profile_name))
                        .on_click({
                            let id = profile_id.clone();
                            cx.listener(move |this, _, _, cx| {
                                this.open_merge_viewer(
                                    MergeTarget::Profile {
                                        profile_id: id.clone(),
                                    },
                                    cx,
                                );
                            })
                        }),
                ),
        );

        card_el = card_el.child(self.render_profile_schedule_controls(profile, cx));

        if let Some(error) = self.profiles.profile_errors.get(&profile.id) {
            card_el = card_el.child(error_box().w_full().text_xs().child(error.clone()));
        }

        card_el.into_any_element()
    }

    pub(crate) fn render_profile_schedule_controls(
        &self,
        profile: &ProfileSummary,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        if profile.kind != ProfileKind::Remote {
            return div().into_any_element();
        }
        let profile_id = profile.id.clone();
        let profile_name = profile.name.clone();
        let auto_busy = self
            .busy
            .ops
            .contains(&BusyOp::ProfileAutoUpdate(profile_id.clone()));
        let interval_busy = self
            .busy
            .ops
            .contains(&BusyOp::ProfileInterval(profile_id.clone()))
            || self.snapshot.auto_update.running_profile_id.as_deref() == Some(profile.id.as_str());
        let current_interval = profile.interval_hours;

        let interval_buttons = [24_u64, 72, 168].into_iter().map(|hours| {
            let selected = current_interval == Some(hours);
            let label = match hours {
                24 => "24小时".to_owned(),
                72 => "3天".to_owned(),
                168 => "7天".to_owned(),
                other => format!("{other}h"),
            };
            let btn = Button::new(format!("profile-interval-{profile_id}-{hours}"))
                .small()
                .h_8()
                .label(label)
                .selected(selected)
                .disabled(interval_busy || !profile.auto_update)
                .accessibility_label(format!("设置订阅 {profile_name} 更新间隔为 {hours} 小时"))
                .on_click({
                    let id = profile_id.clone();
                    cx.listener(move |this, _, _, cx| {
                        this.set_profile_interval(id.clone(), Some(hours), cx);
                    })
                });
            if selected {
                btn.primary()
            } else {
                btn.secondary()
            }
        });

        card()
            .v_flex()
            .w_full()
            .gap_2()
            .rounded_lg()
            .bg(rgb(theme::colors().surface_subtle))
            .p_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().text))
                            .child(format!(
                                "单订阅自动更新 · 当前 {} 小时",
                                current_interval.unwrap_or(24)
                            )),
                    )
                    .child(
                        capsule_switch(
                            format!("profile-auto-update-{profile_id}"),
                            profile.auto_update,
                            theme::colors().accent,
                        )
                        .disabled(auto_busy)
                        .accessibility_label(format!("切换订阅 {profile_name} 自动更新"))
                        .on_click({
                            let id = profile_id.clone();
                            cx.listener(move |this, checked, _, cx| {
                                this.set_profile_auto_update(id.clone(), *checked, cx);
                            })
                        }),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("自定义间隔"),
                    )
                    .child(h_flex().gap_1().children(interval_buttons)),
            )
            .into_any_element()
    }

    pub(crate) fn set_profile_auto_update(
        &mut self,
        profile_id: String,
        enabled: bool,
        cx: &mut Context<Self>,
    ) {
        let key = BusyOp::ProfileAutoUpdate(profile_id.clone());
        if self.busy.ops.contains(&key) {
            return;
        }
        self.busy.ops.insert(key.clone());
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor
                .set_subscription_auto_update(&profile_id, enabled)
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&key);
                match result {
                    Ok(profile) => this.apply_status(
                        format!(
                            "订阅「{}」自动更新已{}",
                            profile.name,
                            if enabled { "开启" } else { "关闭" }
                        ),
                        NotificationLevel::Success,
                        cx,
                    ),
                    Err(err) => this.apply_status(
                        format!("设置订阅自动更新失败：{}", err.message),
                        NotificationLevel::Error,
                        cx,
                    ),
                }
            });
        })
        .detach();
    }

    pub(crate) fn set_profile_interval(
        &mut self,
        profile_id: String,
        hours: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        let key = BusyOp::ProfileInterval(profile_id.clone());
        if self.busy.ops.contains(&key) {
            return;
        }
        self.busy.ops.insert(key.clone());
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_subscription_interval(&profile_id, hours).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&key);
                match result {
                    Ok(profile) => this.apply_status(
                        format!(
                            "订阅「{}」更新间隔已设为 {} 小时",
                            profile.name,
                            profile.interval_hours.unwrap_or(24)
                        ),
                        NotificationLevel::Success,
                        cx,
                    ),
                    Err(err) => this.apply_status(
                        format!("设置更新间隔失败：{}", err.message),
                        NotificationLevel::Error,
                        cx,
                    ),
                }
            });
        })
        .detach();
    }
}
