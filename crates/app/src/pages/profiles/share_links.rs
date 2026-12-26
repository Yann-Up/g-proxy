use core_manager::preview_share_links;
use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::{Input, Textarea};
use gpui_kit::component::{Disableable as _, Icon};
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

impl AppView {
    pub(crate) fn render_share_link_import_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let importing = self.busy.ops.contains(&BusyOp::ImportLinks);
        let preview = self.profiles.links_preview.clone().unwrap_or_default();
        let candidate_count = preview.items.len();
        let skipped_count = preview.skipped.len();
        let can_import = candidate_count > 0 && !importing;

        let preview_items: Vec<AnyElement> = preview
            .items
            .iter()
            .take(10)
            .map(|item| {
                pill(
                    format!("#{} {} · {}", item.line, item.scheme, item.display_name),
                    theme::colors().surface_subtle,
                    theme::colors().text,
                )
                .into_any_element()
            })
            .collect();
        let skip_items: Vec<String> = preview
            .skipped
            .iter()
            .take(5)
            .map(|s| format!("第 {} 行 [{}]：{}", s.line, s.scheme, s.reason))
            .collect();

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
                    .child(section_heading("批量导入节点分享链接", ""))
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("导入后立即启用"),
                            )
                            .child(
                                capsule_switch("links-activate-switch", self.profiles.activate_links, theme::colors().primary)
                                    .disabled(importing)
                                    .accessibility_label("分享链接导入后立即启用")
                                    .on_click(cx.listener(|this, checked, _, cx| {
                                        this.profiles.activate_links = *checked;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .child(
                Textarea::new(&self.profiles.links_input)
                    .aria_label("多行分享链接输入")
                    .accessibility_id("share-links-textarea")
                    .disabled(importing)
                    .h(px(116.)),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div().w(px(280.)).child(
                            Input::new(&self.profiles.links_name_input)
                                .id("share-links-name-input")
                                .aria_label("分享链接本地配置名称")
                                .accessibility_id("share-links-name-input")
                                .disabled(importing)
                                .h(px(38.)),
                        ),
                    )
                    .child(
                        Button::new("import-share-links")
                            .primary()
                            .h_10()
                            .px_5()
                            .label(if importing {
                                "正在导入…"
                            } else {
                                "确认导入分享链接"
                            })
                            .icon(Icon::new(IconName::Plus).size_4())
                            .loading(importing)
                            .disabled(!can_import)
                            .accessibility_label(format!(
                                "确认导入 {candidate_count} 个分享链接节点"
                            ))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.submit_local_links(cx);
                            })),
                    ),
            )
            .when(candidate_count > 0 || skipped_count > 0, |col| {
                col.child(
                    v_flex()
                        .w_full()
                        .gap_2()
                        .rounded_lg()
                        .border_1()
                        .border_color(rgb(theme::colors().border))
                        .bg(rgb(theme::colors().surface_subtle))
                        .p_3()
                        .child(
                            div()
                                .id("share-link-preview-summary")
                                .role(Role::Label)
                                .aria_label(format!("分享链接预览：候选 {candidate_count} 个，跳过 {skipped_count} 行"))
                                .text_xs()
                                .font_medium()
                                .text_color(rgb(theme::colors().text))
                                .child(format!(
                                    "导入预览：候选 {candidate_count} 个节点 · 跳过 {skipped_count} 行{}",
                                    if candidate_count > 10 {
                                        "（仅展示前 10 个）".to_string()
                                    } else {
                                        String::new()
                                    }
                                )),
                        )
                        .when(!preview_items.is_empty(), |col| {
                            col.child(h_flex().w_full().gap_2().flex_wrap().children(preview_items))
                        })
                        .children(skip_items.into_iter().map(|text| {
                            div()
                                .text_xs()
                                .text_color(rgb(theme::colors().warning))
                                .child(format!("跳过：{text}"))
                                .into_any_element()
                        })),
                )
            })
            .when_some(self.profiles.links_import_summary.clone(), |col, summary| {
                col.child(
                    div()
                        .id("share-link-import-summary")
                        .text_xs()
                        .font_medium()
                        .text_color(rgb(theme::colors().accent_text))
                        .child(summary),
                )
            })
            .when_some(self.profiles.links_error.clone(), |col, error| {
                col.child(
                    error_box().id("share-links-inline-error").text_sm()
                        .child(error),
                )
            })
            .into_any_element()
    }

    pub(crate) fn submit_local_links(&mut self, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::ImportLinks) {
            return;
        }
        let text = self.profiles.links_input.read(cx).value().to_string();
        let preview = preview_share_links(&text);
        if preview.items.is_empty() {
            self.profiles.links_error =
                Some("没有可导入的分享链接行，请先粘贴 ss/vmess/trojan/vless 链接".to_owned());
            self.profiles.links_preview = Some(preview);
            self.apply_status(
                "分享链接导入预览无可导入项".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        let raw_name = self
            .profiles
            .links_name_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let name = if raw_name.is_empty() {
            "分享链接导入".to_owned()
        } else {
            raw_name
        };
        let activate = self.profiles.activate_links;
        self.profiles.links_error = None;
        self.busy.ops.insert(BusyOp::ImportLinks);
        self.shell.status = format!("正在解析并提交 {} 行分享链接…", preview.items.len());
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        let links_input = self.profiles.links_input.clone();
        let window_handle = self.window_handle;
        cx.spawn(async move |this, cx| {
            let result = actor.import_local_links(name, text, activate).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::ImportLinks);
                match result {
                    Ok(res) => {
                        let skipped_note: Vec<String> = res
                            .skipped
                            .iter()
                            .take(3)
                            .map(|s| format!("第{}行：{}", s.line, s.reason))
                            .collect();
                        let mut summary = format!(
                            "已导入「{}」：导入 {} 个节点，跳过 {} 项",
                            res.name, res.imported_count, res.skipped_count
                        );
                        if !skipped_note.is_empty() {
                            summary.push_str(&format!("（{}）", skipped_note.join("；")));
                        }
                        let _ = window_handle.update(cx, |_, window, app| {
                            links_input.update(app, |state, cx| {
                                state.set_value(String::new(), window, cx);
                            });
                        });
                        this.profiles.links_preview = None;
                        this.profiles.links_import_summary = Some(summary.clone());
                        this.apply_status(summary, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("分享链接导入失败：{}", err.message);
                        this.profiles.links_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }
}
