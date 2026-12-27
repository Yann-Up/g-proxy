use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::Textarea;
use gpui_kit::component::{Disableable as _, Sizable as _};
use gpui_kit::*;
use gpui_proxy_app_service::MergeTarget;

use crate::components::feedback::error_box;
use crate::components::primitives::{card, pill, section_heading};
use crate::state::AppView;
use crate::state::merge_model::MergeActiveDialog;
use crate::state::merge_model::{MergeViewerSession, merge_target_title};
use crate::theme;

impl AppView {
    pub(crate) fn render_global_merge_card(&self, cx: &mut Context<Self>) -> AnyElement {
        card()
            .v_flex()
            .w_full()
            .gap_3()
            .p_5()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(section_heading(
                        "全局 Merge 覆写",
                        "合并顺序：订阅源 → 全局 Merge → 订阅 Merge → 应用强制字段",
                    ))
                    .child(pill(
                        "作用于全部订阅",
                        theme::colors().violet_soft,
                        theme::colors().violet_bright,
                    )),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(
                        "支持 append-rules / prepend-rules 与 dns 等 Merge 字段；保存前会先做静态校验与磁盘变更检查，单文件上限 1 MiB。",
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap_2()
                    .flex_wrap()
                    .child(
                        Button::new("global-merge-edit")
                            .primary()
                            .small()
                            .h_9()
                            .label("编辑全局 Merge")
                            .accessibility_label("编辑全局 Merge 覆写配置")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_merge_editor(MergeTarget::Global, cx);
                            })),
                    )
                    .child(
                        Button::new("global-merge-view-effective")
                            .secondary()
                            .small()
                            .h_9()
                            .label("查看脱敏生效配置")
                            .accessibility_label("查看全局 Merge 的脱敏生效配置")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_merge_viewer(MergeTarget::Global, cx);
                            })),
                    )
                    .child(
                        Button::new("global-merge-open-dir")
                            .ghost()
                            .small()
                            .h_9()
                            .label("打开目录")
                            .accessibility_label("在文件资源管理器中打开全局 Merge 所在目录")
                            .disabled(self.merge.shell_busy)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_merge_directory_in_explorer(MergeTarget::Global, cx);
                            })),
                    ),
            )
            .into_any_element()
    }

    pub(crate) fn render_merge_modal(&self, cx: &mut Context<Self>) -> AnyElement {
        let content = match self.merge.active.as_ref() {
            Some(MergeActiveDialog::Editor(session)) => {
                self.render_merge_editor_dialog(session, cx)
            }
            Some(MergeActiveDialog::Viewer(session)) => {
                self.render_merge_viewer_dialog(session, cx)
            }
            None => div().into_any_element(),
        };
        div()
            .id("merge-modal-backdrop")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .occlude()
            .bg(rgba(theme::colors().modal_backdrop))
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .child(content)
            .into_any_element()
    }

    fn render_merge_viewer_dialog(
        &self,
        session: &MergeViewerSession,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let target = session.target.clone();
        let title = merge_target_title(&target, &self.snapshot.profiles.profiles);
        let report = session.report.as_ref();
        let valid = report.is_some_and(|r| r.valid);
        let base_label = report
            .and_then(|r| r.base_profile_id.as_deref())
            .map(|pid| {
                let name = self
                    .snapshot
                    .profiles
                    .profiles
                    .iter()
                    .find(|p| p.id == pid)
                    .map(|p| p.name.as_str())
                    .unwrap_or(pid);
                format!("基准订阅配置：{name}")
            })
            .unwrap_or_else(|| "未找到可用基准订阅源配置，预览基于 Merge 层生成".to_owned());

        let mut card_el = card()
            .id("merge-viewer-dialog")
            .role(Role::AlertDialog)
            .aria_label(format!("{title} 脱敏生效配置查看窗口"))
            .v_flex()
            .w(px(920.))
            .max_h(px(700.))
            .overflow_y_scroll()
            .gap_3p5()
            .p_6()
            .bg(rgb(theme::colors().surface_elevated))
            .shadow_lg()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(
                                div()
                                    .text_lg()
                                    .font_semibold()
                                    .text_color(rgb(theme::colors().text))
                                    .child(format!("{title} · 脱敏生效配置")),
                            )
                            .child(
                                div().text_xs().text_color(rgb(theme::colors().muted_text)).child(
                                    "仅展示后端脱敏后的有效配置；密码、UUID、令牌与订阅路径不会出现在此窗口",
                                ),
                            ),
                    )
                    .child(
                        Button::new("merge-viewer-close")
                            .ghost()
                            .small()
                            .label("关闭")
                            .accessibility_label("关闭脱敏生效配置查看窗口")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.close_merge_dialog(cx);
                            })),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .child(pill(
                        if session.loading {
                            "正在生成…"
                        } else if valid {
                            "静态校验通过"
                        } else if report.is_some() {
                            "静态校验未通过"
                        } else {
                            "暂无预览"
                        },
                        if valid {
                            theme::colors().accent_soft
                        } else {
                            theme::colors().warning_soft
                        },
                        if valid {
                            theme::colors().accent_text
                        } else {
                            theme::colors().warning
                        },
                    ))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("内容来源：当前磁盘已保存的 Merge 文件（不含未保存草稿）"),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(base_label),
            );

        if let Some(error) = &session.error {
            card_el = card_el.child(
                error_box()
                    .id("merge-viewer-error")
                    .w_full()
                    .text_sm()
                    .child(error.clone()),
            );
        }
        if let Some(report) = report {
            if !report.valid {
                card_el = card_el.child(
                    error_box()
                        .id("merge-viewer-invalid")
                        .w_full()
                        .text_sm()
                        .child(
                            report
                                .error
                                .clone()
                                .unwrap_or_else(|| "当前 Merge 配置未通过静态校验".to_owned()),
                        ),
                );
            } else {
                card_el = card_el.child(
                    div().w_full().child(
                        Textarea::new(&self.merge.preview_input)
                            .readonly(true)
                            .aria_label("脱敏生效配置 YAML，只读可选择复制")
                            .accessibility_id("merge-redacted-effective-viewer")
                            .h(px(340.)),
                    ),
                );
            }
            if !report.notices.is_empty() {
                card_el = card_el.child(self.render_merge_notices(&report.notices));
            }
        }

        card_el
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("merge-viewer-edit")
                            .secondary()
                            .h_9()
                            .label("编辑此目标 Merge")
                            .accessibility_label("打开同一目标的 Merge 覆写编辑器")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_merge_editor(target.clone(), cx);
                            })),
                    )
                    .child(
                        Button::new("merge-viewer-refresh")
                            .secondary()
                            .h_9()
                            .label("重新生成预览")
                            .loading(session.loading)
                            .disabled(session.loading)
                            .accessibility_label("重新读取已保存 Merge 并生成脱敏生效配置预览")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.refresh_merge_viewer(cx);
                            })),
                    )
                    .child(
                        Button::new("merge-viewer-done")
                            .primary()
                            .h_9()
                            .label("完成")
                            .accessibility_label("关闭脱敏生效配置查看窗口")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.close_merge_dialog(cx);
                            })),
                    ),
            )
            .into_any_element()
    }
}
