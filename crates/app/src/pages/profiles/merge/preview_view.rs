use gpui_kit::base::{h_flex, v_flex};
use gpui_kit::component::input::Textarea;
use gpui_kit::*;
use gpui_proxy_app_service::{ConfigNotice, MergeValidationReport};

use crate::components::feedback::error_box;
use crate::components::primitives::pill;
use crate::state::AppView;
use crate::state::merge_model::{MAX_MERGE_NOTICES_SHOWN, config_notice_label};
use crate::theme;

impl AppView {
    pub(super) fn render_merge_preview_block(
        &self,
        report: Option<&MergeValidationReport>,
        matches_editor: bool,
    ) -> AnyElement {
        let Some(report) = report else {
            return v_flex()
                .w_full()
                .gap_2()
                .rounded_lg()
                .bg(rgb(theme::colors().surface_subtle))
                .p_4()
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(theme::colors().muted_text))
                        .child("尚未生成预览，点击「校验配置」生成脱敏生效配置预览"),
                )
                .into_any_element();
        };

        let base_label = report.base_profile_id.as_deref().map(|pid| {
            let name = self
                .snapshot
                .profiles
                .profiles
                .iter()
                .find(|p| p.id == pid)
                .map(|p| p.name.as_str())
                .unwrap_or(pid);
            format!("基准配置：{name}")
        });

        let mut col = v_flex().w_full().gap_2().child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .child(pill(
                    if !report.valid {
                        "静态校验未通过"
                    } else if matches_editor {
                        "已脱敏 · 与编辑区一致"
                    } else {
                        "已脱敏 · 非当前草稿"
                    },
                    if report.valid {
                        theme::colors().accent_soft
                    } else {
                        theme::colors().danger_soft
                    },
                    if report.valid {
                        theme::colors().accent_text
                    } else {
                        theme::colors().danger
                    },
                ))
                .children(base_label.map(|text| {
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(text)
                        .into_any_element()
                })),
        );

        if !report.valid {
            col = col.child(
                error_box()
                    .id("merge-preview-invalid-error")
                    .w_full()
                    .text_sm()
                    .child(
                        report
                            .error
                            .clone()
                            .unwrap_or_else(|| "Merge 配置未通过静态校验".to_owned()),
                    ),
            );
        } else {
            col = col.child(
                div().w_full().child(
                    Textarea::new(&self.merge.preview_input)
                        .readonly(true)
                        .aria_label("脱敏生效配置预览，只读可复制")
                        .accessibility_id("merge-editor-effective-preview")
                        .h(px(250.)),
                ),
            );
        }

        if !report.notices.is_empty() {
            col = col.child(self.render_merge_notices(&report.notices));
        }
        col.into_any_element()
    }

    pub(crate) fn render_merge_notices(&self, notices: &[ConfigNotice]) -> AnyElement {
        let items: Vec<AnyElement> = notices
            .iter()
            .take(MAX_MERGE_NOTICES_SHOWN)
            .map(|notice| {
                div()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(format!("提示：{}", config_notice_label(notice)))
                    .into_any_element()
            })
            .collect();
        v_flex()
            .w_full()
            .gap_1()
            .rounded_lg()
            .bg(rgb(theme::colors().surface_subtle))
            .p_3()
            .children(items)
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().dim_text))
                    .child(if notices.len() > MAX_MERGE_NOTICES_SHOWN {
                        format!(
                            "（共 {} 条提示，仅展示前 {} 条）",
                            notices.len(),
                            MAX_MERGE_NOTICES_SHOWN
                        )
                    } else {
                        format!("共 {} 条合并提示", notices.len())
                    }),
            )
            .into_any_element()
    }
}
