use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::Textarea;
use gpui_kit::component::{Disableable as _, Selectable as _, Sizable as _};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::MAX_MERGE_YAML_BYTES;

use crate::components::feedback::error_box;
use crate::components::primitives::{card, label_caption, pill};
use crate::state::AppView;
use crate::state::merge::{MergeBusyOp, MergeEditorSession, MergeEditorTab};
use crate::theme;

use super::templates::MergeTemplateKind;

const TEMPLATE_KINDS: [MergeTemplateKind; 5] = [
    MergeTemplateKind::AppendDirectRules,
    MergeTemplateKind::AppendProxyRules,
    MergeTemplateKind::PrependDirectRules,
    MergeTemplateKind::PrependAiAgentRules,
    MergeTemplateKind::CustomDns,
];

impl AppView {
    pub(super) fn render_merge_editor_dialog(
        &self,
        session: &MergeEditorSession,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let busy = session.is_mutation_busy();
        let editor_value = self.merge.editor_input.read(cx).value().to_string();
        let byte_len = editor_value.len();
        let over_limit = byte_len > MAX_MERGE_YAML_BYTES;
        let block_save = busy || over_limit || session.external_change_detected;
        let policy = self.merge_proxy_policy_default();
        let close_label = if session.confirm_discard_close {
            "放弃修改并关闭"
        } else {
            "关闭"
        };
        let target = session.target.clone();

        let mut body = card()
            .id("merge-editor-dialog")
            .role(Role::AlertDialog)
            .aria_label(format!("{} 编辑弹窗", session.title))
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
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_lg()
                                            .font_semibold()
                                            .text_color(rgb(theme::colors().text))
                                            .child(session.title.clone()),
                                    )
                                    .child(pill(
                                        if session.loading {
                                            "读取中…"
                                        } else if session.dirty {
                                            "有未保存修改"
                                        } else if session.exists {
                                            "已同步磁盘"
                                        } else {
                                            "尚未落盘"
                                        },
                                        if session.dirty {
                                            theme::colors().warning_soft
                                        } else {
                                            theme::colors().cyan_soft
                                        },
                                        if session.dirty {
                                            theme::colors().warning
                                        } else {
                                            theme::colors().cyan_text
                                        },
                                    )),
                            )
                            .child(
                                div().text_xs().text_color(rgb(theme::colors().muted_text)).child(
                                    session
                                        .path
                                        .as_ref()
                                        .map(|p| format!("文件路径：{}", p.display()))
                                        .unwrap_or_else(|| "文件路径读取中…".to_owned()),
                                ),
                            ),
                    )
                    .child(
                        Button::new("merge-editor-close")
                            .ghost()
                            .small()
                            .label(close_label)
                            .accessibility_label(if session.confirm_discard_close {
                                "放弃未保存修改并关闭 Merge 编辑器"
                            } else {
                                "关闭 Merge 编辑器"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.close_merge_dialog(cx);
                            })),
                    ),
            )
            .child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .rounded_lg()
                    .bg(rgb(theme::colors().surface_subtle))
                    .p_3()
                    .child(label_caption(
                        "快捷模板（追加到末尾，绝不覆盖已有内容；已有同名顶层段会拒绝插入）",
                    ))
                    .child(
                        h_flex().w_full().gap_2().flex_wrap().children(
                            TEMPLATE_KINDS
                                .into_iter()
                                .enumerate()
                                .map(|(idx, kind)| {
                                    Button::new(format!("merge-template-{idx}"))
                                        .secondary()
                                        .small()
                                        .h_8()
                                        .label(format!("+ {}", kind.label()))
                                        .accessibility_label(format!(
                                            "插入{}快捷模板（保留现有 YAML 内容）",
                                            kind.label()
                                        ))
                                        .disabled(busy)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.insert_merge_template(kind, cx);
                                        }))
                                        .into_any_element()
                                })
                                .collect::<Vec<_>>(),
                        ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().dim_text))
                            .child(format!(
                                "append-rules 自动插入到 MATCH/FINAL 之前；代理模板当前目标策略：{policy}（可插入后自行修改）"
                            )),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("merge-tab-edit")
                                    .small()
                                    .h_8()
                                    .label("编辑 Merge YAML")
                                    .selected(session.tab == MergeEditorTab::Edit)
                                    .accessibility_label("切换到 Merge YAML 编辑页签")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.switch_merge_editor_tab(MergeEditorTab::Edit, cx);
                                    }))
                                    .when(session.tab == MergeEditorTab::Edit, |b| b.primary())
                                    .when(session.tab != MergeEditorTab::Edit, |b| b.secondary()),
                            )
                            .child(
                                Button::new("merge-tab-preview")
                                    .small()
                                    .h_8()
                                    .label("脱敏生效配置预览")
                                    .selected(session.tab == MergeEditorTab::Preview)
                                    .accessibility_label("切换到脱敏生效配置预览页签")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.switch_merge_editor_tab(MergeEditorTab::Preview, cx);
                                    }))
                                    .when(session.tab == MergeEditorTab::Preview, |b| b.primary())
                                    .when(session.tab != MergeEditorTab::Preview, |b| b.secondary()),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(if over_limit {
                                theme::colors().danger
                            } else {
                                theme::colors().muted_text
                            }))
                            .child(if over_limit {
                                format!("{byte_len} / {MAX_MERGE_YAML_BYTES} 字节（已超上限）")
                            } else {
                                format!("{byte_len} / {MAX_MERGE_YAML_BYTES} 字节")
                            }),
                    ),
            );

        if session.tab == MergeEditorTab::Edit {
            body = body.child(
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(
                        div().w_full().child(
                            Textarea::new(&self.merge.editor_input)
                                .aria_label("Merge YAML 编辑区")
                                .accessibility_id("merge-yaml-editor")
                                .disabled(session.loading)
                                .h(px(250.)),
                        ),
                    )
                    .when(
                        !session.preview_matches_editor
                            && session.validation.as_ref().is_some_and(|r| r.valid),
                        |col| {
                            col.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().warning))
                                    .child("编辑区内容自上次校验后已有变化，预览页签展示的是上一次结果。"),
                            )
                        },
                    ),
            );
        } else {
            body = body.child(self.render_merge_preview_block(
                session.validation.as_ref(),
                session.preview_matches_editor,
            ));
        }

        if let Some(note) = &session.status_note {
            body = body.child(
                div()
                    .id("merge-editor-status-note")
                    .w_full()
                    .rounded_lg()
                    .bg(rgb(theme::colors().surface_subtle))
                    .px_3()
                    .py_2()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(note.clone()),
            );
        }

        if session.external_change_detected {
            body = body.child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgb(theme::colors().warning))
                    .bg(rgb(theme::colors().warning_soft))
                    .p_3()
                    .child(
                        div()
                            .text_sm()
                            .font_medium()
                            .text_color(rgb(theme::colors().warning))
                            .child("检测到磁盘文件外部变更或上次写入状态不确定（直接保存已锁定）"),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap_2()
                            .flex_wrap()
                            .child(
                                Button::new("merge-ext-reload")
                                    .primary()
                                    .small()
                                    .h_8()
                                    .label("重载磁盘并应用")
                                    .accessibility_label(
                                        "重新读取磁盘外部修改并校验应用，无效时保留原文件",
                                    )
                                    .disabled(busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.reload_merge_editor(cx);
                                    })),
                            )
                            .child(
                                Button::new("merge-ext-read")
                                    .secondary()
                                    .small()
                                    .h_8()
                                    .label("放弃草稿并读取磁盘")
                                    .accessibility_label(
                                        "放弃当前编辑器草稿并载入磁盘上的 Merge 内容",
                                    )
                                    .disabled(busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.load_merge_from_disk_discard_draft(cx);
                                    })),
                            )
                            .child(
                                Button::new("merge-ext-force")
                                    .outline()
                                    .small()
                                    .h_8()
                                    .label("强制覆盖保存并热重载")
                                    .accessibility_label(
                                        "确认用编辑器当前内容强制覆盖外部磁盘修改并热重载",
                                    )
                                    .disabled(busy || over_limit)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save_merge_editor(true, true, cx);
                                    })),
                            ),
                    ),
            );
        }

        if let Some(error) = &session.error {
            body = body.child(
                error_box()
                    .id("merge-editor-inline-error")
                    .w_full()
                    .text_sm()
                    .child(error.clone()),
            );
        }

        body.child(
            v_flex()
                .w_full()
                .gap_2()
                .child(
                    h_flex()
                        .w_full()
                        .gap_2()
                        .flex_wrap()
                        .child(
                            Button::new("merge-validate")
                                .secondary()
                                .h_9()
                                .label("校验配置")
                                .loading(session.busy_op == Some(MergeBusyOp::Validate))
                                .disabled(busy || over_limit)
                                .accessibility_label("静态校验当前 Merge YAML，不写入文件")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.validate_merge_editor(cx);
                                })),
                        )
                        .child(
                            Button::new("merge-save-apply")
                                .primary()
                                .h_9()
                                .label(if session.busy_op == Some(MergeBusyOp::SaveApply) {
                                    "保存中…"
                                } else {
                                    "保存并热重载"
                                })
                                .loading(session.busy_op == Some(MergeBusyOp::SaveApply))
                                .disabled(block_save)
                                .accessibility_label("保存 Merge 配置并热重载到运行中的内核")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.save_merge_editor(true, false, cx);
                                })),
                        )
                        .child(
                            Button::new("merge-save-only")
                                .secondary()
                                .h_9()
                                .label("仅保存不热重载")
                                .loading(session.busy_op == Some(MergeBusyOp::SaveOnly))
                                .disabled(block_save)
                                .accessibility_label("仅原子保存 Merge 文件而不热重载内核")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.save_merge_editor(false, false, cx);
                                })),
                        )
                        .child(
                            Button::new("merge-reload-apply")
                                .outline()
                                .h_9()
                                .label("重载磁盘并应用")
                                .loading(session.busy_op == Some(MergeBusyOp::Reload))
                                .disabled(busy)
                                .accessibility_label(
                                    "一键重新校验磁盘 Merge 并应用，失败时保留原磁盘文件",
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.reload_merge_editor(cx);
                                })),
                        )
                        .child(
                            Button::new("merge-check-disk")
                                .ghost()
                                .h_9()
                                .label("检查磁盘变更")
                                .disabled(busy)
                                .accessibility_label("检查磁盘 Merge 是否发生外部修改而不改动草稿")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.check_merge_disk_state(cx);
                                })),
                        ),
                )
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .flex_wrap()
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    Button::new("merge-open-dir")
                                        .ghost()
                                        .small()
                                        .h_9()
                                        .label("打开目录")
                                        .disabled(self.merge.shell_busy)
                                        .accessibility_label("通过资源管理器打开 Merge 所在目录")
                                        .on_click(cx.listener({
                                            let target = target.clone();
                                            move |this, _, _, cx| {
                                                this.open_merge_directory_in_explorer(
                                                    target.clone(),
                                                    cx,
                                                );
                                            }
                                        })),
                                )
                                .child(
                                    Button::new("merge-open-editor")
                                        .secondary()
                                        .small()
                                        .h_9()
                                        .label("外部编辑器打开")
                                        .disabled(self.merge.shell_busy)
                                        .accessibility_label(
                                            "非阻塞地在系统默认编辑器中打开磁盘 Merge 文件",
                                        )
                                        .on_click(cx.listener({
                                            let target = target.clone();
                                            move |this, _, _, cx| {
                                                this.open_merge_external_editor(target.clone(), cx);
                                            }
                                        })),
                                )
                                .child(
                                    Button::new("merge-read-disk-reset")
                                        .ghost()
                                        .small()
                                        .h_9()
                                        .label("放弃草稿并从磁盘重读")
                                        .disabled(busy || !session.dirty)
                                        .accessibility_label(
                                            "放弃未保存草稿并从磁盘重新读取 Merge 文件",
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.load_merge_from_disk_discard_draft(cx);
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::colors().dim_text))
                                .child("所有预览均已脱敏；外部编辑后请使用重载或检查磁盘"),
                        ),
                ),
        )
        .into_any_element()
    }
}
