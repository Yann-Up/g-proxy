use gpui_kit::*;
use gpui_proxy_app_service::{MAX_MERGE_YAML_BYTES, NotificationLevel};

use crate::state::AppView;
use crate::state::merge::{MergeBusyOp, merge_error_summary};
use crate::state::merge_model::MergeActiveDialog;

use super::finish_merge_action_error;

impl AppView {
    pub(crate) fn validate_merge_editor(&mut self, cx: &mut Context<Self>) {
        let content = self.merge.editor_input.read(cx).value().to_string();
        if content.len() > MAX_MERGE_YAML_BYTES {
            if let Some(MergeActiveDialog::Editor(session)) = &mut self.merge.active {
                session.error = Some("内容超过 1 MiB（1048576 字节）上限，未提交校验".to_owned());
                cx.notify();
            }
            return;
        }
        let (target, edit_seq, op_seq) = match &mut self.merge.active {
            Some(MergeActiveDialog::Editor(s)) if !s.is_mutation_busy() => {
                let op_seq = s.begin_op(MergeBusyOp::Validate);
                s.error = None;
                s.status_note = Some("正在静态校验 Merge 配置（不写入文件）…".to_owned());
                (s.target.clone(), s.edit_seq, op_seq)
            }
            _ => return,
        };
        self.shell.status = "正在校验 Merge 配置…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.validate_merge(target.clone(), content).await;
            let _ = this.update(cx, |this, cx| match result {
                Ok(report) => {
                    let valid = report.valid;
                    let applied = match &mut this.merge.active {
                        Some(MergeActiveDialog::Editor(session)) => {
                            session.apply_validate_ok(report, edit_seq, op_seq)
                        }
                        _ => false,
                    };
                    if applied {
                        if valid {
                            this.sync_merge_preview_input(cx);
                        }
                        this.apply_status(
                            if valid {
                                "Merge 静态校验通过（未修改文件或运行配置）".to_owned()
                            } else {
                                "Merge 静态校验未通过，请在弹窗内查看错误详情（未写入文件）"
                                    .to_owned()
                            },
                            if valid {
                                NotificationLevel::Success
                            } else {
                                NotificationLevel::Warning
                            },
                            cx,
                        );
                        cx.notify();
                    }
                }
                Err(err) => {
                    let msg = merge_error_summary(err.kind, &err.message);
                    let applied = match &mut this.merge.active {
                        Some(MergeActiveDialog::Editor(session)) => {
                            session.apply_action_error(&target, &err, "校验 Merge 失败", op_seq)
                        }
                        _ => false,
                    };
                    if applied {
                        this.apply_status(msg, NotificationLevel::Error, cx);
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn save_merge_editor(
        &mut self,
        apply: bool,
        force_overwrite: bool,
        cx: &mut Context<Self>,
    ) {
        let content = self.merge.editor_input.read(cx).value().to_string();
        if content.len() > MAX_MERGE_YAML_BYTES {
            if let Some(MergeActiveDialog::Editor(session)) = &mut self.merge.active {
                session.error = Some("内容超过 1 MiB（1048576 字节）上限，未保存".to_owned());
                cx.notify();
            }
            return;
        }
        let (target, edit_seq, expected_sha, op_seq) = match &mut self.merge.active {
            Some(MergeActiveDialog::Editor(s))
                if !s.is_mutation_busy() && !(s.external_change_detected && !force_overwrite) =>
            {
                let op_seq = s.begin_op(if apply {
                    MergeBusyOp::SaveApply
                } else {
                    MergeBusyOp::SaveOnly
                });
                s.error = None;
                s.confirm_discard_close = false;
                s.status_note = Some(
                    if force_overwrite {
                        "正在按确认覆盖磁盘 Merge…"
                    } else if apply {
                        "正在保存并热重载 Merge（写入前先核对磁盘哈希）…"
                    } else {
                        "正在保存 Merge（不热重载，写入前先核对磁盘哈希）…"
                    }
                    .to_owned(),
                );
                (s.target.clone(), s.edit_seq, s.disk_sha256.clone(), op_seq)
            }
            _ => return,
        };
        self.shell.status = if apply {
            "正在保存 Merge 并热重载…".to_owned()
        } else {
            "正在仅保存 Merge…".to_owned()
        };
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            if !force_overwrite {
                let disk_check = actor.read_merge(target.clone()).await;
                match disk_check {
                    Ok(doc) if doc.content_sha256 == expected_sha => {}
                    Ok(_) => {
                        let _ = this.update(cx, |this, cx| {
                            let marked = match &mut this.merge.active {
                                Some(MergeActiveDialog::Editor(s)) => {
                                    s.mark_external_change(&target, op_seq)
                                }
                                _ => false,
                            };
                            if marked {
                                this.apply_status(
                                    "磁盘 Merge 已被外部修改，本次未覆盖保存；请在弹窗内选择处理方式"
                                        .to_owned(),
                                    NotificationLevel::Warning,
                                    cx,
                                );
                                cx.notify();
                            }
                        });
                        return;
                    }
                    Err(err) => {
                        let _ = this.update(cx, |this, cx| {
                            finish_merge_action_error(this, &target, op_seq, &err, "保存前检查磁盘状态失败", cx);
                        });
                        return;
                    }
                }
            }

            let result = actor
                .save_merge_with_apply(target.clone(), content, apply)
                .await;
            let _ = this.update(cx, |this, cx| match result {
                Ok(saved) => {
                    let current_core_gen = this.snapshot.core.core_generation.clone();
                    let outcome = match &mut this.merge.active {
                        Some(MergeActiveDialog::Editor(s)) => s.apply_save_ok(
                            saved,
                            edit_seq,
                            apply,
                            &current_core_gen,
                            op_seq,
                        ),
                        _ => None,
                    };
                    if let Some((message, level)) = outcome {
                        this.sync_merge_preview_input(cx);
                        this.apply_status(message, level, cx);
                        cx.notify();
                    }
                }
                Err(err) => {
                    finish_merge_action_error(this, &target, op_seq, &err, "保存 Merge 失败", cx);
                }
            });
        })
        .detach();
    }

    pub(crate) fn reload_merge_editor(&mut self, cx: &mut Context<Self>) {
        let (target, op_seq) = match &mut self.merge.active {
            Some(MergeActiveDialog::Editor(s)) if !s.is_mutation_busy() => {
                let op_seq = s.begin_op(MergeBusyOp::Reload);
                s.error = None;
                s.status_note = Some("正在重新读取、校验并应用磁盘 Merge…".to_owned());
                (s.target.clone(), op_seq)
            }
            _ => return,
        };
        self.shell.status = "正在从磁盘重载 Merge…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(
            async move |this, cx| match actor.reload_merge(target.clone()).await {
                Ok(result) => {
                    let doc_result = actor.read_merge(target.clone()).await;
                    let _ = this.update(cx, |this, cx| match doc_result {
                        Ok(doc) => {
                            let current_core_gen = this.snapshot.core.core_generation.clone();
                            let outcome = match &mut this.merge.active {
                                Some(MergeActiveDialog::Editor(s)) => {
                                    s.apply_reload_ok(result, doc, &current_core_gen, op_seq)
                                }
                                _ => None,
                            };
                            if let Some(outcome) = outcome {
                                if let Some(content) = outcome.editor_content {
                                    this.set_merge_textarea(&this.merge.editor_input, content, cx);
                                }
                                this.sync_merge_preview_input(cx);
                                this.apply_status(outcome.message, outcome.level, cx);
                                cx.notify();
                            }
                        }
                        Err(err) => {
                            finish_merge_action_error(
                                this,
                                &target,
                                op_seq,
                                &err,
                                "重载后读取磁盘内容失败",
                                cx,
                            );
                        }
                    });
                }
                Err(err) => {
                    let _ = this.update(cx, |this, cx| {
                        finish_merge_action_error(
                            this,
                            &target,
                            op_seq,
                            &err,
                            "重载磁盘配置失败",
                            cx,
                        );
                    });
                }
            },
        )
        .detach();
    }

    pub(crate) fn check_merge_disk_state(&mut self, cx: &mut Context<Self>) {
        let (target, op_seq) = match &mut self.merge.active {
            Some(MergeActiveDialog::Editor(s)) if !s.is_mutation_busy() => {
                (s.target.clone(), s.begin_op(MergeBusyOp::Load))
            }
            _ => return,
        };
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.read_merge(target.clone()).await;
            let _ = this.update(cx, |this, cx| match result {
                Ok(doc) => {
                    let updated = match &mut this.merge.active {
                        Some(MergeActiveDialog::Editor(s)) => {
                            s.finish_disk_check(&target, doc.content_sha256, op_seq)
                        }
                        _ => false,
                    };
                    if updated {
                        cx.notify();
                    }
                }
                Err(err) => {
                    finish_merge_action_error(this, &target, op_seq, &err, "检查磁盘状态失败", cx);
                }
            });
        })
        .detach();
    }
}
