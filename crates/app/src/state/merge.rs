use std::path::PathBuf;

use gpui_proxy_app_service::{
    AppError, AppErrorKind, MergeApplyResult, MergeDocument, MergeTarget, MergeValidationReport,
    NotificationLevel,
};

use crate::state::formatting::sanitize_user_message;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MergeEditorTab {
    Edit,
    Preview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MergeBusyOp {
    Load,
    Validate,
    SaveApply,
    SaveOnly,
    Reload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MergeEditorSession {
    pub(crate) target: MergeTarget,
    pub(crate) title: String,
    pub(crate) path: Option<PathBuf>,
    pub(crate) exists: bool,
    pub(crate) loading: bool,
    pub(crate) dirty: bool,
    pub(crate) edit_seq: u64,
    pub(crate) op_seq: u64,
    pub(crate) busy_op: Option<MergeBusyOp>,
    pub(crate) tab: MergeEditorTab,
    pub(crate) disk_sha256: Option<String>,
    pub(crate) external_change_detected: bool,
    pub(crate) confirm_discard_close: bool,
    pub(crate) preview_matches_editor: bool,
    pub(crate) core_generation: Option<String>,
    pub(crate) validation: Option<MergeValidationReport>,
    pub(crate) error: Option<String>,
    pub(crate) status_note: Option<String>,
}

impl MergeEditorSession {
    pub(crate) fn new(target: MergeTarget, title: String) -> Self {
        Self {
            target,
            title,
            path: None,
            exists: false,
            loading: true,
            dirty: false,
            edit_seq: 0,
            op_seq: 1,
            busy_op: Some(MergeBusyOp::Load),
            tab: MergeEditorTab::Edit,
            disk_sha256: None,
            external_change_detected: false,
            confirm_discard_close: false,
            preview_matches_editor: false,
            core_generation: None,
            validation: None,
            error: None,
            status_note: None,
        }
    }

    pub(crate) fn begin_op(&mut self, op: MergeBusyOp) -> u64 {
        self.op_seq = self.op_seq.wrapping_add(1);
        self.busy_op = Some(op);
        self.op_seq
    }

    pub(crate) fn accepts_op(&self, target: &MergeTarget, op_seq: u64) -> bool {
        &self.target == target && self.op_seq == op_seq
    }

    pub(crate) fn is_mutation_busy(&self) -> bool {
        self.loading || self.busy_op.is_some()
    }

    pub(crate) fn note_user_edit(&mut self) {
        self.edit_seq = self.edit_seq.wrapping_add(1);
        self.dirty = true;
        self.confirm_discard_close = false;
        self.error = None;
        self.preview_matches_editor = false;
    }

    pub(crate) fn apply_load(&mut self, doc: MergeDocument, op_seq: u64) -> Option<String> {
        if !self.accepts_op(&doc.target, op_seq) {
            return None;
        }
        self.loading = false;
        self.busy_op = None;
        self.exists = doc.exists;
        self.path = Some(doc.path);
        self.disk_sha256 = doc.content_sha256;
        self.external_change_detected = false;
        self.confirm_discard_close = false;
        self.dirty = false;
        self.edit_seq = self.edit_seq.wrapping_add(1);
        self.preview_matches_editor = false;
        self.validation = None;
        self.error = None;
        self.status_note = Some(if doc.exists {
            "已从磁盘读取 Merge 配置".to_owned()
        } else {
            "尚未创建 Merge 文件，当前为空白编辑缓冲；保存后生成文件".to_owned()
        });
        Some(doc.content)
    }

    pub(crate) fn apply_validate_ok(
        &mut self,
        report: MergeValidationReport,
        submitted_edit_seq: u64,
        op_seq: u64,
    ) -> bool {
        if !self.accepts_op(&report.target, op_seq) {
            return false;
        }
        self.busy_op = None;
        self.error = None;
        self.preview_matches_editor = report.valid && self.edit_seq == submitted_edit_seq;
        self.validation = Some(report);
        true
    }

    pub(crate) fn apply_save_ok(
        &mut self,
        result: MergeApplyResult,
        submitted_edit_seq: u64,
        apply_requested: bool,
        current_core_generation: &Option<String>,
        op_seq: u64,
    ) -> Option<(String, NotificationLevel)> {
        if !self.accepts_op(&result.target, op_seq) {
            return None;
        }
        self.loading = false;
        self.busy_op = None;
        self.exists = true;
        self.path = Some(result.path.clone());
        self.disk_sha256 = result.content_sha256.clone();
        self.external_change_detected = false;
        self.confirm_discard_close = false;
        self.error = None;
        self.core_generation = result.core_generation.clone();

        let unsaved_new_input = self.edit_seq != submitted_edit_seq;
        self.dirty = unsaved_new_input;
        self.preview_matches_editor =
            result.validation.valid && !unsaved_new_input && self.edit_seq == submitted_edit_seq;

        let (message, level) = if !apply_requested {
            (
                "已仅保存 Merge 配置，未触发热重载；稍后手动重载或重启内核生效".to_owned(),
                NotificationLevel::Success,
            )
        } else if result.applied_to_core {
            let superseded = result
                .core_generation
                .as_ref()
                .is_some_and(|g| current_core_generation.as_ref().is_some_and(|cur| cur != g));
            if superseded {
                (
                    "Merge 已保存并提交热重载，但内核代次随后已变化，请以当前内核状态为准"
                        .to_owned(),
                    NotificationLevel::Warning,
                )
            } else {
                (
                    "已保存 Merge 并热重载到当前内核".to_owned(),
                    NotificationLevel::Success,
                )
            }
        } else {
            (
                "已保存 Merge 配置；目标未影响运行中的内核（内核未运行或非当前启用订阅），未热重载"
                    .to_owned(),
                NotificationLevel::Success,
            )
        };
        self.status_note = Some(if unsaved_new_input {
            format!("{message}；保存期间的新输入仍未保存")
        } else {
            message.clone()
        });
        Some((message, level))
    }

    pub(crate) fn apply_action_error(
        &mut self,
        target: &MergeTarget,
        err: &AppError,
        context: &'static str,
        op_seq: u64,
    ) -> bool {
        if !self.accepts_op(target, op_seq) {
            return false;
        }
        if err.kind == AppErrorKind::MergeExternalModified {
            return self.mark_external_change(target, op_seq);
        }
        self.loading = false;
        self.busy_op = None;
        let safe_message = sanitize_user_message(err.message.clone());
        let prefix = if err.kind == AppErrorKind::CoreConfigRejected {
            "配置校验未通过"
        } else {
            context
        };
        self.error = Some(if safe_message.starts_with(prefix) {
            safe_message
        } else {
            format!("{prefix}：{safe_message}")
        });
        match err.kind {
            AppErrorKind::CoreConfigRejected => {
                if context == "重载磁盘配置失败" {
                    self.status_note = Some(
                        "磁盘文件存在无效配置；磁盘原文件、运行中配置与编辑器草稿均未被修改"
                            .to_owned(),
                    );
                }
            }
            AppErrorKind::QueueFull => {
                self.status_note = Some("后台命令队列繁忙，本次操作未执行，请稍后重试".to_owned());
            }
            _ => {
                if matches!(context, "保存 Merge 失败") {
                    self.external_change_detected = true;
                    self.status_note = Some(
                        "保存结果状态不确定（可能已写入但未完成提交确认），已暂停直接覆盖；请先重载磁盘或检查磁盘状态"
                            .to_owned(),
                    );
                } else if context == "重载磁盘配置失败" {
                    self.status_note = Some(
                        "重载未完成；磁盘 merge 文件未被写入，编辑器未保存草稿已保留".to_owned(),
                    );
                }
            }
        }
        true
    }

    pub(crate) fn mark_external_change(&mut self, target: &MergeTarget, op_seq: u64) -> bool {
        if !self.accepts_op(target, op_seq) {
            return false;
        }
        self.loading = false;
        self.busy_op = None;
        self.external_change_detected = true;
        self.error = None;
        self.status_note = Some(
            "磁盘 Merge 已被外部修改：后端未写入任何内容，外部字节已保留；请选择重载磁盘、放弃草稿读取磁盘或确认强制覆盖"
                .to_owned(),
        );
        true
    }

    pub(crate) fn apply_external_created_reload(
        &mut self,
        target: &MergeTarget,
        doc: MergeDocument,
    ) -> Option<Option<String>> {
        if &self.target != target || doc.target != *target {
            return None;
        }
        self.exists = doc.exists;
        self.path = Some(doc.path);
        self.disk_sha256 = doc.content_sha256;
        self.error = None;
        if self.dirty {
            self.external_change_detected = true;
            self.status_note = Some(
                "目标 Merge 文件刚被外部创建且原字节已保留；当前编辑器有未保存草稿，已锁定直接保存，请选择重载、读取磁盘或强制覆盖"
                    .to_owned(),
            );
            Some(None)
        } else {
            self.dirty = false;
            self.external_change_detected = false;
            self.preview_matches_editor = false;
            self.status_note = Some(
                "目标 Merge 文件已被外部创建（未写入空文件覆盖）；已载入磁盘外部内容，外部保存后可重载应用"
                    .to_owned(),
            );
            Some(Some(doc.content))
        }
    }

    pub(crate) fn finish_disk_check(
        &mut self,
        target: &MergeTarget,
        doc_sha256: Option<String>,
        op_seq: u64,
    ) -> bool {
        if !self.accepts_op(target, op_seq) {
            return false;
        }
        self.busy_op = None;
        self.error = None;
        if doc_sha256 == self.disk_sha256 {
            self.external_change_detected = false;
            self.status_note = Some("磁盘 Merge 文件自上次读取或保存以来未发生变化".to_owned());
        } else {
            self.external_change_detected = true;
            self.status_note = Some(
                "发现磁盘 Merge 文件已被外部修改；编辑器草稿未改动，请从下方选择处理方式"
                    .to_owned(),
            );
        }
        true
    }

    pub(crate) fn apply_reload_ok(
        &mut self,
        result: MergeApplyResult,
        doc: MergeDocument,
        current_core_generation: &Option<String>,
        op_seq: u64,
    ) -> Option<MergeReloadOutcome> {
        if !self.accepts_op(&result.target, op_seq) || doc.target != self.target {
            return None;
        }
        if doc.content_sha256 != result.content_sha256 {
            self.busy_op = None;
            self.external_change_detected = true;
            let message = "重载完成后磁盘文件再次发生变化，未自动覆盖编辑器内容".to_owned();
            self.status_note = Some(message.clone());
            return Some(MergeReloadOutcome {
                editor_content: None,
                message,
                level: NotificationLevel::Warning,
            });
        }

        self.loading = false;
        self.busy_op = None;
        self.error = None;
        self.exists = doc.exists;
        self.path = Some(doc.path);
        self.disk_sha256 = doc.content_sha256;
        self.external_change_detected = false;
        self.core_generation = result.core_generation.clone();

        let (apply_msg, level) = if result.applied_to_core {
            let superseded = result
                .core_generation
                .as_ref()
                .is_some_and(|g| current_core_generation.as_ref().is_some_and(|cur| cur != g));
            if superseded {
                (
                    "已重载磁盘 Merge，但内核代次随后已变化".to_owned(),
                    NotificationLevel::Warning,
                )
            } else {
                (
                    "已重新校验磁盘 Merge 并热重载生效".to_owned(),
                    NotificationLevel::Success,
                )
            }
        } else {
            (
                "已重新校验磁盘 Merge（未触发热重载）".to_owned(),
                NotificationLevel::Success,
            )
        };

        if self.dirty {
            self.preview_matches_editor = false;
            self.validation = Some(result.validation);
            self.status_note = Some(format!(
                "{apply_msg}；已保留编辑器中未保存的草稿（预览对应磁盘版本）"
            ));
            Some(MergeReloadOutcome {
                editor_content: None,
                message: self.status_note.clone().unwrap_or(apply_msg),
                level,
            })
        } else {
            self.preview_matches_editor = result.validation.valid;
            self.validation = Some(result.validation);
            self.status_note = Some(apply_msg.clone());
            Some(MergeReloadOutcome {
                editor_content: Some(doc.content),
                message: apply_msg,
                level,
            })
        }
    }

    /// First close attempt on a dirty editor arms confirmation; clean editors close at once.
    pub(crate) fn request_close(&mut self) -> bool {
        if !self.dirty || self.confirm_discard_close {
            return true;
        }
        self.confirm_discard_close = true;
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MergeReloadOutcome {
    pub(crate) editor_content: Option<String>,
    pub(crate) message: String,
    pub(crate) level: NotificationLevel,
}

pub(crate) fn merge_error_summary(kind: AppErrorKind, message: &str) -> String {
    let safe = sanitize_user_message(message.to_owned());
    if kind == AppErrorKind::CoreConfigRejected {
        format!("Merge 配置被拒绝：{safe}")
    } else if kind == AppErrorKind::MergeExternalModified {
        format!("磁盘 Merge 已被外部修改：{safe}")
    } else {
        safe
    }
}
