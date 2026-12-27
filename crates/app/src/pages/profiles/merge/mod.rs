pub(crate) mod editor_ops;
pub(crate) mod editor_view;
pub(crate) mod preview_view;
pub(crate) mod shell_viewer;
pub(crate) mod templates;
pub(crate) mod view;

use gpui_kit::component::input::TextareaState;
use gpui_kit::*;
use gpui_proxy_app_service::{AppError, MergeTarget, NotificationLevel};

use self::templates::{MergeTemplateKind, apply_quick_template};
use crate::state::AppView;
use crate::state::merge::{MergeBusyOp, MergeEditorSession, MergeEditorTab, merge_error_summary};
use crate::state::merge_model::{
    MergeActiveDialog, bounded_effective_preview, merge_target_exists, merge_target_title,
};

impl AppView {
    pub(crate) fn set_merge_textarea(
        &self,
        input: &Entity<TextareaState>,
        value: String,
        cx: &mut Context<Self>,
    ) {
        let input = input.clone();
        let _ = self.window_handle.update(cx, move |_, window, app| {
            input.update(app, |state, cx| state.set_value(value, window, cx));
        });
    }

    pub(crate) fn sync_merge_preview_input(&self, cx: &mut Context<Self>) {
        let report = match &self.merge.active {
            Some(MergeActiveDialog::Editor(s)) => s.validation.as_ref(),
            Some(MergeActiveDialog::Viewer(s)) => s.report.as_ref(),
            None => None,
        };
        let (text, _) =
            bounded_effective_preview(report.and_then(|r| r.effective_config_yaml.as_deref()));
        self.set_merge_textarea(&self.merge.preview_input, text.unwrap_or_default(), cx);
    }

    pub(crate) fn merge_proxy_policy_default(&self) -> String {
        self.snapshot
            .proxies
            .groups
            .first()
            .map(|g| g.name.clone())
            .unwrap_or_else(|| "GLOBAL".to_owned())
    }

    pub(crate) fn note_merge_editor_input(&mut self, cx: &mut Context<Self>) {
        if let Some(MergeActiveDialog::Editor(session)) = &mut self.merge.active
            && !session.loading
        {
            session.note_user_edit();
            cx.notify();
        }
    }

    pub(crate) fn open_merge_editor(&mut self, target: MergeTarget, cx: &mut Context<Self>) {
        if !merge_target_exists(&target, &self.snapshot.profiles.profiles) {
            self.apply_status(
                "目标订阅不存在，无法打开 Merge 编辑器".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        let title = merge_target_title(&target, &self.snapshot.profiles.profiles);
        self.merge.active = Some(MergeActiveDialog::Editor(MergeEditorSession::new(
            target.clone(),
            title,
        )));
        self.set_merge_textarea(&self.merge.editor_input, String::new(), cx);
        self.set_merge_textarea(&self.merge.preview_input, String::new(), cx);
        self.shell.status = "正在读取 Merge 配置…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        self.spawn_merge_editor_load(target, 1, cx);
    }

    fn spawn_merge_editor_load(&self, target: MergeTarget, op_seq: u64, cx: &mut Context<Self>) {
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.read_merge(target.clone()).await;
            let _ = this.update(cx, |this, cx| {
                let mut loaded_content = None;
                let mut load_err_msg = None;
                if let Some(MergeActiveDialog::Editor(session)) = &mut this.merge.active {
                    match result {
                        Ok(doc) => {
                            loaded_content = session.apply_load(doc, op_seq);
                        }
                        Err(err) => {
                            if session.apply_action_error(&target, &err, "读取 Merge 失败", op_seq)
                            {
                                load_err_msg = Some(merge_error_summary(err.kind, &err.message));
                            }
                        }
                    }
                }
                if let Some(content) = loaded_content {
                    this.set_merge_textarea(&this.merge.editor_input, content, cx);
                    this.validate_merge_editor(cx);
                    cx.notify();
                } else if let Some(msg) = load_err_msg {
                    this.apply_status(msg, NotificationLevel::Error, cx);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn load_merge_from_disk_discard_draft(&mut self, cx: &mut Context<Self>) {
        let target = match &self.merge.active {
            Some(MergeActiveDialog::Editor(s)) if !s.is_mutation_busy() => s.target.clone(),
            _ => return,
        };
        let op_seq = match &mut self.merge.active {
            Some(MergeActiveDialog::Editor(s)) => {
                let seq = s.begin_op(MergeBusyOp::Load);
                s.loading = true;
                s.status_note = Some("正在从磁盘重新读取 Merge（放弃编辑器草稿）…".to_owned());
                seq
            }
            _ => return,
        };
        cx.notify();
        self.spawn_merge_editor_load(target, op_seq, cx);
    }

    pub(crate) fn close_merge_dialog(&mut self, cx: &mut Context<Self>) {
        let should_close = match &mut self.merge.active {
            Some(MergeActiveDialog::Editor(session)) => {
                let close = session.request_close();
                if !close {
                    session.status_note = Some(
                        "编辑器有未保存修改；再次点击「放弃修改并关闭」或按 Esc 确认丢弃"
                            .to_owned(),
                    );
                }
                close
            }
            Some(MergeActiveDialog::Viewer(_)) => true,
            None => false,
        };
        if should_close {
            self.merge.active = None;
        }
        cx.notify();
    }

    pub(crate) fn switch_merge_editor_tab(&mut self, tab: MergeEditorTab, cx: &mut Context<Self>) {
        if let Some(MergeActiveDialog::Editor(session)) = &mut self.merge.active {
            session.tab = tab;
            self.sync_merge_preview_input(cx);
            cx.notify();
        }
    }

    pub(crate) fn insert_merge_template(
        &mut self,
        kind: MergeTemplateKind,
        cx: &mut Context<Self>,
    ) {
        let (existing, policy) = match &self.merge.active {
            Some(MergeActiveDialog::Editor(s)) if !s.is_mutation_busy() => (
                self.merge.editor_input.read(cx).value().to_string(),
                self.merge_proxy_policy_default(),
            ),
            _ => return,
        };
        match apply_quick_template(&existing, kind, Some(&policy)) {
            Ok(next) => {
                if let Some(MergeActiveDialog::Editor(s)) = &mut self.merge.active {
                    s.note_user_edit();
                    s.status_note = Some(format!(
                        "已追加「{}」模板（未覆盖原有内容），可按需修改后校验或保存",
                        kind.label()
                    ));
                    s.confirm_discard_close = false;
                }
                let input = self.merge.editor_input.clone();
                let _ = self.window_handle.update(cx, move |_, window, app| {
                    input.update(app, |state, cx| state.replace_all(next, window, cx));
                });
                cx.notify();
            }
            Err(message) => {
                if let Some(MergeActiveDialog::Editor(s)) = &mut self.merge.active {
                    s.error = Some(message);
                    cx.notify();
                }
            }
        }
    }
}

pub(crate) fn finish_merge_action_error(
    this: &mut AppView,
    target: &MergeTarget,
    op_seq: u64,
    err: &AppError,
    context: &'static str,
    cx: &mut Context<AppView>,
) {
    let msg = merge_error_summary(err.kind, &err.message);
    let applied = match &mut this.merge.active {
        Some(MergeActiveDialog::Editor(s)) => s.apply_action_error(target, err, context, op_seq),
        _ => false,
    };
    if applied {
        this.apply_status(msg, NotificationLevel::Error, cx);
        cx.notify();
    }
}
