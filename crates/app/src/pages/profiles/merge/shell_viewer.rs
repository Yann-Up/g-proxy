use gpui_kit::*;
use gpui_proxy_app_service::{AppError, AppErrorKind, MergeTarget, NotificationLevel};

use crate::state::AppView;
use crate::state::formatting::sanitize_user_message;
use crate::state::merge::merge_error_summary;
use crate::state::merge_model::{
    MergeActiveDialog, MergeViewerSession, merge_target_exists, merge_target_title,
};

impl AppView {
    pub(crate) fn open_merge_directory_in_explorer(
        &mut self,
        target: MergeTarget,
        cx: &mut Context<Self>,
    ) {
        if self.merge.shell_busy {
            return;
        }
        self.merge.shell_busy = true;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.open_merge_directory(target).await;
            let _ = this.update(cx, |this, cx| {
                this.merge.shell_busy = false;
                match result {
                    Ok(opened) if opened.launched => {
                        this.apply_status(
                            "已请求资源管理器打开 Merge 配置目录".to_owned(),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Ok(_) => {
                        this.apply_status(
                            "未启动目录窗口，请重试".to_owned(),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.apply_status(
                            format!(
                                "打开 Merge 目录失败：{}",
                                sanitize_user_message(err.message)
                            ),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn open_merge_external_editor(
        &mut self,
        target: MergeTarget,
        cx: &mut Context<Self>,
    ) {
        if self.merge.shell_busy {
            return;
        }
        self.merge.shell_busy = true;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let open_result = actor.open_merge_in_editor(target.clone()).await;
            match open_result {
                Ok(opened) if opened.launched => {
                    let _ = this.update(cx, |this, cx| {
                        this.merge.shell_busy = false;
                        this.apply_status(
                            "已在关联编辑器中打开 Merge 文件".to_owned(),
                            NotificationLevel::Success,
                            cx,
                        );
                        cx.notify();
                    });
                }
                Ok(opened) if opened.editor_deferred => {
                    let mut created_sha = None;
                    let mut external_created_doc = None;
                    let mut conflict_reload_err = None;
                    if !opened.exists {
                        match actor.create_merge_if_absent(target.clone(), "").await {
                            Ok(res) => created_sha = res.content_sha256,
                            Err(err) if err.kind == AppErrorKind::MergeExternalModified => {
                                match actor.read_merge(target.clone()).await {
                                    Ok(doc) => external_created_doc = Some(doc),
                                    Err(read_err) => conflict_reload_err = Some(read_err),
                                }
                            }
                            Err(err) => {
                                let _ = this.update(cx, |this, cx| {
                                    this.merge.shell_busy = false;
                                    this.apply_status(
                                        format!(
                                            "创建初始 Merge 文件失败，未启动外部编辑器：{}",
                                            sanitize_user_message(err.message)
                                        ),
                                        NotificationLevel::Error,
                                        cx,
                                    );
                                    cx.notify();
                                });
                                return;
                            }
                        }
                    }

                    let (tx, rx) = async_channel::bounded::<Result<(), String>>(1);
                    let file_path = opened.file_path.clone();
                    let worker = std::thread::Builder::new()
                        .name("gproxy-merge-editor-open".to_owned())
                        .spawn(move || {
                            let res = crate::platform_window::open_file_with_default_app(&file_path);
                            let _ = tx.send_blocking(res);
                        });
                    if worker.is_err() {
                        let _ = this.update(cx, |this, cx| {
                            this.merge.shell_busy = false;
                            this.apply_status(
                                "无法创建后台打开线程，请改用「打开目录」".to_owned(),
                                NotificationLevel::Warning,
                                cx,
                            );
                            cx.notify();
                        });
                        return;
                    }
                    let received = rx.recv().await;
                    let _ = this.update(cx, |this, cx| {
                        this.merge.shell_busy = false;
                        let had_external_created = external_created_doc.is_some();
                        let mut conflict_status = None;
                        if let Some(doc) = external_created_doc {
                            let mut synced_text = None;
                            let mut kept_dirty = false;
                            if let Some(MergeActiveDialog::Editor(s)) = &mut this.merge.active {
                                match s.apply_external_created_reload(&target, doc) {
                                    Some(Some(text)) => synced_text = Some(text),
                                    Some(None) => kept_dirty = true,
                                    None => {}
                                }
                            }
                            if let Some(text) = synced_text {
                                this.set_merge_textarea(&this.merge.editor_input, text, cx);
                            }
                            conflict_status = Some(if kept_dirty {
                                (
                                    "外部创建的 Merge 文件已保留，未写入空文件；已在默认程序打开，弹窗内草稿保留供选择处理方式".to_owned(),
                                    NotificationLevel::Warning,
                                )
                            } else {
                                (
                                    "目标 Merge 已被外部创建并保留（未写入空文件覆盖）；已载入磁盘内容并在默认程序打开".to_owned(),
                                    NotificationLevel::Info,
                                )
                            });
                        } else if let Some(read_err) = conflict_reload_err {
                            conflict_status = Some((
                                format!(
                                    "目标 Merge 已被外部创建并保留（未写入空文件覆盖），但重新读取外部内容失败：{}",
                                    sanitize_user_message(read_err.message)
                                ),
                                NotificationLevel::Warning,
                            ));
                        }

                        match received {
                            Ok(Ok(())) => {
                                if let Some(MergeActiveDialog::Editor(s)) = &mut this.merge.active
                                    && s.target == target
                                {
                                    s.exists = true;
                                    if !had_external_created {
                                        if created_sha.is_some() {
                                            s.disk_sha256 = created_sha;
                                        }
                                        if !s.dirty {
                                            s.status_note = Some(
                                                "已在系统默认程序打开磁盘文件；外部保存后可点「重载磁盘并应用」或「检查磁盘变更」"
                                                    .to_owned(),
                                            );
                                        }
                                    }
                                }
                                if let Some((msg, level)) = conflict_status {
                                    this.apply_status(msg, level, cx);
                                } else {
                                    this.apply_status(
                                        "已通过系统默认程序打开 Merge 文件（外部保存后请重载应用）".to_owned(),
                                        NotificationLevel::Success,
                                        cx,
                                    );
                                }
                            }
                            Ok(Err(detail)) => {
                                this.apply_status(detail, NotificationLevel::Warning, cx);
                            }
                            Err(_) => {
                                this.apply_status(
                                    "后台打开线程异常退出，请改用「打开目录」".to_owned(),
                                    NotificationLevel::Warning,
                                    cx,
                                );
                            }
                        }
                        cx.notify();
                    });
                }
                Ok(_) => {
                    let _ = this.update(cx, |this, cx| {
                        this.merge.shell_busy = false;
                        this.apply_status(
                            "未启动外部编辑器，请改用「打开目录」".to_owned(),
                            NotificationLevel::Warning,
                            cx,
                        );
                        cx.notify();
                    });
                }
                Err(err) => {
                    let _ = this.update(cx, |this, cx| {
                        this.merge.shell_busy = false;
                        this.apply_status(
                            format!("打开外部编辑器失败：{}", sanitize_user_message(err.message)),
                            NotificationLevel::Error,
                            cx,
                        );
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    pub(crate) fn open_merge_viewer(&mut self, target: MergeTarget, cx: &mut Context<Self>) {
        if !merge_target_exists(&target, &self.snapshot.profiles.profiles) {
            self.apply_status(
                "目标订阅不存在，无法生成生效配置预览".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        let title = merge_target_title(&target, &self.snapshot.profiles.profiles);
        self.merge.active = Some(MergeActiveDialog::Viewer(MergeViewerSession::new(
            target.clone(),
            title,
        )));
        self.set_merge_textarea(&self.merge.preview_input, String::new(), cx);
        cx.notify();
        self.spawn_merge_viewer_load(target, 1, cx);
    }

    pub(crate) fn refresh_merge_viewer(&mut self, cx: &mut Context<Self>) {
        let (target, op_seq) = match &mut self.merge.active {
            Some(MergeActiveDialog::Viewer(s)) if !s.loading => {
                (s.target.clone(), s.begin_refresh())
            }
            _ => return,
        };
        cx.notify();
        self.spawn_merge_viewer_load(target, op_seq, cx);
    }

    fn spawn_merge_viewer_load(&self, target: MergeTarget, op_seq: u64, cx: &mut Context<Self>) {
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let outcome = async {
                let doc = actor.read_merge(target.clone()).await?;
                let report = actor.validate_merge(target.clone(), doc.content).await?;
                Ok::<_, AppError>(report)
            }
            .await;
            let _ = this.update(cx, |this, cx| match outcome {
                Ok(report) => {
                    let valid = report.valid;
                    let applied = match &mut this.merge.active {
                        Some(MergeActiveDialog::Viewer(s)) => s.apply_report(report, op_seq),
                        _ => false,
                    };
                    if applied {
                        this.sync_merge_preview_input(cx);
                        this.apply_status(
                            if valid {
                                "已生成脱敏生效配置预览（基于已保存文件，未写入任何内容）"
                                    .to_owned()
                            } else {
                                "当前已保存的 Merge 未通过静态校验，详情见预览窗口".to_owned()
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
                        Some(MergeActiveDialog::Viewer(s)) => s.apply_error(&target, &err, op_seq),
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
}
