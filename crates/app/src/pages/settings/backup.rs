use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use gpui_kit::base::{StyledExt, h_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{BackupExportReport, BackupImportReport, NotificationLevel};

use crate::components::feedback::error_box;
use crate::components::primitives::{card, section_heading};
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::theme;

pub(crate) const BACKUP_PATH_REJECTED_MSG: &str = "文件路径无效：仅支持本机磁盘绝对路径（不支持网络共享 UNC、设备/verbatim 路径、URL 或首尾带空白的路径）";

pub(crate) type BackupPickFuture =
    Pin<Box<dyn Future<Output = Result<Option<PathBuf>, String>> + Send>>;

pub(crate) trait BackupFilePicker: Send + Sync {
    fn pick_export_path(&self, app: &App) -> BackupPickFuture;
    fn pick_import_path(&self, app: &App) -> BackupPickFuture;
}

#[derive(Debug, Default)]
pub(crate) struct GpuiBackupFilePicker;

impl BackupFilePicker for GpuiBackupFilePicker {
    fn pick_export_path(&self, app: &App) -> BackupPickFuture {
        let dir = std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let receiver = app.prompt_for_new_path(&dir, Some("gproxy-backup.json"));
        Box::pin(async move {
            match receiver.await {
                Ok(Ok(path)) => Ok(path),
                Ok(Err(err)) => Err(format!("保存位置选择器返回错误：{err}")),
                Err(_) => Err("保存位置选择器已关闭".to_string()),
            }
        })
    }

    fn pick_import_path(&self, app: &App) -> BackupPickFuture {
        let receiver = app.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 GProxy 配置备份 JSON 文件".into()),
        });
        Box::pin(async move {
            match receiver.await {
                Ok(Ok(Some(mut paths))) => Ok(paths.drain(..).next()),
                Ok(Ok(None)) => Ok(None),
                Ok(Err(err)) => Err(format!("文件选择器返回错误：{err}")),
                Err(_) => Err("文件选择器已关闭".to_string()),
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BackupPickSelection {
    Cancelled,
    Picked(PathBuf),
    Rejected(String),
}

pub(crate) fn is_backup_path_candidate(path: &Path) -> bool {
    if gpui_proxy_app_service::validate_local_backup_path_shape(path).is_err() {
        return false;
    }
    let lossy = path.to_string_lossy();
    lossy.trim() == lossy && !lossy.contains("://")
}

pub(crate) fn resolve_backup_pick(outcome: Result<Option<PathBuf>, String>) -> BackupPickSelection {
    match outcome {
        Ok(None) => BackupPickSelection::Cancelled,
        Ok(Some(path)) if is_backup_path_candidate(&path) => BackupPickSelection::Picked(path),
        Ok(Some(_)) => BackupPickSelection::Rejected(BACKUP_PATH_REJECTED_MSG.to_string()),
        Err(err) => BackupPickSelection::Rejected(format!("打开系统文件选择器失败：{err}")),
    }
}

pub(crate) fn backup_export_success_message(report: &BackupExportReport) -> String {
    format!(
        "配置备份已导出（{} 字节，{} 个覆写模板）；未包含密钥、订阅地址或运行状态",
        report.bytes_written, report.template_count
    )
}

pub(crate) fn backup_import_success_presentation(
    report: &BackupImportReport,
) -> (String, NotificationLevel) {
    let mut message = format!(
        "配置备份已导入：{} 个覆写模板已写入{}",
        report.imported_templates,
        if report.applied_to_core {
            "并已应用到运行中的内核"
        } else {
            "（内核未运行或无需热重载，偏好已保存）"
        }
    );
    if !report.warnings.is_empty() || report.skipped_templates > 0 {
        if !report.warnings.is_empty() {
            message.push('；');
            message.push_str(&report.warnings.join("；"));
        }
        return (message, NotificationLevel::Warning);
    }
    (message, NotificationLevel::Success)
}

fn should_sync_imported_inputs(
    start_edit_seq: u64,
    current_edit_seq: u64,
    current_dirty: bool,
) -> bool {
    !current_dirty && start_edit_seq == current_edit_seq
}

impl AppView {
    pub(crate) fn backup_transfer_busy(&self) -> bool {
        self.busy.ops.contains(&BusyOp::BackupTransfer)
            || self.snapshot.busy.active.as_ref().is_some_and(|active| {
                matches!(
                    active.kind,
                    gpui_proxy_app_service::CommandKind::ExportBackup
                        | gpui_proxy_app_service::CommandKind::ImportBackup
                )
            })
    }

    pub(crate) fn request_export_backup(&mut self, cx: &mut Context<Self>) {
        if self.backup_transfer_busy() {
            return;
        }
        if self.settings.settings_dirty {
            self.settings.backup_error =
                Some("当前设置表单有未保存修改，请先保存或还原后再导出".to_owned());
            self.apply_status(
                "存在未保存的设置表单修改，已暂停导出".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        self.settings.backup_op_seq = self.settings.backup_op_seq.wrapping_add(1);
        let op_seq = self.settings.backup_op_seq;
        self.busy.ops.insert(BusyOp::BackupTransfer);
        self.settings.backup_error = None;
        self.settings.backup_last_result = None;
        self.apply_status(
            "请选择配置备份保存位置…".to_owned(),
            NotificationLevel::Info,
            cx,
        );

        let picker = Arc::clone(&self.settings.backup_picker);
        cx.spawn(async move |this, cx| {
            let future = cx.update(|app| picker.pick_export_path(app));
            let outcome = future.await;
            let _ = this.update(cx, |this, cx| match resolve_backup_pick(outcome) {
                BackupPickSelection::Cancelled => {
                    if this.settings.backup_op_seq == op_seq {
                        this.busy.ops.remove(&BusyOp::BackupTransfer);
                        this.apply_status(
                            "已取消导出配置备份".to_owned(),
                            NotificationLevel::Info,
                            cx,
                        );
                    }
                }
                BackupPickSelection::Rejected(message) => {
                    if this.settings.backup_op_seq == op_seq {
                        this.busy.ops.remove(&BusyOp::BackupTransfer);
                        this.settings.backup_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
                BackupPickSelection::Picked(path) => {
                    this.run_export_backup(path, op_seq, cx);
                }
            });
        })
        .detach();
    }

    fn run_export_backup(&mut self, path: PathBuf, op_seq: u64, cx: &mut Context<Self>) {
        if self.settings.backup_op_seq != op_seq {
            return;
        }
        self.apply_status(
            "正在后台导出配置备份（已存在同名文件时绝不覆盖）…".to_owned(),
            NotificationLevel::Info,
            cx,
        );
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.export_backup(path).await;
            let _ = this.update(cx, |this, cx| {
                if this.settings.backup_op_seq != op_seq {
                    return;
                }
                this.busy.ops.remove(&BusyOp::BackupTransfer);
                match result {
                    Ok(report) => {
                        let message = backup_export_success_message(&report);
                        this.settings.backup_last_result = Some(message.clone());
                        this.settings.backup_error = None;
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("导出配置备份失败：{}", err.message);
                        this.settings.backup_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn request_import_backup(&mut self, cx: &mut Context<Self>) {
        if self.backup_transfer_busy() {
            return;
        }
        self.settings.backup_op_seq = self.settings.backup_op_seq.wrapping_add(1);
        let op_seq = self.settings.backup_op_seq;
        let start_edit_seq = self.settings.settings_edit_seq;
        self.busy.ops.insert(BusyOp::BackupTransfer);
        self.settings.backup_error = None;
        self.settings.backup_last_result = None;
        self.apply_status(
            "请选择要导入的配置备份 JSON 文件（本地读取，不经网络）…".to_owned(),
            NotificationLevel::Info,
            cx,
        );

        let picker = Arc::clone(&self.settings.backup_picker);
        cx.spawn(async move |this, cx| {
            let future = cx.update(|app| picker.pick_import_path(app));
            let outcome = future.await;
            let _ = this.update(cx, |this, cx| match resolve_backup_pick(outcome) {
                BackupPickSelection::Cancelled => {
                    if this.settings.backup_op_seq == op_seq {
                        this.busy.ops.remove(&BusyOp::BackupTransfer);
                        this.apply_status(
                            "已取消导入配置备份".to_owned(),
                            NotificationLevel::Info,
                            cx,
                        );
                    }
                }
                BackupPickSelection::Rejected(message) => {
                    if this.settings.backup_op_seq == op_seq {
                        this.busy.ops.remove(&BusyOp::BackupTransfer);
                        this.settings.backup_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
                BackupPickSelection::Picked(path) => {
                    this.run_import_backup(path, op_seq, start_edit_seq, cx);
                }
            });
        })
        .detach();
    }

    fn run_import_backup(
        &mut self,
        path: PathBuf,
        op_seq: u64,
        start_edit_seq: u64,
        cx: &mut Context<Self>,
    ) {
        if self.settings.backup_op_seq != op_seq {
            return;
        }
        self.apply_status(
            "正在校验并事务导入配置备份（设置与覆写模板将原子提交）…".to_owned(),
            NotificationLevel::Info,
            cx,
        );
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.import_backup(path).await;
            let latest_settings = actor.snapshot().settings;
            let _ = this.update(cx, move |this, cx| {
                if this.settings.backup_op_seq != op_seq {
                    return;
                }
                this.busy.ops.remove(&BusyOp::BackupTransfer);
                match result {
                    Ok(report) => {
                        let can_sync = should_sync_imported_inputs(
                            start_edit_seq,
                            this.settings.settings_edit_seq,
                            this.settings.settings_dirty,
                        );
                        if can_sync {
                            this.settings.settings_dirty = false;
                            this.settings.settings_error = None;
                            this.sync_settings_inputs_from(&latest_settings, cx);
                        }
                        let (mut message, mut level) = backup_import_success_presentation(&report);
                        if !can_sync {
                            message.push_str("；当前表单在导入期间有新输入，未保存的修改已保留");
                            level = NotificationLevel::Info;
                        }
                        this.settings.backup_last_result = Some(message.clone());
                        this.settings.backup_error = None;
                        this.apply_status(message, level, cx);
                    }
                    Err(err) => {
                        let message = format!("导入配置备份失败：{}", err.message);
                        this.settings.backup_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_backup_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.backup_transfer_busy();
        card()
            .v_flex()
            .w_full()
            .gap_3()
            .p_5()
            .child(section_heading(
                "配置备份与恢复",
                "仅导出用户偏好与全局/订阅 Merge 覆写模板；绝不导出控制器密钥、节点凭据、订阅地址或运行状态",
            ))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("导入仅读取本机普通 JSON 文件（≤ 2 MiB，不经网络），默认拒绝包含本机不存在订阅模板的备份；导出不覆盖同名文件。"),
            )
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .gap_3()
                    .child(
                        Button::new("export-config-backup")
                            .primary()
                            .small()
                            .h_10()
                            .px_4()
                            .label(if busy { "正在处理…" } else { "导出配置备份…" })
                            .loading(busy)
                            .disabled(busy)
                            .accessibility_label("导出用户偏好与覆写模板备份")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.request_export_backup(cx);
                            })),
                    )
                    .child(
                        Button::new("import-config-backup")
                            .secondary()
                            .small()
                            .h_10()
                            .px_4()
                            .label("导入配置备份…")
                            .disabled(busy)
                            .accessibility_label("从本机 JSON 文件导入配置备份")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.request_import_backup(cx);
                            })),
                    ),
            )
            .when_some(self.settings.backup_last_result.clone(), |col, text| {
                col.child(
                    div()
                        .id("backup-last-result")
                        .text_sm()
                        .text_color(rgb(theme::colors().text))
                        .child(text),
                )
            })
            .when_some(self.settings.backup_error.clone(), |col, error| {
                col.child(
                    error_box()
                        .w_full()
                        .id("backup-inline-error")
                        .text_sm()
                        .child(error),
                )
            })
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BACKUP_PATH_REJECTED_MSG, BackupPickSelection, backup_import_success_presentation,
        is_backup_path_candidate, resolve_backup_pick, should_sync_imported_inputs,
    };
    use gpui_proxy_app_service::{BackupImportReport, NotificationLevel};
    use std::path::PathBuf;

    #[test]
    fn pick_resolution_rejects_urls_and_padded_paths_without_leaking() {
        assert_eq!(
            resolve_backup_pick(Ok(None)),
            BackupPickSelection::Cancelled
        );
        let good = PathBuf::from(r"C:\Users\fixture\backup.json");
        assert_eq!(
            resolve_backup_pick(Ok(Some(good.clone()))),
            BackupPickSelection::Picked(good)
        );
        for bad in [
            PathBuf::from(r"relative.json"),
            PathBuf::from(" padded.json "),
            PathBuf::from("https://example.com/a.json"),
        ] {
            match resolve_backup_pick(Ok(Some(bad))) {
                BackupPickSelection::Rejected(msg) => {
                    assert_eq!(msg, BACKUP_PATH_REJECTED_MSG);
                }
                other => panic!("expected rejection, got {other:?}"),
            }
        }
    }

    #[test]
    fn ui_rejects_unc_and_verbatim_paths_without_share_access() {
        for raw in [
            r"\\ui-pure-test-share.invalid\backup\f.json",
            r"\\?\UNC\ui-pure-test-share.invalid\backup\f.json",
            "//ui-pure-test-share.invalid/backup/f.json",
            "//?/UNC/ui-pure-test-share.invalid/backup/f.json",
            r"\\?\C:\verbatim\local.json",
            r"\\.\pipe\backup-test",
        ] {
            let path = PathBuf::from(raw);
            assert!(!is_backup_path_candidate(&path));
            match resolve_backup_pick(Ok(Some(path))) {
                BackupPickSelection::Rejected(message) => {
                    assert_eq!(message, BACKUP_PATH_REJECTED_MSG);
                    assert!(!message.contains("ui-pure-test-share"));
                }
                other => panic!("expected UNC rejection, got {other:?}"),
            }
        }
        assert!(is_backup_path_candidate(&PathBuf::from(
            r"C:\Users\fixture\ok.json"
        )));
    }

    #[test]
    fn import_presentation_warns_on_skips_or_hotkey_warnings() {
        let clean = BackupImportReport {
            schema_version: 1,
            imported_templates: 2,
            skipped_templates: 0,
            committed: true,
            applied_to_core: false,
            warnings: Vec::new(),
        };
        let (msg, level) = backup_import_success_presentation(&clean);
        assert_eq!(level, NotificationLevel::Success);
        assert!(msg.contains("2"));

        let warned = BackupImportReport {
            skipped_templates: 1,
            warnings: vec!["已跳过 1 个本机不存在的订阅模板".into()],
            ..clean
        };
        let (_, level) = backup_import_success_presentation(&warned);
        assert_eq!(level, NotificationLevel::Warning);

        assert!(should_sync_imported_inputs(5, 5, false));
        assert!(!should_sync_imported_inputs(5, 6, true));
        assert!(!should_sync_imported_inputs(5, 5, true));
    }
}
