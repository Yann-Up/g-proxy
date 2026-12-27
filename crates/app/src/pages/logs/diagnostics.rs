use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui_kit::base::{StyledExt, h_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{
    NotificationLevel, default_diagnostic_file_name, redact_diagnostic_error_text,
};

use crate::components::feedback::error_box;
use crate::components::primitives::{card, section_heading};
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum DiagnosticExportStage {
    #[default]
    Idle,
    Picking,
    Exporting,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DiagnosticExportUiState {
    pub stage: DiagnosticExportStage,
    pub pending_destination: Option<PathBuf>,
    pub last_exported_path: Option<PathBuf>,
    pub bytes_written: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DiagnosticExportEvent {
    Start,
    Picked(PathBuf),
    PickerCancelled,
    PickerFailed(String),
    ExportSucceeded { path: PathBuf, bytes_written: u64 },
    ExportFailed(String),
}

pub(crate) fn normalize_diagnostic_path(path: &Path) -> Result<PathBuf, &'static str> {
    let lossy = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || lossy.contains("://")
        || lossy.trim() != lossy
        || path.file_name().is_none()
    {
        return Err("请选择有效的本机绝对文件路径");
    }
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("json") => Ok(path.to_path_buf()),
        None => {
            let mut os = path.as_os_str().to_os_string();
            os.push(".json");
            Ok(PathBuf::from(os))
        }
        Some(_) => Err("诊断包仅支持导出为 .json 文件，请更换文件扩展名"),
    }
}

pub(crate) fn reduce_diagnostic_export(
    state: &mut DiagnosticExportUiState,
    event: DiagnosticExportEvent,
) -> bool {
    match (&state.stage, event) {
        (
            DiagnosticExportStage::Picking | DiagnosticExportStage::Exporting,
            DiagnosticExportEvent::Start,
        ) => false,
        (
            DiagnosticExportStage::Idle
            | DiagnosticExportStage::Succeeded
            | DiagnosticExportStage::Failed,
            DiagnosticExportEvent::Start,
        ) => {
            state.stage = DiagnosticExportStage::Picking;
            state.pending_destination = None;
            state.last_exported_path = None;
            state.bytes_written = 0;
            state.error = None;
            true
        }
        (DiagnosticExportStage::Picking, DiagnosticExportEvent::Picked(path)) => {
            match normalize_diagnostic_path(&path) {
                Ok(normalized) => {
                    state.stage = DiagnosticExportStage::Exporting;
                    state.pending_destination = Some(normalized);
                    state.error = None;
                }
                Err(message) => {
                    state.stage = DiagnosticExportStage::Failed;
                    state.pending_destination = None;
                    state.error = Some(message.to_owned());
                }
            }
            true
        }
        (DiagnosticExportStage::Picking, DiagnosticExportEvent::PickerCancelled) => {
            state.stage = DiagnosticExportStage::Idle;
            state.pending_destination = None;
            true
        }
        (DiagnosticExportStage::Picking, DiagnosticExportEvent::PickerFailed(message)) => {
            state.stage = DiagnosticExportStage::Failed;
            state.pending_destination = None;
            let clean = redact_diagnostic_error_text(&message);
            state.error = Some(if clean.is_empty() {
                "系统保存对话框打开失败".to_owned()
            } else {
                clean
            });
            true
        }
        (
            DiagnosticExportStage::Exporting,
            DiagnosticExportEvent::ExportSucceeded {
                path,
                bytes_written,
            },
        ) => {
            state.stage = DiagnosticExportStage::Succeeded;
            state.pending_destination = None;
            state.last_exported_path = Some(path);
            state.bytes_written = bytes_written;
            state.error = None;
            true
        }
        (DiagnosticExportStage::Exporting, DiagnosticExportEvent::ExportFailed(message)) => {
            state.stage = DiagnosticExportStage::Failed;
            state.pending_destination = None;
            let clean = redact_diagnostic_error_text(&message);
            state.error = Some(if clean.is_empty() {
                "诊断包导出失败，请重试".to_owned()
            } else {
                clean
            });
            true
        }
        _ => false,
    }
}

pub(crate) type DiagnosticSaveFuture =
    Pin<Box<dyn Future<Output = Result<Option<PathBuf>, String>>>>;

pub(crate) trait DiagnosticSavePicker: Send + Sync {
    fn pick_json_save_path(
        &self,
        initial_dir: &Path,
        suggested_name: &str,
        app: &App,
    ) -> DiagnosticSaveFuture;
}

#[derive(Debug, Default)]
pub(crate) struct GpuiDiagnosticSavePicker;

impl DiagnosticSavePicker for GpuiDiagnosticSavePicker {
    fn pick_json_save_path(
        &self,
        initial_dir: &Path,
        suggested_name: &str,
        app: &App,
    ) -> DiagnosticSaveFuture {
        let receiver = app.prompt_for_new_path(initial_dir, Some(suggested_name));
        Box::pin(async move {
            match receiver.await {
                Ok(Ok(Some(path))) => Ok(Some(path)),
                Ok(Ok(None)) => Ok(None),
                Ok(Err(err)) => Err(err.to_string()),
                Err(_) => Err("系统保存对话框已关闭".to_owned()),
            }
        })
    }
}

pub(crate) fn default_diagnostic_picker() -> Arc<dyn DiagnosticSavePicker> {
    Arc::new(GpuiDiagnosticSavePicker)
}

impl AppView {
    pub(crate) fn request_diagnostic_export(&mut self, cx: &mut Context<Self>) {
        if !reduce_diagnostic_export(
            &mut self.logs.diagnostic_export,
            DiagnosticExportEvent::Start,
        ) {
            return;
        }
        self.busy.ops.insert(BusyOp::DiagnosticExport);
        self.shell.status = "请选择诊断包保存位置（.json）…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let picker = Arc::clone(&self.logs.diagnostic_picker);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let suggested_name = default_diagnostic_file_name(now_secs);
        let initial_dir = std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);

        cx.spawn(async move |this, cx| {
            let outcome = {
                let picked =
                    cx.update(|app| picker.pick_json_save_path(&initial_dir, &suggested_name, app));
                picked.await
            };
            let _ = this.update(cx, |this, cx| match outcome {
                Ok(Some(path)) => {
                    reduce_diagnostic_export(
                        &mut this.logs.diagnostic_export,
                        DiagnosticExportEvent::Picked(path),
                    );
                    if this.logs.diagnostic_export.stage == DiagnosticExportStage::Exporting {
                        this.start_diagnostic_export_write(cx);
                    } else {
                        this.busy.ops.remove(&BusyOp::DiagnosticExport);
                        let message = this
                            .logs
                            .diagnostic_export
                            .error
                            .clone()
                            .unwrap_or_else(|| "诊断包路径无效".to_owned());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
                Ok(None) => {
                    reduce_diagnostic_export(
                        &mut this.logs.diagnostic_export,
                        DiagnosticExportEvent::PickerCancelled,
                    );
                    this.busy.ops.remove(&BusyOp::DiagnosticExport);
                    this.apply_status("已取消诊断包导出".to_owned(), NotificationLevel::Info, cx);
                }
                Err(message) => {
                    reduce_diagnostic_export(
                        &mut this.logs.diagnostic_export,
                        DiagnosticExportEvent::PickerFailed(message),
                    );
                    this.busy.ops.remove(&BusyOp::DiagnosticExport);
                    let clean = this
                        .logs
                        .diagnostic_export
                        .error
                        .clone()
                        .unwrap_or_else(|| "系统保存对话框打开失败".to_owned());
                    this.apply_status(
                        format!("选择保存位置失败：{clean}"),
                        NotificationLevel::Error,
                        cx,
                    );
                }
            });
        })
        .detach();
    }

    fn start_diagnostic_export_write(&mut self, cx: &mut Context<Self>) {
        let Some(destination) = self.logs.diagnostic_export.pending_destination.clone() else {
            return;
        };
        self.shell.status = "正在生成并原子写入脱敏诊断包…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.export_diagnostics(destination).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::DiagnosticExport);
                match result {
                    Ok(exported) => {
                        reduce_diagnostic_export(
                            &mut this.logs.diagnostic_export,
                            DiagnosticExportEvent::ExportSucceeded {
                                path: exported.path,
                                bytes_written: exported.bytes_written,
                            },
                        );
                        this.apply_status(
                            "脱敏诊断包已导出（未覆盖任何现有文件）".to_owned(),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Err(err) => {
                        reduce_diagnostic_export(
                            &mut this.logs.diagnostic_export,
                            DiagnosticExportEvent::ExportFailed(err.message),
                        );
                        let message = this
                            .logs
                            .diagnostic_export
                            .error
                            .clone()
                            .unwrap_or_else(|| "诊断包导出失败".to_owned());
                        this.apply_status(
                            format!("诊断包导出失败：{message}"),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_diagnostic_export_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let state = &self.logs.diagnostic_export;
        let busy = matches!(
            state.stage,
            DiagnosticExportStage::Picking | DiagnosticExportStage::Exporting
        ) || self.busy.ops.contains(&BusyOp::DiagnosticExport);

        card()
            .v_flex()
            .w_full()
            .gap_3()
            .p_4()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(section_heading(
                        "脱敏诊断包",
                        "导出系统与宿主/内核状态、最近脱敏日志与脱敏配置摘要；不含密钥、订阅参数或完整进程路径",
                    ))
                    .child(
                        Button::new("export-diagnostics-btn")
                            .primary()
                            .small()
                            .h_9()
                            .px_4()
                            .label(if busy { "正在处理…" } else { "导出诊断包…" })
                            .loading(busy)
                            .disabled(busy)
                            .accessibility_label("选择保存位置并导出脱敏诊断包")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.request_diagnostic_export(cx);
                            })),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("仅写入你通过系统保存对话框选择的新 .json 文件；若目标已存在会拒绝覆盖，不会修改内核或网络状态。"),
            )
            .when_some(state.error.clone(), |col, err| {
                col.child(
                    error_box()
                        .id("diagnostic-export-error")
                        .w_full()
                        .text_xs()
                        .child(err),
                )
            })
            .when_some(
                if state.stage == DiagnosticExportStage::Succeeded {
                    state.last_exported_path.clone()
                } else {
                    None
                },
                |col, path| {
                    col.child(
                        div()
                            .id("diagnostic-export-success")
                            .w_full()
                            .text_xs()
                            .text_color(rgb(theme::colors().accent_text))
                            .child(format!(
                                "最近导出：{}（{} 字节）",
                                path.to_string_lossy(),
                                state.bytes_written
                            )),
                    )
                },
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DiagnosticExportEvent, DiagnosticExportStage, DiagnosticExportUiState,
        reduce_diagnostic_export,
    };

    #[test]
    fn diagnostic_reducer_full_happy_path_normalizes_json_and_stores_result_only_on_success() {
        let mut state = DiagnosticExportUiState::default();
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Picking);

        let dir = std::env::temp_dir();
        let raw_dest = dir.join("my-gproxy-report");
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Picked(raw_dest)
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Exporting);
        let expected_dest = dir.join("my-gproxy-report.json");
        assert_eq!(
            state.pending_destination.as_deref(),
            Some(expected_dest.as_path())
        );
        assert!(state.last_exported_path.is_none());

        let committed = dir.join("actual-committed.json");
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportSucceeded {
                path: committed.clone(),
                bytes_written: 12_345,
            }
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Succeeded);
        assert_eq!(
            state.last_exported_path.as_deref(),
            Some(committed.as_path())
        );
        assert_eq!(state.bytes_written, 12_345);
        assert!(state.error.is_none());
    }

    #[test]
    fn diagnostic_reducer_rejects_duplicates_stale_callbacks_and_bad_extensions() {
        let mut state = DiagnosticExportUiState::default();
        assert!(!reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportFailed("early".into())
        ));
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        assert!(!reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        assert!(!reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportSucceeded {
                path: std::env::temp_dir().join("stale.json"),
                bytes_written: 1,
            }
        ));

        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Picked(std::env::temp_dir().join("report.txt"))
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Failed);
        assert!(state.error.as_deref().unwrap_or_default().contains(".json"));

        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Picked(std::env::temp_dir().join("ok.JSON"))
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Exporting);
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportFailed("permission denied at private location".into())
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Failed);
        assert!(state.last_exported_path.is_none());

        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::PickerCancelled
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Idle);
    }

    #[test]
    fn diagnostic_reducer_sanitizes_picker_error_urls_and_home_paths() {
        let home = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\FixtureUser".into());
        let input = format!(
            "dialog failed at {home}\\private-folder\\sub.yaml?token=PickerQuerySecret https://user:PickerPw@host.example/a/b?x=SecretQs"
        );
        let mut state = DiagnosticExportUiState {
            stage: DiagnosticExportStage::Picking,
            ..Default::default()
        };
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::PickerFailed(input)
        ));
        let err = state.error.unwrap();
        assert!(!err.contains("PickerQuerySecret"), "{err}");
        assert!(!err.contains("PickerPw"), "{err}");
        assert!(!err.contains("SecretQs"), "{err}");
        assert!(!err.contains("private-folder"), "{err}");
        assert!(err.chars().count() <= 241);
    }
}
