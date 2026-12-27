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
    pub next_export_id: u64,
    pub active_export_id: Option<u64>,
    pub pending_destination: Option<PathBuf>,
    pub last_exported_path: Option<PathBuf>,
    pub bytes_written: u64,
    pub error: Option<String>,
}

pub(crate) const PICKER_ERROR_STATIC_MESSAGE: &str = "系统保存对话框打开失败，未写入任何文件";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DiagnosticExportEvent {
    Start,
    Picked(PathBuf),
    PickerCancelled,
    PickerFailed(String),
    ExportSucceeded {
        export_id: u64,
        path: PathBuf,
        bytes_written: u64,
    },
    ExportFailed {
        export_id: u64,
        message: String,
    },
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
    match event {
        DiagnosticExportEvent::Start => {
            if matches!(
                state.stage,
                DiagnosticExportStage::Picking | DiagnosticExportStage::Exporting
            ) {
                return false;
            }
            state.next_export_id = state.next_export_id.saturating_add(1);
            state.active_export_id = Some(state.next_export_id);
            state.stage = DiagnosticExportStage::Picking;
            state.pending_destination = None;
            state.last_exported_path = None;
            state.bytes_written = 0;
            state.error = None;
            true
        }
        DiagnosticExportEvent::Picked(path) => {
            if state.stage != DiagnosticExportStage::Picking || state.active_export_id.is_none() {
                return false;
            }
            match normalize_diagnostic_path(&path) {
                Ok(normalized) => {
                    state.stage = DiagnosticExportStage::Exporting;
                    state.pending_destination = Some(normalized);
                    state.error = None;
                }
                Err(message) => {
                    state.stage = DiagnosticExportStage::Failed;
                    state.active_export_id = None;
                    state.pending_destination = None;
                    state.error = Some(message.to_owned());
                }
            }
            true
        }
        DiagnosticExportEvent::PickerCancelled => {
            if state.stage != DiagnosticExportStage::Picking {
                return false;
            }
            state.stage = DiagnosticExportStage::Idle;
            state.active_export_id = None;
            state.pending_destination = None;
            true
        }
        DiagnosticExportEvent::PickerFailed(raw) => {
            if state.stage != DiagnosticExportStage::Picking {
                return false;
            }
            drop(raw);
            state.stage = DiagnosticExportStage::Failed;
            state.active_export_id = None;
            state.pending_destination = None;
            state.error = Some(PICKER_ERROR_STATIC_MESSAGE.to_owned());
            true
        }
        DiagnosticExportEvent::ExportSucceeded {
            export_id,
            path,
            bytes_written,
        } => {
            if state.stage != DiagnosticExportStage::Exporting
                || state.active_export_id != Some(export_id)
                || state.pending_destination.as_deref() != Some(path.as_path())
            {
                return false;
            }
            state.stage = DiagnosticExportStage::Succeeded;
            state.active_export_id = None;
            state.pending_destination = None;
            state.last_exported_path = Some(path);
            state.bytes_written = bytes_written;
            state.error = None;
            true
        }
        DiagnosticExportEvent::ExportFailed { export_id, message } => {
            if state.stage != DiagnosticExportStage::Exporting
                || state.active_export_id != Some(export_id)
            {
                return false;
            }
            state.stage = DiagnosticExportStage::Failed;
            state.active_export_id = None;
            state.pending_destination = None;
            let clean = redact_diagnostic_error_text(&message);
            state.error = Some(if clean.is_empty() {
                "诊断包导出失败，请重试".to_owned()
            } else {
                clean
            });
            true
        }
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
        let Some(export_id) = self.logs.diagnostic_export.active_export_id else {
            return;
        };
        self.shell.status = "正在生成并原子写入脱敏诊断包…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.export_diagnostics(destination).await;
            let _ = this.update(cx, |this, cx| match result {
                Ok(exported) => {
                    if !reduce_diagnostic_export(
                        &mut this.logs.diagnostic_export,
                        DiagnosticExportEvent::ExportSucceeded {
                            export_id,
                            path: exported.path,
                            bytes_written: exported.bytes_written,
                        },
                    ) {
                        return;
                    }
                    this.busy.ops.remove(&BusyOp::DiagnosticExport);
                    this.apply_status(
                        "脱敏诊断包已导出（未覆盖任何现有文件）".to_owned(),
                        NotificationLevel::Success,
                        cx,
                    );
                }
                Err(err) => {
                    if !reduce_diagnostic_export(
                        &mut this.logs.diagnostic_export,
                        DiagnosticExportEvent::ExportFailed {
                            export_id,
                            message: err.message,
                        },
                    ) {
                        return;
                    }
                    this.busy.ops.remove(&BusyOp::DiagnosticExport);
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
        PICKER_ERROR_STATIC_MESSAGE, reduce_diagnostic_export,
    };

    #[test]
    fn diagnostic_reducer_happy_path_requires_matching_id_and_exact_destination() {
        let mut state = DiagnosticExportUiState::default();
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Picking);
        let id1 = state.active_export_id.unwrap();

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

        assert!(!reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id1,
                path: dir.join("actual-committed.json"),
                bytes_written: 999,
            }
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Exporting);
        assert!(state.last_exported_path.is_none());
        assert_eq!(
            state.pending_destination.as_deref(),
            Some(expected_dest.as_path())
        );

        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id1,
                path: expected_dest.clone(),
                bytes_written: 12_345,
            }
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Succeeded);
        assert_eq!(
            state.last_exported_path.as_deref(),
            Some(expected_dest.as_path())
        );
        assert_eq!(state.bytes_written, 12_345);
        assert!(state.error.is_none());

        assert!(!reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id1,
                path: expected_dest,
                bytes_written: 1,
            }
        ));
        assert_eq!(state.bytes_written, 12_345);
    }

    #[test]
    fn stale_export_results_during_later_export_cannot_clobber_pending_state() {
        let dir = std::env::temp_dir();
        let path_a = dir.join("first-report.json");
        let path_b = dir.join("second-report.json");

        let mut state = DiagnosticExportUiState::default();
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        let id1 = state.active_export_id.unwrap();
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Picked(path_a.clone())
        ));
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id1,
                path: path_a.clone(),
                bytes_written: 111,
            }
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Succeeded);

        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        let id2 = state.active_export_id.unwrap();
        assert!(id2 > id1, "export id must be monotonic ({id1} then {id2})");
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Picked(path_b.clone())
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Exporting);
        assert_eq!(state.pending_destination.as_deref(), Some(path_b.as_path()));

        for stale in [
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id1,
                path: path_a.clone(),
                bytes_written: 999,
            },
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id1,
                path: path_b.clone(),
                bytes_written: 888,
            },
            DiagnosticExportEvent::ExportFailed {
                export_id: id1,
                message: "stale failure".to_owned(),
            },
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id2,
                path: path_a.clone(),
                bytes_written: 777,
            },
            DiagnosticExportEvent::ExportFailed {
                export_id: 999_999,
                message: "unknown id".to_owned(),
            },
        ] {
            assert!(!reduce_diagnostic_export(&mut state, stale));
            assert_eq!(state.stage, DiagnosticExportStage::Exporting);
            assert_eq!(state.pending_destination.as_deref(), Some(path_b.as_path()));
            assert_eq!(state.active_export_id, Some(id2));
            assert!(state.last_exported_path.is_none());
            assert_eq!(state.bytes_written, 0);
            assert!(state.error.is_none());
        }

        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id2,
                path: path_b.clone(),
                bytes_written: 222,
            }
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Succeeded);
        assert_eq!(state.last_exported_path.as_deref(), Some(path_b.as_path()));

        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        let id3 = state.active_export_id.unwrap();
        assert!(id3 > id2);
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Picked(path_a.clone())
        ));
        assert!(!reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id2,
                path: path_b,
                bytes_written: 1,
            }
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Exporting);
        assert_eq!(state.last_exported_path, None);
    }

    #[test]
    fn diagnostic_reducer_rejects_duplicates_and_bad_extensions() {
        let mut state = DiagnosticExportUiState::default();
        assert!(!reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportFailed {
                export_id: 1,
                message: "early".into(),
            }
        ));
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        assert!(!reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Start
        ));
        let id = state.active_export_id.unwrap();
        assert!(!reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportSucceeded {
                export_id: id,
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
        let id2 = state.active_export_id.unwrap();
        assert!(id2 > id);
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::Picked(std::env::temp_dir().join("ok.JSON"))
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Exporting);
        assert!(reduce_diagnostic_export(
            &mut state,
            DiagnosticExportEvent::ExportFailed {
                export_id: id2,
                message: "permission denied".into(),
            }
        ));
        assert_eq!(state.stage, DiagnosticExportStage::Failed);
        assert!(state.last_exported_path.is_none());
    }

    #[test]
    fn picker_unc_and_local_errors_never_reach_status_or_log_strings() {
        for raw in [
            r"cannot write \\server01\private-share\report.json",
            r"cannot write \\?\UNC\nas02\secret-share\out.json",
            r"cannot write //nas03/share-name/diag.json",
            r"cannot write C:\Users\VictimName\private-dir\report.json",
        ] {
            let mut state = DiagnosticExportUiState {
                stage: DiagnosticExportStage::Picking,
                active_export_id: Some(1),
                next_export_id: 1,
                ..Default::default()
            };
            assert!(reduce_diagnostic_export(
                &mut state,
                DiagnosticExportEvent::PickerFailed(raw.to_owned())
            ));
            let err = state.error.as_deref().unwrap();
            assert_eq!(err, PICKER_ERROR_STATIC_MESSAGE);
            let status_and_log_surface = format!("选择保存位置失败：{err}");
            for forbidden in [
                "server01",
                "private-share",
                "report.json",
                "nas02",
                "secret-share",
                "out.json",
                "nas03",
                "share-name",
                "diag.json",
                "VictimName",
                "private-dir",
            ] {
                assert!(
                    !status_and_log_surface.contains(forbidden),
                    "leaked {forbidden} in {status_and_log_surface}"
                );
            }
        }
    }
}
