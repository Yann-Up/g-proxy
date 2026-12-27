use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Icon};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{NotificationLevel, SubscriptionResult};

use crate::components::controls::capsule_switch;
use crate::components::feedback::error_box;
use crate::components::primitives::{card, section_heading};
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::theme;

pub(crate) const LOCAL_YAML_EXT_ERROR: &str =
    "仅支持扩展名为 .yaml 或 .yml 的本地文件（不支持 URL 或首尾带空白的路径）";

pub(crate) type LocalYamlPickFuture =
    Pin<Box<dyn Future<Output = Result<Option<Vec<PathBuf>>, String>>>>;

pub(crate) trait LocalYamlPicker: Send + Sync {
    /// Prompts the user for a single YAML file asynchronously; resolves to `Ok(None)` on cancel.
    fn pick_yaml_file(&self, app: &App) -> LocalYamlPickFuture;
}

#[derive(Debug, Default)]
pub(crate) struct GpuiLocalYamlPicker;

impl LocalYamlPicker for GpuiLocalYamlPicker {
    fn pick_yaml_file(&self, app: &App) -> LocalYamlPickFuture {
        let receiver = app.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择本地 YAML 配置文件（.yaml / .yml）".into()),
        });
        Box::pin(async move {
            match receiver.await {
                Ok(Ok(Some(paths))) => Ok(paths.into_iter().next().map(|p| vec![p])),
                Ok(Ok(None)) => Ok(None),
                Ok(Err(err)) => Err(format!("系统文件选择器返回错误：{err}")),
                Err(_) => Err("系统文件选择器已关闭".to_string()),
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocalYamlSelection {
    Cancelled,
    Picked(PathBuf),
    Rejected(String),
}

pub(crate) fn is_local_yaml_path_candidate(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return false;
    }
    let lossy = path.to_string_lossy();
    if lossy.contains("://") || lossy.trim() != lossy {
        return false;
    }
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

pub(crate) fn resolve_local_yaml_selection(
    outcome: Result<Option<Vec<PathBuf>>, String>,
) -> LocalYamlSelection {
    match outcome {
        Err(err) => LocalYamlSelection::Rejected(format!("选择本地文件失败：{err}")),
        Ok(None) => LocalYamlSelection::Cancelled,
        Ok(Some(mut paths)) => {
            let Some(first) = paths.drain(..).next() else {
                return LocalYamlSelection::Cancelled;
            };
            if is_local_yaml_path_candidate(&first) {
                LocalYamlSelection::Picked(first)
            } else {
                LocalYamlSelection::Rejected(LOCAL_YAML_EXT_ERROR.to_owned())
            }
        }
    }
}

pub(crate) fn local_yaml_error_message(err_message: &str) -> String {
    format!("本地 YAML 导入失败：{err_message}")
}

pub(crate) fn local_yaml_success_message(result: &SubscriptionResult) -> String {
    if result.skipped_count > 0 {
        format!(
            "已导入本地 YAML 配置「{}」：{} 个节点，跳过 {} 个不兼容项",
            result.name, result.imported_count, result.skipped_count
        )
    } else {
        format!(
            "已导入本地 YAML 配置「{}」：{} 个节点",
            result.name, result.imported_count
        )
    }
}

impl AppView {
    pub(crate) fn request_local_yaml_import(&mut self, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::ImportLocalYaml) {
            return;
        }
        self.busy.ops.insert(BusyOp::ImportLocalYaml);
        self.profiles.local_yaml_error = None;
        self.shell.status = "请选择本地 .yaml / .yml 配置文件…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let picker = Arc::clone(&self.profiles.local_yaml_picker);
        cx.spawn(async move |this, cx| {
            let picked_future = cx.update(|app| picker.pick_yaml_file(app));
            let outcome = picked_future.await;
            let _ = this.update(cx, |this, cx| match resolve_local_yaml_selection(outcome) {
                LocalYamlSelection::Cancelled => {
                    this.busy.ops.remove(&BusyOp::ImportLocalYaml);
                    this.apply_status(
                        "已取消本地 YAML 导入".to_owned(),
                        NotificationLevel::Info,
                        cx,
                    );
                }
                LocalYamlSelection::Rejected(message) => {
                    this.busy.ops.remove(&BusyOp::ImportLocalYaml);
                    this.profiles.local_yaml_error = Some(message.clone());
                    this.apply_status(message, NotificationLevel::Error, cx);
                }
                LocalYamlSelection::Picked(path) => {
                    this.start_local_yaml_import(path, cx);
                }
            });
        })
        .detach();
    }

    fn start_local_yaml_import(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let activate = self.profiles.activate_local_yaml;
        self.shell.status = "正在后台读取并导入本地 YAML 配置…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.import_local_yaml_file(path, None, activate).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::ImportLocalYaml);
                match result {
                    Ok(imported) => {
                        let message = local_yaml_success_message(&imported);
                        this.profiles.local_yaml_error = None;
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = local_yaml_error_message(&err.message);
                        this.profiles.local_yaml_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_local_yaml_import_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.busy.ops.contains(&BusyOp::ImportLocalYaml);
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
                        "导入本地 YAML 配置",
                        "从本机文件选择器导入 .yaml / .yml 配置文件（不经网络下载）",
                    ))
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("导入后立即启用"),
                            )
                            .child(
                                capsule_switch(
                                    "activate-local-yaml",
                                    self.profiles.activate_local_yaml,
                                    theme::colors().primary,
                                )
                                .disabled(busy)
                                .accessibility_label("导入本地 YAML 后立即启用")
                                .on_click(cx.listener(
                                    |this, checked, _, cx| {
                                        this.profiles.activate_local_yaml = *checked;
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .gap_3()
                    .child(
                        Button::new("import-local-yaml-file")
                            .primary()
                            .h_10()
                            .px_4()
                            .label(if busy {
                                "正在处理本地文件…"
                            } else {
                                "选择本地 YAML 文件"
                            })
                            .icon(Icon::new(IconName::Plus).size_4())
                            .loading(busy)
                            .disabled(busy)
                            .accessibility_label("选择本地 YAML 文件并导入配置")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.request_local_yaml_import(cx);
                            })),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(
                                "仅支持 .yaml / .yml 普通文件；文件路径与 YAML 正文不会写入日志",
                            ),
                    ),
            )
            .when_some(self.profiles.local_yaml_error.clone(), |col, error| {
                col.child(
                    error_box()
                        .w_full()
                        .id("local-yaml-inline-error")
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
        LOCAL_YAML_EXT_ERROR, LocalYamlSelection, is_local_yaml_path_candidate,
        local_yaml_success_message, resolve_local_yaml_selection,
    };
    use gpui_proxy_app_service::SubscriptionResult;
    use std::path::PathBuf;

    #[test]
    fn local_yaml_selection_handles_cancel_errors_and_redacted_invalid_extension() {
        assert_eq!(
            resolve_local_yaml_selection(Ok(None)),
            LocalYamlSelection::Cancelled
        );
        assert_eq!(
            resolve_local_yaml_selection(Ok(Some(Vec::new()))),
            LocalYamlSelection::Cancelled
        );
        for ok in [
            PathBuf::from(r"C:\Users\fixture\sub.yaml"),
            PathBuf::from(r"C:\Users\fixture\sub.YML"),
        ] {
            assert_eq!(
                resolve_local_yaml_selection(Ok(Some(vec![ok.clone()]))),
                LocalYamlSelection::Picked(ok)
            );
        }
        for bad in [
            PathBuf::from(r"C:\secret-dir-token\profile.txt"),
            PathBuf::from("sub"),
            PathBuf::from("https://example.com/config.yaml"),
            PathBuf::from(" padded.yaml "),
        ] {
            match resolve_local_yaml_selection(Ok(Some(vec![bad]))) {
                LocalYamlSelection::Rejected(msg) => {
                    assert_eq!(msg, LOCAL_YAML_EXT_ERROR);
                    assert!(!msg.contains("secret-dir-token"));
                }
                other => panic!("expected rejection, got {other:?}"),
            }
        }
        match resolve_local_yaml_selection(Err("dialog cancelled by OS".into())) {
            LocalYamlSelection::Rejected(msg) => assert!(msg.contains("dialog cancelled by OS")),
            other => panic!("expected rejection, got {other:?}"),
        }
        assert!(is_local_yaml_path_candidate(&PathBuf::from("a.yaml")));
        assert!(!is_local_yaml_path_candidate(&PathBuf::from("a.yaml.bak")));
    }

    #[test]
    fn local_yaml_success_message_reports_counts_only() {
        let result = SubscriptionResult {
            profile_id: "p1".to_owned(),
            name: "本地 YAML".to_owned(),
            source_revision: "src-rev".to_owned(),
            active_revision: Some("rev1".to_owned()),
            is_active_profile: true,
            applied: true,
            imported_count: 5,
            skipped_count: 2,
            skipped: Vec::new(),
            userinfo: None,
        };
        let msg = local_yaml_success_message(&result);
        assert!(msg.contains("本地 YAML") && msg.contains('5') && msg.contains('2'));
    }
}
