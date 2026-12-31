use std::path::PathBuf;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{
    AppError, AppInstallMode, AppUpdateArtifactKind, AppUpdateDownloadStatus,
    AppUpdateLaunchOutcome, AppUpdateSourcePreference, GeoUpdateEvent, GeoUpdateProgress,
    GeoUpdateReport, GeoUpdateStage, NotificationLevel, SettingsPatch, SubscriptionUpdatePolicy,
};

use crate::i18n;
use crate::theme;

use crate::components::feedback::error_box;
use crate::components::primitives::card;
use crate::components::primitives::labeled_input;
use crate::components::primitives::section_heading;
use crate::components::primitives::stat_card_accent;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::state::formatting::core_path_editable;
use crate::state::formatting::format_bytes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeoResourceState {
    pub(crate) name: String,
    pub(crate) present: bool,
    pub(crate) bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoreResourceStatus {
    pub(crate) resolved_core: std::path::PathBuf,
    pub(crate) core_exists: bool,
    pub(crate) source_label: String,
    pub(crate) core_bytes: u64,
    pub(crate) geodata: Vec<GeoResourceState>,
    pub(crate) geo_commit_sha: Option<String>,
    pub(crate) geo_source_label: String,
    pub(crate) geo_service_host: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GeoUpdatePanelState {
    pub(crate) seq: u64,
    pub(crate) running: bool,
    pub(crate) progress: Option<GeoUpdateProgress>,
    pub(crate) status_message: Option<String>,
    pub(crate) last_succeeded: Option<bool>,
}

impl GeoUpdatePanelState {
    pub(crate) fn begin(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.running = true;
        self.last_succeeded = None;
        let p = GeoUpdateProgress::bounded(
            GeoUpdateStage::CheckingSource,
            2,
            "正在启动 Geo 数据检查与更新任务…",
        );
        self.status_message = Some(p.message.clone());
        self.progress = Some(p);
        self.seq
    }

    pub(crate) fn apply_progress(&mut self, seq: u64, p: GeoUpdateProgress) -> bool {
        if seq != self.seq || !self.running {
            return false;
        }
        self.status_message = Some(p.message.clone());
        self.progress = Some(p);
        true
    }

    pub(crate) fn apply_done(
        &mut self,
        seq: u64,
        result: Result<GeoUpdateReport, AppError>,
    ) -> Option<Result<GeoUpdateReport, AppError>> {
        if seq != self.seq || !self.running {
            return None;
        }
        self.running = false;
        match &result {
            Ok(report) => {
                self.last_succeeded = Some(true);
                self.progress = Some(GeoUpdateProgress {
                    stage: if report.already_current {
                        GeoUpdateStage::NoChange
                    } else {
                        GeoUpdateStage::Succeeded
                    },
                    percent: 100,
                    message: report.message.clone(),
                });
                self.status_message = Some(report.message.clone());
            }
            Err(err) => {
                self.last_succeeded = Some(false);
                self.progress = Some(GeoUpdateProgress {
                    stage: GeoUpdateStage::Failed,
                    percent: self.progress.as_ref().map(|p| p.percent).unwrap_or(100),
                    message: err.message.clone(),
                });
                self.status_message = Some(format!("Geo 更新未生效：{}", err.message));
            }
        }
        Some(result)
    }
}

pub(crate) fn pending_core_resource_status(
    custom_core: Option<&std::path::Path>,
    explicit_core: Option<&std::path::Path>,
    core_dir: &std::path::Path,
) -> CoreResourceStatus {
    let resolved_core = custom_core
        .filter(|p| !p.as_os_str().is_empty())
        .or(explicit_core)
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| core_dir.join("mihomo.exe"));
    CoreResourceStatus {
        core_exists: false,
        resolved_core,
        source_label: "正在后台检查内核资源…".to_owned(),
        core_bytes: 0,
        geodata: ["geoip.metadb", "geosite.dat", "country.mmdb"]
            .into_iter()
            .map(|name| GeoResourceState {
                name: name.to_owned(),
                present: false,
                bytes: 0,
            })
            .collect(),
        geo_commit_sha: None,
        geo_source_label: "正在后台检查 Geo 版本来源…".to_owned(),
        geo_service_host: false,
    }
}

impl AppView {
    pub(crate) fn refresh_resource_status_async(&mut self, cx: &mut Context<Self>) {
        self.settings.resource_status_seq = self.settings.resource_status_seq.wrapping_add(1);
        let seq = self.settings.resource_status_seq;
        let actor = self.actor.clone();
        self.busy.ops.insert(BusyOp::ResourceCheck);
        self.settings.resource_status.source_label = "正在后台检查…".to_owned();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = actor.inspect_core_resources().await;
            let _ = this.update(cx, |this, cx| {
                if this.settings.resource_status_seq != seq {
                    return;
                }
                this.busy.ops.remove(&BusyOp::ResourceCheck);
                if let Ok(status) = result {
                    this.settings.resource_status = CoreResourceStatus {
                        resolved_core: status.resolved_core,
                        core_exists: status.core_exists,
                        source_label: status.source_label,
                        core_bytes: status.core_bytes,
                        geodata: status
                            .geodata
                            .into_iter()
                            .map(|geo| GeoResourceState {
                                name: geo.name,
                                present: geo.present,
                                bytes: geo.bytes,
                            })
                            .collect(),
                        geo_commit_sha: status.geo_commit_sha,
                        geo_source_label: status.geo_source_label,
                        geo_service_host: status.geo_service_host,
                    };
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn set_geo_proxy_policy(
        &mut self,
        policy: SubscriptionUpdatePolicy,
        cx: &mut Context<Self>,
    ) {
        if self.settings.geo_panel.running {
            return;
        }
        self.settings.geo_proxy_policy = policy;
        cx.notify();
    }

    pub(crate) fn start_geo_update_async(&mut self, cx: &mut Context<Self>) {
        if self.settings.geo_panel.running || self.busy.ops.contains(&BusyOp::GeoUpdate) {
            return;
        }
        let policy = self.settings.geo_proxy_policy;
        let seq = self.settings.geo_panel.begin();
        self.busy.ops.insert(BusyOp::GeoUpdate);
        self.apply_status(
            "正在后台检查并安全更新 Geo 数据（不会阻塞界面）…".to_owned(),
            NotificationLevel::Info,
            cx,
        );
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(
            async move |this, cx| match actor.start_geo_update(policy).await {
                Err(err) => {
                    let _ = this.update(cx, |this, cx| {
                        if this
                            .settings
                            .geo_panel
                            .apply_done(seq, Err(AppError::new(err.kind, err.message.clone())))
                            .is_some()
                        {
                            this.busy.ops.remove(&BusyOp::GeoUpdate);
                            this.apply_status(
                                format!("Geo 更新启动失败：{}", err.message),
                                NotificationLevel::Warning,
                                cx,
                            );
                        }
                        cx.notify();
                    });
                }
                Ok(ticket) => {
                    let events_rx = ticket.events_rx;
                    while let Ok(event) = events_rx.recv().await {
                        match event {
                            GeoUpdateEvent::Progress(p) => {
                                let cont = this
                                    .update(cx, |this, _cx| {
                                        this.settings.geo_panel.apply_progress(seq, p);
                                        this.settings.geo_panel.running
                                    })
                                    .unwrap_or(false);
                                if !cont {
                                    break;
                                }
                            }
                            GeoUpdateEvent::Done(result) => {
                                let _ = this.update(cx, |this, cx| {
                                    if this
                                        .settings
                                        .geo_panel
                                        .apply_done(seq, result.clone())
                                        .is_some()
                                    {
                                        this.busy.ops.remove(&BusyOp::GeoUpdate);
                                        match &result {
                                            Ok(report) => {
                                                let level = if report.already_current {
                                                    NotificationLevel::Info
                                                } else {
                                                    NotificationLevel::Success
                                                };
                                                this.apply_status(
                                                    report.message.clone(),
                                                    level,
                                                    cx,
                                                );
                                            }
                                            Err(err) => {
                                                this.apply_status(
                                                    format!("Geo 更新未生效：{}", err.message),
                                                    NotificationLevel::Error,
                                                    cx,
                                                );
                                            }
                                        }
                                        this.refresh_resource_status_async(cx);
                                    }
                                    cx.notify();
                                });
                                break;
                            }
                        }
                    }
                }
            },
        )
        .detach();
    }

    pub(crate) fn refresh_auto_launch_live(&mut self, cx: &mut Context<Self>) {
        self.settings.auto_launch_read_seq = self.settings.auto_launch_read_seq.wrapping_add(1);
        let seq = self.settings.auto_launch_read_seq;
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.refresh_auto_launch_status().await;
            let _ = this.update(cx, |this, cx| {
                if this.settings.auto_launch_read_seq == seq && result.is_ok() {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn apply_custom_core_path(&mut self, clear: bool, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::CustomCore) {
            return;
        }
        if !core_path_editable(self.snapshot.core.state) {
            self.settings.custom_core_error = Some("请先停止内核再修改自定义内核路径".to_owned());
            self.apply_status(
                "修改自定义内核路径被拒绝：内核正在运行或处于启动/停止转换中（异常退出 Crashed 状态可直接修改或重置）".to_owned(),
                NotificationLevel::Warning,
                cx,
            );
            return;
        }
        let path = if clear {
            None
        } else {
            let raw = self
                .settings
                .custom_core_input
                .read(cx)
                .value()
                .trim()
                .to_string();
            if raw.is_empty() {
                self.settings.custom_core_error =
                    Some("请输入 mihomo.exe 完整路径，或点击「恢复默认路径」".to_owned());
                cx.notify();
                return;
            }
            Some(PathBuf::from(raw))
        };
        self.settings.custom_core_error = None;
        self.busy.ops.insert(BusyOp::CustomCore);
        self.shell.status = "正在验证并保存自定义内核路径…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        let input = self.settings.custom_core_input.clone();
        let window_handle = self.window_handle;
        cx.spawn(async move |this, cx| {
            let result = actor.set_custom_core_path(path.clone()).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::CustomCore);
                match result {
                    Ok(settings) => {
                        let display = settings
                            .custom_core_path
                            .as_ref()
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_default();
                        let _ = window_handle.update(cx, |_, window, app| {
                            input.update(app, |state, cx| {
                                state.set_value(display, window, cx);
                            });
                        });
                        this.refresh_resource_status_async(cx);
                        this.apply_status(
                            if clear {
                                "已恢复默认内核路径查找".to_owned()
                            } else {
                                "自定义内核路径已保存并重建内核后端".to_owned()
                            },
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Err(err) => {
                        let message = format!("设置自定义内核路径失败：{}", err.message);
                        this.settings.custom_core_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_custom_core_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.busy.ops.contains(&BusyOp::CustomCore);
        card()
            .v_flex()
            .w_full()
            .gap_3()
            .p_5()
            .child(section_heading("自定义内核路径", ""))
            .child(
                h_flex()
                    .w_full()
                    .items_end()
                    .gap_3()
                    .child(v_flex().flex_1().min_w_0().child(labeled_input(
                        &self.settings.custom_core_input,
                        "custom-core-path-input",
                        "自定义内核路径",
                        520.,
                    )))
                    .child(
                        Button::new("apply-custom-core-path")
                            .primary()
                            .small()
                            .h_10()
                            .px_4()
                            .label(if busy {
                                "应用中…"
                            } else {
                                "应用内核路径"
                            })
                            .loading(busy)
                            .disabled(busy || !core_path_editable(self.snapshot.core.state))
                            .accessibility_label("应用自定义内核路径")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.apply_custom_core_path(false, cx);
                            })),
                    )
                    .child(
                        Button::new("clear-custom-core-path")
                            .secondary()
                            .small()
                            .h_10()
                            .px_4()
                            .label("恢复默认路径")
                            .disabled(busy || !core_path_editable(self.snapshot.core.state))
                            .accessibility_label("清除自定义内核路径恢复默认")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.apply_custom_core_path(true, cx);
                            })),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(match &self.snapshot.settings.custom_core_path {
                        Some(path) => format!("当前持久化自定义路径：{}", path.display()),
                        None => "当前未设置自定义路径，按默认顺序自动查找内核".to_owned(),
                    }),
            )
            .when_some(self.settings.custom_core_error.clone(), |col, err| {
                col.child(
                    error_box()
                        .id("custom-core-inline-error")
                        .text_xs()
                        .child(err),
                )
            })
            .into_any_element()
    }

    pub(crate) fn render_resource_status_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let status = &self.settings.resource_status;
        let geoip = status
            .geodata
            .iter()
            .find(|item| item.name == "geoip.metadb")
            .or_else(|| status.geodata.first());
        let geosite = status
            .geodata
            .iter()
            .find(|item| item.name == "geosite.dat")
            .or_else(|| status.geodata.get(1));
        let geoip_present = geoip.is_some_and(|item| item.present);
        let geosite_present = geosite.is_some_and(|item| item.present);
        let geoip_detail = geoip.filter(|item| item.present).map_or_else(
            || "geoip.metadb 未找到".to_owned(),
            |item| format_bytes(item.bytes),
        );
        let geosite_detail = geosite.filter(|item| item.present).map_or_else(
            || "geosite.dat 未找到".to_owned(),
            |item| format_bytes(item.bytes),
        );
        let core_detail = if status.core_exists {
            format!("文件就绪（{}）", format_bytes(status.core_bytes))
        } else {
            "未找到或为空文件".to_owned()
        };
        let home_core_dir = self.lifecycle.core_dir.clone();
        let logs_dir = self.lifecycle.app_home_dir.join("logs");
        let geo_busy =
            self.settings.geo_panel.running || self.busy.ops.contains(&BusyOp::GeoUpdate);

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
                    .child(section_heading("内核与 Geo 资源状态", ""))
                    .child(
                        Button::new("refresh-resource-status")
                            .secondary()
                            .small()
                            .h_9()
                            .label(if self.busy.ops.contains(&BusyOp::ResourceCheck) {
                                "检查中…"
                            } else {
                                "重新检查资源"
                            })
                            .loading(self.busy.ops.contains(&BusyOp::ResourceCheck))
                            .disabled(self.busy.ops.contains(&BusyOp::ResourceCheck))
                            .accessibility_label("重新检查内核与资源文件状态")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.refresh_resource_status_async(cx);
                            })),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap_3()
                    .child(stat_card_accent(
                        "内核来源",
                        status.source_label.as_str(),
                        core_detail,
                        IconName::Cpu,
                        if status.core_exists {
                            theme::colors().cyan
                        } else {
                            theme::colors().danger
                        },
                        if status.core_exists {
                            theme::colors().cyan_soft
                        } else {
                            theme::colors().danger_soft
                        },
                    ))
                    .child(stat_card_accent(
                        "GeoIP 数据库",
                        if geoip_present { "已就绪" } else { "缺失" },
                        geoip_detail,
                        IconName::Globe,
                        if geoip_present {
                            theme::colors().accent_bright
                        } else {
                            theme::colors().warning
                        },
                        if geoip_present {
                            theme::colors().accent_soft
                        } else {
                            theme::colors().warning_soft
                        },
                    ))
                    .child(stat_card_accent(
                        "GeoSite 数据库",
                        if geosite_present {
                            "已就绪"
                        } else {
                            "可选/缺失"
                        },
                        geosite_detail,
                        IconName::HardDrive,
                        if geosite_present {
                            theme::colors().violet_bright
                        } else {
                            theme::colors().warning
                        },
                        if geosite_present {
                            theme::colors().violet_soft
                        } else {
                            theme::colors().warning_soft
                        },
                    )),
            )
            .child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(format!(
                        "当前内核文件：{} · 应用数据目录：{}",
                        status.resolved_core.display(),
                        self.lifecycle.app_home_dir.display()
                    )),
            )
            .child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(geo_version_provenance_text(status)),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("Geo 下载方式"),
                    )
                    .child(geo_policy_button(
                        "geo-policy-auto",
                        "自动",
                        "Geo 更新下载方式：自动（先直连，网络失败时尝试本地代理）",
                        self.settings.geo_proxy_policy == SubscriptionUpdatePolicy::Auto,
                        geo_busy,
                        SubscriptionUpdatePolicy::Auto,
                        cx,
                    ))
                    .child(geo_policy_button(
                        "geo-policy-direct",
                        "直连",
                        "Geo 更新下载方式：仅直连（不经过代理）",
                        self.settings.geo_proxy_policy == SubscriptionUpdatePolicy::Direct,
                        geo_busy,
                        SubscriptionUpdatePolicy::Direct,
                        cx,
                    ))
                    .child(geo_policy_button(
                        "geo-policy-proxy",
                        "本地代理",
                        "Geo 更新下载方式：仅经本地代理（绝不静默回退直连）",
                        self.settings.geo_proxy_policy == SubscriptionUpdatePolicy::Proxy,
                        geo_busy,
                        SubscriptionUpdatePolicy::Proxy,
                        cx,
                    ))
                    .child(
                        Button::new("check-update-geo-data")
                            .primary()
                            .small()
                            .h_9()
                            .px_4()
                            .label(if geo_busy {
                                "Geo 更新中…"
                            } else {
                                "检查并更新 Geo 数据"
                            })
                            .loading(geo_busy)
                            .disabled(geo_busy)
                            .accessibility_label("检查并安全更新 GeoIP 与 GeoSite 数据")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.start_geo_update_async(cx);
                            })),
                    ),
            )
            .when_some(
                self.settings.geo_panel.status_message.clone(),
                |col, msg| {
                    let (percent, color) = match &self.settings.geo_panel.progress {
                        Some(p) if self.settings.geo_panel.running => (
                            format!("{percent}% · ", percent = p.percent),
                            theme::colors().cyan,
                        ),
                        _ if self.settings.geo_panel.last_succeeded == Some(false) => {
                            (String::new(), theme::colors().danger)
                        }
                        _ => (String::new(), theme::colors().accent_bright),
                    };
                    col.child(
                        div()
                            .w_full()
                            .text_xs()
                            .text_color(rgb(color))
                            .child(format!("{percent}{msg}")),
                    )
                },
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("open-core-data-dir")
                            .secondary()
                            .small()
                            .h_9()
                            .label("打开内核资源目录")
                            .accessibility_label("在资源管理器中打开内核资源目录")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_directory_in_explorer(home_core_dir.clone(), cx);
                            })),
                    )
                    .child(
                        Button::new("open-logs-dir")
                            .secondary()
                            .small()
                            .h_9()
                            .label("打开日志目录")
                            .accessibility_label("在资源管理器中打开日志目录")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_directory_in_explorer(logs_dir.clone(), cx);
                            })),
                    )
                    .child(
                        Button::new("open-app-home-dir")
                            .ghost()
                            .small()
                            .h_9()
                            .label("打开应用配置目录")
                            .accessibility_label("在资源管理器中打开应用配置目录")
                            .on_click(cx.listener(|this, _, _, cx| {
                                let dir = this.lifecycle.app_home_dir.clone();
                                this.open_directory_in_explorer(dir, cx);
                            })),
                    ),
            )
            .into_any_element()
    }

    pub(crate) fn has_unignored_app_update(&self) -> bool {
        self.snapshot
            .app_update
            .has_unignored_update(self.snapshot.settings.ignored_app_update_version.as_deref())
    }

    pub(crate) fn toggle_auto_check_app_update(&mut self, cx: &mut Context<Self>) {
        let next = !self.snapshot.settings.auto_check_app_update;
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let res = actor
                .update_settings(SettingsPatch {
                    auto_check_app_update: Some(next),
                    ..SettingsPatch::default()
                })
                .await;
            let _ = this.update(cx, |this, cx| match res {
                Ok(_) => this.apply_status(
                    if next {
                        i18n::tr(
                            "已开启自动检查更新（每 24 小时仅查版本元数据，不自动下载）",
                            "Automatic update check enabled (metadata every 24h, never auto-downloads)",
                        )
                        .to_owned()
                    } else {
                        i18n::tr(
                            "已关闭自动检查更新（保持默认零自动外连）",
                            "Automatic update check disabled (zero background outbound requests)",
                        )
                        .to_owned()
                    },
                    NotificationLevel::Success,
                    cx,
                ),
                Err(err) => this.apply_status(
                    format!("更新自动检查设置失败：{}", err.message),
                    NotificationLevel::Warning,
                    cx,
                ),
            });
        })
        .detach();
    }

    pub(crate) fn set_app_update_source(
        &mut self,
        source: AppUpdateSourcePreference,
        cx: &mut Context<Self>,
    ) {
        if self.snapshot.settings.app_update_source == source {
            return;
        }
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let res = actor
                .update_settings(SettingsPatch {
                    app_update_source: Some(source.as_str().to_owned()),
                    ..SettingsPatch::default()
                })
                .await;
            let _ = this.update(cx, |this, cx| match res {
                Ok(_) => this.apply_status(
                    format!("应用更新源已切换为：{}", app_update_source_label(source)),
                    NotificationLevel::Info,
                    cx,
                ),
                Err(err) => this.apply_status(
                    format!("保存更新源设置失败：{}", err.message),
                    NotificationLevel::Warning,
                    cx,
                ),
            });
        })
        .detach();
    }

    pub(crate) fn set_ignored_app_update_version(
        &mut self,
        version: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let res = actor
                .update_settings(SettingsPatch {
                    ignored_app_update_version: Some(version.clone()),
                    ..SettingsPatch::default()
                })
                .await;
            let _ = this.update(cx, |this, cx| match res {
                Ok(_) => {
                    let msg = match version {
                        Some(v) => format!("已忽略版本 v{v} 的更新提醒"),
                        None => "已恢复新版本更新提醒".to_owned(),
                    };
                    this.apply_status(msg, NotificationLevel::Info, cx);
                }
                Err(err) => this.apply_status(
                    format!("保存忽略版本设置失败：{}", err.message),
                    NotificationLevel::Warning,
                    cx,
                ),
            });
        })
        .detach();
    }

    pub(crate) fn check_app_update_now(&mut self, cx: &mut Context<Self>) {
        if self.shell.app_update_checking || self.snapshot.app_update.checking {
            return;
        }
        self.shell.app_update_checking = true;
        let policy = self.settings.geo_proxy_policy;
        let current_version = env!("CARGO_PKG_VERSION").to_owned();
        self.shell.status = i18n::tr(
            "正在检查最新应用版本（支持 CNB / GitHub 双源）…",
            "Checking latest release (CNB / GitHub)…",
        )
        .to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.check_app_update(current_version, policy).await;
            let _ = this.update(cx, |this, cx| {
                this.shell.app_update_checking = false;
                match result {
                    Ok(info) => {
                        let message = if info.has_update {
                            format!(
                                "发现新版本 {}（当前 v{} · 来源：{}），支持应用内 SHA-256 校验下载",
                                info.tag_name,
                                info.current_version,
                                info.source.display_name()
                            )
                        } else {
                            format!(
                                "当前已是最新版本（v{} · 来源：{}）",
                                info.current_version,
                                info.source.display_name()
                            )
                        };
                        let show_toast = !this.shell.app_update_popover_open;
                        this.apply_status_with_toast(
                            message,
                            NotificationLevel::Success,
                            show_toast,
                            cx,
                        );
                    }
                    Err(err) => {
                        let msg = format!("检查更新失败：{}", err.message);
                        let show_toast = !this.shell.app_update_popover_open;
                        this.apply_status_with_toast(
                            msg,
                            NotificationLevel::Warning,
                            show_toast,
                            cx,
                        );
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn start_app_update_download_now(&mut self, cx: &mut Context<Self>) {
        if self.snapshot.app_update.download.is_active() {
            return;
        }
        let policy = self.settings.geo_proxy_policy;
        let actor = self.actor.clone();
        self.apply_status(
            i18n::tr(
                "正在拉取 SHA256SUMS.txt 并流式下载更新包…",
                "Fetching SHA256SUMS.txt and downloading update package…",
            )
            .to_owned(),
            NotificationLevel::Info,
            cx,
        );
        cx.spawn(async move |this, cx| {
            let res = actor.start_app_update_download(policy).await;
            let _ = this.update(cx, |this, cx| {
                if let Err(err) = res {
                    this.apply_status(
                        format!("启动更新下载失败：{}", err.message),
                        NotificationLevel::Warning,
                        cx,
                    );
                }
            });
        })
        .detach();
    }

    pub(crate) fn cancel_app_update_download_now(&mut self, cx: &mut Context<Self>) {
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let res = actor.cancel_app_update_download().await;
            let _ = this.update(cx, |this, cx| match res {
                Ok(()) => this.apply_status(
                    i18n::tr(
                        "已取消更新包下载并清理临时文件",
                        "Update download cancelled",
                    )
                    .to_owned(),
                    NotificationLevel::Info,
                    cx,
                ),
                Err(err) => this.apply_status(
                    format!("取消下载失败：{}", err.message),
                    NotificationLevel::Warning,
                    cx,
                ),
            });
        })
        .detach();
    }

    pub(crate) fn launch_downloaded_app_update_now(&mut self, cx: &mut Context<Self>) {
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let res = actor.launch_downloaded_app_update().await;
            let _ = this.update(cx, |this, cx| match res {
                Ok(AppUpdateLaunchOutcome::InstallerLaunched { .. }) => {
                    this.apply_status(
                        i18n::tr(
                            "已验证 SHA-256 并启动安装向导，正在安全退出当前进程…",
                            "Installer verified and launched; exiting gracefully…",
                        )
                        .to_owned(),
                        NotificationLevel::Success,
                        cx,
                    );
                    this.request_exit(false, cx);
                }
                Ok(AppUpdateLaunchOutcome::OpenDirectory { dir, file_path }) => {
                    let name = file_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("release-bundle.zip");
                    match gpui_proxy_platform::shell::open_directory(&dir) {
                        Ok(()) => this.apply_status(
                            format!("已校验 {name} 并打开暂存目录，请解压替换当前便携版目录"),
                            NotificationLevel::Success,
                            cx,
                        ),
                        Err(err) => this.apply_status(
                            format!("文件已校验通过，但打开目录失败：{err}"),
                            NotificationLevel::Warning,
                            cx,
                        ),
                    }
                }
                Err(err) => this.apply_status(
                    format!("启动升级失败：{}", err.message),
                    NotificationLevel::Warning,
                    cx,
                ),
            });
        })
        .detach();
    }

    pub(crate) fn render_app_update_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let app_update = &self.snapshot.app_update;
        let checking = app_update.checking;
        let downloading = app_update.download.is_active();
        let result = app_update.latest.as_ref();
        let error = app_update.last_error.as_ref();
        let auto_check = self.snapshot.settings.auto_check_app_update;
        let source_pref = self.snapshot.settings.app_update_source;
        let ignored_version = self.snapshot.settings.ignored_app_update_version.as_deref();
        let install_mode_label = match app_update.install_mode {
            AppInstallMode::NsisInstalled => i18n::tr("NSIS 安装版", "NSIS Installed"),
            AppInstallMode::PortableOrDev => i18n::tr("便携 / 开发版", "Portable / Dev"),
        };
        let auto_summary = if auto_check {
            i18n::tr(
                "自动检测：开启（24h 冷却，不自动下载）",
                "Auto-check: On (24h, metadata only)",
            )
        } else {
            i18n::tr(
                "自动检测：关闭（默认零自动外连）",
                "Auto-check: Off (zero auto-outbound)",
            )
        };

        let artifact_kind = match app_update.install_mode {
            AppInstallMode::NsisInstalled => AppUpdateArtifactKind::Installer,
            AppInstallMode::PortableOrDev => AppUpdateArtifactKind::PortableBundle,
        };
        let can_in_app_download = result.is_some_and(|info| {
            info.has_update
                && info.asset_for(artifact_kind).is_some()
                && info.checksums_asset.is_some()
        });
        let is_current_latest_ignored = result.is_some_and(|info| {
            info.has_update && !app_update.has_unignored_update(ignored_version)
        });

        card()
            .v_flex()
            .w_full()
            .p_5()
            .gap_3()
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
                            .child(section_heading(
                                i18n::tr("应用版本与更新", "App Version & Updates"),
                                format!(
                                    "v{} · {install_mode_label} · {auto_summary}",
                                    env!("CARGO_PKG_VERSION")
                                ),
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(i18n::tr(
                                        "支持 CNB / GitHub 双源检测与流式下载（强制校验 SHA256SUMS.txt，沿用上方网络策略）",
                                        "Dual-source (CNB / GitHub) check & streaming download with mandatory SHA256SUMS.txt verification",
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("toggle-auto-check-app-update")
                                    .small()
                                    .h_9()
                                    .label(if auto_check {
                                        i18n::tr("自动检查：开", "Auto Check: On")
                                    } else {
                                        i18n::tr("自动检查：关", "Auto Check: Off")
                                    })
                                    .when(auto_check, |b| b.primary())
                                    .when(!auto_check, |b| b.secondary())
                                    .accessibility_label("切换定时自动检查更新开关")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_auto_check_app_update(cx);
                                    })),
                            )
                            .child(
                                Button::new("check-app-update-btn")
                                    .secondary()
                                    .small()
                                    .h_9()
                                    .label(if checking {
                                        i18n::tr("检查中…", "Checking…")
                                    } else {
                                        i18n::tr("检查更新", "Check Updates")
                                    })
                                    .loading(checking)
                                    .disabled(checking || downloading)
                                    .accessibility_label("检查 CNB 或 GitHub Releases 是否有新版本")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.check_app_update_now(cx);
                                    })),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(i18n::tr("更新源：", "Update Source:")),
                    )
                    .child(app_update_source_button(
                        "app-update-source-auto",
                        i18n::tr("自动（CNB 优先）", "Auto (CNB First)"),
                        "自动优先尝试 CNB，失败自动回退 GitHub",
                        source_pref == AppUpdateSourcePreference::Auto,
                        checking || downloading,
                        AppUpdateSourcePreference::Auto,
                        cx,
                    ))
                    .child(app_update_source_button(
                        "app-update-source-cnb",
                        "CNB",
                        "仅使用 CNB 镜像源检查与下载更新",
                        source_pref == AppUpdateSourcePreference::Cnb,
                        checking || downloading,
                        AppUpdateSourcePreference::Cnb,
                        cx,
                    ))
                    .child(app_update_source_button(
                        "app-update-source-github",
                        "GitHub",
                        "仅使用 GitHub Releases 检查与下载更新",
                        source_pref == AppUpdateSourcePreference::GitHub,
                        checking || downloading,
                        AppUpdateSourcePreference::GitHub,
                        cx,
                    )),
            )
            .when_some(result, |col, info| {
                let headline = if info.has_update {
                    format!(
                        "发现新版本 {}（{} · 来源：{}）",
                        info.tag_name,
                        if info.is_prerelease {
                            "预发布版"
                        } else {
                            "正式版"
                        },
                        info.source.display_name()
                    )
                } else {
                    format!(
                        "当前 v{} 已是最新可用版本（最新 {} · 来源：{}）",
                        info.current_version,
                        info.tag_name,
                        info.source.display_name()
                    )
                };
                let release_url = info.release_url.clone();
                let latest_ver_for_ignore = info.latest_version.clone();
                col.child(
                    v_flex()
                        .w_full()
                        .gap_2()
                        .rounded_lg()
                        .border_1()
                        .border_color(rgb(if info.has_update {
                            theme::colors().hero_border
                        } else {
                            theme::colors().border
                        }))
                        .bg(rgb(if info.has_update {
                            theme::colors().cyan_soft
                        } else {
                            theme::colors().surface_subtle
                        }))
                        .px_3p5()
                        .py_2p5()
                        .child(
                            div()
                                .text_xs()
                                .font_medium()
                                .text_color(rgb(if info.has_update {
                                    theme::colors().cyan_text
                                } else {
                                    theme::colors().text
                                }))
                                .child(headline),
                        )
                        .when_some(info.fallback_reason.clone(), |box_col, reason| {
                            box_col.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(format!("回退说明：{reason}")),
                            )
                        })
                        .when_some(info.notes_excerpt.clone(), |box_col, notes| {
                            box_col.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(notes),
                            )
                        })
                        .when(info.has_update, |box_col| {
                            box_col.child(
                                h_flex()
                                    .w_full()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2()
                                    .when(
                                        can_in_app_download
                                            && matches!(
                                                app_update.download,
                                                AppUpdateDownloadStatus::Idle
                                                    | AppUpdateDownloadStatus::Failed { .. }
                                            ),
                                        |row| {
                                            row.child(
                                                Button::new("download-app-update-btn")
                                                    .primary()
                                                    .small()
                                                    .h_8()
                                                    .label(i18n::tr(
                                                        "应用内下载并校验",
                                                        "Download & Verify",
                                                    ))
                                                    .accessibility_label(
                                                        "在应用内流式下载更新包并强制校验 SHA-256",
                                                    )
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.start_app_update_download_now(cx);
                                                    })),
                                            )
                                        },
                                    )
                                    .child(
                                        Button::new("open-app-release-url")
                                            .secondary()
                                            .small()
                                            .h_8()
                                            .label(i18n::tr("打开发布页", "Open Release Page"))
                                            .accessibility_label("在浏览器打开官方发布页面")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.open_url(&release_url);
                                                this.apply_status(
                                                    "已打开发布页面，手动下载后请核对 SHA256SUMS.txt"
                                                        .to_owned(),
                                                    NotificationLevel::Info,
                                                    cx,
                                                );
                                            })),
                                    )
                                    .child(if is_current_latest_ignored {
                                        Button::new("unignore-app-update-btn")
                                            .ghost()
                                            .small()
                                            .h_8()
                                            .label(i18n::tr("恢复提醒", "Unignore"))
                                            .accessibility_label("恢复该版本的更新提醒")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.set_ignored_app_update_version(None, cx);
                                            }))
                                    } else {
                                        Button::new("ignore-app-update-btn")
                                            .ghost()
                                            .small()
                                            .h_8()
                                            .label(i18n::tr("忽略此版本", "Ignore Version"))
                                            .accessibility_label("忽略当前检测到的新版本提醒")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.set_ignored_app_update_version(
                                                    Some(latest_ver_for_ignore.clone()),
                                                    cx,
                                                );
                                            }))
                                    }),
                            )
                        }),
                )
            })
            .when_some(
                render_app_update_download_panel(&app_update.download, app_update.install_mode, cx),
                |col, panel| col.child(panel),
            )
            .when_some(error.cloned(), |col, err| {
                col.child(error_box().w_full().text_xs().child(err))
            })
            .into_any_element()
    }

    pub(crate) fn open_directory_in_explorer(&mut self, dir: PathBuf, cx: &mut Context<Self>) {
        match gpui_proxy_platform::shell::open_directory(&dir) {
            Ok(()) => self.apply_status(
                format!("已请求资源管理器打开目录 {}", dir.display()),
                NotificationLevel::Info,
                cx,
            ),
            Err(err) => self.apply_status(
                format!("打开目录失败：{err}"),
                NotificationLevel::Warning,
                cx,
            ),
        }
    }
}

pub(crate) fn app_update_source_label(source: AppUpdateSourcePreference) -> &'static str {
    match source {
        AppUpdateSourcePreference::Auto => "自动（CNB 优先，失败回退 GitHub）",
        AppUpdateSourcePreference::Cnb => "CNB",
        AppUpdateSourcePreference::GitHub => "GitHub",
    }
}

fn app_update_source_button(
    id: &'static str,
    label: &'static str,
    a11y: &'static str,
    selected: bool,
    disabled: bool,
    source: AppUpdateSourcePreference,
    cx: &mut Context<AppView>,
) -> AnyElement {
    let btn = Button::new(id).small().h_8().label(label);
    let btn = if selected {
        btn.primary()
    } else {
        btn.secondary()
    };
    btn.disabled(disabled)
        .accessibility_label(a11y)
        .on_click(cx.listener(move |this, _, _, cx| {
            this.set_app_update_source(source, cx);
        }))
        .into_any_element()
}

fn render_app_update_download_panel(
    status: &AppUpdateDownloadStatus,
    install_mode: AppInstallMode,
    cx: &mut Context<AppView>,
) -> Option<AnyElement> {
    match status {
        AppUpdateDownloadStatus::Idle | AppUpdateDownloadStatus::Failed { .. } => None,
        AppUpdateDownloadStatus::FetchingChecksums { version, source } => Some(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .rounded_lg()
                .border_1()
                .border_color(rgb(theme::colors().border))
                .bg(rgb(theme::colors().surface_subtle))
                .px_3p5()
                .py_2p5()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().cyan_text))
                        .child(format!(
                            "正在从 {} 拉取 v{version} 的 SHA256SUMS.txt 校验清单…",
                            source.display_name()
                        )),
                )
                .child(
                    Button::new("cancel-app-update-download-btn")
                        .ghost()
                        .small()
                        .h_8()
                        .label(i18n::tr("取消", "Cancel"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.cancel_app_update_download_now(cx);
                        })),
                )
                .into_any_element(),
        ),
        AppUpdateDownloadStatus::Downloading {
            version,
            source,
            downloaded_bytes,
            total_bytes,
            percent,
        } => {
            let pct = percent.unwrap_or(0).min(100);
            let progress_text = match total_bytes {
                Some(total) if *total > 0 => format!(
                    "正在从 {} 下载 v{version}：{} / {}（{pct}%）",
                    source.display_name(),
                    format_bytes(*downloaded_bytes),
                    format_bytes(*total)
                ),
                _ => format!(
                    "正在从 {} 下载 v{version}：已下载 {}",
                    source.display_name(),
                    format_bytes(*downloaded_bytes)
                ),
            };
            Some(
                v_flex()
                    .w_full()
                    .gap_2()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgb(theme::colors().border))
                    .bg(rgb(theme::colors().surface_subtle))
                    .px_3p5()
                    .py_2p5()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().cyan_text))
                                    .child(progress_text),
                            )
                            .child(
                                Button::new("cancel-app-update-download-btn")
                                    .ghost()
                                    .small()
                                    .h_8()
                                    .label(i18n::tr("取消下载", "Cancel"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.cancel_app_update_download_now(cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(6.))
                            .rounded_full()
                            .bg(rgb(theme::colors().border))
                            .overflow_hidden()
                            .child(
                                div()
                                    .h_full()
                                    .w(relative((pct as f32 / 100.0).clamp(0.02, 1.0)))
                                    .rounded_full()
                                    .bg(rgb(theme::colors().cyan)),
                            ),
                    )
                    .into_any_element(),
            )
        }
        AppUpdateDownloadStatus::Ready {
            version,
            file_name,
            sha256,
            size_bytes,
            reused_cache,
            source,
            ..
        } => {
            let short_sha = &sha256[..sha256.len().min(12)];
            let cache_hint = if *reused_cache {
                "（已复用本地校验缓存）"
            } else {
                ""
            };
            let action_label = if install_mode.is_nsis_installed() {
                i18n::tr("立即安装并重启", "Install & Restart")
            } else {
                i18n::tr("打开下载目录", "Open Download Folder")
            };
            Some(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgb(theme::colors().hero_border))
                    .bg(rgb(theme::colors().accent_soft))
                    .px_3p5()
                    .py_2p5()
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(theme::colors().accent_text))
                                    .child(format!(
                                        "v{version} 更新包已就绪并完成 SHA-256 校验{cache_hint}"
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(format!(
                                        "{file_name} · {} · SHA-256 {short_sha}… · 来源：{}",
                                        format_bytes(*size_bytes),
                                        source.display_name()
                                    )),
                            ),
                    )
                    .child(
                        Button::new("launch-app-update-btn")
                            .primary()
                            .small()
                            .h_9()
                            .label(action_label)
                            .accessibility_label("复核 SHA-256 后启动升级或打开更新包所在目录")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.launch_downloaded_app_update_now(cx);
                            })),
                    )
                    .into_any_element(),
            )
        }
    }
}

fn geo_policy_button(
    id: &'static str,
    label: &'static str,
    a11y: &'static str,
    selected: bool,
    busy: bool,
    policy: SubscriptionUpdatePolicy,
    cx: &mut Context<AppView>,
) -> AnyElement {
    let btn = Button::new(id).small().h_9().label(label);
    let btn = if selected {
        btn.primary()
    } else {
        btn.secondary()
    };
    btn.disabled(busy)
        .accessibility_label(a11y)
        .on_click(cx.listener(move |this, _, _, cx| {
            this.set_geo_proxy_policy(policy, cx);
        }))
        .into_any_element()
}

fn geo_version_provenance_text(status: &CoreResourceStatus) -> String {
    let commit_part = status
        .geo_commit_sha
        .as_deref()
        .map(|sha| format!("当前 Geo commit：{} · ", &sha[..sha.len().min(12)]))
        .unwrap_or_default();
    let scope = if status.geo_service_host {
        "（服务模式受保护目录）"
    } else {
        ""
    };
    format!("{commit_part}来源：{}{scope}", status.geo_source_label)
}
