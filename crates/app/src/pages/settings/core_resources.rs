use std::path::PathBuf;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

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
}

pub(crate) fn pending_core_resource_status(
    custom_core: Option<&std::path::Path>,
    explicit_core: Option<&std::path::Path>,
    app_home: &std::path::Path,
) -> CoreResourceStatus {
    let resolved_core = custom_core
        .filter(|p| !p.as_os_str().is_empty())
        .or(explicit_core)
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| app_home.join("core").join("mihomo.exe"));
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
                    };
                }
                cx.notify();
            });
        })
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
        let home_core_dir = self.lifecycle.app_home_dir.join("core");
        let logs_dir = self.lifecycle.app_home_dir.join("logs");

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
