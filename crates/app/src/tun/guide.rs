use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Icon, Sizable};
use gpui_kit::*;
use gpui_proxy_app_service::ServiceInstallRequirement;

use crate::theme;

use crate::components::primitives::card;
use crate::components::primitives::pill;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::tun::elevation::ElevatedServiceAction;

#[derive(Clone, Copy)]
pub(crate) enum GuideFocusTarget {
    TunConfirm,
    ElevationConfirm,
    InstallGuide,
}

impl AppView {
    pub(crate) fn focus_handle_in_window(
        &mut self,
        target: GuideFocusTarget,
        cx: &mut Context<Self>,
    ) {
        let weak = self.self_weak.clone();
        let _ = self.window_handle.update(cx, move |_, window, _| {
            window.on_next_frame(move |window, app| {
                let _ = weak.update(app, |this, cx| {
                    let valid = match target {
                        GuideFocusTarget::TunConfirm => this.tun.tun_confirm_enable,
                        GuideFocusTarget::ElevationConfirm => this.tun.elevation_confirm.is_some(),
                        GuideFocusTarget::InstallGuide => this.tun.service_guide_open,
                    };
                    if !valid {
                        return;
                    }
                    let handle = match target {
                        GuideFocusTarget::TunConfirm => this.tun.tun_confirm_btn_focus.clone(),
                        GuideFocusTarget::ElevationConfirm => {
                            this.tun.elevation_confirm_btn_focus.clone()
                        }
                        GuideFocusTarget::InstallGuide => {
                            this.tun.service_guide_install_focus.clone()
                        }
                    };
                    window.focus(&handle, cx);
                });
            });
        });
    }

    pub(crate) fn toggle_service_guide(&mut self, cx: &mut Context<Self>) {
        self.tun.service_guide_open = !self.tun.service_guide_open;
        if !self.tun.service_guide_open {
            self.tun.elevation_confirm = None;
            self.tun.elevation_preview = None;
        } else if !self.snapshot.service.installed {
            self.focus_handle_in_window(GuideFocusTarget::InstallGuide, cx);
        }
        cx.notify();
    }

    pub(crate) fn open_service_guide_for(&mut self, cx: &mut Context<Self>) {
        self.tun.service_guide_open = true;
        self.tun.elevation_confirm = None;
        self.tun.elevation_preview = None;
        self.focus_handle_in_window(GuideFocusTarget::InstallGuide, cx);
        cx.notify();
    }

    pub(crate) fn close_service_guide(&mut self, cx: &mut Context<Self>) {
        self.tun.service_guide_open = false;
        self.tun.elevation_confirm = None;
        self.tun.elevation_preview = None;
        cx.notify();
    }

    pub(crate) fn render_service_guide_modal(&self, cx: &mut Context<Self>) -> AnyElement {
        if !self.tun.service_guide_open {
            return div().into_any_element();
        }
        let busy_elevation = self.busy.ops.contains(&BusyOp::Elevation);
        let service_pill = if self.snapshot.service.installed && self.snapshot.service.connected {
            (
                "服务已连接",
                theme::colors().accent_soft,
                theme::colors().accent_text,
            )
        } else if self.snapshot.service.installed {
            (
                "服务已安装",
                theme::colors().cyan_soft,
                theme::colors().cyan_text,
            )
        } else {
            (
                "服务未安装",
                theme::colors().warning_soft,
                theme::colors().warning,
            )
        };

        let mut dialog = card()
            .id("service-elevation-guide-panel")
            .role(Role::Dialog)
            .aria_label("特权服务安装、修复与升级引导对话框")
            .v_flex()
            .w(px(620.))
            .max_w_full()
            .max_h(px(620.))
            .overflow_y_scroll()
            .gap_4()
            .p_6()
            .bg(rgb(theme::colors().surface_elevated))
            .border_color(rgb(theme::colors().cyan))
            .shadow_lg()
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            });

        dialog = dialog
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size_9()
                                    .flex_shrink_0()
                                    .rounded_xl()
                                    .border_1()
                                    .border_color(rgba(theme::colors().cyan_border))
                                    .bg(rgb(theme::colors().cyan_soft))
                                    .child(
                                        Icon::new(if self.snapshot.service.installed {
                                            IconName::ShieldCheck
                                        } else {
                                            IconName::Shield
                                        })
                                        .size_4()
                                        .text_color(rgb(theme::colors().cyan)),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .flex_wrap()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_semibold()
                                            .text_color(rgb(theme::colors().text))
                                            .child("特权服务安装 / 修复 / 升级引导"),
                                    )
                                    .child(pill(service_pill.0, service_pill.1, service_pill.2)),
                            ),
                    )
                    .child(
                        Button::new("close-service-guide")
                            .ghost()
                            .small()
                            .label("关闭")
                            .accessibility_label("关闭特权服务提权引导对话框")
                            .accessibility_id("close-service-guide")
                            .on_click(cx.listener(|this, _, _, cx| this.close_service_guide(cx))),
                    ),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("仅这三类维护操作需要管理员权限（UAC）。日常开关 TUN 只通过命名管道与服务通信，绝不弹出 UAC；本应用不会静默安装服务。"),
            );

        let mut buttons = h_flex().w_full().flex_wrap().items_center().gap_2p5();
        for action in ElevatedServiceAction::ALL {
            let mut button = Button::new(("service-guide-action", action as usize))
                .small()
                .h_9()
                .px_3p5()
                .label(format!("{}…", action.label()))
                .accessibility_label(format!("{}（查看步骤并确认 UAC）", action.label()))
                .accessibility_id(format!("service-guide-{}", action.tag()))
                .disabled(busy_elevation);
            if action == ElevatedServiceAction::Install {
                button = button.track_focus(&self.tun.service_guide_install_focus);
            }
            let selected = self.tun.elevation_confirm == Some(action);
            let highlight = selected
                || (self.tun.elevation_confirm.is_none()
                    && ((!self.snapshot.service.installed
                        && action == ElevatedServiceAction::Install)
                        || (self.snapshot.service.install_requirement
                            == ServiceInstallRequirement::FilesIncomplete
                            && action == ElevatedServiceAction::Repair)));
            button = if highlight {
                button.primary()
            } else {
                button.outline()
            };
            buttons = buttons.child(button.on_click(
                cx.listener(move |this, _, _, cx| this.begin_elevation_confirm(action, cx)),
            ));
        }

        dialog = dialog.child(buttons);

        if let Some(action) = self.tun.elevation_confirm {
            let (preview_text, sid_resolved) = self
                .tun
                .elevation_preview
                .as_ref()
                .filter(|preview| preview.action == action)
                .map_or_else(
                    || ("确认信息尚未就绪，请重新打开提权确认。".to_owned(), false),
                    |preview| (preview.preview_text.clone(), preview.sid_resolved),
                );
            dialog = dialog.child(
                v_flex()
                    .id("elevation-confirm-subcard")
                    .w_full()
                    .gap_2p5()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().hero_border))
                    .bg(rgb(theme::colors().surface_subtle))
                    .p_4()
                    .role(Role::AlertDialog)
                    .aria_label(format!("确认提权{}对话框", action.label()))
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text))
                            .child(format!("确认{}？", action.label())),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().text))
                            .child(action.summary()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().text))
                            .child(action.next_steps()),
                    )
                    .child(
                        div()
                            .w_full()
                            .rounded_lg()
                            .border_1()
                            .border_color(rgb(theme::colors().border))
                            .bg(rgb(theme::colors().surface))
                            .px_3()
                            .py_2()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(preview_text),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_end()
                            .gap_2()
                            .pt_1()
                            .child(
                                Button::new("cancel-uac-elevation")
                                    .outline()
                                    .small()
                                    .h_9()
                                    .label("取消（不弹出 UAC）")
                                    .accessibility_label("取消提权操作，不弹出 UAC")
                                    .accessibility_id("cancel-uac-elevation")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.cancel_elevation_confirm(cx)
                                    })),
                            )
                            .child(
                                Button::new("confirm-uac-elevation")
                                    .primary()
                                    .small()
                                    .h_9()
                                    .label(format!("确认并请求 UAC 以{}", action.label()))
                                    .track_focus(&self.tun.elevation_confirm_btn_focus)
                                    .accessibility_label(format!(
                                        "确认运行 UAC 提权以{}",
                                        action.label()
                                    ))
                                    .accessibility_id("confirm-uac-elevation")
                                    .disabled(busy_elevation || !sid_resolved)
                                    .loading(busy_elevation)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.confirm_elevation_action(action, cx)
                                    })),
                            ),
                    ),
            );
        }

        dialog = dialog
            .child(div().w_full().h(px(1.)).bg(rgb(theme::colors().border)))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("安装器位置：固定安装目录中的 gpui-proxy-service-setup.exe（仅允许本机磁盘的程序绝对路径），通过 Windows 管理员授权启动并等待退出结果。按 Esc 或点击遮罩可关闭。"),
            );

        div()
            .id("service-guide-modal-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(rgba(theme::colors().modal_backdrop))
            .flex()
            .items_center()
            .justify_center()
            .p_6()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.close_service_guide(cx)),
            )
            .on_key_down({
                let weak = self.self_weak.clone();
                move |event: &KeyDownEvent, _, app| {
                    if event.keystroke.key.eq_ignore_ascii_case("escape") {
                        app.stop_propagation();
                        let _ = weak.update(app, |this, cx| {
                            this.dismiss_tun_overlay(cx);
                        });
                    }
                }
            })
            .child(dialog)
            .into_any_element()
    }
}
