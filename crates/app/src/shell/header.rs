use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::label::Label;
use gpui_kit::component::{Disableable as _, Icon, Sizable};
use gpui_kit::*;
use gpui_proxy_app_service::{ActorPhase, NotificationLevel, SystemProxyOwnership};

use crate::theme;

use crate::components::controls::capsule_switch;
use crate::components::core_state_label;
use crate::components::primitives::dot;
use crate::state::AppView;
use crate::state::busy::BusyOp;
use crate::terminal_proxy::TerminalShell;
use crate::tun;

impl AppView {
    pub(crate) fn set_system_proxy(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::Sysproxy) || self.snapshot.phase != ActorPhase::Ready {
            return;
        }
        if enabled && tun::sysproxy_blocked_by_tun(&self.snapshot) {
            let message = if let Some(hint) = tun::system_proxy_mutex_hint(&self.snapshot) {
                format!("系统代理开启未执行：{hint}")
            } else {
                "系统代理开启未执行：TUN 或宿主切换状态互斥".to_owned()
            };
            self.tun.tun_action_error = Some(message.clone());
            self.apply_status(message, NotificationLevel::Warning, cx);
            return;
        }
        self.busy.ops.insert(BusyOp::Sysproxy);
        self.shell.status = if enabled {
            "正在开启系统代理…"
        } else {
            "正在关闭并恢复系统代理…"
        }
        .to_owned();
        self.shell.status_level = NotificationLevel::Info;
        self.tray.update_state(
            &self.snapshot,
            self.busy.ops.contains(&BusyOp::Core),
            true,
            self.busy.ops.contains(&BusyOp::TunSwitch),
        );
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_system_proxy(enabled).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::Sysproxy);
                this.tray.update_state(
                    &this.snapshot,
                    this.busy.ops.contains(&BusyOp::Core),
                    false,
                    this.busy.ops.contains(&BusyOp::TunSwitch),
                );
                match result {
                    Ok(()) => {
                        let message = if enabled {
                            "系统代理已开启".to_owned()
                        } else {
                            "系统代理已关闭并恢复原设置".to_owned()
                        };
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let message = format!("系统代理操作失败：{}", err.message);
                        this.shell.action_error = Some(message.clone());
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn toggle_system_proxy_from_tray(&mut self, cx: &mut Context<Self>) {
        let enabled = !self.snapshot.system_proxy.enabled;
        self.set_system_proxy(enabled, cx);
    }

    pub(crate) fn render_header(&self, cx: &mut Context<Self>) -> AnyElement {
        let sysproxy_busy = self.busy.ops.contains(&BusyOp::Sysproxy)
            || self.snapshot.system_proxy.ownership == SystemProxyOwnership::WriteInProgress;
        let running = self.snapshot.core.is_running();
        h_flex()
            .h(px(58.))
            .w_full()
            .flex_shrink_0()
            .items_center()
            .justify_between()
            .px_6()
            .bg(rgba(theme::colors().overlay_banner))
            .border_b_1()
            .border_color(rgb(theme::colors().border))
            .child(
                h_flex()
                    .items_center()
                    .gap_2p5()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size_8()
                            .rounded_lg()
                            .border_1()
                            .border_color(rgba(theme::colors().cyan_border_soft))
                            .bg(rgb(theme::colors().cyan_soft))
                            .child(
                                Icon::new(self.shell.page.icon())
                                    .size_4()
                                    .text_color(rgb(theme::colors().cyan)),
                            ),
                    )
                    .child(
                        Label::new(self.shell.page.title())
                            .text_lg()
                            .font_bold()
                            .text_color(rgb(theme::colors().text)),
                    ),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2p5()
                    .child({
                        let copied = matches!(
                            self.shell.copied_terminal_shell,
                            Some((TerminalShell::PowerShell, _))
                        );
                        Button::new("header-copy-terminal-proxy")
                            .secondary()
                            .small()
                            .h_9()
                            .px_3()
                            .label(if copied {
                                crate::i18n::tr("已复制代理命令", "Copied Proxy Env")
                            } else {
                                crate::i18n::tr("复制终端代理命令", "Copy Proxy Env")
                            })
                            .icon(
                                Icon::new(if copied {
                                    IconName::Check
                                } else {
                                    IconName::Copy
                                })
                                .size_4(),
                            )
                            .tooltip("默认复制 PowerShell 代理环境变量（含 127.0.0.1 混合端口与本地 NO_PROXY，不含密钥）；CMD / Bash / .env 可在设置页或托盘复制")
                            .accessibility_label("复制终端代理命令（PowerShell）到剪贴板")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.copy_terminal_proxy_command(TerminalShell::PowerShell, cx);
                            }))
                    })
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(if running {
                                theme::colors().running_border_alt
                            } else {
                                theme::colors().border
                            }))
                            .bg(rgb(if running {
                                theme::colors().accent_soft
                            } else {
                                theme::colors().surface
                            }))
                            .px_3()
                            .py_1p5()
                            .child(dot(if running {
                                theme::colors().accent_bright
                            } else {
                                theme::colors().sidebar_muted
                            }))
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(if running {
                                        theme::colors().accent_text
                                    } else {
                                        theme::colors().muted_text
                                    }))
                                    .child(format!(
                                        "{}{}",
                                        crate::i18n::tr("内核：", "Core: "),
                                        core_state_label(self.snapshot.core.state)
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(if self.snapshot.system_proxy.enabled {
                                theme::colors().hero_border
                            } else {
                                theme::colors().border
                            }))
                            .bg(rgb(if self.snapshot.system_proxy.enabled {
                                theme::colors().cyan_soft
                            } else {
                                theme::colors().surface
                            }))
                            .px_3()
                            .py_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(if self.snapshot.system_proxy.enabled {
                                        theme::colors().cyan_text
                                    } else {
                                        theme::colors().text
                                    }))
                                    .child(crate::i18n::tr("系统代理", "System Proxy")),
                            )
                            .child(
                                capsule_switch(
                                    "system-proxy",
                                    self.snapshot.system_proxy.enabled,
                                    theme::colors().primary,
                                )
                                .disabled(tun::sysproxy_switch_disabled(
                                    &self.snapshot,
                                    sysproxy_busy,
                                ))
                                .tooltip(
                                    tun::system_proxy_mutex_hint(&self.snapshot)
                                        .unwrap_or_else(|| "切换系统代理".to_owned()),
                                )
                                .accessibility_label(
                                    if tun::sysproxy_switch_disabled(&self.snapshot, sysproxy_busy)
                                        && tun::sysproxy_blocked_by_tun(&self.snapshot)
                                    {
                                        "系统代理开关已禁用：与 TUN 模式互斥或切换中"
                                    } else {
                                        "切换系统代理"
                                    },
                                )
                                .on_click(cx.listener(
                                    |this, checked, _, cx| {
                                        this.set_system_proxy(*checked, cx);
                                    },
                                )),
                            ),
                    )
                    .child(self.render_header_tun_switch(cx)),
            )
            .into_any_element()
    }
}
