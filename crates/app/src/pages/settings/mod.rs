pub(crate) mod actions;
pub(crate) mod backup;
pub(crate) mod core_resources;
pub(crate) mod hotkeys;
pub(crate) mod lan;
pub(crate) mod tun_dns;
pub(crate) mod uwp_loopback;

use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{Disableable as _, Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::SettingsPatch;

use crate::theme;

use crate::components::controls::capsule_switch;
use crate::components::core_state_label;
use crate::components::feedback::error_box;
use crate::components::primitives::card;
use crate::components::primitives::dot;
use crate::components::primitives::labeled_input;
use crate::components::primitives::section_heading;
use crate::components::primitives::setting_row;
use crate::state::AppView;
use crate::state::SettingsPatchOrigin;
use crate::state::SettingsTab;
use crate::state::busy::BusyOp;
use crate::state::formatting::auto_launch_status_text;
use crate::state::formatting::auto_update_scheduler_text;
use crate::state::formatting::deep_link_status_text;
use crate::state::formatting::effective_auto_launch_enabled;

pub(crate) const TEST_URL_PRESETS: [(&str, &str); 6] = [
    ("Google 204", "http://www.gstatic.com/generate_204"),
    ("Cloudflare", "https://cp.cloudflare.com/generate_204"),
    ("GitHub", "https://github.com/favicon.ico"),
    ("OpenAI", "https://api.openai.com"),
    ("Claude", "https://api.anthropic.com"),
    ("Gemini", "https://generativelanguage.googleapis.com"),
];

pub(crate) const TEST_TIMEOUT_PRESETS_MS: [u32; 4] = [2000, 3000, 5000, 8000];

/// Returns the recommended mihomo `expected` HTTP status expression for built-in test URL presets.
/// AI API presets accept standard 2xx/3xx/401/404 responses while rejecting 403 regional/CF blocks
/// and 5xx failures. Custom URLs default to `None` (accept any HTTP response).
pub(crate) fn expected_status_for_test_url(url: &str) -> Option<&'static str> {
    match url.trim() {
        "http://www.gstatic.com/generate_204" | "https://cp.cloudflare.com/generate_204" => {
            Some("204")
        }
        "https://github.com/favicon.ico" => Some("200"),
        "https://api.openai.com"
        | "https://api.anthropic.com"
        | "https://generativelanguage.googleapis.com" => Some("200/204/301/302/401/404"),
        _ => None,
    }
}

pub(crate) fn test_url_display_label(url: &str) -> String {
    let trimmed = url.trim();
    for (label, preset_url) in TEST_URL_PRESETS {
        if preset_url.eq_ignore_ascii_case(trimmed) {
            return label.to_owned();
        }
    }
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host = stripped.split(['/', '?', '#']).next().unwrap_or(trimmed);
    if host.is_empty() {
        "自定义目标".to_owned()
    } else {
        host.to_owned()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsTabBadge {
    Warning,
    Active,
}

pub(crate) fn settings_tab_badge(
    tab: SettingsTab,
    settings_dirty: bool,
    apply_outcome_unknown: bool,
    geo_running: bool,
    hotkeys_dirty: bool,
) -> Option<SettingsTabBadge> {
    match tab {
        SettingsTab::Proxy if settings_dirty => Some(SettingsTabBadge::Warning),
        SettingsTab::TunDns if apply_outcome_unknown || settings_dirty => {
            Some(SettingsTabBadge::Warning)
        }
        SettingsTab::Core if geo_running => Some(SettingsTabBadge::Active),
        SettingsTab::Tools if hotkeys_dirty => Some(SettingsTabBadge::Warning),
        _ => None,
    }
}

impl AppView {
    pub(crate) fn select_settings_tab(&mut self, tab: SettingsTab, cx: &mut Context<Self>) {
        if self.settings.active_tab == tab {
            return;
        }
        self.settings.active_tab = tab;
        self.shell
            .main_scroll_handle
            .set_offset(point(px(0.), px(0.)));
        cx.notify();
    }

    pub(crate) fn render_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        let active_tab = self.settings.active_tab;
        let settings_busy = self.settings_busy();
        let settings_dirty = self.settings.settings_dirty;
        let apply_outcome_unknown = self.snapshot.settings.apply_outcome_unknown;
        let geo_running = self.settings.geo_panel.running
            || self.busy.ops.contains(&BusyOp::GeoUpdate)
            || self.has_unignored_app_update();
        let hotkeys_dirty = self.settings.hotkeys_dirty;

        let tab_bar = TabBar::new("settings-tabs")
            .underline()
            .w_full()
            .selected_index(active_tab.index())
            .on_click(cx.listener(|this, ix, _, cx| {
                if let Some(tab) = SettingsTab::from_index(*ix) {
                    this.select_settings_tab(tab, cx);
                }
            }))
            .children(SettingsTab::ALL.into_iter().map(|tab| {
                let selected = tab == active_tab;
                let badge = settings_tab_badge(
                    tab,
                    settings_dirty,
                    apply_outcome_unknown,
                    geo_running,
                    hotkeys_dirty,
                );
                let badge_color = badge.map(|kind| match kind {
                    SettingsTabBadge::Warning => theme::colors().warning,
                    SettingsTabBadge::Active => theme::colors().cyan,
                });
                Tab::new()
                    .aria_label(format!("切换到{}设置页签", tab.label()))
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .px_1()
                            .child(Icon::new(tab.icon()).size_4().text_color(rgb(if selected {
                                theme::colors().cyan
                            } else {
                                theme::colors().muted_text
                            })))
                            .child(
                                div()
                                    .font_medium()
                                    .text_color(rgb(if selected {
                                        theme::colors().text
                                    } else {
                                        theme::colors().muted_text
                                    }))
                                    .child(tab.label()),
                            )
                            .when_some(badge_color, |row, color| row.child(dot(color))),
                    )
            }));

        let tab_body = match active_tab {
            SettingsTab::Proxy => self.render_settings_proxy_tab(cx),
            SettingsTab::Preferences => self.render_settings_preferences_tab(cx),
            SettingsTab::TunDns => self.render_settings_tun_dns_tab(cx),
            SettingsTab::Core => self.render_settings_core_tab(cx),
            SettingsTab::Tools => self.render_settings_tools_tab(cx),
        };

        v_flex()
            .w_full()
            .gap_4()
            .child(tab_bar)
            .when(settings_busy || settings_dirty, |this| {
                this.child(self.render_settings_dirty_banner(active_tab, settings_busy, cx))
            })
            .when_some(self.settings.settings_error.clone(), |this, error| {
                this.child(
                    error_box()
                        .id("settings-inline-error")
                        .w_full()
                        .text_sm()
                        .child(error),
                )
            })
            .child(tab_body)
            .into_any_element()
    }

    fn render_settings_dirty_banner(
        &self,
        active_tab: SettingsTab,
        settings_busy: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let show_quick_save = !settings_busy
            && self.settings.settings_dirty
            && !matches!(active_tab, SettingsTab::Proxy | SettingsTab::TunDns);
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .rounded_lg()
            .border_1()
            .border_color(rgb(theme::colors().border))
            .bg(rgb(theme::colors().surface_subtle))
            .px_4()
            .py_2()
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(if settings_busy {
                        "正在提交设置事务，请稍候…"
                    } else {
                        "有未保存的端口、测速或 TUN/DNS 设置；切换页签不会丢失输入，保存失败时输入内容会保留。"
                    }),
            )
            .when(!settings_busy && self.settings.settings_dirty, |row| {
                row.child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .when(show_quick_save, |actions| {
                            actions.child(
                                Button::new("save-settings-banner")
                                    .primary()
                                    .small()
                                    .label("立即保存")
                                    .accessibility_label("立即保存未提交的设置表单")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.submit_settings_form(cx);
                                    })),
                            )
                        })
                        .child(
                            Button::new("reset-settings-form")
                                .ghost()
                                .small()
                                .label("还原为已保存值")
                                .accessibility_label("还原设置表单为已保存值")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let settings = this.snapshot.settings.clone();
                                    this.sync_settings_inputs_from(&settings, cx);
                                    this.settings.settings_dirty = false;
                                    this.settings.settings_edit_seq =
                                        this.settings.settings_edit_seq.wrapping_add(1);
                                    this.settings.settings_error = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .into_any_element()
    }

    fn render_settings_proxy_tab(&self, cx: &mut Context<Self>) -> AnyElement {
        let settings = &self.snapshot.settings;
        let settings_busy = self.settings_busy();

        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                "代理与系统",
                format!(
                    "配置端口 {} / {} · 实际监听 {} / {}",
                    settings.mixed_port,
                    settings.controller_port,
                    settings
                        .actual_mixed_port
                        .map_or("—".to_owned(), |p| p.to_string()),
                    settings
                        .actual_controller_port
                        .map_or("—".to_owned(), |p| p.to_string())
                ),
            ))
            .child(
                card()
                    .v_flex()
                    .w_full()
                    .child(setting_row(
                        "混合代理端口",
                        "HTTP / SOCKS 共用端口",
                        labeled_input(
                            &self.settings.mixed_port_input,
                            "mixed-port-input",
                            "混合代理端口",
                            200.,
                        ),
                        true,
                    ))
                    .child(setting_row(
                        "外部控制器端口",
                        "仅绑定 127.0.0.1",
                        labeled_input(
                            &self.settings.controller_port_input,
                            "controller-port-input",
                            "外部控制器端口",
                            200.,
                        ),
                        true,
                    ))
                    .child(setting_row(
                        "允许局域网连接",
                        if settings.allow_lan {
                            "已对局域网设备开放"
                        } else {
                            ""
                        },
                        capsule_switch(
                            "settings-allow-lan",
                            settings.allow_lan,
                            theme::colors().primary,
                        )
                        .disabled(settings_busy)
                        .accessibility_label("切换允许局域网连接")
                        .on_click(cx.listener(|this, checked, _, cx| {
                            this.update_settings_patch(
                                SettingsPatch {
                                    allow_lan: Some(*checked),
                                    ..Default::default()
                                },
                                SettingsPatchOrigin::Preference,
                                cx,
                            );
                        }))
                        .into_any_element(),
                        true,
                    ))
                    .when(settings.allow_lan, |card| {
                        card.child(self.render_lan_address_block(cx))
                    })
                    .child(self.render_terminal_command_row(cx))
                    .child(setting_row(
                        "延迟测试 URL",
                        "支持一键填入常见测速与 AI API 探测地址（预设自动启用状态码校验，过滤 403/5xx）",
                        labeled_input(
                            &self.settings.test_url_input,
                            "test-url-input",
                            "延迟测试 URL",
                            340.,
                        ),
                        false,
                    ))
                    .child(
                        h_flex()
                            .w_full()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .px_5()
                            .pb_3p5()
                            .border_b_1()
                            .border_color(rgb(theme::colors().border))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("快捷预设："),
                            )
                            .children(TEST_URL_PRESETS.into_iter().enumerate().map(
                                |(idx, (label, url))| {
                                    Button::new(format!("test-url-preset-{idx}"))
                                        .ghost()
                                        .small()
                                        .h_7()
                                        .px_2p5()
                                        .label(label)
                                        .disabled(settings_busy)
                                        .accessibility_label(format!("填入 {label} 测速地址"))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.apply_test_url_preset(label, url, window, cx);
                                        }))
                                },
                            )),
                    )
                    .child(setting_row(
                        "延迟测试超时（ms）",
                        "单节点探测超时上限（100–120000 ms），弱网可适当调高",
                        labeled_input(
                            &self.settings.test_timeout_input,
                            "test-timeout-input",
                            "延迟测试超时（毫秒）",
                            200.,
                        ),
                        false,
                    ))
                    .child(
                        h_flex()
                            .w_full()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .px_5()
                            .pb_3p5()
                            .border_b_1()
                            .border_color(rgb(theme::colors().border))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("快捷超时："),
                            )
                            .children(TEST_TIMEOUT_PRESETS_MS.into_iter().enumerate().map(
                                |(idx, ms)| {
                                    Button::new(format!("test-timeout-preset-{idx}"))
                                        .ghost()
                                        .small()
                                        .h_7()
                                        .px_2p5()
                                        .label(format!("{ms} ms"))
                                        .disabled(settings_busy)
                                        .accessibility_label(format!("设置延迟测试超时为 {ms} 毫秒"))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.apply_test_timeout_preset(ms, window, cx);
                                        }))
                                },
                            )),
                    )
                    .child(setting_row(
                        "系统代理绕过列表",
                        "",
                        labeled_input(
                            &self.settings.bypass_input,
                            "system-bypass-input",
                            "系统代理绕过列表",
                            340.,
                        ),
                        false,
                    ))
                    .child(
                        v_flex().w_full().gap_3().p_5().pt_0().child(
                            h_flex().items_center().gap_3().child(
                                Button::new("save-settings")
                                    .primary()
                                    .small()
                                    .h_10()
                                    .px_4()
                                    .label(if settings_busy {
                                        "保存中…"
                                    } else {
                                        "保存设置"
                                    })
                                    .loading(settings_busy)
                                    .disabled(settings_busy)
                                    .accessibility_label("保存网络与测速设置")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.submit_settings_form(cx);
                                    })),
                            ),
                        ),
                    ),
            )
            .into_any_element()
    }

    fn render_settings_preferences_tab(&self, cx: &mut Context<Self>) -> AnyElement {
        let settings = &self.snapshot.settings;
        let settings_busy = self.settings_busy();

        let current_lang = crate::i18n::current_language();
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                crate::i18n::tr("系统代理与偏好", "System & Preferences"),
                "",
            ))
            .child(
                card()
                    .v_flex()
                    .w_full()
                    .child(setting_row(
                        crate::i18n::tr("界面语言", "Interface Language"),
                        crate::i18n::tr(
                            "支持简体中文与 English 即时切换并持久化保存",
                            "Switch between Chinese and English immediately",
                        ),
                        h_flex()
                            .gap_1p5()
                            .children(crate::i18n::UiLanguage::ALL.into_iter().map(|lang| {
                                let selected = current_lang == lang;
                                let btn = Button::new(format!("ui-lang-{}", lang.to_u8()))
                                    .small()
                                    .h_8()
                                    .px_3()
                                    .label(lang.label())
                                    .selected(selected)
                                    .aria_selected(selected)
                                    .accessibility_label(format!("切换界面语言为 {}", lang.label()))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.set_ui_language(lang, cx);
                                    }));
                                if selected {
                                    btn.primary()
                                } else {
                                    btn.secondary()
                                }
                            }))
                            .into_any_element(),
                        true,
                    ))
                    .children(self.render_settings_tun_rows(cx))
                    .child(setting_row(
                        "自动更新订阅",
                        auto_update_scheduler_text(&self.snapshot),
                        capsule_switch(
                            "auto-update",
                            settings.auto_update_subscriptions,
                            theme::colors().primary,
                        )
                        .disabled(settings_busy)
                        .accessibility_label("切换自动更新订阅")
                        .on_click(cx.listener(|this, checked, _, cx| {
                            this.update_settings_patch(
                                SettingsPatch {
                                    auto_update_subscriptions: Some(*checked),
                                    ..Default::default()
                                },
                                SettingsPatchOrigin::Preference,
                                cx,
                            );
                        }))
                        .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "内核异常时关闭系统代理",
                        "",
                        capsule_switch(
                            "disable-proxy-on-failure",
                            settings.disable_system_proxy_on_core_failure,
                            theme::colors().primary,
                        )
                        .disabled(settings_busy)
                        .accessibility_label("切换内核异常时关闭系统代理")
                        .on_click(cx.listener(|this, checked, _, cx| {
                            this.update_settings_patch(
                                SettingsPatch {
                                    disable_system_proxy_on_core_failure: Some(*checked),
                                    ..Default::default()
                                },
                                SettingsPatchOrigin::Preference,
                                cx,
                            );
                        }))
                        .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        crate::i18n::tr("关闭窗口轻量驻留托盘", "Lightweight Close to Tray"),
                        crate::i18n::tr(
                            "关闭窗口时销毁界面并释放 GPU 显存与内存，点击托盘图标可随时重建窗口",
                            "Destroys UI window and GPU surface when closed; click tray icon to reopen",
                        ),
                        capsule_switch(
                            "close-to-tray",
                            settings.close_to_tray,
                            theme::colors().primary,
                        )
                        .disabled(settings_busy)
                        .accessibility_label("切换关闭窗口轻量驻留托盘")
                        .on_click(cx.listener(|this, checked, _, cx| {
                            this.update_settings_patch(
                                SettingsPatch {
                                    close_to_tray: Some(*checked),
                                    ..Default::default()
                                },
                                SettingsPatchOrigin::Preference,
                                cx,
                            );
                        }))
                        .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "开机自启",
                        auto_launch_status_text(&self.snapshot.auto_launch),
                        capsule_switch(
                            "settings-auto-launch",
                            effective_auto_launch_enabled(&self.snapshot.auto_launch),
                            theme::colors().primary,
                        )
                        .disabled(self.busy.ops.contains(&BusyOp::AutoLaunch))
                        .accessibility_label("切换开机自启")
                        .on_click(cx.listener(|this, checked, _, cx| {
                            this.set_auto_launch_preference(*checked, cx);
                        }))
                        .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "开机静默启动到托盘",
                        crate::pages::settings::lan::silent_start_status_hint(settings),
                        capsule_switch(
                            "silent-start-to-tray",
                            settings.silent_start_to_tray,
                            theme::colors().primary,
                        )
                        .disabled(self.busy.ops.contains(&BusyOp::AutoLaunch))
                        .accessibility_label("切换开机静默启动到托盘")
                        .on_click(cx.listener(|this, checked, _, cx| {
                            this.set_silent_start_to_tray_preference(*checked, cx);
                        }))
                        .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "clash:// 深链协议注册",
                        deep_link_status_text(&self.snapshot.deep_link),
                        capsule_switch(
                            "settings-deep-link-reg",
                            self.snapshot.deep_link.registered,
                            theme::colors().primary,
                        )
                        .disabled(self.busy.ops.contains(&BusyOp::DeepLinkRegistration))
                        .accessibility_label("切换 clash:// 深链协议注册")
                        .on_click(cx.listener(|this, checked, _, cx| {
                            this.set_deep_link_registration_preference(*checked, cx);
                        }))
                        .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "日志等级",
                        "",
                        h_flex()
                            .gap_1()
                            .children(
                                ["silent", "error", "warning", "info", "debug"]
                                    .into_iter()
                                    .map(|level| {
                                        let selected = settings.log_level == level;
                                        let button = Button::new(format!("log-level-{level}"))
                                            .small()
                                            .h_8()
                                            .px_3()
                                            .label(level)
                                            .selected(selected)
                                            .aria_selected(selected)
                                            .accessibility_label(format!("设置日志等级为 {level}"))
                                            .disabled(settings_busy)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.update_settings_patch(
                                                    SettingsPatch {
                                                        log_level: Some(level.to_owned()),
                                                        ..Default::default()
                                                    },
                                                    SettingsPatchOrigin::Preference,
                                                    cx,
                                                );
                                            }));
                                        if selected {
                                            button.primary()
                                        } else {
                                            button.secondary()
                                        }
                                    }),
                            )
                            .into_any_element(),
                        false,
                    )),
            )
            .into_any_element()
    }

    fn render_settings_tun_dns_tab(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                "TUN 与 DNS",
                "配置经候选事务校验提交；TUN 开关与系统代理互斥规则保持不变",
            ))
            .child(self.render_tun_dns_card(cx))
            .into_any_element()
    }

    fn render_settings_core_tab(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading("内核控制", ""))
            .child(
                card()
                    .v_flex()
                    .w_full()
                    .p_5()
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(theme::colors().text))
                            .child(format!(
                                "当前状态：{} · {}",
                                core_state_label(self.snapshot.core.state),
                                self.snapshot.core.version.as_deref().unwrap_or("版本未知")
                            )),
                    )
                    .child(h_flex().gap_2().children(self.core_action_buttons(cx)))
                    .into_any_element(),
            )
            .child(self.render_custom_core_card(cx))
            .child(self.render_resource_status_card(cx))
            .child(self.render_app_update_card(cx))
            .into_any_element()
    }

    fn render_settings_tools_tab(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(self.render_hotkeys_card(cx))
            .child(self.render_backup_card(cx))
            .child(self.render_uwp_loopback_card(cx))
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{SettingsTabBadge, TEST_URL_PRESETS, settings_tab_badge};
    use crate::state::SettingsTab;
    use crate::state::formatting::validate_http_url;

    #[test]
    fn test_url_presets_are_all_valid_http_urls() {
        assert_eq!(TEST_URL_PRESETS.len(), 6);
        for (label, url) in TEST_URL_PRESETS {
            assert!(!label.is_empty());
            assert!(
                validate_http_url(url).is_ok(),
                "preset {label} URL must be valid: {url}"
            );
            assert_eq!(super::test_url_display_label(url), label);
            let expected = super::expected_status_for_test_url(url)
                .expect("every built-in preset defines expected HTTP status");
            assert!(
                gpui_proxy_app_service::validate_expected_status(expected).is_ok(),
                "preset {label} expected status must satisfy IPC whitelist: {expected}"
            );
        }
        assert_eq!(
            super::expected_status_for_test_url("https://custom.example.com/ping"),
            None
        );
        assert_eq!(
            super::test_url_display_label("https://custom.example.com/ping"),
            "custom.example.com"
        );
        for ms in super::TEST_TIMEOUT_PRESETS_MS {
            assert!(
                (gpui_proxy_app_service::MIN_TEST_TIMEOUT_MS
                    ..=gpui_proxy_app_service::MAX_TEST_TIMEOUT_MS)
                    .contains(&ms)
            );
        }
    }

    #[test]
    fn settings_tab_indices_roundtrip_and_reject_out_of_bounds() {
        assert_eq!(SettingsTab::default(), SettingsTab::Proxy);
        for (expected_idx, tab) in SettingsTab::ALL.into_iter().enumerate() {
            assert_eq!(tab.index(), expected_idx);
            assert_eq!(SettingsTab::from_index(expected_idx), Some(tab));
            assert!(!tab.label().is_empty());
        }
        assert_eq!(SettingsTab::from_index(SettingsTab::ALL.len()), None);
        assert_eq!(SettingsTab::from_index(usize::MAX), None);
    }

    #[test]
    fn settings_tab_badges_reflect_dirty_and_active_states() {
        assert_eq!(
            settings_tab_badge(SettingsTab::Proxy, false, false, false, false),
            None
        );
        assert_eq!(
            settings_tab_badge(SettingsTab::Proxy, true, false, false, false),
            Some(SettingsTabBadge::Warning)
        );
        assert_eq!(
            settings_tab_badge(SettingsTab::TunDns, false, true, false, false),
            Some(SettingsTabBadge::Warning)
        );
        assert_eq!(
            settings_tab_badge(SettingsTab::Core, false, false, true, false),
            Some(SettingsTabBadge::Active)
        );
        assert_eq!(
            settings_tab_badge(SettingsTab::Tools, false, false, false, true),
            Some(SettingsTabBadge::Warning)
        );
        assert_eq!(
            settings_tab_badge(SettingsTab::Preferences, true, true, true, true),
            None
        );
    }
}
