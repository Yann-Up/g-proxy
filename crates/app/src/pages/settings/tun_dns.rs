use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::Textarea;
use gpui_kit::component::{Disableable as _, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{
    AppSnapshot, NotificationLevel, SettingsPatch, default_fake_ip_filter_baseline,
};

use crate::components::controls::capsule_switch;
use crate::components::primitives::{card, setting_row};
use crate::state::AppView;
use crate::state::SettingsPatchOrigin;
use crate::theme;

pub(crate) const MAX_TUN_DNS_FORM_BYTES: usize = 32 * 1024;
pub(crate) const MAX_FILTER_ENTRY_BYTES: usize = 253;
pub(crate) const MAX_DNS_ENTRY_BYTES: usize = 512;

pub(crate) fn parse_tun_dns_lines(
    text: &str,
    max_items: usize,
    max_entry_bytes: usize,
) -> Result<Vec<String>, String> {
    if text.len() > MAX_TUN_DNS_FORM_BYTES {
        return Err("输入内容超过 32 KiB 上限".to_string());
    }
    let mut out = Vec::new();
    for raw in text.split(['\n', ',']) {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.chars().any(char::is_whitespace) || entry.chars().any(char::is_control) {
            return Err("每条目内部不能包含空白或控制字符，请每行只填写一项".to_string());
        }
        if entry.len() > max_entry_bytes {
            return Err(format!("单条长度超过 {max_entry_bytes} 字节上限"));
        }
        if out.len() >= max_items {
            return Err(format!("条目数量超过上限（最多 {max_items} 项）"));
        }
        out.push(entry.to_string());
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FakeIpFlushUi {
    pub enabled: bool,
    pub pending: bool,
    pub button_label: &'static str,
    pub hint: String,
}

pub(crate) fn fake_ip_flush_ui(
    snapshot: &AppSnapshot,
    local_pending: bool,
    settings_busy: bool,
) -> FakeIpFlushUi {
    let pending = local_pending || snapshot.fake_ip_flush.in_flight;
    if pending {
        return FakeIpFlushUi {
            enabled: false,
            pending: true,
            button_label: "清空中…",
            hint: "正在向当前运行内核发送 Fake-IP 缓存清空请求，请稍候…".to_string(),
        };
    }
    if settings_busy {
        return FakeIpFlushUi {
            enabled: false,
            pending: false,
            button_label: "清空 Fake-IP 缓存",
            hint: "正在提交设置事务，请完成后再清空 Fake-IP 缓存".to_string(),
        };
    }
    if snapshot.settings.dns_enhanced_mode != "fake-ip" {
        return FakeIpFlushUi {
            enabled: false,
            pending: false,
            button_label: "清空 Fake-IP 缓存",
            hint: "当前增强模式为 Redir-Host，清空 Fake-IP 缓存仅在 Fake-IP 模式下可用".to_string(),
        };
    }
    if !snapshot.core.is_running() {
        return FakeIpFlushUi {
            enabled: false,
            pending: false,
            button_label: "清空 Fake-IP 缓存",
            hint: "内核未运行，启动内核后可清空 Fake-IP 缓存".to_string(),
        };
    }

    let last_for_current = snapshot.fake_ip_flush.last_core_generation.is_some()
        && snapshot.fake_ip_flush.last_core_generation == snapshot.core.core_generation
        && snapshot.fake_ip_flush.last_completed_at_unix.is_some();
    let hint = if last_for_current {
        "当前内核实例的 Fake-IP 缓存已清空成功".to_string()
    } else if let Some(err) = snapshot.fake_ip_flush.last_error.as_deref() {
        format!(
            "上次清空失败：{}",
            err.chars().take(160).collect::<String>()
        )
    } else {
        "仅清空当前运行内核的 Fake-IP 映射缓存；不影响 TUN 开关、路由与系统代理互斥状态".to_string()
    };
    FakeIpFlushUi {
        enabled: true,
        pending: false,
        button_label: "清空 Fake-IP 缓存",
        hint,
    }
}

pub(crate) fn enhanced_mode_hint(mode: &str) -> &'static str {
    if mode == "redir-host" {
        "Redir-Host：DNS 返回真实 IP，Fake-IP 过滤列表与清空操作不参与映射"
    } else {
        "Fake-IP：优先返回虚拟地址，默认基线与自定义追加列表中的域名返回真实解析"
    }
}

impl AppView {
    pub(crate) fn render_tun_dns_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let settings = &self.snapshot.settings;
        let settings_busy = self.settings_busy();
        let baseline_count = default_fake_ip_filter_baseline().len();

        let mode_buttons = ["fake-ip", "redir-host"].into_iter().map(|mode| {
            let selected = settings.dns_enhanced_mode == mode;
            let label = if mode == "fake-ip" {
                "Fake-IP"
            } else {
                "Redir-Host"
            };
            let aria = if mode == "fake-ip" {
                "设置 DNS 增强模式为 Fake-IP"
            } else {
                "设置 DNS 增强模式为 Redir-Host"
            };
            let button = Button::new(format!("dns-enhanced-mode-{mode}"))
                .small()
                .h_8()
                .px_3()
                .label(label)
                .selected(selected)
                .aria_selected(selected)
                .accessibility_label(aria)
                .accessibility_id(format!("dns-enhanced-mode-{mode}"))
                .disabled(settings_busy)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.update_settings_patch(
                        SettingsPatch {
                            dns_enhanced_mode: Some(mode.to_string()),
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
        });

        let flush_state = fake_ip_flush_ui(
            &self.snapshot,
            self.settings.fake_ip_flush_pending,
            settings_busy,
        );
        let flush_feedback = self.settings.fake_ip_flush_message.clone();

        card()
            .v_flex()
            .w_full()
            .when(settings.apply_outcome_unknown, |col| {
                col.child(
                    div()
                        .w_full()
                        .px_5()
                        .py_3()
                        .v_flex()
                        .gap_2()
                        .border_b_1()
                        .border_color(rgb(theme::colors().border))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(theme::colors().warning))
                                .child(settings.apply_outcome_note.clone().unwrap_or_else(|| {
                                    "上次设置提交结果未确认，请刷新服务状态核对。".to_string()
                                })),
                        )
                        .child(h_flex().child(
                            Button::new("reconcile-unknown-settings")
                                .outline()
                                .small()
                                .h_8()
                                .label("刷新并核对已提交设置")
                                .accessibility_label("刷新服务状态并核对已提交设置")
                                .accessibility_id("reconcile-unknown-settings")
                                .disabled(settings_busy)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.refresh_service_status_action(cx);
                                })),
                        )),
                )
            })
            .child(setting_row(
                "严格路由（strict-route）",
                if settings.tun_strict_route {
                    "已开启严格路由接管（随 TUN 配置提交）"
                } else {
                    "默认关闭；开启后收紧多网卡旁路由路径"
                },
                capsule_switch(
                    "settings-tun-strict-route",
                    settings.tun_strict_route,
                    theme::colors().primary,
                )
                .disabled(settings_busy)
                .accessibility_label("切换 TUN 严格路由 strict-route")
                .accessibility_id("settings-tun-strict-route")
                .on_click(cx.listener(|this, checked, _, cx| {
                    this.update_settings_patch(
                        SettingsPatch {
                            tun_strict_route: Some(*checked),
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
                "DNS IPv6 解析",
                if settings.dns_ipv6 {
                    "已允许返回 IPv6 AAAA 解析结果"
                } else {
                    "默认关闭以防 IPv6 真实地址绕过（AAAA 返回空）"
                },
                capsule_switch(
                    "settings-dns-ipv6",
                    settings.dns_ipv6,
                    theme::colors().primary,
                )
                .disabled(settings_busy)
                .accessibility_label("切换 DNS IPv6 解析")
                .accessibility_id("settings-dns-ipv6")
                .on_click(cx.listener(|this, checked, _, cx| {
                    this.update_settings_patch(
                        SettingsPatch {
                            dns_ipv6: Some(*checked),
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
                "DNS 增强模式",
                enhanced_mode_hint(&settings.dns_enhanced_mode),
                h_flex().gap_2().children(mode_buttons).into_any_element(),
                true,
            ))
            .child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .px_5()
                    .py_4()
                    .border_b_1()
                    .border_color(rgb(theme::colors().border))
                    .child(
                        div()
                            .text_sm()
                            .font_medium()
                            .text_color(rgb(theme::colors().text))
                            .child("自定义 Fake-IP 过滤追加列表"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(format!(
                                "追加在内置 {baseline_count} 条基线（NTP、Windows NCSI、局域网/mDNS、常见 STUN/语音域）之后；支持完整域名、+.example.com 或 *.example.com，禁公共后缀泛域与端口/URL。保存按钮提交后立即校验并走候选事务，失败时输入保留。"
                            )),
                    )
                    .child(
                        Textarea::new(&self.settings.fake_ip_filter_input)
                            .aria_label("自定义 Fake-IP 过滤追加列表，每行一项")
                            .accessibility_id("custom-fake-ip-filter-input")
                            .disabled(settings_busy)
                            .w_full()
                            .h(px(108.)),
                    ),
            )
            .child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .px_5()
                    .py_4()
                    .border_b_1()
                    .border_color(rgb(theme::colors().border))
                    .child(
                        div()
                            .text_sm()
                            .font_medium()
                            .text_color(rgb(theme::colors().text))
                            .child("上游 DNS（nameserver）"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child("非空时替换上游解析列表；支持裸 IP、udp/tcp/tls/https/quic 地址或 system，禁凭据、fragment 与端口越界。留空保留 Merge 或默认上游。"),
                    )
                    .child(
                        Textarea::new(&self.settings.upstream_dns_input)
                            .aria_label("自定义上游 DNS 列表，每行一项")
                            .accessibility_id("upstream-dns-input")
                            .disabled(settings_busy)
                            .w_full()
                            .h(px(96.)),
                    )
                    .child(
                        h_flex().items_center().gap_3().child(
                            Button::new("save-tun-dns-lists")
                                .primary()
                                .small()
                                .h_9()
                                .label(if settings_busy { "保存中…" } else { "保存 TUN/DNS 列表与端口设置" })
                                .loading(settings_busy)
                                .disabled(settings_busy)
                                .accessibility_label("保存自定义过滤列表、上游 DNS 与网络设置")
                                .accessibility_id("save-tun-dns-lists")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.submit_settings_form(cx);
                                })),
                        ),
                    ),
            )
            .child(setting_row(
                "清空 Fake-IP 缓存",
                flush_state.hint,
                Button::new("flush-fake-ip-cache-btn")
                    .secondary()
                    .small()
                    .h_9()
                    .label(flush_state.button_label)
                    .loading(flush_state.pending)
                    .disabled(!flush_state.enabled)
                    .accessibility_label("清空当前内核 Fake-IP 缓存")
                    .accessibility_id("flush-fake-ip-cache-btn")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.flush_fake_ip_cache_action(cx);
                    }))
                    .into_any_element(),
                false,
            ))
            .when_some(flush_feedback, |col, msg| {
                col.child(
                    div()
                        .px_5()
                        .pb_3()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(msg),
                )
            })
            .into_any_element()
    }

    pub(crate) fn flush_fake_ip_cache_action(&mut self, cx: &mut Context<Self>) {
        if !fake_ip_flush_ui(
            &self.snapshot,
            self.settings.fake_ip_flush_pending,
            self.settings_busy(),
        )
        .enabled
        {
            return;
        }
        self.settings.fake_ip_flush_pending = true;
        self.settings.fake_ip_flush_message = None;
        self.apply_status(
            "正在清空 Fake-IP 缓存…".to_string(),
            NotificationLevel::Info,
            cx,
        );
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.flush_fake_ip_cache().await;
            let _ = this.update(cx, |this, cx| {
                this.settings.fake_ip_flush_pending = false;
                match result {
                    Ok(res) => {
                        let short_id: String = res.core_generation.chars().take(8).collect();
                        let msg = format!("Fake-IP 缓存已清空成功（内核实例 {short_id}）");
                        this.settings.fake_ip_flush_message = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Success, cx);
                    }
                    Err(err) => {
                        let msg = format!(
                            "清空 Fake-IP 缓存失败：{}",
                            err.message.chars().take(240).collect::<String>()
                        );
                        this.settings.fake_ip_flush_message = Some(msg.clone());
                        this.apply_status(msg, NotificationLevel::Error, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}
