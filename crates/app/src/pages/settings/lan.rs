use std::net::Ipv4Addr;
use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Icon, Sizable};
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;
use gpui_proxy_platform::lan_ipv4::{
    LanIpv4Discovery, discover_lan_ipv4, select_lan_ipv4_addresses,
};

use crate::components::primitives::pill;
use crate::state::AppView;
use crate::terminal_proxy::effective_mixed_port;
use crate::theme;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LanAddressState {
    pub(crate) addresses: Vec<Ipv4Addr>,
    pub(crate) loading: bool,
    pub(crate) error: Option<String>,
    pub(crate) request_seq: u64,
}

impl LanAddressState {
    pub(crate) fn begin_request(&mut self) -> u64 {
        self.request_seq = self.request_seq.wrapping_add(1);
        self.loading = true;
        self.error = None;
        self.request_seq
    }

    pub(crate) fn complete(
        &mut self,
        seq: u64,
        allow_lan: bool,
        result: Result<Vec<Ipv4Addr>, String>,
    ) -> bool {
        if seq != self.request_seq || !allow_lan {
            return false;
        }
        self.loading = false;
        match result {
            Ok(candidates) => {
                self.addresses = select_lan_ipv4_addresses(candidates);
                self.error = None;
            }
            Err(err) => {
                self.addresses.clear();
                self.error = Some(err);
            }
        }
        true
    }

    pub(crate) fn clear(&mut self) {
        self.request_seq = self.request_seq.wrapping_add(1);
        self.addresses.clear();
        self.loading = false;
        self.error = None;
    }
}

impl AppView {
    pub(crate) fn refresh_lan_addresses(&mut self, cx: &mut Context<Self>) {
        if !self.snapshot.settings.allow_lan {
            self.settings.lan.clear();
            cx.notify();
            return;
        }
        let seq = self.settings.lan.begin_request();
        let discovery: Arc<dyn LanIpv4Discovery> = Arc::clone(&self.settings.lan_discovery);
        cx.spawn(async move |this, cx| {
            let background = cx.background_executor().clone();
            let outcome = background
                .spawn(async move {
                    discover_lan_ipv4(discovery.as_ref()).map_err(|err| err.to_string())
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                let allow_lan = this.snapshot.settings.allow_lan;
                if this.settings.lan.complete(seq, allow_lan, outcome) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_lan_address_block(&self, cx: &mut Context<Self>) -> Div {
        let port = effective_mixed_port(&self.snapshot.settings);
        let lan = &self.settings.lan;

        let body: Div = if lan.loading && lan.addresses.is_empty() {
            div()
                .text_xs()
                .text_color(rgb(theme::colors().muted_text))
                .child("正在后台枚举本机局域网 IPv4 地址…")
        } else if !lan.addresses.is_empty() {
            h_flex()
                .flex_wrap()
                .gap_2()
                .children(lan.addresses.iter().map(|ip| {
                    pill(
                        format!("{ip}:{port}"),
                        theme::colors().cyan_soft,
                        theme::colors().cyan_text,
                    )
                }))
        } else if let Some(err) = &lan.error {
            div()
                .text_xs()
                .text_color(rgb(theme::colors().danger))
                .child(format!("局域网地址获取失败：{err}（可点击「刷新」重试）"))
        } else {
            div()
                .text_xs()
                .text_color(rgb(theme::colors().muted_text))
                .child("未发现可用的局域网 IPv4 地址（已排除回环 127.x、链路本地 169.254.x 等无效地址）")
        };

        v_flex()
            .w_full()
            .gap_2()
            .px_5()
            .py_3p5()
            .border_b_1()
            .border_color(rgb(theme::colors().border))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        v_flex()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_sm()
                                    .font_medium()
                                    .text_color(rgb(theme::colors().text))
                                    .child("局域网 IPv4 地址与端口"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(format!(
                                        "已开启允许局域网连接，端口 {port} · 仅展示本机非回环/非链路本地 IPv4"
                                    )),
                            ),
                    )
                    .child(
                        Button::new("refresh-lan-addresses")
                            .ghost()
                            .small()
                            .h_8()
                            .label(if lan.loading { "刷新中…" } else { "刷新" })
                            .icon(Icon::new(IconName::RefreshCw).size_4())
                            .loading(lan.loading)
                            .disabled(lan.loading)
                            .accessibility_label("刷新本机局域网 IPv4 地址")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.refresh_lan_addresses(cx);
                            })),
                    ),
            )
            .child(body)
    }
}

pub(crate) fn silent_start_status_hint(
    settings: &gpui_proxy_app_service::SettingsSnapshot,
) -> String {
    if settings.silent_start_to_tray {
        if settings.auto_launch {
            "开机自启已开启：重启后将隐藏主窗口直接进入系统托盘".to_owned()
        } else {
            "偏好已开启，但开机自启当前未开启；开启开机自启后生效".to_owned()
        }
    } else if settings.auto_launch {
        "开机自启将正常打开主窗口；开启后自启会直接进入托盘".to_owned()
    } else {
        "开启后，下次开机自启时隐藏主窗口并驻留系统托盘（默认关闭）".to_owned()
    }
}

impl AppView {
    pub(crate) fn set_silent_start_to_tray_preference(
        &mut self,
        enabled: bool,
        cx: &mut Context<Self>,
    ) {
        use crate::state::busy::BusyOp;
        if self.busy.ops.contains(&BusyOp::AutoLaunch) {
            return;
        }
        self.busy.ops.insert(BusyOp::AutoLaunch);
        self.shell.status = if enabled {
            "正在开启开机静默启动并同步自启注册命令…".to_owned()
        } else {
            "正在关闭开机静默启动并恢复自启注册命令…".to_owned()
        };
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_silent_start_to_tray(enabled).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::AutoLaunch);
                match result {
                    Ok(settings) if settings.silent_start_to_tray == enabled => {
                        let message = silent_start_status_hint(&settings);
                        this.apply_status(message, NotificationLevel::Success, cx);
                    }
                    Ok(settings) => {
                        let actual = settings.silent_start_to_tray;
                        this.apply_status(
                            format!(
                                "开机静默启动设置回读与目标不一致（实际为{}）",
                                if actual { "开启" } else { "关闭" }
                            ),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                    Err(err) => {
                        this.apply_status(
                            format!("设置开机静默启动失败：{}", err.message),
                            NotificationLevel::Error,
                            cx,
                        );
                    }
                }
                this.refresh_auto_launch_live(cx);
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::{LanAddressState, silent_start_status_hint};
    use gpui_proxy_app_service::SettingsSnapshot;
    use std::net::Ipv4Addr;

    #[test]
    fn lan_state_ignores_stale_or_disabled_completions_and_filters_results() {
        let mut state = LanAddressState::default();
        let seq1 = state.begin_request();
        let seq2 = state.begin_request();
        assert_eq!(seq2, seq1.wrapping_add(1));
        assert!(state.loading);
        assert!(!state.complete(seq1, true, Ok(vec![Ipv4Addr::new(192, 168, 1, 2)])));
        assert!(state.loading && state.addresses.is_empty());

        assert!(!state.complete(seq2, false, Ok(vec![Ipv4Addr::new(192, 168, 1, 2)])));
        assert!(state.loading);

        let seq3 = state.begin_request();
        assert!(state.complete(
            seq3,
            true,
            Ok(vec![
                Ipv4Addr::new(127, 0, 0, 1),
                Ipv4Addr::new(192, 168, 1, 9),
                Ipv4Addr::new(192, 168, 1, 9),
                Ipv4Addr::new(169, 254, 1, 1),
            ]),
        ));
        assert!(!state.loading && state.error.is_none());
        assert_eq!(state.addresses, vec![Ipv4Addr::new(192, 168, 1, 9)]);

        let seq4 = state.begin_request();
        assert!(state.complete(seq4, true, Err("adapter error".to_owned())));
        assert!(state.addresses.is_empty() && !state.loading);
        assert_eq!(state.error.as_deref(), Some("adapter error"));

        let seq5 = state.begin_request();
        state.clear();
        assert!(!state.loading && state.addresses.is_empty());
        assert!(!state.complete(seq5, true, Ok(vec![Ipv4Addr::new(10, 0, 0, 2)])));
    }

    #[test]
    fn silent_start_hint_is_truthful_about_auto_launch_state() {
        let mut s = SettingsSnapshot::default();
        assert!(silent_start_status_hint(&s).contains("默认关闭"));
        s.silent_start_to_tray = true;
        assert!(silent_start_status_hint(&s).contains("开机自启当前未开启"));
        s.auto_launch = true;
        assert!(silent_start_status_hint(&s).contains("直接进入系统托盘"));
        s.silent_start_to_tray = false;
        assert!(silent_start_status_hint(&s).contains("正常打开主窗口"));
    }
}
