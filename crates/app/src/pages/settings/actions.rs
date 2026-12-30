use gpui_kit::*;
use gpui_proxy_app_service::{NotificationLevel, SettingsPatch};

use crate::state::AppView;
use crate::state::SettingsPatchOrigin;
use crate::state::busy::BusyOp;
use crate::state::formatting::validate_delay_timeout_ms;
use crate::state::formatting::validate_http_url;
use crate::state::formatting::validate_port;
use crate::state::resolve_settings_save;

impl AppView {
    pub(crate) fn set_ui_language(
        &mut self,
        language: crate::i18n::UiLanguage,
        cx: &mut Context<Self>,
    ) {
        if crate::i18n::current_language() == language {
            return;
        }
        crate::i18n::set_language(language);
        let lang_path = crate::i18n::language_path_for_root(&self.lifecycle.app_home_dir);
        let save_res = crate::i18n::save_language(&lang_path, language);
        self.tray.update_state(
            &self.snapshot,
            self.busy.ops.contains(&BusyOp::Core),
            self.busy.ops.contains(&BusyOp::Sysproxy),
            self.busy.ops.contains(&BusyOp::TunSwitch),
        );
        match save_res {
            Ok(()) => self.apply_status(
                match language {
                    crate::i18n::UiLanguage::ZhCn => "界面语言已切换为简体中文".to_owned(),
                    crate::i18n::UiLanguage::EnUs => {
                        "Interface language switched to English".to_owned()
                    }
                },
                NotificationLevel::Success,
                cx,
            ),
            Err(err) => self.apply_status(err, NotificationLevel::Warning, cx),
        }
    }

    pub(crate) fn apply_test_url_preset(
        &mut self,
        label: &str,
        url: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.settings.test_url_input.update(cx, |input, cx| {
            input.set_value(url.to_owned(), window, cx);
        });
        self.settings.settings_dirty = true;
        self.settings.settings_edit_seq = self.settings.settings_edit_seq.wrapping_add(1);
        self.settings.settings_error = None;
        self.apply_status(
            format!("已填入「{label}」测速地址，点击「保存设置」后生效"),
            NotificationLevel::Info,
            cx,
        );
    }

    pub(crate) fn apply_test_timeout_preset(
        &mut self,
        timeout_ms: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.settings.test_timeout_input.update(cx, |input, cx| {
            input.set_value(timeout_ms.to_string(), window, cx);
        });
        self.settings.settings_dirty = true;
        self.settings.settings_edit_seq = self.settings.settings_edit_seq.wrapping_add(1);
        self.settings.settings_error = None;
        self.apply_status(
            format!("已填入测速超时 {timeout_ms} ms，点击「保存设置」后生效"),
            NotificationLevel::Info,
            cx,
        );
    }

    pub(crate) fn update_settings_patch(
        &mut self,
        patch: SettingsPatch,
        origin: SettingsPatchOrigin,
        cx: &mut Context<Self>,
    ) {
        if self.settings_busy() {
            return;
        }
        self.busy.ops.insert(BusyOp::Settings);
        let submitted_seq = match origin {
            SettingsPatchOrigin::Form => Some(self.settings.settings_edit_seq),
            SettingsPatchOrigin::Preference => None,
        };
        match origin {
            SettingsPatchOrigin::Form => self.settings.settings_error = None,
            SettingsPatchOrigin::Preference => self.shell.action_error = None,
        }
        self.shell.status = "正在校验并保存设置…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();

        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.update_settings(patch).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::Settings);
                match result {
                    Ok(settings) => {
                        let resolution = resolve_settings_save(
                            origin,
                            submitted_seq,
                            this.settings.settings_edit_seq,
                            this.settings.settings_dirty,
                        );
                        this.settings.settings_dirty = resolution.next_dirty;
                        if resolution.sync_inputs {
                            this.settings.settings_error = None;
                            this.sync_settings_inputs_from(&settings, cx);
                        }
                        let status_text = if origin == SettingsPatchOrigin::Form
                            && resolution.sync_inputs
                        {
                            if this.snapshot.core.is_running() {
                                "设置已保存，候选事务已提交生效".to_owned()
                            } else {
                                "设置已保存，将在下次启动内核时生效（当前内核未运行）".to_owned()
                            }
                        } else {
                            resolution.status.to_owned()
                        };
                        this.apply_status(status_text, resolution.level, cx);
                    }
                    Err(err) => {
                        let message = format!("保存设置失败：{}", err.message);
                        match origin {
                            SettingsPatchOrigin::Form => {
                                this.settings.settings_error = Some(message.clone())
                            }
                            SettingsPatchOrigin::Preference => {
                                this.shell.action_error = Some(message.clone())
                            }
                        }
                        this.apply_status(message, NotificationLevel::Error, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn settings_busy(&self) -> bool {
        self.busy.ops.contains(&BusyOp::Settings)
            || self.snapshot.busy.active.as_ref().is_some_and(|active| {
                matches!(
                    active.kind,
                    gpui_proxy_app_service::CommandKind::UpdateSettings
                )
            })
    }

    pub(crate) fn submit_settings_form(&mut self, cx: &mut Context<Self>) {
        if self.settings_busy() {
            return;
        }
        let mixed_raw = self.settings.mixed_port_input.read(cx).value().to_string();
        let controller_raw = self
            .settings
            .controller_port_input
            .read(cx)
            .value()
            .to_string();
        let test_url = self
            .settings
            .test_url_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let test_timeout_raw = self
            .settings
            .test_timeout_input
            .read(cx)
            .value()
            .to_string();
        let bypass = self
            .settings
            .bypass_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let filter_raw = self
            .settings
            .fake_ip_filter_input
            .read(cx)
            .value()
            .to_string();
        let dns_raw = self
            .settings
            .upstream_dns_input
            .read(cx)
            .value()
            .to_string();

        let mixed_port = match validate_port(&mixed_raw) {
            Ok(port) => port,
            Err(err) => {
                self.settings_form_error(format!("混合代理端口：{err}"), cx);
                return;
            }
        };
        let controller_port = match validate_port(&controller_raw) {
            Ok(port) => port,
            Err(err) => {
                self.settings_form_error(format!("控制器端口：{err}"), cx);
                return;
            }
        };
        if mixed_port == controller_port {
            self.settings_form_error("混合代理端口与外部控制器端口不能相同".to_owned(), cx);
            return;
        }
        if test_url.is_empty() || validate_http_url(&test_url).is_err() {
            self.settings_form_error(
                "延迟测试 URL 必须是有效的 http:// 或 https:// 地址".to_owned(),
                cx,
            );
            return;
        }
        let test_timeout_ms = match validate_delay_timeout_ms(&test_timeout_raw) {
            Ok(ms) => ms,
            Err(err) => {
                self.settings_form_error(format!("延迟测试超时：{err}"), cx);
                return;
            }
        };
        if bypass.is_empty() {
            self.settings_form_error("系统代理绕过列表不能为空".to_owned(), cx);
            return;
        }

        let custom_filter = match crate::pages::settings::tun_dns::parse_tun_dns_lines(
            &filter_raw,
            gpui_proxy_app_service::MAX_FAKE_IP_FILTER_APPEND,
            crate::pages::settings::tun_dns::MAX_FILTER_ENTRY_BYTES,
        ) {
            Ok(list) => list,
            Err(msg) => {
                self.settings_form_error(format!("自定义 Fake-IP 过滤列表：{msg}"), cx);
                return;
            }
        };
        let upstream_dns = match crate::pages::settings::tun_dns::parse_tun_dns_lines(
            &dns_raw,
            gpui_proxy_app_service::MAX_UPSTREAM_DNS,
            crate::pages::settings::tun_dns::MAX_DNS_ENTRY_BYTES,
        ) {
            Ok(list) => list,
            Err(msg) => {
                self.settings_form_error(format!("上游 DNS 列表：{msg}"), cx);
                return;
            }
        };

        self.update_settings_patch(
            SettingsPatch {
                mixed_port: Some(mixed_port),
                controller_port: Some(controller_port),
                test_url: Some(test_url),
                test_timeout_ms: Some(test_timeout_ms),
                system_proxy_bypass: Some(bypass),
                custom_fake_ip_filter: Some(custom_filter),
                upstream_dns: Some(upstream_dns),
                ..Default::default()
            },
            SettingsPatchOrigin::Form,
            cx,
        );
    }

    pub(crate) fn settings_form_error(&mut self, message: String, cx: &mut Context<Self>) {
        self.settings.settings_error = Some(message.clone());
        self.apply_status(message, NotificationLevel::Error, cx);
    }

    pub(crate) fn set_auto_launch_preference(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.busy.ops.contains(&BusyOp::AutoLaunch) {
            return;
        }
        self.busy.ops.insert(BusyOp::AutoLaunch);
        self.shell.status = "正在写入并回读验证开机自启设置…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_auto_launch(enabled).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::AutoLaunch);
                match result {
                    Ok(status) if status.enabled == enabled && status.entry_present == enabled => {
                        this.apply_status(
                            format!(
                                "开机自启已{}（Run 项实时回读一致）",
                                if enabled { "开启" } else { "关闭" }
                            ),
                            NotificationLevel::Success,
                            cx,
                        );
                    }
                    Ok(_) => {
                        this.apply_status(
                            "开机自启状态实时回读与目标不一致，请检查安全软件拦截或外部篡改"
                                .to_owned(),
                            NotificationLevel::Warning,
                            cx,
                        );
                    }
                    Err(err) => this.apply_status(
                        format!("设置开机自启失败：{}", err.message),
                        NotificationLevel::Error,
                        cx,
                    ),
                }
                this.refresh_auto_launch_live(cx);
            });
        })
        .detach();
    }

    pub(crate) fn set_deep_link_registration_preference(
        &mut self,
        enabled: bool,
        cx: &mut Context<Self>,
    ) {
        if self.busy.ops.contains(&BusyOp::DeepLinkRegistration) {
            return;
        }
        self.busy.ops.insert(BusyOp::DeepLinkRegistration);
        self.shell.status = "正在更新 clash:// 协议注册并回读…".to_owned();
        self.shell.status_level = NotificationLevel::Info;
        cx.notify();
        let actor = self.actor.clone();
        cx.spawn(async move |this, cx| {
            let result = actor.set_deep_link_registration(enabled).await;
            let _ = this.update(cx, |this, cx| {
                this.busy.ops.remove(&BusyOp::DeepLinkRegistration);
                match result {
                    Ok(status) if status.registered == enabled => this.apply_status(
                        if enabled {
                            "clash:// 深链协议注册完成，外部导入仍需确认".to_owned()
                        } else {
                            "clash:// 深链协议注册已移除".to_owned()
                        },
                        NotificationLevel::Success,
                        cx,
                    ),
                    Ok(_) => this.apply_status(
                        "深链协议注册回读与目标不一致".to_owned(),
                        NotificationLevel::Warning,
                        cx,
                    ),
                    Err(err) => this.apply_status(
                        format!("更新深链协议注册失败：{}", err.message),
                        NotificationLevel::Error,
                        cx,
                    ),
                }
            });
        })
        .detach();
    }
}
