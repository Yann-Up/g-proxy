use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::*;
use gpui_proxy_app_service::{NotificationLevel, SettingsSnapshot};

use crate::state::AppView;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalShell {
    PowerShell,
    Cmd,
    Bash,
}

impl TerminalShell {
    pub(crate) const ALL: [Self; 3] = [Self::PowerShell, Self::Cmd, Self::Bash];

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::PowerShell => "PowerShell",
            Self::Cmd => "CMD",
            Self::Bash => "Bash",
        }
    }
}

pub(crate) fn effective_mixed_port(settings: &SettingsSnapshot) -> u16 {
    settings
        .actual_mixed_port
        .filter(|port| *port != 0)
        .unwrap_or(settings.mixed_port)
}

pub(crate) fn terminal_proxy_command(
    shell: TerminalShell,
    port: u16,
) -> Result<String, &'static str> {
    if port == 0 {
        return Err("混合代理端口无效，无法生成终端代理命令");
    }
    let url = format!("http://127.0.0.1:{port}");
    let command = match shell {
        TerminalShell::PowerShell => {
            format!(
                "$env:HTTP_PROXY=\"{url}\"; $env:HTTPS_PROXY=\"{url}\"; $env:ALL_PROXY=\"{url}\""
            )
        }
        TerminalShell::Cmd => {
            format!(
                "set \"HTTP_PROXY={url}\" && set \"HTTPS_PROXY={url}\" && set \"ALL_PROXY={url}\""
            )
        }
        TerminalShell::Bash => {
            format!("export HTTP_PROXY=\"{url}\" HTTPS_PROXY=\"{url}\" ALL_PROXY=\"{url}\"")
        }
    };
    Ok(command)
}

pub(crate) fn write_terminal_command_to_clipboard(
    shell: TerminalShell,
    port: u16,
    write_clipboard: &mut dyn FnMut(String),
) -> Result<String, &'static str> {
    let command = terminal_proxy_command(shell, port)?;
    write_clipboard(command.clone());
    Ok(command)
}

impl AppView {
    pub(crate) fn render_terminal_command_row(&self, cx: &mut Context<Self>) -> Div {
        let port = effective_mixed_port(&self.snapshot.settings);
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_4()
            .px_5()
            .py_3p5()
            .border_b_1()
            .border_color(rgb(crate::theme::colors().border))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_0p5()
                    .child(
                        div()
                            .text_sm()
                            .font_medium()
                            .text_color(rgb(crate::theme::colors().text))
                            .child("复制终端代理命令"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(crate::theme::colors().muted_text))
                            .child(format!(
                                "当前回环混合端口 {port} · 仅包含 127.0.0.1 代理环境变量，不含控制器密钥"
                            )),
                    ),
            )
            .child(
                h_flex().gap_2().children(TerminalShell::ALL.into_iter().map(|shell| {
                    Button::new(format!("copy-terminal-{}", shell.label()))
                        .secondary()
                        .small()
                        .h_9()
                        .px_3()
                        .label(shell.label())
                        .disabled(self.snapshot.phase != gpui_proxy_app_service::ActorPhase::Ready)
                        .accessibility_label(format!("复制 {} 终端代理命令到剪贴板", shell.label()))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.copy_terminal_proxy_command(shell, cx);
                        }))
                })),
            )
    }

    pub(crate) fn copy_terminal_proxy_command(
        &mut self,
        shell: TerminalShell,
        cx: &mut Context<Self>,
    ) {
        let port = effective_mixed_port(&self.snapshot.settings);
        let result = write_terminal_command_to_clipboard(shell, port, &mut |text| {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        });
        match result {
            Ok(_) => {
                self.apply_status(
                    format!(
                        "已复制 {} 终端代理命令到剪贴板（仅含 127.0.0.1:{port}）",
                        shell.label()
                    ),
                    NotificationLevel::Success,
                    cx,
                );
            }
            Err(err) => {
                self.apply_status(err.to_owned(), NotificationLevel::Error, cx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        TerminalShell, effective_mixed_port, terminal_proxy_command,
        write_terminal_command_to_clipboard,
    };
    use gpui_proxy_app_service::SettingsSnapshot;

    #[test]
    fn shell_specific_syntax_is_exact_and_valid_for_loopback() {
        assert_eq!(
            terminal_proxy_command(TerminalShell::PowerShell, 17890).unwrap(),
            "$env:HTTP_PROXY=\"http://127.0.0.1:17890\"; $env:HTTPS_PROXY=\"http://127.0.0.1:17890\"; $env:ALL_PROXY=\"http://127.0.0.1:17890\""
        );
        assert_eq!(
            terminal_proxy_command(TerminalShell::Cmd, 17890).unwrap(),
            "set \"HTTP_PROXY=http://127.0.0.1:17890\" && set \"HTTPS_PROXY=http://127.0.0.1:17890\" && set \"ALL_PROXY=http://127.0.0.1:17890\""
        );
        assert_eq!(
            terminal_proxy_command(TerminalShell::Bash, 17890).unwrap(),
            "export HTTP_PROXY=\"http://127.0.0.1:17890\" HTTPS_PROXY=\"http://127.0.0.1:17890\" ALL_PROXY=\"http://127.0.0.1:17890\""
        );
        assert!(terminal_proxy_command(TerminalShell::Bash, 0).is_err());
    }

    #[test]
    fn copied_clipboard_text_contains_only_loopback_proxy_and_never_secrets() {
        let secret = "superSecretControllerToken0123456789abcdef0123456789abcdef";
        let mut settings = SettingsSnapshot {
            mixed_port: 17891,
            controller_port: 19091,
            allow_lan: true,
            ..SettingsSnapshot::default()
        };
        settings.actual_mixed_port = Some(17892);
        let port = effective_mixed_port(&settings);
        assert_eq!(port, 17892);

        for shell in TerminalShell::ALL {
            let mut captured = Vec::new();
            let returned = write_terminal_command_to_clipboard(shell, port, &mut |text| {
                captured.push(text);
            })
            .unwrap();
            assert_eq!(captured.len(), 1);
            assert_eq!(captured[0], returned);
            assert!(!returned.contains(secret));
            assert!(!returned.contains("19091"));
            assert!(!returned.contains("192.168"));
            for token in returned.split_whitespace() {
                if token.contains("127.0.0.1") {
                    assert!(token.contains("http://127.0.0.1:17892"));
                }
            }
        }

        let fallback = SettingsSnapshot {
            actual_mixed_port: None,
            ..settings
        };
        assert_eq!(effective_mixed_port(&fallback), 17891);
    }
}
