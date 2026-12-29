use std::path::PathBuf;
use std::time::Duration;

use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::*;
use gpui_proxy_app_service::{
    AppPaths, DEFAULT_AGENT_NO_PROXY, NotificationLevel, SettingsSnapshot,
};

use crate::state::AppView;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalShell {
    PowerShell,
    Cmd,
    Bash,
    DotEnv,
}

impl TerminalShell {
    pub(crate) const ALL: [Self; 4] = [Self::PowerShell, Self::Cmd, Self::Bash, Self::DotEnv];

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::PowerShell => "PowerShell",
            Self::Cmd => "CMD",
            Self::Bash => "Bash",
            Self::DotEnv => ".env",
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
    let no_proxy = DEFAULT_AGENT_NO_PROXY;
    let command = match shell {
        TerminalShell::PowerShell => {
            format!(
                "$env:HTTP_PROXY=\"{url}\"; $env:HTTPS_PROXY=\"{url}\"; $env:ALL_PROXY=\"{url}\"; $env:NO_PROXY=\"{no_proxy}\""
            )
        }
        TerminalShell::Cmd => {
            format!(
                "set \"HTTP_PROXY={url}\" && set \"HTTPS_PROXY={url}\" && set \"ALL_PROXY={url}\" && set \"NO_PROXY={no_proxy}\""
            )
        }
        TerminalShell::Bash => {
            format!(
                "export HTTP_PROXY=\"{url}\" HTTPS_PROXY=\"{url}\" ALL_PROXY=\"{url}\" NO_PROXY=\"{no_proxy}\""
            )
        }
        TerminalShell::DotEnv => {
            format!("HTTP_PROXY={url}\nHTTPS_PROXY={url}\nALL_PROXY={url}\nNO_PROXY={no_proxy}")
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
    pub(crate) fn agent_status_file_path(&self) -> PathBuf {
        AppPaths::new(&self.lifecycle.app_home_dir).agent_status_json()
    }

    pub(crate) fn render_terminal_command_row(&self, cx: &mut Context<Self>) -> Div {
        let port = effective_mixed_port(&self.snapshot.settings);
        let agent_status_path = self.agent_status_file_path();
        let status_path_copied = self.shell.copied_agent_status_seq.is_some();
        v_flex()
            .w_full()
            .border_b_1()
            .border_color(rgb(crate::theme::colors().border))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .px_5()
                    .py_3p5()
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
                                        "当前回环混合端口 {port} · 含本地 NO_PROXY（适配 MCP/Ollama），不含控制器密钥"
                                    )),
                            ),
                    )
                    .child(
                        h_flex().gap_2().children(TerminalShell::ALL.into_iter().map(|shell| {
                            let copied = matches!(
                                self.shell.copied_terminal_shell,
                                Some((copied_shell, _)) if copied_shell == shell
                            );
                            Button::new(format!("copy-terminal-{}", shell.label()))
                                .secondary()
                                .small()
                                .h_9()
                                .px_3()
                                .label(if copied { "已复制" } else { shell.label() })
                                .disabled(
                                    self.snapshot.phase
                                        != gpui_proxy_app_service::ActorPhase::Ready,
                                )
                                .accessibility_label(format!(
                                    "复制 {} 终端代理命令到剪贴板",
                                    shell.label()
                                ))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.copy_terminal_proxy_command(shell, cx);
                                }))
                        })),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .px_5()
                    .pb_3p5()
                    .pt_0()
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(rgb(crate::theme::colors().muted_text))
                                    .child("AI Agent 只读状态文件（不含密钥，供脚本或终端 Agent 读取端口与模式）"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(crate::theme::colors().dim_text))
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .child(agent_status_path.display().to_string()),
                            ),
                    )
                    .child(
                        Button::new("copy-agent-status-path")
                            .ghost()
                            .small()
                            .h_8()
                            .px_3()
                            .label(if status_path_copied {
                                "已复制路径"
                            } else {
                                "复制路径"
                            })
                            .accessibility_label("复制只读状态文件 agent-status.json 的本地路径")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.copy_agent_status_path(cx);
                            })),
                    ),
            )
    }

    pub(crate) fn copy_agent_status_path(&mut self, cx: &mut Context<Self>) {
        let path = self.agent_status_file_path().display().to_string();
        cx.write_to_clipboard(ClipboardItem::new_string(path));
        self.shell.copied_terminal_seq = self.shell.copied_terminal_seq.wrapping_add(1);
        let seq = self.shell.copied_terminal_seq;
        self.shell.copied_agent_status_seq = Some(seq);
        self.apply_status(
            "已复制 agent-status.json 路径到剪贴板（只读脱敏文件，不含密钥）".to_owned(),
            NotificationLevel::Success,
            cx,
        );
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(1800))
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.shell.copied_agent_status_seq == Some(seq) {
                    this.shell.copied_agent_status_seq = None;
                    cx.notify();
                }
            });
        })
        .detach();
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
                let message = format!(
                    "已复制 {} 代理环境变量到剪贴板（127.0.0.1:{port} + 本地 NO_PROXY）",
                    shell.label()
                );
                self.shell.copied_terminal_seq = self.shell.copied_terminal_seq.wrapping_add(1);
                let seq = self.shell.copied_terminal_seq;
                self.shell.copied_terminal_shell = Some((shell, seq));
                self.apply_status(message, NotificationLevel::Success, cx);
                cx.spawn(async move |this, cx| {
                    cx.background_executor()
                        .timer(Duration::from_millis(1800))
                        .await;
                    let _ = this.update(cx, |this, cx| {
                        if matches!(
                            this.shell.copied_terminal_shell,
                            Some((_, current_seq)) if current_seq == seq
                        ) {
                            this.shell.copied_terminal_shell = None;
                            cx.notify();
                        }
                    });
                })
                .detach();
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
    use gpui_proxy_app_service::{DEFAULT_AGENT_NO_PROXY, SettingsSnapshot};

    #[test]
    fn shell_specific_syntax_is_exact_and_valid_for_loopback() {
        assert_eq!(
            terminal_proxy_command(TerminalShell::PowerShell, 17890).unwrap(),
            "$env:HTTP_PROXY=\"http://127.0.0.1:17890\"; $env:HTTPS_PROXY=\"http://127.0.0.1:17890\"; $env:ALL_PROXY=\"http://127.0.0.1:17890\"; $env:NO_PROXY=\"localhost,127.0.0.1,::1\""
        );
        assert_eq!(
            terminal_proxy_command(TerminalShell::Cmd, 17890).unwrap(),
            "set \"HTTP_PROXY=http://127.0.0.1:17890\" && set \"HTTPS_PROXY=http://127.0.0.1:17890\" && set \"ALL_PROXY=http://127.0.0.1:17890\" && set \"NO_PROXY=localhost,127.0.0.1,::1\""
        );
        assert_eq!(
            terminal_proxy_command(TerminalShell::Bash, 17890).unwrap(),
            "export HTTP_PROXY=\"http://127.0.0.1:17890\" HTTPS_PROXY=\"http://127.0.0.1:17890\" ALL_PROXY=\"http://127.0.0.1:17890\" NO_PROXY=\"localhost,127.0.0.1,::1\""
        );
        assert_eq!(
            terminal_proxy_command(TerminalShell::DotEnv, 17890).unwrap(),
            "HTTP_PROXY=http://127.0.0.1:17890\nHTTPS_PROXY=http://127.0.0.1:17890\nALL_PROXY=http://127.0.0.1:17890\nNO_PROXY=localhost,127.0.0.1,::1"
        );
        assert!(terminal_proxy_command(TerminalShell::Bash, 0).is_err());
        assert!(terminal_proxy_command(TerminalShell::DotEnv, 0).is_err());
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
            assert!(returned.contains(DEFAULT_AGENT_NO_PROXY));
            assert!(!returned.contains(secret));
            assert!(!returned.contains("19091"));
            assert!(!returned.contains("192.168"));
            for token in returned.split_whitespace() {
                if token.contains("127.0.0.1") {
                    assert!(
                        token.contains("http://127.0.0.1:17892")
                            || token.contains(DEFAULT_AGENT_NO_PROXY),
                        "unexpected loopback token: {token}"
                    );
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
