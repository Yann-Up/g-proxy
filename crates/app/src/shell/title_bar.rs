use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Icon, Sizable, TitleBar};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::pages::settings::core_resources::app_update_source_label;
use crate::theme;

use crate::state::{AppView, Page};

pub(crate) const GITHUB_REPO_URL: &str = "https://github.com/yann-up/g-proxy";

pub(crate) fn app_logo() -> Arc<Image> {
    static LOGO: std::sync::OnceLock<Arc<Image>> = std::sync::OnceLock::new();
    LOGO.get_or_init(|| {
        Arc::new(Image::from_bytes(
            ImageFormat::Png,
            include_bytes!("../../assets/gpui-proxy-logo.png").to_vec(),
        ))
    })
    .clone()
}

impl AppView {
    pub(crate) fn select_theme_preset(
        &mut self,
        preset: theme::ThemePreset,
        cx: &mut Context<Self>,
    ) {
        self.shell.theme_preset = preset;
        self.shell.theme_menu_open = false;
        theme::apply_preset(preset, cx);
        let preset_path = self.shell.theme_preset_path.clone();
        cx.spawn(async move |_this, cx| {
            let bg = cx.background_executor();
            let result = bg
                .spawn(async move { theme::save_preset(&preset_path, preset) })
                .await;
            if let Err(err) = result {
                tracing::warn!(error = %err, "failed to persist theme preset");
            }
        })
        .detach();
        self.apply_status(
            format!("已切换主题：{}", preset.label()),
            NotificationLevel::Info,
            cx,
        );
    }

    pub(crate) fn on_theme_reloaded(&mut self, cx: &mut Context<Self>) {
        self.shell.theme_preset = theme::current_preset();
        cx.notify();
    }

    pub(crate) fn title_bar_icon_button(
        id: &'static str,
        icon: IconName,
        tooltip: impl Into<SharedString>,
        a11y_label: impl Into<SharedString>,
        active: bool,
        cx: &Context<Self>,
    ) -> Button {
        Button::new(id)
            .custom(
                ButtonCustomVariant::new(cx)
                    .color(if active {
                        rgb(theme::colors().nav_active).into()
                    } else {
                        rgba(theme::colors().transparent).into()
                    })
                    .foreground(
                        rgb(if active {
                            theme::colors().cyan
                        } else {
                            theme::colors().muted_text
                        })
                        .into(),
                    )
                    .hover(rgb(theme::colors().hover).into())
                    .active(rgb(theme::colors().nav_active).into()),
            )
            .xsmall()
            .w(px(30.))
            .h(px(24.))
            .rounded_md()
            .icon(Icon::new(icon).size_3p5())
            .tooltip(tooltip.into())
            .accessibility_label(a11y_label.into())
    }

    pub(crate) fn render_title_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        let weak = self.self_weak.clone();
        let sidebar_icon = if self.shell.sidebar_collapsed {
            IconName::PanelLeftOpen
        } else {
            IconName::PanelLeftClose
        };
        let sidebar_tooltip = if self.shell.sidebar_collapsed {
            crate::i18n::tr("展开侧边栏", "Expand sidebar")
        } else {
            crate::i18n::tr("折叠侧边栏", "Collapse sidebar")
        };
        let current_lang = crate::i18n::current_language();
        let next_lang = match current_lang {
            crate::i18n::UiLanguage::ZhCn => crate::i18n::UiLanguage::EnUs,
            crate::i18n::UiLanguage::EnUs => crate::i18n::UiLanguage::ZhCn,
        };
        let lang_tooltip = match next_lang {
            crate::i18n::UiLanguage::EnUs => "Switch to English",
            crate::i18n::UiLanguage::ZhCn => "切换为简体中文",
        };
        TitleBar::new()
            .bg(rgb(theme::colors().sidebar_bg))
            .border_color(rgb(theme::colors().border))
            .text_color(rgb(theme::colors().text))
            .on_close_window(move |_, window, app| {
                let should_close = weak
                    .update(app, |view, cx| view.handle_window_close_request(window, cx))
                    .unwrap_or(false);
                if should_close {
                    app.quit();
                }
            })
            .child(
                h_flex()
                    .pl_2()
                    .items_center()
                    .gap_2()
                    .child(img(app_logo()).size_4().rounded_md())
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::colors().text))
                            .child("GProxy"),
                    )
                    .child(
                        h_flex()
                            .id("titlebar-sidebar-toggle-group")
                            .ml_2()
                            .items_center()
                            .occlude()
                            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                                window.prevent_default();
                                cx.stop_propagation();
                            })
                            .child(
                                Self::title_bar_icon_button(
                                    "titlebar-sidebar-toggle",
                                    sidebar_icon,
                                    sidebar_tooltip,
                                    sidebar_tooltip,
                                    self.shell.sidebar_collapsed,
                                    cx,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.shell.sidebar_collapsed =
                                            !this.shell.sidebar_collapsed;
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .id("titlebar-actions")
                    .h_full()
                    .items_center()
                    .gap_1()
                    .occlude()
                    .on_mouse_down(MouseButton::Left, |_, window, cx| {
                        window.prevent_default();
                        cx.stop_propagation();
                    })
                    .child({
                        let checking =
                            self.shell.app_update_checking || self.snapshot.app_update.checking;
                        let has_update = self.has_unignored_app_update();
                        let popover_open = self.shell.app_update_popover_open;
                        let tooltip = if checking {
                            crate::i18n::tr("正在检查更新…", "Checking for updates…").to_owned()
                        } else if has_update {
                            match self.snapshot.app_update.latest.as_ref() {
                                Some(info) => format!("发现新版本 {}，点击查看升级", info.tag_name),
                                None => {
                                    crate::i18n::tr("发现新版本，点击查看升级", "Update available")
                                        .to_owned()
                                }
                            }
                        } else {
                            crate::i18n::tr("检查应用更新", "Check for updates").to_owned()
                        };
                        Self::title_bar_icon_button(
                            "titlebar-app-update",
                            IconName::CircleArrowUp,
                            tooltip.clone(),
                            tooltip,
                            checking || has_update || popover_open,
                            cx,
                        )
                        .loading(checking)
                        .accessibility_label("检查应用版本更新")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.shell.theme_menu_open = false;
                            if this.shell.app_update_popover_open {
                                this.shell.app_update_popover_open = false;
                            } else {
                                this.shell.app_update_popover_open = true;
                                this.check_app_update_now(cx);
                            }
                            cx.notify();
                        }))
                    })
                    .child(
                        Self::title_bar_icon_button(
                            "titlebar-github",
                            IconName::Github,
                            "打开 GitHub 项目主页",
                            "打开 GitHub 项目主页",
                            false,
                            cx,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.shell.theme_menu_open = false;
                            cx.open_url(GITHUB_REPO_URL);
                            cx.notify();
                        })),
                    )
                    .child(
                        Self::title_bar_icon_button(
                            "titlebar-theme",
                            IconName::Palette,
                            format!("切换主题（当前：{}）", self.shell.theme_preset.label()),
                            "切换外观主题",
                            self.shell.theme_menu_open,
                            cx,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.shell.app_update_popover_open = false;
                            this.shell.theme_menu_open = !this.shell.theme_menu_open;
                            cx.notify();
                        })),
                    )
                    .child(
                        Self::title_bar_icon_button(
                            "titlebar-language",
                            IconName::Languages,
                            lang_tooltip,
                            lang_tooltip,
                            false,
                            cx,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.set_ui_language(next_lang, cx);
                        })),
                    )
                    .child(
                        div()
                            .ml_1p5()
                            .mr_1()
                            .h(px(14.))
                            .w(px(1.))
                            .bg(rgb(theme::colors().border_strong)),
                    ),
            )
            .into_any_element()
    }

    pub(crate) fn render_theme_popover(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .id("theme-popover-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.shell.theme_menu_open = false;
                    cx.notify();
                }),
            )
            .child(
                v_flex()
                    .id("theme-popover-panel")
                    .absolute()
                    .top(px(40.))
                    .right(px(114.))
                    .w(px(220.))
                    .gap_1()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().border_strong))
                    .bg(rgb(theme::colors().surface_elevated))
                    .p_2()
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .px_2()
                            .py_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_semibold()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child("外观主题"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().dim_text))
                                    .child(self.shell.theme_preset.label()),
                            ),
                    )
                    .children(theme::ThemePreset::ALL.into_iter().map(|preset| {
                        let active = self.shell.theme_preset == preset;
                        let (swatch_bg, swatch_accent) = preset.swatch();
                        Button::new(("theme-preset", preset as usize))
                            .custom(
                                ButtonCustomVariant::new(cx)
                                    .color(if active {
                                        rgb(theme::colors().nav_active).into()
                                    } else {
                                        rgba(theme::colors().transparent).into()
                                    })
                                    .foreground(rgb(theme::colors().text).into())
                                    .hover(rgb(theme::colors().hover).into())
                                    .active(rgb(theme::colors().nav_active).into()),
                            )
                            .w_full()
                            .h(px(36.))
                            .px_2()
                            .rounded_lg()
                            .border_1()
                            .border_color(if active {
                                rgba(theme::colors().cyan_border)
                            } else {
                                rgba(theme::colors().transparent)
                            })
                            .accessibility_label(format!("切换到{}主题", preset.label()))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.select_theme_preset(preset, cx);
                            }))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_2p5()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .size_5()
                                                    .rounded_md()
                                                    .border_1()
                                                    .border_color(
                                                        rgb(theme::colors().border_strong),
                                                    )
                                                    .bg(rgb(swatch_bg))
                                                    .child(
                                                        div()
                                                            .size_2()
                                                            .rounded_full()
                                                            .bg(rgb(swatch_accent)),
                                                    ),
                                            )
                                            .child(
                                                h_flex()
                                                    .items_baseline()
                                                    .gap_1p5()
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .font_medium()
                                                            .text_color(rgb(theme::colors().text))
                                                            .child(preset.label()),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(rgb(
                                                                theme::colors().dim_text
                                                            ))
                                                            .child(preset.subtitle()),
                                                    ),
                                            ),
                                    )
                                    .when(active, |row| {
                                        row.child(
                                            Icon::new(IconName::Check)
                                                .size_3p5()
                                                .text_color(rgb(theme::colors().cyan)),
                                        )
                                    }),
                            )
                            .into_any_element()
                    })),
            )
            .into_any_element()
    }

    pub(crate) fn render_app_update_popover(&self, cx: &mut Context<Self>) -> AnyElement {
        let app_update = &self.snapshot.app_update;
        let checking = self.shell.app_update_checking || app_update.checking;
        let current_version = env!("CARGO_PKG_VERSION");
        let source_label = app_update_source_label(self.snapshot.settings.app_update_source);
        let latest = app_update.latest.as_ref();
        let error = app_update.last_error.as_deref().filter(|_| !checking);
        let has_unignored = self.has_unignored_app_update();

        let (icon_bg, icon_fg, header_icon) = if checking {
            (theme::colors().cyan_soft, theme::colors().cyan, None)
        } else if error.is_some() {
            (theme::colors().warning_soft, theme::colors().warning, None)
        } else if let Some(info) = latest {
            if info.has_update && has_unignored {
                (
                    theme::colors().cyan_soft,
                    theme::colors().cyan,
                    Some(IconName::CircleArrowUp),
                )
            } else {
                (
                    theme::colors().accent_soft,
                    theme::colors().accent_text,
                    Some(IconName::CircleCheck),
                )
            }
        } else {
            (
                theme::colors().surface_subtle,
                theme::colors().cyan,
                Some(IconName::CircleArrowUp),
            )
        };

        let title: String = if checking {
            crate::i18n::tr("正在检查更新…", "Checking for updates…").to_owned()
        } else if error.is_some() {
            crate::i18n::tr("检查更新失败", "Update check failed").to_owned()
        } else if let Some(info) = latest {
            if info.has_update && has_unignored {
                format!("发现新版本 {}", info.tag_name)
            } else if info.has_update {
                format!("新版本 {}（已忽略提醒）", info.tag_name)
            } else {
                crate::i18n::tr("当前已是最新版本", "You are on the latest version").to_owned()
            }
        } else {
            crate::i18n::tr("检查应用更新", "Check for updates").to_owned()
        };

        let header_icon_el = match header_icon {
            Some(icon_name) => Icon::new(icon_name)
                .size_3p5()
                .text_color(rgb(icon_fg))
                .into_any_element(),
            None => {
                let icon_name = if error.is_some() {
                    IconName::TriangleAlert
                } else {
                    IconName::LoaderCircle
                };
                let icon = Icon::new(icon_name)
                    .size_3p5()
                    .text_color(rgb(if error.is_some() {
                        theme::colors().warning
                    } else {
                        icon_fg
                    }));
                if error.is_none() {
                    icon.with_animation(
                        "app-update-header-spin",
                        Animation::new(std::time::Duration::from_millis(850)).repeat(),
                        |el, delta| el.transform(Transformation::rotate(percentage(delta))),
                    )
                    .into_any_element()
                } else {
                    icon.into_any_element()
                }
            }
        };

        let mut body = v_flex().w_full().gap_1p5();
        if checking {
            body = body
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().text))
                        .child(format!(
                            "当前版本 v{current_version} · 正在查询远端发布版本"
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(format!("更新源：{source_label}")),
                )
                .child(
                    div()
                        .w_full()
                        .h(px(3.))
                        .mt_1()
                        .rounded_full()
                        .overflow_hidden()
                        .bg(rgb(theme::colors().cyan_soft))
                        .child(
                            div()
                                .h_full()
                                .w(px(72.))
                                .rounded_full()
                                .bg(rgb(theme::colors().cyan))
                                .with_animation(
                                    "app-update-progress-slide",
                                    Animation::new(std::time::Duration::from_millis(1050)).repeat(),
                                    |bar, delta| bar.ml(px(224. * delta)),
                                ),
                        ),
                );
        } else if let Some(err) = error {
            if err.contains("404") {
                body = body.child(
                    div()
                        .w_full()
                        .rounded_md()
                        .bg(rgb(theme::colors().warning_soft))
                        .px_2p5()
                        .py_2()
                        .text_xs()
                        .text_color(rgb(theme::colors().warning))
                        .child(
                            "远端发布源返回 404：GitHub 仓库暂无 Release 或仓库地址不可访问。可在设置页切换更新源后重试。",
                        ),
                );
            }
            body = body.child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(err.to_owned()),
            );
        } else if let Some(info) = latest {
            let summary = if info.has_update && has_unignored {
                format!(
                    "当前 v{} → 最新 {} · 来源：{}",
                    info.current_version,
                    info.tag_name,
                    info.source.display_name()
                )
            } else {
                format!(
                    "当前版本 v{} · 来源：{}",
                    info.current_version,
                    info.source.display_name()
                )
            };
            body = body.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().text))
                    .child(summary),
            );
            if let Some(notes) = info
                .notes_excerpt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let excerpt: String = notes.chars().take(96).collect();
                body = body.child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(excerpt),
                );
            }
        } else {
            body = body
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().text))
                        .child(format!("当前版本 v{current_version} · 尚未检查远端版本")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(format!("更新源：{source_label}（仅手动触发，不自动下载）")),
                );
        }

        let mut actions = h_flex().w_full().items_center().justify_between().gap_2();
        if error.is_some() || latest.is_some() {
            let release_url = latest
                .map(|info| info.release_url.clone())
                .unwrap_or_else(|| format!("{GITHUB_REPO_URL}/releases"));
            actions = actions.child(
                Button::new("app-update-popover-open-release")
                    .ghost()
                    .xsmall()
                    .h(px(26.))
                    .label("打开发布页")
                    .accessibility_label("在浏览器打开发布页")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.shell.app_update_popover_open = false;
                        cx.open_url(&release_url);
                        cx.notify();
                    })),
            );
        } else {
            actions = actions.child(div());
        }

        let mut buttons = h_flex().items_center().gap_2();
        buttons = buttons.child(
            Button::new("app-update-popover-recheck")
                .secondary()
                .xsmall()
                .h(px(26.))
                .label(if checking {
                    "检查中…"
                } else {
                    "重新检查"
                })
                .loading(checking)
                .disabled(checking)
                .accessibility_label("重新检查应用更新")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.check_app_update_now(cx);
                })),
        );
        if !checking && latest.is_some_and(|info| info.has_update) {
            buttons = buttons.child(
                Button::new("app-update-popover-go-upgrade")
                    .primary()
                    .xsmall()
                    .h(px(26.))
                    .label("前往升级")
                    .accessibility_label("前往设置页下载安装新版本")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.shell.app_update_popover_open = false;
                        this.navigate(Page::Settings, cx);
                    })),
            );
        }
        actions = actions.child(buttons);

        div()
            .id("app-update-popover-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.shell.app_update_popover_open = false;
                    cx.notify();
                }),
            )
            .child(
                v_flex()
                    .id("app-update-popover-panel")
                    .absolute()
                    .top(px(40.))
                    .right(px(136.))
                    .w(px(312.))
                    .gap_2p5()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().border_strong))
                    .bg(rgb(theme::colors().surface_elevated))
                    .p_3()
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap_2p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size_6()
                                    .flex_shrink_0()
                                    .rounded_md()
                                    .bg(rgb(icon_bg))
                                    .child(header_icon_el),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_sm()
                                    .font_semibold()
                                    .text_color(rgb(theme::colors().text))
                                    .child(title),
                            )
                            .child(
                                Button::new("app-update-popover-close")
                                    .ghost()
                                    .xsmall()
                                    .w(px(22.))
                                    .h(px(22.))
                                    .icon(Icon::new(IconName::X).size_3p5())
                                    .accessibility_label("关闭更新提示")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.shell.app_update_popover_open = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(body)
                    .child(actions),
            )
            .into_any_element()
    }
}
