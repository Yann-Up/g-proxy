use std::sync::Arc;

use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Icon, Sizable, TitleBar};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::theme;

use crate::state::AppView;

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
}
