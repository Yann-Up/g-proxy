use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Icon, Selectable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::theme;

use crate::pages::connections::model::format_rate;
use crate::state::AppView;
use crate::state::Page;
use crate::state::formatting::mode_label;

impl AppView {
    pub(crate) fn navigate(&mut self, page: Page, cx: &mut Context<Self>) {
        let previous = self.shell.page;
        self.shell.page = page;
        self.shell.status = format!("已打开{}页面", page.title());
        self.shell.status_level = NotificationLevel::Info;
        if previous != page {
            self.handle_page_transition(previous, page, cx);
        }
        if page == Page::Settings {
            self.refresh_auto_launch_live(cx);
            self.open_uwp_loopback_once(cx);
        }
        cx.notify();
    }

    pub(crate) fn render_navigation(&self, cx: &mut Context<Self>) -> AnyElement {
        let running = self.snapshot.core.is_running();
        let stats = &self.connections.traffic_stats_cache;
        let collapsed = self.shell.sidebar_collapsed;

        let sidebar = v_flex()
            .w(px(if collapsed { 64. } else { 212. }))
            .h_full()
            .flex_shrink_0()
            .justify_between()
            .bg(linear_gradient(
                180.,
                linear_color_stop(rgb(theme::colors().sidebar_bg), 0.),
                linear_color_stop(rgb(theme::colors().sidebar_gradient_end), 1.),
            ))
            .border_r_1()
            .border_color(rgb(theme::colors().border))
            .p_3()
            .gap_3()
            .child(
                v_flex().w_full().gap_1().children(
                    Page::ALL
                        .into_iter()
                        .map(|page| self.navigation_item(page, cx).into_any_element()),
                ),
            );

        if collapsed {
            return sidebar
                .child(
                    div()
                        .flex()
                        .w_full()
                        .items_center()
                        .justify_center()
                        .h(px(40.))
                        .rounded_xl()
                        .border_1()
                        .border_color(rgb(theme::colors().border))
                        .bg(rgb(theme::colors().surface_subtle))
                        .child(
                            Icon::new(IconName::Radio)
                                .size_4()
                                .text_color(rgb(if running {
                                    theme::colors().accent_bright
                                } else {
                                    theme::colors().dim_text
                                })),
                        ),
                )
                .into_any_element();
        }

        sidebar
            .child(
                v_flex()
                    .w_full()
                    .gap_2p5()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::colors().border))
                    .bg(rgb(theme::colors().surface_subtle))
                    .p_3()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(Icon::new(IconName::Radio).size_3p5().text_color(rgb(
                                        if running {
                                            theme::colors().accent_bright
                                        } else {
                                            theme::colors().dim_text
                                        },
                                    )))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_semibold()
                                            .text_color(rgb(theme::colors().text))
                                            .child(format!(
                                                "{}模式",
                                                mode_label(self.snapshot.settings.mode)
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().dim_text))
                                    .child(format!("v{}", env!("CARGO_PKG_VERSION"))),
                            ),
                    )
                    .child(div().w_full().h(px(1.)).bg(rgb(theme::colors().border)))
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        Icon::new(IconName::ArrowUp)
                                            .size_3()
                                            .text_color(rgb(theme::colors().accent_bright)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(rgb(theme::colors().accent_text))
                                            .child(format_rate(stats.current_up)),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        Icon::new(IconName::ArrowDown)
                                            .size_3()
                                            .text_color(rgb(theme::colors().cyan)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(rgb(theme::colors().cyan_text))
                                            .child(format_rate(stats.current_down)),
                                    ),
                            ),
                    ),
            )
            .into_any_element()
    }

    pub(crate) fn navigation_item(&self, page: Page, cx: &mut Context<Self>) -> Button {
        let selected = self.shell.page == page;
        let collapsed = self.shell.sidebar_collapsed;
        let show_update_dot = page == Page::Settings && self.has_unignored_app_update();
        let mut button = Button::new(("nav", page as usize))
            .custom(
                ButtonCustomVariant::new(cx)
                    .color(if selected {
                        rgb(theme::colors().nav_active).into()
                    } else {
                        rgba(theme::colors().transparent).into()
                    })
                    .foreground(
                        rgb(if selected {
                            theme::colors().text
                        } else {
                            theme::colors().muted_text
                        })
                        .into(),
                    )
                    .hover(
                        rgb(if selected {
                            theme::colors().nav_active
                        } else {
                            theme::colors().nav_hover
                        })
                        .into(),
                    )
                    .active(rgb(theme::colors().nav_active).into()),
            )
            .selected(selected)
            .aria_selected(selected)
            .accessibility_label(format!("打开{}页面", page.title()))
            .rounded_xl()
            .border_1()
            .border_color(if selected {
                rgba(theme::colors().cyan_border)
            } else {
                rgba(theme::colors().transparent)
            })
            .h(px(40.))
            .w_full()
            .on_click(cx.listener(move |this, _, _, cx| this.navigate(page, cx)));

        if collapsed {
            button =
                button
                    .tooltip(page.title())
                    .child(Icon::new(page.icon()).size_4().text_color(rgb(if selected {
                        theme::colors().cyan
                    } else {
                        theme::colors().muted_text
                    })));
        } else {
            button = button.px_2p5().child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2p5()
                    .child(
                        div()
                            .w(px(3.))
                            .h(px(18.))
                            .rounded_full()
                            .bg(if selected {
                                rgb(theme::colors().cyan)
                            } else {
                                rgb(theme::colors().icon_shadow)
                            })
                            .opacity(if selected { 1.0 } else { 0.0 }),
                    )
                    .child(Icon::new(page.icon()).size_4().text_color(rgb(if selected {
                        theme::colors().cyan
                    } else {
                        theme::colors().muted_text
                    })))
                    .child(
                        div()
                            .flex_1()
                            .text_sm()
                            .font_medium()
                            .text_color(rgb(if selected {
                                theme::colors().text
                            } else {
                                theme::colors().nav_text
                            }))
                            .child(page.title()),
                    )
                    .when(show_update_dot, |row| {
                        row.child(
                            div()
                                .w(px(7.))
                                .h(px(7.))
                                .rounded_full()
                                .bg(rgb(theme::colors().cyan)),
                        )
                    }),
            );
        }
        if page == Page::Proxies {
            button.track_focus(&self.shell.nav_focus)
        } else {
            button
        }
    }
}
