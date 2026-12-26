use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::Icon;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::theme;

pub(crate) fn card() -> Div {
    div()
        .rounded_xl()
        .border_1()
        .border_color(rgb(theme::colors().border))
        .bg(rgb(theme::colors().surface))
        .shadow_md()
}

pub(crate) fn dot(color: u32) -> Div {
    div().size_2().flex_shrink_0().rounded_full().bg(rgb(color))
}

pub(crate) fn pill(text: impl Into<SharedString>, background: u32, foreground: u32) -> Div {
    let text = text.into();
    div()
        .h_flex()
        .flex_shrink_0()
        .items_center()
        .rounded_full()
        .border_1()
        .border_color(rgba(theme::colors().border_subtle))
        .bg(rgb(background))
        .px_2p5()
        .py_1()
        .text_xs()
        .font_medium()
        .text_color(rgb(foreground))
        .child(text)
}

pub(crate) fn label_caption(text: impl Into<SharedString>) -> Div {
    div()
        .text_xs()
        .font_medium()
        .text_color(rgb(theme::colors().muted_text))
        .child(text.into())
}

pub(crate) fn section_heading(
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
) -> Div {
    let subtitle = subtitle.into();
    v_flex()
        .gap_1()
        .child(
            h_flex()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .w(px(3.))
                        .h(px(15.))
                        .rounded_full()
                        .bg(linear_gradient(
                            180.,
                            linear_color_stop(rgb(theme::colors().cyan), 0.),
                            linear_color_stop(rgb(theme::colors().violet), 1.),
                        )),
                )
                .child(
                    div()
                        .text_base()
                        .font_semibold()
                        .text_color(rgb(theme::colors().text))
                        .child(title.into()),
                ),
        )
        .when(!subtitle.is_empty(), |col| {
            col.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(subtitle),
            )
        })
}

pub(crate) fn card_top_accent(bg: impl Into<Fill>) -> Div {
    // GPUI's overflow_hidden() clips to a rectangular box rather than rounded_xl() (12px) corners,
    // so inset the top accent bar by px_3() (12px) to stay strictly within the flat top edge.
    div()
        .w_full()
        .px_3()
        .child(div().w_full().h(px(2.)).rounded_full().bg(bg))
}

pub(crate) fn stat_card_accent(
    title: impl Into<SharedString>,
    value: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    icon: IconName,
    accent: u32,
    accent_soft: u32,
) -> Div {
    card()
        .v_flex()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .child(card_top_accent(rgb(accent)))
        .child(
            v_flex()
                .flex_1()
                .gap_2p5()
                .p_4()
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_medium()
                                .text_color(rgb(theme::colors().muted_text))
                                .child(title.into()),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_center()
                                .size_7()
                                .rounded_lg()
                                .bg(rgb(accent_soft))
                                .child(Icon::new(icon).size_3p5().text_color(rgb(accent))),
                        ),
                )
                .child(
                    div()
                        .text_2xl()
                        .font_bold()
                        .text_color(rgb(theme::colors().text))
                        .child(value.into()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::colors().muted_text))
                        .child(detail.into()),
                ),
        )
}

pub(crate) fn overview_line(label: &'static str, value: String) -> AnyElement {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .text_xs()
                .flex_shrink_0()
                .text_color(rgb(theme::colors().muted_text))
                .child(label),
        )
        .child(
            div()
                .min_w_0()
                .text_xs()
                .font_medium()
                .text_ellipsis()
                .whitespace_nowrap()
                .text_color(rgb(theme::colors().text))
                .child(value),
        )
        .into_any_element()
}

pub(crate) fn labeled_input(
    input: &Entity<InputState>,
    id: &'static str,
    aria: &'static str,
    width: f32,
) -> AnyElement {
    v_flex()
        .w(px(width))
        .gap_1()
        .child(
            Input::new(input)
                .id(id)
                .aria_label(aria)
                .accessibility_id(id)
                .h(px(38.)),
        )
        .into_any_element()
}

pub(crate) fn setting_row(
    title: &'static str,
    description: impl Into<SharedString>,
    control: AnyElement,
    divider: bool,
) -> Div {
    let description = description.into();
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap_4()
        .px_5()
        .py_3p5()
        .when(divider, |this| {
            this.border_b_1().border_color(rgb(theme::colors().border))
        })
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap_0p5()
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(rgb(theme::colors().text))
                        .child(title),
                )
                .when(!description.is_empty(), |col| {
                    col.child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(description),
                    )
                }),
        )
        .child(control)
}

pub(crate) fn accent_gradient(angle: f32) -> Background {
    linear_gradient(
        angle,
        linear_color_stop(rgb(theme::colors().cyan), 0.),
        linear_color_stop(rgb(theme::colors().violet), 1.),
    )
}
