use gpui_kit::base::{StyledExt, h_flex};
use gpui_kit::*;

use crate::theme;

use crate::components::primitives::card;

#[cfg(test)]
pub(crate) fn compute_table_content_width(col_widths: &[f32], horizontal_padding: f32) -> f32 {
    col_widths.iter().sum::<f32>() + horizontal_padding
}

pub(crate) fn rule_pill(text: impl Into<SharedString>, background: u32, foreground: u32) -> Div {
    let text = text.into();
    div()
        .h_flex()
        .max_w_full()
        .min_w_0()
        .overflow_hidden()
        .items_center()
        .rounded_full()
        .border_1()
        .border_color(rgba(theme::colors().border_subtle))
        .bg(rgb(background))
        .px_2p5()
        .py_1()
        .child(
            div()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .text_xs()
                .font_medium()
                .text_color(rgb(foreground))
                .child(text),
        )
}

pub(crate) fn cell_text(text: String, width: f32) -> Div {
    div()
        .w(px(width))
        .flex_shrink_0()
        .pr_2()
        .text_sm()
        .text_color(rgb(theme::colors().text))
        .whitespace_nowrap()
        .text_ellipsis()
        .child(text)
}

pub(crate) fn header_cell(label: String, width: f32) -> Div {
    div()
        .w(px(width))
        .flex_shrink_0()
        .pr_2()
        .text_xs()
        .font_semibold()
        .text_color(rgb(theme::colors().muted_text))
        .whitespace_nowrap()
        .child(label)
}

pub(crate) const fn sum_col_widths(widths: &[f32]) -> f32 {
    let mut sum = 0.0;
    let mut i = 0;
    while i < widths.len() {
        sum += widths[i];
        i += 1;
    }
    sum
}

pub(crate) fn table_card() -> Div {
    card().v_flex().w_full().min_w_0().overflow_hidden()
}

pub(crate) fn table_header_row() -> Div {
    h_flex()
        .w_full()
        .items_center()
        .h(px(38.))
        .px_3()
        .bg(rgb(theme::colors().surface_subtle))
        .border_b_1()
        .border_color(rgb(theme::colors().border))
}
