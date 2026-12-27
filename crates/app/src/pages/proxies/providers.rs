use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::components::feedback::empty_state_box;
use crate::components::primitives::{card, pill, section_heading};
use crate::pages::providers::{
    PROVIDER_UI_ROW_CAP, ProviderUiAction, format_provider_expire, format_provider_updated,
    format_provider_usage,
};
use crate::state::AppView;
use crate::theme;

impl AppView {
    pub(crate) fn render_proxy_providers(&self, cx: &mut Context<Self>) -> AnyElement {
        let providers = &self.snapshot.providers;
        let running = self.snapshot.core.is_running();
        let fetch_busy = self.providers_fetch_busy();
        let all_refresh_busy = self.proxy_batch_refresh_busy();
        let all_hc_busy = self.proxy_batch_hc_busy();

        let header = h_flex()
            .w_full()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_3()
            .child(
                h_flex()
                    .items_center()
                    .gap_2p5()
                    .child(section_heading("代理集合", ""))
                    .child(pill(
                        format!("{} 个集合", providers.proxy_total_count),
                        theme::colors().cyan_soft,
                        theme::colors().cyan_text,
                    )),
            )
            .child(
                h_flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("fetch-provider-list")
                            .secondary()
                            .small()
                            .h_9()
                            .label(if fetch_busy {
                                "读取中…"
                            } else {
                                "读取列表"
                            })
                            .loading(fetch_busy)
                            .disabled(!running || fetch_busy)
                            .accessibility_label("读取代理与规则集合列表（不下载订阅）")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.fetch_providers_snapshot(cx);
                            })),
                    )
                    .child(
                        Button::new("refresh-all-proxy-providers")
                            .secondary()
                            .small()
                            .h_9()
                            .label(if all_refresh_busy {
                                "全部刷新中…"
                            } else {
                                "全部刷新"
                            })
                            .loading(all_refresh_busy)
                            .disabled(!running || all_refresh_busy)
                            .accessibility_label("手动刷新全部代理集合")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.run_provider_ui_action(ProviderUiAction::RefreshAllProxy, cx);
                            })),
                    )
                    .child(
                        Button::new("healthcheck-all-proxy-providers")
                            .secondary()
                            .small()
                            .h_9()
                            .label(if all_hc_busy {
                                "健康检查中…"
                            } else {
                                "全部健康检查"
                            })
                            .loading(all_hc_busy)
                            .disabled(!running || all_hc_busy)
                            .accessibility_label("对全部代理集合执行健康检查")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.run_provider_ui_action(
                                    ProviderUiAction::HealthcheckAllProxy,
                                    cx,
                                );
                            })),
                    ),
            );

        let mut body = card()
            .v_flex()
            .w_full()
            .min_w_0()
            .p_4()
            .gap_3()
            .child(header)
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child("展示节点数、订阅用量、到期与更新时间。打开页面不会自动下载或刷新集合；点击「读取列表」只读取当前统计。"),
            );

        if let Some(err) = providers.proxy_last_error.clone() {
            body = body.child(
                div()
                    .rounded_lg()
                    .bg(rgb(theme::colors().danger_soft))
                    .px_3()
                    .py_2()
                    .text_xs()
                    .text_color(rgb(theme::colors().danger))
                    .child(format!("代理集合读取提示：{err}")),
            );
        }

        if providers.proxy_providers.is_empty() {
            let empty_msg = if !running {
                "内核未运行。启动内核并点击「读取列表」可查看代理集合。"
            } else {
                "尚未显示代理集合。点击「读取列表」获取当前统计，或使用「全部刷新」手动更新所有代理集合。"
            };
            return body
                .child(empty_state_box().child(empty_msg))
                .into_any_element();
        }

        let shown = providers.proxy_providers.len().min(PROVIDER_UI_ROW_CAP);
        body = body.child(
            v_flex().w_full().gap_2().children(
                providers.proxy_providers[..shown]
                    .iter()
                    .enumerate()
                    .map(|(idx, entry)| {
                        let refresh_busy = self.proxy_row_refresh_busy(&entry.name);
                        let hc_busy = self.proxy_row_hc_busy(&entry.name);
                        let usage_text = format_provider_usage(entry.usage.as_ref());
                        let expire_text = format_provider_expire(entry.usage.as_ref());
                        let updated_text = format_provider_updated(entry.updated_unix);
                        let node_label = format!("{} 个节点", entry.node_count);
                        let name_for_refresh = entry.name.clone();
                        let name_for_hc = entry.name.clone();
                        let aria_refresh = format!("手动刷新代理集合 {}", entry.name);
                        let aria_hc = format!("健康检查代理集合 {}", entry.name);

                        div()
                            .w_full()
                            .min_w_0()
                            .rounded_lg()
                            .border_1()
                            .border_color(rgb(theme::colors().border))
                            .bg(rgb(theme::colors().surface_subtle))
                            .p_3()
                            .child(
                                h_flex()
                                    .w_full()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .flex_wrap()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .font_medium()
                                                    .text_color(rgb(theme::colors().text))
                                                    .overflow_hidden()
                                                    .text_ellipsis()
                                                    .child(entry.name.clone()),
                                            )
                                            .child(pill(
                                                node_label,
                                                theme::colors().accent_soft,
                                                theme::colors().accent_text,
                                            ))
                                            .when(!entry.vehicle_type.is_empty(), |row| {
                                                row.child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(rgb(theme::colors().muted_text))
                                                        .child(entry.vehicle_type.clone()),
                                                )
                                            }),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_shrink_0()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                Button::new(("refresh-proxy-provider", idx))
                                                    .secondary()
                                                    .small()
                                                    .h_8()
                                                    .label(if refresh_busy {
                                                        "刷新中…"
                                                    } else {
                                                        "刷新"
                                                    })
                                                    .disabled(!running || refresh_busy)
                                                    .accessibility_label(aria_refresh)
                                                    .on_click(cx.listener(
                                                        move |this, _, _, cx| {
                                                            this.run_provider_ui_action(
                                                                ProviderUiAction::RefreshProxy(
                                                                    name_for_refresh.clone(),
                                                                ),
                                                                cx,
                                                            );
                                                        },
                                                    )),
                                            )
                                            .child(
                                                Button::new(("healthcheck-proxy-provider", idx))
                                                    .ghost()
                                                    .small()
                                                    .h_8()
                                                    .label(if hc_busy {
                                                        "检查中…"
                                                    } else {
                                                        "健康检查"
                                                    })
                                                    .disabled(!running || hc_busy)
                                                    .accessibility_label(aria_hc)
                                                    .on_click(cx.listener(
                                                        move |this, _, _, cx| {
                                                            this.run_provider_ui_action(
                                                                ProviderUiAction::HealthcheckProxy(
                                                                    name_for_hc.clone(),
                                                                ),
                                                                cx,
                                                            );
                                                        },
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .w_full()
                                    .flex_wrap()
                                    .text_xs()
                                    .text_color(rgb(theme::colors().muted_text))
                                    .child(format!(
                                        "{usage_text}  ·  {expire_text}  ·  {updated_text}"
                                    )),
                            )
                    }),
            ),
        );
        if providers.proxy_total_count > shown {
            body = body.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().muted_text))
                    .child(format!(
                        "仅显示前 {shown} 个代理集合（共 {} 个）；「全部刷新」与「全部健康检查」仍作用于全部集合。",
                        providers.proxy_total_count
                    )),
            );
        }
        body.into_any_element()
    }
}
