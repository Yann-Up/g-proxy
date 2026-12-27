use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::input::Input;
use gpui_kit::component::{Disableable as _, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::NotificationLevel;

use crate::components::feedback::empty_state_box;
use crate::components::primitives::{card, pill, section_heading};
use crate::state::AppView;
use crate::state::uwp_loopback::{
    ToggleAdmission, UwpBackendView, UwpBannerTone, UwpContainerRow, UwpFeedbackKind,
    UwpLoopbackUiState,
};
use crate::theme;

const UWP_ROW_H: f32 = 68.;
const UWP_TABLE_H: f32 = 340.;

fn tone_colors(tone: UwpBannerTone) -> (u32, u32) {
    match tone {
        UwpBannerTone::Info => (theme::colors().cyan_soft, theme::colors().cyan_text),
        UwpBannerTone::Ok => (theme::colors().accent_soft, theme::colors().accent_text),
        UwpBannerTone::Warning => (theme::colors().warning_soft, theme::colors().warning),
        UwpBannerTone::Danger => (theme::colors().danger_soft, theme::colors().danger),
    }
}

fn feedback_colors(kind: UwpFeedbackKind) -> (u32, u32) {
    match kind {
        UwpFeedbackKind::Success | UwpFeedbackKind::QueryOk => {
            (theme::colors().accent_soft, theme::colors().accent_text)
        }
        UwpFeedbackKind::Failure | UwpFeedbackKind::AccessDenied => {
            (theme::colors().danger_soft, theme::colors().danger)
        }
        UwpFeedbackKind::ServiceRequired
        | UwpFeedbackKind::ElevationRequired
        | UwpFeedbackKind::Unavailable
        | UwpFeedbackKind::Busy
        | UwpFeedbackKind::Stale
        | UwpFeedbackKind::DuplicateIgnored => {
            (theme::colors().warning_soft, theme::colors().warning)
        }
    }
}

fn exempt_readback_count(state: &UwpLoopbackUiState) -> usize {
    state.containers.iter().filter(|r| r.exempt).count()
}

impl AppView {
    pub(crate) fn open_uwp_loopback_once(&mut self, cx: &mut Context<Self>) {
        if self.settings.uwp_loopback.queried_on_open {
            return;
        }
        self.settings.uwp_loopback.queried_on_open = true;
        self.start_uwp_loopback_query(false, cx);
    }

    pub(crate) fn refresh_uwp_loopback(&mut self, cx: &mut Context<Self>) {
        self.start_uwp_loopback_query(true, cx);
    }

    fn start_uwp_loopback_query(&mut self, manual: bool, cx: &mut Context<Self>) {
        let Some(seq) = self.settings.uwp_loopback.begin_query(manual) else {
            cx.notify();
            return;
        };
        let actor = self.actor.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = actor
                .query_uwp_loopback_exemptions()
                .await
                .map(|snap| UwpBackendView::from_snapshot(&snap));
            let _ = this.update(cx, |this, cx| {
                let current = UwpBackendView::from_snapshot(&this.actor.snapshot().uwp_loopback);
                if this
                    .settings
                    .uwp_loopback
                    .complete_query(seq, result, &current)
                {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn toggle_uwp_loopback_row(&mut self, sid: &str, cx: &mut Context<Self>) {
        let Some(row) = self
            .settings
            .uwp_loopback
            .containers
            .iter()
            .find(|r| r.sid == sid)
        else {
            return;
        };
        let target_enabled = !row.exempt;
        let admission = self.settings.uwp_loopback.begin_toggle(sid, target_enabled);
        let ToggleAdmission::Started(seq) = admission else {
            cx.notify();
            return;
        };
        let sid_owned = sid.to_owned();
        let actor = self.actor.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = actor
                .set_uwp_loopback_exemption(sid_owned, target_enabled)
                .await
                .map(|snap| UwpBackendView::from_snapshot(&snap));
            let _ = this.update(cx, |this, cx| {
                let current = UwpBackendView::from_snapshot(&this.actor.snapshot().uwp_loopback);
                if this
                    .settings
                    .uwp_loopback
                    .complete_set(seq, result, &current)
                {
                    if let Some(feedback) = this.settings.uwp_loopback.last_feedback.as_ref()
                        && matches!(
                            feedback.kind,
                            UwpFeedbackKind::Success
                                | UwpFeedbackKind::Failure
                                | UwpFeedbackKind::ServiceRequired
                                | UwpFeedbackKind::ElevationRequired
                                | UwpFeedbackKind::AccessDenied
                        )
                    {
                        let level = match feedback.kind {
                            UwpFeedbackKind::Success => NotificationLevel::Success,
                            UwpFeedbackKind::Failure | UwpFeedbackKind::AccessDenied => {
                                NotificationLevel::Error
                            }
                            _ => NotificationLevel::Warning,
                        };
                        let message = feedback.message.clone();
                        this.apply_status(message, level, cx);
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn render_uwp_loopback_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let state = &self.settings.uwp_loopback;
        let busy = state.is_busy();
        let banner = state.capability_banner();
        let (banner_bg, banner_fg) = tone_colors(banner.tone);

        let mut card_el = card()
            .id("uwp-loopback-card")
            .v_flex()
            .w_full()
            .p_5()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(section_heading(
                        "UWP 应用回环豁免",
                        "为单个应用容器选择性放行本地回环代理，仅按服务读回结果展示状态",
                    ))
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(pill(
                                format!("已豁免 {} 个", exempt_readback_count(state)),
                                theme::colors().accent_soft,
                                theme::colors().accent_text,
                            ))
                            .child(
                                Button::new("uwp-loopback-refresh")
                                    .secondary()
                                    .small()
                                    .h_9()
                                    .label(if state.is_querying() {
                                        "查询中…"
                                    } else if busy {
                                        "处理中…"
                                    } else {
                                        "刷新"
                                    })
                                    .loading(state.is_querying())
                                    .disabled(busy)
                                    .accessibility_label("刷新 UWP 应用回环豁免列表")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.refresh_uwp_loopback(cx);
                                    })),
                            ),
                    ),
            )
            .child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .p_3()
                    .rounded_lg()
                    .bg(rgb(banner_bg))
                    .child(
                        div()
                            .id("uwp-loopback-capability-banner")
                            .text_xs()
                            .text_color(rgb(banner_fg))
                            .child(banner.text),
                    )
                    .when(banner.show_service_guide, |col| {
                        col.child(
                            h_flex().child(
                                Button::new("uwp-loopback-service-guide")
                                    .secondary()
                                    .small()
                                    .h_8()
                                    .label("查看服务安装与权限引导")
                                    .accessibility_label(
                                        "打开特权服务安装与权限引导（不会自动提权）",
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.open_service_guide_for(cx);
                                    })),
                            ),
                        )
                    }),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_3()
                    .child(
                        div().flex_1().min_w_0().max_w(px(440.)).child(
                            Input::new(&self.settings.uwp_search_input)
                                .id("uwp-search-input")
                                .aria_label("搜索 UWP 应用包名或显示名称")
                                .accessibility_id("uwp-search-input")
                                .cleanable(true)
                                .h(px(36.)),
                        ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::colors().muted_text))
                            .child(format!(
                                "匹配 {} 个，显示 {} 个（共 {} 个应用容器）",
                                state.total_matches,
                                state.filtered.len(),
                                state.containers.len()
                            )),
                    ),
            );

        if state.total_matches > state.filtered.len() {
            card_el = card_el.child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::colors().warning))
                    .child(format!(
                        "匹配结果较多，列表仅显示前 {} 个；请输入更精确的应用名或包名关键字缩小范围。",
                        state.filtered.len()
                    )),
            );
        }

        if let Some(pending) = state.pending_status_text() {
            card_el = card_el.child(
                div()
                    .id("uwp-loopback-pending-status")
                    .role(Role::Status)
                    .aria_label(pending.clone())
                    .w_full()
                    .px_3()
                    .py_2()
                    .rounded_lg()
                    .bg(rgb(theme::colors().warning_soft))
                    .text_xs()
                    .text_color(rgb(theme::colors().warning))
                    .child(pending),
            );
        }

        if let Some(feedback) = &state.last_feedback {
            let (bg, fg) = feedback_colors(feedback.kind);
            card_el = card_el.child(
                div()
                    .id("uwp-loopback-feedback")
                    .w_full()
                    .px_3()
                    .py_2()
                    .rounded_lg()
                    .bg(rgb(bg))
                    .text_xs()
                    .text_color(rgb(fg))
                    .child(feedback.message.clone()),
            );
        }

        if let Some(err) = state.backend_last_error.as_ref() {
            card_el = card_el.child(
                div()
                    .id("uwp-loopback-last-error")
                    .w_full()
                    .px_3()
                    .py_2()
                    .rounded_lg()
                    .bg(rgb(theme::colors().danger_soft))
                    .text_xs()
                    .text_color(rgb(theme::colors().danger))
                    .child(format!("最近错误（已脱敏截断）：{err}")),
            );
        }

        card_el = card_el.child(render_uwp_list(
            state,
            &self.settings.uwp_list_scroll,
            &self.self_weak,
        ));
        card_el.into_any_element()
    }
}

fn row_detail_text(row: &UwpContainerRow) -> String {
    let mut parts = Vec::with_capacity(4);
    parts.push(row.title().to_owned());
    if let Some(sub) = row.package_subtitle() {
        parts.push(format!("包名 {sub}"));
    }
    parts.push(row.short_sid());
    parts.push(row.network_capability_label());
    parts.join(" · ")
}

fn render_uwp_list(
    state: &UwpLoopbackUiState,
    scroll: &UniformListScrollHandle,
    weak: &WeakEntity<AppView>,
) -> AnyElement {
    if state.containers.is_empty() {
        let msg = match state.capability {
            gpui_proxy_app_service::UwpLoopbackCapability::NotQueried => {
                "尚未加载应用容器列表，正在等待首次查询或点击「刷新」。"
            }
            gpui_proxy_app_service::UwpLoopbackCapability::ServiceRequired => {
                "安装并启用特权服务后，点击「刷新」即可查看 Microsoft Store / Xbox / UWP 应用列表。"
            }
            _ => "当前没有可显示的应用容器，请点击「刷新」重新查询。",
        };
        return card()
            .v_flex()
            .w_full()
            .child(empty_state_box().child(msg))
            .into_any_element();
    }
    if state.filtered.is_empty() {
        return card()
            .v_flex()
            .w_full()
            .child(empty_state_box().child(format!(
                "没有匹配「{}」的应用容器，请调整搜索关键字。",
                state.query
            )))
            .into_any_element();
    }

    let rows = state.filtered.clone();
    let row_count = rows.len();
    let pending_sid = state.pending_sid().map(str::to_owned);
    let busy = state.is_busy();
    let weak = weak.clone();
    let list = uniform_list(
        "uwp-loopback-uniform-list",
        rows.len(),
        move |range, _window, _app| {
            let mut items = Vec::with_capacity(range.len());
            for position in range {
                let Some(row) = rows.get(position) else {
                    continue;
                };
                let sid = row.sid.clone();
                let row_pending = pending_sid.as_deref() == Some(sid.as_str());
                let row_exempt = row.exempt;
                let title = row.title().to_owned();
                let detail = row_detail_text(row);
                let aria = format!(
                    "应用 {}，当前读回状态：{}",
                    detail,
                    if row_exempt { "已豁免" } else { "未豁免" }
                );
                let button_label = if row_pending {
                    "处理中…"
                } else if row_exempt {
                    "关闭豁免"
                } else {
                    "启用豁免"
                };
                let action_aria = if row_exempt {
                    format!("为 {title} 关闭回环豁免（当前读回：已豁免）")
                } else {
                    format!("为 {title} 启用回环豁免（当前读回：未豁免）")
                };
                let row_weak = weak.clone();
                items.push(
                    h_flex()
                        .id(format!("uwp-row-{sid}"))
                        .role(Role::ListItem)
                        .aria_label(aria)
                        .w_full()
                        .min_w_0()
                        .h(px(UWP_ROW_H))
                        .px_4()
                        .gap_3()
                        .items_center()
                        .border_b_1()
                        .border_color(rgb(theme::colors().border))
                        .bg(rgb(if position % 2 == 1 {
                            theme::colors().surface_subtle
                        } else {
                            theme::colors().surface
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .text_color(rgb(theme::colors().text))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(detail),
                        )
                        .child(
                            h_flex()
                                .flex_shrink_0()
                                .items_center()
                                .gap_2()
                                .child(pill(
                                    if row_exempt { "已豁免" } else { "未豁免" },
                                    if row_exempt {
                                        theme::colors().accent_soft
                                    } else {
                                        theme::colors().surface_subtle
                                    },
                                    if row_exempt {
                                        theme::colors().accent_text
                                    } else {
                                        theme::colors().muted_text
                                    },
                                ))
                                .child(
                                    Button::new(format!("uwp-toggle-{sid}"))
                                        .small()
                                        .h_9()
                                        .label(button_label)
                                        .loading(row_pending)
                                        .disabled(busy)
                                        .accessibility_label(action_aria)
                                        .on_click(move |_, _, app| {
                                            let _ = row_weak.update(app, |this, cx| {
                                                this.toggle_uwp_loopback_row(&sid, cx);
                                            });
                                        }),
                                ),
                        ),
                );
            }
            items
        },
    )
    .w_full()
    .h_full()
    .track_scroll(scroll);

    div()
        .id("uwp-loopback-list-container")
        .role(Role::List)
        .aria_label(format!(
            "UWP 应用容器列表，共显示 {} 个，当前已豁免 {} 个",
            row_count,
            exempt_readback_count(state)
        ))
        .w_full()
        .h(px(UWP_TABLE_H))
        .overflow_hidden()
        .child(list)
        .into_any_element()
}
