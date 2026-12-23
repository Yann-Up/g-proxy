use std::time::{Duration, Instant};

use crate::theme;
use gpui_kit::assets::IconName;
use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::button::*;
use gpui_kit::component::label::Label;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Icon, Selectable, Sizable};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::{RuntimeHandle, UiEvent};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Proxies,
    Connections,
    Profiles,
    Rules,
    Logs,
    Settings,
}

impl Page {
    const ALL: [Self; 6] = [
        Self::Proxies,
        Self::Connections,
        Self::Profiles,
        Self::Rules,
        Self::Logs,
        Self::Settings,
    ];

    fn title(self) -> &'static str {
        match self {
            Self::Proxies => "代理",
            Self::Connections => "连接",
            Self::Profiles => "订阅",
            Self::Rules => "规则",
            Self::Logs => "日志",
            Self::Settings => "设置",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Self::Proxies => "选择出站节点，查看当前代理状态",
            Self::Connections => "查看活动连接与流量去向",
            Self::Profiles => "管理远程订阅与本地节点",
            Self::Rules => "检查流量分流规则与匹配顺序",
            Self::Logs => "排查内核与网络运行状态",
            Self::Settings => "调整端口、系统代理与更新偏好",
        }
    }

    fn icon(self) -> IconName {
        match self {
            Self::Proxies => IconName::Globe,
            Self::Connections => IconName::Network,
            Self::Profiles => IconName::FolderClosed,
            Self::Rules => IconName::Menu,
            Self::Logs => IconName::FileText,
            Self::Settings => IconName::Settings,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProxyMode {
    Rule,
    Global,
    Direct,
}

impl ProxyMode {
    const ALL: [Self; 3] = [Self::Rule, Self::Global, Self::Direct];

    fn label(self) -> &'static str {
        match self {
            Self::Rule => "规则",
            Self::Global => "全局",
            Self::Direct => "直连",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Rule => "按分流规则自动选择出站线路",
            Self::Global => "所有流量统一使用当前代理节点",
            Self::Direct => "所有流量绕过代理直接连接",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeFilter {
    All,
    HongKong,
    Japan,
    Singapore,
    UnitedStates,
}

impl NodeFilter {
    const ALL: [Self; 5] = [
        Self::All,
        Self::HongKong,
        Self::Japan,
        Self::Singapore,
        Self::UnitedStates,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::HongKong => "香港",
            Self::Japan => "日本",
            Self::Singapore => "新加坡",
            Self::UnitedStates => "美国",
        }
    }

    fn count(self) -> usize {
        NODES
            .iter()
            .filter(|node| self == Self::All || node.group == self)
            .count()
    }
}

#[derive(Clone, Copy)]
struct Node {
    name: &'static str,
    region: &'static str,
    protocol: &'static str,
    transport: &'static str,
    latency: u16,
    group: NodeFilter,
}

const NODES: [Node; 6] = [
    Node {
        name: "香港 01 · IPLC",
        region: "HK",
        protocol: "VLESS",
        transport: "Reality",
        latency: 68,
        group: NodeFilter::HongKong,
    },
    Node {
        name: "香港 02 · BGP",
        region: "HK",
        protocol: "Trojan",
        transport: "WebSocket",
        latency: 126,
        group: NodeFilter::HongKong,
    },
    Node {
        name: "日本 01 · CN2",
        region: "JP",
        protocol: "VLESS",
        transport: "gRPC",
        latency: 94,
        group: NodeFilter::Japan,
    },
    Node {
        name: "日本 02 · Premium",
        region: "JP",
        protocol: "VMess",
        transport: "WebSocket",
        latency: 212,
        group: NodeFilter::Japan,
    },
    Node {
        name: "新加坡 01 · BGP",
        region: "SG",
        protocol: "VLESS",
        transport: "Reality",
        latency: 156,
        group: NodeFilter::Singapore,
    },
    Node {
        name: "美国 01 · CN2",
        region: "US",
        protocol: "Trojan",
        transport: "TLS",
        latency: 238,
        group: NodeFilter::UnitedStates,
    },
];

pub struct AppView {
    page: Page,
    mode: ProxyMode,
    filter: NodeFilter,
    selected_node: usize,
    system_proxy: bool,
    auto_update: bool,
    testing: bool,
    status: String,
    runtime: RuntimeHandle,
    events: async_channel::Sender<UiEvent>,
    started_at: Instant,
    first_render_logged: bool,
}

impl AppView {
    pub fn new(
        runtime: RuntimeHandle,
        events: async_channel::Sender<UiEvent>,
        started_at: Instant,
    ) -> Self {
        Self {
            page: Page::Proxies,
            mode: ProxyMode::Rule,
            filter: NodeFilter::All,
            selected_node: 0,
            system_proxy: false,
            auto_update: true,
            testing: false,
            status: "界面预览已就绪，所有数据均为演示内容".to_owned(),
            runtime,
            events,
            started_at,
            first_render_logged: false,
        }
    }

    pub fn set_status(&mut self, status: String, cx: &mut Context<Self>) {
        self.status = status;
        self.testing = false;
        cx.notify();
    }

    fn start_probe(&mut self, cx: &mut Context<Self>) {
        if self.testing {
            return;
        }
        self.testing = true;
        self.status = "正在更新节点延迟…".to_owned();
        cx.notify();

        let events = self.events.clone();
        self.runtime.spawn(async move {
            tokio::time::sleep(Duration::from_millis(800)).await;
            let _ = events
                .send(UiEvent::BackgroundCompleted(format!(
                    "测速完成：{} 个节点已更新（演示数据）",
                    NODES.len()
                )))
                .await;
        });
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w(px(216.))
            .h_full()
            .flex_shrink_0()
            .bg(rgb(theme::SIDEBAR))
            .px_3()
            .py_5()
            .gap_6()
            .child(
                h_flex()
                    .h_12()
                    .flex_shrink_0()
                    .items_center()
                    .gap_3()
                    .px_2()
                    .child(
                        div()
                            .size_10()
                            .flex_shrink_0()
                            .rounded_lg()
                            .bg(rgb(theme::ACCENT_BRIGHT))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(
                                Icon::new(IconName::Network)
                                    .size_5()
                                    .text_color(rgb(theme::SIDEBAR)),
                            ),
                    )
                    .child(
                        v_flex()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_lg()
                                    .font_semibold()
                                    .text_color(rgb(0xffffff))
                                    .child("GProxy"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::SIDEBAR_MUTED))
                                    .child("NETWORK CONTROL"),
                            ),
                    ),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .gap_1()
                    .child(
                        div()
                            .px_3()
                            .pb_2()
                            .text_xs()
                            .font_medium()
                            .text_color(rgb(theme::SIDEBAR_MUTED))
                            .child("工作区"),
                    )
                    .children(
                        Page::ALL
                            .into_iter()
                            .map(|page| self.nav_item(page, cx).into_any_element()),
                    ),
            )
            .child(
                v_flex()
                    .flex_shrink_0()
                    .gap_3()
                    .rounded_xl()
                    .border_1()
                    .border_color(rgb(theme::SIDEBAR_HOVER))
                    .bg(rgb(theme::SIDEBAR_HOVER))
                    .p_4()
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_sm()
                                    .font_medium()
                                    .text_color(rgb(theme::SIDEBAR_TEXT))
                                    .child("设计预览"),
                            )
                            .child(dot(theme::ACCENT_BRIGHT)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::SIDEBAR_MUTED))
                            .child("P0 界面原型 · 演示数据"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::SIDEBAR_MUTED))
                            .child("Rust + GPUI"),
                    ),
            )
            .into_any_element()
    }

    fn nav_item(&self, page: Page, cx: &mut Context<Self>) -> Button {
        let selected = self.page == page;
        Button::new(("nav", page as usize))
            .custom(
                ButtonCustomVariant::new(cx)
                    .color(rgb(theme::PRIMARY).into())
                    .foreground(rgb(theme::SIDEBAR_TEXT).into())
                    .hover(rgb(theme::SIDEBAR_HOVER).into())
                    .active(rgb(theme::PRIMARY).into()),
            )
            .selected(selected)
            .aria_selected(selected)
            .accessibility_label(format!("打开{}页面", page.title()))
            .rounded_lg()
            .h_11()
            .w_full()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.page = page;
                this.status = format!("已打开{}页面", page.title());
                cx.notify();
            }))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_3()
                    .px_2()
                    .child(Icon::new(page.icon()).size_4())
                    .child(div().text_sm().font_medium().child(page.title())),
            )
    }

    fn render_header(&self, cx: &mut Context<Self>) -> AnyElement {
        h_flex()
            .h(px(80.))
            .w_full()
            .flex_shrink_0()
            .items_center()
            .justify_between()
            .px_6()
            .border_b_1()
            .border_color(rgb(theme::BORDER))
            .bg(rgb(theme::SURFACE))
            .child(
                v_flex()
                    .gap_1()
                    .child(
                        Label::new(self.page.title())
                            .text_2xl()
                            .font_semibold()
                            .text_color(rgb(theme::TEXT)),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(theme::MUTED_TEXT))
                            .child(self.page.subtitle()),
                    ),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_4()
                    .child(pill("UI PREVIEW", theme::ACCENT_SOFT, theme::ACCENT_TEXT))
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(theme::TEXT))
                                    .child("系统代理"),
                            )
                            .child(
                                Switch::new("system-proxy")
                                    .checked(self.system_proxy)
                                    .small()
                                    .color(rgb(theme::ACCENT))
                                    .accessibility_label("切换系统代理预览状态")
                                    .on_click(cx.listener(|this, checked, _, cx| {
                                        this.system_proxy = *checked;
                                        this.status = if this.system_proxy {
                                            "系统代理预览状态：已开启".to_owned()
                                        } else {
                                            "系统代理预览状态：已关闭".to_owned()
                                        };
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        Button::new("minimize-to-tray")
                            .ghost()
                            .large()
                            .icon(Icon::new(IconName::WindowMinimize).size_4())
                            .accessibility_label("最小化到托盘")
                            .tooltip("最小化到托盘")
                            .on_click({
                                let events = self.events.clone();
                                move |_, _, _| {
                                    let _ = events.try_send(UiEvent::HideWindow);
                                }
                            }),
                    ),
            )
            .into_any_element()
    }

    fn render_content(&self, cx: &mut Context<Self>) -> AnyElement {
        let page = match self.page {
            Page::Proxies => self.render_proxies(cx),
            Page::Connections => self.render_connections(cx),
            Page::Profiles => self.render_profiles(cx),
            Page::Rules => self.render_rules(),
            Page::Logs => self.render_logs(),
            Page::Settings => self.render_settings(cx),
        };

        v_flex()
            .id("main-scroll")
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_y_scroll()
            .p_6()
            .gap_5()
            .child(page)
            .child(self.render_preview_footer())
            .into_any_element()
    }

    fn render_proxies(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(self.render_overview())
            .child(self.render_mode_bar(cx))
            .child(self.render_nodes(cx))
            .into_any_element()
    }

    fn render_overview(&self) -> AnyElement {
        let node = NODES[self.selected_node];
        h_flex()
            .w_full()
            .gap_4()
            .items_stretch()
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h(px(164.))
                    .justify_between()
                    .rounded_xl()
                    .bg(rgb(theme::PRIMARY))
                    .p_5()
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(pill("当前出站", theme::PRIMARY_HOVER, 0xffffff))
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .child(dot(theme::ACCENT_BRIGHT))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(0xdbe7f3))
                                            .child("优选线路 · 演示"),
                                    ),
                            ),
                    )
                    .child(
                        v_flex()
                            .gap_1()
                            .child(
                                Label::new(node.name)
                                    .text_2xl()
                                    .font_semibold()
                                    .text_color(rgb(0xffffff)),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(0xc5d4e4))
                                    .child(format!("{} · {}", node.protocol, node.transport)),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_end()
                            .gap_6()
                            .child(
                                h_flex()
                                    .items_baseline()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_2xl()
                                            .font_semibold()
                                            .text_color(rgb(theme::ACCENT_BRIGHT))
                                            .child(node.latency.to_string()),
                                    )
                                    .child(
                                        div().text_xs().text_color(rgb(0xc5d4e4)).child("ms 延迟"),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(0xc5d4e4))
                                    .child(format!("{} 模式", self.mode.label())),
                            ),
                    ),
            )
            .child(self.render_traffic_card())
            .into_any_element()
    }

    fn render_traffic_card(&self) -> AnyElement {
        const BARS: [f32; 22] = [
            12., 18., 15., 27., 22., 34., 25., 39., 31., 28., 42., 35., 30., 46., 38., 33., 44.,
            40., 48., 43., 50., 46.,
        ];

        v_flex()
            .w(px(280.))
            .h(px(164.))
            .flex_shrink_0()
            .justify_between()
            .rounded_xl()
            .border_1()
            .border_color(rgb(theme::BORDER))
            .bg(rgb(theme::SURFACE))
            .p_5()
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_sm()
                            .font_medium()
                            .text_color(rgb(theme::TEXT))
                            .child("实时速率"),
                    )
                    .child(pill("演示", theme::HOVER, theme::MUTED_TEXT)),
            )
            .child(
                h_flex()
                    .items_baseline()
                    .gap_2()
                    .child(
                        div()
                            .text_2xl()
                            .font_semibold()
                            .text_color(rgb(theme::TEXT))
                            .child("2.84"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::MUTED_TEXT))
                            .child("MB/s 下载"),
                    ),
            )
            .child(h_flex().h(px(52.)).items_end().gap_1().children(
                BARS.into_iter().enumerate().map(|(index, height)| {
                    div()
                        .w(px(6.))
                        .h(px(height))
                        .rounded_sm()
                        .bg(rgb(if index >= BARS.len() - 5 {
                            theme::ACCENT
                        } else {
                            theme::BORDER
                        }))
                }),
            ))
            .child(
                h_flex()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::MUTED_TEXT))
                            .child("↑ 386 KB/s"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::MUTED_TEXT))
                            .child("128 个连接"),
                    ),
            )
            .into_any_element()
    }

    fn render_mode_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .rounded_xl()
            .border_1()
            .border_color(rgb(theme::BORDER))
            .bg(rgb(theme::SURFACE))
            .p_4()
            .child(
                v_flex()
                    .gap_1()
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::TEXT))
                            .child("出站模式"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::MUTED_TEXT))
                            .child(self.mode.description()),
                    ),
            )
            .child(
                h_flex()
                    .gap_1()
                    .rounded_lg()
                    .bg(rgb(theme::HOVER))
                    .p_1()
                    .children(
                        ProxyMode::ALL
                            .into_iter()
                            .map(|mode| self.mode_button(mode, cx).into_any_element()),
                    ),
            )
            .into_any_element()
    }

    fn mode_button(&self, mode: ProxyMode, cx: &mut Context<Self>) -> Button {
        let selected = self.mode == mode;
        let button = Button::new(("mode", mode as usize))
            .small()
            .h_9()
            .w(px(96.))
            .label(mode.label())
            .selected(selected)
            .aria_selected(selected)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.mode = mode;
                this.status = format!("已切换为{}模式（预览）", mode.label());
                cx.notify();
            }));
        if selected {
            button.primary().icon(Icon::new(IconName::Check).size_3p5())
        } else {
            button.ghost()
        }
    }

    fn render_nodes(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex()
                            .items_baseline()
                            .gap_2()
                            .child(
                                div()
                                    .text_lg()
                                    .font_semibold()
                                    .text_color(rgb(theme::TEXT))
                                    .child("代理节点"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::MUTED_TEXT))
                                    .child(format!("{} 个节点", self.filter.count())),
                            ),
                    )
                    .child(
                        Button::new("probe-nodes")
                            .primary()
                            .small()
                            .h_10()
                            .px_4()
                            .label(if self.testing {
                                "测速中…"
                            } else {
                                "全部测速"
                            })
                            .icon(Icon::new(IconName::RefreshCw).size_4())
                            .loading(self.testing)
                            .accessibility_label("测试全部节点延迟")
                            .on_click(cx.listener(|this, _, _, cx| this.start_probe(cx))),
                    ),
            )
            .child(
                h_flex().w_full().gap_2().flex_wrap().children(
                    NodeFilter::ALL
                        .into_iter()
                        .map(|filter| self.filter_button(filter, cx).into_any_element()),
                ),
            )
            .child(self.render_node_grid(cx))
            .into_any_element()
    }

    fn filter_button(&self, filter: NodeFilter, cx: &mut Context<Self>) -> Button {
        let selected = self.filter == filter;
        let button = Button::new(("filter", filter as usize))
            .small()
            .h_8()
            .px_3()
            .label(format!("{} {}", filter.label(), filter.count()))
            .selected(selected)
            .aria_selected(selected)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.filter = filter;
                this.status = format!("已筛选：{}节点", filter.label());
                cx.notify();
            }));
        if selected {
            button.primary()
        } else {
            button.secondary()
        }
    }

    fn render_node_grid(&self, cx: &mut Context<Self>) -> AnyElement {
        let visible: Vec<_> = NODES
            .iter()
            .enumerate()
            .filter(|(_, node)| self.filter == NodeFilter::All || node.group == self.filter)
            .collect();
        let mut rows = Vec::new();
        for row in visible.chunks(3) {
            let mut row_element = h_flex().w_full().gap_3();
            for (index, node) in row.iter().copied() {
                row_element = row_element.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(self.node_card(index, node, cx)),
                );
            }
            for _ in row.len()..3 {
                row_element = row_element.child(div().flex_1());
            }
            rows.push(row_element.into_any_element());
        }
        v_flex().w_full().gap_3().children(rows).into_any_element()
    }

    fn node_card(&self, index: usize, node: &Node, cx: &mut Context<Self>) -> Button {
        let node = *node;
        let selected = self.selected_node == index;
        let (latency_background, latency_foreground) = if node.latency < 150 {
            (theme::ACCENT_SOFT, theme::ACCENT_TEXT)
        } else {
            (theme::WARNING_SOFT, theme::WARNING)
        };
        Button::new(("proxy-node", index))
            .custom(
                ButtonCustomVariant::new(cx)
                    .color(rgb(theme::SURFACE).into())
                    .foreground(rgb(theme::TEXT).into())
                    .hover(rgb(theme::SURFACE_SUBTLE).into())
                    .active(rgb(theme::ACCENT_SOFT).into()),
            )
            .selected(selected)
            .aria_selected(selected)
            .accessibility_label(format!(
                "选择节点 {}，{}，延迟 {} 毫秒",
                node.name, node.protocol, node.latency
            ))
            .rounded_xl()
            .border_1()
            .border_color(rgb(if selected {
                theme::ACCENT
            } else {
                theme::BORDER
            }))
            .bg(rgb(theme::SURFACE))
            .h(px(108.))
            .w_full()
            .p_4()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.selected_node = index;
                this.status = format!("已选择 {}（预览）", node.name);
                cx.notify();
            }))
            .child(
                v_flex()
                    .size_full()
                    .justify_between()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .items_center()
                                    .gap_3()
                                    .child(
                                        div()
                                            .size_10()
                                            .flex_shrink_0()
                                            .rounded_lg()
                                            .bg(rgb(theme::PRIMARY))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_sm()
                                            .font_semibold()
                                            .text_color(rgb(0xffffff))
                                            .child(node.region),
                                    )
                                    .child(
                                        v_flex()
                                            .min_w_0()
                                            .gap_1()
                                            .child(
                                                Label::new(node.name)
                                                    .id(("node-name", index))
                                                    .text_sm()
                                                    .font_semibold()
                                                    .text_color(rgb(theme::TEXT)),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(theme::MUTED_TEXT))
                                                    .child(node.protocol),
                                            ),
                                    ),
                            )
                            .when(selected, |this| {
                                this.child(
                                    Icon::new(IconName::CircleCheck)
                                        .size_5()
                                        .text_color(rgb(theme::ACCENT)),
                                )
                            }),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(theme::MUTED_TEXT))
                                    .child(node.transport),
                            )
                            .child(pill(
                                format!("{} ms", node.latency),
                                latency_background,
                                latency_foreground,
                            )),
                    ),
            )
    }

    fn render_connections(&self, cx: &mut Context<Self>) -> AnyElement {
        const ROWS: [[&str; 5]; 4] = [
            [
                "www.gstatic.com:443",
                "Chrome",
                "DOMAIN-SUFFIX",
                "香港 01",
                "00:42",
            ],
            [
                "api.github.com:443",
                "git",
                "DOMAIN-SUFFIX",
                "日本 01",
                "01:18",
            ],
            [
                "cdn.jsdelivr.net:443",
                "Kimi Code",
                "GEOIP",
                "香港 02",
                "02:06",
            ],
            [
                "www.microsoft.com:443",
                "System",
                "MATCH",
                "DIRECT",
                "03:54",
            ],
        ];
        v_flex()
            .w_full()
            .gap_4()
            .child(
                h_flex()
                    .w_full()
                    .gap_4()
                    .child(stat_card("活动连接", "128", "较上次采样 +12"))
                    .child(stat_card("累计下载", "1.82 GB", "本次运行"))
                    .child(stat_card("累计上传", "246 MB", "本次运行")),
            )
            .child(section_heading("最近连接", "连接明细为静态演示数据"))
            .child(data_table(["目标", "进程", "规则", "出站", "时长"], &ROWS))
            .child(
                Button::new("close-all-connections")
                    .secondary()
                    .small()
                    .h_9()
                    .px_4()
                    .label("关闭全部连接")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.set_status("连接管理将在内核接入后启用".to_owned(), cx);
                    })),
            )
            .into_any_element()
    }

    fn render_profiles(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(section_heading("订阅管理", "2 个配置 · 演示内容"))
                    .child(
                        Button::new("add-profile")
                            .primary()
                            .small()
                            .h_10()
                            .px_4()
                            .label("添加订阅")
                            .icon(Icon::new(IconName::Plus).size_4())
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_status("订阅导入将在配置模块接入后启用".to_owned(), cx);
                            })),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap_4()
                    .child(profile_card(
                        "GProxy 演示订阅",
                        "远程订阅",
                        "6 个节点 · 每 24 小时自动更新",
                        "刚刚更新",
                        true,
                    ))
                    .child(profile_card(
                        "本地节点",
                        "手动导入",
                        "3 个节点 · 不自动更新",
                        "昨天更新",
                        false,
                    )),
            )
            .child(
                card()
                    .v_flex()
                    .gap_2()
                    .p_5()
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(rgb(theme::TEXT))
                            .child("配置安全"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(theme::MUTED_TEXT))
                            .child("订阅地址和节点凭据仅保存在本地；正式配置流程将使用候选版本与健康检查提交。"),
                    ),
            )
            .into_any_element()
    }

    fn render_rules(&self) -> AnyElement {
        const ROWS: [[&str; 5]; 5] = [
            ["DOMAIN-SUFFIX", "company.com", "DIRECT", "内置", "启用"],
            ["DOMAIN-SUFFIX", "github.com", "Proxy", "订阅", "启用"],
            ["GEOIP", "CN", "DIRECT", "订阅", "启用"],
            ["MATCH", "*", "Proxy", "订阅", "启用"],
            ["FINAL", "*", "香港 01", "预览", "启用"],
        ];
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading("分流规则", "规则按匹配顺序从上到下执行"))
            .child(data_table(
                ["类型", "匹配内容", "策略", "来源", "状态"],
                &ROWS,
            ))
            .into_any_element()
    }

    fn render_logs(&self) -> AnyElement {
        const LOGS: [(&str, &str, &str); 6] = [
            ("13:20:01", "INFO", "GProxy interface preview initialized"),
            ("13:20:01", "INFO", "Tokio runtime ready with 2 workers"),
            ("13:20:02", "INFO", "Tray icon registered successfully"),
            (
                "13:20:04",
                "DEBUG",
                "Proxy snapshot refreshed with demo data",
            ),
            (
                "13:20:08",
                "WARN",
                "Mihomo core is not connected in UI preview",
            ),
            ("13:20:12", "INFO", "UI event channel capacity set to 64"),
        ];
        v_flex()
            .w_full()
            .gap_4()
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(section_heading("运行日志", "保留最近 2000 条 · 演示日志"))
                    .child(pill("INFO", theme::ACCENT_SOFT, theme::ACCENT_TEXT)),
            )
            .child(
                v_flex()
                    .w_full()
                    .gap_3()
                    .rounded_xl()
                    .bg(rgb(theme::LOG_BACKGROUND))
                    .p_5()
                    .children(LOGS.into_iter().map(|(time, level, message)| {
                        h_flex()
                            .w_full()
                            .gap_4()
                            .text_sm()
                            .child(
                                div()
                                    .w(px(72.))
                                    .flex_shrink_0()
                                    .text_color(rgb(theme::SIDEBAR_MUTED))
                                    .child(time),
                            )
                            .child(
                                div()
                                    .w(px(48.))
                                    .flex_shrink_0()
                                    .font_medium()
                                    .text_color(rgb(if level == "WARN" {
                                        0xfacc15
                                    } else {
                                        theme::ACCENT_BRIGHT
                                    }))
                                    .child(level),
                            )
                            .child(div().text_color(rgb(0xe5e7eb)).child(message))
                    })),
            )
            .into_any_element()
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading("代理与系统", "基础运行参数预览"))
            .child(
                card()
                    .v_flex()
                    .child(setting_row(
                        "混合代理端口",
                        "HTTP 与 SOCKS 共用端口",
                        text_value("7890"),
                        true,
                    ))
                    .child(setting_row(
                        "外部控制器",
                        "仅允许本机回环访问",
                        text_value("127.0.0.1:19090"),
                        true,
                    ))
                    .child(setting_row(
                        "系统代理",
                        "在界面中预览开关状态",
                        Switch::new("settings-system-proxy")
                            .checked(self.system_proxy)
                            .small()
                            .color(rgb(theme::ACCENT))
                            .accessibility_label("切换设置中的系统代理预览状态")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.system_proxy = *checked;
                                this.status = format!(
                                    "系统代理预览状态：{}",
                                    if *checked { "已开启" } else { "已关闭" }
                                );
                                cx.notify();
                            }))
                            .into_any_element(),
                        false,
                    )),
            )
            .child(section_heading("订阅与内核", "更新策略和运行组件"))
            .child(
                card()
                    .v_flex()
                    .child(setting_row(
                        "自动更新订阅",
                        "每 24 小时检查一次远程配置",
                        Switch::new("auto-update")
                            .checked(self.auto_update)
                            .small()
                            .color(rgb(theme::ACCENT))
                            .accessibility_label("切换自动更新订阅预览状态")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.auto_update = *checked;
                                this.status = format!(
                                    "自动更新预览状态：{}",
                                    if *checked { "已开启" } else { "已关闭" }
                                );
                                cx.notify();
                            }))
                            .into_any_element(),
                        true,
                    ))
                    .child(setting_row(
                        "Mihomo 内核",
                        "Sidecar 独立进程",
                        pill("待接入", theme::WARNING_SOFT, theme::WARNING).into_any_element(),
                        false,
                    )),
            )
            .into_any_element()
    }

    fn render_preview_footer(&self) -> AnyElement {
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .rounded_lg()
            .border_1()
            .border_color(rgb(theme::BORDER))
            .bg(rgb(theme::SURFACE_SUBTLE))
            .px_4()
            .py_3()
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Icon::new(IconName::Info)
                            .size_4()
                            .text_color(rgb(theme::MUTED_TEXT)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(theme::MUTED_TEXT))
                            .child(self.status.clone()),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(theme::MUTED_TEXT))
                    .child("v0.1.0 · UI Preview"),
            )
            .into_any_element()
    }
}

impl Render for AppView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.first_render_logged {
            self.first_render_logged = true;
            println!(
                "P0_FIRST_RENDER_MS={}",
                self.started_at.elapsed().as_millis()
            );
        }

        h_flex()
            .size_full()
            .overflow_hidden()
            .bg(rgb(theme::CANVAS))
            .text_color(rgb(theme::TEXT))
            .child(self.render_sidebar(cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(self.render_header(cx))
                    .child(self.render_content(cx)),
            )
    }
}

fn card() -> Div {
    div()
        .rounded_xl()
        .border_1()
        .border_color(rgb(theme::BORDER))
        .bg(rgb(theme::SURFACE))
}

fn dot(color: u32) -> Div {
    div().size_2().flex_shrink_0().rounded_full().bg(rgb(color))
}

fn pill(text: impl Into<SharedString>, background: u32, foreground: u32) -> Div {
    let text = text.into();
    div()
        .h_flex()
        .flex_shrink_0()
        .items_center()
        .rounded_full()
        .bg(rgb(background))
        .px_2p5()
        .py_1()
        .text_xs()
        .font_medium()
        .text_color(rgb(foreground))
        .child(text)
}

fn section_heading(title: &'static str, subtitle: &'static str) -> Div {
    v_flex()
        .gap_1()
        .child(
            div()
                .text_lg()
                .font_semibold()
                .text_color(rgb(theme::TEXT))
                .child(title),
        )
        .child(
            div()
                .text_sm()
                .text_color(rgb(theme::MUTED_TEXT))
                .child(subtitle),
        )
}

fn stat_card(title: &'static str, value: &'static str, detail: &'static str) -> Div {
    card()
        .v_flex()
        .flex_1()
        .gap_2()
        .p_5()
        .child(
            div()
                .text_sm()
                .text_color(rgb(theme::MUTED_TEXT))
                .child(title),
        )
        .child(
            div()
                .text_2xl()
                .font_semibold()
                .text_color(rgb(theme::TEXT))
                .child(value),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(theme::MUTED_TEXT))
                .child(detail),
        )
}

fn profile_card(
    title: &'static str,
    kind: &'static str,
    detail: &'static str,
    updated: &'static str,
    active: bool,
) -> Div {
    card()
        .v_flex()
        .flex_1()
        .gap_4()
        .p_5()
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_lg()
                        .font_semibold()
                        .text_color(rgb(theme::TEXT))
                        .child(title),
                )
                .child(pill(
                    if active { "当前使用" } else { kind },
                    if active {
                        theme::ACCENT_SOFT
                    } else {
                        theme::HOVER
                    },
                    if active {
                        theme::ACCENT_TEXT
                    } else {
                        theme::MUTED_TEXT
                    },
                )),
        )
        .child(
            div()
                .text_sm()
                .text_color(rgb(theme::MUTED_TEXT))
                .child(detail),
        )
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::MUTED_TEXT))
                        .child(updated),
                )
                .child(
                    div()
                        .text_xs()
                        .font_medium()
                        .text_color(rgb(theme::PRIMARY))
                        .child(kind),
                ),
        )
}

fn data_table(headers: [&str; 5], rows: &[[&str; 5]]) -> Div {
    let mut table = card().v_flex().w_full().overflow_hidden();
    table = table.child(
        h_flex()
            .w_full()
            .bg(rgb(theme::SURFACE_SUBTLE))
            .border_b_1()
            .border_color(rgb(theme::BORDER))
            .px_4()
            .py_3()
            .children(headers.into_iter().map(|header| {
                div()
                    .flex_1()
                    .min_w_0()
                    .text_xs()
                    .font_semibold()
                    .text_color(rgb(theme::MUTED_TEXT))
                    .child(header.to_owned())
            })),
    );
    for (index, row) in rows.iter().enumerate() {
        table = table.child(
            h_flex()
                .w_full()
                .px_4()
                .py_4()
                .when(index + 1 < rows.len(), |this| {
                    this.border_b_1().border_color(rgb(theme::BORDER))
                })
                .children(row.iter().map(|cell| {
                    div()
                        .flex_1()
                        .min_w_0()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_sm()
                        .text_color(rgb(theme::TEXT))
                        .child((*cell).to_owned())
                })),
        );
    }
    table
}

fn text_value(value: &'static str) -> AnyElement {
    div()
        .text_sm()
        .font_medium()
        .text_color(rgb(theme::TEXT))
        .child(value)
        .into_any_element()
}

fn setting_row(
    title: &'static str,
    description: &'static str,
    control: AnyElement,
    divider: bool,
) -> Div {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .p_5()
        .when(divider, |this| {
            this.border_b_1().border_color(rgb(theme::BORDER))
        })
        .child(
            v_flex()
                .gap_1()
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(rgb(theme::TEXT))
                        .child(title),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::MUTED_TEXT))
                        .child(description),
                ),
        )
        .child(control)
}
