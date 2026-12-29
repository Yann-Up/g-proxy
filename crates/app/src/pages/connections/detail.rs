use gpui_kit::base::{StyledExt, h_flex, v_flex};
use gpui_kit::component::Sizable;
use gpui_kit::component::button::*;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use gpui_proxy_app_service::ConnectionEntry;

use crate::components::primitives::{card, section_heading};
use crate::state::AppView;
use crate::state::formatting::format_bytes;
use crate::theme;

pub(crate) const MISSING_PROCESS_PATH_TEXT: &str =
    "未获取到完整进程路径（内核未提供或当前权限不足）";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectionDetailFields {
    pub process_name: String,
    pub process_path: String,
    pub has_full_process_path: bool,
    pub rule_type: String,
    pub rule_payload: String,
    pub proxy_chain: String,
    pub provider_chain: Option<String>,
    pub host: String,
    pub destination: String,
    pub source: String,
    pub network: String,
    pub start: String,
    pub upload: String,
    pub download: String,
    pub id: String,
}

fn non_empty_or(value: &str, fallback: &str) -> String {
    if value.is_empty() {
        fallback.to_owned()
    } else {
        value.to_owned()
    }
}

pub(crate) fn process_basename(path: &str) -> Option<&str> {
    path.rsplit(['\\', '/'])
        .map(str::trim)
        .find(|part| !part.is_empty())
}

pub(crate) fn format_endpoint(ip: &str, port: Option<&str>) -> String {
    if ip.is_empty() {
        return "—".to_owned();
    }
    let host = if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]")
    } else {
        ip.to_owned()
    };
    match port.filter(|p| !p.is_empty()) {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

pub(crate) fn connection_detail_fields(entry: &ConnectionEntry) -> ConnectionDetailFields {
    let has_full_process_path = !entry.process_path.is_empty();
    let process_name = if !entry.process.is_empty() {
        entry.process.clone()
    } else if let Some(base) = process_basename(&entry.process_path) {
        base.to_owned()
    } else {
        "未获取到进程名".to_owned()
    };
    let provider_chain = if entry.provider_chains.is_empty() {
        None
    } else {
        Some(entry.provider_chains.join(" → "))
    };
    ConnectionDetailFields {
        process_name,
        process_path: if has_full_process_path {
            entry.process_path.clone()
        } else {
            MISSING_PROCESS_PATH_TEXT.to_owned()
        },
        has_full_process_path,
        rule_type: non_empty_or(&entry.rule, "—"),
        rule_payload: non_empty_or(&entry.rule_payload, "（无规则载荷）"),
        proxy_chain: if entry.chains.is_empty() {
            "—（内核未返回代理链）".to_owned()
        } else {
            entry.chains.join(" → ")
        },
        provider_chain,
        host: non_empty_or(&entry.host, "—"),
        destination: format_endpoint(&entry.destination_ip, entry.destination_port.as_deref()),
        source: format_endpoint(&entry.source_ip, entry.source_port.as_deref()),
        network: {
            let joined = format!("{} {}", entry.network, entry.connection_type);
            let trimmed = joined.trim();
            if trimmed.is_empty() {
                "—".to_owned()
            } else {
                trimmed.to_owned()
            }
        },
        start: non_empty_or(&entry.start, "—"),
        upload: format_bytes(entry.upload),
        download: format_bytes(entry.download),
        id: non_empty_or(&entry.id, "—"),
    }
}

fn detail_field_row(label: &str, value: String) -> AnyElement {
    h_flex()
        .w_full()
        .items_start()
        .gap_4()
        .child(
            div()
                .w(px(116.))
                .flex_shrink_0()
                .text_sm()
                .text_color(rgb(theme::colors().muted_text))
                .child(label.to_owned()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_sm()
                .whitespace_normal()
                .text_color(rgb(theme::colors().text))
                .child(value),
        )
        .into_any_element()
}

impl AppView {
    pub(crate) fn render_connection_detail_drawer(
        &self,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let selected = self.connections.selected_connection_id.as_deref()?;
        let entry = self
            .connections
            .conn_rows_cache
            .iter()
            .find(|item| item.id == selected)?;
        let fields = connection_detail_fields(entry);
        let path_color = if fields.has_full_process_path {
            theme::colors().text
        } else {
            theme::colors().warning
        };

        Some(
            card()
                .id("connection-detail-drawer")
                .role(Role::Complementary)
                .aria_label("连接详情抽屉，展示所选连接的完整进程路径、规则类型、规则载荷与代理链")
                .v_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .p_4()
                .border_1()
                .border_color(rgb(theme::colors().border_strong))
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(section_heading(
                            "连接详情",
                            "本地详情展示完整进程路径；导出诊断包与日志不会包含该路径",
                        ))
                        .child(
                            Button::new("close-connection-detail")
                                .ghost()
                                .small()
                                .h_8()
                                .label("关闭详情")
                                .accessibility_label("关闭连接详情抽屉")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.close_connection_detail(cx);
                                })),
                        ),
                )
                .child(
                    v_flex()
                        .w_full()
                        .min_w_0()
                        .gap_2()
                        .p_3()
                        .rounded_lg()
                        .bg(rgb(theme::colors().surface_subtle))
                        .child(
                            h_flex()
                                .w_full()
                                .items_start()
                                .gap_4()
                                .child(
                                    div()
                                        .w(px(116.))
                                        .flex_shrink_0()
                                        .text_sm()
                                        .text_color(rgb(theme::colors().muted_text))
                                        .child("完整进程路径"),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_sm()
                                        .whitespace_normal()
                                        .text_color(rgb(path_color))
                                        .child(fields.process_path),
                                ),
                        )
                        .child(detail_field_row("进程名称", fields.process_name))
                        .child(detail_field_row("规则类型", fields.rule_type))
                        .child(detail_field_row("规则载荷", fields.rule_payload))
                        .child(detail_field_row("代理链", fields.proxy_chain))
                        .when_some(fields.provider_chain, |col, chain| {
                            col.child(detail_field_row("Provider 链", chain))
                        }),
                )
                .child(detail_field_row("目标主机", fields.host))
                .child(detail_field_row("目标地址", fields.destination))
                .child(detail_field_row("源地址", fields.source))
                .child(detail_field_row("网络 / 类型", fields.network))
                .child(detail_field_row("开始时间", fields.start))
                .child(detail_field_row(
                    "累计流量",
                    format!("↑ {} · ↓ {}", fields.upload, fields.download),
                ))
                .child(detail_field_row("连接 ID", fields.id))
                .into_any_element(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{MISSING_PROCESS_PATH_TEXT, connection_detail_fields};
    use crate::pages::connections::model::{
        ConnectionNetworkFilter, ConnectionSort, filter_sort_connections,
    };
    use gpui_proxy_app_service::ConnectionEntry;

    fn sample_entry() -> ConnectionEntry {
        ConnectionEntry {
            id: "conn-detail-1".to_owned(),
            network: "tcp".to_owned(),
            connection_type: "HTTP".to_owned(),
            host: "example.com".to_owned(),
            destination_ip: "2001:db8::1".to_owned(),
            destination_port: Some("443".to_owned()),
            source_ip: "127.0.0.1".to_owned(),
            source_port: Some("51234".to_owned()),
            process: "Chrome.exe".to_owned(),
            process_path: r"C:\Users\LocalOnlyUser\AppData\Local\Google\Chrome\chrome.exe"
                .to_owned(),
            rule: "DomainSuffix".to_owned(),
            rule_payload: "example.com".to_owned(),
            chains: vec!["JP-Node-01".to_owned(), "Proxy".to_owned()],
            provider_chains: vec!["sub-provider".to_owned()],
            upload: 2048,
            download: 4096,
            start: "2026-12-27T10:00:00Z".to_owned(),
        }
    }

    #[test]
    fn detail_fields_show_full_local_process_path_rule_payload_and_chain() {
        let entry = sample_entry();
        let fields = connection_detail_fields(&entry);
        assert_eq!(fields.process_path, entry.process_path);
        assert!(fields.has_full_process_path);
        assert_eq!(fields.process_name, "Chrome.exe");
        assert_eq!(fields.rule_type, "DomainSuffix");
        assert_eq!(fields.rule_payload, "example.com");
        assert_eq!(fields.proxy_chain, "JP-Node-01 → Proxy");
        assert_eq!(fields.provider_chain.as_deref(), Some("sub-provider"));
        assert_eq!(fields.destination, "[2001:db8::1]:443");
        assert_eq!(fields.source, "127.0.0.1:51234");
        assert_eq!(fields.network, "tcp HTTP");
    }

    #[test]
    fn detail_fields_handle_missing_process_path_rule_and_chain_honestly() {
        let mut entry = sample_entry();
        entry.process = String::new();
        entry.process_path = String::new();
        entry.rule.clear();
        entry.rule_payload.clear();
        entry.chains.clear();
        entry.provider_chains.clear();
        entry.destination_ip.clear();
        entry.destination_port = None;
        let fields = connection_detail_fields(&entry);
        assert!(!fields.has_full_process_path);
        assert_eq!(fields.process_path, MISSING_PROCESS_PATH_TEXT);
        assert_eq!(fields.process_name, "未获取到进程名");
        assert_eq!(fields.rule_type, "—");
        assert_eq!(fields.rule_payload, "（无规则载荷）");
        assert!(fields.proxy_chain.contains("未返回"));
        assert!(fields.provider_chain.is_none());
        assert_eq!(fields.destination, "—");
        assert_eq!(fields.source, "127.0.0.1:51234");
    }

    #[test]
    fn process_filter_is_case_insensitive_bounded_and_matches_name_not_directory() {
        let mut a = sample_entry();
        a.id = "a".to_owned();
        let mut b = sample_entry();
        b.id = "b".to_owned();
        b.process = "curl.exe".to_owned();
        b.process_path = r"C:\Tools\ChromeTools\curl.exe".to_owned();
        let mut c = sample_entry();
        c.id = "c".to_owned();
        c.process = String::new();
        c.process_path = r"C:\Apps\Firefox\firefox.exe".to_owned();
        let rows = vec![a, b, c];

        let chrome = filter_sort_connections(
            &rows,
            "",
            "cHrOmE",
            false,
            ConnectionNetworkFilter::All,
            ConnectionSort::Target,
            true,
        );
        assert_eq!(
            chrome,
            vec![0],
            "process name matches Chrome.exe, directory ChromeTools alone does not"
        );
        let by_path_basename = filter_sort_connections(
            &rows,
            "",
            "FIREFOX",
            false,
            ConnectionNetworkFilter::All,
            ConnectionSort::Target,
            true,
        );
        assert_eq!(by_path_basename, vec![2]);
        let combined = filter_sort_connections(
            &rows,
            "example",
            "CURL",
            false,
            ConnectionNetworkFilter::Tcp,
            ConnectionSort::Target,
            true,
        );
        assert_eq!(combined, vec![1]);
        let none = filter_sort_connections(
            &rows,
            "",
            "not-found-process",
            false,
            ConnectionNetworkFilter::All,
            ConnectionSort::Target,
            true,
        );
        assert!(none.is_empty());

        let long_query = format!("{}CHROME", "x".repeat(500));
        assert!(
            filter_sort_connections(
                &rows,
                "",
                &long_query,
                false,
                ConnectionNetworkFilter::All,
                ConnectionSort::Target,
                true,
            )
            .is_empty()
        );
        let padded_long = format!("{}{}", " ".repeat(140), "z".repeat(140));
        assert!(
            filter_sort_connections(
                &rows,
                "",
                &padded_long,
                false,
                ConnectionNetworkFilter::All,
                ConnectionSort::Target,
                true,
            )
            .is_empty()
        );
    }
}

#[cfg(test)]
mod process_path_table_privacy_tests {
    use super::connection_detail_fields;
    use crate::pages::connections::model::connection_rule;
    use gpui_proxy_app_service::ConnectionEntry;

    #[test]
    fn process_path_rule_table_label_hides_payload_while_drawer_keeps_it() {
        for rule in ["PROCESS-PATH", "Process-Path", "PROCESS-PATH-WILDCARD"] {
            let entry = ConnectionEntry {
                id: "c-table-path".to_owned(),
                network: "tcp".to_owned(),
                connection_type: "HTTP".to_owned(),
                host: "example.com".to_owned(),
                destination_ip: "1.2.3.4".to_owned(),
                destination_port: Some("443".to_owned()),
                source_ip: "127.0.0.1".to_owned(),
                source_port: Some("50000".to_owned()),
                process: "app.exe".to_owned(),
                process_path: r"C:\Users\TableVictim\PrivateFolder\app.exe".to_owned(),
                rule: rule.to_owned(),
                rule_payload: r"C:\Users\TableVictim\PrivateFolder\payload-name.exe".to_owned(),
                chains: vec!["NodeA".to_owned()],
                provider_chains: Vec::new(),
                upload: 1,
                download: 2,
                start: String::new(),
            };
            let label = connection_rule(&entry);
            assert_eq!(label, "PROCESS-PATH（进程路径见详情）");
            assert!(!label.contains("TableVictim") && !label.contains("payload-name"));
            let fields = connection_detail_fields(&entry);
            assert_eq!(fields.rule_payload, entry.rule_payload);
            assert_eq!(fields.process_path, entry.process_path);
            assert_eq!(fields.rule_type, rule);
        }
    }
}
