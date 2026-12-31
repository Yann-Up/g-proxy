use crate::i18n::UiLanguage;
use crate::state::formatting::format_bytes;
use std::sync::Arc;

use gpui_kit::*;
use gpui_proxy_app_service::ConnectionEntry;

use crate::state::AppView;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionSort {
    Target,
    Network,
    Process,
    Rule,
    Chains,
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionNetworkFilter {
    All,
    Tcp,
    Udp,
}

pub(crate) fn connection_chains(entry: &ConnectionEntry) -> String {
    if entry.chains.is_empty() {
        "—".to_owned()
    } else {
        entry.chains.join(" → ")
    }
}

pub(crate) fn connection_process(entry: &ConnectionEntry) -> String {
    if !entry.process.is_empty() {
        entry.process.clone()
    } else if !entry.source_ip.is_empty() {
        match &entry.source_port {
            Some(port) if !port.is_empty() => format!("{}:{}", entry.source_ip, port),
            _ => entry.source_ip.clone(),
        }
    } else {
        "—".to_owned()
    }
}

pub(crate) fn connection_rule(entry: &ConnectionEntry) -> String {
    if gpui_proxy_app_service::is_process_path_rule(&entry.rule) {
        return "PROCESS-PATH（进程路径见详情）".to_owned();
    }
    if entry.rule.is_empty() {
        "—".to_owned()
    } else if entry.rule_payload.is_empty() {
        entry.rule.clone()
    } else {
        format!("{} ({})", entry.rule, entry.rule_payload)
    }
}

pub(crate) const MAX_PROCESS_FILTER_CHARS: usize = 128;

const AI_TERMINAL_EXACT_STEMS: [&str; 35] = [
    "claude",
    "codex",
    "cursor",
    "antigravity",
    "windsurf",
    "aider",
    "ollama",
    "lmstudio",
    "openclaw",
    "goose",
    "mcp",
    "node",
    "bun",
    "deno",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "python",
    "python3",
    "pythonw",
    "pip",
    "uv",
    "git",
    "gh",
    "pwsh",
    "powershell",
    "cmd",
    "wt",
    "bash",
    "zsh",
    "sh",
    "curl",
    "cargo",
    "rustc",
];

const AI_TERMINAL_PREFIX_STEMS: [&str; 9] = [
    "claude",
    "codex",
    "cursor",
    "antigravity",
    "windsurf",
    "ollama",
    "mcp",
    "openclaw",
    "python3",
];

fn normalize_process_stem(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    if stem.is_empty() {
        None
    } else {
        Some(stem.to_owned())
    }
}

fn stem_is_ai_terminal(stem: &str) -> bool {
    if AI_TERMINAL_EXACT_STEMS.contains(&stem) {
        return true;
    }
    AI_TERMINAL_PREFIX_STEMS.iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|rest| {
            rest.starts_with('-')
                || rest.starts_with('_')
                || rest.starts_with('.')
                || rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
        })
    })
}

pub(crate) fn is_ai_terminal_process(entry: &ConnectionEntry) -> bool {
    if normalize_process_stem(&entry.process).is_some_and(|stem| stem_is_ai_terminal(&stem)) {
        return true;
    }
    crate::pages::connections::detail::process_basename(&entry.process_path)
        .and_then(normalize_process_stem)
        .is_some_and(|stem| stem_is_ai_terminal(&stem))
}

pub(crate) fn process_name_matches(entry: &ConnectionEntry, process_query: &str) -> bool {
    let bounded: String = process_query
        .trim()
        .chars()
        .take(MAX_PROCESS_FILTER_CHARS)
        .collect();
    let pq = bounded.trim().to_lowercase();
    if pq.is_empty() {
        return true;
    }
    if entry.process.to_lowercase().contains(&pq) {
        return true;
    }
    crate::pages::connections::detail::process_basename(&entry.process_path)
        .is_some_and(|base| base.to_lowercase().contains(&pq))
}

pub(crate) fn filter_sort_connections(
    rows: &[ConnectionEntry],
    query: &str,
    process_query: &str,
    ai_terminal_only: bool,
    network: ConnectionNetworkFilter,
    sort: ConnectionSort,
    ascending: bool,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    let sort_keys: Vec<String> =
        if matches!(sort, ConnectionSort::Upload | ConnectionSort::Download) {
            Vec::new()
        } else {
            rows.iter()
                .map(|entry| match sort {
                    ConnectionSort::Target => entry.target_display().to_lowercase(),
                    ConnectionSort::Network => entry.network.to_lowercase(),
                    ConnectionSort::Process => connection_process(entry).to_lowercase(),
                    ConnectionSort::Rule => connection_rule(entry).to_lowercase(),
                    ConnectionSort::Chains => connection_chains(entry).to_lowercase(),
                    ConnectionSort::Upload | ConnectionSort::Download => String::new(),
                })
                .collect()
        };
    let search_keys: Vec<String> = if q.is_empty() {
        Vec::new()
    } else {
        rows.iter()
            .map(|entry| {
                let mut text = String::new();
                for part in [
                    &entry.host,
                    &entry.destination_ip,
                    &entry.process,
                    &entry.process_path,
                    &entry.rule,
                    &entry.rule_payload,
                    &entry.id,
                ] {
                    text.push_str(&part.to_lowercase());
                    text.push('\n');
                }
                let target = entry.target_display().to_lowercase();
                text.push_str(&target);
                text.push('\n');
                for chain in &entry.chains {
                    text.push_str(&chain.to_lowercase());
                    text.push('\n');
                }
                text
            })
            .collect()
    };

    let mut indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(index, entry)| {
            network.matches(entry)
                && (!ai_terminal_only || is_ai_terminal_process(entry))
                && process_name_matches(entry, process_query)
                && (q.is_empty() || search_keys[*index].contains(&q))
        })
        .map(|(index, _)| index)
        .collect();

    indices.sort_by(|&a, &b| {
        let left = &rows[a];
        let right = &rows[b];
        let ordering = match sort {
            ConnectionSort::Target
            | ConnectionSort::Process
            | ConnectionSort::Rule
            | ConnectionSort::Chains => sort_keys[a].cmp(&sort_keys[b]),
            ConnectionSort::Network => sort_keys[a]
                .cmp(&sort_keys[b])
                .then_with(|| left.connection_type.cmp(&right.connection_type)),
            ConnectionSort::Upload => left.upload.cmp(&right.upload),
            ConnectionSort::Download => left.download.cmp(&right.download),
        };
        let primary = if ascending {
            ordering
        } else {
            ordering.reverse()
        };
        primary.then_with(|| left.id.cmp(&right.id))
    });
    indices
}

pub(crate) fn reconcile_connection_selection(
    selected: &mut Option<String>,
    rows: &[ConnectionEntry],
) -> bool {
    if let Some(id) = selected.as_deref()
        && !rows.iter().any(|entry| entry.id == id)
    {
        *selected = None;
        return true;
    }
    false
}

pub(crate) fn format_rate(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec < 0.0 {
        return "0 B/s".to_owned();
    }
    format!("{}/s", format_bytes(bytes_per_sec.round() as u64))
}

pub(crate) fn manual_ingress_hint_needed(sysproxy_enabled: bool, tun_active: bool) -> bool {
    !sysproxy_enabled && !tun_active
}

pub(crate) fn polling_status_label(
    polling: bool,
    polls_completed: u64,
    lang: UiLanguage,
) -> String {
    match (polling, lang) {
        (true, UiLanguage::ZhCn) => format!("本地轮询中 · 已完成 {polls_completed} 次"),
        (false, UiLanguage::ZhCn) => format!("本地轮询已停止 · 已完成 {polls_completed} 次"),
        (true, UiLanguage::EnUs) => {
            format!("Local polling · {polls_completed} polls completed")
        }
        (false, UiLanguage::EnUs) => {
            format!("Local polling stopped · {polls_completed} polls completed")
        }
    }
}

pub(crate) fn polling_context_note(
    window_visible: bool,
    filtered: usize,
    loaded: usize,
    show_manual_ingress_hint: bool,
    lang: UiLanguage,
) -> String {
    let base = match (window_visible, lang) {
        (true, UiLanguage::ZhCn) => format!("窗口可见 · 显示 {filtered} / {loaded} 个匹配项"),
        (false, UiLanguage::ZhCn) => format!("窗口隐藏 · 已停止轮询 · 显示 {filtered} 项"),
        (true, UiLanguage::EnUs) => {
            format!("Window visible · showing {filtered} / {loaded} matches")
        }
        (false, UiLanguage::EnUs) => {
            format!("Window hidden · polling stopped · {filtered} shown")
        }
    };
    if !show_manual_ingress_hint {
        return base;
    }
    match lang {
        UiLanguage::ZhCn => format!(
            "{base} · 系统代理与 TUN 未开启，仅统计手动接入本地端口的连接（轮询为本机回环通信，不访问外网）"
        ),
        UiLanguage::EnUs => format!(
            "{base} · System proxy & TUN off: only manual local-port ingress (loopback-only polling, no internet)"
        ),
    }
}

impl ConnectionNetworkFilter {
    pub(crate) const ALL: [Self; 3] = [Self::All, Self::Tcp, Self::Udp];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    pub(crate) fn matches(self, entry: &ConnectionEntry) -> bool {
        match self {
            Self::All => true,
            Self::Tcp => entry.network.eq_ignore_ascii_case("tcp"),
            Self::Udp => entry.network.eq_ignore_ascii_case("udp"),
        }
    }
}

impl AppView {
    pub(crate) fn rebuild_connection_cache(&mut self) {
        let rows = self.connections.conn_rows_cache.clone();
        let indices = filter_sort_connections(
            &rows,
            &self.connections.conn_query,
            &self.connections.conn_process_query,
            self.connections.conn_ai_terminal_only,
            self.connections.conn_network_filter,
            self.connections.conn_sort,
            self.connections.conn_sort_asc,
        );
        self.connections.conn_filtered_cache = Arc::new(indices);
    }

    pub(crate) fn toggle_conn_sort(&mut self, sort: ConnectionSort, cx: &mut Context<Self>) {
        if self.connections.conn_sort == sort {
            self.connections.conn_sort_asc = !self.connections.conn_sort_asc;
        } else {
            self.connections.conn_sort = sort;
            self.connections.conn_sort_asc =
                !matches!(sort, ConnectionSort::Upload | ConnectionSort::Download);
        }
        self.rebuild_connection_cache();
        cx.notify();
    }

    pub(crate) fn select_connection(&mut self, id: String, cx: &mut Context<Self>) {
        if self.connections.selected_connection_id.as_deref() == Some(id.as_str()) {
            return;
        }
        self.connections.selected_connection_id = Some(id);
        cx.notify();
    }

    pub(crate) fn open_connection_detail(&mut self, id: String, cx: &mut Context<Self>) {
        self.connections.selected_connection_id = Some(id);
        cx.notify();
    }

    pub(crate) fn close_connection_detail(&mut self, cx: &mut Context<Self>) {
        self.connections.selected_connection_id = None;
        cx.notify();
    }
}
