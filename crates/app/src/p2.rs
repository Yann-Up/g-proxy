use std::collections::{BTreeSet, HashMap};

use gpui_proxy_app_service::{ConnectionEntry, LogLine, RuleEntry, RunValueEntry};
use gpui_proxy_platform::autolaunch::AutoLaunchBackend;
use gpui_proxy_platform::deeplink::{DeepLinkBackend, DeepLinkValue};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};

const REG_SZ: u32 = 1;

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

impl ConnectionNetworkFilter {
    pub(crate) const ALL: [Self; 3] = [Self::All, Self::Tcp, Self::Udp];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    fn matches(self, entry: &ConnectionEntry) -> bool {
        match self {
            Self::All => true,
            Self::Tcp => entry.network.eq_ignore_ascii_case("tcp"),
            Self::Udp => entry.network.eq_ignore_ascii_case("udp"),
        }
    }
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
    if entry.rule.is_empty() {
        "—".to_owned()
    } else if entry.rule_payload.is_empty() {
        entry.rule.clone()
    } else {
        format!("{} ({})", entry.rule, entry.rule_payload)
    }
}

pub(crate) fn filter_sort_connections(
    rows: &[ConnectionEntry],
    query: &str,
    network: ConnectionNetworkFilter,
    sort: ConnectionSort,
    ascending: bool,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    let mut indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            network.matches(entry)
                && (q.is_empty()
                    || entry.host.to_lowercase().contains(&q)
                    || entry.destination_ip.to_lowercase().contains(&q)
                    || entry.target_display().to_lowercase().contains(&q)
                    || entry.process.to_lowercase().contains(&q)
                    || entry.process_path.to_lowercase().contains(&q)
                    || entry.rule.to_lowercase().contains(&q)
                    || entry.rule_payload.to_lowercase().contains(&q)
                    || entry.chains.iter().any(|c| c.to_lowercase().contains(&q))
                    || entry.id.to_lowercase().contains(&q))
        })
        .map(|(index, _)| index)
        .collect();

    indices.sort_by(|&a, &b| {
        let left = &rows[a];
        let right = &rows[b];
        let ordering = match sort {
            ConnectionSort::Target => left
                .target_display()
                .to_lowercase()
                .cmp(&right.target_display().to_lowercase()),
            ConnectionSort::Network => left
                .network
                .to_lowercase()
                .cmp(&right.network.to_lowercase())
                .then_with(|| left.connection_type.cmp(&right.connection_type)),
            ConnectionSort::Process => connection_process(left)
                .to_lowercase()
                .cmp(&connection_process(right).to_lowercase()),
            ConnectionSort::Rule => connection_rule(left)
                .to_lowercase()
                .cmp(&connection_rule(right).to_lowercase()),
            ConnectionSort::Chains => connection_chains(left)
                .to_lowercase()
                .cmp(&connection_chains(right).to_lowercase()),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleSort {
    Position,
    RuleType,
    Payload,
    Proxy,
}

impl RuleSort {
    pub(crate) const ALL: [Self; 4] = [Self::Position, Self::RuleType, Self::Payload, Self::Proxy];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Position => "序号",
            Self::RuleType => "类型",
            Self::Payload => "匹配内容",
            Self::Proxy => "目标策略",
        }
    }
}

pub(crate) fn rule_position(rule: &RuleEntry) -> usize {
    rule.position.saturating_add(1)
}

pub(crate) fn filter_sort_rules(
    rows: &[RuleEntry],
    query: &str,
    sort: RuleSort,
    ascending: bool,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    let mut indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, rule)| {
            q.is_empty()
                || rule.rule_type.to_lowercase().contains(&q)
                || rule.payload.to_lowercase().contains(&q)
                || rule.proxy.to_lowercase().contains(&q)
                || rule_position(rule).to_string().contains(&q)
        })
        .map(|(index, _)| index)
        .collect();

    indices.sort_by(|&a, &b| {
        let left = &rows[a];
        let right = &rows[b];
        let ordering = match sort {
            RuleSort::Position => rule_position(left).cmp(&rule_position(right)),
            RuleSort::RuleType => left.rule_type.cmp(&right.rule_type),
            RuleSort::Payload => left.payload.cmp(&right.payload),
            RuleSort::Proxy => left.proxy.cmp(&right.proxy),
        };
        let primary = if ascending {
            ordering
        } else {
            ordering.reverse()
        };
        primary.then_with(|| left.position.cmp(&right.position))
    });
    indices
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TrafficStats {
    pub(crate) current_up: f64,
    pub(crate) current_down: f64,
    pub(crate) avg_up: f64,
    pub(crate) avg_down: f64,
    pub(crate) peak_up: f64,
    pub(crate) peak_down: f64,
    pub(crate) up_trend: &'static str,
    pub(crate) down_trend: &'static str,
}

fn rate_trend(samples: &[f64]) -> &'static str {
    if samples.len() < 4 {
        return "平稳 →";
    }
    let window = samples.len().min(20) / 2;
    let recent = &samples[samples.len() - window..];
    let prior = &samples[samples.len() - 2 * window..samples.len() - window];
    let recent_avg = recent.iter().sum::<f64>() / recent.len() as f64;
    let prior_avg = prior.iter().sum::<f64>() / prior.len() as f64;
    let threshold = prior_avg.max(1024.0) * 0.08;
    if recent_avg > prior_avg + threshold {
        "上升 ↑"
    } else if recent_avg + threshold < prior_avg {
        "下降 ↓"
    } else {
        "平稳 →"
    }
}

pub(crate) fn traffic_stats(samples: &[(f64, f64)]) -> TrafficStats {
    let window: Vec<(f64, f64)> = samples.iter().rev().take(10).rev().copied().collect();
    let count = window.len().max(1) as f64;
    let current_up = samples.last().map_or(0.0, |s| s.0);
    let current_down = samples.last().map_or(0.0, |s| s.1);
    let avg_up = window.iter().map(|s| s.0).sum::<f64>() / count;
    let avg_down = window.iter().map(|s| s.1).sum::<f64>() / count;
    let peak_up = samples.iter().map(|s| s.0).fold(0.0_f64, f64::max);
    let peak_down = samples.iter().map(|s| s.1).fold(0.0_f64, f64::max);
    let ups: Vec<f64> = samples.iter().map(|s| s.0).collect();
    let downs: Vec<f64> = samples.iter().map(|s| s.1).collect();
    TrafficStats {
        current_up,
        current_down,
        avg_up,
        avg_down,
        peak_up,
        peak_down,
        up_trend: rate_trend(&ups),
        down_trend: rate_trend(&downs),
    }
}

pub(crate) fn chart_max_y(samples: &[(f64, f64)]) -> f64 {
    let peak = samples
        .iter()
        .flat_map(|(up, down)| [*up, *down])
        .filter(|v| v.is_finite() && *v >= 0.0)
        .fold(0.0_f64, f64::max);
    (peak * 1.15).max(1024.0)
}

pub(crate) fn series_points(
    samples: &[(f64, f64)],
    upload: bool,
    max_y: f64,
    left: f32,
    top: f32,
    width: f32,
    height: f32,
) -> Vec<(f32, f32)> {
    let count = samples.len();
    if count == 0 {
        return Vec::new();
    }
    let max_y = if max_y > 0.0 && max_y.is_finite() {
        max_y
    } else {
        1.0
    };
    samples
        .iter()
        .enumerate()
        .map(|(index, (up, down))| {
            let raw = if upload { *up } else { *down };
            let value = if raw.is_finite() {
                raw.clamp(0.0, max_y)
            } else {
                0.0
            };
            let x = if count == 1 {
                left + width
            } else {
                left + width * (index as f32 / (count - 1) as f32)
            };
            let y = top + height - height * (value / max_y) as f32;
            (x, y)
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogLevelFilter {
    All,
    Debug,
    Info,
    Warning,
    Error,
}

impl LogLevelFilter {
    pub(crate) const ALL: [Self; 5] = [
        Self::All,
        Self::Debug,
        Self::Info,
        Self::Warning,
        Self::Error,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warning => "WARNING",
            Self::Error => "ERROR",
        }
    }

    fn matches(self, log_type: &str) -> bool {
        let kind = log_type.to_ascii_lowercase();
        match self {
            Self::All => true,
            Self::Debug => kind == "debug",
            Self::Info => kind == "info",
            Self::Warning => kind == "warning" || kind == "warn",
            Self::Error => kind == "error",
        }
    }
}

pub(crate) fn normalize_log_level(log_type: &str) -> &'static str {
    match log_type.to_ascii_lowercase().as_str() {
        "debug" => "DEBUG",
        "warning" | "warn" => "WARN",
        "error" => "ERROR",
        "info" => "INFO",
        _ => "INFO",
    }
}

pub(crate) fn filter_log_indices(
    entries: &[LogLine],
    level: LogLevelFilter,
    query: &str,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            level.matches(&entry.log_type)
                && (q.is_empty() || entry.payload.to_lowercase().contains(&q))
        })
        .map(|(index, _)| index)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShareLinkPreviewItem {
    pub(crate) line: usize,
    pub(crate) scheme: String,
    pub(crate) display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShareLinkSkipItem {
    pub(crate) line: usize,
    pub(crate) scheme: String,
    pub(crate) reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ShareLinkPreview {
    pub(crate) items: Vec<ShareLinkPreviewItem>,
    pub(crate) skipped: Vec<ShareLinkSkipItem>,
}

pub(crate) fn is_share_link_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    for (i, ch) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*ch as usize] = i as u8;
    }
    for (i, ch) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        .iter()
        .enumerate()
    {
        table[*ch as usize] = i as u8;
    }
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b" \t\r\n".contains(b)).collect();
    if cleaned.is_empty() || cleaned.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4 + 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for b in cleaned {
        if b == b'=' {
            break;
        }
        let val = table[b as usize];
        if val == 255 {
            return None;
        }
        acc = (acc << 6) | val as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn extract_json_ps(json_text: &str) -> Option<String> {
    let bytes = json_text.as_bytes();
    for key in ["\"ps\"", "\"name\""] {
        let mut search_from = 0usize;
        while let Some(rel) = json_text[search_from..].find(key) {
            let key_pos = search_from + rel + key.len();
            let mut cursor = key_pos;
            while cursor < bytes.len() && (bytes[cursor] as char).is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= bytes.len() || bytes[cursor] != b':' {
                search_from = key_pos;
                continue;
            }
            cursor += 1;
            while cursor < bytes.len() && (bytes[cursor] as char).is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= bytes.len() || bytes[cursor] != b'"' {
                search_from = cursor;
                continue;
            }
            cursor += 1;
            let mut value = String::new();
            let mut escaped = false;
            while cursor < bytes.len() {
                let ch = bytes[cursor] as char;
                if escaped {
                    value.push(match ch {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        other => other,
                    });
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    return Some(value.trim().to_owned()).filter(|s| !s.is_empty());
                } else {
                    value.push(ch);
                }
                cursor += 1;
            }
            search_from = key_pos;
        }
    }
    None
}

fn sanitize_preview_name(raw: &str, fallback: String) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback;
    }
    let safe: String = trimmed
        .chars()
        .filter(|c| !c.is_control() && *c != '@')
        .take(48)
        .collect();
    if safe.is_empty() { fallback } else { safe }
}

pub(crate) fn preview_share_links(text: &str) -> ShareLinkPreview {
    let mut preview = ShareLinkPreview::default();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((scheme_raw, body)) = line.split_once("://") else {
            preview.skipped.push(ShareLinkSkipItem {
                line: line_no,
                scheme: "—".to_owned(),
                reason: "不是 scheme:// 格式的分享链接".to_owned(),
            });
            continue;
        };
        let scheme = scheme_raw.to_ascii_lowercase();
        if !is_share_link_scheme(&scheme) || body.trim().is_empty() {
            preview.skipped.push(ShareLinkSkipItem {
                line: line_no,
                scheme: "—".to_owned(),
                reason: "分享链接格式无效或内容为空".to_owned(),
            });
            continue;
        }
        let fragment = line.split_once('#').map(|(_, frag)| percent_decode(frag));
        let display_name = match scheme.as_str() {
            "ss" => fragment.unwrap_or_else(|| format!("SS 节点 {line_no}")),
            "trojan" | "vless" => {
                let label = if scheme == "trojan" {
                    "Trojan"
                } else {
                    "VLESS"
                };
                fragment.unwrap_or_else(|| format!("{label} 节点 {line_no}"))
            }
            "vmess" => {
                let Some(decoded) = decode_base64_flexible(body.split('#').next().unwrap_or(body))
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                else {
                    preview.skipped.push(ShareLinkSkipItem {
                        line: line_no,
                        scheme: scheme.clone(),
                        reason: "vmess 内容不是有效的 Base64 文本".to_owned(),
                    });
                    continue;
                };
                extract_json_ps(&decoded).unwrap_or_else(|| format!("VMess 节点 {line_no}"))
            }
            _ => {
                preview.skipped.push(ShareLinkSkipItem {
                    line: line_no,
                    scheme: scheme.clone(),
                    reason: "暂不支持的分享链接协议（支持 ss/vmess/trojan/vless）".to_owned(),
                });
                continue;
            }
        };
        let fallback = format!("{} 节点 {line_no}", scheme.to_ascii_uppercase());
        preview.items.push(ShareLinkPreviewItem {
            line: line_no,
            scheme,
            display_name: sanitize_preview_name(&display_name, fallback),
        });
    }
    preview
}

pub(crate) fn format_rate(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec < 0.0 {
        return "0 B/s".to_owned();
    }
    format!(
        "{}/s",
        crate::ui::format_bytes(bytes_per_sec.round() as u64)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeoResourceState {
    pub(crate) name: &'static str,
    pub(crate) present: bool,
    pub(crate) bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoreResourceStatus {
    pub(crate) resolved_core: std::path::PathBuf,
    pub(crate) core_exists: bool,
    pub(crate) source_label: &'static str,
    pub(crate) core_bytes: u64,
    pub(crate) geodata: Vec<GeoResourceState>,
}

fn make_absolute_with_cwd(path: &std::path::Path, cwd: &std::path::Path) -> std::path::PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    if std::env::current_dir().ok().as_deref() == Some(cwd)
        && let Ok(abs) = std::path::absolute(path)
    {
        return abs;
    }
    cwd.join(path)
}

// Mirrors AppActor's private `resolve_core_path` for the standard backend branch
// (main.rs never sets `supervisor_options`): custom and explicit paths are returned
// unconditionally, otherwise first `.exists()` candidate, else candidates[0].
pub(crate) fn inspect_core_resources(
    custom_core: Option<&std::path::Path>,
    explicit_core: Option<&std::path::Path>,
    app_home: &std::path::Path,
    exe_dir: Option<&std::path::Path>,
    cwd: &std::path::Path,
    repo_core: &std::path::Path,
) -> CoreResourceStatus {
    let user_core_dir = app_home.join("core");
    let user_core_candidate = (
        user_core_dir.join("mihomo.exe"),
        "用户 Core 目录（安装器同步）",
    );

    let forced: Option<(std::path::PathBuf, &'static str)> = custom_core
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| (make_absolute_with_cwd(p, cwd), "自定义内核路径"))
        .or_else(|| explicit_core.map(|p| (make_absolute_with_cwd(p, cwd), "环境变量指定内核")));

    let (resolved_core, source_label) = if let Some(pair) = forced {
        pair
    } else {
        let mut candidates: Vec<(std::path::PathBuf, &'static str)> = Vec::new();
        candidates.push(user_core_candidate);
        if let Some(dir) = exe_dir {
            candidates.push((
                dir.join("resources").join("core").join("mihomo.exe"),
                "安装程序资源目录",
            ));
            candidates.push((dir.join("mihomo.exe"), "可执行文件同级目录"));
        }
        candidates.push((repo_core.to_path_buf(), "仓库内置资源"));
        candidates.push((
            make_absolute_with_cwd(std::path::Path::new("resources/core/mihomo.exe"), cwd),
            "工作目录 resources/core",
        ));
        candidates
            .iter()
            .find(|(path, _)| path.exists())
            .cloned()
            .unwrap_or_else(|| candidates[0].clone())
    };

    let core_bytes = std::fs::metadata(&resolved_core).map_or(0, |m| m.len());
    let mut geodata = Vec::new();
    for name in ["geoip.metadb", "geosite.dat", "country.mmdb"] {
        let in_user = user_core_dir.join(name);
        let next_to_exe = resolved_core.parent().unwrap_or(&user_core_dir).join(name);
        let chosen = if in_user.is_file() {
            in_user
        } else {
            next_to_exe
        };
        let bytes = std::fs::metadata(&chosen).map_or(0, |m| m.len());
        geodata.push(GeoResourceState {
            name,
            present: bytes > 0,
            bytes,
        });
    }
    CoreResourceStatus {
        core_exists: resolved_core.is_file() && core_bytes > 0,
        resolved_core,
        source_label,
        core_bytes,
        geodata,
    }
}

pub(crate) fn log_snapshot_needs_ui_update(
    current: &gpui_proxy_app_service::LogSnapshot,
    next: &gpui_proxy_app_service::LogSnapshot,
) -> bool {
    next.epoch != current.epoch
        || next.received_total != current.received_total
        || next.entries.len() != current.entries.len()
        || next.evicted_oldest != current.evicted_oldest
        || next.dropped_frames != current.dropped_frames
        || next.invalid_frames != current.invalid_frames
        || next.status != current.status
}

pub(crate) fn log_drop_stats_text(
    snapshot: &gpui_proxy_app_service::LogSnapshot,
    filtered_count: usize,
) -> String {
    let dropped = snapshot.total_dropped();
    format!(
        "缓冲 {} / {} 条 · 当前筛选显示 {} 条（隐藏 {} 条） · 累计接收 {} · 丢弃/淘汰合计 {} · 无效帧 {}",
        snapshot.entries.len(),
        snapshot.capacity,
        filtered_count,
        snapshot.entries.len().saturating_sub(filtered_count),
        snapshot.received_total,
        dropped,
        snapshot.invalid_frames
    )
}

#[derive(Default)]
pub(crate) struct MemoryAutoLaunchBackend {
    entries: HashMap<String, RunValueEntry>,
}

impl AutoLaunchBackend for MemoryAutoLaunchBackend {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        Ok(self.entries.get(value_name).cloned())
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.entries.insert(
            value_name.to_owned(),
            RunValueEntry {
                reg_type: REG_SZ,
                data: data.to_owned(),
            },
        );
        Ok(())
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.entries.remove(value_name);
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct MemoryDeepLinkBackend {
    keys: BTreeSet<String>,
    values: HashMap<(String, String), DeepLinkValue>,
}

impl DeepLinkBackend for MemoryDeepLinkBackend {
    fn read_value(
        &mut self,
        subkey: &str,
        value_name: &str,
    ) -> anyhow::Result<Option<DeepLinkValue>> {
        Ok(self
            .values
            .get(&(subkey.to_owned(), value_name.to_owned()))
            .cloned())
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.keys.insert(subkey.to_owned());
        self.values.insert(
            (subkey.to_owned(), value_name.to_owned()),
            DeepLinkValue {
                reg_type: REG_SZ,
                data: data.to_owned(),
            },
        );
        Ok(())
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> anyhow::Result<()> {
        self.values
            .remove(&(subkey.to_owned(), value_name.to_owned()));
        Ok(())
    }

    fn delete_key_if_empty(&mut self, subkey: &str) -> anyhow::Result<()> {
        let prefix = format!("{subkey}\\");
        let has_values = self.values.keys().any(|(key, _)| key == subkey);
        let has_children = self.keys.iter().any(|key| key.starts_with(&prefix));
        if !has_values && !has_children {
            self.keys.remove(subkey);
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct MemoryProxyBackend {
    snapshot: ProxySnapshot,
}

impl ProxyBackend for MemoryProxyBackend {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.snapshot.clone())
    }

    fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> anyhow::Result<()> {
        match key {
            ProxyKey::ProxyEnable => self.snapshot.proxy_enable = value.clone(),
            ProxyKey::ProxyServer => self.snapshot.proxy_server = value.clone(),
            ProxyKey::ProxyOverride => self.snapshot.proxy_override = value.clone(),
        }
        Ok(())
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}
