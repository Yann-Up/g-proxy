#[cfg(test)]
use std::collections::{BTreeSet, HashMap};

#[cfg(test)]
use gpui_proxy_app_service::RunValueEntry;
use gpui_proxy_app_service::{ConnectionEntry, LogLine, RuleEntry};
#[cfg(test)]
use gpui_proxy_platform::autolaunch::AutoLaunchBackend;
#[cfg(test)]
use gpui_proxy_platform::deeplink::{DeepLinkBackend, DeepLinkValue};
#[cfg(test)]
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};

#[cfg(test)]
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
            network.matches(entry) && (q.is_empty() || search_keys[*index].contains(&q))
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
    let search_keys: Vec<String> = if q.is_empty() {
        Vec::new()
    } else {
        rows.iter()
            .map(|rule| {
                format!(
                    "{}\n{}\n{}\n{}",
                    rule.rule_type.to_lowercase(),
                    rule.payload.to_lowercase(),
                    rule.proxy.to_lowercase(),
                    rule_position(rule)
                )
            })
            .collect()
    };
    let mut indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(index, _)| q.is_empty() || search_keys[*index].contains(&q))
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

fn rate_trend(samples: &[(f64, f64)], upload: bool) -> &'static str {
    if samples.len() < 4 {
        return "平稳 →";
    }
    let window = samples.len().min(20) / 2;
    let pick = |s: &(f64, f64)| if upload { s.0 } else { s.1 };
    let recent = &samples[samples.len() - window..];
    let prior = &samples[samples.len() - 2 * window..samples.len() - window];
    let recent_avg = recent.iter().map(pick).sum::<f64>() / recent.len() as f64;
    let prior_avg = prior.iter().map(pick).sum::<f64>() / prior.len() as f64;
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
    let window = samples.iter().rev().take(10);
    let count = window.clone().count().max(1) as f64;
    let (sum_up, sum_down) = window.fold((0.0, 0.0), |(up, down), s| (up + s.0, down + s.1));
    let current_up = samples.last().map_or(0.0, |s| s.0);
    let current_down = samples.last().map_or(0.0, |s| s.1);
    let peak_up = samples.iter().map(|s| s.0).fold(0.0_f64, f64::max);
    let peak_down = samples.iter().map(|s| s.1).fold(0.0_f64, f64::max);
    TrafficStats {
        current_up,
        current_down,
        avg_up: sum_up / count,
        avg_down: sum_down / count,
        peak_up,
        peak_down,
        up_trend: rate_trend(samples, true),
        down_trend: rate_trend(samples, false),
    }
}

pub(crate) fn traffic_window_samples(samples: &[(f64, f64)]) -> std::sync::Arc<[(f64, f64)]> {
    let capacity = gpui_proxy_app_service::TRAFFIC_SAMPLE_CAPACITY;
    let start = samples.len().saturating_sub(capacity);
    std::sync::Arc::from(&samples[start..])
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
            Self::Debug => "调试",
            Self::Info => "提示",
            Self::Warning => "警告",
            Self::Error => "错误",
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
    pub(crate) name: String,
    pub(crate) present: bool,
    pub(crate) bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoreResourceStatus {
    pub(crate) resolved_core: std::path::PathBuf,
    pub(crate) core_exists: bool,
    pub(crate) source_label: String,
    pub(crate) core_bytes: u64,
    pub(crate) geodata: Vec<GeoResourceState>,
}

pub(crate) fn pending_core_resource_status(
    custom_core: Option<&std::path::Path>,
    explicit_core: Option<&std::path::Path>,
    app_home: &std::path::Path,
) -> CoreResourceStatus {
    let resolved_core = custom_core
        .filter(|p| !p.as_os_str().is_empty())
        .or(explicit_core)
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| app_home.join("core").join("mihomo.exe"));
    CoreResourceStatus {
        core_exists: false,
        resolved_core,
        source_label: "正在后台检查内核资源…".to_owned(),
        core_bytes: 0,
        geodata: ["geoip.metadb", "geosite.dat", "country.mmdb"]
            .into_iter()
            .map(|name| GeoResourceState {
                name: name.to_owned(),
                present: false,
                bytes: 0,
            })
            .collect(),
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

#[cfg(test)]
#[derive(Default)]
pub(crate) struct MemoryAutoLaunchBackend {
    entries: HashMap<String, RunValueEntry>,
}

#[cfg(test)]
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

#[cfg(test)]
#[derive(Default)]
pub(crate) struct MemoryDeepLinkBackend {
    keys: BTreeSet<String>,
    values: HashMap<(String, String), DeepLinkValue>,
}

#[cfg(test)]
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

#[cfg(test)]
#[derive(Default)]
pub(crate) struct MemoryProxyBackend {
    snapshot: ProxySnapshot,
}

#[cfg(test)]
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
