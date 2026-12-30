use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusyOperation {
    pub operation_id: String,
    pub op_seq: u64,
    pub kind: CommandKind,
    pub profile_id: Option<String>,
    pub group: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelayProbeSnapshot {
    pub label: String,
    pub finished: usize,
    pub total: usize,
    pub available: usize,
    pub timed_out: usize,
    pub current_target: Option<String>,
    pub test_url: String,
    pub is_group_probe: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BusySnapshot {
    pub active: Option<BusyOperation>,
    pub queued: u32,
    pub refreshing_profiles: BTreeSet<String>,
    pub testing_nodes: BTreeSet<String>,
    pub testing_groups: BTreeSet<String>,
    pub delay_probe: Option<DelayProbeSnapshot>,
    pub selecting_groups: BTreeSet<String>,
    pub fetching_providers: bool,
    pub refreshing_proxy_providers: BTreeSet<String>,
    pub refreshing_rule_providers: BTreeSet<String>,
    pub healthcheck_proxy_providers: BTreeSet<String>,
    pub refresh_all_proxy_providers: bool,
    pub refresh_all_rule_providers: bool,
    pub healthcheck_all_proxy_providers: bool,
    pub dropped_events: u64,
}

pub const DEFAULT_MAX_CONNECTIONS: usize = 16_384;

pub const DEFAULT_MAX_RULES: usize = 65_536;

pub fn bounded_field(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_string()
    } else {
        value.chars().take(max_chars).collect()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionEntry {
    pub id: String,
    pub network: String,
    pub connection_type: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: Option<String>,
    pub source_ip: String,
    pub source_port: Option<String>,
    pub process: String,
    pub process_path: String,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub provider_chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

impl std::fmt::Debug for ConnectionEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let process_path = if self.process_path.is_empty() {
            ""
        } else {
            "<redacted-path>"
        };
        let rule_payload = if core_manager::logs::is_process_path_rule(&self.rule) {
            "<redacted-path>".to_string()
        } else {
            crate::redact::redact_text(&self.rule_payload, &[])
        };
        f.debug_struct("ConnectionEntry")
            .field("id", &self.id)
            .field("network", &self.network)
            .field("connection_type", &self.connection_type)
            .field("host", &self.host)
            .field("destination_ip", &self.destination_ip)
            .field("destination_port", &self.destination_port)
            .field("source_ip", &self.source_ip)
            .field("source_port", &self.source_port)
            .field("process", &self.process)
            .field("process_path", &process_path)
            .field("rule", &self.rule)
            .field("rule_payload", &rule_payload)
            .field("chains", &self.chains)
            .field("provider_chains", &self.provider_chains)
            .field("upload", &self.upload)
            .field("download", &self.download)
            .field("start", &self.start)
            .finish()
    }
}

impl ConnectionEntry {
    pub fn from_info(info: &ConnectionInfo) -> Self {
        Self {
            id: bounded_field(&info.id, 128),
            network: bounded_field(&info.metadata.network, 32),
            connection_type: bounded_field(&info.metadata.connection_type, 32),
            host: bounded_field(&info.metadata.host, 512),
            destination_ip: bounded_field(&info.metadata.destination_ip, 64),
            destination_port: info
                .metadata
                .destination_port
                .as_deref()
                .map(|v| bounded_field(v, 16)),
            source_ip: bounded_field(&info.metadata.source_ip, 64),
            source_port: info
                .metadata
                .source_port
                .as_deref()
                .map(|v| bounded_field(v, 16)),
            process: bounded_field(&info.metadata.process, 512),
            process_path: bounded_field(&info.metadata.process_path, 1024),
            rule: bounded_field(&info.rule, 128),
            rule_payload: bounded_field(&info.rule_payload, 512),
            chains: info
                .chains
                .iter()
                .take(64)
                .map(|c| bounded_field(c, 256))
                .collect(),
            provider_chains: info
                .provider_chains
                .iter()
                .take(64)
                .map(|c| bounded_field(c, 256))
                .collect(),
            upload: info.upload,
            download: info.download,
            start: bounded_field(&info.start, 64),
        }
    }

    pub fn target_display(&self) -> String {
        if !self.host.is_empty() {
            match &self.destination_port {
                Some(port) if !port.is_empty() => format!("{}:{}", self.host, port),
                _ => self.host.clone(),
            }
        } else {
            match &self.destination_port {
                Some(port) if !port.is_empty() => {
                    format!("{}:{}", self.destination_ip, port)
                }
                _ => self.destination_ip.clone(),
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionsSnapshot {
    pub core_generation: Option<String>,
    pub op_seq: u64,
    pub download_total: u64,
    pub upload_total: u64,
    pub connections: Vec<ConnectionEntry>,
    pub total_count: usize,
    pub truncated: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEntry {
    pub position: usize,
    pub index: Option<u64>,
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
}

impl RuleEntry {
    pub fn from_info(position: usize, info: &RuleInfo) -> Self {
        Self {
            position,
            index: info.index,
            rule_type: bounded_field(&info.rule_type, 64),
            payload: bounded_field(&info.payload, 1024),
            proxy: bounded_field(&info.proxy, 256),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RulesSnapshot {
    pub core_generation: Option<String>,
    pub op_seq: u64,
    pub rules: Vec<RuleEntry>,
    pub total_count: usize,
    pub truncated: bool,
    pub last_error: Option<String>,
}

impl PartialEq<ConnectionsSnapshot> for Arc<ConnectionsSnapshot> {
    fn eq(&self, other: &ConnectionsSnapshot) -> bool {
        self.as_ref() == other
    }
}

impl PartialEq<RulesSnapshot> for Arc<RulesSnapshot> {
    fn eq(&self, other: &RulesSnapshot) -> bool {
        self.as_ref() == other
    }
}
