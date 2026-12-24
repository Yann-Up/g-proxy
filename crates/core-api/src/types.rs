use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::error::redact_text;

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn optional_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(
        Option::<Value>::deserialize(deserializer)?.and_then(|v| match v {
            Value::Null => None,
            Value::String(s) => Some(s),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }),
    )
}

fn char_prefix(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionInfo {
    #[serde(default)]
    pub version: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunRuntimeConfig {
    pub enable: bool,
    pub stack: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeConfigs {
    #[serde(rename = "mixed-port")]
    pub mixed_port: u16,
    pub port: u16,
    #[serde(rename = "socks-port")]
    pub socks_port: u16,
    pub mode: String,
    #[serde(rename = "allow-lan")]
    pub allow_lan: bool,
    #[serde(rename = "bind-address")]
    pub bind_address: Option<String>,
    pub tun: TunRuntimeConfig,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyHistory {
    pub time: String,
    pub delay: u64,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub now: Option<String>,
    pub all: Vec<String>,
    pub history: Vec<ProxyHistory>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for ProxyInfo {
    fn default() -> Self {
        Self {
            name: String::new(),
            proxy_type: String::new(),
            now: None,
            all: Vec::new(),
            history: Vec::new(),
            extra: Map::new(),
        }
    }
}

impl fmt::Debug for ProxyInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyInfo")
            .field("name", &self.name)
            .field("proxy_type", &self.proxy_type)
            .field("now", &self.now)
            .field("all", &self.all)
            .field("history", &self.history)
            .field("extra_field_count", &self.extra.len())
            .finish()
    }
}

impl ProxyInfo {
    pub fn last_raw_delay(&self) -> Option<u64> {
        self.history.last().map(|h| h.delay)
    }

    /// Delay suitable for display, per design §7: empty history, `0`, or a delay at or above the
    /// test timeout all mean unavailable/timeout and return `None`.
    pub fn effective_delay_ms(&self, timeout_ms: u32) -> Option<u32> {
        let raw = self.last_raw_delay()?;
        if raw == 0 || raw >= u64::from(timeout_ms) {
            return None;
        }
        u32::try_from(raw).ok()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxiesResponse {
    pub proxies: BTreeMap<String, ProxyInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadConfigRequest {
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectProxyRequest {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleInfo {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
    pub index: Option<u64>,
    pub size: Option<i64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl RuleInfo {
    pub fn stats(&self) -> Option<RuleStats> {
        self.extra
            .get("extra")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleStats {
    pub disabled: bool,
    #[serde(rename = "hitCount")]
    pub hit_count: u64,
    #[serde(rename = "hitAt")]
    pub hit_at: String,
    #[serde(rename = "missCount")]
    pub miss_count: u64,
    #[serde(rename = "missAt")]
    pub miss_at: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for RuleInfo {
    fn default() -> Self {
        Self {
            rule_type: String::new(),
            payload: String::new(),
            proxy: String::new(),
            index: None,
            size: None,
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub rules: Vec<RuleInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayResponse {
    pub delay: u32,
}

/// Wraps an event from a specific mihomo process instance so callers can drop late events from
/// superseded `core_generation`s (design §§6.3, 9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationEvent<T> {
    pub core_generation: Uuid,
    pub payload: T,
}

impl<T> GenerationEvent<T> {
    pub fn is_for(&self, expected: Uuid) -> bool {
        self.core_generation == expected
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GenerationFilter {
    current: Option<Uuid>,
}

impl GenerationFilter {
    pub fn new(current: Option<Uuid>) -> Self {
        Self { current }
    }

    pub fn set_current(&mut self, current: Option<Uuid>) {
        self.current = current;
    }

    pub fn current(&self) -> Option<Uuid> {
        self.current
    }

    pub fn accepts(&self, generation: Uuid) -> bool {
        self.current == Some(generation)
    }

    pub fn accept_event<T>(&self, event: &GenerationEvent<T>) -> bool {
        self.accepts(event.core_generation)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionsResponse {
    #[serde(rename = "downloadTotal")]
    pub download_total: u64,
    #[serde(rename = "uploadTotal")]
    pub upload_total: u64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub connections: Vec<ConnectionInfo>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionInfo {
    pub id: String,
    pub metadata: ConnectionMetadata,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub chains: Vec<String>,
    #[serde(
        rename = "providerChains",
        default,
        deserialize_with = "null_as_default"
    )]
    pub provider_chains: Vec<String>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl fmt::Debug for ConnectionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionInfo")
            .field("id", &self.id)
            .field("metadata", &self.metadata)
            .field("upload", &self.upload)
            .field("download", &self.download)
            .field("start", &self.start)
            .field("chains", &self.chains)
            .field("provider_chains", &self.provider_chains)
            .field("rule", &self.rule)
            .field("rule_payload", &self.rule_payload)
            .finish()
    }
}

impl Default for ConnectionInfo {
    fn default() -> Self {
        Self {
            id: String::new(),
            metadata: ConnectionMetadata::default(),
            upload: 0,
            download: 0,
            start: String::new(),
            chains: Vec::new(),
            provider_chains: Vec::new(),
            rule: String::new(),
            rule_payload: String::new(),
            extra: Map::new(),
        }
    }
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionMetadata {
    pub network: String,
    #[serde(rename = "type")]
    pub connection_type: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    #[serde(rename = "sourcePort", default, deserialize_with = "optional_string")]
    pub source_port: Option<String>,
    #[serde(
        rename = "destinationPort",
        default,
        deserialize_with = "optional_string"
    )]
    pub destination_port: Option<String>,
    pub host: String,
    pub process: String,
    #[serde(rename = "processPath")]
    pub process_path: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl fmt::Debug for ConnectionMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionMetadata")
            .field("network", &self.network)
            .field("connection_type", &self.connection_type)
            .field("source_ip", &self.source_ip)
            .field("destination_ip", &self.destination_ip)
            .field("source_port", &self.source_port)
            .field("destination_port", &self.destination_port)
            .field("host", &redact_text(&self.host, &[], 128))
            .field("process", &self.process)
            .field("process_path", &self.process_path)
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyProvidersResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub providers: BTreeMap<String, ProxyProviderInfo>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyProviderInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(rename = "vehicleType")]
    pub vehicle_type: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub proxies: Vec<ProxyInfo>,
    #[serde(rename = "testUrl", default, deserialize_with = "optional_string")]
    pub test_url: Option<String>,
    #[serde(
        rename = "expectedStatus",
        default,
        deserialize_with = "optional_string"
    )]
    pub expected_status: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl fmt::Debug for ProxyProviderInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyProviderInfo")
            .field("name", &self.name)
            .field("provider_type", &self.provider_type)
            .field("vehicle_type", &self.vehicle_type)
            .field("updated_at", &self.updated_at)
            .field("proxies", &self.proxies)
            .field(
                "has_test_url",
                &self.test_url.as_deref().is_some_and(|s| !s.is_empty()),
            )
            .field("expected_status", &self.expected_status)
            .finish()
    }
}

impl Default for ProxyProviderInfo {
    fn default() -> Self {
        Self {
            name: String::new(),
            provider_type: String::new(),
            vehicle_type: String::new(),
            updated_at: String::new(),
            proxies: Vec::new(),
            test_url: None,
            expected_status: None,
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficSample {
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MemorySample {
    #[serde(rename = "inuse")]
    pub in_use: u64,
    pub oslimit: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    #[serde(rename = "type")]
    pub log_type: String,
    pub payload: String,
}

impl fmt::Debug for LogEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogEntry")
            .field("log_type", &self.log_type)
            .field("payload", &redact_text(&self.payload, &[], 256))
            .finish()
    }
}

impl LogEntry {
    pub fn bounded(mut self, max_chars: usize) -> Self {
        self.log_type = char_prefix(&self.log_type, 64);
        if self.payload.chars().count() > max_chars {
            self.payload = self.payload.chars().take(max_chars).collect();
            self.payload.push('…');
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
    Silent,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
