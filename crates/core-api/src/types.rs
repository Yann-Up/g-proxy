use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for RuleInfo {
    fn default() -> Self {
        Self {
            rule_type: String::new(),
            payload: String::new(),
            proxy: String::new(),
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesResponse {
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
