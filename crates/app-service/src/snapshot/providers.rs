use super::*;

pub const DEFAULT_MAX_PROVIDERS: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderKind {
    Proxy,
    Rule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProviderUsageSnapshot {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire_unix: Option<i64>,
}

impl ProviderUsageSnapshot {
    pub fn used_bytes(&self) -> Option<u64> {
        if self.upload.is_none() && self.download.is_none() {
            return None;
        }
        Some(
            self.upload
                .unwrap_or(0)
                .saturating_add(self.download.unwrap_or(0)),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyProviderEntry {
    pub name: String,
    pub vehicle_type: String,
    pub node_count: usize,
    pub usage: Option<ProviderUsageSnapshot>,
    pub updated_unix: Option<i64>,
    pub healthcheck_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleProviderEntry {
    pub name: String,
    pub vehicle_type: String,
    pub behavior: String,
    pub format: String,
    pub rule_count: u64,
    pub updated_unix: Option<i64>,
    pub refresh_supported: bool,
    pub healthcheck_supported: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProvidersSnapshot {
    pub core_generation: Option<String>,
    pub op_seq: u64,
    pub proxy_providers: Vec<ProxyProviderEntry>,
    pub rule_providers: Vec<RuleProviderEntry>,
    pub proxy_total_count: usize,
    pub rule_total_count: usize,
    pub proxy_truncated: bool,
    pub rule_truncated: bool,
    pub proxy_last_error: Option<String>,
    pub rule_last_error: Option<String>,
    pub fetched_at_unix: Option<i64>,
}

impl ProvidersSnapshot {
    pub fn find_proxy(&self, name: &str) -> Option<&ProxyProviderEntry> {
        self.proxy_providers.iter().find(|p| p.name == name)
    }

    pub fn find_rule(&self, name: &str) -> Option<&RuleProviderEntry> {
        self.rule_providers.iter().find(|p| p.name == name)
    }
}

impl PartialEq<ProvidersSnapshot> for Arc<ProvidersSnapshot> {
    fn eq(&self, other: &ProvidersSnapshot) -> bool {
        self.as_ref() == other
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderOperation {
    Refresh,
    HealthCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderActionStatus {
    Succeeded,
    Failed,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderActionItemResult {
    pub kind: ProviderKind,
    pub name: String,
    pub status: ProviderActionStatus,
    pub error_kind: Option<AppErrorKind>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderActionReport {
    pub operation: ProviderOperation,
    pub core_generation: String,
    pub op_seq: u64,
    pub items: Vec<ProviderActionItemResult>,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub unsupported_count: usize,
}

impl ProviderActionReport {
    pub fn all_succeeded(&self) -> bool {
        self.failed_count == 0 && self.unsupported_count == 0
    }
}
