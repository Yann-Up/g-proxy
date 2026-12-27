use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::error::{
    ServiceError, ServiceErrorCode, deserialize_opt_redacted_line, deserialize_redacted_log_payload,
};
use crate::framing::MAX_SEMANTIC_YAML_BYTES;
use crate::redact::redact_log_line;

fn deserialize_redacted_log_lines<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Vec::<String>::deserialize(deserializer)?;
    Ok(raw.into_iter().map(|l| redact_log_line(&l, &[])).collect())
}

pub const MAX_PROFILE_ID_LEN: usize = 128;
pub const MAX_STREAMS_PER_SUBSCRIBE: usize = 16;
pub const MAX_LOG_TAIL_LINES: usize = 100;
pub const DEFAULT_MAX_LOG_LINES: usize = 200;

pub fn validate_id_string(value: &str, field: &'static str) -> Result<(), ServiceError> {
    let ok = !value.is_empty()
        && value.len() <= MAX_PROFILE_ID_LEN
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if ok {
        Ok(())
    } else {
        Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            format!("{field} must be 1..=128 ASCII alphanumeric, '-' or '_' characters"),
        ))
    }
}

pub fn validate_optional_id(
    value: &Option<String>,
    field: &'static str,
) -> Result<(), ServiceError> {
    if let Some(v) = value.as_deref() {
        validate_id_string(v, field)?;
    }
    Ok(())
}

pub fn validate_semantic_yaml(yaml: &str) -> Result<(), ServiceError> {
    if yaml.len() > MAX_SEMANTIC_YAML_BYTES {
        return Err(ServiceError::new(
            ServiceErrorCode::SemanticYamlTooLarge,
            format!(
                "semantic_yaml is {} bytes, exceeding {MAX_SEMANTIC_YAML_BYTES} raw UTF-8 byte limit",
                yaml.len()
            ),
        ));
    }
    if yaml.trim().is_empty() {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            "semantic_yaml must not be empty",
        ));
    }
    if yaml.contains('\0') {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            "semantic_yaml must not contain NUL bytes",
        ));
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CoreSettingsSnapshot {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub allow_lan: bool,
    pub mode: String,
    pub log_level: String,
    #[serde(default, skip_serializing_if = "crate::tun_dns::is_false")]
    pub tun_strict_route: bool,
    #[serde(default, skip_serializing_if = "crate::tun_dns::is_false")]
    pub dns_ipv6: bool,
    #[serde(
        default = "crate::tun_dns::default_dns_enhanced_mode",
        skip_serializing_if = "crate::tun_dns::is_default_enhanced_mode"
    )]
    pub dns_enhanced_mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_fake_ip_filter: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_dns: Vec<String>,
}

impl Default for CoreSettingsSnapshot {
    fn default() -> Self {
        Self {
            mixed_port: 7890,
            controller_port: 19090,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
            tun_strict_route: false,
            dns_ipv6: false,
            dns_enhanced_mode: crate::tun_dns::default_dns_enhanced_mode(),
            custom_fake_ip_filter: Vec::new(),
            upstream_dns: Vec::new(),
        }
    }
}

impl fmt::Debug for CoreSettingsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreSettingsSnapshot")
            .field("mixed_port", &self.mixed_port)
            .field("controller_port", &self.controller_port)
            .field("allow_lan", &self.allow_lan)
            .field("mode", &self.mode)
            .field("log_level", &self.log_level)
            .field("tun_strict_route", &self.tun_strict_route)
            .field("dns_ipv6", &self.dns_ipv6)
            .field("dns_enhanced_mode", &self.dns_enhanced_mode)
            .field(
                "custom_fake_ip_filter_count",
                &self.custom_fake_ip_filter.len(),
            )
            .field("upstream_dns_count", &self.upstream_dns.len())
            .finish()
    }
}

impl CoreSettingsSnapshot {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.mixed_port < 1024 || self.controller_port < 1024 {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "mixed_port and controller_port must be in 1024..=65535",
            ));
        }
        if self.mixed_port == self.controller_port {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "mixed_port and controller_port must differ",
            ));
        }
        if !matches!(self.mode.as_str(), "rule" | "global" | "direct") {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "mode must be rule, global or direct",
            ));
        }
        if !matches!(
            self.log_level.as_str(),
            "silent" | "error" | "warning" | "info" | "debug"
        ) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "log_level must be silent, error, warning, info or debug",
            ));
        }
        crate::tun_dns::validate_tun_dns_fields(
            &self.dns_enhanced_mode,
            &self.custom_fake_ip_filter,
            &self.upstream_dns,
        )
        .map_err(|msg| ServiceError::new(ServiceErrorCode::InvalidRequest, msg))?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CoreMethod {
    Get,
    Put,
    Post,
    Patch,
    Delete,
    Head,
    Options,
}

impl CoreMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Post => "POST",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
        }
    }
}

impl fmt::Display for CoreMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    #[default]
    Info,
    Warning,
    Error,
    Silent,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartCoreCommand {
    pub operation_id: Uuid,
    pub op_seq: u64,
    pub semantic_yaml: String,
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub source_revision: Option<String>,
    pub settings_revision: u64,
    pub core_settings_snapshot: CoreSettingsSnapshot,
}

impl StartCoreCommand {
    pub fn validate(&self) -> Result<(), ServiceError> {
        validate_semantic_yaml(&self.semantic_yaml)?;
        validate_optional_id(&self.profile_id, "profile_id")?;
        validate_optional_id(&self.source_revision, "source_revision")?;
        self.core_settings_snapshot.validate()
    }
}

impl fmt::Debug for StartCoreCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartCoreCommand")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("semantic_yaml_bytes", &self.semantic_yaml.len())
            .field("profile_id", &self.profile_id)
            .field("source_revision", &self.source_revision)
            .field("settings_revision", &self.settings_revision)
            .field("core_settings_snapshot", &self.core_settings_snapshot)
            .finish()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyConfigCommand {
    pub operation_id: Uuid,
    pub op_seq: u64,
    pub expected_core_generation: Uuid,
    pub semantic_yaml: String,
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub source_revision: Option<String>,
    pub settings_revision: u64,
    pub core_settings_snapshot: CoreSettingsSnapshot,
}

impl ApplyConfigCommand {
    pub fn validate(&self) -> Result<(), ServiceError> {
        validate_semantic_yaml(&self.semantic_yaml)?;
        validate_optional_id(&self.profile_id, "profile_id")?;
        validate_optional_id(&self.source_revision, "source_revision")?;
        self.core_settings_snapshot.validate()
    }
}

impl fmt::Debug for ApplyConfigCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplyConfigCommand")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("expected_core_generation", &self.expected_core_generation)
            .field("semantic_yaml_bytes", &self.semantic_yaml.len())
            .field("profile_id", &self.profile_id)
            .field("source_revision", &self.source_revision)
            .field("settings_revision", &self.settings_revision)
            .field("core_settings_snapshot", &self.core_settings_snapshot)
            .finish()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreRequestCommand {
    pub operation_id: Uuid,
    pub op_seq: u64,
    pub core_generation: Uuid,
    pub method: CoreMethod,
    pub path: String,
    #[serde(default)]
    pub query: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::strict_json::deserialize_opt_no_dup_value"
    )]
    pub body: Option<Value>,
}

impl fmt::Debug for CoreRequestCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path_only = self.path.split('?').next().unwrap_or("");
        let query_keys: Vec<&str> = self
            .query
            .trim_start_matches('?')
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split('=').next().unwrap_or(""))
            .take(16)
            .collect();
        let body_bytes = self
            .body
            .as_ref()
            .and_then(|b| serde_json::to_vec(b).ok())
            .map(|v| v.len());
        f.debug_struct("CoreRequestCommand")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("core_generation", &self.core_generation)
            .field("method", &self.method)
            .field(
                "path",
                &redact_log_line(path_only, &[])
                    .chars()
                    .take(256)
                    .collect::<String>(),
            )
            .field("query_keys", &query_keys)
            .field("body_bytes", &body_bytes)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStreamKind {
    Traffic,
    Memory,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventStreamSpec {
    pub kind: EventStreamKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<LogLevel>,
}

impl EventStreamSpec {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.kind != EventStreamKind::Logs && self.level.is_some() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidStream,
                "level is only valid for logs streams",
            ));
        }
        Ok(())
    }
}

pub type StreamSpec = EventStreamSpec;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribeEventsCommand {
    pub operation_id: Uuid,
    pub op_seq: u64,
    pub core_generation: Uuid,
    pub streams: Vec<EventStreamSpec>,
}

impl SubscribeEventsCommand {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.streams.is_empty() || self.streams.len() > MAX_STREAMS_PER_SUBSCRIBE {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidStream,
                format!("streams must contain 1..={MAX_STREAMS_PER_SUBSCRIBE} entries"),
            ));
        }
        let mut kinds = BTreeSet::new();
        for spec in &self.streams {
            spec.validate()?;
            if !kinds.insert(spec.kind) {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidStream,
                    "duplicate stream kind in one subscription",
                ));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for SubscribeEventsCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscribeEventsCommand")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("core_generation", &self.core_generation)
            .field("streams", &self.streams)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsubscribeEventsCommand {
    pub operation_id: Uuid,
    pub op_seq: u64,
    pub stream_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetLogTailCommand {
    pub core_generation: Uuid,
    pub max_lines: u32,
}

impl GetLogTailCommand {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.max_lines == 0 || self.max_lines > MAX_LOG_TAIL_LINES as u32 {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                format!("max_lines must be between 1 and {MAX_LOG_TAIL_LINES}"),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    InProgress,
    Interrupted,
    Completed,
    Committed,
    Rejected,
    Failed,
    RolledBack,
    NotFound,
}

impl OperationState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Committed | Self::Rejected | Self::Failed | Self::RolledBack
        )
    }

    pub fn is_success(self) -> bool {
        matches!(self, Self::Completed | Self::Committed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ServiceCoreState {
    #[default]
    Stopped,
    Starting,
    Running,
    Restarting,
    Stopping,
    Crashed,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommittedMetadata {
    pub operation_id: Uuid,
    pub op_seq: u64,
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub source_revision: Option<String>,
    pub settings_revision: u64,
    pub core_settings_snapshot: CoreSettingsSnapshot,
    pub actual_mixed_port: u16,
    pub actual_controller_port: u16,
    #[serde(default)]
    pub merge_hash: Option<String>,
}

impl fmt::Debug for CommittedMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommittedMetadata")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("profile_id", &self.profile_id)
            .field("source_revision", &self.source_revision)
            .field("settings_revision", &self.settings_revision)
            .field("core_settings_snapshot", &self.core_settings_snapshot)
            .field("actual_mixed_port", &self.actual_mixed_port)
            .field("actual_controller_port", &self.actual_controller_port)
            .finish()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOperation {
    pub operation_id: Uuid,
    pub op_seq: u64,
    pub config_generation: Uuid,
    #[serde(default)]
    pub previous_active: Option<Uuid>,
    pub config_sha256: String,
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub source_revision: Option<String>,
    pub settings_revision: u64,
    pub core_settings_snapshot: CoreSettingsSnapshot,
    #[serde(default)]
    pub merge_hash: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_redacted_line"
    )]
    pub recovery_error: Option<String>,
}

impl fmt::Debug for PendingOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOperation")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("config_generation", &self.config_generation)
            .field("previous_active", &self.previous_active)
            .field("profile_id", &self.profile_id)
            .field("source_revision", &self.source_revision)
            .field("settings_revision", &self.settings_revision)
            .field("has_recovery_error", &self.recovery_error.is_some())
            .finish()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastOperation {
    pub operation_id: Uuid,
    pub op_seq: u64,
    pub status: OperationState,
    #[serde(default)]
    pub config_generation: Option<Uuid>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_redacted_line"
    )]
    pub error: Option<String>,
}

impl fmt::Debug for LastOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LastOperation")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("status", &self.status)
            .field("config_generation", &self.config_generation)
            .field(
                "error",
                &self.error.as_deref().map(|e| redact_log_line(e, &[])),
            )
            .finish()
    }
}

pub fn default_protocol_version() -> u32 {
    1
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceStatus {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
    pub state: ServiceCoreState,
    pub desired_running: bool,
    pub core_generation: Option<Uuid>,
    pub active_config_generation: Option<Uuid>,
    pub active_config_sha256: Option<String>,
    pub pid: Option<u32>,
    pub actual_mixed_port: Option<u16>,
    pub actual_controller_port: Option<u16>,
    pub version: Option<String>,
    pub committed: Option<CommittedMetadata>,
    pub pending: Option<PendingOperation>,
    pub last_operation: Option<LastOperation>,
    pub highest_received_op_seq: u64,
    pub last_completed_op_seq: u64,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_redacted_line"
    )]
    pub last_error: Option<String>,
}

impl Default for ServiceStatus {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            state: ServiceCoreState::Stopped,
            desired_running: false,
            core_generation: None,
            active_config_generation: None,
            active_config_sha256: None,
            pid: None,
            actual_mixed_port: None,
            actual_controller_port: None,
            version: None,
            committed: None,
            pending: None,
            last_operation: None,
            highest_received_op_seq: 0,
            last_completed_op_seq: 0,
            last_error: None,
        }
    }
}

impl fmt::Debug for ServiceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceStatus")
            .field("protocol_version", &self.protocol_version)
            .field("state", &self.state)
            .field("desired_running", &self.desired_running)
            .field("core_generation", &self.core_generation)
            .field("active_config_generation", &self.active_config_generation)
            .field("pid", &self.pid)
            .field("actual_mixed_port", &self.actual_mixed_port)
            .field("actual_controller_port", &self.actual_controller_port)
            .field("committed", &self.committed)
            .field("pending", &self.pending)
            .field("last_operation", &self.last_operation)
            .field("highest_received_op_seq", &self.highest_received_op_seq)
            .field("last_completed_op_seq", &self.last_completed_op_seq)
            .field(
                "last_error",
                &self.last_error.as_deref().map(|e| redact_log_line(e, &[])),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartCoreResult {
    pub core_generation: Uuid,
    pub config_generation: Uuid,
    #[serde(default)]
    pub already_running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyConfigResult {
    pub core_generation: Uuid,
    pub config_generation: Uuid,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreResponseResult {
    pub status: u16,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::strict_json::deserialize_opt_no_dup_value"
    )]
    pub body: Option<Value>,
}

impl fmt::Debug for CoreResponseResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreResponseResult")
            .field("status", &self.status)
            .field("has_body", &self.body.is_some())
            .finish()
    }
}

impl CoreResponseResult {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if !(100..=599).contains(&self.status) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "core_response status must be a valid HTTP status in 100..=599",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribeEventsResult {
    pub core_generation: Uuid,
    pub streams: Vec<SubscribedStream>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribedStream {
    pub stream_id: Uuid,
    pub kind: EventStreamKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<LogLevel>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsubscribeEventsResult {
    pub stream_id: Uuid,
    pub removed: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogTailResult {
    pub core_generation: Uuid,
    #[serde(deserialize_with = "deserialize_redacted_log_lines")]
    pub lines: Vec<String>,
    #[serde(default)]
    pub truncated: bool,
}

impl LogTailResult {
    pub fn from_raw_lines(
        core_generation: Uuid,
        raw_lines: impl IntoIterator<Item = String>,
        secrets: &[&str],
        max_lines: usize,
    ) -> Self {
        let cap = max_lines.clamp(1, MAX_LOG_TAIL_LINES);
        let all: Vec<String> = raw_lines.into_iter().collect();
        let truncated = all.len() > cap;
        let skip = all.len().saturating_sub(cap);
        let lines = all
            .into_iter()
            .skip(skip)
            .map(|line| redact_log_line(&line, secrets))
            .collect();
        Self {
            core_generation,
            lines,
            truncated,
        }
    }
}

impl fmt::Debug for LogTailResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogTailResult")
            .field("core_generation", &self.core_generation)
            .field("line_count", &self.lines.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceResult {
    StartCore(StartCoreResult),
    ApplyConfig(ApplyConfigResult),
    ApplyGeoUpdate(crate::geo::ApplyGeoUpdateResult),
    GetGeoStatus(crate::geo::GeoStatusResult),
    StopCore,
    RestartCore,
    Status(Box<ServiceStatus>),
    OperationStatus(OperationStatusReport),
    CoreRequest(CoreResponseResult),
    SubscribeEvents(SubscribeEventsResult),
    UnsubscribeEvents(UnsubscribeEventsResult),
    GetLogTail(LogTailResult),
    ListUwpLoopback(crate::uwp::ListUwpLoopbackResult),
    SetUwpLoopback(crate::uwp::SetUwpLoopbackResult),
}

impl ServiceResult {
    pub fn status(status: ServiceStatus) -> Self {
        Self::Status(Box::new(status))
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        match self {
            Self::CoreRequest(r) => r.validate(),
            Self::ApplyGeoUpdate(r) => r.validate(),
            Self::GetGeoStatus(r) => r.validate(),
            Self::GetLogTail(r) => {
                if r.lines.len() > MAX_LOG_TAIL_LINES {
                    return Err(ServiceError::new(
                        ServiceErrorCode::InvalidRequest,
                        "log tail result exceeds 100 lines",
                    ));
                }
                Ok(())
            }
            Self::ListUwpLoopback(r) => r.validate(),
            Self::SetUwpLoopback(r) => r.validate(),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationStatusReport {
    pub operation_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_seq: Option<u64>,
    pub state: OperationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ServiceError>,
    #[serde(default)]
    pub highest_received_op_seq: u64,
    #[serde(default)]
    pub last_completed_op_seq: u64,
}

impl fmt::Debug for OperationStatusReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationStatusReport")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("state", &self.state)
            .field("has_result", &self.result.is_some())
            .field("error", &self.error)
            .field("highest_received_op_seq", &self.highest_received_op_seq)
            .field("last_completed_op_seq", &self.last_completed_op_seq)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamEndReason {
    Unsubscribed,
    CoreStopped,
    CoreGenerationChanged,
    Disconnected,
    ServiceStopping,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceEvent {
    Traffic {
        up: u64,
        down: u64,
    },
    Memory {
        inuse: u64,
        oslimit: u64,
    },
    Log {
        #[serde(default)]
        level: LogLevel,
        #[serde(deserialize_with = "deserialize_redacted_log_payload")]
        payload: String,
    },
    StreamEnded {
        reason: StreamEndReason,
    },
}

impl ServiceEvent {
    pub fn log(level: LogLevel, raw_payload: &str, secrets: &[&str]) -> Self {
        Self::Log {
            level,
            payload: redact_log_line(raw_payload, secrets),
        }
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        if let Self::Log { payload, .. } = self
            && payload.is_empty()
        {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidStream,
                "log event payload must not be empty",
            ));
        }
        Ok(())
    }

    pub fn stream_kind(&self) -> Option<EventStreamKind> {
        match self {
            Self::Traffic { .. } => Some(EventStreamKind::Traffic),
            Self::Memory { .. } => Some(EventStreamKind::Memory),
            Self::Log { .. } => Some(EventStreamKind::Logs),
            Self::StreamEnded { .. } => None,
        }
    }
}

impl fmt::Debug for ServiceEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Traffic { up, down } => f
                .debug_struct("Traffic")
                .field("up", up)
                .field("down", down)
                .finish(),
            Self::Memory { inuse, oslimit } => f
                .debug_struct("Memory")
                .field("inuse", inuse)
                .field("oslimit", oslimit)
                .finish(),
            Self::Log { level, payload } => f
                .debug_struct("Log")
                .field("level", level)
                .field("payload", &redact_log_line(payload, &[]))
                .finish(),
            Self::StreamEnded { reason } => f
                .debug_struct("StreamEnded")
                .field("reason", reason)
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_status_protocol_version_defaults_for_legacy_payloads() {
        let legacy = serde_json::json!({
            "state": "stopped",
            "desired_running": false,
            "highest_received_op_seq": 0,
            "last_completed_op_seq": 0
        });
        let status: ServiceStatus = serde_json::from_value(legacy).unwrap();
        assert_eq!(status.protocol_version, 1);
        assert_eq!(ServiceStatus::default().protocol_version, 1);

        let mut value = serde_json::to_value(&status).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("protocol_version")
            .unwrap();
        let without_explicit: ServiceStatus = serde_json::from_value(value).unwrap();
        assert_eq!(without_explicit.protocol_version, 1);
    }
}
