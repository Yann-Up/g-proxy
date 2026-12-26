use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use core_api::{ConnectionInfo, RuleInfo};

use core_manager::UserInfo;
use core_manager::profile::{ProfileEntry, ProfileKind};
use core_manager::settings::AppSettings;
use core_manager::supervisor::{CoreState, CoreStatus};

use crate::command::{CommandKind, ProxyMode};
use crate::error::AppErrorKind;
use crate::event::AppNotification;
use crate::host_switch::{HostKind, HostSwitchRecord, tun_enabled_setting, tun_stack_setting};
use crate::redact::{redact_text, url_display};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorPhase {
    Starting,
    Ready,
    ShuttingDown,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreLifecycleState {
    Stopped,
    Starting,
    Running,
    Restarting { attempt: u32 },
    Stopping,
    Crashed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreStatusSnapshot {
    pub state: CoreLifecycleState,
    pub core_generation: Option<String>,
    pub last_core_generation: Option<String>,
    pub active_config_generation: Option<String>,
    pub desired_running: bool,
    pub pid: Option<u32>,
    pub mixed_port: Option<u16>,
    pub controller_port: Option<u16>,
    pub version: Option<String>,
    pub last_error: Option<String>,
}

impl CoreStatusSnapshot {
    pub(crate) fn from_core_status(status: &CoreStatus, secret: &str) -> Self {
        let (state, state_gen) = match &status.state {
            CoreState::Stopped => (CoreLifecycleState::Stopped, None),
            CoreState::Starting { core_generation } => {
                (CoreLifecycleState::Starting, Some(core_generation.clone()))
            }
            CoreState::Running { core_generation } => {
                (CoreLifecycleState::Running, Some(core_generation.clone()))
            }
            CoreState::Restarting {
                core_generation,
                attempt,
            } => (
                CoreLifecycleState::Restarting { attempt: *attempt },
                Some(core_generation.clone()),
            ),
            CoreState::Stopping { core_generation } => {
                (CoreLifecycleState::Stopping, Some(core_generation.clone()))
            }
            CoreState::Crashed {
                last_core_generation,
            } => (CoreLifecycleState::Crashed, last_core_generation.clone()),
        };
        let core_generation = state_gen.or_else(|| status.last_core_generation.clone());
        Self {
            state,
            core_generation,
            last_core_generation: status.last_core_generation.clone(),
            active_config_generation: status.active_config_generation.clone(),
            desired_running: status.desired_running,
            pid: status.pid,
            mixed_port: status.mixed_port,
            controller_port: status.controller_port,
            version: status.version.clone(),
            last_error: status
                .last_error
                .as_deref()
                .map(|e| redact_text(e, &[secret])),
        }
    }

    pub fn is_running(&self) -> bool {
        self.state == CoreLifecycleState::Running
    }

    pub(crate) fn from_service_status(status: &service_ipc::ServiceStatus) -> Self {
        let core_generation = status.core_generation.map(|g| g.to_string());
        let state = match status.state {
            service_ipc::ServiceCoreState::Stopped => CoreLifecycleState::Stopped,
            service_ipc::ServiceCoreState::Starting => CoreLifecycleState::Starting,
            service_ipc::ServiceCoreState::Running => CoreLifecycleState::Running,
            service_ipc::ServiceCoreState::Restarting => {
                CoreLifecycleState::Restarting { attempt: 1 }
            }
            service_ipc::ServiceCoreState::Stopping => CoreLifecycleState::Stopping,
            service_ipc::ServiceCoreState::Crashed => CoreLifecycleState::Crashed,
        };
        Self {
            state,
            core_generation: core_generation.clone(),
            last_core_generation: core_generation,
            active_config_generation: status.active_config_generation.map(|g| g.to_string()),
            desired_running: status.desired_running,
            pid: status.pid,
            mixed_port: status.actual_mixed_port,
            controller_port: status.actual_controller_port,
            version: status.version.clone(),
            last_error: status.last_error.as_deref().map(|e| redact_text(e, &[])),
        }
    }

    pub(crate) fn default_stopped() -> Self {
        Self::from_core_status(&CoreStatus::default(), "")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
    pub kind: ProfileKind,
    pub is_active: bool,
    pub active_revision: Option<String>,
    pub has_url: bool,
    pub url_display: Option<String>,
    pub auto_update: bool,
    pub interval_hours: Option<u64>,
    pub last_updated_at: Option<i64>,
    pub userinfo: Option<UserInfo>,
}

impl ProfileSummary {
    pub(crate) fn from_entry(entry: &ProfileEntry, active_profile_id: Option<&str>) -> Self {
        Self {
            id: entry.id.clone(),
            name: entry.name.clone(),
            kind: entry.kind,
            is_active: active_profile_id == Some(entry.id.as_str()),
            active_revision: entry.active_revision.clone(),
            has_url: entry.url.as_deref().is_some_and(|u| !u.trim().is_empty()),
            url_display: entry
                .url
                .as_deref()
                .filter(|u| !u.trim().is_empty())
                .map(url_display),
            auto_update: entry.auto_update,
            interval_hours: entry.interval_hours,
            last_updated_at: entry.last_updated_at,
            userinfo: entry.userinfo,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfilesSnapshot {
    pub active_profile_id: Option<String>,
    pub profiles: Vec<ProfileSummary>,
}

impl ProfilesSnapshot {
    pub fn active_profile(&self) -> Option<&ProfileSummary> {
        self.profiles.iter().find(|p| p.is_active)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyNodeSnapshot {
    pub name: String,
    pub proxy_type: String,
    pub delay_ms: Option<u32>,
    pub tested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyGroupSnapshot {
    pub name: String,
    pub group_type: String,
    pub selected: Option<String>,
    pub selection_seq: u64,
    pub nodes: Vec<ProxyNodeSnapshot>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxiesSnapshot {
    pub core_generation: Option<String>,
    pub groups: Vec<ProxyGroupSnapshot>,
    pub delays: BTreeMap<String, Option<u32>>,
}

impl ProxiesSnapshot {
    pub fn find_group(&self, name: &str) -> Option<&ProxyGroupSnapshot> {
        self.groups.iter().find(|g| g.name == name)
    }

    pub fn find_node(&self, name: &str) -> Option<&ProxyNodeSnapshot> {
        self.groups
            .iter()
            .flat_map(|g| g.nodes.iter())
            .find(|n| n.name == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsSnapshot {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub actual_mixed_port: Option<u16>,
    pub actual_controller_port: Option<u16>,
    pub allow_lan: bool,
    pub mode: ProxyMode,
    pub log_level: String,
    pub system_proxy_enabled: bool,
    pub system_proxy_bypass: String,
    pub disable_system_proxy_on_core_failure: bool,
    pub test_url: String,
    pub test_timeout_ms: u32,
    pub auto_update_subscriptions: bool,
    pub close_to_tray: bool,
    pub auto_launch: bool,
    pub custom_core_path: Option<PathBuf>,
    pub tun_enabled: bool,
    pub tun_stack: String,
}

pub(crate) const DEFAULT_BYPASS: &str = "<local>;localhost;127.*;10.*;172.16.*;192.168.*;*.local";

impl SettingsSnapshot {
    pub(crate) fn from_settings(settings: &AppSettings, status: &CoreStatus) -> Self {
        Self {
            mixed_port: settings.mixed_port,
            controller_port: settings.controller_port,
            actual_mixed_port: status.mixed_port,
            actual_controller_port: status.controller_port,
            allow_lan: settings.allow_lan,
            mode: ProxyMode::from_setting(&settings.mode),
            log_level: settings.log_level.clone(),
            system_proxy_enabled: settings.system_proxy_enabled,
            system_proxy_bypass: settings
                .extra
                .get("system_proxy_bypass")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_BYPASS)
                .to_string(),
            disable_system_proxy_on_core_failure: settings
                .extra
                .get("disable_system_proxy_on_core_failure")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            test_url: settings.test_url.clone(),
            test_timeout_ms: settings.test_timeout_ms,
            auto_update_subscriptions: settings
                .extra
                .get("auto_update_subscriptions")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            close_to_tray: settings
                .extra
                .get("close_to_tray")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            auto_launch: settings
                .extra
                .get("auto_launch")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            custom_core_path: settings.custom_core_path.clone(),
            tun_enabled: tun_enabled_setting(settings),
            tun_stack: tun_stack_setting(settings),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemProxyOwnership {
    Unowned,
    Applied,
    ExternalModification,
    WriteInProgress,
    RecoveryRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemProxySnapshot {
    pub enabled: bool,
    pub ownership: SystemProxyOwnership,
    pub server: Option<String>,
}

impl SystemProxySnapshot {
    pub(crate) fn from_platform(
        status: &gpui_proxy_platform::sysproxy::SysproxyStatus,
        desired_enabled: bool,
    ) -> Self {
        use gpui_proxy_platform::sysproxy::SysproxyOwnership;
        let (ownership, server) = match status.ownership {
            SysproxyOwnership::Unowned => (SystemProxyOwnership::Unowned, None),
            SysproxyOwnership::Applied => {
                let server = status
                    .current
                    .proxy_server
                    .as_ref()
                    .and_then(|v| v.as_str_value())
                    .map(|s| redact_text(s, &[]));
                (SystemProxyOwnership::Applied, server)
            }
            SysproxyOwnership::ExternalModification => {
                (SystemProxyOwnership::ExternalModification, None)
            }
            SysproxyOwnership::WriteInProgress => (SystemProxyOwnership::WriteInProgress, None),
            SysproxyOwnership::RecoveryRequired => (SystemProxyOwnership::RecoveryRequired, None),
        };
        Self {
            enabled: desired_enabled,
            ownership,
            server,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusyOperation {
    pub operation_id: String,
    pub op_seq: u64,
    pub kind: CommandKind,
    pub profile_id: Option<String>,
    pub group: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BusySnapshot {
    pub active: Option<BusyOperation>,
    pub queued: u32,
    pub refreshing_profiles: BTreeSet<String>,
    pub testing_nodes: BTreeSet<String>,
    pub testing_groups: BTreeSet<String>,
    pub selecting_groups: BTreeSet<String>,
    pub dropped_events: u64,
}

pub const MAX_LOG_ENTRIES: usize = 2000;
pub const TRAFFIC_SAMPLE_CAPACITY: usize = 60;
pub const DEFAULT_MAX_CONNECTIONS: usize = 16_384;
pub const DEFAULT_MAX_RULES: usize = 65_536;
pub const DEFAULT_AUTO_INTERVAL_HOURS: u64 = 24;

fn bounded_field(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_string()
    } else {
        value.chars().take(max_chars).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

impl ConnectionEntry {
    pub(crate) fn from_info(info: &ConnectionInfo) -> Self {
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
    pub(crate) fn from_info(position: usize, info: &RuleInfo) -> Self {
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VisibilitySnapshot {
    pub connections_page_visible: bool,
    pub window_visible: bool,
    pub connection_polling: bool,
    pub polls_completed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamKind {
    Traffic,
    Memory,
    Logs,
}

impl StreamKind {
    pub const ALL: [Self; 3] = [Self::Traffic, Self::Memory, Self::Logs];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Traffic => "traffic",
            Self::Memory => "memory",
            Self::Logs => "logs",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StreamConnectionStatus {
    #[default]
    Disabled,
    WaitingForCore,
    Connecting,
    Connected,
    Reconnecting {
        attempt: u32,
        error: Option<String>,
    },
    Closed {
        error: Option<String>,
    },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamStateSummary {
    pub enabled: bool,
    pub status: StreamConnectionStatus,
    pub core_generation: Option<String>,
    pub dropped_frames: u64,
    pub invalid_frames: u64,
}

impl Default for StreamStateSummary {
    fn default() -> Self {
        Self {
            enabled: false,
            status: StreamConnectionStatus::Disabled,
            core_generation: None,
            dropped_frames: 0,
            invalid_frames: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamsSnapshot {
    pub traffic: StreamStateSummary,
    pub memory: StreamStateSummary,
    pub logs: StreamStateSummary,
}

impl StreamsSnapshot {
    pub fn get(&self, kind: StreamKind) -> &StreamStateSummary {
        match kind {
            StreamKind::Traffic => &self.traffic,
            StreamKind::Memory => &self.memory,
            StreamKind::Logs => &self.logs,
        }
    }

    pub fn get_mut(&mut self, kind: StreamKind) -> &mut StreamStateSummary {
        match kind {
            StreamKind::Traffic => &mut self.traffic,
            StreamKind::Memory => &mut self.memory,
            StreamKind::Logs => &mut self.logs,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TrafficSnapshot {
    pub epoch: u64,
    pub core_generation: Option<String>,
    pub status: StreamConnectionStatus,
    pub samples: Vec<(f64, f64)>,
    pub up: u64,
    pub down: u64,
    pub dropped_samples: u64,
    pub invalid_frames: u64,
    pub total_samples: u64,
}

impl Default for TrafficSnapshot {
    fn default() -> Self {
        Self {
            epoch: 0,
            core_generation: None,
            status: StreamConnectionStatus::Disabled,
            samples: Vec::new(),
            up: 0,
            down: 0,
            dropped_samples: 0,
            invalid_frames: 0,
            total_samples: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemorySnapshot {
    pub epoch: u64,
    pub core_generation: Option<String>,
    pub status: StreamConnectionStatus,
    pub in_use: u64,
    pub oslimit: u64,
    pub dropped_samples: u64,
    pub invalid_frames: u64,
    pub total_samples: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub seq: u64,
    pub log_type: String,
    pub payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSnapshot {
    pub epoch: u64,
    pub core_generation: Option<String>,
    pub status: StreamConnectionStatus,
    pub entries: Vec<LogLine>,
    pub capacity: usize,
    pub evicted_oldest: u64,
    pub dropped_frames: u64,
    pub invalid_frames: u64,
    pub received_total: u64,
}

impl Default for LogSnapshot {
    fn default() -> Self {
        Self {
            epoch: 0,
            core_generation: None,
            status: StreamConnectionStatus::Disabled,
            entries: Vec::new(),
            capacity: MAX_LOG_ENTRIES,
            evicted_oldest: 0,
            dropped_frames: 0,
            invalid_frames: 0,
            received_total: 0,
        }
    }
}

impl LogSnapshot {
    pub fn total_dropped(&self) -> u64 {
        self.evicted_oldest.saturating_add(self.dropped_frames)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoUpdateSnapshot {
    pub enabled: bool,
    pub running_profile_id: Option<String>,
    pub last_error: Option<String>,
    pub completed_refreshes: u64,
    pub failed_refreshes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoLaunchSnapshot {
    pub enabled: bool,
    pub entry_present: bool,
    pub matches_current_exe: bool,
    pub desired: bool,
    pub expected_command: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeepLinkRegistrationStatus {
    pub registered: bool,
    pub matches_current_exe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepLinkImportPrompt {
    pub request_id: String,
    pub url_display: String,
    pub created_at_unix: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeepLinkSnapshot {
    pub pending_import: Option<DeepLinkImportPrompt>,
    pub registered: bool,
    pub matches_current_exe: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServiceInstallRequirement {
    #[default]
    NotRequired,
    NotInstalled,
    FilesIncomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServiceConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverableErrorSnapshot {
    pub kind: AppErrorKind,
    pub message: String,
    pub recoverable: bool,
    pub target_host: Option<HostKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSnapshot {
    pub installed: bool,
    pub install_required: bool,
    pub install_requirement: ServiceInstallRequirement,
    pub connection: ServiceConnectionState,
    pub connected: bool,
    pub reconnecting: bool,
    pub state: CoreLifecycleState,
    pub desired_running: bool,
    pub tun_active: bool,
    pub core_generation: Option<String>,
    pub active_config_generation: Option<String>,
    pub pid: Option<u32>,
    pub mixed_port: Option<u16>,
    pub controller_port: Option<u16>,
    pub last_error: Option<String>,
    pub last_operation_id: Option<String>,
    pub last_operation_status: Option<String>,
    pub recoverable_error: Option<RecoverableErrorSnapshot>,
}

impl Default for ServiceSnapshot {
    fn default() -> Self {
        Self {
            installed: false,
            install_required: true,
            install_requirement: ServiceInstallRequirement::NotInstalled,
            connection: ServiceConnectionState::Disconnected,
            connected: false,
            reconnecting: false,
            state: CoreLifecycleState::Stopped,
            desired_running: false,
            tun_active: false,
            core_generation: None,
            active_config_generation: None,
            pid: None,
            mixed_port: None,
            controller_port: None,
            last_error: None,
            last_operation_id: None,
            last_operation_status: None,
            recoverable_error: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunSnapshot {
    pub enabled: bool,
    pub active: bool,
    pub switching: bool,
    pub stack: String,
    pub last_error: Option<String>,
}

impl Default for TunSnapshot {
    fn default() -> Self {
        Self {
            enabled: false,
            active: false,
            switching: false,
            stack: "mixed".to_string(),
            last_error: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSnapshot {
    pub revision: u64,
    pub phase: ActorPhase,
    pub unclean_exit_detected: bool,
    pub active_host: HostKind,
    pub tun: TunSnapshot,
    pub service: ServiceSnapshot,
    pub host_switch: Option<HostSwitchRecord>,
    pub recoverable_error: Option<RecoverableErrorSnapshot>,
    pub core: CoreStatusSnapshot,
    pub profiles: ProfilesSnapshot,
    pub proxies: ProxiesSnapshot,
    pub settings: SettingsSnapshot,
    pub system_proxy: SystemProxySnapshot,
    pub busy: BusySnapshot,
    pub last_notification: Option<AppNotification>,
    pub connections: ConnectionsSnapshot,
    pub rules: RulesSnapshot,
    pub visibility: VisibilitySnapshot,
    pub streams: StreamsSnapshot,
    pub auto_update: AutoUpdateSnapshot,
    pub auto_launch: AutoLaunchSnapshot,
    pub deep_link: DeepLinkSnapshot,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_status_last_error_is_redacted_before_snapshot() {
        let raw = "core failed Authorization: Basic dXNlcjpwYXNz password=hunter2\nBearer\u{00A0}tokenSecret";
        let status = service_ipc::ServiceStatus {
            last_error: Some(raw.to_string()),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&status);
        let last_error = snap.last_error.expect("last_error");
        for leaked in ["dXNlcjpwYXNz", "Basic", "hunter2", "tokenSecret"] {
            assert!(
                !last_error.contains(leaked),
                "{leaked} leaked in {last_error}"
            );
        }
        assert!(!last_error.contains('\n'));

        let structured = service_ipc::ServiceStatus {
            last_error: Some(
                "Authorization: Digest username=\"snapUserSecret\", response=\"snapRespSecret\" status=502"
                    .to_string(),
            ),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&structured);
        assert_eq!(
            snap.last_error.as_deref(),
            Some("Authorization: <redacted> status=502")
        );

        let nested = service_ipc::ServiceStatus {
            last_error: Some(
                r#"{"ctx":"Authorization: Digest username=\"ali\\\"ce\", response=\"deadbeef\"", "keep":42}"#
                    .to_string(),
            ),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&nested);
        assert_eq!(
            snap.last_error.as_deref(),
            Some(r#"{"ctx":"Authorization: <redacted>", "keep":42}"#)
        );

        let tab = service_ipc::ServiceStatus {
            last_error: Some(
                r#"{"ctx":"Authorization:\tBearer\t\"snapTabSecret words\"","keep":42}"#
                    .to_string(),
            ),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&tab);
        assert_eq!(
            snap.last_error.as_deref(),
            Some(r#"{"ctx":"Authorization:\t<redacted>","keep":42}"#)
        );

        let esc_scheme = service_ipc::ServiceStatus {
            last_error: Some(
                r#"{"ctx":"Proxy-Authorization: Be\u0061rer snapEscSchemeSecret","keep":42}"#
                    .to_string(),
            ),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&esc_scheme);
        assert_eq!(
            snap.last_error.as_deref(),
            Some(r#"{"ctx":"Proxy-Authorization: <redacted>","keep":42}"#)
        );

        let no_tok = service_ipc::ServiceStatus {
            last_error: Some(r#"{"ctx":"trailing Bearer ","keep":42}"#.to_string()),
            ..service_ipc::ServiceStatus::default()
        };
        assert_eq!(
            CoreStatusSnapshot::from_service_status(&no_tok)
                .last_error
                .as_deref(),
            Some(r#"{"ctx":"trailing Bearer ","keep":42}"#)
        );

        let long_tok = service_ipc::ServiceStatus {
            last_error: Some(format!("Bearer {}SnapTailSecret", "A".repeat(17000))),
            ..service_ipc::ServiceStatus::default()
        };
        let snap = CoreStatusSnapshot::from_service_status(&long_tok);
        assert!(
            snap.last_error
                .is_some_and(|s| !s.contains("SnapTailSecret"))
        );
    }
}
