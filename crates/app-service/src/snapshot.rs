use std::collections::{BTreeMap, BTreeSet};

use core_manager::UserInfo;
use core_manager::profile::{ProfileEntry, ProfileKind};
use core_manager::settings::AppSettings;
use core_manager::supervisor::{CoreState, CoreStatus};

use crate::command::{CommandKind, ProxyMode};
use crate::event::AppNotification;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSnapshot {
    pub revision: u64,
    pub phase: ActorPhase,
    pub unclean_exit_detected: bool,
    pub core: CoreStatusSnapshot,
    pub profiles: ProfilesSnapshot,
    pub proxies: ProxiesSnapshot,
    pub settings: SettingsSnapshot,
    pub system_proxy: SystemProxySnapshot,
    pub busy: BusySnapshot,
    pub last_notification: Option<AppNotification>,
}
