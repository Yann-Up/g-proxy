use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActorPhase {
    #[default]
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
    pub fn from_core_status(status: &CoreStatus, secret: &str) -> Self {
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

    pub fn from_service_status(status: &service_ipc::ServiceStatus) -> Self {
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

    pub fn default_stopped() -> Self {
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
    pub user_agent: Option<String>,
    pub update_policy: subscription::profile::SubscriptionUpdatePolicy,
}

impl ProfileSummary {
    pub fn from_entry(entry: &ProfileEntry, active_profile_id: Option<&str>) -> Self {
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
            user_agent: entry.user_agent.clone(),
            update_policy: entry.update_policy,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDelayMeta {
    pub test_url: String,
    pub tested_at_unix: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxiesSnapshot {
    pub core_generation: Option<String>,
    pub groups: Vec<ProxyGroupSnapshot>,
    pub delays: BTreeMap<String, Option<u32>>,
    pub delay_meta: BTreeMap<String, NodeDelayMeta>,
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
    pub auto_check_app_update: bool,
    pub app_update_source: subscription::AppUpdateSourcePreference,
    pub ignored_app_update_version: Option<String>,
    pub close_to_tray: bool,
    pub auto_launch: bool,
    pub silent_start_to_tray: bool,
    pub custom_core_path: Option<PathBuf>,
    pub tun_enabled: bool,
    pub tun_stack: String,
    pub tun_strict_route: bool,
    pub dns_ipv6: bool,
    pub dns_enhanced_mode: String,
    pub custom_fake_ip_filter: Vec<String>,
    pub upstream_dns: Vec<String>,
    pub global_hotkeys: core_manager::hotkeys::GlobalHotkeys,
    pub apply_outcome_unknown: bool,
    pub apply_outcome_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeIpFlushResult {
    pub core_generation: String,
    pub completed_at_unix: i64,
}

impl SettingsSnapshot {
    pub fn from_settings(settings: &AppSettings, status: &CoreStatus) -> Self {
        Self {
            mixed_port: settings.mixed_port,
            controller_port: settings.controller_port,
            actual_mixed_port: status.mixed_port,
            actual_controller_port: status.controller_port,
            allow_lan: settings.allow_lan,
            mode: ProxyMode::from_setting(&settings.mode),
            log_level: settings.log_level.clone(),
            system_proxy_enabled: settings.system_proxy_enabled,
            system_proxy_bypass: settings.system_proxy_bypass.clone(),
            disable_system_proxy_on_core_failure: settings.disable_system_proxy_on_core_failure,
            test_url: settings.test_url.clone(),
            test_timeout_ms: settings.test_timeout_ms,
            auto_update_subscriptions: settings.auto_update_subscriptions,
            auto_check_app_update: settings.auto_check_app_update,
            app_update_source: subscription::AppUpdateSourcePreference::from_setting(
                &settings.app_update_source,
            ),
            ignored_app_update_version: settings.ignored_app_update_version.clone(),
            close_to_tray: settings.close_to_tray,
            auto_launch: settings.auto_launch,
            silent_start_to_tray: settings.silent_start_to_tray,
            custom_core_path: settings.custom_core_path.clone(),
            tun_enabled: tun_enabled_setting(settings),
            tun_stack: tun_stack_setting(settings),
            tun_strict_route: settings.tun_strict_route,
            dns_ipv6: settings.dns_ipv6,
            dns_enhanced_mode: settings.dns_enhanced_mode.clone(),
            custom_fake_ip_filter: settings.custom_fake_ip_filter.clone(),
            upstream_dns: settings.upstream_dns.clone(),
            global_hotkeys: settings.global_hotkeys.clone(),
            apply_outcome_unknown: false,
            apply_outcome_note: None,
        }
    }
}
