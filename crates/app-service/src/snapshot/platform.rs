use super::*;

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
    pub fn from_platform(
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

pub const DEFAULT_AUTO_INTERVAL_HOURS: u64 = 24;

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FakeIpFlushSnapshot {
    pub in_flight: bool,
    pub last_core_generation: Option<String>,
    pub last_completed_at_unix: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeySlotSnapshot {
    pub desired: Option<String>,
    pub state: gpui_proxy_platform::hotkey::HotkeyRegistrationState,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HotkeysSnapshot {
    pub toggle_system_proxy: HotkeySlotSnapshot,
    pub cycle_proxy_mode: HotkeySlotSnapshot,
    pub generation: u64,
}

impl Default for HotkeySlotSnapshot {
    fn default() -> Self {
        Self {
            desired: None,
            state: gpui_proxy_platform::hotkey::HotkeyRegistrationState::Disabled,
            message: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AppUpdateDownloadStatus {
    #[default]
    Idle,
    FetchingChecksums {
        version: String,
        source: subscription::ResolvedUpdateSource,
    },
    Downloading {
        version: String,
        source: subscription::ResolvedUpdateSource,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
        percent: Option<u8>,
    },
    Ready {
        version: String,
        file_path: PathBuf,
        file_name: String,
        sha256: String,
        size_bytes: u64,
        reused_cache: bool,
        source: subscription::ResolvedUpdateSource,
        artifact_kind: subscription::AppUpdateArtifactKind,
    },
    Failed {
        message: String,
    },
}

impl AppUpdateDownloadStatus {
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            Self::FetchingChecksums { .. } | Self::Downloading { .. }
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppUpdateSnapshot {
    pub install_mode: gpui_proxy_platform::app_update::AppInstallMode,
    pub checking: bool,
    pub last_checked_at_unix: Option<i64>,
    pub latest: Option<subscription::AppUpdateCheckResult>,
    pub download: AppUpdateDownloadStatus,
    pub last_error: Option<String>,
}

impl AppUpdateSnapshot {
    pub fn has_unignored_update(&self, ignored_version: Option<&str>) -> bool {
        let Some(latest) = self.latest.as_ref() else {
            return false;
        };
        if !latest.has_update {
            return false;
        }
        let Some(ignored) = ignored_version.map(str::trim).filter(|s| !s.is_empty()) else {
            return true;
        };
        let norm_ignored = ignored.trim_start_matches(['v', 'V']);
        let norm_latest = latest.latest_version.trim().trim_start_matches(['v', 'V']);
        !norm_ignored.eq_ignore_ascii_case(norm_latest)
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
    pub profiles: Arc<ProfilesSnapshot>,
    pub proxies: Arc<ProxiesSnapshot>,
    pub settings: SettingsSnapshot,
    pub hotkeys: HotkeysSnapshot,
    pub system_proxy: SystemProxySnapshot,
    pub busy: BusySnapshot,
    pub last_notification: Option<AppNotification>,
    pub connections: Arc<ConnectionsSnapshot>,
    pub rules: Arc<RulesSnapshot>,
    pub providers: Arc<ProvidersSnapshot>,
    pub visibility: VisibilitySnapshot,
    pub streams: StreamsSnapshot,
    pub auto_update: AutoUpdateSnapshot,
    pub auto_launch: AutoLaunchSnapshot,
    pub deep_link: DeepLinkSnapshot,
    pub fake_ip_flush: FakeIpFlushSnapshot,
    pub uwp_loopback: crate::uwp::UwpLoopbackSnapshot,
    pub app_update: AppUpdateSnapshot,
}

impl Default for SettingsSnapshot {
    fn default() -> Self {
        Self {
            mixed_port: 7890,
            controller_port: 19090,
            actual_mixed_port: None,
            actual_controller_port: None,
            allow_lan: false,
            mode: ProxyMode::Rule,
            log_level: "info".to_string(),
            system_proxy_enabled: false,
            system_proxy_bypass: "<local>;localhost;127.*;10.*;172.16.*;192.168.*;*.local"
                .to_string(),
            disable_system_proxy_on_core_failure: true,
            test_url: "http://www.gstatic.com/generate_204".to_string(),
            test_timeout_ms: 5000,
            auto_update_subscriptions: true,
            auto_check_app_update: false,
            app_update_source: subscription::AppUpdateSourcePreference::Auto,
            ignored_app_update_version: None,
            close_to_tray: true,
            auto_launch: false,
            silent_start_to_tray: false,
            custom_core_path: None,
            tun_enabled: false,
            tun_stack: "mixed".to_string(),
            tun_strict_route: false,
            dns_ipv6: false,
            dns_enhanced_mode: "fake-ip".to_string(),
            custom_fake_ip_filter: Vec::new(),
            upstream_dns: Vec::new(),
            global_hotkeys: core_manager::hotkeys::GlobalHotkeys::default(),
            apply_outcome_unknown: false,
            apply_outcome_note: None,
        }
    }
}

impl Default for SystemProxySnapshot {
    fn default() -> Self {
        Self {
            enabled: false,
            ownership: SystemProxyOwnership::Unowned,
            server: None,
        }
    }
}

impl Default for AppSnapshot {
    fn default() -> Self {
        Self {
            revision: 0,
            phase: ActorPhase::default(),
            unclean_exit_detected: false,
            active_host: HostKind::Local,
            tun: TunSnapshot::default(),
            service: ServiceSnapshot::default(),
            host_switch: None,
            recoverable_error: None,
            core: CoreStatusSnapshot::default_stopped(),
            profiles: Arc::new(ProfilesSnapshot::default()),
            proxies: Arc::new(ProxiesSnapshot::default()),
            settings: SettingsSnapshot::default(),
            hotkeys: HotkeysSnapshot::default(),
            system_proxy: SystemProxySnapshot::default(),
            busy: BusySnapshot::default(),
            last_notification: None,
            connections: Arc::new(ConnectionsSnapshot::default()),
            rules: Arc::new(RulesSnapshot::default()),
            providers: Arc::new(ProvidersSnapshot::default()),
            visibility: VisibilitySnapshot::default(),
            streams: StreamsSnapshot::default(),
            auto_update: AutoUpdateSnapshot {
                enabled: true,
                ..AutoUpdateSnapshot::default()
            },
            auto_launch: AutoLaunchSnapshot::default(),
            deep_link: DeepLinkSnapshot::default(),
            fake_ip_flush: FakeIpFlushSnapshot::default(),
            uwp_loopback: crate::uwp::UwpLoopbackSnapshot::default(),
            app_update: AppUpdateSnapshot::default(),
        }
    }
}
