use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use core_api::LogLevel;
use core_manager::hotkeys::GlobalHotkeys;
use serde::{Deserialize, Serialize};

use crate::backup::BackupImportOptions;

use crate::merge::{MergeOpenMode, MergeTarget, MergeWriteCondition};
use crate::snapshot::StreamKind;
use subscription::profile::ProfileEditPatch;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    Rule,
    Global,
    Direct,
}

impl ProxyMode {
    pub const ALL: [Self; 3] = [Self::Rule, Self::Global, Self::Direct];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }

    pub(crate) fn from_setting(value: &str) -> Self {
        match value {
            "global" => Self::Global,
            "direct" => Self::Direct,
            _ => Self::Rule,
        }
    }
}

impl fmt::Display for ProxyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProxyMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "rule" => Ok(Self::Rule),
            "global" => Ok(Self::Global),
            "direct" => Ok(Self::Direct),
            _ => Err("mode must be rule, global, or direct"),
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct SettingsPatch {
    pub mixed_port: Option<u16>,
    pub controller_port: Option<u16>,
    pub allow_lan: Option<bool>,
    pub log_level: Option<String>,
    pub test_url: Option<String>,
    pub test_timeout_ms: Option<u32>,
    pub system_proxy_bypass: Option<String>,
    pub disable_system_proxy_on_core_failure: Option<bool>,
    pub auto_update_subscriptions: Option<bool>,
    pub close_to_tray: Option<bool>,
    pub tun_strict_route: Option<bool>,
    pub dns_ipv6: Option<bool>,
    pub dns_enhanced_mode: Option<String>,
    pub custom_fake_ip_filter: Option<Vec<String>>,
    pub upstream_dns: Option<Vec<String>>,
    pub auto_check_app_update: Option<bool>,
    pub app_update_source: Option<String>,
    pub ignored_app_update_version: Option<Option<String>>,
}

impl fmt::Debug for SettingsPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsPatch")
            .field("mixed_port", &self.mixed_port)
            .field("controller_port", &self.controller_port)
            .field("allow_lan", &self.allow_lan)
            .field("log_level", &self.log_level)
            .field("test_timeout_ms", &self.test_timeout_ms)
            .field(
                "disable_system_proxy_on_core_failure",
                &self.disable_system_proxy_on_core_failure,
            )
            .field("auto_update_subscriptions", &self.auto_update_subscriptions)
            .field("close_to_tray", &self.close_to_tray)
            .field("tun_strict_route", &self.tun_strict_route)
            .field("dns_ipv6", &self.dns_ipv6)
            .field("dns_enhanced_mode", &self.dns_enhanced_mode)
            .field(
                "custom_fake_ip_filter_count",
                &self.custom_fake_ip_filter.as_ref().map(Vec::len),
            )
            .field(
                "upstream_dns_count",
                &self.upstream_dns.as_ref().map(Vec::len),
            )
            .field("auto_check_app_update", &self.auto_check_app_update)
            .field("app_update_source", &self.app_update_source)
            .field(
                "ignored_app_update_version",
                &self.ignored_app_update_version,
            )
            .finish()
    }
}

impl SettingsPatch {
    pub(crate) fn has_core_fields(&self) -> bool {
        self.mixed_port.is_some()
            || self.controller_port.is_some()
            || self.allow_lan.is_some()
            || self.log_level.is_some()
            || self.tun_strict_route.is_some()
            || self.dns_ipv6.is_some()
            || self.dns_enhanced_mode.is_some()
            || self.custom_fake_ip_filter.is_some()
            || self.upstream_dns.is_some()
    }

    pub(crate) fn has_non_core_fields(&self) -> bool {
        self.test_url.is_some()
            || self.test_timeout_ms.is_some()
            || self.system_proxy_bypass.is_some()
            || self.disable_system_proxy_on_core_failure.is_some()
            || self.auto_update_subscriptions.is_some()
            || self.close_to_tray.is_some()
            || self.auto_check_app_update.is_some()
            || self.app_update_source.is_some()
            || self.ignored_app_update_version.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandKind {
    RecoverStartup,
    AddSubscription,
    ImportLocalLinks,
    ImportLocalYamlFile,
    EditSubscription,
    RefreshSubscription,
    ActivateSubscription,
    DeleteSubscription,
    StartCore,
    StopCore,
    RestartCore,
    RecoverCore,
    SelectNode,
    TestNodeDelay,
    TestGroupDelay,
    TestNodesDelay,
    CancelDelayTests,
    SetMode,
    UpdateSettings,
    FlushFakeIpCache,
    SetSystemProxy,
    ToggleSystemProxy,
    FetchConnections,
    FetchRules,
    FetchProviders,
    RefreshProxyProvider,
    RefreshAllProxyProviders,
    RefreshRuleProvider,
    RefreshAllRuleProviders,
    HealthCheckProxyProvider,
    HealthCheckAllProxyProviders,
    HealthCheckRuleProvider,
    CloseConnection,
    CloseAllConnections,
    SetConnectionsPageVisible,
    SetWindowVisible,
    SetConnectionsVisibility,
    StartStream,
    StopStream,
    ClearLogs,
    SetSubscriptionAutoUpdate,
    SetSubscriptionInterval,
    SetAutoLaunch,
    SetSilentStartToTray,
    SetDeepLinkRegistration,
    RequestDeepLinkImport,
    RequestImportUrl,
    ConfirmDeepLinkImport,
    DismissDeepLinkImport,
    SetCustomCorePath,
    SetTunEnabled,
    SetTunStack,
    RetryHostSwitch,
    ReconnectService,
    RefreshServiceStatus,
    ClearRecoverableError,
    ReadMerge,
    ValidateMerge,
    SaveMerge,
    ReloadMerge,
    OpenMerge,
    ExportDiagnostics,
    ExportBackup,
    ImportBackup,
    SetGlobalHotkeys,
    CycleProxyMode,
    Shutdown,
    ForceShutdown,
}

#[derive(Clone, PartialEq, Eq)]
pub enum AppCommand {
    RecoverStartup,
    AddSubscription {
        url: String,
        name: Option<String>,
        activate: bool,
    },
    ImportLocalLinks {
        name: String,
        text: String,
        activate: bool,
    },
    ImportLocalYamlFile {
        path: PathBuf,
        name: Option<String>,
        activate: bool,
    },
    EditSubscription {
        profile_id: String,
        patch: ProfileEditPatch,
    },
    RefreshSubscription {
        profile_id: String,
    },
    ActivateSubscription {
        profile_id: String,
    },
    DeleteSubscription {
        profile_id: String,
    },
    StartCore,
    StopCore,
    RestartCore,
    RecoverCore,
    SelectNode {
        group: String,
        node: String,
    },
    TestNodeDelay {
        name: String,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
    },
    TestGroupDelay {
        group: String,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
    },
    TestNodesDelay {
        label: String,
        nodes: Vec<String>,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
        expected_status: Option<String>,
        concurrency: Option<usize>,
        show_progress: bool,
    },
    CancelDelayTests,
    SetMode {
        mode: ProxyMode,
    },
    UpdateSettings {
        patch: SettingsPatch,
    },
    FlushFakeIpCache,
    SetSystemProxy {
        enabled: bool,
    },
    ToggleSystemProxy,
    FetchConnections,
    FetchRules,
    FetchProviders,
    RefreshProxyProvider {
        name: String,
    },
    RefreshAllProxyProviders,
    RefreshRuleProvider {
        name: String,
    },
    RefreshAllRuleProviders,
    HealthCheckProxyProvider {
        name: String,
    },
    HealthCheckAllProxyProviders,
    HealthCheckRuleProvider {
        name: String,
    },
    CloseConnection {
        id: String,
    },
    CloseAllConnections,
    SetConnectionsPageVisible {
        visible: bool,
    },
    SetWindowVisible {
        visible: bool,
    },
    SetConnectionsVisibility {
        page_visible: bool,
        window_visible: bool,
    },
    StartStream {
        kind: StreamKind,
        log_level: Option<LogLevel>,
    },
    StopStream {
        kind: StreamKind,
    },
    ClearLogs,
    SetSubscriptionAutoUpdate {
        profile_id: String,
        auto_update: bool,
    },
    SetSubscriptionInterval {
        profile_id: String,
        interval_hours: Option<u64>,
    },
    SetAutoLaunch {
        enabled: bool,
    },
    SetSilentStartToTray {
        enabled: bool,
    },
    SetDeepLinkRegistration {
        enabled: bool,
    },
    RequestDeepLinkImport {
        deep_link: String,
    },
    RequestImportUrl {
        url: String,
    },
    ConfirmDeepLinkImport {
        request_id: String,
        name: Option<String>,
        activate: bool,
    },
    DismissDeepLinkImport {
        request_id: String,
    },
    SetCustomCorePath {
        path: Option<PathBuf>,
    },
    SetTunEnabled {
        enabled: bool,
    },
    SetTunStack {
        stack: String,
    },
    RetryHostSwitch,
    ReconnectService,
    RefreshServiceStatus,
    ClearRecoverableError,
    ReadMerge {
        target: MergeTarget,
    },
    ValidateMerge {
        target: MergeTarget,
        content: String,
    },
    SaveMerge {
        target: MergeTarget,
        content: String,
        apply: bool,
        condition: MergeWriteCondition,
    },
    ReloadMerge {
        target: MergeTarget,
    },
    OpenMerge {
        target: MergeTarget,
        mode: MergeOpenMode,
    },
    ExportDiagnostics {
        destination: PathBuf,
    },
    ExportBackup {
        path: PathBuf,
    },
    ImportBackup {
        path: PathBuf,
        options: BackupImportOptions,
    },
    SetGlobalHotkeys {
        hotkeys: GlobalHotkeys,
    },
    CycleProxyMode,
    Shutdown,
    ForceShutdown,
}

impl AppCommand {
    pub fn kind(&self) -> CommandKind {
        match self {
            Self::RecoverStartup => CommandKind::RecoverStartup,
            Self::AddSubscription { .. } => CommandKind::AddSubscription,
            Self::ImportLocalLinks { .. } => CommandKind::ImportLocalLinks,
            Self::ImportLocalYamlFile { .. } => CommandKind::ImportLocalYamlFile,
            Self::EditSubscription { .. } => CommandKind::EditSubscription,
            Self::RefreshSubscription { .. } => CommandKind::RefreshSubscription,
            Self::ActivateSubscription { .. } => CommandKind::ActivateSubscription,
            Self::DeleteSubscription { .. } => CommandKind::DeleteSubscription,
            Self::StartCore => CommandKind::StartCore,
            Self::StopCore => CommandKind::StopCore,
            Self::RestartCore => CommandKind::RestartCore,
            Self::RecoverCore => CommandKind::RecoverCore,
            Self::SelectNode { .. } => CommandKind::SelectNode,
            Self::TestNodeDelay { .. } => CommandKind::TestNodeDelay,
            Self::TestGroupDelay { .. } => CommandKind::TestGroupDelay,
            Self::TestNodesDelay { .. } => CommandKind::TestNodesDelay,
            Self::CancelDelayTests => CommandKind::CancelDelayTests,
            Self::SetMode { .. } => CommandKind::SetMode,
            Self::UpdateSettings { .. } => CommandKind::UpdateSettings,
            Self::FlushFakeIpCache => CommandKind::FlushFakeIpCache,
            Self::SetSystemProxy { .. } => CommandKind::SetSystemProxy,
            Self::ToggleSystemProxy => CommandKind::ToggleSystemProxy,
            Self::FetchConnections => CommandKind::FetchConnections,
            Self::FetchRules => CommandKind::FetchRules,
            Self::FetchProviders => CommandKind::FetchProviders,
            Self::RefreshProxyProvider { .. } => CommandKind::RefreshProxyProvider,
            Self::RefreshAllProxyProviders => CommandKind::RefreshAllProxyProviders,
            Self::RefreshRuleProvider { .. } => CommandKind::RefreshRuleProvider,
            Self::RefreshAllRuleProviders => CommandKind::RefreshAllRuleProviders,
            Self::HealthCheckProxyProvider { .. } => CommandKind::HealthCheckProxyProvider,
            Self::HealthCheckAllProxyProviders => CommandKind::HealthCheckAllProxyProviders,
            Self::HealthCheckRuleProvider { .. } => CommandKind::HealthCheckRuleProvider,
            Self::CloseConnection { .. } => CommandKind::CloseConnection,
            Self::CloseAllConnections => CommandKind::CloseAllConnections,
            Self::SetConnectionsPageVisible { .. } => CommandKind::SetConnectionsPageVisible,
            Self::SetWindowVisible { .. } => CommandKind::SetWindowVisible,
            Self::SetConnectionsVisibility { .. } => CommandKind::SetConnectionsVisibility,
            Self::StartStream { .. } => CommandKind::StartStream,
            Self::StopStream { .. } => CommandKind::StopStream,
            Self::ClearLogs => CommandKind::ClearLogs,
            Self::SetSubscriptionAutoUpdate { .. } => CommandKind::SetSubscriptionAutoUpdate,
            Self::SetSubscriptionInterval { .. } => CommandKind::SetSubscriptionInterval,
            Self::SetAutoLaunch { .. } => CommandKind::SetAutoLaunch,
            Self::SetSilentStartToTray { .. } => CommandKind::SetSilentStartToTray,
            Self::SetDeepLinkRegistration { .. } => CommandKind::SetDeepLinkRegistration,
            Self::RequestDeepLinkImport { .. } => CommandKind::RequestDeepLinkImport,
            Self::RequestImportUrl { .. } => CommandKind::RequestImportUrl,
            Self::ConfirmDeepLinkImport { .. } => CommandKind::ConfirmDeepLinkImport,
            Self::DismissDeepLinkImport { .. } => CommandKind::DismissDeepLinkImport,
            Self::SetCustomCorePath { .. } => CommandKind::SetCustomCorePath,
            Self::SetTunEnabled { .. } => CommandKind::SetTunEnabled,
            Self::SetTunStack { .. } => CommandKind::SetTunStack,
            Self::RetryHostSwitch => CommandKind::RetryHostSwitch,
            Self::ReconnectService => CommandKind::ReconnectService,
            Self::RefreshServiceStatus => CommandKind::RefreshServiceStatus,
            Self::ClearRecoverableError => CommandKind::ClearRecoverableError,
            Self::ReadMerge { .. } => CommandKind::ReadMerge,
            Self::ValidateMerge { .. } => CommandKind::ValidateMerge,
            Self::SaveMerge { .. } => CommandKind::SaveMerge,
            Self::ReloadMerge { .. } => CommandKind::ReloadMerge,
            Self::OpenMerge { .. } => CommandKind::OpenMerge,
            Self::ExportDiagnostics { .. } => CommandKind::ExportDiagnostics,
            Self::ExportBackup { .. } => CommandKind::ExportBackup,
            Self::ImportBackup { .. } => CommandKind::ImportBackup,
            Self::SetGlobalHotkeys { .. } => CommandKind::SetGlobalHotkeys,
            Self::CycleProxyMode => CommandKind::CycleProxyMode,
            Self::Shutdown => CommandKind::Shutdown,
            Self::ForceShutdown => CommandKind::ForceShutdown,
        }
    }

    pub(crate) fn coalesce_key(&self) -> Option<String> {
        match self {
            Self::SelectNode { group, .. } => Some(format!("select:{group}")),
            Self::SetMode { .. } => Some("set-mode".to_string()),
            Self::RefreshSubscription { profile_id } => {
                Some(format!("refresh-subscription:{profile_id}"))
            }
            Self::FetchProviders => Some("providers:fetch".to_string()),
            Self::RefreshProxyProvider { name } => Some(format!("provider:refresh-proxy:{name}")),
            Self::RefreshAllProxyProviders => Some("provider:refresh-all-proxy".to_string()),
            Self::RefreshRuleProvider { name } => Some(format!("provider:refresh-rule:{name}")),
            Self::RefreshAllRuleProviders => Some("provider:refresh-all-rule".to_string()),
            Self::HealthCheckProxyProvider { name } => {
                Some(format!("provider:health-proxy:{name}"))
            }
            Self::HealthCheckAllProxyProviders => Some("provider:health-all-proxy".to_string()),
            Self::HealthCheckRuleProvider { name } => Some(format!("provider:health-rule:{name}")),
            _ => None,
        }
    }

    pub(crate) fn profile_id(&self) -> Option<String> {
        match self {
            Self::RefreshSubscription { profile_id }
            | Self::ActivateSubscription { profile_id }
            | Self::DeleteSubscription { profile_id } => Some(profile_id.clone()),
            Self::ReadMerge { target }
            | Self::ValidateMerge { target, .. }
            | Self::SaveMerge { target, .. }
            | Self::ReloadMerge { target }
            | Self::OpenMerge { target, .. } => target.profile().map(str::to_string),
            _ => None,
        }
    }

    pub(crate) fn group_name(&self) -> Option<String> {
        match self {
            Self::SelectNode { group, .. } | Self::TestGroupDelay { group, .. } => {
                Some(group.clone())
            }
            _ => None,
        }
    }
}

impl fmt::Debug for AppCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddSubscription { name, activate, .. } => f
                .debug_struct("AddSubscription")
                .field("url", &"<redacted>")
                .field("name", name)
                .field("activate", activate)
                .finish(),
            Self::ImportLocalLinks {
                name,
                activate,
                text,
                ..
            } => f
                .debug_struct("ImportLocalLinks")
                .field("name", name)
                .field("text_bytes", &text.len())
                .field("text", &"<redacted>")
                .field("activate", activate)
                .finish(),
            Self::ImportLocalYamlFile { name, activate, .. } => f
                .debug_struct("ImportLocalYamlFile")
                .field("path", &"<redacted>")
                .field("name", name)
                .field("activate", activate)
                .finish(),
            Self::ExportDiagnostics { .. } => f
                .debug_struct("ExportDiagnostics")
                .field("destination", &"<redacted>")
                .finish(),
            Self::EditSubscription { profile_id, patch } => f
                .debug_struct("EditSubscription")
                .field("profile_id", profile_id)
                .field("patch", patch)
                .finish(),
            other => {
                let kind = other.kind();
                match other {
                    Self::SelectNode { group, node } => f
                        .debug_struct("SelectNode")
                        .field("group", group)
                        .field("node", node)
                        .finish(),
                    Self::TestNodeDelay {
                        name,
                        test_url,
                        timeout_ms,
                    } => f
                        .debug_struct("TestNodeDelay")
                        .field("name", name)
                        .field("test_url", test_url)
                        .field("timeout_ms", timeout_ms)
                        .finish(),
                    Self::ExportBackup { .. } | Self::ImportBackup { .. } => f
                        .debug_struct("BackupFileCommand")
                        .field("path", &"<redacted>")
                        .field("kind", &self.kind())
                        .finish(),
                    Self::TestGroupDelay {
                        group,
                        test_url,
                        timeout_ms,
                    } => f
                        .debug_struct("TestGroupDelay")
                        .field("group", group)
                        .field("test_url", test_url)
                        .field("timeout_ms", timeout_ms)
                        .finish(),
                    Self::TestNodesDelay {
                        label,
                        nodes,
                        test_url,
                        timeout_ms,
                        expected_status,
                        concurrency,
                        show_progress,
                    } => f
                        .debug_struct("TestNodesDelay")
                        .field("label", label)
                        .field("node_count", &nodes.len())
                        .field("test_url", test_url)
                        .field("timeout_ms", timeout_ms)
                        .field("expected_status", expected_status)
                        .field("concurrency", concurrency)
                        .field("show_progress", show_progress)
                        .finish(),
                    Self::CancelDelayTests => f.debug_tuple("CancelDelayTests").finish(),
                    Self::SetMode { mode } => f.debug_tuple("SetMode").field(mode).finish(),
                    Self::UpdateSettings { patch } => {
                        f.debug_tuple("UpdateSettings").field(patch).finish()
                    }
                    Self::SetSystemProxy { enabled } => f
                        .debug_struct("SetSystemProxy")
                        .field("enabled", enabled)
                        .finish(),
                    Self::ToggleSystemProxy => f.debug_tuple("ToggleSystemProxy").finish(),
                    Self::CloseConnection { id } => {
                        f.debug_struct("CloseConnection").field("id", id).finish()
                    }
                    Self::StartStream { kind, log_level } => f
                        .debug_struct("StartStream")
                        .field("kind", kind)
                        .field("log_level", log_level)
                        .finish(),
                    Self::StopStream { kind } => f.debug_tuple("StopStream").field(kind).finish(),
                    Self::SetConnectionsPageVisible { visible } => f
                        .debug_struct("SetConnectionsPageVisible")
                        .field("visible", visible)
                        .finish(),
                    Self::SetWindowVisible { visible } => f
                        .debug_struct("SetWindowVisible")
                        .field("visible", visible)
                        .finish(),
                    Self::SetConnectionsVisibility {
                        page_visible,
                        window_visible,
                    } => f
                        .debug_struct("SetConnectionsVisibility")
                        .field("page_visible", page_visible)
                        .field("window_visible", window_visible)
                        .finish(),
                    Self::SetSubscriptionAutoUpdate {
                        profile_id,
                        auto_update,
                    } => f
                        .debug_struct("SetSubscriptionAutoUpdate")
                        .field("profile_id", profile_id)
                        .field("auto_update", auto_update)
                        .finish(),
                    Self::SetSubscriptionInterval {
                        profile_id,
                        interval_hours,
                    } => f
                        .debug_struct("SetSubscriptionInterval")
                        .field("profile_id", profile_id)
                        .field("interval_hours", interval_hours)
                        .finish(),
                    Self::SetAutoLaunch { enabled } => f
                        .debug_struct("SetAutoLaunch")
                        .field("enabled", enabled)
                        .finish(),
                    Self::SetSilentStartToTray { enabled } => f
                        .debug_struct("SetSilentStartToTray")
                        .field("enabled", enabled)
                        .finish(),
                    Self::SetDeepLinkRegistration { enabled } => f
                        .debug_struct("SetDeepLinkRegistration")
                        .field("enabled", enabled)
                        .finish(),
                    Self::RequestDeepLinkImport { .. } => f
                        .debug_struct("RequestDeepLinkImport")
                        .field("deep_link", &"<redacted>")
                        .finish(),
                    Self::RequestImportUrl { .. } => f
                        .debug_struct("RequestImportUrl")
                        .field("url", &"<redacted>")
                        .finish(),
                    Self::ConfirmDeepLinkImport {
                        request_id,
                        name,
                        activate,
                    } => f
                        .debug_struct("ConfirmDeepLinkImport")
                        .field("request_id", request_id)
                        .field("name", name)
                        .field("activate", activate)
                        .finish(),
                    Self::DismissDeepLinkImport { request_id } => f
                        .debug_struct("DismissDeepLinkImport")
                        .field("request_id", request_id)
                        .finish(),
                    Self::SetCustomCorePath { path } => f
                        .debug_struct("SetCustomCorePath")
                        .field("path", path)
                        .finish(),
                    Self::ReadMerge { target } => {
                        f.debug_struct("ReadMerge").field("target", target).finish()
                    }
                    Self::ValidateMerge { target, content } => f
                        .debug_struct("ValidateMerge")
                        .field("target", target)
                        .field("content_bytes", &content.len())
                        .field("content", &"<redacted>")
                        .finish(),
                    Self::SaveMerge {
                        target,
                        content,
                        apply,
                        condition,
                    } => f
                        .debug_struct("SaveMerge")
                        .field("target", target)
                        .field("content_bytes", &content.len())
                        .field("content", &"<redacted>")
                        .field("apply", apply)
                        .field("condition", condition)
                        .finish(),
                    Self::ReloadMerge { target } => f
                        .debug_struct("ReloadMerge")
                        .field("target", target)
                        .finish(),
                    Self::OpenMerge { target, mode } => f
                        .debug_struct("OpenMerge")
                        .field("target", target)
                        .field("mode", mode)
                        .finish(),
                    Self::RefreshSubscription { profile_id } => f
                        .debug_tuple("RefreshSubscription")
                        .field(profile_id)
                        .finish(),
                    Self::ActivateSubscription { profile_id } => f
                        .debug_tuple("ActivateSubscription")
                        .field(profile_id)
                        .finish(),
                    Self::DeleteSubscription { profile_id } => f
                        .debug_tuple("DeleteSubscription")
                        .field(profile_id)
                        .finish(),
                    _ => f.debug_tuple("AppCommand").field(&kind).finish(),
                }
            }
        }
    }
}
