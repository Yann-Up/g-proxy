use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
}

impl SettingsPatch {
    pub(crate) fn has_core_fields(&self) -> bool {
        self.mixed_port.is_some()
            || self.controller_port.is_some()
            || self.allow_lan.is_some()
            || self.log_level.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandKind {
    RecoverStartup,
    AddSubscription,
    ImportLocalLinks,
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
    SetMode,
    UpdateSettings,
    SetSystemProxy,
    ToggleSystemProxy,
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
    SetMode {
        mode: ProxyMode,
    },
    UpdateSettings {
        patch: SettingsPatch,
    },
    SetSystemProxy {
        enabled: bool,
    },
    ToggleSystemProxy,
    Shutdown,
    ForceShutdown,
}

impl AppCommand {
    pub fn kind(&self) -> CommandKind {
        match self {
            Self::RecoverStartup => CommandKind::RecoverStartup,
            Self::AddSubscription { .. } => CommandKind::AddSubscription,
            Self::ImportLocalLinks { .. } => CommandKind::ImportLocalLinks,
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
            Self::SetMode { .. } => CommandKind::SetMode,
            Self::UpdateSettings { .. } => CommandKind::UpdateSettings,
            Self::SetSystemProxy { .. } => CommandKind::SetSystemProxy,
            Self::ToggleSystemProxy => CommandKind::ToggleSystemProxy,
            Self::Shutdown => CommandKind::Shutdown,
            Self::ForceShutdown => CommandKind::ForceShutdown,
        }
    }

    pub(crate) fn coalesce_key(&self) -> Option<String> {
        match self {
            Self::SelectNode { group, .. } => Some(format!("select:{group}")),
            Self::SetMode { .. } => Some("set-mode".to_string()),
            _ => None,
        }
    }

    pub(crate) fn profile_id(&self) -> Option<String> {
        match self {
            Self::RefreshSubscription { profile_id }
            | Self::ActivateSubscription { profile_id }
            | Self::DeleteSubscription { profile_id } => Some(profile_id.clone()),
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
                    Self::SetMode { mode } => f.debug_tuple("SetMode").field(mode).finish(),
                    Self::UpdateSettings { patch } => {
                        f.debug_tuple("UpdateSettings").field(patch).finish()
                    }
                    Self::SetSystemProxy { enabled } => f
                        .debug_struct("SetSystemProxy")
                        .field("enabled", enabled)
                        .finish(),
                    Self::ToggleSystemProxy => f.debug_tuple("ToggleSystemProxy").finish(),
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
