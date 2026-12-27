use std::fmt;

use core_manager::settings::CoreSettingsSnapshot;
use core_manager::supervisor::CandidateInput;
use core_manager::transaction::CommittedMetadataHost;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};

use crate::error::{AppError, AppErrorKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
    #[default]
    Local,
    Service,
}

impl HostKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Service => "service",
        }
    }
}

impl fmt::Display for HostKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum HostSwitchPhase {
    #[serde(alias = "prepared")]
    Prepared,
    #[serde(alias = "old_stopped", alias = "oldstopped")]
    OldStopped,
    #[serde(alias = "target_started", alias = "targetstarted")]
    TargetStarted,
    #[serde(alias = "committed")]
    Committed,
}

impl HostSwitchPhase {
    pub const ALL: [Self; 4] = [
        Self::Prepared,
        Self::OldStopped,
        Self::TargetStarted,
        Self::Committed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "Prepared",
            Self::OldStopped => "OldStopped",
            Self::TargetStarted => "TargetStarted",
            Self::Committed => "Committed",
        }
    }

    pub const fn order(self) -> u8 {
        match self {
            Self::Prepared => 0,
            Self::OldStopped => 1,
            Self::TargetStarted => 2,
            Self::Committed => 3,
        }
    }
}

impl fmt::Display for HostSwitchPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSwitchRecord {
    pub operation_id: String,
    pub from_host: HostKind,
    pub to_host: HostKind,
    pub phase: HostSwitchPhase,
    pub prev_system_proxy_enabled: bool,
}

pub(crate) fn parse_host_switch(
    map: &Map<String, JsonValue>,
) -> Result<Option<HostSwitchRecord>, AppError> {
    match map.get("host_switch") {
        None | Some(JsonValue::Null) => Ok(None),
        Some(value) => {
            let record: HostSwitchRecord =
                serde_json::from_value(value.clone()).map_err(|err| {
                    AppError::new(
                        AppErrorKind::StorageFailed,
                        format!("invalid host_switch record in ui-state.json: {err}"),
                    )
                })?;
            if record.from_host == record.to_host {
                return Err(AppError::new(
                    AppErrorKind::StorageFailed,
                    "host_switch from_host and to_host must differ",
                ));
            }
            uuid::Uuid::parse_str(&record.operation_id).map_err(|_| {
                AppError::new(
                    AppErrorKind::StorageFailed,
                    "host_switch operation_id must be a UUID",
                )
            })?;
            Ok(Some(record))
        }
    }
}

impl From<HostKind> for CommittedMetadataHost {
    fn from(value: HostKind) -> Self {
        match value {
            HostKind::Local => Self::Local,
            HostKind::Service => Self::Service,
        }
    }
}

pub(crate) fn tun_enabled_setting(settings: &core_manager::settings::AppSettings) -> bool {
    settings.tun_enabled
}

pub(crate) fn tun_stack_setting(settings: &core_manager::settings::AppSettings) -> String {
    let stack = settings.tun_stack.as_str();
    if stack.trim().is_empty() {
        "mixed".to_string()
    } else {
        stack.to_string()
    }
}

pub(crate) fn set_tun_enabled_setting(
    settings: &mut core_manager::settings::AppSettings,
    enabled: bool,
) {
    settings.tun_enabled = enabled;
}

pub(crate) fn validate_tun_stack(stack: &str) -> Result<(), AppError> {
    if matches!(stack, "system" | "gvisor" | "mixed") {
        Ok(())
    } else {
        Err(AppError::new(
            AppErrorKind::SettingsInvalid,
            "tun_stack must be system, gvisor, or mixed",
        ))
    }
}

pub(crate) fn generate_forward_semantic_candidate(
    input: &CandidateInput,
    target: HostKind,
    tun_stack: &str,
) -> Result<String, AppError> {
    core_manager::merge::generate_forward_semantic_candidate(input, target.into(), tun_stack)
        .map_err(|err| AppError::new(AppErrorKind::CoreConfigRejected, err.to_string()))
}

pub(crate) fn to_service_core_snapshot(
    s: &CoreSettingsSnapshot,
) -> service_ipc::CoreSettingsSnapshot {
    service_ipc::CoreSettingsSnapshot {
        mixed_port: s.mixed_port,
        controller_port: s.controller_port,
        allow_lan: s.allow_lan,
        mode: s.mode.clone(),
        log_level: s.log_level.clone(),
        tun_strict_route: s.tun_strict_route,
        dns_ipv6: s.dns_ipv6,
        dns_enhanced_mode: s.dns_enhanced_mode.clone(),
        custom_fake_ip_filter: s.custom_fake_ip_filter.clone(),
        upstream_dns: s.upstream_dns.clone(),
    }
}
