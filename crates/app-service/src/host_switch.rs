use std::fmt;

use core_manager::merge::{
    MAX_SEMANTIC_CANDIDATE_BYTES, deep_merge, generate_semantic_candidate, parse_yaml_mapping,
    validate_static_config,
};
use core_manager::settings::CoreSettingsSnapshot;
use core_manager::subscription::ParseLimits;
use core_manager::supervisor::CandidateInput;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};
use serde_norway::{Mapping, Value};

use crate::error::{AppError, AppErrorKind};

pub const TUN_DEFAULT_YAML: &str = r#"tun:
  enable: true
  stack: mixed
  device: gpui-proxy-tun
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - any:53
  strict-route: false
"#;

pub const DNS_DEFAULT_YAML: &str = r#"dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - '*.lan'
    - '*.local'
    - localhost.ptlogin2.qq.com
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
"#;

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

pub(crate) fn tun_enabled_setting(settings: &core_manager::settings::AppSettings) -> bool {
    settings
        .extra
        .get("tun_enabled")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false)
}

pub(crate) fn tun_stack_setting(settings: &core_manager::settings::AppSettings) -> String {
    settings
        .extra
        .get("tun_stack")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("mixed")
        .to_string()
}

pub(crate) fn set_tun_enabled_setting(
    settings: &mut core_manager::settings::AppSettings,
    enabled: bool,
) {
    settings
        .extra
        .insert("tun_enabled".to_string(), JsonValue::Bool(enabled));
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
    let (base_yaml, _, _) = generate_semantic_candidate(
        input.source_yaml.as_deref(),
        input.merge_yaml.as_deref(),
        &input.settings,
        &ParseLimits::default(),
    )
    .map_err(|err| AppError::new(AppErrorKind::CoreConfigRejected, err.to_string()))?;

    if target == HostKind::Local {
        return Ok(base_yaml);
    }

    let mut root: Mapping = parse_yaml_mapping(&base_yaml, "semantic", &ParseLimits::default())
        .map_err(|err| AppError::new(AppErrorKind::CoreConfigRejected, err.to_string()))?
        .as_mapping()
        .cloned()
        .ok_or_else(|| {
            AppError::new(
                AppErrorKind::CoreConfigRejected,
                "semantic candidate is not a mapping",
            )
        })?;

    let tun_defaults_doc: Value = serde_norway::from_str(TUN_DEFAULT_YAML)
        .map_err(|e| AppError::new(AppErrorKind::CoreConfigRejected, e.to_string()))?;
    let dns_defaults_doc: Value = serde_norway::from_str(DNS_DEFAULT_YAML)
        .map_err(|e| AppError::new(AppErrorKind::CoreConfigRejected, e.to_string()))?;
    let tun_key = Value::String("tun".to_string());
    let dns_key = Value::String("dns".to_string());

    let incoming_tun = match root.get(&tun_key) {
        None | Some(Value::Null) => Value::Mapping(Mapping::new()),
        Some(v @ Value::Mapping(_)) => v.clone(),
        Some(_) => {
            return Err(AppError::new(
                AppErrorKind::CoreConfigRejected,
                "tun must be a mapping",
            ));
        }
    };
    let mut tun_map = deep_merge(
        tun_defaults_doc
            .get("tun")
            .unwrap_or(&Value::Mapping(Mapping::new())),
        &incoming_tun,
    )
    .as_mapping()
    .cloned()
    .unwrap_or_default();
    tun_map.insert(Value::String("enable".to_string()), Value::Bool(true));
    let stack = if tun_stack.trim().is_empty() {
        "mixed"
    } else {
        tun_stack
    };
    tun_map.insert(
        Value::String("stack".to_string()),
        Value::String(stack.to_string()),
    );
    let hijack_empty = tun_map
        .get(Value::String("dns-hijack".to_string()))
        .and_then(Value::as_sequence)
        .map(|seq| seq.is_empty())
        .unwrap_or(true);
    if hijack_empty {
        tun_map.insert(
            Value::String("dns-hijack".to_string()),
            Value::Sequence(vec![Value::String("any:53".to_string())]),
        );
    }

    let incoming_dns = match root.get(&dns_key) {
        None | Some(Value::Null) => Value::Mapping(Mapping::new()),
        Some(v @ Value::Mapping(_)) => v.clone(),
        Some(_) => {
            return Err(AppError::new(
                AppErrorKind::CoreConfigRejected,
                "dns must be a mapping",
            ));
        }
    };
    let mut dns_map = deep_merge(
        dns_defaults_doc
            .get("dns")
            .unwrap_or(&Value::Mapping(Mapping::new())),
        &incoming_dns,
    )
    .as_mapping()
    .cloned()
    .unwrap_or_default();
    dns_map.insert(Value::String("enable".to_string()), Value::Bool(true));

    root.insert(tun_key, Value::Mapping(tun_map));
    root.insert(dns_key, Value::Mapping(dns_map));
    let value = Value::Mapping(root);
    validate_static_config(&value)
        .map_err(|err| AppError::new(AppErrorKind::CoreConfigRejected, err.to_string()))?;
    let yaml = serde_norway::to_string(&value)
        .map_err(|err| AppError::new(AppErrorKind::CoreConfigRejected, err.to_string()))?;
    if yaml.len() > MAX_SEMANTIC_CANDIDATE_BYTES {
        return Err(AppError::new(
            AppErrorKind::CoreConfigRejected,
            "service semantic candidate exceeds 5 MiB limit",
        ));
    }
    Ok(yaml)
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
    }
}
