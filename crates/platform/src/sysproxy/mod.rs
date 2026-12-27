mod live;
mod manager;
mod store;
#[cfg(test)]
mod tests;
mod windows;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

pub use crate::autolaunch::RegistryValueKind;
pub use live::{
    GPUI_PROXY_HOME_ENV, LIVE_SYSPROXY_TEST_ENV, LiveRoundtripReport, live_sysproxy_test_opted_in,
    run_live_roundtrip, run_live_roundtrip_from_env,
};
pub use manager::SysproxyManager;
pub use store::SysproxyStateStore;
pub use windows::WindowsSystemProxy;

/// Compatibility exports for callers of the former `win_backend` module.
pub mod win_backend {
    pub use super::windows::{WindowsSystemProxy, refresh_wininet};
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyField {
    #[serde(rename = "ProxyEnable")]
    Enable,
    #[serde(rename = "ProxyServer")]
    Server,
    #[serde(rename = "ProxyOverride")]
    Bypass,
}

impl ProxyField {
    pub const ALL: [Self; 3] = [Self::Enable, Self::Server, Self::Bypass];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawRegistryValue {
    #[serde(
        rename = "reg_type",
        serialize_with = "serialize_raw_value_kind",
        deserialize_with = "deserialize_raw_value_kind"
    )]
    pub kind: RegistryValueKind,
    pub bytes: Vec<u8>,
}

fn serialize_raw_value_kind<S>(
    kind: &RegistryValueKind,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_u32(crate::autolaunch::windows::reg_type_from_kind(*kind))
}

fn deserialize_raw_value_kind<'de, D>(
    deserializer: D,
) -> std::result::Result<RegistryValueKind, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let code = u32::deserialize(deserializer)?;
    Ok(crate::autolaunch::windows::kind_from_reg_type(code))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum RegistryValue {
    #[serde(rename = "REG_DWORD")]
    Dword(u32),
    #[serde(rename = "REG_SZ")]
    RegSz(String),
    #[serde(rename = "REG_EXPAND_SZ")]
    ExpandSz(String),
    #[serde(rename = "REG_QWORD")]
    Qword(u64),
    #[serde(rename = "REG_BINARY")]
    Binary(Vec<u8>),
    #[serde(rename = "REG_RAW")]
    Raw(RawRegistryValue),
}

impl RegistryValue {
    pub fn as_dword(&self) -> Option<u32> {
        match self {
            Self::Dword(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_str_value(&self) -> Option<&str> {
        match self {
            Self::RegSz(value) | Self::ExpandSz(value) => Some(value),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySnapshot {
    #[serde(rename = "ProxyEnable", default)]
    pub proxy_enable: Option<RegistryValue>,
    #[serde(rename = "ProxyServer", default)]
    pub proxy_server: Option<RegistryValue>,
    #[serde(rename = "ProxyOverride", default)]
    pub proxy_override: Option<RegistryValue>,
}

impl ProxySnapshot {
    pub fn for_local_proxy(port: u16, bypass: &str) -> Result<Self> {
        if port == 0 {
            bail!("local system proxy port must be non-zero");
        }
        Ok(Self {
            proxy_enable: Some(RegistryValue::Dword(1)),
            proxy_server: Some(RegistryValue::RegSz(format!("127.0.0.1:{port}"))),
            proxy_override: Some(RegistryValue::RegSz(ensure_local_bypass(bypass))),
        })
    }

    pub fn get(&self, key: ProxyField) -> &Option<RegistryValue> {
        match key {
            ProxyField::Enable => &self.proxy_enable,
            ProxyField::Server => &self.proxy_server,
            ProxyField::Bypass => &self.proxy_override,
        }
    }

    pub fn set(&mut self, key: ProxyField, value: Option<RegistryValue>) {
        match key {
            ProxyField::Enable => self.proxy_enable = value,
            ProxyField::Server => self.proxy_server = value,
            ProxyField::Bypass => self.proxy_override = value,
        }
    }

    pub fn differing_keys(&self, other: &Self) -> Vec<ProxyField> {
        ProxyField::ALL
            .into_iter()
            .filter(|key| self.get(*key) != other.get(*key))
            .collect()
    }
}

pub fn ensure_local_bypass(bypass: &str) -> String {
    let mut entries: Vec<String> = bypass
        .split(';')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect();

    let has_local_tag = entries.iter().any(|e| e.eq_ignore_ascii_case("<local>"));
    let has_localhost = entries.iter().any(|e| e.eq_ignore_ascii_case("localhost"));
    // Only `127.*` covers the whole 127/8 loopback range in WinINET bypass rules. A single IP such
    // as `127.0.0.1`, CIDR text (`127.0.0.0/8` is unsupported by WinINET), or a hostname starting
    // with `127.` must not suppress the loopback bypass entry.
    let has_loopback = entries.iter().any(|e| e.eq_ignore_ascii_case("127.*"));

    if !has_local_tag {
        entries.push("<local>".to_string());
    }
    if !has_localhost {
        entries.push("localhost".to_string());
    }
    if !has_loopback {
        entries.push("127.*".to_string());
    }
    entries.join(";")
}

/// Safe registry write order for three non-transactional keys: when the target enables the proxy,
/// write `ProxyServer` and `ProxyOverride` before `ProxyEnable` so traffic never switches to a stale
/// server/bypass; when the target disables the proxy, write `ProxyEnable` first to stop routing.
pub fn proxy_write_order(target: &ProxySnapshot) -> [ProxyField; 3] {
    if matches!(target.proxy_enable, Some(RegistryValue::Dword(v)) if v != 0) {
        [ProxyField::Server, ProxyField::Bypass, ProxyField::Enable]
    } else {
        [ProxyField::Enable, ProxyField::Server, ProxyField::Bypass]
    }
}

pub trait ProxyBackend {
    fn read_snapshot(&mut self) -> Result<ProxySnapshot>;

    /// Writes `value` to `key`, or deletes `key` when `value` is `None`.
    fn write_value(&mut self, key: ProxyField, value: &Option<RegistryValue>) -> Result<()>;

    fn refresh(&mut self) -> Result<()>;
}

impl<T: ProxyBackend + ?Sized> ProxyBackend for Box<T> {
    fn read_snapshot(&mut self) -> Result<ProxySnapshot> {
        (**self).read_snapshot()
    }

    fn write_value(&mut self, key: ProxyField, value: &Option<RegistryValue>) -> Result<()> {
        (**self).write_value(key, value)
    }

    fn refresh(&mut self) -> Result<()> {
        (**self).refresh()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WriteIntentKind {
    #[default]
    Apply,
    Restore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysproxyWriteIntent {
    pub target: ProxySnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<ProxySnapshot>,
    #[serde(default)]
    pub written_keys: Vec<ProxyField>,
    #[serde(default)]
    pub kind: WriteIntentKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysproxyRecoveryState {
    #[serde(default)]
    pub sysproxy_backup: Option<ProxySnapshot>,
    #[serde(default)]
    pub sysproxy_applied: Option<ProxySnapshot>,
    #[serde(default)]
    pub sysproxy_write_in_progress: Option<SysproxyWriteIntent>,
    #[serde(default)]
    pub sysproxy_archived_backup: Option<ProxySnapshot>,
    #[serde(default)]
    pub sysproxy_refresh_pending: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentRecoveryMode {
    Rollback,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedWrite {
    pub key: ProxyField,
    pub value: Option<RegistryValue>,
}

/// Pure per-key crash-recovery planner. A key is only eligible for a write when its
/// current value equals either the pre-write snapshot or the write target. Any third
/// value blocks the entire plan so no partial registry write can overwrite external edits.
pub fn plan_intent_recovery(
    current: &ProxySnapshot,
    before: &ProxySnapshot,
    target: &ProxySnapshot,
    mode: IntentRecoveryMode,
) -> std::result::Result<Vec<PlannedWrite>, Vec<ProxyField>> {
    let mut external_keys = Vec::new();
    let mut writes = Vec::new();

    for key in ProxyField::ALL {
        let current_value = current.get(key);
        let before_value = before.get(key);
        let target_value = target.get(key);
        if current_value != before_value && current_value != target_value {
            external_keys.push(key);
            continue;
        }
        let desired = match mode {
            IntentRecoveryMode::Rollback => before_value,
            IntentRecoveryMode::Complete => target_value,
        };
        if current_value != desired {
            writes.push(PlannedWrite {
                key,
                value: desired.clone(),
            });
        }
    }

    if !external_keys.is_empty() {
        return Err(external_keys);
    }

    let desired_snapshot = match mode {
        IntentRecoveryMode::Rollback => before,
        IntentRecoveryMode::Complete => target,
    };
    let order = proxy_write_order(desired_snapshot);
    writes.sort_by_key(|w| order.iter().position(|k| *k == w.key).unwrap_or(usize::MAX));
    Ok(writes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysproxyOwnership {
    Unowned,
    Applied,
    ExternalModification,
    WriteInProgress,
    RecoveryRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysproxyStatus {
    pub current: ProxySnapshot,
    pub ownership: SysproxyOwnership,
    pub recovery: SysproxyRecoveryState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied {
        snapshot: ProxySnapshot,
    },
    ExternalModification {
        current: ProxySnapshot,
        expected: ProxySnapshot,
        backup: Option<ProxySnapshot>,
    },
    RecoveryRequired(Box<SysproxyRecoveryState>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    Restored {
        snapshot: ProxySnapshot,
    },
    AlreadyRestored {
        snapshot: ProxySnapshot,
    },
    ExternalModification {
        current: ProxySnapshot,
        applied: ProxySnapshot,
        backup: ProxySnapshot,
    },
    RecoveryRequired(Box<SysproxyRecoveryState>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    Clean,
    IntentRolledBack {
        snapshot: ProxySnapshot,
    },
    IntentCompleted {
        snapshot: ProxySnapshot,
    },
    BackupRestored {
        snapshot: ProxySnapshot,
    },
    ExternalModification {
        current: ProxySnapshot,
        expected: ProxySnapshot,
        backup: Option<ProxySnapshot>,
    },
}
