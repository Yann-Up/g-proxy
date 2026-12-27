mod store;

use crate::error::{RuntimeError, StoreError};
use crate::paths::AppPaths;
use crate::settings::{CoreSettingsSnapshot, SettingsStore};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub use store::RuntimeStore;
pub use store::write_new_immutable;

pub const RUNTIME_STATE_VERSION: u32 = 1;

/// Cross-process guard: only hidden `.{name}.{uuid}.tmp` files untouched for at least this long
/// are treated as orphan residue (in-process active writes are also excluded by `temp_write_lock`).
pub const ORPHAN_TMP_MIN_AGE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    #[default]
    Committed,
    Rejected,
    Failed,
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedMetadata {
    pub operation_id: String,
    pub op_seq: u64,
    pub profile_id: Option<String>,
    pub source_revision: Option<String>,
    pub settings_revision: u64,
    pub core_settings_snapshot: CoreSettingsSnapshot,
    pub actual_mixed_port: u16,
    pub actual_controller_port: u16,
    pub merge_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOperation {
    pub operation_id: String,
    pub op_seq: u64,
    pub config_generation: String,
    pub previous_active: Option<String>,
    pub config_sha256: String,
    pub profile_id: Option<String>,
    pub source_revision: Option<String>,
    pub settings_revision: u64,
    pub core_settings_snapshot: CoreSettingsSnapshot,
    pub actual_mixed_port: u16,
    pub actual_controller_port: u16,
    pub merge_hash: Option<String>,
    #[serde(default)]
    pub recovery_error: Option<String>,
}

impl PendingOperation {
    pub fn to_committed_metadata(&self) -> CommittedMetadata {
        CommittedMetadata {
            operation_id: self.operation_id.clone(),
            op_seq: self.op_seq,
            profile_id: self.profile_id.clone(),
            source_revision: self.source_revision.clone(),
            settings_revision: self.settings_revision,
            core_settings_snapshot: self.core_settings_snapshot.clone(),
            actual_mixed_port: self.actual_mixed_port,
            actual_controller_port: self.actual_controller_port,
            merge_hash: self.merge_hash.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastOperation {
    pub operation_id: String,
    pub op_seq: u64,
    pub status: OperationStatus,
    pub config_generation: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeState {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub active_config_generation: Option<String>,
    #[serde(default)]
    pub active_config_sha256: Option<String>,
    #[serde(default)]
    pub committed_metadata: Option<CommittedMetadata>,
    #[serde(default)]
    pub pending: Option<PendingOperation>,
    #[serde(default)]
    pub last_operation: Option<LastOperation>,
    #[serde(default)]
    pub previous_committed_generation: Option<String>,
    /// Non-persistent post-commit pruning warning. Commit has already succeeded on disk.
    #[serde(skip)]
    pub maintenance_warning: Option<String>,
}

fn default_version() -> u32 {
    RUNTIME_STATE_VERSION
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            version: RUNTIME_STATE_VERSION,
            active_config_generation: None,
            active_config_sha256: None,
            committed_metadata: None,
            pending: None,
            last_operation: None,
            previous_committed_generation: None,
            maintenance_warning: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommittedMetadataHost {
    #[default]
    Local,
    Service,
}

pub fn reconcile_committed_metadata_for_host<F>(
    paths: &AppPaths,
    host: CommittedMetadataHost,
    reconcile_profile: F,
) -> Result<bool, RuntimeError>
where
    F: FnOnce(Option<&str>, Option<&str>) -> Result<bool, StoreError>,
{
    match host {
        CommittedMetadataHost::Local => reconcile_committed_metadata(paths, reconcile_profile),
        CommittedMetadataHost::Service => Ok(false),
    }
}

/// Replays committed kernel settings and invokes the caller-supplied profile metadata reconciler
/// after a crash between Commit and settings/profiles updates (design §5.4 step 5).
pub fn reconcile_committed_metadata<F>(
    paths: &AppPaths,
    reconcile_profile: F,
) -> Result<bool, RuntimeError>
where
    F: FnOnce(Option<&str>, Option<&str>) -> Result<bool, StoreError>,
{
    let runtime_store = RuntimeStore::from_paths(paths.clone());
    let state = runtime_store.load_state()?;
    let Some(committed) = state.committed_metadata else {
        return Ok(false);
    };
    if state.active_config_generation.is_none() {
        return Ok(false);
    }

    let settings_store = SettingsStore::from_paths(paths.clone());
    let mut settings = settings_store.load()?;
    let mut snapshot = committed.core_settings_snapshot.clone();
    snapshot.mixed_port = committed.actual_mixed_port;
    snapshot.controller_port = committed.actual_controller_port;
    let desired_ports_differ = settings.mixed_port != snapshot.mixed_port
        || settings.controller_port != snapshot.controller_port
        || settings.allow_lan != snapshot.allow_lan
        || settings.mode != snapshot.mode
        || settings.log_level != snapshot.log_level;
    if desired_ports_differ {
        settings.apply_core_settings_snapshot(&snapshot);
        settings_store.save(&settings)?;
    }

    let profile_changed = reconcile_profile(
        committed.profile_id.as_deref(),
        committed.source_revision.as_deref(),
    )?;
    Ok(desired_ports_differ || profile_changed)
}

#[cfg(test)]
mod tests;
