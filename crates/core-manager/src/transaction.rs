use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::atomic_write::{BackedJsonStore, BackedLoad, backup_path, temp_write_lock};
use crate::error::{ConfigError, RuntimeError, StoreError};
use crate::merge::{MAX_FINAL_YAML_BYTES, MAX_SEMANTIC_CANDIDATE_BYTES, sha256_hex};
use crate::paths::{AppPaths, validate_id};
use crate::settings::{CoreSettingsSnapshot, SettingsStore};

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

#[derive(Debug, Clone)]
pub struct RuntimeStore {
    paths: AppPaths,
    json: BackedJsonStore<RuntimeState, RuntimeError>,
    protected: Arc<Mutex<HashSet<String>>>,
}

impl RuntimeStore {
    fn with_paths(paths: AppPaths) -> Self {
        let json = BackedJsonStore::new(
            paths.runtime_state_json(),
            |_| true,
            || RuntimeError::CorruptState,
            "read runtime state.json",
        );
        Self {
            paths,
            json,
            protected: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_paths(AppPaths::new(root))
    }

    pub fn from_paths(paths: AppPaths) -> Self {
        Self::with_paths(paths)
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn load_state(&self) -> Result<RuntimeState, RuntimeError> {
        let _guard = self.json.lock();
        self.load_state_locked()
    }

    fn load_state_locked(&self) -> Result<RuntimeState, RuntimeError> {
        match self.json.load_locked()? {
            BackedLoad::Loaded(state) => Ok(state),
            BackedLoad::BothMissing => Ok(RuntimeState::default()),
        }
    }

    pub fn save_state(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
        let _guard = self.json.lock();
        self.save_state_locked(state)
    }

    fn save_state_locked(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
        let target = self.paths.runtime_state_json();
        let previous = fs::read(&target).ok();
        let previous_valid = previous
            .as_deref()
            .is_some_and(|prev| serde_json::from_slice::<RuntimeState>(prev).is_ok());
        if previous.is_some() && !previous_valid && !backup_path(&target).exists() {
            return Err(RuntimeError::CorruptState);
        }
        self.json.save_validated_backup_locked(state)
    }

    pub fn update_state<F>(&self, mutate: F) -> Result<RuntimeState, RuntimeError>
    where
        F: FnOnce(&mut RuntimeState) -> Result<(), RuntimeError>,
    {
        let _guard = self.json.lock();
        let mut state = self.load_state_locked()?;
        mutate(&mut state)?;
        self.save_state_locked(&state)?;
        Ok(state)
    }

    pub fn generation_path(&self, config_generation: &str) -> Result<PathBuf, RuntimeError> {
        Ok(self.paths.generation_yaml(config_generation)?)
    }

    pub fn write_semantic_candidate(
        &self,
        id: &str,
        semantic_yaml: &str,
    ) -> Result<PathBuf, RuntimeError> {
        if semantic_yaml.len() > MAX_SEMANTIC_CANDIDATE_BYTES {
            return Err(ConfigError::CandidateTooLarge {
                size: semantic_yaml.len(),
                limit: MAX_SEMANTIC_CANDIDATE_BYTES,
            }
            .into());
        }
        let path = self.paths.candidate_yaml(id)?;
        write_new_immutable(&path, semantic_yaml.as_bytes()).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                RuntimeError::GenerationConflict {
                    generation: id.to_string(),
                }
            } else {
                StoreError::io("write immutable semantic candidate", &path, e).into()
            }
        })?;
        Ok(path)
    }

    /// Prepares immutable candidate + final host YAML files. Returns `(config_generation, path, sha256)`.
    pub fn prepare_generation_files(
        &self,
        semantic_yaml: &str,
        final_bytes: &[u8],
    ) -> Result<(String, PathBuf, String), RuntimeError> {
        if final_bytes.len() > MAX_FINAL_YAML_BYTES {
            return Err(ConfigError::FinalTooLarge {
                size: final_bytes.len(),
                limit: MAX_FINAL_YAML_BYTES,
            }
            .into());
        }
        let config_generation = Uuid::new_v4().to_string();
        self.write_semantic_candidate(&config_generation, semantic_yaml)?;
        let path = self.paths.generation_yaml(&config_generation)?;
        write_new_immutable(&path, final_bytes).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                RuntimeError::GenerationConflict {
                    generation: config_generation.clone(),
                }
            } else {
                StoreError::io("write immutable final generation", &path, e).into()
            }
        })?;
        let hash = sha256_hex(final_bytes);
        Ok((config_generation, path, hash))
    }

    pub fn read_generation(&self, config_generation: &str) -> Result<Vec<u8>, RuntimeError> {
        validate_id(config_generation, "config generation")?;
        let path = self.paths.generation_yaml(config_generation)?;
        fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                RuntimeError::GenerationMissing {
                    generation: config_generation.to_string(),
                }
            } else {
                StoreError::io("read generation YAML", &path, e).into()
            }
        })
    }

    pub fn verify_generation(
        &self,
        config_generation: &str,
        expected_sha256: &str,
    ) -> Result<PathBuf, RuntimeError> {
        let bytes = self.read_generation(config_generation)?;
        if sha256_hex(&bytes) != expected_sha256.to_ascii_lowercase() {
            return Err(RuntimeError::GenerationHashMismatch {
                generation: config_generation.to_string(),
            });
        }
        self.generation_path(config_generation)
    }

    pub fn active_generation_path(&self) -> Result<Option<(String, PathBuf)>, RuntimeError> {
        let state = self.load_state()?;
        match (state.active_config_generation, state.active_config_sha256) {
            (Some(generation), Some(hash)) => {
                let path = self.verify_generation(&generation, &hash)?;
                Ok(Some((generation, path)))
            }
            _ => Ok(None),
        }
    }

    pub fn begin_applying(&self, pending: PendingOperation) -> Result<RuntimeState, RuntimeError> {
        self.update_state(move |state| {
            state.pending = Some(pending);
            Ok(())
        })
    }

    pub fn set_recovery_error(
        &self,
        _config_generation: &str,
        error: &str,
    ) -> Result<(), RuntimeError> {
        self.ensure_pending_recovery_error(error)
    }

    /// Records recovery_error on the current pending slot (or creates a recovery pending record from
    /// committed active metadata if none exists). Never touches active_config_generation.
    pub fn ensure_pending_recovery_error(&self, error: &str) -> Result<(), RuntimeError> {
        let bounded: String = error.chars().take(500).collect();
        self.update_state(|state| {
            if let Some(pending) = state.pending.as_mut() {
                pending.recovery_error = Some(bounded.clone());
            } else if let Some(active_gen) = state.active_config_generation.clone() {
                let meta = state.committed_metadata.clone();
                state.pending = Some(PendingOperation {
                    operation_id: Uuid::new_v4().to_string(),
                    op_seq: meta.as_ref().map(|m| m.op_seq).unwrap_or(0),
                    config_generation: active_gen.clone(),
                    previous_active: Some(active_gen),
                    config_sha256: state.active_config_sha256.clone().unwrap_or_default(),
                    profile_id: meta.as_ref().and_then(|m| m.profile_id.clone()),
                    source_revision: meta.as_ref().and_then(|m| m.source_revision.clone()),
                    settings_revision: meta.as_ref().map(|m| m.settings_revision).unwrap_or(0),
                    core_settings_snapshot: meta
                        .as_ref()
                        .map(|m| m.core_settings_snapshot.clone())
                        .unwrap_or_default(),
                    actual_mixed_port: meta.as_ref().map(|m| m.actual_mixed_port).unwrap_or(0),
                    actual_controller_port: meta
                        .as_ref()
                        .map(|m| m.actual_controller_port)
                        .unwrap_or(0),
                    merge_hash: meta.as_ref().and_then(|m| m.merge_hash.clone()),
                    recovery_error: Some(bounded.clone()),
                });
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Clears pending ONLY after verified LKG recovery has already completed (design §5.4 step 7).
    pub fn clear_pending_after_verified_recovery(&self) -> Result<RuntimeState, RuntimeError> {
        let state = self.update_state(|state| {
            if let Some(p) = state.pending.take() {
                state.last_operation = Some(LastOperation {
                    operation_id: p.operation_id,
                    op_seq: p.op_seq,
                    status: OperationStatus::RolledBack,
                    config_generation: state.active_config_generation.clone(),
                    error: None,
                });
            }
            Ok(())
        })?;
        if let Err(err) = self.prune_unreferenced(&state) {
            tracing::warn!("post-recovery pruning maintenance failed: {err}");
        }
        Ok(state)
    }

    pub fn commit_active(&self, config_generation: &str) -> Result<RuntimeState, RuntimeError> {
        self.commit_active_with_fault(config_generation, false)
    }

    pub(crate) fn commit_active_with_fault(
        &self,
        config_generation: &str,
        inject_prune_failure: bool,
    ) -> Result<RuntimeState, RuntimeError> {
        let generation = config_generation.to_string();
        let mut state = self.update_state(move |state| {
            let pending = state.pending.clone().ok_or(RuntimeError::PendingMismatch)?;
            if pending.config_generation != generation {
                return Err(RuntimeError::PendingMismatch);
            }
            let metadata = pending.to_committed_metadata();
            state.previous_committed_generation = state.active_config_generation.clone();
            state.active_config_generation = Some(pending.config_generation.clone());
            state.active_config_sha256 = Some(pending.config_sha256.clone());
            state.committed_metadata = Some(metadata);
            state.pending = None;
            state.last_operation = Some(LastOperation {
                operation_id: pending.operation_id.clone(),
                op_seq: pending.op_seq,
                status: OperationStatus::Committed,
                config_generation: Some(generation.clone()),
                error: None,
            });
            Ok(())
        })?;
        // Point of no return: atomic state.json commit above already succeeded. Pruning is
        // post-commit maintenance and must only surface warnings, never Err (uncommitted).
        let prune_result = if inject_prune_failure {
            Err(RuntimeError::Store(StoreError::io(
                "post-commit prune",
                self.paths.generations_dir(),
                std::io::Error::other("injected prune failure (test hook)"),
            )))
        } else {
            self.prune_unreferenced(&state)
        };
        if let Err(err) = prune_result {
            let msg = format!("post-commit pruning failed (commit already committed): {err}");
            tracing::warn!("{msg}");
            state.maintenance_warning = Some(msg);
        }
        Ok(state)
    }

    /// Clears `pending` without moving `active_config_generation` or `committed_metadata`.
    pub fn finish_without_commit(
        &self,
        operation_id: &str,
        config_generation: Option<&str>,
        status: OperationStatus,
        error: Option<String>,
    ) -> Result<RuntimeState, RuntimeError> {
        let op_id = operation_id.to_string();
        let gen_filter = config_generation.map(str::to_string);
        let state = self.update_state(move |state| {
            let matches = state
                .pending
                .as_ref()
                .map(|p| {
                    p.operation_id == op_id
                        && gen_filter
                            .as_deref()
                            .is_none_or(|g| p.config_generation == g)
                })
                .unwrap_or(false);
            let op_seq = state
                .pending
                .as_ref()
                .map(|p| p.op_seq)
                .or_else(|| state.committed_metadata.as_ref().map(|m| m.op_seq))
                .unwrap_or(0);
            let recorded_gen = gen_filter
                .clone()
                .or_else(|| state.pending.as_ref().map(|p| p.config_generation.clone()));
            if matches {
                state.pending = None;
            }
            state.last_operation = Some(LastOperation {
                operation_id: op_id,
                op_seq,
                status,
                config_generation: recorded_gen,
                error,
            });
            Ok(())
        })?;
        if let Err(err) = self.prune_unreferenced(&state) {
            tracing::warn!("post-operation pruning maintenance failed: {err}");
        }
        Ok(state)
    }

    pub fn protect_generation(&self, config_generation: &str) {
        self.protected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(config_generation.to_string());
    }

    pub fn unprotect_generation(&self, config_generation: &str) {
        self.protected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(config_generation);
    }

    /// IDs currently protected by live or retained child instances (for diagnostics/tests).
    pub fn protected_generations(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .protected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect();
        ids.sort();
        ids
    }

    /// Runs reference-safe pruning against current state.json.
    pub fn prune_now(&self) -> Result<(), RuntimeError> {
        let _guard = self.json.lock();
        let state = self.load_state_locked()?;
        self.prune_unreferenced(&state)
    }

    fn remove_prune_entry(&self, path: &Path) -> Result<(), RuntimeError> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StoreError::io("prune runtime file", path, e).into()),
        }
    }

    fn prune_orphan_tmp_in(&self, dir: &Path) -> Result<(), RuntimeError> {
        let _temp_guard = temp_write_lock();
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(StoreError::io("list runtime temp files", dir, e).into()),
        };
        let now = SystemTime::now();
        for entry in entries {
            let entry = entry.map_err(|e| StoreError::io("read dir entry", dir, e))?;
            let file_type = entry
                .file_type()
                .map_err(|e| StoreError::io("read dir entry type", entry.path(), e))?;
            if !file_type.is_file() || !is_own_temp_name(&entry.file_name()) {
                continue;
            }
            let path = entry.path();
            let metadata = match entry.metadata() {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(StoreError::io("read temp metadata", &path, e).into()),
            };
            let modified = metadata
                .modified()
                .map_err(|e| StoreError::io("read temp mtime", &path, e))?;
            let stale = now
                .duration_since(modified)
                .map(|age| age >= ORPHAN_TMP_MIN_AGE)
                .unwrap_or(false);
            if stale {
                self.remove_prune_entry(&path)?;
            }
        }
        Ok(())
    }

    pub fn prune_unreferenced(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
        let mut keep = HashSet::new();
        for generation in [
            state.active_config_generation.as_deref(),
            state.previous_committed_generation.as_deref(),
            state.pending.as_ref().map(|p| p.config_generation.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            keep.insert(generation.to_string());
        }
        for protected_gen in self
            .protected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            keep.insert(protected_gen.clone());
        }

        for dir in [self.paths.generations_dir(), self.paths.candidates_dir()] {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(StoreError::io("list runtime files", &dir, e).into()),
            };
            for entry in entries {
                let path = entry
                    .map_err(|e| StoreError::io("read dir entry", &dir, e))?
                    .path();
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if path.extension().and_then(|s| s.to_str()) != Some("yaml") {
                    continue;
                }
                if validate_id(stem, "config generation").is_ok() && !keep.contains(stem) {
                    self.remove_prune_entry(&path)?;
                }
            }
        }
        for dir in [
            self.paths.generations_dir(),
            self.paths.candidates_dir(),
            self.paths.runtime_dir(),
        ] {
            self.prune_orphan_tmp_in(&dir)?;
        }
        Ok(())
    }
}

fn is_own_temp_name(name: &OsStr) -> bool {
    let s = name.to_string_lossy();
    s.starts_with('.') && s.ends_with(".tmp") && s.len() > ".tmp".len() + 1
}

/// Atomic create-if-absent in the target directory: write temp + sync_all + hard_link, then unlink temp.
/// Existing targets are never replaced or deleted first (design §5.4, §11.10).
pub fn write_new_immutable(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let _temp_guard = temp_write_lock();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "generation.yaml".into());
    let tmp = dir.join(format!(".{name}.{}.tmp", Uuid::new_v4().simple()));
    let result = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        match fs::hard_link(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::CrossesDevices
                ) =>
            {
                let fallback = (|| -> std::io::Result<()> {
                    let mut target = OpenOptions::new().write(true).create_new(true).open(path)?;
                    target.write_all(bytes)?;
                    target.sync_all()
                })();
                if let Err(fallback_err) = &fallback
                    && fallback_err.kind() != std::io::ErrorKind::AlreadyExists
                {
                    let _ = fs::remove_file(path);
                }
                fallback
            }
            Err(e) => Err(e),
        }
    })();
    let _ = fs::remove_file(&tmp);
    result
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
mod tests {
    use super::*;

    fn sample_pending(id: &str, generation: &str, prev: Option<String>) -> PendingOperation {
        PendingOperation {
            operation_id: id.to_string(),
            op_seq: 1,
            config_generation: generation.to_string(),
            previous_active: prev,
            config_sha256: "ab".repeat(32),
            profile_id: None,
            source_revision: None,
            settings_revision: 1,
            core_settings_snapshot: CoreSettingsSnapshot::default(),
            actual_mixed_port: 7890,
            actual_controller_port: 19090,
            merge_hash: None,
            recovery_error: None,
        }
    }

    #[test]
    fn immutable_files_never_overwrite_and_lkg_survives_reject() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStore::new(dir.path());
        let semantic = "proxies: []\n";
        let final_bytes = b"proxies: []\nsecret: s1\n";

        let (gen1, path1, hash1) = store
            .prepare_generation_files(semantic, final_bytes)
            .unwrap();
        let (gen2, path2, hash2) = store
            .prepare_generation_files(semantic, final_bytes)
            .unwrap();
        assert_ne!(gen1, gen2);
        assert_ne!(path1, path2);
        assert_eq!(hash1, hash2);

        let mut p1 = sample_pending("op-1", &gen1, None);
        p1.config_sha256 = hash1.clone();
        store.begin_applying(p1).unwrap();
        let committed = store.commit_active(&gen1).unwrap();
        assert_eq!(
            committed.active_config_generation.as_deref(),
            Some(&gen1[..])
        );
        assert!(store.active_generation_path().unwrap().is_some());

        // New candidate rejected -> previous active file and pointer untouched.
        let mut p2 = sample_pending("op-2", &gen2, Some(gen1.clone()));
        p2.config_sha256 = hash2.clone();
        store.begin_applying(p2).unwrap();
        store
            .set_recovery_error(&gen2, "simulated verify failure")
            .unwrap();
        let loaded = store.load_state().unwrap();
        assert_eq!(
            loaded.pending.as_ref().unwrap().recovery_error.as_deref(),
            Some("simulated verify failure")
        );
        assert_eq!(loaded.active_config_generation.as_deref(), Some(&gen1[..]));

        let after_reject = store
            .finish_without_commit(
                "op-2",
                Some(&gen2),
                OperationStatus::Rejected,
                Some("bad config".into()),
            )
            .unwrap();
        assert_eq!(
            after_reject.active_config_generation.as_deref(),
            Some(&gen1[..])
        );
        assert!(after_reject.pending.is_none());
        assert!(!path2.exists(), "rejected unreferenced generation pruned");
        assert_eq!(store.verify_generation(&gen1, &hash1).unwrap(), path1);
        assert_eq!(fs::read(&path1).unwrap(), final_bytes);

        // Corrupt state.json recovers from .bak and preserves active.
        let main = store.paths().runtime_state_json();
        fs::write(&main, b"{corrupt").unwrap();
        let recovered = store.load_state().unwrap();
        assert_eq!(
            recovered.active_config_generation.as_deref(),
            Some(&gen1[..])
        );
    }

    #[test]
    fn reconcile_replays_kernel_fields_only() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(dir.path());
        let store = RuntimeStore::from_paths(paths.clone());
        let (generation, _, hash) = store.prepare_generation_files("a: 1\n", b"a: 1\n").unwrap();
        let mut p = sample_pending("op", &generation, None);
        p.config_sha256 = hash;
        p.profile_id = None;
        p.core_settings_snapshot.mixed_port = 17890;
        p.actual_mixed_port = 17891;
        store.begin_applying(p).unwrap();
        store.commit_active(&generation).unwrap();

        let settings_store = SettingsStore::from_paths(paths.clone());
        let mut s = settings_store.load().unwrap();
        s.mixed_port = 1111;
        s.theme_set_test_pref();
        let secret_before = s.controller_secret.clone();
        settings_store.save(&s).unwrap();

        assert!(reconcile_committed_metadata(&paths, |_, _| Ok(false)).unwrap());
        let after = settings_store.load().unwrap();
        assert_eq!(after.mixed_port, 17891);
        assert_eq!(after.controller_secret, secret_before);
    }

    #[test]
    fn prune_removes_orphan_tmp_and_preserves_active_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStore::new(dir.path());
        let (generation, path, hash) = store.prepare_generation_files("a: 1\n", b"a: 1\n").unwrap();
        let mut p = sample_pending("op", &generation, None);
        p.config_sha256 = hash;
        store.begin_applying(p).unwrap();
        store.commit_active(&generation).unwrap();

        let gen_tmp = store
            .paths()
            .generations_dir()
            .join(".orphan.yaml.deadbeef.tmp");
        let cand_tmp = store
            .paths()
            .candidates_dir()
            .join(".orphan-cand.deadbeef.tmp");
        let state_tmp = store.paths().runtime_dir().join(".state.json.deadbeef.tmp");
        for tmp in [&gen_tmp, &cand_tmp, &state_tmp] {
            fs::write(tmp, b"partial").unwrap();
            backdate_file(tmp, ORPHAN_TMP_MIN_AGE.as_secs() * 5);
        }
        let fresh_tmp = store
            .paths()
            .runtime_dir()
            .join(".state.json.fresh0000.tmp");
        fs::write(&fresh_tmp, b"active-or-cross-process-fresh").unwrap();

        store.prune_now().unwrap();
        for tmp in [&gen_tmp, &cand_tmp, &state_tmp] {
            assert!(!tmp.exists(), "stale orphan tmp left behind: {tmp:?}");
        }
        assert!(
            fresh_tmp.exists(),
            "fresh tmp must never be removed by age-blind prune"
        );
        assert!(path.exists(), "active generation must not be pruned");
        assert_eq!(fs::read(&path).unwrap(), b"a: 1\n");
    }

    fn backdate_file(path: &Path, secs_ago: u64) {
        let file = OpenOptions::new().write(true).open(path).unwrap();
        let when = SystemTime::now() - Duration::from_secs(secs_ago);
        file.set_times(
            std::fs::FileTimes::new()
                .set_modified(when)
                .set_accessed(when),
        )
        .unwrap();
    }

    #[test]
    fn prune_waits_on_shared_write_lock_and_preserves_renamed_active_temp() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStore::new(dir.path());
        fs::create_dir_all(store.paths().runtime_dir()).unwrap();
        let tmp = store
            .paths()
            .runtime_dir()
            .join(format!(".state.json.{}.tmp", uuid::Uuid::new_v4().simple()));
        let target = store.paths().runtime_dir().join("committed-state.json");
        fs::write(&tmp, b"active-temporary-payload").unwrap();

        let guard = temp_write_lock();
        let store_for_prune = store.clone();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished_flag = Arc::clone(&finished);
        let handle = std::thread::spawn(move || {
            let res = store_for_prune.prune_now();
            finished_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            res
        });

        std::thread::sleep(Duration::from_millis(120));
        assert!(
            !finished.load(std::sync::atomic::Ordering::SeqCst),
            "prune must not run while an in-process writer holds the temp-write lock"
        );
        assert!(
            tmp.exists(),
            "active temp must survive while write is in flight"
        );
        fs::rename(&tmp, &target).unwrap();
        drop(guard);

        handle.join().unwrap().unwrap();
        assert!(!tmp.exists());
        assert_eq!(fs::read(&target).unwrap(), b"active-temporary-payload");
    }

    #[test]
    fn concurrent_prune_and_atomic_or_immutable_writes_never_race_live_temps() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStore::new(dir.path());
        store.save_state(&RuntimeState::default()).unwrap();
        let runtime_dir = store.paths().runtime_dir();
        fs::create_dir_all(&runtime_dir).unwrap();

        let stale_tmp = runtime_dir.join(format!(
            ".{}.stale{}.tmp",
            "state.json",
            uuid::Uuid::new_v4().simple()
        ));
        fs::write(&stale_tmp, b"old-orphan").unwrap();
        backdate_file(&stale_tmp, ORPHAN_TMP_MIN_AGE.as_secs() + 600);

        const WRITERS: usize = 6;
        const ROUNDS: usize = 30;
        let finished = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for w in 0..WRITERS {
            let runtime_dir = runtime_dir.clone();
            let finished_flag = Arc::clone(&finished);
            let handle = std::thread::spawn(move || {
                for r in 0..ROUNDS {
                    let target = runtime_dir.join(format!("target-{w}-{r}.json"));
                    let payload = format!("payload-{w}-{r}-{}", "x".repeat(4096));
                    if w % 2 == 0 {
                        crate::atomic_write::atomic_write_bytes(&target, payload.as_bytes())
                            .unwrap();
                    } else {
                        write_new_immutable(&target, payload.as_bytes()).unwrap();
                    }
                    assert_eq!(fs::read(&target).unwrap(), payload.as_bytes());
                }
                finished_flag.fetch_add(1, Ordering::SeqCst);
            });
            handles.push(handle);
        }

        while finished.load(Ordering::SeqCst) < WRITERS {
            store.prune_now().unwrap();
        }
        for h in handles {
            h.join().unwrap();
        }

        assert!(!stale_tmp.exists(), "stale orphan tmp was not cleaned");
        for w in 0..WRITERS {
            for r in 0..ROUNDS {
                let target = runtime_dir.join(format!("target-{w}-{r}.json"));
                let expected = format!("payload-{w}-{r}-{}", "x".repeat(4096));
                assert_eq!(fs::read(&target).unwrap(), expected.as_bytes());
            }
        }
    }

    #[test]
    fn prune_reports_removal_errors_instead_of_silently_succeeding() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStore::new(dir.path());
        let fake_id = uuid::Uuid::new_v4().to_string();
        let dir_named_yaml = store
            .paths()
            .generations_dir()
            .join(format!("{fake_id}.yaml"));
        fs::create_dir_all(&dir_named_yaml).unwrap();

        let err = store.prune_now().unwrap_err();
        assert!(
            matches!(err, RuntimeError::Store(StoreError::Io { .. })),
            "{err}"
        );
    }

    #[test]
    fn immutable_create_if_absent_conflict_preserves_existing() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("immutable.yaml");
        write_new_immutable(&target, b"first").unwrap();
        let err = write_new_immutable(&target, b"second").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"first");
    }

    trait TestPref {
        fn theme_set_test_pref(&mut self);
    }
    impl TestPref for crate::settings::AppSettings {
        fn theme_set_test_pref(&mut self) {
            self.extra.insert("theme".into(), serde_json::json!("dark"));
        }
    }
}
