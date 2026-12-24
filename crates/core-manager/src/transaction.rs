use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::atomic_write::{atomic_write_bytes, backup_path};
use crate::error::{ConfigError, RuntimeError, StoreError};
use crate::merge::{MAX_FINAL_YAML_BYTES, MAX_SEMANTIC_CANDIDATE_BYTES, sha256_hex};
use crate::paths::{AppPaths, validate_id};
use crate::profile::ProfileStore;
use crate::settings::{CoreSettingsSnapshot, SettingsStore};

pub const RUNTIME_STATE_VERSION: u32 = 1;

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
    write_lock: Arc<Mutex<()>>,
    protected: Arc<Mutex<HashSet<String>>>,
}

impl RuntimeStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            paths: AppPaths::new(root),
            write_lock: Arc::new(Mutex::new(())),
            protected: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn from_paths(paths: AppPaths) -> Self {
        Self {
            paths,
            write_lock: Arc::new(Mutex::new(())),
            protected: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn load_state(&self) -> Result<RuntimeState, RuntimeError> {
        let main = self.paths.runtime_state_json();
        let main_state = read_state_file(&main)?;
        if let Some(state) = main_state {
            return Ok(state);
        }
        let bak = backup_path(&main);
        if let Some(state) = read_state_file(&bak)? {
            let mut bytes =
                serde_json::to_vec_pretty(&state).map_err(RuntimeError::SerializeJson)?;
            bytes.push(b'\n');
            atomic_write_bytes(&main, &bytes)
                .map_err(|e| StoreError::io("restore runtime state from backup", &main, e))?;
            return Ok(state);
        }
        if !main.exists() && !bak.exists() {
            return Ok(RuntimeState::default());
        }
        Err(RuntimeError::CorruptState)
    }

    pub fn save_state(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
        let _guard = self.lock();
        self.save_state_locked(state)
    }

    fn save_state_locked(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
        let target = self.paths.runtime_state_json();
        let mut bytes = serde_json::to_vec_pretty(state).map_err(RuntimeError::SerializeJson)?;
        bytes.push(b'\n');
        let previous = fs::read(&target).ok();
        let valid_previous = previous
            .as_deref()
            .filter(|prev| serde_json::from_slice::<RuntimeState>(prev).is_ok());
        if previous.is_some() && valid_previous.is_none() && !backup_path(&target).exists() {
            return Err(RuntimeError::CorruptState);
        }
        crate::atomic_write::atomic_write_bytes_with_backup(&target, &bytes, valid_previous)
            .map_err(|e| StoreError::io("write runtime state.json", &target, e))?;
        Ok(())
    }

    pub fn update_state<F>(&self, mutate: F) -> Result<RuntimeState, RuntimeError>
    where
        F: FnOnce(&mut RuntimeState) -> Result<(), RuntimeError>,
    {
        let _guard = self.lock();
        let mut state = self.load_state()?;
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
        let state = self.load_state()?;
        self.prune_unreferenced(&state)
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
                    let _ = fs::remove_file(&path);
                }
            }
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn read_state_file(path: &Path) -> Result<Option<RuntimeState>, RuntimeError> {
    match fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<RuntimeState>(&bytes) {
            Ok(state) => Ok(Some(state)),
            Err(_) => Ok(None),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(StoreError::io("read runtime state.json", path, e).into()),
    }
}

/// Atomic create-if-absent in the target directory: write temp + sync_all + hard_link, then unlink temp.
/// Existing targets are never replaced or deleted first (design §5.4, §11.10).
pub fn write_new_immutable(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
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
            Err(_) => {
                // Fallback for filesystems without hard links: create_new target directly.
                let mut target = OpenOptions::new().write(true).create_new(true).open(path)?;
                target.write_all(bytes)?;
                target.sync_all()
            }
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

pub fn reconcile_committed_metadata_for_host(
    paths: &AppPaths,
    host: CommittedMetadataHost,
) -> Result<bool, RuntimeError> {
    match host {
        CommittedMetadataHost::Local => reconcile_committed_metadata(paths),
        CommittedMetadataHost::Service => Ok(false),
    }
}

/// Replays committed kernel settings and profile/revision metadata after a crash between Commit
/// and settings/profiles updates (design §5.4 step 5). Non-kernel preferences are preserved.
pub fn reconcile_committed_metadata(paths: &AppPaths) -> Result<bool, RuntimeError> {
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

    let profile_store = ProfileStore::new(paths.root().to_path_buf());
    let profile_changed = profile_store.reconcile_active_profile(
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

        assert!(reconcile_committed_metadata(&paths).unwrap());
        let after = settings_store.load().unwrap();
        assert_eq!(after.mixed_port, 17891);
        assert_eq!(after.controller_secret, secret_before);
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
