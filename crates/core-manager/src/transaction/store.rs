use super::*;
use crate::atomic_write::{BackedJsonStore, BackedLoad, backup_path, temp_write_lock};
use crate::error::{ConfigError, RuntimeError, StoreError};
use crate::merge::{MAX_FINAL_YAML_BYTES, MAX_SEMANTIC_CANDIDATE_BYTES, sha256_hex};
use crate::paths::{AppPaths, validate_id};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use uuid::Uuid;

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
/// Existing targets are never replaced or deleted first (design §5.4, §11.10). If the filesystem cannot
/// provide atomic no-clobber linking (`Unsupported`/`CrossesDevices`), fails closed with `Unsupported`
/// and removes the temp file without ever writing the target directly.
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
        match hard_link_immutable(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::CrossesDevices
                ) =>
            {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "filesystem does not support atomic no-clobber create",
                ))
            }
            Err(e) => Err(e),
        }
    })();
    let _ = fs::remove_file(&tmp);
    result
}

fn hard_link_immutable(tmp: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(kind) = HARD_LINK_FAILURE_INJECT.with(std::cell::Cell::get) {
        return Err(std::io::Error::new(kind, "injected hard-link failure"));
    }
    fs::hard_link(tmp, target)
}

#[cfg(test)]
thread_local! {
    static HARD_LINK_FAILURE_INJECT: std::cell::Cell<Option<std::io::ErrorKind>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) struct HardLinkFailureGuard;

#[cfg(test)]
impl HardLinkFailureGuard {
    pub(crate) fn install(kind: std::io::ErrorKind) -> Self {
        HARD_LINK_FAILURE_INJECT.with(|c| c.set(Some(kind)));
        Self
    }
}

#[cfg(test)]
impl Drop for HardLinkFailureGuard {
    fn drop(&mut self) {
        HARD_LINK_FAILURE_INJECT.with(|c| c.set(None));
    }
}
