use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use core_manager::atomic_write::{atomic_write_bytes_with_backup, backup_path};
use gpui_proxy_platform::privilege::{
    AclTarget, PathBoundaryError, apply_protected_acl_by_handle, evaluate_protected_acl,
    open_pinned_file, read_file_handle_acl, service_runtime_dacl_sddl,
};
use serde::{Deserialize, Serialize};
use service_ipc::{OperationJournal, OperationJournalSnapshot, OperationStatusReport};
use uuid::Uuid;
use windows_sys::Win32::Foundation::GENERIC_READ;

use crate::config::service_runtime_acl_policy;
use crate::error::HostError;
use crate::faults::ServiceFaultHooks;

pub const SERVICE_STATE_VERSION: u32 = 1;
const MAX_STATE_FILE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedServiceState {
    pub version: u32,
    pub desired_running: bool,
    pub last_exit_clean: bool,
    pub journal: OperationJournalSnapshot,
}

impl Default for PersistedServiceState {
    fn default() -> Self {
        Self {
            version: SERVICE_STATE_VERSION,
            desired_running: false,
            last_exit_clean: false,
            journal: OperationJournalSnapshot::default(),
        }
    }
}

struct StateInner {
    persisted: PersistedServiceState,
    journal: OperationJournal,
}

pub struct ServiceStateStore {
    path: PathBuf,
    apply_acl: bool,
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    fault_hooks: Arc<ServiceFaultHooks>,
    inner: Mutex<StateInner>,
}

impl ServiceStateStore {
    pub fn open(path: &Path, apply_acl: bool) -> Result<Self, HostError> {
        Self::open_inner(path, None, apply_acl, None)
    }

    pub fn open_with_hooks(
        path: &Path,
        apply_acl: bool,
        fault_hooks: Arc<ServiceFaultHooks>,
    ) -> Result<Self, HostError> {
        Self::open_inner(path, None, apply_acl, Some(fault_hooks))
    }

    pub(crate) fn open_managed(
        path: &Path,
        legacy_path: Option<&Path>,
        apply_acl: bool,
        fault_hooks: Option<Arc<ServiceFaultHooks>>,
    ) -> Result<Self, HostError> {
        Self::open_inner(
            path,
            legacy_path.map(Path::to_path_buf),
            apply_acl,
            fault_hooks,
        )
    }

    fn open_inner(
        path: &Path,
        legacy_path: Option<PathBuf>,
        apply_acl: bool,
        fault_hooks: Option<Arc<ServiceFaultHooks>>,
    ) -> Result<Self, HostError> {
        let (mut persisted, migrated_from_legacy) =
            load_state_file(path, legacy_path.as_deref(), apply_acl)?;
        persisted.version = SERVICE_STATE_VERSION;
        let journal = OperationJournal::from_snapshot(persisted.journal.clone())
            .map_err(|e| HostError::State(format!("invalid operation journal snapshot: {e}")))?;
        persisted.journal = journal.snapshot();
        #[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
        drop(fault_hooks);
        let store = Self {
            path: path.to_path_buf(),
            apply_acl,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_hooks: fault_hooks.unwrap_or_else(ServiceFaultHooks::shared),
            inner: Mutex::new(StateInner { persisted, journal }),
        };
        // Persist canonical control/service-state.json atomically (main + .bak and protected DACLs).
        store.persist_current()?;
        if migrated_from_legacy {
            // Read back the control file through a pinned, ACL-validated handle and confirm the
            // migrated state matches before removing any legacy file.
            let raw = read_state_via_pinned(&store.path, apply_acl)?.ok_or_else(|| {
                HostError::ProtectedPath {
                    path: store.path.clone(),
                    detail: "migrated control service-state.json missing on read-back".to_string(),
                }
            })?;
            let readback = parse_state_bytes(&raw, "migrated control service-state.json")?;
            let expected = serde_json::to_value(&store.lock().persisted)
                .map_err(|e| HostError::State(e.to_string()))?;
            let actual =
                serde_json::to_value(&readback).map_err(|e| HostError::State(e.to_string()))?;
            if actual != expected {
                return Err(HostError::State(
                    "migrated control service-state.json read-back mismatch".to_string(),
                ));
            }
        }
        if let Some(legacy) = legacy_path.as_deref() {
            cleanup_legacy_files(legacy)?;
        }
        Ok(store)
    }

    fn lock(&self) -> MutexGuard<'_, StateInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn apply_file_dacl(&self, path: &Path) -> Result<(), HostError> {
        apply_protected_acl_by_handle(
            path,
            &service_runtime_dacl_sddl(),
            None,
            service_runtime_acl_policy(),
            AclTarget::File,
        )
        .map_err(|e| HostError::Acl(format!("apply state DACL on {}: {e}", path.display())))
    }

    fn protect_pair(&self, path: &Path) -> Result<(), HostError> {
        if !self.apply_acl {
            return Ok(());
        }
        self.apply_file_dacl(path)?;
        let bak = backup_path(path);
        if std::fs::symlink_metadata(&bak).is_ok() {
            self.apply_file_dacl(&bak)?;
        }
        Ok(())
    }

    pub fn persist_current(&self) -> Result<(), HostError> {
        let inner = self.lock();
        self.persist_locked(&inner, false)
    }

    fn write_pair(&self, target: &Path, bytes: &[u8]) -> Result<(), HostError> {
        let previous_bytes = std::fs::read(target).ok().filter(|raw| {
            serde_json::from_slice::<PersistedServiceState>(raw)
                .map(|s| s.version == SERVICE_STATE_VERSION)
                .unwrap_or(false)
        });
        atomic_write_bytes_with_backup(target, bytes, previous_bytes.as_deref()).map_err(|e| {
            HostError::ProtectedPath {
                path: target.to_path_buf(),
                detail: format!("atomic write service-state.json: {e}"),
            }
        })?;
        self.protect_pair(target)
    }

    fn persist_locked(&self, inner: &StateInner, is_completion: bool) -> Result<(), HostError> {
        #[cfg(any(test, debug_assertions, feature = "test-faults"))]
        {
            let fail_general = ServiceFaultHooks::take(&self.fault_hooks.fail_service_state_writes);
            let fail_completion = is_completion
                && ServiceFaultHooks::take(&self.fault_hooks.fail_journal_completion_writes);
            if fail_general || fail_completion {
                return Err(HostError::ProtectedPath {
                    path: self.path.clone(),
                    detail: "injected service-state.json write failure".to_string(),
                });
            }
        }
        let _ = is_completion;
        let mut bytes = serde_json::to_vec_pretty(&inner.persisted)
            .map_err(|e| HostError::State(e.to_string()))?;
        bytes.push(b'\n');
        self.write_pair(&self.path, &bytes)
    }

    pub fn persisted(&self) -> PersistedServiceState {
        self.lock().persisted.clone()
    }

    pub fn desired_running(&self) -> bool {
        self.lock().persisted.desired_running
    }

    pub fn update_persisted<F>(&self, f: F) -> Result<PersistedServiceState, HostError>
    where
        F: FnOnce(&mut PersistedServiceState),
    {
        let mut guard = self.lock();
        let backup = guard.persisted.clone();
        f(&mut guard.persisted);
        guard.persisted.journal = guard.journal.snapshot();
        if let Err(e) = self.persist_locked(&guard, false) {
            guard.persisted = backup;
            return Err(e);
        }
        Ok(guard.persisted.clone())
    }

    pub fn with_journal<R, F>(&self, f: F) -> Result<R, HostError>
    where
        F: FnOnce(&mut OperationJournal) -> Result<R, HostError>,
    {
        self.with_journal_inner(false, f)
    }

    pub fn with_completion_journal<R, F>(&self, f: F) -> Result<R, HostError>
    where
        F: FnOnce(&mut OperationJournal) -> Result<R, HostError>,
    {
        self.with_journal_inner(true, f)
    }

    fn with_journal_inner<R, F>(&self, is_completion: bool, f: F) -> Result<R, HostError>
    where
        F: FnOnce(&mut OperationJournal) -> Result<R, HostError>,
    {
        let mut guard = self.lock();
        let mut next_journal = guard.journal.clone();
        let out = f(&mut next_journal)?;
        let mut next_persisted = guard.persisted.clone();
        next_persisted.journal = next_journal.snapshot();
        let next_inner = StateInner {
            persisted: next_persisted,
            journal: next_journal,
        };
        self.persist_locked(&next_inner, is_completion)?;
        *guard = next_inner;
        Ok(out)
    }

    pub fn operation_status(&self, operation_id: Uuid) -> OperationStatusReport {
        self.lock().journal.operation_status(operation_id)
    }

    pub fn journal_snapshot(&self) -> OperationJournalSnapshot {
        self.lock().journal.snapshot()
    }
}

fn parse_state_bytes(raw: &[u8], label: &str) -> Result<PersistedServiceState, HostError> {
    let state: PersistedServiceState = serde_json::from_slice(raw)
        .map_err(|e| HostError::State(format!("{label} is not valid JSON: {e}")))?;
    if state.version != SERVICE_STATE_VERSION {
        return Err(HostError::State(format!(
            "{label} has unsupported version {}",
            state.version
        )));
    }
    Ok(state)
}

fn read_valid(p: &Path) -> Option<PersistedServiceState> {
    let bytes = std::fs::read(p).ok()?;
    parse_state_bytes(&bytes, "control state").ok()
}

fn read_state_via_pinned(path: &Path, apply_acl: bool) -> Result<Option<Vec<u8>>, HostError> {
    let pinned = match open_pinned_file(path, GENERIC_READ) {
        Ok(pinned) => pinned,
        Err(PathBoundaryError::NotFound(_)) => return Ok(None),
        Err(e) => {
            return Err(HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("pin state file handle failed: {e}"),
            });
        }
    };
    if apply_acl {
        // SAFETY: `pinned` owns a valid open file handle with READ_CONTROL access for its lifetime.
        let snapshot = unsafe { read_file_handle_acl(pinned.handle()) }.map_err(|e| {
            HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("read pinned state handle ACL failed: {e}"),
            }
        })?;
        evaluate_protected_acl(&snapshot, service_runtime_acl_policy(), AclTarget::File).map_err(
            |e| HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("state handle ACL policy rejected: {e}"),
            },
        )?;
    }
    let len = pinned
        .as_file()
        .metadata()
        .map_err(|e| HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("read pinned state file metadata: {e}"),
        })?
        .len();
    if len > MAX_STATE_FILE_BYTES {
        return Err(HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("state file exceeds {MAX_STATE_FILE_BYTES} byte bound"),
        });
    }
    let mut file = pinned.into_file();
    let mut raw = Vec::with_capacity((len as usize).min(64 * 1024));
    (&mut file)
        .take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("read state from pinned handle: {e}"),
        })?;
    if raw.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("state file exceeds {MAX_STATE_FILE_BYTES} byte bound"),
        });
    }
    Ok(Some(raw))
}

fn remove_legacy_file_no_follow(path: &Path) -> Result<(), HostError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("inspect legacy state metadata: {e}"),
            });
        }
    };
    if meta.file_type().is_symlink() {
        if std::fs::remove_file(path).is_err() {
            std::fs::remove_dir(path).map_err(|e| HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("remove legacy state symlink: {e}"),
            })?;
        }
        return Ok(());
    }
    if meta.is_dir() {
        return Err(HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: "legacy state path is a directory or junction; refusing removal".to_string(),
        });
    }
    std::fs::remove_file(path).map_err(|e| HostError::ProtectedPath {
        path: path.to_path_buf(),
        detail: format!("remove legacy state file: {e}"),
    })
}

fn cleanup_legacy_files(legacy: &Path) -> Result<(), HostError> {
    remove_legacy_file_no_follow(legacy)?;
    remove_legacy_file_no_follow(&backup_path(legacy))?;
    Ok(())
}

fn legacy_exists_on_disk(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok() || std::fs::symlink_metadata(backup_path(path)).is_ok()
}

fn load_state_file(
    path: &Path,
    legacy_path: Option<&Path>,
    apply_acl: bool,
) -> Result<(PersistedServiceState, bool), HostError> {
    // Only control/service-state.json(.bak) is authoritative once valid, regardless of mtime.
    if let Some(state) = read_valid(path) {
        return Ok((state, false));
    }
    if let Some(state) = read_valid(&backup_path(path)) {
        return Ok((state, false));
    }

    if let Some(legacy) = legacy_path {
        if let Some(raw) = read_state_via_pinned(legacy, apply_acl)? {
            let state = parse_state_bytes(&raw, "legacy runtime/service-state.json")?;
            return Ok((state, true));
        }
        if let Some(raw) = read_state_via_pinned(&backup_path(legacy), apply_acl)? {
            let state = parse_state_bytes(&raw, "legacy runtime/service-state.json.bak")?;
            return Ok((state, true));
        }
    }

    if !legacy_exists_on_disk(path) {
        return Ok((PersistedServiceState::default(), false));
    }
    Err(HostError::State(
        "service-state.json and .bak are both corrupt; refusing to reset operation watermarks"
            .to_string(),
    ))
}
