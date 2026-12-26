use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use core_manager::atomic_write::{atomic_write_bytes, atomic_write_bytes_with_backup, backup_path};
use gpui_proxy_platform::privilege::{
    AclTarget, apply_protected_acl_by_handle, service_runtime_dacl_sddl,
};
use serde::{Deserialize, Serialize};
use service_ipc::{OperationJournal, OperationJournalSnapshot, OperationStatusReport};
use uuid::Uuid;

use crate::config::service_runtime_acl_policy;
use crate::error::HostError;
use crate::faults::ServiceFaultHooks;

pub const SERVICE_STATE_VERSION: u32 = 1;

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
    legacy_mirror: Option<PathBuf>,
    apply_acl: bool,
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    fault_hooks: Arc<ServiceFaultHooks>,
    inner: Mutex<StateInner>,
}

impl ServiceStateStore {
    pub fn open(path: &Path, apply_acl: bool) -> Result<Self, HostError> {
        Self::open_inner(path, None, apply_acl, ServiceFaultHooks::shared())
    }

    pub fn open_with_hooks(
        path: &Path,
        apply_acl: bool,
        fault_hooks: Arc<ServiceFaultHooks>,
    ) -> Result<Self, HostError> {
        Self::open_inner(path, None, apply_acl, fault_hooks)
    }

    pub(crate) fn open_managed(
        path: &Path,
        legacy_mirror: Option<&Path>,
        apply_acl: bool,
        fault_hooks: Arc<ServiceFaultHooks>,
    ) -> Result<Self, HostError> {
        Self::open_inner(
            path,
            legacy_mirror.map(Path::to_path_buf),
            apply_acl,
            fault_hooks,
        )
    }

    fn open_inner(
        path: &Path,
        legacy_mirror: Option<PathBuf>,
        apply_acl: bool,
        fault_hooks: Arc<ServiceFaultHooks>,
    ) -> Result<Self, HostError> {
        let mut persisted = load_state_file(path, legacy_mirror.as_deref())?;
        persisted.version = SERVICE_STATE_VERSION;
        let journal = OperationJournal::from_snapshot(persisted.journal.clone())
            .map_err(|e| HostError::State(format!("invalid operation journal snapshot: {e}")))?;
        persisted.journal = journal.snapshot();
        #[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
        drop(fault_hooks);
        let store = Self {
            path: path.to_path_buf(),
            legacy_mirror,
            apply_acl,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_hooks,
            inner: Mutex::new(StateInner { persisted, journal }),
        };
        // Persist canonical control/service-state.json immediately (also writes legacy mirror and
        // applies protected DACLs to both main and .bak files).
        store.persist_current()?;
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
        if bak.exists() {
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
        self.write_pair(&self.path, &bytes)?;
        if let Some(legacy) = self.legacy_mirror.as_deref() {
            self.write_pair(legacy, &bytes)?;
        }
        Ok(())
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

fn read_valid(p: &Path) -> Option<PersistedServiceState> {
    let bytes = std::fs::read(p).ok()?;
    let state: PersistedServiceState = serde_json::from_slice(&bytes).ok()?;
    (state.version == SERVICE_STATE_VERSION).then_some(state)
}

fn mtime(p: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(p).ok()?.modified().ok()
}

fn load_state_file(
    path: &Path,
    legacy_mirror: Option<&Path>,
) -> Result<PersistedServiceState, HostError> {
    let main_state = read_valid(path);
    let bak_state = read_valid(&backup_path(path));
    let legacy_main = legacy_mirror.and_then(read_valid);
    let legacy_bak = legacy_mirror.and_then(|p| read_valid(&backup_path(p)));

    // Legacy `runtime/service-state.json` read compatibility: when the legacy file was modified
    // after the canonical control copy (or canonical copy is missing), adopt the legacy state and
    // migrate it forward into control/.
    let use_legacy_main = match (&legacy_main, &main_state) {
        (Some(_), None) => true,
        (Some(l), Some(m)) => {
            let differs = serde_json::to_vec(l).ok() != serde_json::to_vec(m).ok();
            if differs {
                match (legacy_mirror.and_then(mtime), mtime(path)) {
                    (Some(lt), Some(mt)) => lt >= mt,
                    (Some(_), None) => true,
                    _ => false,
                }
            } else {
                false
            }
        }
        _ => false,
    };

    if use_legacy_main && let Some(state) = legacy_main {
        return Ok(state);
    }
    if let Some(state) = main_state {
        return Ok(state);
    }
    if let Some(state) = bak_state {
        let mut bytes =
            serde_json::to_vec_pretty(&state).map_err(|e| HostError::State(e.to_string()))?;
        bytes.push(b'\n');
        atomic_write_bytes(path, &bytes).map_err(|e| HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("restore state from .bak: {e}"),
        })?;
        return Ok(state);
    }
    if let Some(state) = legacy_bak {
        return Ok(state);
    }

    let legacy_exists = legacy_mirror.is_some_and(|p| p.exists() || backup_path(p).exists());
    if !path.exists() && !backup_path(path).exists() && !legacy_exists {
        return Ok(PersistedServiceState::default());
    }
    Err(HostError::State(
        "service-state.json and .bak are both corrupt; refusing to reset operation watermarks"
            .to_string(),
    ))
}
