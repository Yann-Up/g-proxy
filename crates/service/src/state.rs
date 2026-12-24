use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use core_manager::atomic_write::{atomic_write_bytes, atomic_write_bytes_with_backup, backup_path};
use serde::{Deserialize, Serialize};
use service_ipc::{OperationJournal, OperationJournalSnapshot, OperationStatusReport};
use uuid::Uuid;

use crate::error::HostError;
use crate::faults::ServiceFaultHooks;
use std::sync::Arc;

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
    apply_acl: bool,
    fault_hooks: Arc<ServiceFaultHooks>,
    inner: Mutex<StateInner>,
}

impl ServiceStateStore {
    pub fn open(path: &Path, apply_acl: bool) -> Result<Self, HostError> {
        Self::open_with_hooks(path, apply_acl, ServiceFaultHooks::shared())
    }

    pub fn open_with_hooks(
        path: &Path,
        apply_acl: bool,
        fault_hooks: Arc<ServiceFaultHooks>,
    ) -> Result<Self, HostError> {
        let mut persisted = load_state_file(path)?;
        persisted.version = SERVICE_STATE_VERSION;
        let journal = OperationJournal::from_snapshot(persisted.journal.clone())
            .map_err(|e| HostError::State(format!("invalid operation journal snapshot: {e}")))?;
        persisted.journal = journal.snapshot();
        let store = Self {
            path: path.to_path_buf(),
            apply_acl,
            fault_hooks,
            inner: Mutex::new(StateInner { persisted, journal }),
        };
        Ok(store)
    }

    fn lock(&self) -> MutexGuard<'_, StateInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn apply_file_dacl(&self, path: &Path) -> Result<(), HostError> {
        gpui_proxy_platform::privilege::apply_protected_dacl(
            path,
            windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT,
            &gpui_proxy_platform::privilege::service_runtime_dacl_sddl(),
        )
        .map_err(|e| HostError::Acl(format!("apply state DACL on {}: {e}", path.display())))
    }

    pub fn persist_current(&self) -> Result<(), HostError> {
        let inner = self.lock();
        self.persist_locked(&inner, false)
    }

    fn persist_locked(&self, inner: &StateInner, is_completion: bool) -> Result<(), HostError> {
        let fail_general = ServiceFaultHooks::take(&self.fault_hooks.fail_service_state_writes);
        let fail_completion = is_completion
            && ServiceFaultHooks::take(&self.fault_hooks.fail_journal_completion_writes);
        if fail_general || fail_completion {
            return Err(HostError::ProtectedPath {
                path: self.path.clone(),
                detail: "injected service-state.json write failure".to_string(),
            });
        }
        let mut bytes = serde_json::to_vec_pretty(&inner.persisted)
            .map_err(|e| HostError::State(e.to_string()))?;
        bytes.push(b'\n');
        let previous_bytes = std::fs::read(&self.path).ok().filter(|raw| {
            serde_json::from_slice::<PersistedServiceState>(raw)
                .map(|s| s.version == SERVICE_STATE_VERSION)
                .unwrap_or(false)
        });
        atomic_write_bytes_with_backup(&self.path, &bytes, previous_bytes.as_deref()).map_err(
            |e| HostError::ProtectedPath {
                path: self.path.clone(),
                detail: format!("atomic write service-state.json: {e}"),
            },
        )?;
        if self.apply_acl {
            self.apply_file_dacl(&self.path)?;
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

fn load_state_file(path: &Path) -> Result<PersistedServiceState, HostError> {
    let read_valid = |p: &Path| -> Option<PersistedServiceState> {
        let bytes = std::fs::read(p).ok()?;
        let state: PersistedServiceState = serde_json::from_slice(&bytes).ok()?;
        (state.version == SERVICE_STATE_VERSION).then_some(state)
    };
    if let Some(state) = read_valid(path) {
        return Ok(state);
    }
    let bak = backup_path(path);
    if let Some(state) = read_valid(&bak) {
        let mut bytes =
            serde_json::to_vec_pretty(&state).map_err(|e| HostError::State(e.to_string()))?;
        bytes.push(b'\n');
        atomic_write_bytes(path, &bytes).map_err(|e| HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("restore state from .bak: {e}"),
        })?;
        return Ok(state);
    }
    let main_exists = path.exists();
    let bak_exists = bak.exists();
    if !main_exists && !bak_exists {
        return Ok(PersistedServiceState::default());
    }
    Err(HostError::State(
        "service-state.json and .bak are both corrupt; refusing to reset operation watermarks"
            .to_string(),
    ))
}
