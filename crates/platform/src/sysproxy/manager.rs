use super::*;
use anyhow::{Context, Result, bail};
use std::path::Path;

pub struct SysproxyManager {
    store: SysproxyStateStore,
    operation_lock: std::sync::Mutex<()>,
}

impl SysproxyManager {
    pub fn under_home(app_home: impl AsRef<Path>) -> Self {
        Self {
            store: SysproxyStateStore::under_home(app_home),
            operation_lock: std::sync::Mutex::new(()),
        }
    }

    pub fn with_store(store: SysproxyStateStore) -> Self {
        Self {
            store,
            operation_lock: std::sync::Mutex::new(()),
        }
    }

    fn enter_exclusive(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        match self.operation_lock.try_lock() {
            Ok(guard) => Ok(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                bail!("concurrent or re-entrant sysproxy operation rejected")
            }
        }
    }

    pub fn store(&self) -> &SysproxyStateStore {
        &self.store
    }

    pub fn recovery_state(&self) -> Result<SysproxyRecoveryState> {
        self.store.load()
    }

    pub fn status<B: ProxyBackend>(&self, backend: &mut B) -> Result<SysproxyStatus> {
        let recovery = self.store.load()?;
        let current = backend
            .read_snapshot()
            .context("failed to read current system proxy snapshot")?;
        let ownership = if recovery.sysproxy_write_in_progress.is_some() {
            SysproxyOwnership::WriteInProgress
        } else if let Some(applied) = &recovery.sysproxy_applied {
            if &current == applied {
                SysproxyOwnership::Applied
            } else {
                SysproxyOwnership::ExternalModification
            }
        } else if recovery.sysproxy_backup.is_some() {
            SysproxyOwnership::RecoveryRequired
        } else {
            SysproxyOwnership::Unowned
        };
        Ok(SysproxyStatus {
            current,
            ownership,
            recovery,
        })
    }

    pub fn apply<B: ProxyBackend>(
        &self,
        backend: &mut B,
        target: ProxySnapshot,
    ) -> Result<ApplyOutcome> {
        let _guard = self.enter_exclusive()?;
        let mut state = self.store.load()?;
        if state.sysproxy_write_in_progress.is_some() {
            return Ok(ApplyOutcome::RecoveryRequired(Box::new(state)));
        }

        let current = backend
            .read_snapshot()
            .context("failed to read system proxy before apply")?;

        if let Some(applied) = &state.sysproxy_applied {
            if &current != applied {
                return Ok(ApplyOutcome::ExternalModification {
                    current,
                    expected: applied.clone(),
                    backup: state.sysproxy_backup.clone(),
                });
            }
            if state.sysproxy_backup.is_none() {
                return Ok(ApplyOutcome::RecoveryRequired(Box::new(state)));
            }
            if current == target {
                backend
                    .refresh()
                    .context("system proxy already applied, but WinInet refresh failed")?;
                if state.sysproxy_refresh_pending {
                    state.sysproxy_refresh_pending = false;
                    self.store.save(&state)?;
                }
                return Ok(ApplyOutcome::Applied { snapshot: target });
            }
            self.write_with_journal(backend, state, current, &target, WriteIntentKind::Apply)?;
            return Ok(ApplyOutcome::Applied { snapshot: target });
        }

        if state.sysproxy_backup.is_some() {
            return Ok(ApplyOutcome::RecoveryRequired(Box::new(state)));
        }

        // Persist the original snapshot before any write intent or registry write.
        state.sysproxy_backup = Some(current.clone());
        self.store.save(&state)?;
        self.write_with_journal(backend, state, current, &target, WriteIntentKind::Apply)?;
        Ok(ApplyOutcome::Applied { snapshot: target })
    }

    pub fn restore<B: ProxyBackend>(&self, backend: &mut B) -> Result<RestoreOutcome> {
        let _guard = self.enter_exclusive()?;
        let mut state = self.store.load()?;
        if state.sysproxy_write_in_progress.is_some() {
            return Ok(RestoreOutcome::RecoveryRequired(Box::new(state)));
        }

        let current = backend
            .read_snapshot()
            .context("failed to read system proxy before restore")?;
        let Some(applied) = state.sysproxy_applied.clone() else {
            self.retry_pending_refresh(backend, &mut state)?;
            return Ok(RestoreOutcome::AlreadyRestored { snapshot: current });
        };
        let Some(backup) = state.sysproxy_backup.clone() else {
            bail!(
                "sysproxy_applied is present without a sysproxy_backup; refusing to overwrite registry"
            );
        };

        if current != applied {
            return Ok(RestoreOutcome::ExternalModification {
                current,
                applied,
                backup,
            });
        }

        self.write_with_journal(backend, state, current, &backup, WriteIntentKind::Restore)?;
        Ok(RestoreOutcome::Restored { snapshot: backup })
    }

    /// Startup reconciliation: resolves an interrupted write intent when every key is
    /// provably at a known endpoint, otherwise compares `sysproxy_applied` before restoring
    /// `sysproxy_backup`. External values are never overwritten.
    pub fn recover_startup<B: ProxyBackend>(&self, backend: &mut B) -> Result<RecoveryOutcome> {
        let _guard = self.enter_exclusive()?;
        let mut state = self.store.load()?;

        if let Some(mut intent) = state.sysproxy_write_in_progress.clone() {
            if intent.kind == WriteIntentKind::Restore {
                match state.sysproxy_backup.as_ref() {
                    Some(backup) if backup == &intent.target => {}
                    _ => {
                        bail!(
                            "restore write intent requires sysproxy_backup equal to intent target; manual review required"
                        );
                    }
                }
                if let (Some(before), Some(applied)) =
                    (intent.before.as_ref(), state.sysproxy_applied.as_ref())
                    && before != applied
                {
                    bail!(
                        "restore write intent before snapshot differs from sysproxy_applied; manual review required"
                    );
                }
            }
            let before = intent
                .before
                .clone()
                .or_else(|| state.sysproxy_applied.clone())
                .or_else(|| state.sysproxy_backup.clone())
                .context(
                    "write intent has no pre-write snapshot or backup; manual review required",
                )?;
            let (mode, desired) = match intent.kind {
                WriteIntentKind::Apply => (IntentRecoveryMode::Rollback, before.clone()),
                WriteIntentKind::Restore => (IntentRecoveryMode::Complete, intent.target.clone()),
            };
            let current = backend
                .read_snapshot()
                .context("failed to read system proxy for write-intent recovery")?;

            let writes = match plan_intent_recovery(&current, &before, &intent.target, mode) {
                Ok(writes) => writes,
                Err(_external_keys) => {
                    return Ok(RecoveryOutcome::ExternalModification {
                        current,
                        expected: desired,
                        backup: state.sysproxy_backup.clone(),
                    });
                }
            };

            for write in writes {
                if let Err(err) = backend.write_value(write.key, &write.value) {
                    let _ = backend.refresh();
                    state.sysproxy_write_in_progress = Some(intent.clone());
                    state.sysproxy_refresh_pending = true;
                    let _ = self.store.save(&state);
                    return Err(err).with_context(|| {
                        format!(
                            "failed writing {} during intent recovery; intent retained for re-entry",
                            write.key.value_name()
                        )
                    });
                }
                if !intent.written_keys.contains(&write.key) {
                    intent.written_keys.push(write.key);
                }
                state.sysproxy_write_in_progress = Some(intent.clone());
                self.store.save(&state)?;
            }
            let readback = backend
                .read_snapshot()
                .context("failed to verify registry after intent recovery")?;
            if readback != desired {
                bail!("system proxy readback did not match recovery snapshot; state retained");
            }

            if intent.kind == WriteIntentKind::Apply {
                state.sysproxy_write_in_progress = None;
                if state.sysproxy_applied.is_none() {
                    state.sysproxy_archived_backup = state
                        .sysproxy_backup
                        .take()
                        .or(state.sysproxy_archived_backup);
                }
            } else {
                state.sysproxy_archived_backup = state
                    .sysproxy_backup
                    .take()
                    .or(state.sysproxy_archived_backup);
                state.sysproxy_applied = None;
                state.sysproxy_write_in_progress = None;
            }
            self.refresh_and_clear_pending(
                backend,
                &mut state,
                "recovered system proxy, but WinInet refresh failed",
            )?;

            return Ok(match intent.kind {
                WriteIntentKind::Apply => RecoveryOutcome::IntentRolledBack { snapshot: before },
                WriteIntentKind::Restore => RecoveryOutcome::IntentCompleted { snapshot: desired },
            });
        }

        if state.sysproxy_refresh_pending {
            self.retry_pending_refresh(backend, &mut state)?;
            if state.sysproxy_applied.is_none() && state.sysproxy_backup.is_none() {
                return Ok(RecoveryOutcome::Clean);
            }
        }

        let Some(applied) = state.sysproxy_applied.clone() else {
            if let Some(backup) = state.sysproxy_backup.clone() {
                // Orphaned backup written before any registry write: only archive it if
                // the registry still matches it byte-for-byte.
                let current = backend
                    .read_snapshot()
                    .context("failed to read system proxy for orphan backup check")?;
                if current == backup {
                    state.sysproxy_archived_backup = state
                        .sysproxy_backup
                        .take()
                        .or(state.sysproxy_archived_backup);
                    self.store.save(&state)?;
                    self.retry_pending_refresh(backend, &mut state)?;
                    return Ok(RecoveryOutcome::Clean);
                }
                return Ok(RecoveryOutcome::ExternalModification {
                    current,
                    expected: backup,
                    backup: state.sysproxy_backup.clone(),
                });
            }
            self.retry_pending_refresh(backend, &mut state)?;
            return Ok(RecoveryOutcome::Clean);
        };

        let Some(backup) = state.sysproxy_backup.clone() else {
            bail!("sysproxy_applied exists without sysproxy_backup during startup recovery");
        };
        let current = backend
            .read_snapshot()
            .context("failed to read system proxy during startup recovery")?;
        if current != applied {
            return Ok(RecoveryOutcome::ExternalModification {
                current,
                expected: applied,
                backup: Some(backup),
            });
        }

        self.write_with_journal(backend, state, current, &backup, WriteIntentKind::Restore)?;
        Ok(RecoveryOutcome::BackupRestored { snapshot: backup })
    }

    fn write_with_journal<B: ProxyBackend>(
        &self,
        backend: &mut B,
        mut state: SysproxyRecoveryState,
        before: ProxySnapshot,
        target: &ProxySnapshot,
        kind: WriteIntentKind,
    ) -> Result<()> {
        let mut intent = SysproxyWriteIntent {
            target: target.clone(),
            before: Some(before.clone()),
            written_keys: Vec::new(),
            kind,
        };
        state.sysproxy_write_in_progress = Some(intent.clone());
        self.store.save(&state)?;

        let mut wrote_any = false;
        for key in proxy_write_order(target) {
            if before.get(key) == target.get(key) {
                continue;
            }
            if let Err(err) = backend.write_value(key, target.get(key)) {
                if wrote_any {
                    let _ = backend.refresh();
                    state.sysproxy_refresh_pending = true;
                    let _ = self.store.save(&state);
                }
                return Err(err).with_context(|| {
                    format!(
                        "failed writing system proxy value {}; write intent retained",
                        key.value_name()
                    )
                });
            }
            wrote_any = true;
            if !intent.written_keys.contains(&key) {
                intent.written_keys.push(key);
            }
            state.sysproxy_write_in_progress = Some(intent.clone());
            self.store.save(&state)?;
        }

        let readback = backend
            .read_snapshot()
            .context("failed to read back system proxy after writes")?;
        if &readback != target {
            bail!(
                "system proxy readback verification failed after {} writes; write intent retained",
                match kind {
                    WriteIntentKind::Apply => "apply",
                    WriteIntentKind::Restore => "restore",
                }
            );
        }

        match kind {
            WriteIntentKind::Apply => {
                state.sysproxy_applied = Some(target.clone());
                state.sysproxy_write_in_progress = None;
            }
            WriteIntentKind::Restore => {
                state.sysproxy_archived_backup = state
                    .sysproxy_backup
                    .take()
                    .or(state.sysproxy_archived_backup);
                state.sysproxy_applied = None;
                state.sysproxy_write_in_progress = None;
            }
        }
        self.refresh_and_clear_pending(
            backend,
            &mut state,
            "system proxy registry updated, but WinInet refresh failed",
        )
    }

    fn refresh_and_clear_pending<B: ProxyBackend>(
        &self,
        backend: &mut B,
        state: &mut SysproxyRecoveryState,
        error_context: &'static str,
    ) -> Result<()> {
        state.sysproxy_refresh_pending = true;
        self.store.save(state)?;
        backend.refresh().context(error_context)?;
        state.sysproxy_refresh_pending = false;
        self.store.save(state)
    }

    fn retry_pending_refresh<B: ProxyBackend>(
        &self,
        backend: &mut B,
        state: &mut SysproxyRecoveryState,
    ) -> Result<()> {
        if state.sysproxy_refresh_pending {
            backend
                .refresh()
                .context("retrying WinInet refresh for system proxy failed")?;
            state.sysproxy_refresh_pending = false;
            self.store.save(state)?;
        }
        Ok(())
    }
}
