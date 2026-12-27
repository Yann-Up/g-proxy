use std::sync::Arc;

use crate::geo::{
    BundleRollbackOutcome, CoreRecoveryOutcome, GeoBundleFailure, GeoBundleSnapshot,
    GeoFailureStage, GeoLocalApplyRequest, GeoLocalBundleReport, commit_geo_bundle_with_snapshot,
    on_disk_matches_bundle, read_verified_provenance, rollback_bundle_and_recover_core,
    validate_bundle_input, write_provenance_sidecar,
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::{ActorCommand, CoreState, CoreStatus, CoreSupervisor, SupervisorInner};

fn running_gen_of(st: &CoreStatus) -> Option<String> {
    match &st.state {
        CoreState::Running { core_generation } => Some(core_generation.clone()),
        _ => None,
    }
}

fn recovery_from_bool(was_running: bool, restart_ok: bool) -> CoreRecoveryOutcome {
    if !was_running {
        CoreRecoveryOutcome::NotRequired
    } else if restart_ok {
        CoreRecoveryOutcome::RestartVerified
    } else {
        CoreRecoveryOutcome::RestartFailed
    }
}

impl SupervisorInner {
    /// Executes supervisor's committed-active restart with a fresh uncancelled token inside the
    /// serial actor command and verifies the resulting status is Running. Never builds a
    /// CandidateInput and never uses AppActor LocalEmergencyBootstrap bypass.
    pub(super) async fn restart_committed_verified(&mut self) -> bool {
        self.clear_restart_schedule();
        self.desired_running = true;
        let res = self.restart_or_bootstrap(CancellationToken::new()).await;
        let res = self.settle_lifecycle_result(res).await;
        let verified = matches!(res, Ok(ref st) if matches!(st.state, CoreState::Running { .. }))
            && self.running.is_some()
            && matches!(self.read_status().state, CoreState::Running { .. });
        if verified {
            self.finalize_successful_restart_pending().await;
            self.desired_running = true;
            true
        } else {
            self.desired_running = false;
            self.update_status(|s| {
                s.desired_running = false;
            });
            false
        }
    }

    /// Runs the ENTIRE Local Geo lifecycle inside ONE supervisor actor command so no Start, Stop,
    /// Apply, Restart, Recover or Shutdown command can interleave between stop, bundle commit and
    /// conditional restart. Commands queued during this handler execute in FIFO order afterwards.
    pub(super) async fn handle_apply_geo_bundle(
        &mut self,
        request: GeoLocalApplyRequest,
        cancel: CancellationToken,
    ) -> Result<GeoLocalBundleReport, GeoBundleFailure> {
        let GeoLocalApplyRequest {
            expected_core_generation,
            files,
            provenance,
            hooks,
        } = request;

        if validate_bundle_input(&files, &provenance).is_err() {
            return Err(GeoBundleFailure {
                stage: GeoFailureStage::Validation,
                rollback: BundleRollbackOutcome::Untouched,
                recovery: CoreRecoveryOutcome::NotAttempted,
            });
        }

        // Post-acquisition precondition check: must run AFTER mailbox exclusion is held.
        let status_before = self.read_status();
        let cur_gen = running_gen_of(&status_before);
        let precondition_ok = match expected_core_generation.as_ref() {
            Some(exp) => cur_gen.as_deref() == Some(exp.as_str()) && self.running.is_some(),
            None => matches!(status_before.state, CoreState::Stopped) && self.running.is_none(),
        };
        if !precondition_ok {
            return Err(GeoBundleFailure {
                stage: GeoFailureStage::Precondition,
                rollback: BundleRollbackOutcome::Untouched,
                recovery: CoreRecoveryOutcome::NotAttempted,
            });
        }
        if cancel.is_cancelled() {
            return Err(GeoBundleFailure {
                stage: GeoFailureStage::Cancelled,
                rollback: BundleRollbackOutcome::Untouched,
                recovery: CoreRecoveryOutcome::NotAttempted,
            });
        }

        let target_dir = self.paths.core_data_dir();
        let commit_sha = provenance.commit_sha.clone();
        let short = commit_sha[..12.min(commit_sha.len())].to_owned();
        let was_running = expected_core_generation.is_some();

        // Same-version no-op: never quiesce or restart core.
        let noop_dir = target_dir.clone();
        let noop_prov = provenance.clone();
        let noop_hooks = hooks.clone();
        let same_version =
            tokio::task::spawn_blocking(move || -> Result<bool, crate::geo::GeoError> {
                if !on_disk_matches_bundle(&noop_dir, &noop_prov) {
                    return Ok(false);
                }
                if read_verified_provenance(&noop_dir).as_ref() != Some(&noop_prov) {
                    write_provenance_sidecar(&noop_dir, &noop_prov, noop_hooks.as_ref())?;
                }
                Ok(true)
            })
            .await;
        match same_version {
            Ok(Ok(true)) => {
                return Ok(GeoLocalBundleReport {
                    commit_sha,
                    updated: false,
                    core_reloaded: false,
                    core_running: cur_gen.is_some(),
                    already_current: true,
                    core_generation: cur_gen,
                    message: format!(
                        "当前 Geo 数据已是最新版本（commit {short}），文件与内核均未改动"
                    ),
                });
            }
            Ok(Ok(false)) => {}
            Ok(Err(_)) | Err(_) => {
                return Err(GeoBundleFailure {
                    stage: GeoFailureStage::Commit,
                    rollback: BundleRollbackOutcome::Untouched,
                    recovery: CoreRecoveryOutcome::NotAttempted,
                });
            }
        }

        if was_running {
            self.clear_restart_schedule();
            if self.stop_running_internal().await.is_err() {
                let restart_ok = self.restart_committed_verified().await;
                return Err(GeoBundleFailure {
                    stage: GeoFailureStage::QuiesceStop,
                    rollback: BundleRollbackOutcome::Untouched,
                    recovery: recovery_from_bool(true, restart_ok),
                });
            }
            self.update_status(|s| {
                s.state = CoreState::Stopped;
                s.pid = None;
            });
        }

        let snapshot: Arc<GeoBundleSnapshot> = {
            let dir = target_dir.clone();
            match tokio::task::spawn_blocking(move || GeoBundleSnapshot::capture(&dir)).await {
                Ok(Ok(snap)) => Arc::new(snap),
                Ok(Err(_)) | Err(_) => {
                    let restart_ok = if was_running {
                        self.restart_committed_verified().await
                    } else {
                        false
                    };
                    return Err(GeoBundleFailure {
                        stage: GeoFailureStage::Commit,
                        rollback: BundleRollbackOutcome::Untouched,
                        recovery: recovery_from_bool(was_running, restart_ok),
                    });
                }
            }
        };

        let commit_dir = target_dir.clone();
        let commit_snap = snapshot.clone();
        let commit_prov = provenance.clone();
        let commit_hooks = hooks.clone();
        let commit_outcome = tokio::task::spawn_blocking(move || {
            commit_geo_bundle_with_snapshot(
                &commit_dir,
                &files,
                &commit_prov,
                commit_hooks.as_ref(),
                &commit_snap,
            )
        })
        .await;

        match commit_outcome {
            Ok(Ok(())) => {}
            Ok(Err(cf)) => {
                tracing::debug!(error = %cf.cause, "geo bundle commit failed");
                let restart_ok = if was_running {
                    self.restart_committed_verified().await
                } else {
                    false
                };
                return Err(GeoBundleFailure {
                    stage: GeoFailureStage::Commit,
                    rollback: cf.rollback,
                    recovery: recovery_from_bool(was_running, restart_ok),
                });
            }
            Err(_) => {
                let (rollback, recovery) = rollback_bundle_and_recover_core(
                    &target_dir,
                    &snapshot,
                    hooks,
                    was_running,
                    || async { self.restart_committed_verified().await },
                )
                .await;
                return Err(GeoBundleFailure {
                    stage: GeoFailureStage::CommitTask,
                    rollback,
                    recovery,
                });
            }
        }

        if cancel.is_cancelled() {
            let (rollback, recovery) = rollback_bundle_and_recover_core(
                &target_dir,
                &snapshot,
                hooks,
                was_running,
                || async { self.restart_committed_verified().await },
            )
            .await;
            return Err(GeoBundleFailure {
                stage: GeoFailureStage::Cancelled,
                rollback,
                recovery,
            });
        }

        if !was_running {
            return Ok(GeoLocalBundleReport {
                commit_sha,
                updated: true,
                core_reloaded: false,
                core_running: false,
                already_current: false,
                core_generation: None,
                message: format!("Geo 数据已更新至 {short}（内核当前未运行，下次启动时生效）"),
            });
        }

        if self.restart_committed_verified().await {
            let after = self.read_status();
            let after_gen = running_gen_of(&after);
            let core_running = after_gen.is_some();
            return Ok(GeoLocalBundleReport {
                commit_sha,
                updated: true,
                core_reloaded: true,
                core_running,
                already_current: false,
                core_generation: after_gen,
                message: format!("Geo 数据已更新至 {short}，内核已重启并重载新 Geo 数据"),
            });
        }

        let (rollback, recovery) =
            rollback_bundle_and_recover_core(&target_dir, &snapshot, hooks, true, || async {
                self.restart_committed_verified().await
            })
            .await;
        Err(GeoBundleFailure {
            stage: GeoFailureStage::Reload,
            rollback,
            recovery,
        })
    }
}

impl CoreSupervisor {
    pub async fn apply_geo_bundle(
        &self,
        request: GeoLocalApplyRequest,
        cancel: CancellationToken,
    ) -> Result<GeoLocalBundleReport, GeoBundleFailure> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::ApplyGeoBundle {
                request,
                cancel,
                reply: reply_tx,
            })
            .await
            .map_err(|_| GeoBundleFailure {
                stage: GeoFailureStage::CommitTask,
                rollback: BundleRollbackOutcome::Untouched,
                recovery: CoreRecoveryOutcome::NotAttempted,
            })?;
        reply_rx.await.map_err(|_| GeoBundleFailure {
            stage: GeoFailureStage::CommitTask,
            rollback: BundleRollbackOutcome::Untouched,
            recovery: CoreRecoveryOutcome::NotAttempted,
        })?
    }
}
