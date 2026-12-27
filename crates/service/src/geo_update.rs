//! Protected-side Geo bundle staging verification, transactional replacement and restart rollback.
//! This module never performs network downloads and never touches HKCU or arbitrary paths.

use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use core_manager::geo::{
    BundleRollbackOutcome, CoreRecoveryOutcome, GEO_FILE_MAX_BYTES, GEO_FILE_NAMES,
    GeoBundleFailure, GeoBundleSnapshot, GeoCommitHooks, GeoError, GeoFailureStage, GeoProvenance,
    commit_geo_bundle_with_snapshot, on_disk_matches_bundle, read_current_verified_geo_provenance,
    read_verified_provenance, rollback_bundle_and_recover_core, sha256_hex, validate_bundle_input,
    validate_geo_bytes, write_provenance_sidecar,
};
use gpui_proxy_platform::privilege::{
    AclTarget, open_pinned_directory, open_pinned_file, validate_absolute_disk_path,
    verify_no_reparse_points,
};
use service_ipc::{
    ApplyGeoUpdateCommand, GeoFileStatusEntry, GeoStatusResult, ServiceError, ServiceErrorCode,
};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::GENERIC_READ;

use crate::config::apply_runtime_acl;

const GEO_SOURCE_LABEL_PROTECTED_APPLY: &str = "github-meta-rules-dat";

pub fn geo_status_from_dir(core_home: &Path) -> GeoStatusResult {
    let prov = read_current_verified_geo_provenance(core_home);
    let files = GEO_FILE_NAMES
        .iter()
        .map(|name| {
            let path = core_home.join(name);
            let bytes = std::fs::symlink_metadata(&path)
                .ok()
                .filter(|m| m.is_file() && !m.file_type().is_symlink() && m.len() > 0)
                .map(|m| m.len())
                .unwrap_or(0);
            GeoFileStatusEntry {
                name: (*name).to_owned(),
                present: bytes > 0,
                bytes,
            }
        })
        .collect();
    GeoStatusResult {
        commit_sha: prov.as_ref().map(|p| p.commit_sha.clone()),
        source_label: prov
            .as_ref()
            .map(|p| p.source_label.clone())
            .unwrap_or_else(|| "unverified-local-files".to_owned()),
        applied_at_unix: prov.as_ref().map(|p| p.applied_at_unix).filter(|t| *t > 0),
        files,
    }
}

fn staging_invalid(msg: &'static str) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidRequest, msg)
}

/// Opens every staged file through a pinned `FILE_FLAG_OPEN_REPARSE_POINT` handle, keeps the
/// directory handle pinned, verifies size, SHA-256 and format from the pinned handle bytes and
/// returns those exact verified bytes (never re-reading from user-controlled paths afterwards).
pub fn read_and_verify_user_staging(
    cmd: &ApplyGeoUpdateCommand,
) -> Result<[(String, Vec<u8>); 3], ServiceError> {
    cmd.validate()?;
    let staging_dir = PathBuf::from(&cmd.staging_dir);
    validate_absolute_disk_path(&staging_dir).map_err(|_| {
        ServiceError::new(
            ServiceErrorCode::InvalidPath,
            "staging_dir 路径边界校验失败",
        )
    })?;
    verify_no_reparse_points(&staging_dir).map_err(|_| {
        ServiceError::new(
            ServiceErrorCode::InvalidPath,
            "staging_dir 不允许重解析点或符号链接",
        )
    })?;
    let dir_meta = std::fs::symlink_metadata(&staging_dir)
        .map_err(|_| staging_invalid("staging_dir 不可访问或不存在"))?;
    if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
        return Err(staging_invalid("staging_dir 不是常规目录"));
    }
    let _dir_pin = open_pinned_directory(&staging_dir, GENERIC_READ).map_err(|_| {
        ServiceError::new(ServiceErrorCode::InvalidPath, "无法固定 staging 目录句柄")
    })?;

    let mut verified: Vec<(String, Vec<u8>)> = Vec::with_capacity(3);
    for spec in &cmd.files {
        let path = staging_dir.join(&spec.name);
        let pinned = open_pinned_file(&path, GENERIC_READ).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::InvalidPath,
                "Geo staging 文件句柄固定失败（拒绝重解析点）",
            )
        })?;
        let meta = pinned
            .as_file()
            .metadata()
            .map_err(|_| staging_invalid("读取 staging 文件元数据失败"))?;
        if !meta.is_file() || meta.len() != spec.size || meta.len() > GEO_FILE_MAX_BYTES {
            return Err(staging_invalid("staging 文件大小与声明不符或超出上限"));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        pinned
            .as_file()
            .take(GEO_FILE_MAX_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| staging_invalid("读取 staging 文件内容失败"))?;
        if bytes.len() as u64 != spec.size {
            return Err(staging_invalid("staging 文件读取长度与声明不一致"));
        }
        if sha256_hex(&bytes) != spec.sha256 {
            return Err(staging_invalid(
                "staging 文件 SHA-256 复核失败（可能被篡改）",
            ));
        }
        validate_geo_bytes(&spec.name, &bytes)
            .map_err(|_| staging_invalid("staging 文件格式复核失败"))?;
        verified.push((spec.name.clone(), bytes));
        drop(pinned);
    }
    verified
        .try_into()
        .map_err(|_| staging_invalid("staging 文件数量不正确"))
}

pub fn provenance_for_apply(cmd: &ApplyGeoUpdateCommand) -> GeoProvenance {
    GeoProvenance {
        schema_version: core_manager::geo::GEO_PROVENANCE_VERSION,
        commit_sha: cmd.commit_sha.clone(),
        source_label: GEO_SOURCE_LABEL_PROTECTED_APPLY.to_owned(),
        release_id: Some(cmd.release_id),
        asset_ids: cmd.asset_ids.clone(),
        applied_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        files: cmd
            .files
            .iter()
            .map(|f| core_manager::geo::GeoFileDigest {
                name: f.name.clone(),
                sha256: f.sha256.clone(),
                size: f.size,
            })
            .collect(),
    }
}

struct ServiceGeoHooks {
    enforce_acl: bool,
    cancel: CancellationToken,
    extra: Arc<dyn GeoCommitHooks>,
}

impl GeoCommitHooks for ServiceGeoHooks {
    fn on_staged_temp(&self, path: &Path) -> Result<(), GeoError> {
        if self.enforce_acl {
            apply_runtime_acl(path, AclTarget::File).map_err(|_| GeoError::Io {
                operation: "apply protected ACL on staged geo temp",
                kind: std::io::ErrorKind::PermissionDenied,
            })?;
        }
        self.extra.on_staged_temp(path)
    }

    fn before_rename(&self, index: usize) -> Result<(), GeoError> {
        if index == 0 && self.cancel.is_cancelled() {
            return Err(GeoError::Io {
                operation: "cancelled before protected geo commit",
                kind: std::io::ErrorKind::Interrupted,
            });
        }
        self.extra.before_rename(index)
    }

    fn before_rollback(&self) -> Result<(), GeoError> {
        self.extra.before_rollback()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoApplySummary {
    pub commit_sha: String,
    pub updated: bool,
    pub reloaded: bool,
    pub core_running: bool,
}

pub struct GeoQuiesceControl<StopF, RestartF> {
    pub was_running: bool,
    pub stop_core: StopF,
    pub restart_core: RestartF,
}

async fn recovery_outcome<F, Fut>(needed: bool, restart_fn: F) -> CoreRecoveryOutcome
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = bool>,
{
    if !needed {
        CoreRecoveryOutcome::NotRequired
    } else if restart_fn().await {
        CoreRecoveryOutcome::RestartVerified
    } else {
        CoreRecoveryOutcome::RestartFailed
    }
}

/// Commits an already re-verified bundle into `core_home` after quiescing the core, restarting it
/// only after the full bundle commits. Returns structured rollback/recovery outcomes; restored is
/// claimed ONLY when byte-verified against the prior snapshot. `restart_core` closure must return
/// `true` only when restart succeeded AND core was verified Running.
pub async fn apply_verified_files_transaction<StopF, StopFut, RestartF, RestartFut>(
    core_home: &Path,
    enforce_acl: bool,
    provenance: GeoProvenance,
    files: [(String, Vec<u8>); 3],
    control: GeoQuiesceControl<StopF, RestartF>,
    extra_hooks: Arc<dyn GeoCommitHooks>,
    cancel: CancellationToken,
) -> Result<GeoApplySummary, GeoBundleFailure>
where
    StopF: FnOnce() -> StopFut,
    StopFut: Future<Output = bool>,
    RestartF: Fn() -> RestartFut,
    RestartFut: Future<Output = bool>,
{
    let GeoQuiesceControl {
        was_running,
        stop_core,
        restart_core,
    } = control;
    let commit_sha = provenance.commit_sha.clone();

    if validate_bundle_input(&files, &provenance).is_err() {
        return Err(GeoBundleFailure {
            stage: GeoFailureStage::Validation,
            rollback: BundleRollbackOutcome::Untouched,
            recovery: CoreRecoveryOutcome::NotAttempted,
        });
    }

    let hooks = Arc::new(ServiceGeoHooks {
        enforce_acl,
        cancel: cancel.clone(),
        extra: extra_hooks,
    });
    let dir_for_check = core_home.to_path_buf();
    let prov_for_check = provenance.clone();
    let hooks_check2 = hooks.clone();
    let already_same = tokio::task::spawn_blocking(move || -> Result<bool, GeoError> {
        if !on_disk_matches_bundle(&dir_for_check, &prov_for_check) {
            return Ok(false);
        }
        if read_verified_provenance(&dir_for_check).as_ref() != Some(&prov_for_check) {
            write_provenance_sidecar(&dir_for_check, &prov_for_check, hooks_check2.as_ref())?;
        }
        Ok(true)
    })
    .await;
    match already_same {
        Ok(Ok(true)) => {
            return Ok(GeoApplySummary {
                commit_sha,
                updated: false,
                reloaded: false,
                core_running: was_running,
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

    if cancel.is_cancelled() {
        return Err(GeoBundleFailure {
            stage: GeoFailureStage::Cancelled,
            rollback: BundleRollbackOutcome::Untouched,
            recovery: CoreRecoveryOutcome::NotAttempted,
        });
    }

    if was_running && !stop_core().await {
        let recovery = recovery_outcome(true, &restart_core).await;
        return Err(GeoBundleFailure {
            stage: GeoFailureStage::QuiesceStop,
            rollback: BundleRollbackOutcome::Untouched,
            recovery,
        });
    }

    let snapshot: Arc<GeoBundleSnapshot> = {
        let dir = core_home.to_path_buf();
        match tokio::task::spawn_blocking(move || GeoBundleSnapshot::capture(&dir)).await {
            Ok(Ok(snap)) => Arc::new(snap),
            Ok(Err(_)) | Err(_) => {
                let recovery = recovery_outcome(was_running, &restart_core).await;
                return Err(GeoBundleFailure {
                    stage: GeoFailureStage::Commit,
                    rollback: BundleRollbackOutcome::Untouched,
                    recovery,
                });
            }
        }
    };

    let commit_dir = core_home.to_path_buf();
    let commit_hooks = hooks.clone();
    let commit_prov = provenance.clone();
    let commit_snap = snapshot.clone();
    let commit_res = tokio::task::spawn_blocking(move || {
        commit_geo_bundle_with_snapshot(
            &commit_dir,
            &files,
            &commit_prov,
            commit_hooks.as_ref(),
            commit_snap.as_ref(),
        )
    })
    .await;

    match commit_res {
        Ok(Ok(())) => {}
        Ok(Err(cf)) => {
            let recovery = recovery_outcome(was_running, &restart_core).await;
            let stage = if cancel.is_cancelled() {
                GeoFailureStage::Cancelled
            } else {
                GeoFailureStage::Commit
            };
            return Err(GeoBundleFailure {
                stage,
                rollback: cf.rollback,
                recovery,
            });
        }
        Err(_) => {
            let (rollback, recovery) =
                rollback_bundle_and_recover_core(core_home, &snapshot, hooks, was_running, || {
                    restart_core()
                })
                .await;
            return Err(GeoBundleFailure {
                stage: GeoFailureStage::CommitTask,
                rollback,
                recovery,
            });
        }
    }

    if cancel.is_cancelled() {
        let (rollback, recovery) =
            rollback_bundle_and_recover_core(core_home, &snapshot, hooks, was_running, || {
                restart_core()
            })
            .await;
        return Err(GeoBundleFailure {
            stage: GeoFailureStage::Cancelled,
            rollback,
            recovery,
        });
    }

    if !was_running {
        return Ok(GeoApplySummary {
            commit_sha,
            updated: true,
            reloaded: false,
            core_running: false,
        });
    }

    if restart_core().await {
        return Ok(GeoApplySummary {
            commit_sha,
            updated: true,
            reloaded: true,
            core_running: true,
        });
    }

    let (rollback, recovery) =
        rollback_bundle_and_recover_core(core_home, &snapshot, hooks, true, &restart_core).await;
    Err(GeoBundleFailure {
        stage: GeoFailureStage::Reload,
        rollback,
        recovery,
    })
}
