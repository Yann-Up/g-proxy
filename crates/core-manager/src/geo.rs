//! Pure Geo bundle validation, baseline pins, verified provenance and atomic rollback-capable
//! replacement shared by local commits and the protected service host. Contains no HTTP client.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::atomic_write::retry_on_sharing;

pub use service_ipc::geo::{
    GEO_FILE_MAX_BYTES, GEO_FILE_MIN_BYTES, GEO_FILE_NAMES, is_valid_geo_commit_sha,
    is_valid_geo_sha256,
};

pub const GEO_PROVENANCE_FILE: &str = "geo-provenance.json";
pub const GEO_PROVENANCE_VERSION: u32 = 1;
pub const GEO_SOURCE_LABEL_MAX_LEN: usize = 128;
const MMDB_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MMDB_TAIL_WINDOW: usize = 262_144;
const MAX_PROVENANCE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GeoError {
    #[error("geo file name '{0}' is not in the fixed allowlist")]
    InvalidName(String),
    #[error("geo file '{name}' size {size} is outside the allowed range")]
    InvalidSize { name: String, size: u64 },
    #[error("geo file '{name}' format check failed: {reason}")]
    InvalidFormat { name: String, reason: &'static str },
    #[error("geo file '{name}' sha-256 mismatch")]
    HashMismatch { name: String },
    #[error("geo provenance invalid: {0}")]
    InvalidProvenance(&'static str),
    #[error("embedded core-pins geo baseline unavailable or invalid")]
    InvalidBaselinePins,
    #[error("geo filesystem operation failed during {operation} ({kind:?})")]
    Io {
        operation: &'static str,
        kind: io::ErrorKind,
    },
}

impl GeoError {
    fn io(operation: &'static str, err: io::Error) -> Self {
        Self::Io {
            operation,
            kind: err.kind(),
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn validate_geo_leaf_name(name: &str) -> Result<(), GeoError> {
    if GEO_FILE_NAMES.contains(&name) {
        Ok(())
    } else {
        Err(GeoError::InvalidName(name.to_owned()))
    }
}

pub fn validate_geo_bytes(name: &str, bytes: &[u8]) -> Result<(), GeoError> {
    validate_geo_leaf_name(name)?;
    let size = bytes.len() as u64;
    if !(GEO_FILE_MIN_BYTES..=GEO_FILE_MAX_BYTES).contains(&size) {
        return Err(GeoError::InvalidSize {
            name: name.to_owned(),
            size,
        });
    }
    if name == "geosite.dat" {
        if bytes[0] != 0x0A {
            return Err(GeoError::InvalidFormat {
                name: name.to_owned(),
                reason: "missing protobuf GeoSite list tag 0x0A",
            });
        }
        let head_end = bytes.len().min(8);
        let mut field_len: u64 = 0;
        let mut shift: u32 = 0;
        for (i, &byte) in bytes.iter().enumerate().take(head_end).skip(1) {
            let b = u64::from(byte);
            field_len |= (b & 0x7F) << shift;
            shift += 7;
            if (b & 0x80) == 0 {
                let consumed = (i + 1) as u64;
                if field_len > 0 && field_len.saturating_add(consumed) <= size {
                    return Ok(());
                }
                return Err(GeoError::InvalidFormat {
                    name: name.to_owned(),
                    reason: "protobuf first entry length exceeds file size",
                });
            }
            if shift > 35 {
                return Err(GeoError::InvalidFormat {
                    name: name.to_owned(),
                    reason: "protobuf varint overflow",
                });
            }
        }
        return Err(GeoError::InvalidFormat {
            name: name.to_owned(),
            reason: "unterminated protobuf varint header",
        });
    }
    let tail = bytes.len().min(MMDB_TAIL_WINDOW);
    let window = &bytes[bytes.len() - tail..];
    if window.windows(MMDB_MARKER.len()).any(|w| w == MMDB_MARKER) {
        Ok(())
    } else {
        Err(GeoError::InvalidFormat {
            name: name.to_owned(),
            reason: "missing MaxMind MMDB metadata marker",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoFileDigest {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

impl GeoFileDigest {
    pub fn from_bytes(name: &str, bytes: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            sha256: sha256_hex(bytes),
            size: bytes.len() as u64,
        }
    }

    pub fn validate(&self, expected_name: &str) -> Result<(), GeoError> {
        if self.name != expected_name || validate_geo_leaf_name(&self.name).is_err() {
            return Err(GeoError::InvalidProvenance("unexpected file leaf or order"));
        }
        if !is_valid_geo_sha256(&self.sha256) {
            return Err(GeoError::InvalidProvenance("invalid sha256 hex"));
        }
        if !(GEO_FILE_MIN_BYTES..=GEO_FILE_MAX_BYTES).contains(&self.size) {
            return Err(GeoError::InvalidProvenance("file size out of range"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoProvenance {
    pub schema_version: u32,
    pub commit_sha: String,
    pub source_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<u64>,
    pub asset_ids: Vec<u64>,
    pub applied_at_unix: u64,
    pub files: Vec<GeoFileDigest>,
}

impl GeoProvenance {
    pub fn validate(&self) -> Result<(), GeoError> {
        if self.schema_version != GEO_PROVENANCE_VERSION {
            return Err(GeoError::InvalidProvenance("unsupported schema_version"));
        }
        if !is_valid_geo_commit_sha(&self.commit_sha) {
            return Err(GeoError::InvalidProvenance(
                "commit_sha must be 40 lowercase hex",
            ));
        }
        if self.source_label.is_empty()
            || self.source_label.len() > GEO_SOURCE_LABEL_MAX_LEN
            || self.source_label.chars().any(char::is_control)
            || self.source_label.contains("://")
        {
            return Err(GeoError::InvalidProvenance("invalid source_label"));
        }
        if self.asset_ids.len() != GEO_FILE_NAMES.len() {
            return Err(GeoError::InvalidProvenance(
                "asset_ids must have three entries",
            ));
        }
        if self.files.len() != GEO_FILE_NAMES.len() {
            return Err(GeoError::InvalidProvenance("files must have three entries"));
        }
        for (file, expected) in self.files.iter().zip(GEO_FILE_NAMES.iter()) {
            file.validate(expected)?;
        }
        Ok(())
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, GeoError> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|_| GeoError::InvalidProvenance("serialize failed"))?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoBaselinePin {
    pub release_commit_sha: String,
    pub release_branch: String,
    pub files: Vec<GeoFileDigest>,
}

#[derive(Deserialize)]
struct PinsDoc {
    geo: PinsGeo,
}

#[derive(Deserialize)]
struct PinsGeo {
    #[serde(rename = "releaseTag")]
    release_tag: String,
    #[serde(rename = "releaseBranch")]
    release_branch: String,
    files: BTreeMap<String, PinFile>,
}

#[derive(Deserialize)]
struct PinFile {
    sha256: String,
    size: u64,
}

pub fn baseline_geo_pins() -> Option<&'static GeoBaselinePin> {
    static BASELINE: OnceLock<Option<GeoBaselinePin>> = OnceLock::new();
    BASELINE
        .get_or_init(|| {
            let raw = include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../packaging/core-pins.json"
            ));
            let doc: PinsDoc = serde_json::from_str(raw).ok()?;
            let mut commit = doc.geo.release_tag.to_ascii_lowercase();
            if !is_valid_geo_commit_sha(&commit) || doc.geo.release_branch != "release" {
                return None;
            }
            let mut files = Vec::with_capacity(3);
            for name in GEO_FILE_NAMES {
                let f = doc.geo.files.get(name)?;
                let sha = f.sha256.to_ascii_lowercase();
                if !is_valid_geo_sha256(&sha)
                    || !(GEO_FILE_MIN_BYTES..=GEO_FILE_MAX_BYTES).contains(&f.size)
                {
                    return None;
                }
                files.push(GeoFileDigest {
                    name: name.to_owned(),
                    sha256: sha,
                    size: f.size,
                });
            }
            Some(GeoBaselinePin {
                release_commit_sha: std::mem::take(&mut commit),
                release_branch: doc.geo.release_branch,
                files,
            })
        })
        .as_ref()
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, GeoError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(GeoError::io("stat geo file", err)),
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return Err(GeoError::io(
            "reject non-regular or oversized geo file",
            io::Error::new(io::ErrorKind::InvalidData, "invalid file type or size"),
        ));
    }
    let file = fs::File::open(path).map_err(|e| GeoError::io("open geo file", e))?;
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| GeoError::io("read geo file", e))?;
    if buf.len() as u64 > max_bytes {
        return Err(GeoError::io(
            "read geo file exceeded bound",
            io::Error::new(io::ErrorKind::InvalidData, "file grew past bound"),
        ));
    }
    Ok(Some(buf))
}

pub fn read_verified_provenance(dir: &Path) -> Option<GeoProvenance> {
    let raw = read_file_bounded(&dir.join(GEO_PROVENANCE_FILE), MAX_PROVENANCE_BYTES).ok()??;
    let prov: GeoProvenance = serde_json::from_slice(&raw).ok()?;
    prov.validate().ok()?;
    for file in &prov.files {
        let bytes = read_file_bounded(&dir.join(&file.name), GEO_FILE_MAX_BYTES).ok()??;
        if bytes.len() as u64 != file.size || sha256_hex(&bytes) != file.sha256 {
            return None;
        }
    }
    Some(prov)
}

pub fn read_current_verified_geo_provenance(dir: &Path) -> Option<GeoProvenance> {
    if let Some(prov) = read_verified_provenance(dir) {
        return Some(prov);
    }
    let baseline = baseline_geo_pins()?;
    for file in &baseline.files {
        let bytes = read_file_bounded(&dir.join(&file.name), GEO_FILE_MAX_BYTES).ok()??;
        if bytes.len() as u64 != file.size || sha256_hex(&bytes) != file.sha256 {
            return None;
        }
    }
    Some(GeoProvenance {
        schema_version: GEO_PROVENANCE_VERSION,
        commit_sha: baseline.release_commit_sha.clone(),
        source_label: "core-pins-baseline".to_owned(),
        release_id: None,
        asset_ids: vec![0, 0, 0],
        applied_at_unix: 0,
        files: baseline.files.clone(),
    })
}

pub trait GeoCommitHooks: Send + Sync {
    fn on_staged_temp(&self, _path: &Path) -> Result<(), GeoError> {
        Ok(())
    }

    fn before_rename(&self, _index: usize) -> Result<(), GeoError> {
        Ok(())
    }

    fn before_rollback(&self) -> Result<(), GeoError> {
        Ok(())
    }
}

pub struct NoopGeoHooks;

impl GeoCommitHooks for NoopGeoHooks {}

#[derive(Clone)]
pub struct GeoBundleSnapshot {
    previous_files: Vec<Option<Vec<u8>>>,
    previous_provenance: Option<Vec<u8>>,
}

impl GeoBundleSnapshot {
    pub fn capture(dir: &Path) -> Result<Self, GeoError> {
        let mut previous_files = Vec::with_capacity(3);
        for name in GEO_FILE_NAMES {
            previous_files.push(read_file_bounded(&dir.join(name), GEO_FILE_MAX_BYTES)?);
        }
        let previous_provenance =
            read_file_bounded(&dir.join(GEO_PROVENANCE_FILE), MAX_PROVENANCE_BYTES)?;
        Ok(Self {
            previous_files,
            previous_provenance,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleRollbackOutcome {
    /// Failure occurred before any target bundle file was replaced (or only staged temps failed).
    Untouched,
    /// All prior bundle files and provenance were restored (or left untouched) and byte-verified.
    RestoredVerified,
    /// Rollback did not restore the prior bundle; byte verification still finds mismatches.
    RestoreFailed { remaining_mismatches: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreRecoveryOutcome {
    /// Core was never quiesced by this operation; prior lifecycle state left untouched.
    NotAttempted,
    /// Core was not running at start and no restart was owed.
    NotRequired,
    /// Restart was executed and core verified Running afterwards.
    RestartVerified,
    /// Restart/recovery was attempted but failed or did not verify Running.
    RestartFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoFailureStage {
    Precondition,
    Validation,
    QuiesceStop,
    Commit,
    Reload,
    Cancelled,
    CommitTask,
    Unsupported,
}

pub fn rollback_outcome_text_zh(rollback: BundleRollbackOutcome) -> String {
    match rollback {
        BundleRollbackOutcome::Untouched => "原 Geo 文件未改动".to_owned(),
        BundleRollbackOutcome::RestoredVerified => "已恢复原 Geo 文件（逐字节校验通过）".to_owned(),
        BundleRollbackOutcome::RestoreFailed {
            remaining_mismatches,
        } => {
            format!("回滚未完成（仍有 {remaining_mismatches} 项与旧版本不一致）")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoBundleFailure {
    pub stage: GeoFailureStage,
    pub rollback: BundleRollbackOutcome,
    pub recovery: CoreRecoveryOutcome,
}

impl GeoBundleFailure {
    /// Bounded, path/secret-free Chinese summary derived ONLY from structured outcome fields.
    pub fn user_message(&self) -> String {
        let stage_txt = match self.stage {
            GeoFailureStage::Precondition => {
                "Geo 更新已中止（提交前内核状态或代次已变化，已尊重当前用户停止/操作）"
            }
            GeoFailureStage::Validation => "Geo 更新失败（待提交数据校验未通过）",
            GeoFailureStage::QuiesceStop => "Geo 更新失败（提交前停止内核未成功）",
            GeoFailureStage::Commit => "Geo 更新失败（原子提交未完成）",
            GeoFailureStage::Reload => "Geo 更新失败（提交后内核重载未成功）",
            GeoFailureStage::Cancelled => "Geo 更新已取消",
            GeoFailureStage::CommitTask => "Geo 更新失败（提交任务异常）",
            GeoFailureStage::Unsupported => "Geo 更新失败（当前后端不支持本地原子更新）",
        };
        let rb_txt = rollback_outcome_text_zh(self.rollback);
        let rec_txt = match self.recovery {
            CoreRecoveryOutcome::NotAttempted => "",
            CoreRecoveryOutcome::NotRequired => "，内核原本未运行（未执行重启）",
            CoreRecoveryOutcome::RestartVerified => "，内核已重启并确认处于运行状态",
            CoreRecoveryOutcome::RestartFailed => "；但内核恢复重启失败（未确认运行状态）",
        };
        format!("{stage_txt}：{rb_txt}{rec_txt}")
    }
}

impl std::fmt::Display for GeoBundleFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.user_message())
    }
}

impl std::error::Error for GeoBundleFailure {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoCommitFailure {
    pub cause: GeoError,
    pub rollback: BundleRollbackOutcome,
}

impl std::fmt::Display for GeoCommitFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}；{}",
            self.cause,
            rollback_outcome_text_zh(self.rollback)
        )
    }
}

impl std::error::Error for GeoCommitFailure {}

pub fn validate_bundle_input(
    files: &[(String, Vec<u8>); 3],
    provenance: &GeoProvenance,
) -> Result<(), GeoError> {
    provenance.validate()?;
    for (i, (name, bytes)) in files.iter().enumerate() {
        if name != GEO_FILE_NAMES[i] {
            return Err(GeoError::InvalidName(name.clone()));
        }
        validate_geo_bytes(name, bytes)?;
        let expected = &provenance.files[i];
        if expected.size != bytes.len() as u64 || expected.sha256 != sha256_hex(bytes) {
            return Err(GeoError::HashMismatch { name: name.clone() });
        }
    }
    Ok(())
}

pub fn on_disk_matches_bundle(dir: &Path, provenance: &GeoProvenance) -> bool {
    provenance.files.iter().all(|expected| {
        read_file_bounded(&dir.join(&expected.name), GEO_FILE_MAX_BYTES)
            .ok()
            .flatten()
            .is_some_and(|b| b.len() as u64 == expected.size && sha256_hex(&b) == expected.sha256)
    })
}

struct TempGuard {
    paths: Vec<PathBuf>,
}

impl TempGuard {
    fn new() -> Self {
        Self { paths: Vec::new() }
    }

    fn push(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn forget(&mut self, path: &Path) {
        self.paths.retain(|p| p != path);
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_temp_sibling(
    target: &Path,
    bytes: &[u8],
    hooks: &dyn GeoCommitHooks,
) -> Result<(PathBuf, TempGuard), GeoError> {
    let dir = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(|e| GeoError::io("create geo target dir", e))?;
    let leaf = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "geo".to_owned());
    let tmp = dir.join(format!(".{leaf}.{}.tmp", Uuid::new_v4().simple()));
    let mut guard = TempGuard::new();
    guard.push(tmp.clone());
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        Ok(())
    })();
    result.map_err(|e| GeoError::io("write and flush staged geo temp", e))?;
    hooks.on_staged_temp(&tmp)?;
    Ok((tmp, guard))
}

fn replace_one_atomic(
    target: &Path,
    bytes: &[u8],
    hooks: &dyn GeoCommitHooks,
) -> Result<(), GeoError> {
    let (tmp, mut guard) = write_temp_sibling(target, bytes, hooks)?;
    let res = retry_on_sharing(|| fs::rename(&tmp, target))
        .map_err(|e| GeoError::io("atomic rename geo target", e));
    if res.is_ok() {
        guard.forget(&tmp);
    }
    res
}

fn remove_target_if_present(target: &Path) -> Result<(), GeoError> {
    match fs::remove_file(target) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(GeoError::io("remove rolled-back new geo target", err)),
    }
}

fn restore_snapshot_inner(
    dir: &Path,
    snapshot: &GeoBundleSnapshot,
    hooks: &dyn GeoCommitHooks,
    up_to: usize,
    restore_provenance: bool,
) -> Result<(), GeoError> {
    let mut first_err: Option<GeoError> = None;
    for i in (0..up_to.min(3)).rev() {
        let target = dir.join(GEO_FILE_NAMES[i]);
        let res = match &snapshot.previous_files[i] {
            Some(bytes) => replace_one_atomic(&target, bytes, hooks),
            None => remove_target_if_present(&target),
        };
        if let Err(e) = res
            && first_err.is_none()
        {
            first_err = Some(e);
        }
    }
    if restore_provenance {
        match &snapshot.previous_provenance {
            Some(bytes) => {
                if let Err(e) = replace_one_atomic(&dir.join(GEO_PROVENANCE_FILE), bytes, hooks)
                    && first_err.is_none()
                {
                    first_err = Some(e);
                }
            }
            None => {
                if let Err(e) = remove_target_if_present(&dir.join(GEO_PROVENANCE_FILE))
                    && first_err.is_none()
                {
                    first_err = Some(e);
                }
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub fn restore_geo_bundle(
    dir: &Path,
    snapshot: &GeoBundleSnapshot,
    hooks: &dyn GeoCommitHooks,
) -> Result<(), GeoError> {
    hooks.before_rollback()?;
    restore_snapshot_inner(dir, snapshot, hooks, 3, true)?;
    verify_snapshot_restored(dir, snapshot)
}

fn verify_snapshot_restored(dir: &Path, snapshot: &GeoBundleSnapshot) -> Result<(), GeoError> {
    for (i, name) in GEO_FILE_NAMES.iter().enumerate() {
        let current = read_file_bounded(&dir.join(name), GEO_FILE_MAX_BYTES)?;
        let matches = match (&current, &snapshot.previous_files[i]) {
            (Some(a), Some(b)) => a == b,
            (None, None) => true,
            _ => false,
        };
        if !matches {
            return Err(GeoError::HashMismatch {
                name: (*name).to_owned(),
            });
        }
    }
    let prov = read_file_bounded(&dir.join(GEO_PROVENANCE_FILE), MAX_PROVENANCE_BYTES)?;
    let prov_matches = match (&prov, &snapshot.previous_provenance) {
        (Some(a), Some(b)) => a == b,
        (None, None) => true,
        _ => false,
    };
    if !prov_matches {
        return Err(GeoError::InvalidProvenance("rollback provenance mismatch"));
    }
    Ok(())
}

fn count_snapshot_mismatches(dir: &Path, snapshot: &GeoBundleSnapshot) -> u8 {
    let mut mismatches = 0u8;
    for (i, name) in GEO_FILE_NAMES.iter().enumerate() {
        let current = read_file_bounded(&dir.join(name), GEO_FILE_MAX_BYTES)
            .ok()
            .flatten();
        let same = match (&current, &snapshot.previous_files[i]) {
            (Some(a), Some(b)) => a == b,
            (None, None) => true,
            _ => false,
        };
        if !same {
            mismatches = mismatches.saturating_add(1);
        }
    }
    let prov = read_file_bounded(&dir.join(GEO_PROVENANCE_FILE), MAX_PROVENANCE_BYTES)
        .ok()
        .flatten();
    let prov_same = match (&prov, &snapshot.previous_provenance) {
        (Some(a), Some(b)) => a == b,
        (None, None) => true,
        _ => false,
    };
    if !prov_same {
        mismatches = mismatches.saturating_add(1);
    }
    mismatches
}

/// Byte-verified ground-truth classification of the on-disk bundle against `snapshot`.
pub fn snapshot_rollback_status(dir: &Path, snapshot: &GeoBundleSnapshot) -> BundleRollbackOutcome {
    if verify_snapshot_restored(dir, snapshot).is_ok() {
        BundleRollbackOutcome::RestoredVerified
    } else {
        let mismatches = count_snapshot_mismatches(dir, snapshot).max(1);
        BundleRollbackOutcome::RestoreFailed {
            remaining_mismatches: mismatches,
        }
    }
}

pub fn commit_geo_bundle(
    dir: &Path,
    files: &[(String, Vec<u8>); 3],
    provenance: &GeoProvenance,
    hooks: &dyn GeoCommitHooks,
) -> Result<(), GeoCommitFailure> {
    let snapshot = GeoBundleSnapshot::capture(dir).map_err(|cause| GeoCommitFailure {
        cause,
        rollback: BundleRollbackOutcome::Untouched,
    })?;
    commit_geo_bundle_with_snapshot(dir, files, provenance, hooks, &snapshot)
}

pub fn commit_geo_bundle_with_snapshot(
    dir: &Path,
    files: &[(String, Vec<u8>); 3],
    provenance: &GeoProvenance,
    hooks: &dyn GeoCommitHooks,
    snapshot: &GeoBundleSnapshot,
) -> Result<(), GeoCommitFailure> {
    if let Err(cause) = validate_bundle_input(files, provenance).and_then(|()| {
        if let Ok(meta) = fs::symlink_metadata(dir)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Err(GeoError::io(
                "geo target dir is symlink or non-dir",
                io::Error::new(io::ErrorKind::InvalidInput, "invalid target dir"),
            ));
        }
        Ok(())
    }) {
        return Err(GeoCommitFailure {
            cause,
            rollback: BundleRollbackOutcome::Untouched,
        });
    }

    let prov_bytes = provenance
        .to_json_bytes()
        .map_err(|cause| GeoCommitFailure {
            cause,
            rollback: BundleRollbackOutcome::Untouched,
        })?;
    let mut staged: Vec<PathBuf> = Vec::with_capacity(3);
    let mut guards: Vec<TempGuard> = Vec::with_capacity(3);
    let mut prov_staged: Option<(PathBuf, TempGuard)> = None;

    let stage_all = (|| -> Result<(), GeoError> {
        for (name, bytes) in files.iter() {
            let target = dir.join(name);
            let (tmp, guard) = write_temp_sibling(&target, bytes, hooks)?;
            staged.push(tmp);
            guards.push(guard);
        }
        prov_staged = Some(write_temp_sibling(
            &dir.join(GEO_PROVENANCE_FILE),
            &prov_bytes,
            hooks,
        )?);
        Ok(())
    })();
    if let Err(cause) = stage_all {
        for tmp in &staged {
            let _ = fs::remove_file(tmp);
        }
        return Err(GeoCommitFailure {
            cause,
            rollback: BundleRollbackOutcome::Untouched,
        });
    }

    for i in 0..3 {
        let rename_result = hooks.before_rename(i).and_then(|()| {
            retry_on_sharing(|| fs::rename(&staged[i], dir.join(GEO_FILE_NAMES[i])))
                .map_err(|e| GeoError::io("commit geo bundle rename", e))
        });
        if let Err(cause) = rename_result {
            return Err(rollback_or_report(dir, snapshot, hooks, i, cause));
        }
        guards[i].forget(&staged[i]);
    }

    let prov_index = 3;
    let prov_result = hooks.before_rename(prov_index).and_then(|()| {
        let (prov_tmp, mut prov_guard) = prov_staged
            .take()
            .ok_or(GeoError::InvalidProvenance("missing staged provenance"))?;
        let res = retry_on_sharing(|| fs::rename(&prov_tmp, dir.join(GEO_PROVENANCE_FILE)))
            .map_err(|e| GeoError::io("commit geo provenance rename", e));
        if res.is_ok() {
            prov_guard.forget(&prov_tmp);
        }
        res
    });
    if let Err(cause) = prov_result {
        return Err(rollback_or_report(dir, snapshot, hooks, 3, cause));
    }

    Ok(())
}

fn rollback_or_report(
    dir: &Path,
    snapshot: &GeoBundleSnapshot,
    hooks: &dyn GeoCommitHooks,
    committed_files: usize,
    cause: GeoError,
) -> GeoCommitFailure {
    let _ = hooks
        .before_rollback()
        .and_then(|()| restore_snapshot_inner(dir, snapshot, hooks, committed_files, true));
    GeoCommitFailure {
        cause,
        rollback: snapshot_rollback_status(dir, snapshot),
    }
}

pub fn write_provenance_sidecar(
    dir: &Path,
    provenance: &GeoProvenance,
    hooks: &dyn GeoCommitHooks,
) -> Result<(), GeoError> {
    let bytes = provenance.to_json_bytes()?;
    replace_one_atomic(&dir.join(GEO_PROVENANCE_FILE), &bytes, hooks)
}

/// Restores prior bundle bytes (running `before_rollback` hook first) and classifies rollback
/// purely by byte-for-byte verification, then optionally runs a verified core recovery restart.
/// `restart_fn` must return `true` only when restart succeeded AND core is verified Running.
pub async fn rollback_bundle_and_recover_core<F, Fut>(
    dir: &Path,
    snapshot: &Arc<GeoBundleSnapshot>,
    hooks: Arc<dyn GeoCommitHooks>,
    restart_after: bool,
    restart_fn: F,
) -> (BundleRollbackOutcome, CoreRecoveryOutcome)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = bool>,
{
    let rb_dir = dir.to_path_buf();
    let rb_snapshot = snapshot.clone();
    let rb_hooks = hooks;
    let rollback = match tokio::task::spawn_blocking(move || {
        let _ = restore_geo_bundle(&rb_dir, &rb_snapshot, rb_hooks.as_ref());
        snapshot_rollback_status(&rb_dir, &rb_snapshot)
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => snapshot_rollback_status(dir, snapshot),
    };
    let recovery = if restart_after {
        if restart_fn().await {
            CoreRecoveryOutcome::RestartVerified
        } else {
            CoreRecoveryOutcome::RestartFailed
        }
    } else {
        CoreRecoveryOutcome::NotRequired
    };
    (rollback, recovery)
}

pub struct GeoLocalApplyRequest {
    pub expected_core_generation: Option<String>,
    pub files: [(String, Vec<u8>); 3],
    pub provenance: GeoProvenance,
    pub hooks: Arc<dyn GeoCommitHooks>,
}

impl GeoLocalApplyRequest {
    pub fn new(
        expected_core_generation: Option<String>,
        files: [(String, Vec<u8>); 3],
        provenance: GeoProvenance,
    ) -> Self {
        Self {
            expected_core_generation,
            files,
            provenance,
            hooks: Arc::new(NoopGeoHooks),
        }
    }

    pub fn with_hooks(mut self, hooks: Arc<dyn GeoCommitHooks>) -> Self {
        self.hooks = hooks;
        self
    }
}

impl std::fmt::Debug for GeoLocalApplyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoLocalApplyRequest")
            .field("expected_core_generation", &self.expected_core_generation)
            .field("commit_sha", &self.provenance.commit_sha)
            .field("files", &self.files.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoLocalBundleReport {
    pub commit_sha: String,
    pub updated: bool,
    pub core_reloaded: bool,
    pub core_running: bool,
    pub already_current: bool,
    pub core_generation: Option<String>,
    pub message: String,
}
