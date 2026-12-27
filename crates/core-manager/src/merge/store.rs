use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::atomic_write::{atomic_write_bytes, atomic_write_bytes_checked};
use crate::error::{ConfigError, StoreError};
use crate::paths::{AppPaths, canonical_or_absolute};
use crate::subscription::{ParseLimits, check_value_bounds};
use crate::transaction::write_new_immutable;

use super::{parse_yaml_mapping, sha256_hex};

pub const MAX_MERGE_YAML_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum MergeTarget {
    Global,
    Profile { profile_id: String },
}

impl MergeTarget {
    pub fn profile(&self) -> Option<&str> {
        match self {
            Self::Global => None,
            Self::Profile { profile_id } => Some(profile_id.as_str()),
        }
    }

    pub fn merge_path(&self, paths: &AppPaths) -> Result<PathBuf, StoreError> {
        match self {
            Self::Global => Ok(paths.global_merge_yaml()),
            Self::Profile { profile_id } => paths.merge_yaml(profile_id),
        }
    }

    pub fn directory(&self, paths: &AppPaths) -> Result<PathBuf, StoreError> {
        match self {
            Self::Global => Ok(paths.root().to_path_buf()),
            Self::Profile { profile_id } => paths.profile_dir(profile_id),
        }
    }
}

pub fn merge_parse_limits() -> ParseLimits {
    ParseLimits {
        max_input_bytes: MAX_MERGE_YAML_BYTES,
        max_normalized_bytes: MAX_MERGE_YAML_BYTES,
        ..ParseLimits::default()
    }
}

pub fn validate_merge_syntax(text: &str) -> Result<Option<serde_norway::Value>, ConfigError> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    let limits = merge_parse_limits();
    let value = parse_yaml_mapping(text, "merge", &limits)?;
    check_value_bounds(&value, limits.max_yaml_depth, limits.max_yaml_nodes)?;
    super::apply_merge_layer(&crate::subscription::direct_only_template(), &value)?;
    Ok(Some(value))
}

pub(crate) fn combined_merge_hash(global: Option<&str>, profile: Option<&str>) -> Option<String> {
    let global = global.filter(|s| !s.trim().is_empty());
    let profile = profile.filter(|s| !s.trim().is_empty());
    match (global, profile) {
        (None, None) => None,
        (None, Some(single)) => Some(sha256_hex(single.as_bytes())),
        (global_text, profile_text) => {
            let mut input = Vec::new();
            for part in [global_text, profile_text] {
                match part {
                    Some(text) => {
                        input.extend_from_slice(b"SOME:");
                        input.extend_from_slice((text.len() as u64).to_le_bytes().as_slice());
                        input.extend_from_slice(text.as_bytes());
                    }
                    None => input.extend_from_slice(b"NONE:"),
                }
            }
            Some(sha256_hex(&input))
        }
    }
}

fn invalid_path_io(path: &Path, kind: io::ErrorKind, msg: &'static str) -> StoreError {
    StoreError::io("validate merge path", path, io::Error::new(kind, msg))
}

fn check_regular_non_symlink(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(invalid_path_io(
            path,
            io::ErrorKind::InvalidInput,
            "merge path must not be a symbolic link",
        )),
        Ok(meta) if !meta.is_file() => Err(invalid_path_io(
            path,
            io::ErrorKind::InvalidInput,
            "merge path is not a regular file",
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::io("inspect merge file", path, err)),
    }
}

fn verify_parent_containment(parent: &Path, root: &Path) -> Result<(), StoreError> {
    let root_canon = canonical_or_absolute(root)
        .map_err(|e| StoreError::io("canonicalize app home", root, e))?;
    let parent_canon = canonical_or_absolute(parent)
        .map_err(|e| StoreError::io("canonicalize merge directory", parent, e))?;
    if !parent_canon.starts_with(&root_canon) {
        return Err(invalid_path_io(
            parent,
            io::ErrorKind::InvalidInput,
            "merge directory escapes application home",
        ));
    }
    Ok(())
}

pub fn ensure_merge_directory(
    paths: &AppPaths,
    target: &MergeTarget,
) -> Result<PathBuf, StoreError> {
    let dir = target.directory(paths)?;
    fs::create_dir_all(&dir).map_err(|e| StoreError::io("create merge directory", &dir, e))?;
    verify_parent_containment(&dir, paths.root())?;
    let file_path = target.merge_path(paths)?;
    check_regular_non_symlink(&file_path)?;
    Ok(dir)
}

pub fn read_merge_file(
    paths: &AppPaths,
    target: &MergeTarget,
) -> Result<Option<String>, StoreError> {
    let path = target.merge_path(paths)?;
    check_regular_non_symlink(&path)?;
    if !path.exists() {
        return Ok(None);
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    verify_parent_containment(parent, paths.root())?;

    let mut file = File::open(&path).map_err(|e| StoreError::io("open merge file", &path, e))?;
    let len = file
        .metadata()
        .map_err(|e| StoreError::io("stat merge file", &path, e))?
        .len();
    if len > MAX_MERGE_YAML_BYTES as u64 {
        return Err(StoreError::io(
            "read merge file",
            &path,
            io::Error::new(io::ErrorKind::InvalidData, "merge file exceeds byte limit"),
        ));
    }
    let mut buf = Vec::with_capacity((len as usize).min(MAX_MERGE_YAML_BYTES));
    file.by_ref()
        .take((MAX_MERGE_YAML_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| StoreError::io("read merge file", &path, e))?;
    if buf.len() > MAX_MERGE_YAML_BYTES {
        return Err(StoreError::io(
            "read merge file",
            &path,
            io::Error::new(io::ErrorKind::InvalidData, "merge file exceeds byte limit"),
        ));
    }
    String::from_utf8(buf).map(Some).map_err(|_| {
        StoreError::io(
            "decode merge file as UTF-8",
            &path,
            io::Error::new(io::ErrorKind::InvalidData, "merge file is not valid UTF-8"),
        )
    })
}

pub fn write_merge_file_atomic(
    paths: &AppPaths,
    target: &MergeTarget,
    content: &str,
) -> Result<(), StoreError> {
    if content.len() > MAX_MERGE_YAML_BYTES {
        return Err(StoreError::io(
            "write merge file",
            target.merge_path(paths)?,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "merge content exceeds byte limit",
            ),
        ));
    }
    let path = target.merge_path(paths)?;
    ensure_merge_directory(paths, target)?;
    atomic_write_bytes(&path, content.as_bytes())
        .map_err(|e| StoreError::io("write merge file atomically", &path, e))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeWriteCondition {
    Unconditional,
    ExpectedSha256(String),
    ExpectedAbsent,
}

pub fn is_merge_external_conflict(err: &StoreError) -> bool {
    matches!(
        err,
        StoreError::Io { source, .. } if source.kind() == io::ErrorKind::AlreadyExists
    )
}

fn read_merge_text_bounded_io(path: &Path) -> io::Result<Option<String>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "merge path is not a regular file",
        ));
    }
    if meta.len() > MAX_MERGE_YAML_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "merge file exceeds byte limit",
        ));
    }
    let mut file = File::open(path)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_MERGE_YAML_BYTES));
    file.by_ref()
        .take((MAX_MERGE_YAML_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_MERGE_YAML_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "merge file exceeds byte limit",
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "merge file is not valid UTF-8"))
}

pub fn write_merge_file_conditional(
    paths: &AppPaths,
    target: &MergeTarget,
    content: &str,
    condition: MergeWriteCondition,
) -> Result<(), StoreError> {
    write_merge_file_conditional_with_hook(paths, target, content, condition, || Ok(()))
}

/// Conditional persistence guard. Hash-checked replacement re-reads the bounded current content and
/// compares sha256 after the new temp file is flushed, immediately before the atomic rename inside a
/// single synchronous blocking closure. Expected-absent creation uses atomic no-clobber commit
/// (rename without replacement on Windows), so an external file created at any point before commit
/// survives and yields `AlreadyExists`.
/// Non-cooperating external editors share no cross-process mutex, so a tiny syscall window remains
/// between the final hash read and rename for hash-checked replace; expected-absent creation uses
/// an OS-atomic no-clobber commit, and all AppActor merge saves are serialized.
pub fn write_merge_file_conditional_with_hook<F>(
    paths: &AppPaths,
    target: &MergeTarget,
    content: &str,
    condition: MergeWriteCondition,
    before_guard: F,
) -> Result<(), StoreError>
where
    F: FnOnce() -> io::Result<()>,
{
    if content.len() > MAX_MERGE_YAML_BYTES {
        return Err(StoreError::io(
            "write merge file",
            target.merge_path(paths)?,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "merge content exceeds byte limit",
            ),
        ));
    }
    let path = target.merge_path(paths)?;
    ensure_merge_directory(paths, target)?;

    match condition {
        MergeWriteCondition::Unconditional => {
            before_guard()
                .map_err(|e| StoreError::io("merge write precondition hook", &path, e))?;
            atomic_write_bytes(&path, content.as_bytes())
                .map_err(|e| StoreError::io("write merge file atomically", &path, e))
        }
        MergeWriteCondition::ExpectedSha256(expected_sha) => {
            let guard_path = path.clone();
            atomic_write_bytes_checked(&path, content.as_bytes(), move || {
                before_guard()?;
                let current = read_merge_text_bounded_io(&guard_path)?;
                let current_sha = current.as_deref().map(|text| sha256_hex(text.as_bytes()));
                if current_sha.as_deref() != Some(expected_sha.as_str()) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "merge file content changed before atomic replacement",
                    ));
                }
                Ok(())
            })
            .map_err(|e| StoreError::io("conditional write merge file atomically", &path, e))
        }
        MergeWriteCondition::ExpectedAbsent => {
            before_guard()
                .map_err(|e| StoreError::io("merge create precondition hook", &path, e))?;
            write_new_immutable(&path, content.as_bytes())
                .map_err(|e| StoreError::io("create merge file atomically if absent", &path, e))
        }
    }
}

pub fn remove_merge_file_if_exists(
    paths: &AppPaths,
    target: &MergeTarget,
) -> Result<(), StoreError> {
    let path = target.merge_path(paths)?;
    check_regular_non_symlink(&path)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::io("remove merge file", &path, err)),
    }
}
