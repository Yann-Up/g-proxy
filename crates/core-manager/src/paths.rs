use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::StoreError;

pub const GPUI_PROXY_HOME_ENV: &str = "GPUI_PROXY_HOME";

pub(crate) fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

pub(crate) fn canonical_or_absolute(path: &Path) -> io::Result<PathBuf> {
    match std::fs::canonicalize(path) {
        Ok(canonical) => Ok(strip_verbatim_prefix(&canonical)),
        Err(_) => absolute_path(path),
    }
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    root: PathBuf,
}

impl AppPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let root = absolute_path(&root).unwrap_or(root);
        Self { root }
    }

    pub fn from_env() -> Result<Self, StoreError> {
        let root = std::env::var_os(GPUI_PROXY_HOME_ENV)
            .filter(|value| !value.is_empty())
            .ok_or(StoreError::MissingHomeEnv)?;
        Ok(Self::new(root))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn profiles_json(&self) -> PathBuf {
        self.root.join("profiles.json")
    }

    pub fn profiles_dir(&self) -> PathBuf {
        self.root.join("profiles")
    }

    pub fn profile_dir(&self, profile_id: &str) -> Result<PathBuf, StoreError> {
        validate_id(profile_id, "profile")?;
        Ok(self.profiles_dir().join(profile_id))
    }

    pub fn revisions_dir(&self, profile_id: &str) -> Result<PathBuf, StoreError> {
        Ok(self.profile_dir(profile_id)?.join("revisions"))
    }

    pub fn revision_yaml(&self, profile_id: &str, revision: &str) -> Result<PathBuf, StoreError> {
        validate_id(revision, "source revision")?;
        Ok(self
            .revisions_dir(profile_id)?
            .join(format!("{revision}.yaml")))
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.root.join("staging")
    }

    pub fn settings_json(&self) -> PathBuf {
        self.root.join("settings.json")
    }

    pub fn merge_yaml(&self, profile_id: &str) -> Result<PathBuf, StoreError> {
        Ok(self.profile_dir(profile_id)?.join("merge.yaml"))
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.root.join("runtime")
    }

    pub fn candidates_dir(&self) -> PathBuf {
        self.runtime_dir().join("candidates")
    }

    pub fn generations_dir(&self) -> PathBuf {
        self.runtime_dir().join("generations")
    }

    pub fn runtime_state_json(&self) -> PathBuf {
        self.runtime_dir().join("state.json")
    }

    pub fn candidate_yaml(&self, candidate_id: &str) -> Result<PathBuf, StoreError> {
        validate_id(candidate_id, "candidate")?;
        Ok(self.candidates_dir().join(format!("{candidate_id}.yaml")))
    }

    pub fn generation_yaml(&self, config_generation: &str) -> Result<PathBuf, StoreError> {
        validate_id(config_generation, "config generation")?;
        Ok(self
            .generations_dir()
            .join(format!("{config_generation}.yaml")))
    }

    pub fn core_data_dir(&self) -> PathBuf {
        self.root.join("core")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }
}

pub fn validate_id(value: &str, kind: &'static str) -> Result<(), StoreError> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(StoreError::InvalidId { kind })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_ids() {
        for bad in ["", ".", "..", "a/b", "a\\b", "a:b", "a b", "%2e%2e"] {
            assert!(validate_id(bad, "profile").is_err(), "accepted {bad:?}");
        }
        assert!(validate_id("550e8400-e29b-41d4-a716-446655440000", "profile").is_ok());
        assert!(validate_id("rev_1-2", "source revision").is_ok());
    }

    #[test]
    fn relative_root_is_absolutized_and_normalized() {
        let paths = AppPaths::new("rel-home-root/./a/../b");
        assert!(paths.root().is_absolute());
        assert!(
            !paths
                .root()
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        );
        let expected = absolute_path(Path::new("rel-home-root/b")).unwrap();
        assert_eq!(paths.root(), expected.as_path());
        assert!(paths.core_data_dir().starts_with(paths.root()));
        assert!(paths.generations_dir().starts_with(paths.root()));
    }

    #[test]
    fn canonical_or_absolute_handles_existing_and_missing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let canonical = canonical_or_absolute(dir.path()).unwrap();
        assert!(canonical.is_absolute());
        assert!(!canonical.as_os_str().to_string_lossy().starts_with(r"\\?\"));
        assert_eq!(
            canonical,
            strip_verbatim_prefix(&std::fs::canonicalize(dir.path()).unwrap())
        );

        let missing = dir.path().join("not-yet-created").join("sub");
        let resolved_missing = canonical_or_absolute(&missing).unwrap();
        assert!(resolved_missing.is_absolute());
        assert_eq!(resolved_missing, missing);
    }
}
