use std::path::{Path, PathBuf};

use crate::error::StoreError;

pub const GPUI_PROXY_HOME_ENV: &str = "GPUI_PROXY_HOME";

#[derive(Debug, Clone)]
pub struct AppPaths {
    root: PathBuf,
}

impl AppPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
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
}
