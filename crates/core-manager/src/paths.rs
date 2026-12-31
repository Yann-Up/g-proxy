use std::io;
use std::path::{Path, PathBuf};

use crate::error::StoreError;

pub const GPUI_PROXY_HOME_ENV: &str = "GPUI_PROXY_HOME";

pub(crate) fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    std::path::absolute(path)
}

pub fn canonical_or_absolute(path: &Path) -> io::Result<PathBuf> {
    match std::fs::canonicalize(path) {
        Ok(canonical) => Ok(strip_verbatim_prefix(&canonical)),
        Err(_) => absolute_path(path),
    }
}

#[cfg(windows)]
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let verbatim: Vec<u16> = r"\\?\".encode_utf16().collect();
    let verbatim_unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
    if wide.starts_with(&verbatim_unc) {
        let mut out = vec![u16::from(b'\\'), u16::from(b'\\')];
        out.extend_from_slice(&wide[verbatim_unc.len()..]);
        PathBuf::from(OsString::from_wide(&out))
    } else if wide.starts_with(&verbatim) {
        PathBuf::from(OsString::from_wide(&wide[verbatim.len()..]))
    } else {
        path.to_path_buf()
    }
}

#[cfg(not(windows))]
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    root: PathBuf,
    core_dir: PathBuf,
}

impl AppPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let root = absolute_path(&root).unwrap_or(root);
        let core_dir = root.join("core");
        Self { root, core_dir }
    }

    pub fn with_core_dir(mut self, core_dir: impl Into<PathBuf>) -> Self {
        let core_dir = core_dir.into();
        self.core_dir = absolute_path(&core_dir).unwrap_or(core_dir);
        self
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

    pub fn app_update_staging_dir(&self) -> PathBuf {
        self.staging_dir().join("app-update")
    }

    pub fn settings_json(&self) -> PathBuf {
        self.root.join("settings.json")
    }

    pub fn merge_yaml(&self, profile_id: &str) -> Result<PathBuf, StoreError> {
        Ok(self.profile_dir(profile_id)?.join("merge.yaml"))
    }

    pub fn global_merge_yaml(&self) -> PathBuf {
        self.root.join("global-merge.yaml")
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

    pub fn agent_status_json(&self) -> PathBuf {
        self.runtime_dir().join("agent-status.json")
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
        self.core_dir.clone()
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
        use std::path::Component;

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
    fn with_core_dir_overrides_core_location_independently_of_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("user-data");
        let custom_core = tmp.path().join("install").join("core");
        let paths = AppPaths::new(&root).with_core_dir(&custom_core);
        assert_eq!(paths.root(), absolute_path(&root).unwrap().as_path());
        assert_eq!(paths.core_data_dir(), custom_core.as_path());
        assert_eq!(
            AppPaths::new(&root).core_data_dir(),
            root.join("core").as_path()
        );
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

    #[cfg(windows)]
    #[test]
    fn drive_relative_roots_become_absolute() {
        use std::path::Component;

        for input in ["C:foo", r"C:..\foo", r"C:.\sub\..\bar", "C:"] {
            assert!(Path::new(input).is_relative());
            let paths = AppPaths::new(input);
            assert!(
                paths.root().is_absolute() && paths.root().has_root(),
                "drive-relative input {input:?} left root {:?}",
                paths.root()
            );
            assert!(
                !paths
                    .root()
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            );
            assert_eq!(
                paths.root(),
                std::path::absolute(Path::new(input)).unwrap().as_path()
            );
            assert!(paths.core_data_dir().is_absolute());
            assert!(paths.generations_dir().is_absolute());
        }
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_prefix_stripping_preserves_unpaired_surrogates() {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let name_units: Vec<u16> = "item-"
            .encode_utf16()
            .chain([0xD800, u16::from(b'-'), 0xDFFF])
            .collect();
        let disk_verbatim: Vec<u16> = r"\\?\C:\data\"
            .encode_utf16()
            .chain(name_units.iter().copied())
            .collect();
        let disk_expected: Vec<u16> = r"C:\data\"
            .encode_utf16()
            .chain(name_units.iter().copied())
            .collect();
        let disk_os = OsString::from_wide(&disk_verbatim);
        let stripped_disk = strip_verbatim_prefix(Path::new(&disk_os));
        assert_eq!(
            stripped_disk.as_os_str().encode_wide().collect::<Vec<_>>(),
            disk_expected
        );

        let unc_verbatim: Vec<u16> = r"\\?\UNC\server\share\"
            .encode_utf16()
            .chain(name_units.iter().copied())
            .collect();
        let unc_expected: Vec<u16> = r"\\server\share\"
            .encode_utf16()
            .chain(name_units.iter().copied())
            .collect();
        let unc_os = OsString::from_wide(&unc_verbatim);
        let stripped_unc = strip_verbatim_prefix(Path::new(&unc_os));
        assert_eq!(
            stripped_unc.as_os_str().encode_wide().collect::<Vec<_>>(),
            unc_expected
        );
    }

    #[cfg(windows)]
    #[test]
    fn canonical_or_absolute_preserves_non_unicode_filesystem_paths() {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let temp = tempfile::tempdir().unwrap();
        let name_units: Vec<u16> = "core-"
            .encode_utf16()
            .chain([0xD800u16])
            .chain("home".encode_utf16())
            .collect();
        let dir_name = OsString::from_wide(&name_units);
        let non_unicode_dir = temp.path().join(&dir_name);
        std::fs::create_dir_all(&non_unicode_dir).unwrap();
        let non_unicode_file = non_unicode_dir.join("config.yaml");
        std::fs::write(&non_unicode_file, b"mode: rule\n").unwrap();

        for target in [&non_unicode_dir, &non_unicode_file] {
            assert!(
                target.exists(),
                "probe path must exist before canonicalization"
            );
            let resolved = canonical_or_absolute(target).unwrap();
            assert!(resolved.is_absolute());
            if target.is_dir() {
                assert!(resolved.is_dir());
            } else {
                assert!(resolved.is_file());
            }
            let wide: Vec<u16> = resolved.as_os_str().encode_wide().collect();
            let verbatim: Vec<u16> = r"\\?\".encode_utf16().collect();
            assert!(!wide.starts_with(&verbatim), "verbatim prefix not stripped");
        }

        let resolved_dir = canonical_or_absolute(&non_unicode_dir).unwrap();
        let resolved_units: Vec<u16> = resolved_dir.as_os_str().encode_wide().collect();
        assert!(
            resolved_units.ends_with(&name_units),
            "non-Unicode filename code units changed: {resolved_units:x?}"
        );
        assert!(!resolved_units.contains(&0xFFFD));
    }
}
