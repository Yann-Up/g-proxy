use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::StoreError;
use crate::link_parse::SkippedEntry;
use crate::metadata::{SubscriptionMetadata, UserInfo};
use crate::normalize::{NormalizedSubscription, SourceFormat};
use core_manager::atomic_write::{BackedJsonStore, BackedLoad, atomic_write_bytes};
use core_manager::paths::{AppPaths, validate_id};

pub const PROFILES_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProfileKind {
    #[default]
    Remote,
    Local,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileEntry {
    pub id: String,
    pub name: String,
    pub kind: ProfileKind,
    pub url: Option<String>,
    pub active_revision: Option<String>,
    pub auto_update: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_hours: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_override_hours: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_interval_hours: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<UserInfo>,
}

impl Default for ProfileEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: ProfileKind::default(),
            url: None,
            active_revision: None,
            auto_update: true,
            interval_hours: None,
            interval_override_hours: None,
            header_interval_hours: None,
            last_updated_at: None,
            userinfo: None,
        }
    }
}

impl fmt::Debug for ProfileEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileEntry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("has_url", &self.url.is_some())
            .field("active_revision", &self.active_revision)
            .field("auto_update", &self.auto_update)
            .field("interval_hours", &self.interval_hours)
            .field("interval_override_hours", &self.interval_override_hours)
            .field("header_interval_hours", &self.header_interval_hours)
            .field("last_updated_at", &self.last_updated_at)
            .field("userinfo", &self.userinfo)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilesFile {
    pub version: u32,
    #[serde(default)]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub profiles: Vec<ProfileEntry>,
}

impl Default for ProfilesFile {
    fn default() -> Self {
        Self {
            version: PROFILES_VERSION,
            active_profile_id: None,
            profiles: Vec::new(),
        }
    }
}

struct SourceRevisionMeta<'a> {
    profile_id: &'a str,
    name_hint: &'a str,
    kind: ProfileKind,
    remote_url: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct StoredSourceRevision {
    pub profile_id: String,
    pub source_revision: String,
    pub path: PathBuf,
    pub content_sha256: String,
    pub format: SourceFormat,
    pub imported_count: usize,
    pub skipped: Vec<SkippedEntry>,
}

impl StoredSourceRevision {
    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }
}

#[derive(Debug, Clone)]
pub struct ProfileStore {
    paths: AppPaths,
    json: BackedJsonStore<ProfilesFile>,
}

impl ProfileStore {
    fn with_paths(paths: AppPaths) -> Self {
        let json = BackedJsonStore::new(
            paths.profiles_json(),
            |_| true,
            || StoreError::CorruptProfiles,
            "read profiles metadata",
        );
        Self { paths, json }
    }

    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_paths(AppPaths::new(root))
    }

    pub fn from_env() -> Result<Self, StoreError> {
        Ok(Self::with_paths(AppPaths::from_env()?))
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn load_profiles(&self) -> Result<ProfilesFile, StoreError> {
        let _guard = self.json.lock();
        self.load_profiles_locked()
    }

    fn load_profiles_locked(&self) -> Result<ProfilesFile, StoreError> {
        match self.json.load_locked()? {
            BackedLoad::Loaded(file) => Ok(file),
            BackedLoad::BothMissing => Ok(ProfilesFile::default()),
        }
    }

    pub fn find_profile(&self, profile_id: &str) -> Result<Option<ProfileEntry>, StoreError> {
        let profiles = self.load_profiles()?;
        Ok(profiles.profiles.into_iter().find(|p| p.id == profile_id))
    }

    pub fn ensure_profile(
        &self,
        profile_id: Option<&str>,
        name: &str,
        kind: ProfileKind,
    ) -> Result<ProfileEntry, StoreError> {
        if let Some(id) = profile_id {
            validate_id(id, "profile")?;
            if let Some(existing) = self.find_profile(id)? {
                return Ok(existing);
            }
        }
        let entry = ProfileEntry {
            id: profile_id
                .map(str::to_string)
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            name: name.to_string(),
            kind,
            ..ProfileEntry::default()
        };
        self.mutate_profiles(|file| {
            if let Some(existing) = file.profiles.iter().find(|p| p.id == entry.id) {
                return Ok(existing.clone());
            }
            file.profiles.push(entry.clone());
            Ok(entry)
        })
    }

    pub fn set_user_interval(
        &self,
        profile_id: &str,
        interval_hours: Option<u64>,
    ) -> Result<(), StoreError> {
        self.mutate_profiles(|file| {
            let entry = file
                .profiles
                .iter_mut()
                .find(|p| p.id == profile_id)
                .ok_or_else(|| StoreError::ProfileNotFound {
                    profile_id: profile_id.to_string(),
                })?;
            entry.interval_override_hours = interval_hours;
            entry.interval_hours = entry
                .interval_override_hours
                .or(entry.header_interval_hours);
            Ok(())
        })
    }

    pub fn delete_profile(&self, profile_id: &str) -> Result<(), StoreError> {
        self.mutate_profiles(|file| {
            let before = file.profiles.len();
            file.profiles.retain(|p| p.id != profile_id);
            if file.profiles.len() == before {
                return Err(StoreError::ProfileNotFound {
                    profile_id: profile_id.to_string(),
                });
            }
            if file.active_profile_id.as_deref() == Some(profile_id) {
                file.active_profile_id = None;
            }
            Ok(())
        })
    }

    pub fn set_auto_update(&self, profile_id: &str, auto_update: bool) -> Result<(), StoreError> {
        self.mutate_profiles(|file| {
            let entry = file
                .profiles
                .iter_mut()
                .find(|p| p.id == profile_id)
                .ok_or_else(|| StoreError::ProfileNotFound {
                    profile_id: profile_id.to_string(),
                })?;
            entry.auto_update = auto_update;
            Ok(())
        })
    }

    pub fn save_source_revision(
        &self,
        profile_id: &str,
        name_hint: &str,
        kind: ProfileKind,
        remote_url: Option<&str>,
        normalized: &NormalizedSubscription,
        metadata: &SubscriptionMetadata,
    ) -> Result<StoredSourceRevision, StoreError> {
        self.save_source_revision_inner(
            SourceRevisionMeta {
                profile_id,
                name_hint,
                kind,
                remote_url,
            },
            normalized,
            metadata,
            false,
        )
    }

    pub fn save_source_revision_if_present(
        &self,
        profile_id: &str,
        name_hint: &str,
        kind: ProfileKind,
        remote_url: Option<&str>,
        normalized: &NormalizedSubscription,
        metadata: &SubscriptionMetadata,
    ) -> Result<StoredSourceRevision, StoreError> {
        self.save_source_revision_inner(
            SourceRevisionMeta {
                profile_id,
                name_hint,
                kind,
                remote_url,
            },
            normalized,
            metadata,
            true,
        )
    }

    fn save_source_revision_inner(
        &self,
        meta: SourceRevisionMeta<'_>,
        normalized: &NormalizedSubscription,
        metadata: &SubscriptionMetadata,
        require_existing: bool,
    ) -> Result<StoredSourceRevision, StoreError> {
        validate_id(meta.profile_id, "profile")?;
        let revision = Uuid::new_v4().to_string();
        let revision_path = self.paths.revision_yaml(meta.profile_id, &revision)?;

        let mut digest = Sha256::new();
        digest.update(normalized.yaml().as_bytes());
        let content_sha256 = hex_lower(&digest.finalize());

        let _guard = self.json.lock();
        let mut file = self.load_profiles_locked()?;
        let before = file.clone();
        let entry_index = match file.profiles.iter().position(|p| p.id == meta.profile_id) {
            Some(idx) => {
                if require_existing && file.profiles[idx].kind != meta.kind {
                    return Err(StoreError::ProfileNotFound {
                        profile_id: meta.profile_id.to_string(),
                    });
                }
                idx
            }
            None if require_existing => {
                return Err(StoreError::ProfileNotFound {
                    profile_id: meta.profile_id.to_string(),
                });
            }
            None => {
                file.profiles.push(ProfileEntry {
                    id: meta.profile_id.to_string(),
                    name: meta.name_hint.to_string(),
                    kind: meta.kind,
                    ..ProfileEntry::default()
                });
                file.profiles.len() - 1
            }
        };

        atomic_write_bytes(&revision_path, normalized.yaml().as_bytes())
            .map_err(|e| StoreError::io("write source revision", &revision_path, e))?;

        let now = now_unix_seconds();
        let entry = &mut file.profiles[entry_index];
        match meta.kind {
            ProfileKind::Local => entry.url = None,
            ProfileKind::Remote => {
                if let Some(url) = meta.remote_url.filter(|u| !u.trim().is_empty()) {
                    entry.url = Some(url.to_string());
                }
            }
        }
        if let Some(preferred) = metadata.preferred_name() {
            if !preferred.trim().is_empty() {
                entry.name = preferred.trim().to_string();
            }
        } else if entry.name.trim().is_empty() {
            entry.name = meta.name_hint.to_string();
        }
        if let Some(info) = metadata.userinfo {
            entry.userinfo = Some(info);
        }
        if let Some(hours) = metadata.update_interval_hours {
            entry.header_interval_hours = Some(hours);
        }
        entry.interval_hours = entry
            .interval_override_hours
            .or(entry.header_interval_hours);
        entry.last_updated_at = Some(now);

        if let Err(err) = self.json.save_before_backup_locked(&file, &before) {
            let _ = fs::remove_file(&revision_path);
            return Err(err);
        }

        let skipped = normalized.skipped().to_vec();
        let imported_count = normalized.imported_count();
        Ok(StoredSourceRevision {
            profile_id: meta.profile_id.to_string(),
            source_revision: revision,
            path: revision_path,
            content_sha256,
            format: normalized.format(),
            imported_count,
            skipped,
        })
    }

    pub fn commit_active_revision(
        &self,
        profile_id: &str,
        source_revision: &str,
        make_active_profile: bool,
    ) -> Result<(), StoreError> {
        let revision_path = self.paths.revision_yaml(profile_id, source_revision)?;
        let bytes = fs::read(&revision_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                StoreError::RevisionNotFound {
                    profile_id: profile_id.to_string(),
                    revision: source_revision.to_string(),
                }
            } else {
                StoreError::io("read source revision", &revision_path, err)
            }
        })?;
        let text = std::str::from_utf8(&bytes).map_err(|_| StoreError::InvalidRevisionYaml)?;
        let value = core_manager::yaml_bounds::parse_yaml_value_bounded(
            text,
            &crate::normalize::ParseLimits::default(),
        )
        .map_err(|_| StoreError::InvalidRevisionYaml)?;
        if !value.is_mapping() {
            return Err(StoreError::InvalidRevisionYaml);
        }

        self.mutate_profiles(|file| {
            let entry = file
                .profiles
                .iter_mut()
                .find(|p| p.id == profile_id)
                .ok_or_else(|| StoreError::ProfileNotFound {
                    profile_id: profile_id.to_string(),
                })?;
            entry.active_revision = Some(source_revision.to_string());
            if make_active_profile {
                file.active_profile_id = Some(profile_id.to_string());
            }
            Ok(())
        })
    }

    /// Reconciles `profiles.json.active_profile_id` / `active_revision` with committed metadata,
    /// including clearing `active_profile_id` for committed direct/no-profile configurations.
    /// Returns whether the file was mutated.
    pub fn reconcile_active_profile(
        &self,
        profile_id: Option<&str>,
        source_revision: Option<&str>,
    ) -> Result<bool, StoreError> {
        match (profile_id, source_revision) {
            (Some(pid), Some(rev)) => {
                let current = self.load_profiles()?;
                let already = current.active_profile_id.as_deref() == Some(pid)
                    && current
                        .profiles
                        .iter()
                        .find(|p| p.id == pid)
                        .is_some_and(|p| p.active_revision.as_deref() == Some(rev));
                if already {
                    return Ok(false);
                }
                self.commit_active_revision(pid, rev, true)?;
                Ok(true)
            }
            (Some(pid), None) => {
                let current = self.load_profiles()?;
                if !current.profiles.iter().any(|p| p.id == pid) {
                    return Err(StoreError::ProfileNotFound {
                        profile_id: pid.to_string(),
                    });
                }
                if current.active_profile_id.as_deref() == Some(pid) {
                    return Ok(false);
                }
                self.mutate_profiles(|file| {
                    file.active_profile_id = Some(pid.to_string());
                    Ok(())
                })?;
                Ok(true)
            }
            (None, _) => {
                if self.load_profiles()?.active_profile_id.is_none() {
                    return Ok(false);
                }
                self.mutate_profiles(|file| {
                    file.active_profile_id = None;
                    Ok(())
                })?;
                Ok(true)
            }
        }
    }

    pub fn read_source_revision(
        &self,
        profile_id: &str,
        source_revision: &str,
    ) -> Result<String, StoreError> {
        let path = self.paths.revision_yaml(profile_id, source_revision)?;
        fs::read_to_string(&path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                StoreError::RevisionNotFound {
                    profile_id: profile_id.to_string(),
                    revision: source_revision.to_string(),
                }
            } else {
                StoreError::io("read source revision", &path, err)
            }
        })
    }

    pub fn active_source_yaml(
        &self,
        profile_id: &str,
    ) -> Result<Option<(String, String)>, StoreError> {
        let Some(entry) = self.find_profile(profile_id)? else {
            return Err(StoreError::ProfileNotFound {
                profile_id: profile_id.to_string(),
            });
        };
        match entry.active_revision {
            Some(rev) => {
                let yaml = self.read_source_revision(profile_id, &rev)?;
                Ok(Some((rev, yaml)))
            }
            None => Ok(None),
        }
    }

    fn mutate_profiles<T, F>(&self, mutate: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut ProfilesFile) -> Result<T, StoreError>,
    {
        let _guard = self.json.lock();
        let mut current = self.load_profiles_locked()?;
        let before = current.clone();
        let result = mutate(&mut current)?;
        self.json.save_before_backup_locked(&current, &before)?;
        Ok(result)
    }
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests;
