use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::atomic_write::{atomic_write_bytes_with_backup, backup_path};
use crate::error::StoreError;
use crate::paths::AppPaths;

pub const SETTINGS_VERSION: u32 = 2;
pub const DEFAULT_MIXED_PORT: u16 = 7890;
pub const DEFAULT_CONTROLLER_PORT: u16 = 19090;
pub const DEFAULT_TEST_URL: &str = "http://www.gstatic.com/generate_204";
pub const DEFAULT_TEST_TIMEOUT_MS: u32 = 5000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreSettingsSnapshot {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub allow_lan: bool,
    pub mode: String,
    pub log_level: String,
}

impl Default for CoreSettingsSnapshot {
    fn default() -> Self {
        Self {
            mixed_port: DEFAULT_MIXED_PORT,
            controller_port: DEFAULT_CONTROLLER_PORT,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
        }
    }
}

impl CoreSettingsSnapshot {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.mixed_port < 1024 {
            return Err("mixed_port must be between 1024 and 65535");
        }
        if self.controller_port < 1024 {
            return Err("controller_port must be between 1024 and 65535");
        }
        if self.mixed_port == self.controller_port {
            return Err("mixed_port and controller_port must differ");
        }
        if !matches!(self.mode.as_str(), "rule" | "global" | "direct") {
            return Err("mode must be rule, global, or direct");
        }
        if !matches!(
            self.log_level.as_str(),
            "silent" | "error" | "warning" | "info" | "debug"
        ) {
            return Err("log_level must be silent, error, warning, info, or debug");
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub version: u32,
    pub mixed_port: u16,
    pub controller_port: u16,
    pub controller_secret: String,
    pub allow_lan: bool,
    pub mode: String,
    pub log_level: String,
    pub system_proxy_enabled: bool,
    pub test_url: String,
    pub test_timeout_ms: u32,
    pub custom_core_path: Option<PathBuf>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            version: SETTINGS_VERSION,
            mixed_port: DEFAULT_MIXED_PORT,
            controller_port: DEFAULT_CONTROLLER_PORT,
            controller_secret: generate_local_secret(),
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
            system_proxy_enabled: false,
            test_url: DEFAULT_TEST_URL.to_string(),
            test_timeout_ms: DEFAULT_TEST_TIMEOUT_MS,
            custom_core_path: None,
            extra: Map::new(),
        }
    }
}

impl fmt::Debug for AppSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppSettings")
            .field("version", &self.version)
            .field("mixed_port", &self.mixed_port)
            .field("controller_port", &self.controller_port)
            .field("controller_secret", &"<redacted>")
            .field("allow_lan", &self.allow_lan)
            .field("mode", &self.mode)
            .field("log_level", &self.log_level)
            .field("system_proxy_enabled", &self.system_proxy_enabled)
            .field("custom_core_path", &self.custom_core_path)
            .finish()
    }
}

impl AppSettings {
    pub fn core_settings_snapshot(&self) -> CoreSettingsSnapshot {
        CoreSettingsSnapshot {
            mixed_port: self.mixed_port,
            controller_port: self.controller_port,
            allow_lan: self.allow_lan,
            mode: self.mode.clone(),
            log_level: self.log_level.clone(),
        }
    }

    pub fn apply_core_settings_snapshot(&mut self, snapshot: &CoreSettingsSnapshot) {
        self.mixed_port = snapshot.mixed_port;
        self.controller_port = snapshot.controller_port;
        self.allow_lan = snapshot.allow_lan;
        self.mode = snapshot.mode.clone();
        self.log_level = snapshot.log_level.clone();
    }

    pub fn secret_is_valid(&self) -> bool {
        self.controller_secret.len() == 64
            && self
                .controller_secret
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }
}

pub fn generate_local_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    crate::profile::hex_lower(&bytes)
}

#[derive(Clone)]
pub struct SettingsStore {
    paths: AppPaths,
    write_lock: Arc<Mutex<()>>,
}

impl fmt::Debug for SettingsStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsStore")
            .field("root", &self.paths.root())
            .finish()
    }
}

impl SettingsStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            paths: AppPaths::new(root),
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn from_paths(paths: AppPaths) -> Self {
        Self {
            paths,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn load(&self) -> Result<AppSettings, StoreError> {
        let main_path = self.paths.settings_json();
        if let Ok(bytes) = fs::read(&main_path)
            && let Ok(mut settings) = serde_json::from_slice::<AppSettings>(&bytes)
        {
            if !settings.secret_is_valid() {
                settings.controller_secret = generate_local_secret();
                self.save(&settings)?;
            }
            return Ok(settings);
        }
        let bak = backup_path(&main_path);
        if let Ok(bytes) = fs::read(&bak)
            && let Ok(mut settings) = serde_json::from_slice::<AppSettings>(&bytes)
        {
            if !settings.secret_is_valid() {
                settings.controller_secret = generate_local_secret();
            }
            self.save(&settings)?;
            return Ok(settings);
        }
        let settings = AppSettings::default();
        self.save(&settings)?;
        Ok(settings)
    }

    pub fn save(&self, settings: &AppSettings) -> Result<(), StoreError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let target = self.paths.settings_json();
        let mut bytes = serde_json::to_vec_pretty(settings).map_err(StoreError::SerializeJson)?;
        bytes.push(b'\n');
        let previous = fs::read(&target).ok();
        atomic_write_bytes_with_backup(&target, &bytes, previous.as_deref())
            .map_err(|e| StoreError::io("write settings.json", &target, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_is_64_hex_and_unique_and_settings_round_trip() {
        let a = generate_local_secret();
        let b = generate_local_secret();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );

        let dir = tempfile::tempdir().unwrap();
        let store = SettingsStore::new(dir.path());
        let loaded = store.load().unwrap();
        assert!(loaded.secret_is_valid());
        assert_eq!(loaded.mixed_port, 7890);
        assert_eq!(loaded.controller_port, 19090);
        let dbg = format!("{loaded:?}");
        assert!(!dbg.contains(&loaded.controller_secret));

        let mut updated = loaded.clone();
        updated.mixed_port = 7895;
        updated.extra.insert("custom_pref".into(), Value::from(42));
        store.save(&updated).unwrap();
        let reloaded = store.load().unwrap();
        assert_eq!(reloaded.mixed_port, 7895);
        assert_eq!(reloaded.controller_secret, loaded.controller_secret);
        assert_eq!(reloaded.extra.get("custom_pref"), Some(&Value::from(42)));
    }

    #[test]
    fn snapshot_validation_bounds() {
        let mut snap = CoreSettingsSnapshot::default();
        assert!(snap.validate().is_ok());
        snap.mixed_port = 80;
        assert!(snap.validate().is_err());
        snap.mixed_port = 19090;
        assert!(snap.validate().is_err());
        snap.mixed_port = 7890;
        snap.mode = "invalid".into();
        assert!(snap.validate().is_err());
    }
}
