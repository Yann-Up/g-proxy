use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::atomic_write::{atomic_write_bytes, atomic_write_bytes_with_backup, backup_path};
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
        let main_state = read_settings_file(&main_path)?;
        if let SettingsReadState::Valid(settings) = main_state {
            return Ok(*settings);
        }

        let bak_path = backup_path(&main_path);
        let bak_state = read_settings_file(&bak_path)?;
        if let SettingsReadState::Valid(settings) = bak_state {
            let mut bytes =
                serde_json::to_vec_pretty(&settings).map_err(StoreError::SerializeJson)?;
            bytes.push(b'\n');
            atomic_write_bytes(&main_path, &bytes)
                .map_err(|e| StoreError::io("restore settings from .bak", &main_path, e))?;
            return Ok(*settings);
        }

        match (main_state, bak_state) {
            (SettingsReadState::Missing, SettingsReadState::Missing) => {
                let settings = AppSettings::default();
                self.save(&settings)?;
                Ok(settings)
            }
            _ => Err(StoreError::CorruptSettings),
        }
    }

    pub fn save(&self, settings: &AppSettings) -> Result<(), StoreError> {
        if !settings.secret_is_valid() {
            return Err(StoreError::InvalidSettingsData(
                "controller_secret must be 64 lowercase hex characters",
            ));
        }
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let target = self.paths.settings_json();
        let mut bytes = serde_json::to_vec_pretty(settings).map_err(StoreError::SerializeJson)?;
        bytes.push(b'\n');
        let previous = fs::read(&target).ok();
        let valid_previous = previous
            .as_deref()
            .filter(|bytes| parse_valid_settings(bytes).is_some());
        atomic_write_bytes_with_backup(&target, &bytes, valid_previous)
            .map_err(|e| StoreError::io("write settings.json", &target, e))
    }
}

#[derive(Debug)]
enum SettingsReadState {
    Missing,
    Valid(Box<AppSettings>),
    Corrupt,
}

fn parse_valid_settings(bytes: &[u8]) -> Option<AppSettings> {
    let settings: AppSettings = serde_json::from_slice(bytes).ok()?;
    settings.secret_is_valid().then_some(settings)
}

fn read_settings_file(path: &std::path::Path) -> Result<SettingsReadState, StoreError> {
    match fs::read(path) {
        Ok(bytes) => match parse_valid_settings(&bytes) {
            Some(settings) => Ok(SettingsReadState::Valid(Box::new(settings))),
            None => Ok(SettingsReadState::Corrupt),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SettingsReadState::Missing),
        Err(e) => Err(StoreError::io("read settings.json", path, e)),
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
    fn double_corrupt_settings_and_invalid_secret_evidence_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let store = SettingsStore::new(dir.path());
        let main = dir.path().join("settings.json");
        let bak = dir.path().join("settings.json.bak");

        fs::write(&main, b"{broken main").unwrap();
        fs::write(&bak, b"{broken bak").unwrap();
        assert!(matches!(store.load(), Err(StoreError::CorruptSettings)));
        assert_eq!(fs::read(&main).unwrap(), b"{broken main");
        assert_eq!(fs::read(&bak).unwrap(), b"{broken bak");

        let mut valid_json_bad_secret = serde_json::to_value(AppSettings::default()).unwrap();
        valid_json_bad_secret["controller_secret"] = Value::String("too-short".into());
        let bad_secret_bytes = serde_json::to_vec_pretty(&valid_json_bad_secret).unwrap();
        fs::write(&main, &bad_secret_bytes).unwrap();
        fs::remove_file(&bak).unwrap();
        assert!(matches!(store.load(), Err(StoreError::CorruptSettings)));
        assert_eq!(
            fs::read(&main).unwrap(),
            bad_secret_bytes,
            "invalid-secret main must not be overwritten with a regenerated default secret"
        );

        // Corrupt main with valid .bak recovers .bak secret without clobbering .bak.
        let seed = AppSettings {
            mixed_port: 17877,
            ..AppSettings::default()
        };
        store.save(&seed).unwrap();
        let mut second = seed.clone();
        second.mixed_port = 17899;
        store.save(&second).unwrap();
        fs::write(&main, b"corrupt-json").unwrap();
        let recovered = store.load().unwrap();
        assert_eq!(recovered.controller_secret, seed.controller_secret);
        assert_eq!(recovered.mixed_port, seed.mixed_port);
        let bak_after = fs::read(&bak).unwrap();
        assert_eq!(
            serde_json::from_slice::<AppSettings>(&bak_after)
                .unwrap()
                .controller_secret,
            seed.controller_secret
        );
    }

    #[test]
    fn save_only_rotates_validated_previous_main_to_backup() {
        let dir = tempfile::tempdir().unwrap();
        let store = SettingsStore::new(dir.path());
        let main = dir.path().join("settings.json");
        let bak = dir.path().join("settings.json.bak");

        let v1 = AppSettings {
            mixed_port: 17890,
            ..AppSettings::default()
        };
        store.save(&v1).unwrap();

        let mut v2 = v1.clone();
        v2.mixed_port = 17891;
        store.save(&v2).unwrap();
        let bak_v2 = serde_json::from_slice::<AppSettings>(&fs::read(&bak).unwrap()).unwrap();
        assert_eq!(bak_v2.mixed_port, 17890);

        // Corrupt/invalid-secret main between v2 and v3 must not overwrite good .bak (v1 -> updated by v3 save).
        let mut bad_secret_json: Value = serde_json::from_slice(&fs::read(&main).unwrap()).unwrap();
        bad_secret_json["controller_secret"] = Value::String("bad".into());
        fs::write(&main, serde_json::to_vec(&bad_secret_json).unwrap()).unwrap();

        let mut v3 = v1.clone();
        v3.mixed_port = 17892;
        store.save(&v3).unwrap();
        let bak_after_v3: AppSettings = serde_json::from_slice(&fs::read(&bak).unwrap()).unwrap();
        assert_eq!(
            bak_after_v3.mixed_port, 17890,
            "corrupt previous main must not replace validated backup"
        );
        assert_eq!(bak_after_v3.controller_secret, v1.controller_secret);

        let mut invalid_input = v3.clone();
        invalid_input.controller_secret = "bad".into();
        assert!(matches!(
            store.save(&invalid_input),
            Err(StoreError::InvalidSettingsData(_))
        ));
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
