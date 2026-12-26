use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rand::RngCore;
use rand::rngs::OsRng;
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::atomic_write::{atomic_write_bytes, atomic_write_bytes_with_backup, backup_path};
use crate::error::StoreError;
use crate::paths::AppPaths;

pub const SETTINGS_VERSION: u32 = 2;
pub const DEFAULT_MIXED_PORT: u16 = 7890;
pub const DEFAULT_CONTROLLER_PORT: u16 = 19090;
pub const DEFAULT_TEST_URL: &str = "http://www.gstatic.com/generate_204";
pub const DEFAULT_TEST_TIMEOUT_MS: u32 = 5000;
pub const DEFAULT_SYSTEM_PROXY_BYPASS: &str =
    "<local>;localhost;127.*;10.*;172.16.*;192.168.*;*.local";
pub const DEFAULT_TUN_STACK: &str = "mixed";

const PROMOTED_EXTRA_KEYS: [&str; 8] = [
    "system_proxy_bypass",
    "disable_system_proxy_on_core_failure",
    "auto_update_subscriptions",
    "close_to_tray",
    "auto_launch",
    "tun_enabled",
    "tun_stack",
    "service_keep_running_on_ui_exit",
];

fn default_true() -> bool {
    true
}

fn default_system_proxy_bypass() -> String {
    DEFAULT_SYSTEM_PROXY_BYPASS.to_string()
}

fn default_tun_stack() -> String {
    DEFAULT_TUN_STACK.to_string()
}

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

#[derive(Clone, Deserialize)]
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
    #[serde(default = "default_system_proxy_bypass")]
    pub system_proxy_bypass: String,
    #[serde(default = "default_true")]
    pub disable_system_proxy_on_core_failure: bool,
    #[serde(default = "default_true")]
    pub auto_update_subscriptions: bool,
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
    #[serde(default)]
    pub auto_launch: bool,
    #[serde(default)]
    pub tun_enabled: bool,
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    #[serde(default = "default_true")]
    pub service_keep_running_on_ui_exit: bool,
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
            system_proxy_bypass: default_system_proxy_bypass(),
            disable_system_proxy_on_core_failure: true,
            auto_update_subscriptions: true,
            close_to_tray: true,
            auto_launch: false,
            tun_enabled: false,
            tun_stack: default_tun_stack(),
            service_keep_running_on_ui_exit: true,
            extra: Map::new(),
        }
    }
}

impl Serialize for AppSettings {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(20 + self.extra.len()))?;
        map.serialize_entry("version", &self.version)?;
        map.serialize_entry("mixed_port", &self.mixed_port)?;
        map.serialize_entry("controller_port", &self.controller_port)?;
        map.serialize_entry("controller_secret", &self.controller_secret)?;
        map.serialize_entry("allow_lan", &self.allow_lan)?;
        map.serialize_entry("mode", &self.mode)?;
        map.serialize_entry("log_level", &self.log_level)?;
        map.serialize_entry("system_proxy_enabled", &self.system_proxy_enabled)?;
        map.serialize_entry("test_url", &self.test_url)?;
        map.serialize_entry("test_timeout_ms", &self.test_timeout_ms)?;
        map.serialize_entry("custom_core_path", &self.custom_core_path)?;
        map.serialize_entry("system_proxy_bypass", &self.system_proxy_bypass)?;
        map.serialize_entry(
            "disable_system_proxy_on_core_failure",
            &self.disable_system_proxy_on_core_failure,
        )?;
        map.serialize_entry("auto_update_subscriptions", &self.auto_update_subscriptions)?;
        map.serialize_entry("close_to_tray", &self.close_to_tray)?;
        map.serialize_entry("auto_launch", &self.auto_launch)?;
        map.serialize_entry("tun_enabled", &self.tun_enabled)?;
        map.serialize_entry("tun_stack", &self.tun_stack)?;
        map.serialize_entry(
            "service_keep_running_on_ui_exit",
            &self.service_keep_running_on_ui_exit,
        )?;
        for (key, value) in &self.extra {
            if !PROMOTED_EXTRA_KEYS.contains(&key.as_str()) {
                map.serialize_entry(key, value)?;
            }
        }
        map.end()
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
            .field("tun_enabled", &self.tun_enabled)
            .field("tun_stack", &self.tun_stack)
            .field("auto_launch", &self.auto_launch)
            .finish()
    }
}

impl AppSettings {
    /// Keeps legacy `extra` lookups (e.g. snapshot mappers and external callers) consistent with the
    /// typed fields in memory. Serialization always writes each promoted key once from typed fields.
    pub fn sync_extra_from_typed(&mut self) {
        self.extra.insert(
            "system_proxy_bypass".to_string(),
            Value::String(self.system_proxy_bypass.clone()),
        );
        self.extra.insert(
            "disable_system_proxy_on_core_failure".to_string(),
            Value::Bool(self.disable_system_proxy_on_core_failure),
        );
        self.extra.insert(
            "auto_update_subscriptions".to_string(),
            Value::Bool(self.auto_update_subscriptions),
        );
        self.extra
            .insert("close_to_tray".to_string(), Value::Bool(self.close_to_tray));
        self.extra
            .insert("auto_launch".to_string(), Value::Bool(self.auto_launch));
        self.extra
            .insert("tun_enabled".to_string(), Value::Bool(self.tun_enabled));
        self.extra.insert(
            "tun_stack".to_string(),
            Value::String(self.tun_stack.clone()),
        );
        self.extra.insert(
            "service_keep_running_on_ui_exit".to_string(),
            Value::Bool(self.service_keep_running_on_ui_exit),
        );
    }

    /// Applies explicit `extra` overrides (from callers that only write `extra`) into typed fields
    /// before persistence, keeping in-memory mirrors in sync afterwards.
    pub fn apply_extra_overrides(&mut self) {
        if let Some(value) = self
            .extra
            .get("system_proxy_bypass")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            self.system_proxy_bypass = value;
        }
        if let Some(value) = self
            .extra
            .get("disable_system_proxy_on_core_failure")
            .and_then(Value::as_bool)
        {
            self.disable_system_proxy_on_core_failure = value;
        }
        if let Some(value) = self
            .extra
            .get("auto_update_subscriptions")
            .and_then(Value::as_bool)
        {
            self.auto_update_subscriptions = value;
        }
        if let Some(value) = self.extra.get("close_to_tray").and_then(Value::as_bool) {
            self.close_to_tray = value;
        }
        if let Some(value) = self.extra.get("auto_launch").and_then(Value::as_bool) {
            self.auto_launch = value;
        }
        if let Some(value) = self.extra.get("tun_enabled").and_then(Value::as_bool) {
            self.tun_enabled = value;
        }
        if let Some(value) = self
            .extra
            .get("tun_stack")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            self.tun_stack = value;
        }
        if let Some(value) = self
            .extra
            .get("service_keep_running_on_ui_exit")
            .and_then(Value::as_bool)
        {
            self.service_keep_running_on_ui_exit = value;
        }
        self.sync_extra_from_typed();
    }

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
            let bytes = serialize_settings_pretty(&settings)?;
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
        let bytes = serialize_settings_pretty(settings)?;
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

fn serialize_settings_pretty(settings: &AppSettings) -> Result<Vec<u8>, StoreError> {
    let mut effective = settings.clone();
    effective.apply_extra_overrides();
    let mut bytes = serde_json::to_vec_pretty(&effective).map_err(StoreError::SerializeJson)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn parse_valid_settings(bytes: &[u8]) -> Option<AppSettings> {
    let mut settings: AppSettings = serde_json::from_slice(bytes).ok()?;
    if !settings.secret_is_valid() {
        return None;
    }
    settings.sync_extra_from_typed();
    Some(settings)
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
    fn promoted_typed_fields_preserve_legacy_json_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("settings.json");
        let secret = generate_local_secret();
        let legacy = format!(
            r#"{{"version":2,"mixed_port":17890,"controller_port":19091,"controller_secret":"{secret}","system_proxy_bypass":"<local>;custom-bypass","auto_launch":true,"close_to_tray":false,"tun_enabled":true,"tun_stack":"gvisor","service_keep_running_on_ui_exit":false,"custom_unknown":"keep-me"}}"#
        );
        fs::write(&main, legacy).unwrap();

        let store = SettingsStore::new(dir.path());
        let loaded = store.load().unwrap();
        assert_eq!(loaded.system_proxy_bypass, "<local>;custom-bypass");
        assert!(loaded.auto_launch && loaded.tun_enabled);
        assert!(!loaded.close_to_tray && !loaded.service_keep_running_on_ui_exit);
        assert_eq!(loaded.tun_stack, "gvisor");
        assert_eq!(
            loaded.extra.get("custom_unknown").and_then(Value::as_str),
            Some("keep-me")
        );
        assert_eq!(
            loaded.extra.get("auto_launch").and_then(Value::as_bool),
            Some(true)
        );
        assert!(!format!("{loaded:?}").contains(&secret));

        store.save(&loaded).unwrap();
        let raw = String::from_utf8(fs::read(&main).unwrap()).unwrap();
        let obj: serde_json::Map<String, Value> = serde_json::from_str(&raw).unwrap();
        assert_eq!(obj.len(), 20);
        for key in PROMOTED_EXTRA_KEYS {
            assert!(obj.contains_key(key), "missing promoted key {key}");
        }
        let reloaded = store.load().unwrap();
        assert_eq!(reloaded.system_proxy_bypass, loaded.system_proxy_bypass);
        assert_eq!(reloaded.tun_stack, loaded.tun_stack);
        assert_eq!(reloaded.controller_secret, secret);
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
