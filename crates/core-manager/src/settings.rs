use std::fmt;
use std::path::PathBuf;

use crate::hotkeys::GlobalHotkeys;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::atomic_write::{
    BackedJsonStore, BackedLoad, atomic_write_bytes, atomic_write_bytes_checked,
};
use crate::error::StoreError;
use crate::paths::AppPaths;

pub const SETTINGS_VERSION: u32 = 2;
pub const DEFAULT_MIXED_PORT: u16 = 7890;
pub const DEFAULT_CONTROLLER_PORT: u16 = 19090;
pub const DEFAULT_TEST_URL: &str = "http://www.gstatic.com/generate_204";
pub const DEFAULT_TEST_TIMEOUT_MS: u32 = 5000;
pub const MIN_TEST_TIMEOUT_MS: u32 = 100;
pub const MAX_TEST_TIMEOUT_MS: u32 = service_ipc::route::MAX_DELAY_TIMEOUT_MS;
pub const DEFAULT_SYSTEM_PROXY_BYPASS: &str =
    "<local>;localhost;127.*;10.*;172.16.*;192.168.*;*.local";
pub const DEFAULT_TUN_STACK: &str = "mixed";
pub const DEFAULT_APP_UPDATE_SOURCE: &str = "auto";

const PROMOTED_EXTRA_KEYS: [&str; 17] = [
    "system_proxy_bypass",
    "disable_system_proxy_on_core_failure",
    "auto_update_subscriptions",
    "close_to_tray",
    "auto_launch",
    "silent_start_to_tray",
    "tun_enabled",
    "tun_stack",
    "service_keep_running_on_ui_exit",
    "tun_strict_route",
    "dns_ipv6",
    "dns_enhanced_mode",
    "custom_fake_ip_filter",
    "upstream_dns",
    "auto_check_app_update",
    "app_update_source",
    "ignored_app_update_version",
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

fn default_app_update_source() -> String {
    DEFAULT_APP_UPDATE_SOURCE.to_string()
}

pub fn validate_app_update_source(value: &str) -> Result<(), &'static str> {
    if matches!(value, "auto" | "cnb" | "github") {
        Ok(())
    } else {
        Err("app_update_source must be auto, cnb, or github")
    }
}

pub fn validate_ignored_app_update_version(value: Option<&str>) -> Result<(), &'static str> {
    if let Some(ver) = value {
        let trimmed = ver.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("ignored_app_update_version must be 1..=64 printable ASCII characters");
        }
    }
    Ok(())
}

fn default_dns_enhanced_mode() -> String {
    service_ipc::tun_dns::default_dns_enhanced_mode()
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreSettingsSnapshot {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub allow_lan: bool,
    pub mode: String,
    pub log_level: String,
    #[serde(default)]
    pub tun_strict_route: bool,
    #[serde(default)]
    pub dns_ipv6: bool,
    #[serde(default = "default_dns_enhanced_mode")]
    pub dns_enhanced_mode: String,
    #[serde(default)]
    pub custom_fake_ip_filter: Vec<String>,
    #[serde(default)]
    pub upstream_dns: Vec<String>,
}

impl Default for CoreSettingsSnapshot {
    fn default() -> Self {
        Self {
            mixed_port: DEFAULT_MIXED_PORT,
            controller_port: DEFAULT_CONTROLLER_PORT,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
            tun_strict_route: false,
            dns_ipv6: false,
            dns_enhanced_mode: default_dns_enhanced_mode(),
            custom_fake_ip_filter: Vec::new(),
            upstream_dns: Vec::new(),
        }
    }
}

impl fmt::Debug for CoreSettingsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreSettingsSnapshot")
            .field("mixed_port", &self.mixed_port)
            .field("controller_port", &self.controller_port)
            .field("allow_lan", &self.allow_lan)
            .field("mode", &self.mode)
            .field("log_level", &self.log_level)
            .field("tun_strict_route", &self.tun_strict_route)
            .field("dns_ipv6", &self.dns_ipv6)
            .field("dns_enhanced_mode", &self.dns_enhanced_mode)
            .field(
                "custom_fake_ip_filter_count",
                &self.custom_fake_ip_filter.len(),
            )
            .field("upstream_dns_count", &self.upstream_dns.len())
            .finish()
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
        service_ipc::tun_dns::validate_tun_dns_fields(
            &self.dns_enhanced_mode,
            &self.custom_fake_ip_filter,
            &self.upstream_dns,
        )?;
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
    pub silent_start_to_tray: bool,
    #[serde(default)]
    pub tun_enabled: bool,
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    #[serde(default)]
    pub tun_strict_route: bool,
    #[serde(default)]
    pub dns_ipv6: bool,
    #[serde(default = "default_dns_enhanced_mode")]
    pub dns_enhanced_mode: String,
    #[serde(default)]
    pub custom_fake_ip_filter: Vec<String>,
    #[serde(default)]
    pub upstream_dns: Vec<String>,
    #[serde(default = "default_true")]
    pub service_keep_running_on_ui_exit: bool,
    #[serde(default)]
    pub auto_check_app_update: bool,
    #[serde(default = "default_app_update_source")]
    pub app_update_source: String,
    #[serde(default)]
    pub ignored_app_update_version: Option<String>,
    #[serde(default)]
    pub global_hotkeys: GlobalHotkeys,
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
            silent_start_to_tray: false,
            tun_enabled: false,
            tun_stack: default_tun_stack(),
            tun_strict_route: false,
            dns_ipv6: false,
            dns_enhanced_mode: default_dns_enhanced_mode(),
            custom_fake_ip_filter: Vec::new(),
            upstream_dns: Vec::new(),
            service_keep_running_on_ui_exit: true,
            auto_check_app_update: false,
            app_update_source: default_app_update_source(),
            ignored_app_update_version: None,
            global_hotkeys: GlobalHotkeys::default(),
            extra: Map::new(),
        }
    }
}

impl Serialize for AppSettings {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let extra_count = self
            .extra
            .keys()
            .filter(|k| {
                !PROMOTED_EXTRA_KEYS.contains(&k.as_str()) && k.as_str() != "global_hotkeys"
            })
            .count();
        let hotkey_count = usize::from(!self.global_hotkeys.is_empty());
        let mut map = serializer.serialize_map(Some(28 + hotkey_count + extra_count))?;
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
        map.serialize_entry("silent_start_to_tray", &self.silent_start_to_tray)?;
        map.serialize_entry("tun_enabled", &self.tun_enabled)?;
        map.serialize_entry("tun_stack", &self.tun_stack)?;
        map.serialize_entry("tun_strict_route", &self.tun_strict_route)?;
        map.serialize_entry("dns_ipv6", &self.dns_ipv6)?;
        map.serialize_entry("dns_enhanced_mode", &self.dns_enhanced_mode)?;
        map.serialize_entry("custom_fake_ip_filter", &self.custom_fake_ip_filter)?;
        map.serialize_entry("upstream_dns", &self.upstream_dns)?;
        map.serialize_entry(
            "service_keep_running_on_ui_exit",
            &self.service_keep_running_on_ui_exit,
        )?;
        map.serialize_entry("auto_check_app_update", &self.auto_check_app_update)?;
        map.serialize_entry("app_update_source", &self.app_update_source)?;
        map.serialize_entry(
            "ignored_app_update_version",
            &self.ignored_app_update_version,
        )?;
        if !self.global_hotkeys.is_empty() {
            map.serialize_entry("global_hotkeys", &self.global_hotkeys)?;
        }
        for (key, value) in &self.extra {
            if !PROMOTED_EXTRA_KEYS.contains(&key.as_str()) && key.as_str() != "global_hotkeys" {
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
            .field("tun_strict_route", &self.tun_strict_route)
            .field("dns_ipv6", &self.dns_ipv6)
            .field("dns_enhanced_mode", &self.dns_enhanced_mode)
            .field(
                "custom_fake_ip_filter_count",
                &self.custom_fake_ip_filter.len(),
            )
            .field("upstream_dns_count", &self.upstream_dns.len())
            .field("auto_launch", &self.auto_launch)
            .field("silent_start_to_tray", &self.silent_start_to_tray)
            .field("auto_check_app_update", &self.auto_check_app_update)
            .field("app_update_source", &self.app_update_source)
            .field(
                "ignored_app_update_version",
                &self.ignored_app_update_version,
            )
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
            tun_strict_route: self.tun_strict_route,
            dns_ipv6: self.dns_ipv6,
            dns_enhanced_mode: self.dns_enhanced_mode.clone(),
            custom_fake_ip_filter: self.custom_fake_ip_filter.clone(),
            upstream_dns: self.upstream_dns.clone(),
        }
    }

    pub fn apply_core_settings_snapshot(&mut self, snapshot: &CoreSettingsSnapshot) {
        self.mixed_port = snapshot.mixed_port;
        self.controller_port = snapshot.controller_port;
        self.allow_lan = snapshot.allow_lan;
        self.mode = snapshot.mode.clone();
        self.log_level = snapshot.log_level.clone();
        self.tun_strict_route = snapshot.tun_strict_route;
        self.dns_ipv6 = snapshot.dns_ipv6;
        self.dns_enhanced_mode = snapshot.dns_enhanced_mode.clone();
        self.custom_fake_ip_filter = snapshot.custom_fake_ip_filter.clone();
        self.upstream_dns = snapshot.upstream_dns.clone();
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
    crate::merge::hex_lower(&bytes)
}

#[derive(Clone)]
pub struct SettingsStore {
    paths: AppPaths,
    json: BackedJsonStore<AppSettings>,
}

impl fmt::Debug for SettingsStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsStore")
            .field("root", &self.paths.root())
            .finish()
    }
}

fn valid_settings_file(settings: &AppSettings) -> bool {
    settings.secret_is_valid()
        && settings.core_settings_snapshot().validate().is_ok()
        && settings.global_hotkeys.validate().is_ok()
        && validate_app_update_source(&settings.app_update_source).is_ok()
        && validate_ignored_app_update_version(settings.ignored_app_update_version.as_deref())
            .is_ok()
}

impl SettingsStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::from_paths(AppPaths::new(root))
    }

    pub fn from_paths(paths: AppPaths) -> Self {
        let json = BackedJsonStore::new(
            paths.settings_json(),
            valid_settings_file,
            || StoreError::CorruptSettings,
            "read settings.json",
        );
        Self { paths, json }
    }

    pub fn load(&self) -> Result<AppSettings, StoreError> {
        let _guard = self.json.lock();
        for _ in 0..32 {
            match self.json.load_locked()? {
                BackedLoad::Loaded(settings) => return Ok(settings),
                BackedLoad::BothMissing => {
                    let settings = AppSettings::default();
                    let bytes = self.json.pretty_bytes(&settings)?;
                    match crate::transaction::write_new_immutable(
                        &self.paths.settings_json(),
                        &bytes,
                    ) {
                        Ok(()) => return Ok(settings),
                        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                            std::thread::sleep(std::time::Duration::from_millis(2));
                            continue;
                        }
                        Err(err) => {
                            return Err(StoreError::io(
                                "initialize settings.json",
                                self.paths.settings_json(),
                                err,
                            ));
                        }
                    }
                }
            }
        }
        match self.json.load_locked()? {
            BackedLoad::Loaded(settings) => Ok(settings),
            BackedLoad::BothMissing => Err(StoreError::CorruptSettings),
        }
    }

    pub fn save(&self, settings: &AppSettings) -> Result<(), StoreError> {
        validate_settings_for_save(settings)?;
        let _guard = self.json.lock();
        self.json.save_validated_backup_locked(settings)
    }

    pub fn main_sha256(&self) -> Option<String> {
        std::fs::read(self.paths.settings_json())
            .ok()
            .map(|bytes| crate::merge::sha256_hex(&bytes))
    }

    pub fn save_conditional(
        &self,
        settings: &AppSettings,
        expected_main_sha256: Option<&str>,
    ) -> Result<(), StoreError> {
        validate_settings_for_save(settings)?;
        let _guard = self.json.lock();
        let path = self.paths.settings_json();
        let bak = self.json.backup();
        let new_bytes = self.json.pretty_bytes(settings)?;
        let previous = std::fs::read(&path).ok();
        let check_path = path.clone();
        atomic_write_bytes_checked(&path, &new_bytes, move || {
            let current = std::fs::read(&check_path).ok();
            let current_sha = current.as_deref().map(crate::merge::sha256_hex);
            if current_sha.as_deref() != expected_main_sha256 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "settings.json changed before conditional save",
                ));
            }
            if let Some(prev) = previous.as_deref()
                && let Ok(parsed) = serde_json::from_slice::<AppSettings>(prev)
                && valid_settings_file(&parsed)
            {
                atomic_write_bytes(&bak, prev)?;
            }
            Ok(())
        })
        .map_err(|e| StoreError::io("write settings atomically with condition", &path, e))
    }
}

pub fn validate_settings_for_save(settings: &AppSettings) -> Result<(), StoreError> {
    if !settings.secret_is_valid() {
        return Err(StoreError::InvalidSettingsData(
            "controller_secret must be 64 lowercase hex characters",
        ));
    }
    settings
        .core_settings_snapshot()
        .validate()
        .map_err(StoreError::InvalidSettingsData)?;
    settings
        .global_hotkeys
        .validate()
        .map_err(StoreError::InvalidSettingsData)?;
    validate_app_update_source(&settings.app_update_source)
        .map_err(StoreError::InvalidSettingsData)?;
    validate_ignored_app_update_version(settings.ignored_app_update_version.as_deref())
        .map_err(StoreError::InvalidSettingsData)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;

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
        assert!(loaded.extra.get("auto_launch").is_none());
        assert!(!format!("{loaded:?}").contains(&secret));

        store.save(&loaded).unwrap();
        let raw = String::from_utf8(fs::read(&main).unwrap()).unwrap();
        let obj: serde_json::Map<String, Value> = serde_json::from_str(&raw).unwrap();
        assert_eq!(obj.len(), 29);
        for key in PROMOTED_EXTRA_KEYS {
            assert!(obj.contains_key(key), "missing promoted key {key}");
        }
        let reloaded = store.load().unwrap();
        assert_eq!(reloaded.system_proxy_bypass, loaded.system_proxy_bypass);
        assert_eq!(reloaded.tun_stack, loaded.tun_stack);
        assert_eq!(reloaded.controller_secret, secret);
    }

    #[test]
    fn all_nine_promoted_fields_typed_mutation_wins_on_save_without_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let store = SettingsStore::new(dir.path());
        let seed = AppSettings::default();
        store.save(&seed).unwrap();

        let mut s = store.load().unwrap();
        assert!(s.extra.is_empty());
        s.system_proxy_bypass = "typed-bypass".to_string();
        s.disable_system_proxy_on_core_failure = false;
        s.auto_update_subscriptions = false;
        s.close_to_tray = false;
        s.auto_launch = true;
        s.silent_start_to_tray = true;
        s.tun_enabled = true;
        s.tun_stack = "gvisor".to_string();
        s.service_keep_running_on_ui_exit = false;
        s.extra.insert(
            "custom_unknown".to_string(),
            Value::String("roundtrip-me".to_string()),
        );
        s.extra
            .insert("auto_launch".to_string(), Value::Bool(false));
        s.extra
            .insert("silent_start_to_tray".to_string(), Value::Bool(false));
        store.save(&s).unwrap();

        let raw = String::from_utf8(fs::read(dir.path().join("settings.json")).unwrap()).unwrap();
        for key in PROMOTED_EXTRA_KEYS {
            assert_eq!(
                raw.matches(&format!("\"{key}\"")).count(),
                1,
                "key {key} must appear exactly once in serialized settings.json"
            );
        }

        let r = store.load().unwrap();
        assert_eq!(r.system_proxy_bypass, "typed-bypass");
        assert!(!r.disable_system_proxy_on_core_failure);
        assert!(!r.auto_update_subscriptions);
        assert!(!r.close_to_tray);
        assert!(r.auto_launch);
        assert!(r.silent_start_to_tray);
        assert!(r.tun_enabled);
        assert_eq!(r.tun_stack, "gvisor");
        assert!(!r.service_keep_running_on_ui_exit);
        assert_eq!(
            r.extra.get("custom_unknown").and_then(Value::as_str),
            Some("roundtrip-me")
        );
        assert_eq!(r.extra.len(), 1);
        assert!(r.extra.get("auto_launch").is_none());
        assert!(r.extra.get("silent_start_to_tray").is_none());
    }

    #[test]
    fn silent_start_to_tray_defaults_false_and_persists_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = SettingsStore::new(dir.path());
        let legacy_secret = generate_local_secret();
        fs::write(
            dir.path().join("settings.json"),
            format!(r#"{{"version":2,"controller_secret":"{legacy_secret}"}}"#),
        )
        .unwrap();
        let loaded = store.load().unwrap();
        assert!(!loaded.silent_start_to_tray);
        assert!(!loaded.auto_launch);

        let mut next = loaded.clone();
        next.silent_start_to_tray = true;
        store.save(&next).unwrap();
        assert!(store.load().unwrap().silent_start_to_tray);
        assert_eq!(store.load().unwrap().controller_secret, legacy_secret);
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

    #[test]
    fn concurrent_first_load_from_independent_stores_shares_one_secret() {
        let dir = tempfile::tempdir().unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(12));
        let handles: Vec<_> = (0..12)
            .map(|i| {
                let dir = dir.path().to_path_buf();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let store = if i % 2 == 0 {
                        SettingsStore::new(&dir)
                    } else {
                        SettingsStore::from_paths(AppPaths::new(&dir))
                    };
                    barrier.wait();
                    store.load().unwrap()
                })
            })
            .collect();
        let loaded: Vec<AppSettings> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let secret = &loaded[0].controller_secret;
        for s in &loaded {
            assert_eq!(&s.controller_secret, secret);
            assert!(s.secret_is_valid());
        }
        let persisted = SettingsStore::new(dir.path()).load().unwrap();
        assert_eq!(&persisted.controller_secret, secret);

        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp residue: {leftovers:?}");
    }

    #[test]
    fn empty_hotkeys_keep_legacy_json_and_nonempty_round_trips_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = SettingsStore::new(dir.path());
        let mut s = store.load().unwrap();
        s.global_hotkeys.toggle_system_proxy = Some("Ctrl+Shift+P".into());
        store.save(&s).unwrap();
        let raw = std::fs::read_to_string(dir.path().join("settings.json")).unwrap();
        assert_eq!(raw.matches("\"global_hotkeys\"").count(), 1);
        assert_eq!(store.load().unwrap().global_hotkeys, s.global_hotkeys);
        s.global_hotkeys = Default::default();
        store.save(&s).unwrap();
        let raw_cleared = std::fs::read_to_string(dir.path().join("settings.json")).unwrap();
        assert!(!raw_cleared.contains("global_hotkeys"));
    }

    #[test]
    fn save_rejects_invalid_core_settings_without_touching_disk() {
        let dir = tempfile::tempdir().unwrap();
        let store = SettingsStore::new(dir.path());
        let initial = store.load().unwrap();
        let main_before = fs::read(dir.path().join("settings.json")).unwrap();

        for mutate in [
            (|s: &mut AppSettings| s.mixed_port = 80) as fn(&mut AppSettings),
            |s| s.controller_port = 0,
            |s| s.controller_port = s.mixed_port,
            |s| s.mode = "invalid".into(),
            |s| s.log_level = "verbose".into(),
            |s| s.app_update_source = "mirror".into(),
            |s| s.ignored_app_update_version = Some("bad version with spaces".into()),
        ] {
            let mut bad = initial.clone();
            mutate(&mut bad);
            assert!(matches!(
                store.save(&bad),
                Err(StoreError::InvalidSettingsData(_))
            ));
            assert_eq!(
                fs::read(dir.path().join("settings.json")).unwrap(),
                main_before
            );
        }
    }
}
