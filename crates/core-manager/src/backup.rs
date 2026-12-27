use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, Prefix};

use serde::{Deserialize, Serialize};
use serde_norway::Value as YamlValue;

use crate::hotkeys::GlobalHotkeys;
use crate::merge::{
    MAX_MERGE_YAML_BYTES, MergeTarget, is_sensitive_merge_key, validate_merge_syntax,
};
use crate::paths::{AppPaths, validate_id};
use crate::settings::{AppSettings, CoreSettingsSnapshot};
use crate::transaction::write_new_immutable;

pub const BACKUP_FORMAT: &str = "gpui-proxy-backup";
pub const BACKUP_SCHEMA_VERSION: u32 = 1;
pub const MAX_BACKUP_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BACKUP_TEMPLATES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    TooLarge {
        limit: usize,
    },
    EmptyFile,
    InvalidJson,
    InvalidFormat,
    UnsupportedSchema {
        found: u32,
    },
    InvalidPreference(&'static str),
    UnsafeMergeContent {
        index: usize,
    },
    InvalidMerge {
        index: usize,
    },
    DuplicateTemplate,
    TooManyTemplates,
    InvalidProfileTarget {
        index: usize,
    },
    DestinationExists,
    NonLocalPath,
    InvalidSourceFile,
    Io {
        operation: &'static str,
        kind: io::ErrorKind,
    },
}

impl BackupError {
    pub fn user_message(&self) -> String {
        match self {
            Self::TooLarge { limit } => format!("备份文件超过大小上限（{limit} 字节）"),
            Self::EmptyFile => "备份文件为空".to_string(),
            Self::InvalidJson => "备份文件不是有效的严格 JSON 或包含未知字段".to_string(),
            Self::InvalidFormat => "文件不是 GProxy 配置备份".to_string(),
            Self::UnsupportedSchema { found } => {
                format!("不支持的备份版本 {found}（当前仅支持 {BACKUP_SCHEMA_VERSION}）")
            }
            Self::InvalidPreference(reason) => format!("偏好设置校验失败：{reason}"),
            Self::UnsafeMergeContent { index } => {
                format!(
                    "第 {} 个覆写模板含凭据、密钥或订阅来源字段，已拒绝处理",
                    index + 1
                )
            }
            Self::InvalidMerge { index } => {
                format!("第 {} 个覆写模板 YAML 语法、结构或候选校验失败", index + 1)
            }
            Self::DuplicateTemplate => "备份中存在重复的覆写模板目标".to_string(),
            Self::TooManyTemplates => "覆写模板数量超过上限".to_string(),
            Self::InvalidProfileTarget { index } => {
                format!("第 {} 个覆写模板的目标标识无效", index + 1)
            }
            Self::DestinationExists => "目标备份文件已存在，未覆盖任何内容".to_string(),
            Self::NonLocalPath => {
                "备份路径必须为本机磁盘绝对路径，不支持网络共享 UNC 或设备/verbatim 路径"
                    .to_string()
            }
            Self::InvalidSourceFile => {
                "导入来源必须是本机普通文件（非目录或符号链接）且非空".to_string()
            }
            Self::Io { operation, .. } => format!("备份文件操作失败（{operation}）"),
        }
    }
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.user_message())
    }
}

impl std::error::Error for BackupError {}

impl BackupError {
    fn io(operation: &'static str, error: io::Error) -> Self {
        Self::Io {
            operation,
            kind: error.kind(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupPreferences {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub allow_lan: bool,
    pub mode: String,
    pub log_level: String,
    pub test_url: String,
    pub test_timeout_ms: u32,
    pub system_proxy_bypass: String,
    pub disable_system_proxy_on_core_failure: bool,
    pub auto_update_subscriptions: bool,
    pub close_to_tray: bool,
    pub silent_start_to_tray: bool,
    pub tun_stack: String,
    pub tun_strict_route: bool,
    pub dns_ipv6: bool,
    pub dns_enhanced_mode: String,
    pub custom_fake_ip_filter: Vec<String>,
    pub upstream_dns: Vec<String>,
    pub service_keep_running_on_ui_exit: bool,
    pub global_hotkeys: GlobalHotkeys,
}

impl BackupPreferences {
    pub fn from_settings(settings: &AppSettings) -> Self {
        Self {
            mixed_port: settings.mixed_port,
            controller_port: settings.controller_port,
            allow_lan: settings.allow_lan,
            mode: settings.mode.clone(),
            log_level: settings.log_level.clone(),
            test_url: settings.test_url.clone(),
            test_timeout_ms: settings.test_timeout_ms,
            system_proxy_bypass: settings.system_proxy_bypass.clone(),
            disable_system_proxy_on_core_failure: settings.disable_system_proxy_on_core_failure,
            auto_update_subscriptions: settings.auto_update_subscriptions,
            close_to_tray: settings.close_to_tray,
            silent_start_to_tray: settings.silent_start_to_tray,
            tun_stack: settings.tun_stack.clone(),
            tun_strict_route: settings.tun_strict_route,
            dns_ipv6: settings.dns_ipv6,
            dns_enhanced_mode: settings.dns_enhanced_mode.clone(),
            custom_fake_ip_filter: settings.custom_fake_ip_filter.clone(),
            upstream_dns: settings.upstream_dns.clone(),
            service_keep_running_on_ui_exit: settings.service_keep_running_on_ui_exit,
            global_hotkeys: settings.global_hotkeys.clone(),
        }
    }

    pub fn apply_to(&self, base: &AppSettings) -> AppSettings {
        let mut out = base.clone();
        out.mixed_port = self.mixed_port;
        out.controller_port = self.controller_port;
        out.allow_lan = self.allow_lan;
        out.mode = self.mode.clone();
        out.log_level = self.log_level.clone();
        out.test_url = self.test_url.clone();
        out.test_timeout_ms = self.test_timeout_ms;
        out.system_proxy_bypass = self.system_proxy_bypass.clone();
        out.disable_system_proxy_on_core_failure = self.disable_system_proxy_on_core_failure;
        out.auto_update_subscriptions = self.auto_update_subscriptions;
        out.close_to_tray = self.close_to_tray;
        out.silent_start_to_tray = self.silent_start_to_tray;
        out.tun_stack = self.tun_stack.clone();
        out.tun_strict_route = self.tun_strict_route;
        out.dns_ipv6 = self.dns_ipv6;
        out.dns_enhanced_mode = self.dns_enhanced_mode.clone();
        out.custom_fake_ip_filter = self.custom_fake_ip_filter.clone();
        out.upstream_dns = self.upstream_dns.clone();
        out.service_keep_running_on_ui_exit = self.service_keep_running_on_ui_exit;
        out.global_hotkeys = self.global_hotkeys.clone();
        out
    }

    pub fn core_settings(&self) -> CoreSettingsSnapshot {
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

    pub fn validate(&self) -> Result<(), BackupError> {
        self.core_settings()
            .validate()
            .map_err(BackupError::InvalidPreference)?;
        if self.test_timeout_ms < 100 || self.test_timeout_ms > 3_600_000 {
            return Err(BackupError::InvalidPreference(
                "延迟测试超时必须在 100 到 3600000 毫秒之间",
            ));
        }
        if !valid_test_url(&self.test_url) {
            return Err(BackupError::InvalidPreference(
                "延迟测试地址必须是无凭据的 http/https URL",
            ));
        }
        if self.system_proxy_bypass.trim().is_empty()
            || self.system_proxy_bypass.len() > 8192
            || self.system_proxy_bypass.chars().any(char::is_control)
        {
            return Err(BackupError::InvalidPreference(
                "系统代理绕过列表为空或包含无效字符",
            ));
        }
        if !matches!(self.tun_stack.as_str(), "system" | "gvisor" | "mixed") {
            return Err(BackupError::InvalidPreference(
                "TUN 协议栈必须是 system、gvisor 或 mixed",
            ));
        }
        self.global_hotkeys
            .validate()
            .map_err(BackupError::InvalidPreference)?;
        Ok(())
    }
}

fn valid_test_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 2048 || raw.trim() != raw {
        return false;
    }
    if raw.chars().any(char::is_control) || raw.chars().any(char::is_whitespace) {
        return false;
    }
    let rest = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"));
    let Some(rest) = rest else {
        return false;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    !authority.is_empty() && !authority.contains('@')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeTemplateEntry {
    pub target: MergeTarget,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupFile {
    pub format: String,
    pub schema_version: u32,
    pub app_version: String,
    pub exported_at_unix: i64,
    pub preferences: BackupPreferences,
    pub merge_templates: Vec<MergeTemplateEntry>,
}

impl BackupFile {
    pub fn new(preferences: BackupPreferences, merge_templates: Vec<MergeTemplateEntry>) -> Self {
        Self {
            format: BACKUP_FORMAT.to_string(),
            schema_version: BACKUP_SCHEMA_VERSION,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            exported_at_unix: unix_now(),
            preferences,
            merge_templates,
        }
    }

    pub fn validate_structure(&self) -> Result<(), BackupError> {
        if self.format != BACKUP_FORMAT {
            return Err(BackupError::InvalidFormat);
        }
        if self.schema_version != BACKUP_SCHEMA_VERSION {
            return Err(BackupError::UnsupportedSchema {
                found: self.schema_version,
            });
        }
        if self.app_version.is_empty() || self.app_version.len() > 64 {
            return Err(BackupError::InvalidFormat);
        }
        self.preferences.validate()?;
        if self.merge_templates.len() > MAX_BACKUP_TEMPLATES {
            return Err(BackupError::TooManyTemplates);
        }
        for (index, entry) in self.merge_templates.iter().enumerate() {
            if let Some(profile_id) = entry.target.profile() {
                validate_id(profile_id, "profile")
                    .map_err(|_| BackupError::InvalidProfileTarget { index })?;
            }
            if entry.content.len() > MAX_MERGE_YAML_BYTES {
                return Err(BackupError::TooLarge {
                    limit: MAX_MERGE_YAML_BYTES,
                });
            }
            for prev in self.merge_templates.iter().take(index) {
                if prev.target == entry.target {
                    return Err(BackupError::DuplicateTemplate);
                }
            }
            validate_merge_yaml_for_backup(&entry.content, index)?;
        }
        Ok(())
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, BackupError> {
        self.validate_structure()?;
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|_| BackupError::InvalidJson)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_BACKUP_BYTES {
            return Err(BackupError::TooLarge {
                limit: MAX_BACKUP_BYTES,
            });
        }
        Ok(bytes)
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, BackupError> {
        if bytes.is_empty() {
            return Err(BackupError::EmptyFile);
        }
        if bytes.len() > MAX_BACKUP_BYTES {
            return Err(BackupError::TooLarge {
                limit: MAX_BACKUP_BYTES,
            });
        }
        std::str::from_utf8(bytes).map_err(|_| BackupError::InvalidJson)?;
        let parsed: Self = serde_json::from_slice(bytes).map_err(|_| BackupError::InvalidJson)?;
        parsed.validate_structure()?;
        Ok(parsed)
    }
}

pub fn build_export_file(
    settings: &AppSettings,
    paths: &AppPaths,
) -> Result<BackupFile, BackupError> {
    let preferences = BackupPreferences::from_settings(settings);
    let mut entries = Vec::new();
    let global_text = crate::merge::read_merge_file(paths, &MergeTarget::Global)
        .map_err(|_| BackupError::io("读取全局覆写模板", io::Error::other("read merge failed")))?;
    if let Some(content) = global_text {
        entries.push(MergeTemplateEntry {
            target: MergeTarget::Global,
            content,
        });
    }
    let profiles_dir = paths.profiles_dir();
    if let Ok(read_dir) = fs::read_dir(&profiles_dir) {
        let mut ids: Vec<String> = read_dir
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if validate_id(&name, "profile").is_ok() && e.path().is_dir() {
                    Some(name)
                } else {
                    None
                }
            })
            .collect();
        ids.sort();
        for profile_id in ids {
            let target = MergeTarget::Profile { profile_id };
            let text = crate::merge::read_merge_file(paths, &target).map_err(|_| {
                BackupError::io("读取订阅覆写模板", io::Error::other("read merge failed"))
            })?;
            if let Some(content) = text {
                entries.push(MergeTemplateEntry { target, content });
            }
        }
    }
    let file = BackupFile::new(preferences, entries);
    file.validate_structure()?;
    Ok(file)
}

fn yaml_string_has_userinfo(text: &str) -> bool {
    let trimmed = text.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return false;
    };
    let scheme = &trimmed.as_bytes()[..scheme_end];
    if scheme.is_empty()
        || !scheme[0].is_ascii_alphabetic()
        || !scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    let tail = &trimmed[scheme_end + 3..];
    let authority_end = tail.find(['/', '?', '#', '\\']).unwrap_or(tail.len());
    tail[..authority_end].contains('@')
}

fn merge_value_is_safe(value: &YamlValue, in_proxy_providers: bool) -> bool {
    match value {
        YamlValue::Mapping(map) => {
            for (k, v) in map {
                let Some(key) = k.as_str() else {
                    return false;
                };
                if is_sensitive_merge_key(key) {
                    return false;
                }
                if in_proxy_providers
                    && matches!(key.trim().to_ascii_lowercase().as_str(), "url" | "urls")
                {
                    return false;
                }
                let child_in_providers = key.trim().eq_ignore_ascii_case("proxy-providers");
                if !merge_value_is_safe(v, child_in_providers || in_proxy_providers) {
                    return false;
                }
            }
            true
        }
        YamlValue::Sequence(seq) => seq
            .iter()
            .all(|v| merge_value_is_safe(v, in_proxy_providers)),
        YamlValue::String(text) => !yaml_string_has_userinfo(text),
        _ => true,
    }
}

pub fn validate_merge_yaml_for_backup(text: &str, index: usize) -> Result<(), BackupError> {
    if text.trim().is_empty() {
        return Ok(());
    }
    let value = validate_merge_syntax(text).map_err(|_| BackupError::InvalidMerge { index })?;
    if let Some(value) = value
        && !merge_value_is_safe(&value, false)
    {
        return Err(BackupError::UnsafeMergeContent { index });
    }
    Ok(())
}

pub fn export_backup_no_clobber(path: &Path, file: &BackupFile) -> Result<usize, BackupError> {
    validate_export_destination(path)?;
    let bytes = file.to_json_bytes()?;
    write_new_immutable(path, &bytes).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            BackupError::DestinationExists
        } else {
            BackupError::io("写入导出备份", e)
        }
    })?;
    Ok(bytes.len())
}

pub fn has_unc_or_verbatim_prefix(path: &Path) -> bool {
    if let Some(Component::Prefix(prefix)) = path.components().next()
        && !matches!(prefix.kind(), Prefix::Disk(_))
    {
        return true;
    }
    let text = path.as_os_str().to_string_lossy();
    let bytes = text.as_bytes();
    bytes.len() >= 2 && matches!(bytes[0], b'\\' | b'/') && matches!(bytes[1], b'\\' | b'/')
}

pub fn validate_local_backup_path_shape(path: &Path) -> Result<(), BackupError> {
    if has_unc_or_verbatim_prefix(path) {
        return Err(BackupError::NonLocalPath);
    }
    if path.as_os_str().is_empty()
        || path.file_name().is_none()
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(BackupError::InvalidSourceFile);
    }
    Ok(())
}

pub fn validate_export_destination(path: &Path) -> Result<(), BackupError> {
    validate_local_backup_path_shape(path)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err(BackupError::DestinationExists);
    }
    Ok(())
}

pub fn read_import_backup_file(path: &Path) -> Result<BackupFile, BackupError> {
    validate_local_backup_path_shape(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| BackupError::io("检查导入文件", e))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(BackupError::InvalidSourceFile);
    }
    if meta.len() == 0 {
        return Err(BackupError::EmptyFile);
    }
    if meta.len() > MAX_BACKUP_BYTES as u64 {
        return Err(BackupError::TooLarge {
            limit: MAX_BACKUP_BYTES,
        });
    }
    let file = fs::File::open(path).map_err(|e| BackupError::io("打开导入文件", e))?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_BACKUP_BYTES));
    file.take((MAX_BACKUP_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| BackupError::io("读取导入文件", e))?;
    BackupFile::from_json_bytes(&buf)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sample_file(settings: &AppSettings) -> BackupFile {
        BackupFile::new(
            BackupPreferences::from_settings(settings),
            vec![MergeTemplateEntry {
                target: MergeTarget::Global,
                content: "append-rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n".into(),
            }],
        )
    }

    #[test]
    fn round_trip_excludes_secret_runtime_and_subscription_data() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(dir.path());
        let mut settings = AppSettings::default();
        let secret = settings.controller_secret.clone();
        settings.system_proxy_enabled = true;
        settings.tun_enabled = true;
        settings.custom_core_path = Some(PathBuf::from("D:\\private-dir\\mihomo.exe"));
        settings.extra.insert(
            "private_unknown".into(),
            serde_json::Value::String("do-not-export".into()),
        );
        let file = sample_file(&settings);
        let bytes = file.to_json_bytes().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains(&secret));
        assert!(!text.contains("controller_secret"));
        assert!(!text.contains("system_proxy_enabled"));
        assert!(!text.contains("tun_enabled"));
        assert!(!text.contains("custom_core_path"));
        assert!(!text.contains("private_unknown"));
        assert!(!text.contains("do-not-export"));

        let parsed = BackupFile::from_json_bytes(&bytes).unwrap();
        let mut current = AppSettings {
            controller_secret: secret.clone(),
            ..AppSettings::default()
        };
        current
            .extra
            .insert("keep_extra".into(), serde_json::Value::from(7));
        let merged = parsed.preferences.apply_to(&current);
        assert_eq!(merged.controller_secret, secret);
        assert_eq!(
            merged.extra.get("keep_extra"),
            Some(&serde_json::Value::from(7))
        );
        assert!(paths.settings_json().starts_with(dir.path()));
    }

    #[test]
    fn rejects_unknown_fields_wrong_schema_and_oversize() {
        let settings = AppSettings::default();
        let file = sample_file(&settings);
        let mut value: serde_json::Value =
            serde_json::from_slice(&file.to_json_bytes().unwrap()).unwrap();
        value["unexpected"] = serde_json::Value::from(1);
        assert!(matches!(
            BackupFile::from_json_bytes(&serde_json::to_vec(&value).unwrap()),
            Err(BackupError::InvalidJson)
        ));

        let mut v2 = file.clone();
        v2.schema_version = 99;
        assert!(matches!(
            v2.to_json_bytes(),
            Err(BackupError::UnsupportedSchema { found: 99 })
        ));

        let mut huge = file;
        huge.merge_templates[0].content = "x".repeat(MAX_BACKUP_BYTES + 1);
        assert!(huge.to_json_bytes().is_err());
    }

    #[test]
    fn sensitive_merge_keys_and_subscription_provider_urls_rejected() {
        for yaml in [
            "secret: my-controller-secret\n",
            "append-proxies:\n  - name: custom\n    type: ss\n    password: super-secret-pass\n",
            "proxy-providers:\n  sub:\n    type: http\n    url: https://example.com/sub?token=abc\n",
            "proxies:\n  - {name: v, type: vless, uuid: 11111111-1111-1111-1111-111111111111}\n",
        ] {
            assert!(matches!(
                validate_merge_yaml_for_backup(yaml, 0),
                Err(BackupError::UnsafeMergeContent { .. })
            ));
        }
        assert!(validate_merge_yaml_for_backup("dns:\n  ipv6: true\n", 0).is_ok());
    }

    #[test]
    fn no_clobber_export_and_bounded_regular_import() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("backup.json");
        let settings = AppSettings::default();
        let file = sample_file(&settings);
        export_backup_no_clobber(&dest, &file).unwrap();
        let before = fs::read(&dest).unwrap();
        assert_eq!(
            export_backup_no_clobber(&dest, &file).unwrap_err(),
            BackupError::DestinationExists
        );
        assert_eq!(fs::read(&dest).unwrap(), before);
        assert_eq!(read_import_backup_file(&dest).unwrap(), file);

        let link_dir = dir.path().join("adir");
        fs::create_dir(&link_dir).unwrap();
        assert!(read_import_backup_file(&link_dir).is_err());
        fs::write(
            dir.path().join("big.json"),
            vec![b' '; MAX_BACKUP_BYTES + 1],
        )
        .unwrap();
        assert!(matches!(
            read_import_backup_file(&dir.path().join("big.json")),
            Err(BackupError::TooLarge { .. })
        ));
    }

    #[test]
    fn all_sensitive_aliases_and_mixed_case_userinfo_rejected_on_export_and_import() {
        let base = sample_file(&AppSettings::default());
        let marker = "m75-super-private-marker-778899";
        let keys = [
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
            "access-token",
            "access_token",
            "refresh-token",
            "refresh_token",
            "id-token",
            "id_token",
            "client-secret",
            "client_secret",
            "client-key",
            "private-key",
            "private_key",
            "api-key",
            "api_key",
            "apikey",
            "x-api-key",
            "x_api_key",
            "secret-key",
            "secret_key",
            "shared-secret",
            "shared_secret",
            "controller-secret",
            "controller_secret",
            "uuid",
            "psk",
            "authorization",
            "proxy-authorization",
            "auth",
            "auth-str",
            "auth_str",
            "AUTH_STR",
            "cookie",
            "cookies",
            "passphrase",
            "private-key-passphrase",
            "private_key_passphrase",
            "credential",
            "credentials",
            "username",
        ];
        for key in keys {
            let yaml = format!("custom-layer:\n  \"{key}\": \"{marker}\"\n");
            assert!(
                matches!(
                    validate_merge_yaml_for_backup(&yaml, 0),
                    Err(BackupError::UnsafeMergeContent { index: 0 })
                ),
                "key {key} was not rejected by validator"
            );
            let mut file = base.clone();
            file.merge_templates[0].content = yaml;
            let export_err = file.to_json_bytes().unwrap_err();
            let forged = serde_json::to_vec(&file).unwrap();
            let import_err = BackupFile::from_json_bytes(&forged).unwrap_err();
            for err in [export_err, import_err] {
                assert!(matches!(err, BackupError::UnsafeMergeContent { index: 0 }));
                assert!(!err.to_string().contains(marker));
                assert!(!err.user_message().contains(marker));
                assert!(!format!("{err:?}").contains(marker));
            }
        }

        let hy2 = format!(
            "append-proxies:\n  - name: hy2\n    type: hysteria2\n    server: 127.0.0.1\n    port: 443\n    auth-str: {marker}\n"
        );
        assert!(matches!(
            validate_merge_yaml_for_backup(&hy2, 0),
            Err(BackupError::UnsafeMergeContent { .. })
        ));

        for uri in [
            "HTTPS://alice:UriPassSecret99@example.com/dns-query",
            "hTtPs://bob:UriPassSecret99@example.com/path",
            "SOCKS5://user:UriPassSecret99@127.0.0.1:1080",
            "socks5h://token-only@host:1080",
            "Custom+Scheme.v1://u:p@example.org/x",
        ] {
            let yaml = format!("dns:\n  nameserver:\n    - '{uri}'\n");
            let mut file = base.clone();
            file.merge_templates[0].content = yaml;
            let export_err = file.to_json_bytes().unwrap_err();
            let forged = serde_json::to_vec(&file).unwrap();
            let import_err = BackupFile::from_json_bytes(&forged).unwrap_err();
            for err in [export_err, import_err] {
                assert!(matches!(err, BackupError::UnsafeMergeContent { index: 0 }));
                assert!(!err.to_string().contains("UriPassSecret99"));
                assert!(!format!("{err:?}").contains("UriPassSecret99"));
            }
        }

        assert!(!yaml_string_has_userinfo("HTTPS://doh.pub/dns-query"));
        assert!(!yaml_string_has_userinfo(
            "DOMAIN-SUFFIX,example.com,DIRECT"
        ));
        assert!(yaml_string_has_userinfo("  HtTpS://u:p@example.com/x  "));
        assert!(
            validate_merge_yaml_for_backup(
                "dns:\n  nameserver:\n    - 'HTTPS://doh.pub/dns-query'\n",
                0
            )
            .is_ok()
        );
    }

    #[test]
    fn unc_and_verbatim_paths_rejected_before_io_and_local_disk_allowed() {
        let settings = AppSettings::default();
        let file = sample_file(&settings);
        let paths: Vec<PathBuf> = [
            r"\\nonexistent-r1-share.invalid\backup-share\file.json",
            r"\\?\UNC\nonexistent-r1-share.invalid\backup-share\file.json",
            "//nonexistent-r1-share.invalid/backup-share/file.json",
            "//?/UNC/nonexistent-r1-share.invalid/backup-share/file.json",
            r"\\.\pipe\m75-backup-test",
            r"\\?\C:\local-verbose\file.json",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();

        for path in &paths {
            assert!(
                has_unc_or_verbatim_prefix(path),
                "prefix not flagged for {path:?}"
            );
            for err in [
                validate_local_backup_path_shape(path).unwrap_err(),
                validate_export_destination(path).unwrap_err(),
                read_import_backup_file(path).unwrap_err(),
                export_backup_no_clobber(path, &file).unwrap_err(),
            ] {
                assert_eq!(err, BackupError::NonLocalPath);
                assert!(!err.to_string().contains("nonexistent-r1-share"));
                assert!(!format!("{err:?}").contains("nonexistent-r1-share"));
            }
        }

        #[cfg(windows)]
        {
            assert!(matches!(
                Path::new(r"\\server\share\f.json").components().next(),
                Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::UNC { .. })
            ));
            assert!(matches!(
                Path::new(r"\\?\UNC\server\share\f.json").components().next(),
                Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::VerbatimUNC { .. })
            ));
        }

        let dir = tempfile::tempdir().unwrap();
        let local_new = dir.path().join("new-local-backup.json");
        assert!(!has_unc_or_verbatim_prefix(&local_new));
        assert!(validate_local_backup_path_shape(&local_new).is_ok());
        assert!(validate_export_destination(&local_new).is_ok());
        assert!(
            !local_new.exists(),
            "pure destination validation must not create files"
        );

        #[cfg(windows)]
        assert!(validate_local_backup_path_shape(Path::new(r"C:\plain-local\backup.json")).is_ok());
    }

    #[test]
    fn invalid_preferences_rejected() {
        let mut p = BackupPreferences::from_settings(&AppSettings::default());
        p.mixed_port = 80;
        assert!(p.validate().is_err());
        p.mixed_port = 7890;
        p.test_url = "https://user:pass@example.com/test".into();
        assert!(p.validate().is_err());
        p.test_url = "https://example.com/test".into();
        p.global_hotkeys = GlobalHotkeys {
            toggle_system_proxy: Some("Ctrl+P".into()),
            cycle_proxy_mode: Some("Ctrl+P".into()),
        };
        assert!(p.validate().is_err());
    }
}
