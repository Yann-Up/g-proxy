use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use core_manager::logs::{
    current_user_home_dir, redact_diagnostic_log_line, redact_diagnostic_text,
};
use core_manager::merge::{
    MergeTarget, generate_semantic_candidate_with_layers, read_merge_file,
    redact_effective_config_yaml,
};
use core_manager::settings::CoreSettingsSnapshot;
use core_manager::subscription::ParseLimits;
use core_manager::transaction::write_new_immutable;
use serde::{Deserialize, Serialize};
use subscription::profile::ProfileStore;

use crate::actor::{ActorState, latest_revision_on_disk};
use crate::error::{AppError, AppErrorKind};
use crate::host_switch::HostKind;
use crate::snapshot::{
    CoreLifecycleState, CoreStatusSnapshot, LogLine, ServiceSnapshot, SystemProxyOwnership,
    SystemProxySnapshot, TunSnapshot,
};

pub const DIAGNOSTIC_BUNDLE_VERSION: u32 = 1;
pub const MAX_DIAGNOSTIC_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DIAGNOSTIC_LOG_ENTRIES: usize = 500;
pub const MAX_DIAGNOSTIC_LOG_LINE_CHARS: usize = 1024;
pub const MAX_DIAGNOSTIC_CONFIG_YAML_CHARS: usize = 96 * 1024;

pub fn default_diagnostic_file_name(now_unix_secs: u64) -> String {
    format!("gproxy-diagnostics-{now_unix_secs}.json")
}

pub fn redact_diagnostic_error_text(raw: &str) -> String {
    let unc_cleaned = redact_unc_path_tokens(raw);
    let path_cleaned = redact_drive_path_tokens(&unc_cleaned);
    let home = current_user_home_dir();
    redact_diagnostic_log_line(&path_cleaned, &[], home.as_deref(), 240)
}

fn redact_unc_path_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut i = 0;
    while i + 2 < bytes.len() {
        let verbatim = bytes[i..].len() >= 8
            && bytes[i..i + 2] == *b"\\\\"
            && bytes[i + 2] == b'?'
            && bytes[i + 3] == b'\\'
            && bytes[i + 4..i + 8].eq_ignore_ascii_case(b"UNC\\");
        let pair = bytes[i] == bytes[i + 1] && (bytes[i] == b'\\' || bytes[i] == b'/');
        if (verbatim || pair) && unc_boundary_before(text, i) {
            let mut end = i + 2;
            for (offset, ch) in text[i + 2..].char_indices() {
                if ch.is_whitespace()
                    || ch.is_control()
                    || matches!(ch, '"' | '\'' | '`' | '<' | '>' | ')' | ']')
                {
                    break;
                }
                end = i + 2 + offset + ch.len_utf8();
            }
            out.push_str(&text[cursor..i]);
            out.push_str("<path>");
            i = end.max(i + 2);
            cursor = i;
            continue;
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    out.push_str(&text[cursor..]);
    out
}

fn unc_boundary_before(text: &str, start: usize) -> bool {
    start == 0
        || text[..start]
            .chars()
            .next_back()
            .is_none_or(|ch| !ch.is_alphanumeric() && !matches!(ch, '_' | ':' | '/' | '\\'))
}

fn redact_drive_path_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && matches!(bytes[i + 2], b'\\' | b'/')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let start = i;
            let mut end = start + 3;
            for (offset, ch) in text[end..].char_indices() {
                if ch.is_whitespace()
                    || matches!(ch, '"' | '\'' | '`' | '<' | '>' | ')' | ']' | ',')
                {
                    break;
                }
                end = start + 3 + offset + ch.len_utf8();
            }
            loop {
                let mut after_ws = end;
                while after_ws < bytes.len() && bytes[after_ws].is_ascii_whitespace() {
                    after_ws += 1;
                }
                if after_ws == end || after_ws >= bytes.len() {
                    break;
                }
                let mut tok_end = after_ws;
                for (offset, ch) in text[after_ws..].char_indices() {
                    if ch.is_whitespace()
                        || matches!(ch, '"' | '\'' | '`' | '<' | '>' | ')' | ']' | ',')
                    {
                        break;
                    }
                    tok_end = after_ws + offset + ch.len_utf8();
                }
                if text[after_ws..tok_end].contains(['\\', '/']) {
                    end = tok_end;
                } else {
                    break;
                }
            }
            out.push_str(&text[cursor..start]);
            out.push_str("<path>");
            i = end;
            cursor = i;
            continue;
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    out.push_str(&text[cursor..]);
    out
}

#[derive(Clone, PartialEq, Eq)]
pub struct DiagnosticExportResult {
    pub path: PathBuf,
    pub bytes_written: u64,
    pub log_entries: usize,
    pub config_available: bool,
}

impl fmt::Debug for DiagnosticExportResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiagnosticExportResult")
            .field("path", &"<redacted-path>")
            .field("bytes_written", &self.bytes_written)
            .field("log_entries", &self.log_entries)
            .field("config_available", &self.config_available)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticSystemInfo {
    pub os: String,
    pub arch: String,
    pub family: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticHostSummary {
    pub active_host: String,
    pub host_switch_pending: bool,
    pub service_installed: bool,
    pub service_connected: bool,
    pub service_reconnecting: bool,
    pub service_connection: String,
    pub tun_enabled: bool,
    pub tun_active: bool,
    pub tun_stack: String,
    pub system_proxy_enabled: bool,
    pub system_proxy_ownership: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCoreSummary {
    pub state: String,
    pub running: bool,
    pub desired_running: bool,
    pub pid: Option<u32>,
    pub mixed_port: Option<u16>,
    pub controller_port: Option<u16>,
    pub version: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticLogEntry {
    pub seq: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticLogsSummary {
    pub stream_status: String,
    pub received_total: u64,
    pub evicted_oldest: u64,
    pub dropped_frames: u64,
    pub truncated: bool,
    pub entries: Vec<DiagnosticLogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticConfigSummary {
    pub available: bool,
    pub source: String,
    pub proxy_count: usize,
    pub proxy_group_count: usize,
    pub rule_count: usize,
    pub proxy_provider_count: usize,
    pub rule_provider_count: usize,
    pub mode: Option<String>,
    pub log_level: Option<String>,
    pub allow_lan: Option<bool>,
    pub mixed_port: Option<u64>,
    pub tun_enable: Option<bool>,
    pub dns_enhanced_mode: Option<String>,
    pub redacted_yaml: Option<String>,
    pub yaml_truncated: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBundle {
    pub schema_version: u32,
    pub generated_at_unix_ms: u64,
    pub app_version: String,
    pub system: DiagnosticSystemInfo,
    pub host: DiagnosticHostSummary,
    pub core: DiagnosticCoreSummary,
    pub logs: DiagnosticLogsSummary,
    pub config: DiagnosticConfigSummary,
}

struct ExportInput {
    destination: PathBuf,
    home_dir: Option<PathBuf>,
    secrets: Vec<String>,
    core: CoreStatusSnapshot,
    active_host: HostKind,
    host_switch_pending: bool,
    tun: TunSnapshot,
    service: ServiceSnapshot,
    system_proxy: SystemProxySnapshot,
    log_status: String,
    log_dropped_frames: u64,
    log_received_total: u64,
    log_evicted_oldest: u64,
    log_window_truncated: bool,
    log_lines: Vec<LogLine>,
    paths: core_manager::AppPaths,
    core_settings: CoreSettingsSnapshot,
}

impl DiagnosticConfigSummary {
    fn unavailable(source: &str, code: &str) -> Self {
        Self {
            available: false,
            source: source.to_string(),
            proxy_count: 0,
            proxy_group_count: 0,
            rule_count: 0,
            proxy_provider_count: 0,
            rule_provider_count: 0,
            mode: None,
            log_level: None,
            allow_lan: None,
            mixed_port: None,
            tun_enable: None,
            dns_enhanced_mode: None,
            redacted_yaml: None,
            yaml_truncated: false,
            error: Some(code.to_string()),
        }
    }
}

pub fn validate_diagnostic_destination(path: &Path) -> Result<(), AppError> {
    let lossy = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || lossy.contains("://")
        || lossy.trim() != lossy
    {
        return Err(diagnostic_error(
            "导出目标必须是有效的本机绝对文件路径（.json）",
        ));
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(diagnostic_error("导出目标文件名无效，诊断包未导出"));
    };
    if file_name.is_empty()
        || !path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return Err(diagnostic_error("诊断包目标文件扩展名必须为 .json"));
    }
    let Some(parent) = path.parent() else {
        return Err(diagnostic_error("导出目标缺少父目录，诊断包未导出"));
    };
    let parent_meta = fs::symlink_metadata(parent).map_err(|err| map_export_io_error(&err))?;
    if !parent_meta.is_dir() || parent_meta.file_type().is_symlink() {
        return Err(diagnostic_error("导出目标父目录不可用或为重解析点"));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(diagnostic_error("导出目标不能是符号链接，诊断包未写入"))
            } else {
                Err(io_already_exists_error())
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(map_export_io_error(&err)),
    }
}

fn diagnostic_error(message: &str) -> AppError {
    AppError::new(AppErrorKind::StorageFailed, message)
}

fn io_already_exists_error() -> AppError {
    diagnostic_error("目标文件已存在，未覆盖任何现有文件；请更换文件名后重试")
}

fn map_export_io_error(err: &std::io::Error) -> AppError {
    match err.kind() {
        std::io::ErrorKind::AlreadyExists => io_already_exists_error(),
        std::io::ErrorKind::PermissionDenied => {
            diagnostic_error("没有目标目录的写入权限，诊断包未导出")
        }
        std::io::ErrorKind::InvalidInput => diagnostic_error("导出目标路径参数无效，诊断包未导出"),
        std::io::ErrorKind::NotFound => diagnostic_error("导出目标目录不存在，诊断包未导出"),
        _ => diagnostic_error("诊断包原子写入失败，未覆盖现有文件"),
    }
}

impl ActorState {
    pub(crate) async fn export_diagnostics_inner(
        &mut self,
        destination: PathBuf,
    ) -> Result<DiagnosticExportResult, AppError> {
        if matches!(
            self.snapshot.phase,
            crate::snapshot::ActorPhase::ShuttingDown | crate::snapshot::ActorPhase::Stopped
        ) {
            return Err(AppError::shutting_down());
        }

        let (log_lines, log_received_total, log_evicted_oldest, log_window_truncated) = {
            let guard = self
                .streams_rt
                .log_buffer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let skip = guard
                .entries
                .len()
                .saturating_sub(MAX_DIAGNOSTIC_LOG_ENTRIES);
            let tail: Vec<LogLine> = guard.entries.iter().skip(skip).cloned().collect();
            (
                tail,
                guard.received_total,
                guard.evicted_oldest,
                guard.entries.len() > MAX_DIAGNOSTIC_LOG_ENTRIES,
            )
        };

        let secret = self.storage.settings.controller_secret.clone();
        let input = ExportInput {
            destination,
            home_dir: current_user_home_dir(),
            secrets: vec![secret.clone()],
            core: self.snapshot.core.clone(),
            active_host: self.snapshot.active_host,
            host_switch_pending: self.host.host_switch.is_some(),
            tun: self.snapshot.tun.clone(),
            service: self.snapshot.service.clone(),
            system_proxy: self.snapshot.system_proxy.clone(),
            log_status: format!("{:?}", self.snapshot.streams.logs.status).to_ascii_lowercase(),
            log_dropped_frames: self.snapshot.streams.logs.dropped_frames,
            log_received_total,
            log_evicted_oldest,
            log_window_truncated,
            log_lines,
            paths: self.storage.paths.clone(),
            core_settings: self.storage.settings.core_settings_snapshot(),
        };

        tokio::task::spawn_blocking(move || build_and_write_bundle(input))
            .await
            .map_err(|_| diagnostic_error("诊断包后台任务异常终止，未确认导出文件"))?
    }
}

fn build_and_write_bundle(input: ExportInput) -> Result<DiagnosticExportResult, AppError> {
    validate_diagnostic_destination(&input.destination)?;

    let secret_refs: Vec<&str> = input.secrets.iter().map(String::as_str).collect();
    let home = input.home_dir.as_deref();

    let core_last_error = input
        .core
        .last_error
        .as_deref()
        .map(|msg| redact_diagnostic_text(msg, &secret_refs, home, 600));
    let core_version = input
        .core
        .version
        .as_deref()
        .map(|v| redact_diagnostic_text(v, &secret_refs, home, 64));

    let log_entries: Vec<DiagnosticLogEntry> = input
        .log_lines
        .iter()
        .map(|line| DiagnosticLogEntry {
            seq: line.seq,
            level: redact_diagnostic_text(&line.log_type, &secret_refs, home, 24)
                .to_ascii_lowercase(),
            message: redact_diagnostic_log_line(
                &line.payload,
                &secret_refs,
                home,
                MAX_DIAGNOSTIC_LOG_LINE_CHARS,
            ),
        })
        .collect();

    let config = build_config_summary(&input.paths, &input.core_settings, &secret_refs, home);

    let generated_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));

    let bundle = DiagnosticBundle {
        schema_version: DIAGNOSTIC_BUNDLE_VERSION,
        generated_at_unix_ms,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        system: DiagnosticSystemInfo {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            family: std::env::consts::FAMILY.to_string(),
        },
        host: DiagnosticHostSummary {
            active_host: match input.active_host {
                HostKind::Local => "local".to_string(),
                HostKind::Service => "service".to_string(),
            },
            host_switch_pending: input.host_switch_pending,
            service_installed: input.service.installed,
            service_connected: input.service.connected,
            service_reconnecting: input.service.reconnecting,
            service_connection: format!("{:?}", input.service.connection).to_ascii_lowercase(),
            tun_enabled: input.tun.enabled,
            tun_active: input.tun.active,
            tun_stack: redact_diagnostic_text(&input.tun.stack, &secret_refs, home, 32),
            system_proxy_enabled: input.system_proxy.enabled,
            system_proxy_ownership: match input.system_proxy.ownership {
                SystemProxyOwnership::Unowned => "unowned",
                SystemProxyOwnership::Applied => "applied",
                SystemProxyOwnership::ExternalModification => "external_modification",
                SystemProxyOwnership::WriteInProgress => "write_in_progress",
                SystemProxyOwnership::RecoveryRequired => "recovery_required",
            }
            .to_string(),
        },
        core: DiagnosticCoreSummary {
            state: core_state_name(input.core.state).to_string(),
            running: input.core.is_running(),
            desired_running: input.core.desired_running,
            pid: input.core.pid,
            mixed_port: input.core.mixed_port,
            controller_port: input.core.controller_port,
            version: core_version,
            last_error: core_last_error,
        },
        logs: DiagnosticLogsSummary {
            stream_status: input.log_status,
            received_total: input.log_received_total,
            evicted_oldest: input.log_evicted_oldest,
            dropped_frames: input.log_dropped_frames,
            truncated: input.log_evicted_oldest > 0 || input.log_window_truncated,
            entries: log_entries,
        },
        config,
    };

    let bytes = serde_json::to_vec_pretty(&bundle)
        .map_err(|_| diagnostic_error("诊断包序列化失败，未写入目标文件"))?;
    if bytes.len() > MAX_DIAGNOSTIC_BUNDLE_BYTES {
        return Err(diagnostic_error("诊断包内容超出大小上限，未写入目标文件"));
    }

    validate_diagnostic_destination(&input.destination)?;
    write_new_immutable(&input.destination, &bytes).map_err(|e| map_export_io_error(&e))?;
    let committed = fs::symlink_metadata(&input.destination)
        .map_err(|_| diagnostic_error("诊断包提交后无法回读目标文件"))?;
    if !committed.is_file()
        || committed.file_type().is_symlink()
        || committed.len() != bytes.len() as u64
    {
        return Err(diagnostic_error("诊断包提交后文件校验失败"));
    }

    Ok(DiagnosticExportResult {
        path: input.destination,
        bytes_written: bytes.len() as u64,
        log_entries: bundle.logs.entries.len(),
        config_available: bundle.config.available,
    })
}

fn build_config_summary(
    paths: &core_manager::AppPaths,
    core_settings: &CoreSettingsSnapshot,
    secret_refs: &[&str],
    home: Option<&Path>,
) -> DiagnosticConfigSummary {
    let store = ProfileStore::new(paths.root().to_path_buf());
    let profiles_file = match store.load_profiles() {
        Ok(file) => file,
        Err(_) => {
            return DiagnosticConfigSummary::unavailable("none", "profiles_index_unreadable");
        }
    };
    let active_entry = profiles_file
        .active_profile_id
        .as_deref()
        .and_then(|id| profiles_file.profiles.iter().find(|entry| entry.id == id));

    let source_yaml = match active_entry {
        Some(entry) => {
            let revision = entry
                .active_revision
                .clone()
                .or_else(|| latest_revision_on_disk(paths, &entry.id));
            match revision {
                Some(rev) => match store.read_source_revision(&entry.id, &rev) {
                    Ok(text) => Some(text),
                    Err(_) => {
                        return DiagnosticConfigSummary::unavailable(
                            "active-profile-semantic",
                            "source_revision_unreadable",
                        );
                    }
                },
                None => None,
            }
        }
        None => None,
    };

    let global_merge = match read_merge_file(paths, &MergeTarget::Global) {
        Ok(text) => text,
        Err(_) => {
            return DiagnosticConfigSummary::unavailable("none", "global_merge_unreadable");
        }
    };
    let profile_merge = match active_entry {
        Some(entry) => match read_merge_file(
            paths,
            &MergeTarget::Profile {
                profile_id: entry.id.clone(),
            },
        ) {
            Ok(text) => text,
            Err(_) => {
                return DiagnosticConfigSummary::unavailable(
                    "active-profile-semantic",
                    "profile_merge_unreadable",
                );
            }
        },
        None => None,
    };

    let (semantic_yaml, _notices, _hash) = match generate_semantic_candidate_with_layers(
        source_yaml.as_deref(),
        global_merge.as_deref(),
        profile_merge.as_deref(),
        core_settings,
        &ParseLimits::default(),
    ) {
        Ok(generated) => generated,
        Err(_) => {
            return DiagnosticConfigSummary::unavailable("candidate", "semantic_candidate_invalid");
        }
    };

    let redacted = match redact_effective_config_yaml(&semantic_yaml) {
        Ok(text) => text,
        Err(_) => {
            return DiagnosticConfigSummary::unavailable(
                "candidate",
                "effective_config_redaction_failed",
            );
        }
    };

    let value = core_manager::parse_yaml_value_bounded(&redacted, &ParseLimits::default()).ok();
    let seq_count = |key: &str| {
        value
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_sequence())
            .map_or(0, Vec::len)
    };
    let map_count = |key: &str| {
        value
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_mapping())
            .map_or(0, |m| m.len())
    };
    let field_str = |key: &str, max_chars: usize| {
        value
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_str())
            .map(|s| redact_diagnostic_text(s, secret_refs, home, max_chars))
    };
    let sub_bool = |parent: &str, key: &str| {
        value
            .as_ref()
            .and_then(|v| v.get(parent))
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_bool())
    };
    let sub_str = |parent: &str, key: &str| {
        value
            .as_ref()
            .and_then(|v| v.get(parent))
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_str())
            .map(|s| redact_diagnostic_text(s, secret_refs, home, 32))
    };

    let yaml_truncated = redacted.chars().count() > MAX_DIAGNOSTIC_CONFIG_YAML_CHARS;
    let safe_yaml = redact_diagnostic_text(
        &redacted,
        secret_refs,
        home,
        MAX_DIAGNOSTIC_CONFIG_YAML_CHARS,
    );

    DiagnosticConfigSummary {
        available: true,
        source: if source_yaml.is_some() {
            "active-profile-semantic"
        } else {
            "bootstrap-template-semantic"
        }
        .to_string(),
        proxy_count: seq_count("proxies"),
        proxy_group_count: seq_count("proxy-groups"),
        rule_count: seq_count("rules"),
        proxy_provider_count: map_count("proxy-providers"),
        rule_provider_count: map_count("rule-providers"),
        mode: field_str("mode", 32),
        log_level: field_str("log-level", 32),
        allow_lan: value
            .as_ref()
            .and_then(|v| v.get("allow-lan"))
            .and_then(|v| v.as_bool()),
        mixed_port: value
            .as_ref()
            .and_then(|v| v.get("mixed-port"))
            .and_then(|v| v.as_u64()),
        tun_enable: sub_bool("tun", "enable"),
        dns_enhanced_mode: sub_str("dns", "enhanced-mode"),
        redacted_yaml: Some(safe_yaml),
        yaml_truncated,
        error: None,
    }
}

fn core_state_name(state: CoreLifecycleState) -> &'static str {
    match state {
        CoreLifecycleState::Stopped => "stopped",
        CoreLifecycleState::Starting => "starting",
        CoreLifecycleState::Running => "running",
        CoreLifecycleState::Restarting { .. } => "restarting",
        CoreLifecycleState::Stopping => "stopping",
        CoreLifecycleState::Crashed => "crashed",
    }
}
