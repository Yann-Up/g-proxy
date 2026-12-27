use std::path::{Path, PathBuf};

use core_manager::ConfigError;

use crate::redact::redact_text;

pub use core_manager::merge::{
    ConfigNotice, MAX_MERGE_YAML_BYTES, MergeTarget, MergeWriteCondition,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeOpenMode {
    Directory,
    Editor,
}

#[derive(Clone, PartialEq, Eq)]
pub struct MergeDocument {
    pub target: MergeTarget,
    pub path: PathBuf,
    pub directory: PathBuf,
    pub exists: bool,
    pub content: String,
    pub content_sha256: Option<String>,
}

impl std::fmt::Debug for MergeDocument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MergeDocument")
            .field("target", &self.target)
            .field("path", &self.path)
            .field("directory", &self.directory)
            .field("exists", &self.exists)
            .field("content_bytes", &self.content.len())
            .field("content", &"<redacted>")
            .field("content_sha256", &self.content_sha256)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MergeValidationReport {
    pub target: MergeTarget,
    pub base_profile_id: Option<String>,
    pub valid: bool,
    pub error: Option<String>,
    pub notices: Vec<ConfigNotice>,
    pub effective_config_yaml: Option<String>,
}

impl std::fmt::Debug for MergeValidationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MergeValidationReport")
            .field("target", &self.target)
            .field("base_profile_id", &self.base_profile_id)
            .field("valid", &self.valid)
            .field("error", &self.error)
            .field("notices", &self.notices)
            .field(
                "effective_config_bytes",
                &self.effective_config_yaml.as_ref().map(String::len),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeApplyResult {
    pub target: MergeTarget,
    pub path: PathBuf,
    pub content_sha256: Option<String>,
    pub applied_to_core: bool,
    pub active_config_generation: Option<String>,
    pub core_generation: Option<String>,
    pub validation: MergeValidationReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOpenResult {
    pub target: MergeTarget,
    pub directory: PathBuf,
    pub file_path: PathBuf,
    pub exists: bool,
    pub launched: bool,
    pub editor_deferred: bool,
}

pub trait ConfigShellBackend: Send + Sync {
    fn open_directory(&self, path: &Path) -> anyhow::Result<()>;

    fn supports_open_file(&self) -> bool {
        false
    }

    fn open_file(&self, _path: &Path) -> anyhow::Result<()> {
        anyhow::bail!(
            "opening merge files in a default editor is unsupported by this shell backend"
        )
    }
}

#[derive(Debug, Default)]
pub struct PlatformConfigShellBackend;

impl ConfigShellBackend for PlatformConfigShellBackend {
    fn open_directory(&self, path: &Path) -> anyhow::Result<()> {
        gpui_proxy_platform::shell::open_directory(path)
    }
}

pub(crate) fn safe_merge_config_error(err: &ConfigError, secret: &str) -> String {
    match err {
        ConfigError::DuplicateDirectiveName { section, .. } => {
            format!("duplicate item name across merge directives in '{section}'")
        }
        ConfigError::DuplicateItemName { section, .. } => {
            format!("duplicate item name in '{section}'")
        }
        ConfigError::InvalidReference { .. } => {
            "proxy group references an unknown proxy or target".to_string()
        }
        ConfigError::MissingProvider { .. } => {
            "proxy group references a missing proxy-provider".to_string()
        }
        _ => redact_text(&err.to_string(), &[secret]),
    }
}

pub(crate) fn merge_validation_limit_report(target: MergeTarget) -> MergeValidationReport {
    MergeValidationReport {
        target,
        base_profile_id: None,
        valid: false,
        error: Some(format!(
            "merge input exceeds the {MAX_MERGE_YAML_BYTES}-byte limit"
        )),
        notices: Vec::new(),
        effective_config_yaml: None,
    }
}
