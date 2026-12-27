#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MissingProfilePolicy {
    #[default]
    Reject,
    SkipMissing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackupImportOptions {
    pub missing_profile_policy: MissingProfilePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupExportReport {
    pub schema_version: u32,
    pub bytes_written: usize,
    pub template_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupImportReport {
    pub schema_version: u32,
    pub imported_templates: usize,
    pub skipped_templates: usize,
    pub committed: bool,
    pub applied_to_core: bool,
    pub warnings: Vec<String>,
}
