use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gpui_proxy_platform::privilege::{
    AclTarget, PathBoundaryError, ProtectedAclPolicy, ProtectedRootKind, SERVICE_NAME,
    ServicePaths, ancestor_paths_through, apply_protected_acl_by_handle, is_strict_sid_string,
    open_pinned_directory, read_verified_protected_file, service_runtime_dacl_sddl,
    validate_absolute_disk_path, validate_ancestor_chain_by_handle,
    validate_protected_directory_acl, verify_no_reparse_points,
};
use serde::{Deserialize, Serialize};
use service_ipc::SERVICE_PIPE_NAME;

use crate::error::HostError;
use crate::faults::ServiceFaultHooks;

pub const SERVICE_CONFIG_VERSION: u32 = 1;

pub fn service_runtime_acl_policy() -> ProtectedAclPolicy {
    ProtectedAclPolicy {
        require_admin_owner: true,
        require_protected_dacl: true,
    }
}

const SERVICE_CONFIG_FILE_NAME: &str = "settings.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceConfigFile {
    pub version: u32,
    pub authorized_user_sid: String,
    pub service_version: String,
    pub core_sha256: Option<String>,
}

impl Default for ServiceConfigFile {
    fn default() -> Self {
        Self {
            version: SERVICE_CONFIG_VERSION,
            authorized_user_sid: String::new(),
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            core_sha256: None,
        }
    }
}

impl ServiceConfigFile {
    pub fn validate(&self) -> Result<(), HostError> {
        if self.version != SERVICE_CONFIG_VERSION {
            return Err(HostError::InvalidConfig(
                "unsupported service settings.json version".to_string(),
            ));
        }
        if !is_strict_sid_string(&self.authorized_user_sid) {
            return Err(HostError::InvalidConfig(
                "authorized_user_sid must be a strict numeric S-1-... SID".to_string(),
            ));
        }
        if let Some(hash) = self.core_sha256.as_deref()
            && !gpui_proxy_platform::privilege::is_valid_sha256_hex(hash)
        {
            return Err(HostError::InvalidConfig(
                "core_sha256 must be 64 hex characters".to_string(),
            ));
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, HostError> {
        let bytes = read_settings_protected(path).map_err(|e| HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("protected settings.json read rejected: {e}"),
        })?;
        let cfg: Self = serde_json::from_slice(&bytes).map_err(|e| {
            HostError::InvalidConfig(format!("parse service settings.json failed: {e}"))
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path, apply_acl: bool) -> Result<(), HostError> {
        self.validate()?;
        let mut bytes =
            serde_json::to_vec_pretty(self).map_err(|e| HostError::InvalidConfig(e.to_string()))?;
        bytes.push(b'\n');
        core_manager::atomic_write::atomic_write_bytes(path, &bytes).map_err(|e| {
            HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("write service settings.json: {e}"),
            }
        })?;
        if apply_acl {
            apply_runtime_acl(path, AclTarget::File)?;
        }
        Ok(())
    }
}

const MAX_SETTINGS_FILE_BYTES: usize = 64 * 1024;

fn map_path_err(path: &Path, context: &str, err: PathBoundaryError) -> HostError {
    HostError::ProtectedPath {
        path: path.to_path_buf(),
        detail: format!("{context}: {err}"),
    }
}

pub(crate) fn apply_runtime_acl(path: &Path, target: AclTarget) -> Result<(), HostError> {
    apply_protected_acl_by_handle(
        path,
        &service_runtime_dacl_sddl(),
        None,
        service_runtime_acl_policy(),
        target,
    )
    .map_err(|e| HostError::Acl(format!("apply protected DACL on {}: {e}", path.display())))
}

fn normalized_lower(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_under_or_equal(path: &Path, root: &Path) -> bool {
    let p = normalized_lower(path);
    let r = normalized_lower(root);
    p == r
        || p.strip_prefix(&r)
            .is_some_and(|rest| rest.starts_with('\\') && !r.is_empty())
}

/// Creates `target` (including missing ancestors) one directory level at a time with pinned-handle
/// reparse and canonical-path checks on every ancestor BEFORE any child directory is created. Never
/// calls `create_dir_all` before reparse validation. In ACL mode (`enforce_acl`) every service data
/// directory from `ProgramData\gpui-proxy` through `target` receives `service_runtime_dacl_sddl` via
/// a pinned handle and the full chain is verified with `ProtectedRootKind::ProgramData`.
pub(crate) fn ensure_service_dir_tree(target: &Path, enforce_acl: bool) -> Result<(), HostError> {
    validate_absolute_disk_path(target)
        .map_err(|e| map_path_err(target, "target is not a safe absolute disk path", e))?;

    let program_data_root = if enforce_acl {
        let sp = ServicePaths::discover()
            .map_err(|e| map_path_err(target, "discover ProgramData root failed", e))?;
        if !is_under_or_equal(target, &sp.program_data_root) {
            return Err(HostError::ProtectedPath {
                path: target.to_path_buf(),
                detail: format!(
                    "strict protected runtime directory must be under ProgramData root {}",
                    sp.program_data_root.display()
                ),
            });
        }
        Some(sp.program_data_root)
    } else {
        None
    };

    let data_root = program_data_root.as_ref().map(|pd| pd.join("gpui-proxy"));
    let chain = ancestor_paths_through(target)
        .map_err(|e| map_path_err(target, "ancestor chain enumeration failed", e))?;

    let mut pinned_ancestors = Vec::new();
    for anc in &chain {
        match open_pinned_directory(anc, 0) {
            Ok(pinned) => {
                if let (Some(_), Some(data_root)) = (&program_data_root, &data_root)
                    && is_under_or_equal(anc, data_root)
                {
                    apply_runtime_acl(anc, AclTarget::Directory).map_err(|e| {
                        HostError::ProtectedPath {
                            path: anc.clone(),
                            detail: format!("apply pinned directory DACL: {e}"),
                        }
                    })?;
                    // Re-open pinned handle so final handle checks below observe updated DACL.
                    drop(pinned);
                    let reopened = open_pinned_directory(anc, 0)
                        .map_err(|e| map_path_err(anc, "reopen after ACL failed", e))?;
                    pinned_ancestors.push(reopened);
                    continue;
                }
                pinned_ancestors.push(pinned);
            }
            Err(PathBoundaryError::NotFound(_)) => {
                // Parent chain entries are visited root-first and already pinned above.
                std::fs::create_dir(anc).map_err(|e| HostError::ProtectedPath {
                    path: anc.clone(),
                    detail: format!("create single-level directory failed: {e}"),
                })?;
                if enforce_acl
                    && data_root
                        .as_ref()
                        .is_some_and(|dr| is_under_or_equal(anc, dr))
                {
                    apply_runtime_acl(anc, AclTarget::Directory)?;
                }
                let pinned = open_pinned_directory(anc, 0)
                    .map_err(|e| map_path_err(anc, "open newly created directory failed", e))?;
                pinned_ancestors.push(pinned);
            }
            Err(e) => {
                return Err(map_path_err(
                    anc,
                    "pre-create pinned ancestor validation failed",
                    e,
                ));
            }
        }
    }
    drop(pinned_ancestors);

    if let Some(pd_root) = program_data_root {
        validate_ancestor_chain_by_handle(
            target,
            &pd_root,
            ProtectedRootKind::ProgramData,
            service_runtime_acl_policy(),
        )
        .map_err(|e| {
            map_path_err(
                target,
                "pinned ProgramData ancestor chain validation failed",
                e,
            )
        })?;
    }
    Ok(())
}

fn read_settings_protected(path: &Path) -> Result<Vec<u8>, String> {
    validate_absolute_disk_path(path).map_err(|e| format!("invalid settings path: {e}"))?;
    let parent = path
        .parent()
        .ok_or_else(|| "settings path has no parent directory".to_string())?;
    validate_absolute_disk_path(parent).map_err(|e| format!("invalid parent path: {e}"))?;
    verify_no_reparse_points(parent).map_err(|e| format!("settings parent reparse check: {e}"))?;
    if let Ok(sp) = ServicePaths::discover()
        && is_under_or_equal(parent, &sp.program_data_root)
    {
        validate_ancestor_chain_by_handle(
            parent,
            &sp.program_data_root,
            ProtectedRootKind::ProgramData,
            service_runtime_acl_policy(),
        )
        .map_err(|e| format!("settings parent ancestor chain rejected: {e}"))?;
    } else {
        validate_protected_directory_acl(parent, service_runtime_acl_policy())
            .map_err(|e| format!("settings parent directory ACL rejected: {e}"))?;
    }

    let bytes =
        read_verified_protected_file(path, service_runtime_acl_policy(), MAX_SETTINGS_FILE_BYTES)
            .map_err(|e| e.to_string())?;
    if bytes.is_empty() {
        return Err("settings.json is empty".to_string());
    }
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    pub root: PathBuf,
    pub runtime_dir: PathBuf,
    pub providers_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub core_home_dir: PathBuf,
    pub control_dir: PathBuf,
    pub settings_file: PathBuf,
    pub secret_file: PathBuf,
    pub service_state_file: PathBuf,
    pub legacy_secret_file: PathBuf,
    pub legacy_service_state_file: PathBuf,
}

impl HostPaths {
    pub fn from_data_dir(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let runtime_dir = root.join("runtime");
        let control_dir = root.join("control");
        Self {
            secret_file: control_dir.join("secret"),
            service_state_file: control_dir.join("service-state.json"),
            legacy_secret_file: runtime_dir.join("secret"),
            legacy_service_state_file: runtime_dir.join("service-state.json"),
            control_dir,
            providers_dir: root.join("providers"),
            logs_dir: root.join("logs"),
            // Isolated mihomo -d home subdirectory so relative cache/geo writes never
            // share the root containing settings.json, control/secret or runtime/state.json.
            // Only providers/, runtime/generations and runtime/launch are in SAFE_PATHS.
            core_home_dir: root.join("core-home"),
            settings_file: root.join(SERVICE_CONFIG_FILE_NAME),
            root,
            runtime_dir,
        }
    }

    pub fn from_service_paths(sp: &ServicePaths) -> Self {
        Self::from_data_dir(sp.data_dir.clone())
    }

    pub fn prepare(&self, enforce_acl: bool) -> Result<(), HostError> {
        let mut dirs: Vec<&PathBuf> = vec![
            &self.root,
            &self.control_dir,
            &self.runtime_dir,
            &self.providers_dir,
            &self.logs_dir,
            &self.core_home_dir,
        ];
        dirs.sort();
        dirs.dedup();
        for dir in dirs {
            ensure_service_dir_tree(dir, enforce_acl)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct HostOptions {
    pub paths: HostPaths,
    pub core_exe: PathBuf,
    pub pipe_name: String,
    pub authorized_user_sid: String,
    pub expected_core_sha256: Option<String>,
    pub enforce_protected_acl: bool,
    pub enforce_binary_boundary: bool,
    pub force_tun: bool,
    pub max_clients: usize,
    pub max_streams: usize,
    pub read_idle_timeout: Duration,
    pub write_timeout: Duration,
    pub startup_timeout: Duration,
    pub readiness_interval: Duration,
    pub verify_timeout: Duration,
    pub max_port_attempts: usize,
    pub stop_timeout: Duration,
    pub request_timeout: Duration,
    pub auto_restart: bool,
    pub restart_backoffs: Vec<Duration>,
    pub max_restarts_per_minute: usize,
    pub log_max_file_bytes: u64,
    pub log_max_backups: usize,
    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    pub fault_hooks: Arc<ServiceFaultHooks>,
}

impl HostOptions {
    pub fn for_installed_service() -> Result<Self, HostError> {
        let sp = ServicePaths::discover().map_err(|e| HostError::CoreBoundary(e.to_string()))?;
        let paths = HostPaths::from_service_paths(&sp);
        let settings = ServiceConfigFile::load(&paths.settings_file)?;
        Ok(Self {
            paths,
            core_exe: sp.core_exe.clone(),
            pipe_name: SERVICE_PIPE_NAME.to_string(),
            authorized_user_sid: settings.authorized_user_sid,
            expected_core_sha256: settings.core_sha256,
            enforce_protected_acl: true,
            enforce_binary_boundary: true,
            force_tun: true,
            max_clients: 4,
            max_streams: 64,
            read_idle_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(15),
            startup_timeout: Duration::from_secs(10),
            readiness_interval: Duration::from_millis(250),
            verify_timeout: Duration::from_secs(5),
            max_port_attempts: 20,
            stop_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(20),
            auto_restart: true,
            restart_backoffs: vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(10),
            ],
            max_restarts_per_minute: 5,
            log_max_file_bytes: core_manager::logs::DEFAULT_CORE_LOG_MAX_BYTES,
            log_max_backups: core_manager::logs::DEFAULT_CORE_LOG_BACKUPS,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_hooks: ServiceFaultHooks::shared(),
        })
    }

    pub fn for_testing(
        data_dir: impl Into<PathBuf>,
        core_exe: impl Into<PathBuf>,
        pipe_name: impl Into<String>,
        authorized_user_sid: impl Into<String>,
    ) -> Self {
        Self {
            paths: HostPaths::from_data_dir(data_dir),
            core_exe: core_exe.into(),
            pipe_name: pipe_name.into(),
            authorized_user_sid: authorized_user_sid.into(),
            expected_core_sha256: None,
            enforce_protected_acl: false,
            enforce_binary_boundary: false,
            force_tun: true,
            max_clients: 4,
            max_streams: 64,
            read_idle_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(15),
            startup_timeout: Duration::from_secs(10),
            readiness_interval: Duration::from_millis(100),
            verify_timeout: Duration::from_secs(5),
            max_port_attempts: 20,
            stop_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(20),
            auto_restart: true,
            restart_backoffs: vec![
                Duration::from_millis(200),
                Duration::from_millis(400),
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
            ],
            max_restarts_per_minute: 5,
            log_max_file_bytes: core_manager::logs::DEFAULT_CORE_LOG_MAX_BYTES,
            log_max_backups: core_manager::logs::DEFAULT_CORE_LOG_BACKUPS,
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            fault_hooks: ServiceFaultHooks::shared(),
        }
    }

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    pub fn with_fault_hooks(mut self, hooks: Arc<ServiceFaultHooks>) -> Self {
        self.fault_hooks = hooks;
        self
    }

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    pub(crate) fn shared_fault_hooks(&self) -> Arc<ServiceFaultHooks> {
        self.fault_hooks.clone()
    }

    #[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
    pub(crate) fn shared_fault_hooks(&self) -> Arc<ServiceFaultHooks> {
        ServiceFaultHooks::shared()
    }

    pub fn with_force_tun(mut self, force_tun: bool) -> Self {
        self.force_tun = force_tun;
        self
    }

    pub fn with_enforce_acl(mut self, enforce: bool) -> Self {
        self.enforce_protected_acl = enforce;
        self
    }

    pub fn with_enforce_binary_boundary(mut self, enforce: bool) -> Self {
        self.enforce_binary_boundary = enforce;
        self
    }

    pub fn with_expected_core_sha256(mut self, hash: Option<String>) -> Self {
        self.expected_core_sha256 = hash;
        self
    }

    pub fn validate(&self) -> Result<(), HostError> {
        if !is_strict_sid_string(&self.authorized_user_sid) {
            return Err(HostError::InvalidConfig(
                "authorized_user_sid must be a strict numeric SID".to_string(),
            ));
        }
        if !self.core_exe.is_absolute() {
            return Err(HostError::CoreBoundary(
                "core executable path must be absolute".to_string(),
            ));
        }
        if !(1..=32).contains(&self.max_clients) {
            return Err(HostError::InvalidConfig(
                "max_clients must be in 1..=32".to_string(),
            ));
        }
        if self.max_streams == 0 || self.max_streams > 4096 {
            return Err(HostError::InvalidConfig(
                "max_streams must be in 1..=4096".to_string(),
            ));
        }
        if self.paths.runtime_dir.parent() != Some(self.paths.root.as_path()) {
            return Err(HostError::InvalidConfig(
                "runtime_dir must be directly under data root".to_string(),
            ));
        }
        if self.paths.control_dir.parent() != Some(self.paths.root.as_path())
            || self.paths.secret_file.parent() != Some(self.paths.control_dir.as_path())
            || self.paths.service_state_file.parent() != Some(self.paths.control_dir.as_path())
        {
            return Err(HostError::InvalidConfig(
                "control_dir must be directly under data root and hold secret/service-state.json"
                    .to_string(),
            ));
        }
        if self.paths.core_home_dir.parent() != Some(self.paths.root.as_path()) {
            return Err(HostError::InvalidConfig(
                "core_home_dir must be a direct subdirectory of data root".to_string(),
            ));
        }
        if self.enforce_binary_boundary {
            validate_absolute_disk_path(&self.core_exe)
                .map_err(|e| HostError::CoreBoundary(e.to_string()))?;
            if gpui_proxy_platform::privilege::is_user_writable_location(&self.core_exe) {
                return Err(HostError::CoreBoundary(
                    "service core must not reside in a user-writable location".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn verify_core_boundary(&self) -> Result<(), HostError> {
        self.verify_runtime_core_boundary()
    }

    pub fn verify_core_hash(&self) -> Result<(), HostError> {
        if let Some(expected) = self.expected_core_sha256.as_deref() {
            gpui_proxy_platform::privilege::verify_sha256_hex(&self.core_exe, expected)
                .map_err(|e| HostError::CoreBoundary(format!("core SHA-256 mismatch: {e}")))?;
        }
        Ok(())
    }
}

pub const SERVICE_SCM_NAME: &str = SERVICE_NAME;

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn core_home_dir_is_isolated_direct_child() {
        let paths = HostPaths::from_data_dir(r"C:\ProgramData\gpui-proxy\service");
        assert_ne!(paths.core_home_dir, paths.root);
        assert_eq!(paths.core_home_dir.parent(), Some(paths.root.as_path()));
        assert_eq!(paths.core_home_dir.file_name().unwrap(), "core-home");
        assert_eq!(paths.providers_dir, paths.root.join("providers"));
        assert_eq!(paths.control_dir, paths.root.join("control"));
        assert_eq!(paths.secret_file, paths.control_dir.join("secret"));
        assert_eq!(
            paths.service_state_file,
            paths.control_dir.join("service-state.json")
        );

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = HostOptions::for_testing(
            tmp.path(),
            tmp.path().join("mihomo.exe"),
            r"\\.\pipe\test-cfg",
            "S-1-5-21-1000-2000-3000-1001",
        );
        assert!(opts.validate().is_ok());
        opts.paths.core_home_dir = opts.paths.root.clone();
        assert!(opts.validate().is_err());
    }

    #[test]
    fn settings_schema_validation_still_enforced() {
        let ok = ServiceConfigFile {
            version: 1,
            authorized_user_sid: "S-1-5-21-1000-2000-3000-1001".into(),
            service_version: "0.1.0".into(),
            core_sha256: None,
        };
        assert!(ok.validate().is_ok());
        let mut bad = ok.clone();
        bad.authorized_user_sid = "S-1-5-18; BA".into();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn service_config_load_rejects_unprotected_temp_file_before_trusting_sid() {
        let tmp = tempfile::tempdir().unwrap();
        let attacker_sid = "S-1-5-21-999999-888888-777777-999";
        let cfg = ServiceConfigFile {
            version: 1,
            authorized_user_sid: attacker_sid.into(),
            service_version: "0.1.0".into(),
            core_sha256: None,
        };
        let path = tmp.path().join("settings.json");
        std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let err = ServiceConfigFile::load(&path).unwrap_err();
        assert!(matches!(
            err,
            HostError::ProtectedPath { .. } | HostError::Acl(_)
        ));
    }

    #[test]
    fn prepare_rejects_reparse_root_without_creating_children_in_target() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside-target");
        std::fs::create_dir_all(&outside).unwrap();
        let base = tmp.path().join("base");
        std::fs::create_dir_all(&base).unwrap();
        let link = base.join("linked-root");
        let out = Command::new("cmd.exe")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .output();
        let Ok(out) = out else { return };
        if !out.status.success() {
            return;
        }
        let paths = HostPaths::from_data_dir(&link);
        assert!(paths.prepare(false).is_err());
        assert!(!outside.join("runtime").exists());
        assert!(!outside.join("providers").exists());
    }

    #[test]
    fn prepare_non_acl_creates_isolated_dirs_in_normal_temp_root() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = HostPaths::from_data_dir(tmp.path().join("svc-data"));
        paths.prepare(false).unwrap();
        assert!(paths.runtime_dir.is_dir());
        assert!(paths.core_home_dir.is_dir());
        assert!(paths.control_dir.is_dir());
        assert_ne!(paths.core_home_dir, paths.root);
    }

    #[test]
    fn programdata_chain_policy_allows_stock_root_and_rejects_users_write_child() {
        use gpui_proxy_platform::privilege::{
            AceEntry, AclSnapshot, ProtectedRootKind, SYSTEM_SID, TRUSTED_INSTALLER_SID,
            evaluate_ancestor_chain_with_policy, evaluate_program_data_root_acl,
        };
        let bu = "S-1-5-32-545";
        let mut root_snap = AclSnapshot {
            owner_sid: Some(TRUSTED_INSTALLER_SID.to_string()),
            dacl_present: true,
            dacl_protected: false,
            dacl_defaulted: false,
            entries: vec![
                AceEntry::allowed("S-1-5-18", 0x1f01ff),
                AceEntry::allowed("S-1-5-32-544", 0x1f01ff),
                AceEntry::allowed(bu, 0x0000_0116),
            ],
        };
        assert!(evaluate_program_data_root_acl(&root_snap).is_ok());
        root_snap
            .entries
            .push(AceEntry::allowed(bu, 0x0001_0000 | 64));
        assert!(evaluate_program_data_root_acl(&root_snap).is_err());

        let pd = PathBuf::from(r"C:\ProgramData");
        let app = PathBuf::from(r"C:\ProgramData\gpui-proxy");
        let chain = vec![
            (
                PathBuf::from(r"C:\"),
                AclSnapshot {
                    owner_sid: Some(SYSTEM_SID.to_string()),
                    dacl_present: true,
                    dacl_protected: false,
                    dacl_defaulted: false,
                    entries: vec![AceEntry::allowed(SYSTEM_SID, 0x1f01ff)],
                },
            ),
            (
                pd.clone(),
                AclSnapshot {
                    owner_sid: Some(SYSTEM_SID.to_string()),
                    dacl_present: true,
                    dacl_protected: false,
                    dacl_defaulted: false,
                    entries: vec![AceEntry::allowed(bu, 0x116)],
                },
            ),
            (
                app,
                AclSnapshot {
                    owner_sid: Some(SYSTEM_SID.to_string()),
                    dacl_present: true,
                    dacl_protected: true,
                    dacl_defaulted: false,
                    entries: vec![
                        AceEntry::allowed(SYSTEM_SID, 0x1f01ff),
                        AceEntry::allowed(bu, 0x120089 | 0x2),
                    ],
                },
            ),
        ];
        assert!(
            evaluate_ancestor_chain_with_policy(
                &chain,
                &pd,
                ProtectedRootKind::ProgramData,
                service_runtime_acl_policy(),
            )
            .is_err(),
            "Users write ACE on ProgramData\\gpui-proxy must fail closed"
        );
    }
}
