use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gpui_proxy_platform::privilege::{
    ProtectedAclPolicy, SERVICE_NAME, ServicePaths, apply_protected_dacl, is_strict_sid_string,
    service_runtime_dacl_sddl, validate_absolute_disk_path, validate_protected_directory_acl,
    verify_no_reparse_points,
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
        let bytes = std::fs::read(path).map_err(|e| HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("read service settings.json: {e}"),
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
            apply_runtime_dacl(path)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    pub root: PathBuf,
    pub runtime_dir: PathBuf,
    pub providers_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub core_home_dir: PathBuf,
    pub settings_file: PathBuf,
    pub secret_file: PathBuf,
    pub service_state_file: PathBuf,
}

impl HostPaths {
    pub fn from_data_dir(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let runtime_dir = root.join("runtime");
        Self {
            secret_file: runtime_dir.join("secret"),
            service_state_file: runtime_dir.join("service-state.json"),
            providers_dir: root.join("providers"),
            logs_dir: root.join("logs"),
            // mihomo -d home dir is the protected service data root so that both
            // runtime/generations/<cfg>.yaml and providers/<profile>/<hash>.dat are subpaths
            // accepted by mihomo's PUT /configs and provider path boundary checks.
            core_home_dir: root.clone(),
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
            &self.runtime_dir,
            &self.providers_dir,
            &self.logs_dir,
            &self.core_home_dir,
        ];
        dirs.sort();
        dirs.dedup();
        for dir in dirs {
            std::fs::create_dir_all(dir).map_err(|e| HostError::ProtectedPath {
                path: dir.clone(),
                detail: format!("create directory: {e}"),
            })?;
            if enforce_acl {
                verify_no_reparse_points(dir).map_err(|e| HostError::ProtectedPath {
                    path: dir.clone(),
                    detail: format!("reparse check: {e}"),
                })?;
                apply_runtime_dacl(dir)?;
                validate_protected_directory_acl(dir, service_runtime_acl_policy())
                    .map_err(|e| HostError::Acl(format!("dir {} ACL: {e}", dir.display())))?;
            }
        }
        Ok(())
    }
}

fn apply_runtime_dacl(path: &Path) -> Result<(), HostError> {
    apply_protected_dacl(
        path,
        windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT,
        &service_runtime_dacl_sddl(),
    )
    .map_err(|e| HostError::Acl(format!("apply protected DACL on {}: {e}", path.display())))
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
            fault_hooks: ServiceFaultHooks::shared(),
        }
    }

    pub fn with_fault_hooks(mut self, hooks: Arc<ServiceFaultHooks>) -> Self {
        self.fault_hooks = hooks;
        self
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
        if self.paths.root != self.paths.runtime_dir.parent().unwrap_or(Path::new("")) {
            return Err(HostError::InvalidConfig(
                "runtime_dir must be directly under data root".to_string(),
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
        if !self.core_exe.exists() {
            return Err(HostError::CoreBoundary(format!(
                "core executable not found: {}",
                self.core_exe.display()
            )));
        }
        if !self.enforce_binary_boundary {
            return Ok(());
        }
        verify_no_reparse_points(&self.core_exe)
            .map_err(|e| HostError::CoreBoundary(format!("core reparse check: {e}")))?;
        if gpui_proxy_platform::privilege::is_user_writable_location(&self.core_exe) {
            return Err(HostError::CoreBoundary(
                "core executable is in a user-writable location".to_string(),
            ));
        }
        if self.enforce_protected_acl {
            let snapshot = gpui_proxy_platform::privilege::read_path_acl(&self.core_exe)
                .map_err(|e| HostError::CoreBoundary(format!("core ACL read: {e}")))?;
            gpui_proxy_platform::privilege::evaluate_protected_acl(
                &snapshot,
                service_runtime_acl_policy(),
                gpui_proxy_platform::privilege::AclTarget::File,
            )
            .map_err(|e| HostError::CoreBoundary(format!("core ACL policy: {e}")))?;
            if let Some(hash) = self.expected_core_sha256.as_deref()
                && let Ok(sp) = ServicePaths::discover()
                && gpui_proxy_platform::privilege::paths_lexically_equal(
                    &self.core_exe,
                    &sp.core_exe,
                )
            {
                gpui_proxy_platform::privilege::validate_service_binary(
                    &sp,
                    gpui_proxy_platform::privilege::ServiceBinaryKind::CoreExecutable,
                    &self.core_exe,
                    hash,
                )
                .map_err(|e| {
                    HostError::CoreBoundary(format!("pinned core binary validation: {e}"))
                })?;
            }
        }
        self.verify_core_hash()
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
