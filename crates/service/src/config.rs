use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use gpui_proxy_platform::privilege::{
    ANCESTOR_UNSAFE_MASK, AclSnapshot, AclTarget, AclViolation, CREATOR_OWNER_SID,
    PathBoundaryError, ProtectedAclPolicy, SERVICE_NAME, ServicePaths, ancestor_paths_through,
    apply_protected_dacl, evaluate_os_ancestor_acl, evaluate_protected_acl, is_strict_sid_string,
    is_trusted_os_root_owner, paths_lexically_equal, read_file_handle_acl,
    service_runtime_dacl_sddl, validate_absolute_disk_path, validate_protected_directory_acl,
    verify_no_reparse_points,
};
use serde::{Deserialize, Serialize};
use service_ipc::SERVICE_PIPE_NAME;
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
    GetFileInformationByHandle, GetFinalPathNameByHandleW, OPEN_EXISTING, READ_CONTROL, ReadFile,
    VOLUME_NAME_DOS,
};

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
            apply_runtime_dacl(path)?;
        }
        Ok(())
    }
}

const MAX_SETTINGS_FILE_BYTES: u64 = 64 * 1024;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;

struct PinnedHandle(HANDLE);

impl Drop for PinnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn final_path_for_handle(handle: HANDLE) -> Result<String, PathBoundaryError> {
    unsafe {
        let mut buf = vec![0u16; 1024];
        let len = GetFinalPathNameByHandleW(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            VOLUME_NAME_DOS | FILE_NAME_NORMALIZED,
        );
        if len == 0 || (len as usize) >= buf.len() {
            return Err(PathBoundaryError::Io {
                operation: "GetFinalPathNameByHandleW",
                code: GetLastError(),
            });
        }
        let resolved = String::from_utf16_lossy(&buf[..len as usize]);
        Ok(resolved
            .strip_prefix(r"\\?\")
            .unwrap_or(&resolved)
            .to_string())
    }
}

fn open_pinned_directory(path: &Path) -> Result<PinnedHandle, PathBoundaryError> {
    let wide = wide_null(&path.to_string_lossy());
    unsafe {
        let raw = CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        );
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            let code = GetLastError();
            return Err(
                if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                    PathBoundaryError::NotFound(path.to_path_buf())
                } else {
                    PathBoundaryError::Io {
                        operation: "CreateFileW(dir)",
                        code,
                    }
                },
            );
        }
        let guard = PinnedHandle(raw);
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(guard.0, &mut info) == 0 {
            return Err(PathBoundaryError::Io {
                operation: "GetFileInformationByHandle",
                code: GetLastError(),
            });
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(PathBoundaryError::ReparsePoint(path.to_path_buf()));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(PathBoundaryError::Io {
                operation: "pinned directory object type",
                code: 267,
            });
        }
        let resolved = final_path_for_handle(guard.0)?;
        if resolved.starts_with(r"\\?\UNC") || !paths_lexically_equal(Path::new(&resolved), path) {
            return Err(PathBoundaryError::CanonicalPathMismatch {
                expected: path.to_path_buf(),
                resolved,
            });
        }
        Ok(guard)
    }
}

const BUILTIN_USERS_SID: &str = "S-1-5-32-545";
const ACE_FLAG_INHERIT_ONLY: u8 = 8;

fn evaluate_service_os_ancestor_acl(snapshot: &AclSnapshot) -> Result<(), AclViolation> {
    if evaluate_os_ancestor_acl(snapshot).is_ok() {
        return Ok(());
    }
    // Stock C:\ProgramData grants BUILTIN\Users FILE_WRITE_DATA (0x2) to create new entries in
    // ProgramData root; that cannot replace an existing child whose own DACL/owner are pinned and
    // strict-verified. Still reject non-trusted owners, NULL DACLs, delete-child, DELETE and ACL rights.
    match snapshot.owner_sid.as_deref() {
        Some(owner) if is_trusted_os_root_owner(owner) => {}
        Some(owner) => {
            return Err(AclViolation::UntrustedOwner {
                owner_sid: owner.to_string(),
            });
        }
        None => return Err(AclViolation::OwnerMissing),
    }
    if !snapshot.dacl_present {
        return Err(AclViolation::DaclMissingOrNull);
    }
    for ace in &snapshot.entries {
        if ace.is_deny() || ace.access_mask & ANCESTOR_UNSAFE_MASK == 0 {
            continue;
        }
        if !matches!(ace.ace_type, 0 | 4 | 5 | 9 | 11) || ace.ace_flags & ACE_FLAG_INHERIT_ONLY != 0
        {
            continue;
        }
        if ace.ace_type != 0 {
            return Err(AclViolation::UnsupportedAllowAce {
                ace_type: ace.ace_type,
                access_mask: ace.access_mask,
            });
        }
        if ace.sid.eq_ignore_ascii_case(CREATOR_OWNER_SID) || is_trusted_os_root_owner(&ace.sid) {
            continue;
        }
        if ace.sid.eq_ignore_ascii_case(BUILTIN_USERS_SID)
            && ace.access_mask & (ANCESTOR_UNSAFE_MASK & !FILE_WRITE_DATA) == 0
        {
            continue;
        }
        return Err(AclViolation::UntrustedWriteAce {
            sid: ace.sid.clone(),
            access_mask: ace.access_mask,
        });
    }
    Ok(())
}

fn verify_pinned_dir_acl(
    handle: &PinnedHandle,
    strict: bool,
    enforce_acl: bool,
) -> Result<(), PathBoundaryError> {
    if !enforce_acl {
        return Ok(());
    }
    let snapshot = unsafe { read_file_handle_acl(handle.0) }.map_err(PathBoundaryError::Acl)?;
    if strict {
        evaluate_protected_acl(
            &snapshot,
            service_runtime_acl_policy(),
            AclTarget::Directory,
        )?;
    } else {
        evaluate_service_os_ancestor_acl(&snapshot)?;
    }
    Ok(())
}

fn ensure_tree_dir(target: &Path, root: &Path, enforce_acl: bool) -> Result<(), HostError> {
    if !target.is_absolute() || validate_absolute_disk_path(target).is_err() {
        if enforce_acl {
            return Err(HostError::ProtectedPath {
                path: target.to_path_buf(),
                detail: "protected directory target is not a valid absolute disk path".to_string(),
            });
        }
        std::fs::create_dir_all(target).map_err(|e| HostError::ProtectedPath {
            path: target.to_path_buf(),
            detail: format!("create directory: {e}"),
        })?;
        return Ok(());
    }
    let chain = ancestor_paths_through(target).map_err(|e| HostError::ProtectedPath {
        path: target.to_path_buf(),
        detail: format!("ancestor chain build failed: {e}"),
    })?;
    let mut pinned: Vec<PinnedHandle> = Vec::new();
    for anc in &chain {
        let is_strict = anc.starts_with(root);
        match open_pinned_directory(anc) {
            Ok(handle) => {
                verify_pinned_dir_acl(&handle, is_strict, enforce_acl).map_err(|e| {
                    HostError::ProtectedPath {
                        path: anc.clone(),
                        detail: format!("pre-create directory ACL/reparse validation failed: {e}"),
                    }
                })?;
                pinned.push(handle);
            }
            Err(PathBoundaryError::NotFound(_)) => {
                match std::fs::create_dir(anc) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(HostError::ProtectedPath {
                            path: anc.clone(),
                            detail: format!("create single-level directory: {e}"),
                        });
                    }
                }
                if enforce_acl {
                    apply_runtime_dacl(anc)?;
                }
                let handle = open_pinned_directory(anc).map_err(|e| HostError::ProtectedPath {
                    path: anc.clone(),
                    detail: format!("open newly created directory: {e}"),
                })?;
                verify_pinned_dir_acl(&handle, true, enforce_acl).map_err(|e| {
                    HostError::ProtectedPath {
                        path: anc.clone(),
                        detail: format!("post-create directory ACL/reparse validation failed: {e}"),
                    }
                })?;
                pinned.push(handle);
            }
            Err(e) => {
                return Err(HostError::ProtectedPath {
                    path: anc.clone(),
                    detail: format!("open ancestor directory for validation: {e}"),
                });
            }
        }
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

    let chain = ancestor_paths_through(parent).map_err(|e| e.to_string())?;
    let mut pinned_dirs: Vec<PinnedHandle> = Vec::new();
    let last_idx = chain.len().saturating_sub(1);
    for (idx, dir) in chain.iter().enumerate() {
        let handle =
            open_pinned_directory(dir).map_err(|e| format!("pin ancestor {dir:?}: {e}"))?;
        let snapshot = unsafe { read_file_handle_acl(handle.0) }.map_err(|e| e.to_string())?;
        if idx == last_idx {
            evaluate_protected_acl(
                &snapshot,
                service_runtime_acl_policy(),
                AclTarget::Directory,
            )
            .map_err(|e| format!("settings parent directory ACL rejected: {e}"))?;
        } else {
            evaluate_service_os_ancestor_acl(&snapshot)
                .map_err(|e| format!("settings ancestor {dir:?} ACL rejected: {e}"))?;
        }
        pinned_dirs.push(handle);
    }

    let wide = wide_null(&path.to_string_lossy());
    unsafe {
        let raw = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        );
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(format!(
                "CreateFileW(settings) failed with OS error {}",
                GetLastError()
            ));
        }
        let file_handle = PinnedHandle(raw);
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(file_handle.0, &mut info) == 0 {
            return Err("GetFileInformationByHandle failed".to_string());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("settings.json is a reparse point".to_string());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err("settings.json is a directory".to_string());
        }
        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if size == 0 || size > MAX_SETTINGS_FILE_BYTES {
            return Err(format!("settings.json size {size} outside allowed bounds"));
        }
        let resolved = final_path_for_handle(file_handle.0).map_err(|e| e.to_string())?;
        if resolved.starts_with(r"\\?\UNC") || !paths_lexically_equal(Path::new(&resolved), path) {
            return Err(format!(
                "settings.json final path mismatch: resolved {resolved}"
            ));
        }
        let snapshot = read_file_handle_acl(file_handle.0).map_err(|e| e.to_string())?;
        evaluate_protected_acl(&snapshot, service_runtime_acl_policy(), AclTarget::File)
            .map_err(|e| format!("settings.json file ACL rejected: {e}"))?;

        let mut bytes = Vec::with_capacity(size as usize);
        let mut chunk = [0u8; 8192];
        loop {
            if bytes.len() as u64 >= MAX_SETTINGS_FILE_BYTES {
                return Err("settings.json exceeded maximum size during read".to_string());
            }
            let mut read = 0u32;
            let ok = ReadFile(
                file_handle.0,
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                &mut read,
                ptr::null_mut(),
            );
            if ok == 0 {
                return Err(format!("ReadFile(settings) failed: {}", GetLastError()));
            }
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..read as usize]);
        }
        if bytes.len() as u64 != size {
            return Err("settings.json size changed while reading pinned handle".to_string());
        }
        Ok(bytes)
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
            // Isolated mihomo -d home subdirectory so relative cache/geo writes never
            // share the root containing settings.json and runtime/secret. runtime/ and
            // providers/ remain reachable via the SAFE_PATHS set by core spawn.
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
            &self.runtime_dir,
            &self.providers_dir,
            &self.logs_dir,
            &self.core_home_dir,
        ];
        dirs.sort();
        dirs.dedup();
        for dir in dirs {
            ensure_tree_dir(dir, &self.root, enforce_acl)?;
            if enforce_acl {
                verify_no_reparse_points(dir).map_err(|e| HostError::ProtectedPath {
                    path: dir.clone(),
                    detail: format!("reparse check: {e}"),
                })?;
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
        assert_ne!(paths.core_home_dir, paths.root);
    }

    #[test]
    fn stock_programdata_ancestor_acl_accepted_but_delete_child_rejected() {
        let bu = "S-1-5-32-545";
        let mut snap = AclSnapshot {
            owner_sid: Some(gpui_proxy_platform::privilege::TRUSTED_INSTALLER_SID.to_string()),
            dacl_present: true,
            dacl_protected: true,
            dacl_defaulted: false,
            entries: vec![
                gpui_proxy_platform::privilege::AceEntry::allowed("S-1-5-18", 0x1f01ff),
                gpui_proxy_platform::privilege::AceEntry::allowed("S-1-5-32-544", 0x1f01ff),
                gpui_proxy_platform::privilege::AceEntry::allowed(bu, 0x0000_0116),
            ],
        };
        assert!(evaluate_service_os_ancestor_acl(&snap).is_ok());
        snap.entries
            .push(gpui_proxy_platform::privilege::AceEntry::allowed(
                bu,
                0x0001_0000 | 64,
            ));
        assert!(evaluate_service_os_ancestor_acl(&snap).is_err());
    }
}
