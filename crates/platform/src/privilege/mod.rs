//! Reusable Windows privilege boundary (design.md §10.4 and §11).
//!
//! Covers protected service/core path and ACL verification, SHA-256 checks, quoted `ShellExecuteW`
//! `runas` elevation with distinct user-cancel outcomes, fixed-path SCM service wrappers and
//! protected named-pipe security helpers for authorized SID + Administrators.

pub mod acl;
pub mod elevation;
pub mod path;
pub mod pipe;
pub mod service;

pub use acl::{
    ADMINISTRATORS_SID, ANCESTOR_UNSAFE_MASK, AceEntry, AclSnapshot, AclTarget, AclViolation,
    CREATOR_OWNER_SID, ProtectedAclPolicy, SYSTEM_SID, SecurityDescriptorError,
    TRUSTED_INSTALLER_SID, WRITE_ACCESS_MASK, apply_protected_dacl, evaluate_os_ancestor_acl,
    evaluate_protected_acl, is_strict_sid_string, is_trusted_os_root_owner, is_trusted_write_sid,
    read_file_handle_acl, read_handle_acl, read_path_acl, service_binary_dacl_sddl,
    service_runtime_dacl_sddl,
};
pub use elevation::{
    ElevationError, classify_shell_execute_result, elevate_runas, elevate_runas_with,
    is_elevation_user_cancel, quote_executable_command, quote_windows_arg, quote_windows_args,
    shell_error_description,
};
pub use path::{
    CORE_EXE_FILE, PathBoundaryError, SERVICE_EXE_FILE, SERVICE_PRODUCT_DIR, SERVICE_SUBDIR,
    ServiceBinaryKind, ServicePaths, ancestor_paths_through, evaluate_ancestor_chain,
    is_user_writable_location, is_valid_sha256_hex, paths_lexically_equal, sha256_file, sha256_hex,
    validate_absolute_disk_path, validate_protected_directory_acl, validate_service_binary,
    verify_no_reparse_points, verify_sha256_hex,
};
pub use pipe::{
    PipeSecurityError, SERVICE_PIPE_NAME, ServicePipeOptions, ServicePipeSecurity,
    ServicePipeSecurityReport, ServicePipeServer, create_service_pipe_server,
    evaluate_service_pipe_security, inspect_service_pipe_security, service_pipe_sddl,
};
pub use service::{
    CreateServiceParams, InstallOutcome, ProtectedBinaryVerifier, SERVICE_DISPLAY_NAME,
    SERVICE_NAME, ScmBackend, ServiceBinaryVerifier, ServiceConfigInfo, ServiceError,
    ServiceInstallRequest, ServiceStartType, ServiceState, ServiceStatusInfo, ServiceTargetSpec,
    StartOutcome, StopOutcome, UninstallOutcome, WindowsScmBackend, install_service,
    install_service_with, query_service_status_with, service_status, start_service,
    start_service_target, start_service_with, stop_service, stop_service_with, uninstall_service,
    uninstall_service_with, validate_service_name, verify_registered_service_with,
};
