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
    CREATOR_OWNER_SID, MAX_SID_BYTES, MAX_SID_SUBAUTHORITIES, MIN_SID_BYTES,
    PROGRAM_DATA_ROOT_UNSAFE_MASK, ProtectedAclPolicy, SYSTEM_SID, SecurityDescriptorError,
    TRUSTED_INSTALLER_SID, WRITE_ACCESS_MASK, apply_file_handle_dacl,
    apply_file_handle_owner_and_dacl, apply_protected_dacl, evaluate_os_ancestor_acl,
    evaluate_program_data_root_acl, evaluate_protected_acl, is_strict_sid_string,
    is_trusted_os_root_owner, is_trusted_write_sid, read_file_handle_acl, read_handle_acl,
    read_path_acl, service_binary_dacl_sddl, service_runtime_dacl_sddl, validated_sid_length,
};
pub use elevation::{
    DEFAULT_ELEVATION_TIMEOUT, ElevateAndWaitError, ElevationError, classify_shell_execute_result,
    elevate_runas, elevate_runas_and_wait, elevate_runas_with, is_elevation_user_cancel,
    quote_executable_command, quote_windows_arg, quote_windows_args, shell_error_description,
};
pub use path::{
    CORE_EXE_FILE, PathBoundaryError, PinnedFile, ProtectedRootKind, SERVICE_EXE_FILE,
    SERVICE_PRODUCT_DIR, SERVICE_SUBDIR, ServiceBinaryKind, ServicePaths, ancestor_paths_through,
    apply_protected_acl_by_handle, evaluate_ancestor_chain, evaluate_ancestor_chain_with_policy,
    is_user_writable_location, is_valid_sha256_hex, open_pinned_directory, open_pinned_file,
    paths_lexically_equal, read_verified_protected_file, sha256_file, sha256_hex,
    validate_absolute_disk_path, validate_ancestor_chain_by_handle,
    validate_protected_directory_acl, validate_service_binary, verify_no_reparse_points,
    verify_sha256_hex,
};
pub use pipe::{
    AUTHORIZED_USER_PIPE_ACCESS, FORBIDDEN_USER_PIPE_RIGHTS, OverlappedPipeHandle,
    PIPE_USER_REQUIRED_ACCESS, PipeSecurityError, SERVICE_PIPE_NAME, ServicePipeOptions,
    ServicePipeSecurity, ServicePipeSecurityPolicy, ServicePipeSecurityReport, ServicePipeServer,
    create_first_service_pipe_server, create_first_service_pipe_server_with_sddl,
    create_service_pipe_server, create_service_pipe_server_with_sddl,
    evaluate_service_pipe_security, evaluate_service_pipe_security_with_policy,
    inspect_service_pipe_security, inspect_service_pipe_security_with_policy,
    is_retryable_pipe_client_open_error, open_service_pipe_client, open_service_pipe_client_io,
    service_pipe_sddl,
};
#[cfg(feature = "async-pipe")]
pub use pipe::{connect_service_pipe_client, connect_service_pipe_client_tokio};
pub use service::{
    CreateServiceParams, InstallOutcome, PrivilegedServiceManager, ProtectedBinaryVerifier,
    SERVICE_DISPLAY_NAME, SERVICE_NAME, ScmBackend, ServiceBinaryVerifier, ServiceConfigInfo,
    ServiceError, ServiceInstallRequest, ServiceStartType, ServiceState, ServiceStatusInfo,
    ServiceTargetSpec, StartOutcome, StopOutcome, UninstallOutcome, WindowsScmBackend,
    change_service_start_type, change_service_start_type_with, install_service,
    install_service_with, query_service_status_with, service_status, start_service,
    start_service_target, start_service_with, stop_service, stop_service_with, uninstall_service,
    uninstall_service_with, validate_service_name, verify_registered_service_with,
};
