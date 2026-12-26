//! Native synchronous installer engine for `gpui-proxy-service-setup.exe`.

pub(crate) use gpui_proxy_platform::privilege::acl::LocalSecurityDescriptor;
pub(crate) use gpui_proxy_platform::privilege::{
    ADMINISTRATORS_SID, AclTarget, CreateServiceParams, PathBoundaryError, ProtectedAclPolicy,
    ProtectedRootKind, SERVICE_DISPLAY_NAME, SERVICE_NAME, SYSTEM_SID, ScmBackend,
    ServiceConfigInfo, ServicePaths, ServiceStartType, ServiceState, ServiceStatusInfo,
    ancestor_paths_through, apply_protected_acl_by_handle, evaluate_protected_acl,
    is_strict_sid_string, is_user_writable_location, is_valid_sha256_hex, open_pinned_directory,
    open_pinned_file, paths_lexically_equal, quote_executable_command, quote_windows_args,
    read_file_handle_acl, read_verified_protected_file, service_binary_dacl_sddl,
    service_runtime_dacl_sddl, sha256_file, validate_absolute_disk_path,
    validate_ancestor_chain_by_handle, verify_no_reparse_points,
};
pub(crate) use gpui_proxy_platform::windows::{
    HandleGuard, LocalFreeGuard, ScHandleGuard,
    atomic_replace_file as platform_atomic_replace_file, final_path_for_handle, wide_null,
};
pub(crate) use serde::Deserialize;
pub(crate) use serde_json::{Value, json};
pub(crate) use service_ipc::redact::redact_log_line;
pub(crate) use service_ipc::{SERVICE_CONFIG_VERSION, ServiceConfigFile};
pub(crate) use std::collections::HashMap;
pub(crate) use std::fs;
pub(crate) use std::io::{Read, Seek, SeekFrom, Write};
pub(crate) use std::os::windows::io::{AsRawHandle, FromRawHandle};
pub(crate) use std::path::{Path, PathBuf};
pub(crate) use std::ptr;
pub(crate) use std::sync::Arc;
pub(crate) use std::time::{Duration, Instant};
pub(crate) use uuid::Uuid;
pub(crate) use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
pub(crate) use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW,
};
pub(crate) use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
pub(crate) use windows_sys::Win32::Security::{
    GetLengthSid, GetSidIdentifierAuthority, GetSidSubAuthority, GetSidSubAuthorityCount,
    GetTokenInformation, IsValidSid, LookupAccountSidW, PSID, SID_NAME_USE, SidTypeUser,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
pub(crate) use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    GetFileAttributesW, GetFileInformationByHandle, INVALID_FILE_ATTRIBUTES,
};
pub(crate) use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
pub(crate) use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
};
pub(crate) use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG,
    SERVICE_NO_CHANGE, SERVICE_WIN32_OWN_PROCESS,
};
pub(crate) use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, ReleaseMutex,
    WaitForSingleObject,
};

pub mod cli;
pub mod context;
pub mod elevate;
pub mod install_stages;
pub mod manifest;
pub mod report;
pub mod rollback;
pub mod scm_ops;
pub mod support;
pub mod tx_install;
pub mod uninstall;
pub mod verify;

pub use cli::*;
pub use context::*;
pub use elevate::*;
pub use install_stages::*;
pub use manifest::*;
pub use report::*;
pub use rollback::*;
pub use scm_ops::*;
pub use support::*;
pub use tx_install::*;
pub use uninstall::*;
pub use verify::*;

#[cfg(test)]
mod unit_tests;
