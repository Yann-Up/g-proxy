#![cfg(windows)]

use std::cell::RefCell;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use gpui_proxy_platform::current_user_sid;
use gpui_proxy_platform::privilege::acl::LocalSecurityDescriptor;
use gpui_proxy_platform::privilege::*;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, GENERIC_READ, GENERIC_WRITE, LocalFree,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Services::{
    SERVICE_AUTO_START, SERVICE_DEMAND_START, SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::UI::Shell::{CommandLineToArgvW, SE_ERR_FNF};

const USER_SID: &str = "S-1-5-21-111111111-222222222-333333333-1001";
const OTHER_USER_SID: &str = "S-1-5-21-111111111-222222222-333333333-1002";
const USERS_SID: &str = "S-1-5-32-545";
const EVERYONE_SID: &str = "S-1-1-0";
const CREATOR_OWNER_SID: &str = "S-1-3-0";
const FILE_GENERIC_READ: u32 = 0x120089;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "gpui-proxy-priv-{tag}-{}-{id}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn clean_acl(owner: &str, entries: Vec<AceEntry>) -> AclSnapshot {
    AclSnapshot {
        owner_sid: Some(owner.to_string()),
        dacl_present: true,
        dacl_protected: true,
        dacl_defaulted: false,
        entries,
    }
}

#[test]
fn service_paths_match_design_layout() {
    let paths =
        ServicePaths::from_roots(Path::new(r"C:\Program Files"), Path::new(r"C:\ProgramData"))
            .unwrap();
    assert_eq!(paths.app_dir, PathBuf::from(r"C:\Program Files\gpui-proxy"));
    assert_eq!(
        paths.install_dir,
        PathBuf::from(r"C:\Program Files\gpui-proxy\service")
    );
    assert_eq!(
        paths.service_exe,
        PathBuf::from(r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe")
    );
    assert_eq!(
        paths.core_exe,
        PathBuf::from(r"C:\Program Files\gpui-proxy\service\mihomo.exe")
    );
    assert_eq!(
        paths.data_dir,
        PathBuf::from(r"C:\ProgramData\gpui-proxy\service")
    );
    assert_eq!(
        paths.runtime_dir,
        PathBuf::from(r"C:\ProgramData\gpui-proxy\service\runtime")
    );
    assert_eq!(
        paths.settings_file,
        PathBuf::from(r"C:\ProgramData\gpui-proxy\service\settings.json")
    );
    assert_eq!(
        ServiceBinaryKind::CoreExecutable.expected_path(&paths),
        paths.core_exe
    );

    // Discovery builds pure strings and never touches disk.
    let discovered = ServicePaths::discover().unwrap();
    assert_eq!(
        discovered.service_exe.file_name().unwrap(),
        "gpui-proxy-service.exe"
    );
    assert_eq!(discovered.core_exe.file_name().unwrap(), "mihomo.exe");
}

#[test]
fn absolute_disk_path_rejects_relative_unc_device_traversal_and_tricks() {
    let bad = [
        "",
        "mihomo.exe",
        "./mihomo.exe",
        r".\mihomo.exe",
        r"..\mihomo.exe",
        r"C:mihomo.exe",
        r"\\server\share\mihomo.exe",
        r"\\?\C:\Program Files\gpui-proxy\service\mihomo.exe",
        r"\\?\UNC\server\share\mihomo.exe",
        r"\\.\C:\mihomo.exe",
        r"\\.\PhysicalDrive0",
        r"C:\service\..\mihomo.exe",
        r"C:\service\.\mihomo.exe",
        r"C:\service\\mihomo.exe",
        r"C:\service.\mihomo.exe",
        r"C:\service\mihomo.exe.",
        r"C:\service\mihomo.exe ",
        r"C:\service\mihomo.exe:stream",
        "C:\\service\\miho\0mo.exe",
        "C:\\service\\miho\nmo.exe",
        r#"C:\service\"mihomo.exe"#,
        "1:\\service\\mihomo.exe",
    ];
    for raw in bad {
        assert!(
            validate_absolute_disk_path(Path::new(raw)).is_err(),
            "expected rejection for {raw:?}"
        );
    }
    assert!(
        validate_absolute_disk_path(Path::new(r"C:\Program Files\gpui-proxy\service\mihomo.exe"))
            .is_ok()
    );
    assert!(validate_absolute_disk_path(Path::new("C:\\")).is_ok());
}

#[test]
fn protected_acl_allows_only_admin_system_writers() {
    let policy = ProtectedAclPolicy::default();
    let read_only = vec![
        AceEntry::allowed(ADMINISTRATORS_SID, 0x1f01ff),
        AceEntry::allowed(SYSTEM_SID, 0x1f01ff),
        AceEntry::allowed(USERS_SID, FILE_GENERIC_READ),
        AceEntry::allowed(EVERYONE_SID, 0x8000_0000),
    ];
    assert!(
        evaluate_protected_acl(
            &clean_acl(ADMINISTRATORS_SID, read_only.clone()),
            policy,
            AclTarget::Directory
        )
        .is_ok()
    );
    assert!(
        evaluate_protected_acl(&clean_acl(SYSTEM_SID, read_only), policy, AclTarget::File).is_ok()
    );

    // Every write-like bit must be rejected for non-admin principals.
    let write_bits = [
        0x0000_0002, // FILE_WRITE_DATA
        0x0000_0004, // FILE_APPEND_DATA
        0x0000_0040, // FILE_DELETE_CHILD
        0x0000_0100, // FILE_WRITE_ATTRIBUTES
        0x0001_0000, // DELETE
        0x0004_0000, // WRITE_DAC
        0x0008_0000, // WRITE_OWNER
        0x4000_0000, // GENERIC_WRITE
        0x1000_0000, // GENERIC_ALL
    ];
    for mask in write_bits {
        for bad_sid in [
            USER_SID,
            OTHER_USER_SID,
            EVERYONE_SID,
            USERS_SID,
            CREATOR_OWNER_SID,
        ] {
            let mut entries = vec![AceEntry::allowed(ADMINISTRATORS_SID, 0x1f01ff)];
            entries.push(AceEntry::allowed(bad_sid, mask));
            let err = evaluate_protected_acl(
                &clean_acl(ADMINISTRATORS_SID, entries),
                policy,
                AclTarget::Directory,
            )
            .unwrap_err();
            assert!(
                matches!(err, AclViolation::UntrustedWriteAce { .. }),
                "mask {mask:#x} for {bad_sid} produced {err:?}"
            );
        }
    }

    // Untrusted owner rejected even with a clean DACL.
    let err = evaluate_protected_acl(
        &clean_acl(
            USER_SID,
            vec![AceEntry::allowed(ADMINISTRATORS_SID, 0x1f01ff)],
        ),
        policy,
        AclTarget::File,
    )
    .unwrap_err();
    assert_eq!(
        err,
        AclViolation::UntrustedOwner {
            owner_sid: USER_SID.to_string()
        }
    );

    // NULL DACL rejected.
    let mut null_dacl = clean_acl(ADMINISTRATORS_SID, vec![]);
    null_dacl.dacl_present = false;
    assert_eq!(
        evaluate_protected_acl(&null_dacl, policy, AclTarget::File),
        Err(AclViolation::DaclMissingOrNull)
    );

    // Inherited unprotected DACL rejected by default, allowed only when explicitly relaxed.
    let mut unprotected = clean_acl(
        ADMINISTRATORS_SID,
        vec![AceEntry::allowed(ADMINISTRATORS_SID, 0x1f01ff)],
    );
    unprotected.dacl_protected = false;
    assert_eq!(
        evaluate_protected_acl(&unprotected, policy, AclTarget::File),
        Err(AclViolation::DaclNotProtected)
    );
    let relaxed = ProtectedAclPolicy {
        require_protected_dacl: false,
        ..policy
    };
    assert!(evaluate_protected_acl(&unprotected, relaxed, AclTarget::File).is_ok());

    // INHERIT_ONLY ACEs do not apply to a file itself, but do apply to directory children.
    let mut inherit_only = AceEntry::allowed(USER_SID, 0x1000_0000);
    inherit_only.ace_flags = 0x8;
    let mut snapshot = clean_acl(ADMINISTRATORS_SID, vec![inherit_only]);
    assert!(evaluate_protected_acl(&snapshot, policy, AclTarget::File).is_ok());
    assert!(evaluate_protected_acl(&snapshot, policy, AclTarget::Directory).is_err());
    snapshot.entries.clear();
    assert!(evaluate_protected_acl(&snapshot, policy, AclTarget::Directory).is_ok());

    // Deny ACEs never grant write access.
    let deny_all = AceEntry {
        sid: EVERYONE_SID.to_string(),
        access_mask: 0x1000_0000,
        ace_type: 1,
        ace_flags: 0,
    };
    assert!(
        evaluate_protected_acl(
            &clean_acl(ADMINISTRATORS_SID, vec![deny_all]),
            policy,
            AclTarget::Directory
        )
        .is_ok()
    );

    // Callback / object allow ACEs with write masks fail closed.
    let weird = AceEntry {
        sid: USER_SID.to_string(),
        access_mask: 0x2,
        ace_type: 9,
        ace_flags: 0,
    };
    assert_eq!(
        evaluate_protected_acl(
            &clean_acl(ADMINISTRATORS_SID, vec![weird]),
            policy,
            AclTarget::File
        ),
        Err(AclViolation::UnsupportedAllowAce {
            ace_type: 9,
            access_mask: 0x2
        })
    );
}

#[test]
fn generated_protected_dacls_convert_and_pass_live_parser() {
    let policy = ProtectedAclPolicy {
        require_admin_owner: false,
        require_protected_dacl: true,
    };
    let sd = LocalSecurityDescriptor::from_sddl(&service_binary_dacl_sddl()).unwrap();
    let snapshot = sd.snapshot().unwrap();
    assert!(snapshot.dacl_protected);
    assert!(evaluate_protected_acl(&snapshot, policy, AclTarget::Directory).is_ok());
    // Builtin users (BU = S-1-5-32-545) must get exact read + execute (0x1200A9) and zero write bits.
    assert!(service_binary_dacl_sddl().contains("FRFX"));
    let bu_aces: Vec<_> = snapshot
        .entries
        .iter()
        .filter(|a| a.sid == USERS_SID)
        .collect();
    assert_eq!(bu_aces.len(), 1);
    assert_eq!(bu_aces[0].access_mask, 0x1200A9);
    assert_ne!(bu_aces[0].access_mask & 0x1, 0); // FILE_READ_DATA
    assert_ne!(bu_aces[0].access_mask & 0x20, 0); // FILE_EXECUTE
    assert_eq!(bu_aces[0].access_mask & WRITE_ACCESS_MASK, 0);

    let runtime_sd = LocalSecurityDescriptor::from_sddl(&service_runtime_dacl_sddl()).unwrap();
    let runtime_snapshot = runtime_sd.snapshot().unwrap();
    assert!(evaluate_protected_acl(&runtime_snapshot, policy, AclTarget::Directory).is_ok());
    assert_eq!(runtime_snapshot.entries.len(), 2);
    assert!(
        runtime_snapshot
            .entries
            .iter()
            .all(|a| is_trusted_write_sid(&a.sid))
    );
}

#[test]
fn sha256_and_live_acl_reader_on_temp_binary_without_admin() {
    let temp = TempDir::new("acl-hash");
    let bin = temp.path.join("mihomo.exe");
    let payload = b"synthetic protected binary payload";
    std::fs::write(&bin, payload).unwrap();
    let large: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let large_path = temp.path.join("large-core.exe");
    std::fs::write(&large_path, &large).unwrap();
    assert_eq!(sha256_file(&large_path).unwrap(), sha256_hex(&large));

    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let expected = sha256_hex(payload);
    assert_eq!(expected.len(), 64);
    assert_eq!(sha256_file(&bin).unwrap(), expected);
    assert!(verify_sha256_hex(&bin, &expected.to_ascii_uppercase()).is_ok());
    assert_eq!(
        verify_sha256_hex(&bin, "deadbeef"),
        Err(PathBoundaryError::InvalidHashFormat)
    );
    assert!(matches!(
        verify_sha256_hex(&bin, &"0".repeat(64)),
        Err(PathBoundaryError::HashMismatch { .. })
    ));

    // Live ACL reader parses real NTFS owner, DACL flags and SID strings.
    let snapshot = read_path_acl(&bin).unwrap();
    assert!(snapshot.owner_sid.is_some());
    assert!(snapshot.dacl_present);
    assert!(!snapshot.entries.is_empty());

    // Fixed-path boundary rejects temp/user-writable locations and non-fixed paths.
    let paths = ServicePaths::from_roots(
        &temp.path.join("ProgramFiles"),
        &temp.path.join("ProgramData"),
    )
    .unwrap();
    let fixed_candidate = paths.service_exe.clone();
    std::fs::create_dir_all(paths.install_dir.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&paths.install_dir).unwrap();
    std::fs::write(&fixed_candidate, payload).unwrap();
    let err = validate_service_binary(
        &paths,
        ServiceBinaryKind::ServiceExecutable,
        &fixed_candidate,
        &expected,
    )
    .unwrap_err();
    assert_eq!(
        err,
        PathBoundaryError::UserWritableLocation(fixed_candidate.clone())
    );

    let err = validate_service_binary(
        &paths,
        ServiceBinaryKind::ServiceExecutable,
        &bin,
        &expected,
    )
    .unwrap_err();
    assert!(matches!(err, PathBoundaryError::PathMismatch { .. }));
}

#[test]
fn reparse_points_rejected_on_target_and_ancestors() {
    let temp = TempDir::new("reparse");
    let real_root = temp.path.join("real-root");
    let real_service_dir = real_root.join("gpui-proxy").join("service");
    std::fs::create_dir_all(&real_service_dir).unwrap();
    let real_bin = real_service_dir.join("mihomo.exe");
    std::fs::write(&real_bin, b"core-bytes").unwrap();

    let link_root = temp.path.join("junction-root");
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link_root)
        .arg(&real_root)
        .output()
        .expect("run mklink");
    assert!(
        status.status.success(),
        "mklink /J must succeed without admin on NTFS: status={} stdout={} stderr={}",
        status.status,
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );

    assert!(matches!(
        verify_no_reparse_points(&link_root),
        Err(PathBoundaryError::ReparsePoint(_))
    ));
    let through_link = link_root
        .join("gpui-proxy")
        .join("service")
        .join("mihomo.exe");
    assert!(matches!(
        verify_no_reparse_points(&through_link),
        Err(PathBoundaryError::ReparsePoint(_))
    ));

    // Full binary validation also rejects a service layout reached through a junction.
    let paths_via_link = ServicePaths::from_roots(&link_root, &temp.path).unwrap();
    let err = validate_service_binary(
        &paths_via_link,
        ServiceBinaryKind::CoreExecutable,
        &paths_via_link.core_exe,
        &sha256_file(&real_bin).unwrap(),
    )
    .unwrap_err();
    assert!(
        matches!(err, PathBoundaryError::ReparsePoint(_)),
        "got {err:?}"
    );

    // Normal non-junction path has no reparse point.
    assert!(verify_no_reparse_points(&real_bin).is_ok());

    // Clean up junction itself before TempDir removes parent.
    std::fs::remove_dir(&link_root).unwrap();
}

#[test]
fn user_writable_roots_are_detected() {
    if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
        let p = Path::new(&local_appdata).join("gpui-proxy-service.exe");
        assert!(is_user_writable_location(&p));
    }
    assert!(!is_user_writable_location(Path::new(
        r"C:\Program Files\gpui-proxy\service\mihomo.exe"
    )));
}

fn command_line_argv(command: &str) -> Vec<String> {
    let wide: Vec<u16> = command.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut count = 0i32;
        let argv = CommandLineToArgvW(wide.as_ptr(), &mut count);
        assert!(!argv.is_null(), "CommandLineToArgvW failed");
        let mut out = Vec::new();
        for i in 0..count as isize {
            let p = *argv.offset(i);
            let mut len = 0usize;
            while *p.add(len) != 0 {
                len += 1;
            }
            out.push(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)));
        }
        let _ = LocalFree(argv.cast::<c_void>());
        out
    }
}

#[test]
fn windows_quoting_roundtrips_through_commandlineargvw() {
    assert_eq!(quote_windows_arg("plain").unwrap(), "plain");
    assert_eq!(quote_windows_arg("").unwrap(), "\"\"");
    assert_eq!(quote_windows_arg("a b").unwrap(), "\"a b\"");
    assert_eq!(
        quote_windows_arg(r"C:\dir with space\exe.exe").unwrap(),
        "\"C:\\dir with space\\exe.exe\""
    );
    assert_eq!(quote_windows_arg(r#"a"b"#).unwrap(), "\"a\\\"b\"");
    assert_eq!(quote_windows_arg("a\\").unwrap(), "a\\");
    assert_eq!(quote_windows_arg("a b\\").unwrap(), "\"a b\\\\\"");

    let exe = Path::new(r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe");
    let arg_cases: Vec<Vec<String>> = vec![
        vec![],
        vec!["--install".into(), "simple".into()],
        vec!["--flag".into(), "value with spaces".into()],
        vec![r#"quote " inside"#.into(), r"C:\trail\space dir\\".into()],
        vec!["".into(), "   ".into(), "\t".into()],
        vec!["--install".into(), r#"C:\backslash\""#.into()],
        vec!["中文 参数".into(), "& | < > ^ % ! $".into()],
    ];
    for args in arg_cases {
        let quoted = quote_executable_command(exe, &args).unwrap();
        assert!(
            quoted
                .starts_with("\"C:\\Program Files\\gpui-proxy\\service\\gpui-proxy-service.exe\"")
        );
        let argv = command_line_argv(&quoted);
        let mut expected = vec![exe.to_string_lossy().into_owned()];
        expected.extend(args);
        assert_eq!(argv, expected, "roundtrip mismatch for {quoted}");
    }

    assert!(quote_windows_arg("bad\0arg").is_err());
    assert!(quote_executable_command(Path::new("relative.exe"), &[]).is_err());
    assert!(quote_executable_command(Path::new(r"\\server\share\s.exe"), &[]).is_err());
    assert!(quote_executable_command(Path::new(r#"C:\bad"dir\s.exe"#), &[]).is_err());
}

#[test]
fn shell_execute_classification_and_prelaunch_validation_never_trigger_uac() {
    assert_eq!(classify_shell_execute_result(33, 0), Ok(()));
    assert_eq!(classify_shell_execute_result(1234, 0), Ok(()));
    assert_eq!(
        classify_shell_execute_result(5, 0),
        Err(ElevationError::UserCancelled)
    );
    assert_eq!(
        classify_shell_execute_result(0, ERROR_CANCELLED),
        Err(ElevationError::UserCancelled)
    );
    assert!(is_elevation_user_cancel(&ElevationError::UserCancelled));

    assert_eq!(
        classify_shell_execute_result(32, 0),
        Err(ElevationError::Failed {
            shell_error: 32,
            os_error: 0
        })
    );
    let fnf = classify_shell_execute_result(SE_ERR_FNF as isize, 2).unwrap_err();
    assert_eq!(
        fnf,
        ElevationError::Failed {
            shell_error: SE_ERR_FNF,
            os_error: 2
        }
    );
    assert!(!is_elevation_user_cancel(&fnf));

    // Invalid targets are rejected before ShellExecuteW is ever called (no UAC prompt).
    assert!(matches!(
        elevate_runas(Path::new("relative-installer.exe"), &[]),
        Err(ElevationError::InvalidTarget(_))
    ));
    assert!(matches!(
        elevate_runas(Path::new(r"\\server\share\installer.exe"), &[]),
        Err(ElevationError::InvalidTarget(_))
    ));
    let invalid_arg = unsafe {
        elevate_runas_with(
            Path::new(r"C:\Program Files\gpui-proxy\setup.exe"),
            &["bad\0arg".into()],
            None,
            ptr::null_mut(),
        )
    };
    assert!(matches!(
        invalid_arg,
        Err(ElevationError::InvalidArgument(_))
    ));
}

#[derive(Default)]
struct FakeScmState {
    creates: Vec<CreateServiceParams>,
    starts: usize,
    stops: usize,
    queries: usize,
    deletes: usize,
}

struct FakeScmBackend {
    state: RefCell<FakeScmState>,
    create_err: RefCell<Option<u32>>,
    config_override: RefCell<Option<Result<ServiceConfigInfo, u32>>>,
    config_queries: RefCell<Vec<String>>,
    start_err: RefCell<Option<u32>>,
    stop_err: RefCell<Option<u32>>,
    query_result: RefCell<Result<ServiceStatusInfo, u32>>,
    delete_err: RefCell<Option<u32>>,
}

impl Default for FakeScmBackend {
    fn default() -> Self {
        Self {
            state: RefCell::new(FakeScmState::default()),
            create_err: RefCell::new(None),
            config_override: RefCell::new(None),
            config_queries: RefCell::new(Vec::new()),
            start_err: RefCell::new(None),
            stop_err: RefCell::new(None),
            query_result: RefCell::new(Err(1060)),
            delete_err: RefCell::new(None),
        }
    }
}

impl FakeScmBackend {
    fn total_calls(&self) -> usize {
        let s = self.state.borrow();
        s.creates.len()
            + s.starts
            + s.stops
            + s.queries
            + s.deletes
            + self.config_queries.borrow().len()
    }

    fn set_config(&self, result: Result<ServiceConfigInfo, u32>) {
        *self.config_override.borrow_mut() = Some(result);
    }

    fn set_matching_config_for(&self, target: &ServiceTargetSpec) {
        self.set_config(Ok(ServiceConfigInfo {
            binary_path: target.expected_bin_path_quoted().unwrap(),
            service_type: SERVICE_WIN32_OWN_PROCESS,
            start_type: SERVICE_AUTO_START,
            display_name: SERVICE_DISPLAY_NAME.to_string(),
        }));
    }
}

impl ScmBackend for FakeScmBackend {
    fn create_service(&self, params: &CreateServiceParams) -> Result<(), u32> {
        self.state.borrow_mut().creates.push(params.clone());
        match *self.create_err.borrow() {
            Some(code) => Err(code),
            None => Ok(()),
        }
    }

    fn query_service_config(&self, service_name: &str) -> Result<ServiceConfigInfo, u32> {
        self.config_queries
            .borrow_mut()
            .push(service_name.to_string());
        if let Some(result) = self.config_override.borrow().as_ref() {
            return result.clone();
        }
        let state = self.state.borrow();
        if let Some(created) = state.creates.last() {
            Ok(ServiceConfigInfo {
                binary_path: created.binary_path_quoted.clone(),
                service_type: SERVICE_WIN32_OWN_PROCESS,
                start_type: created.start_type,
                display_name: created.display_name.clone(),
            })
        } else {
            Err(1060)
        }
    }

    fn start_service(&self, _service_name: &str) -> Result<(), u32> {
        self.state.borrow_mut().starts += 1;
        match *self.start_err.borrow() {
            Some(code) => Err(code),
            None => Ok(()),
        }
    }

    fn stop_service(&self, _service_name: &str) -> Result<(), u32> {
        self.state.borrow_mut().stops += 1;
        match *self.stop_err.borrow() {
            Some(code) => Err(code),
            None => Ok(()),
        }
    }

    fn query_service_status(&self, _service_name: &str) -> Result<ServiceStatusInfo, u32> {
        self.state.borrow_mut().queries += 1;
        *self.query_result.borrow()
    }

    fn delete_service(&self, _service_name: &str) -> Result<(), u32> {
        self.state.borrow_mut().deletes += 1;
        match *self.delete_err.borrow() {
            Some(code) => Err(code),
            None => Ok(()),
        }
    }
}

struct AllowVerifier;
impl ServiceBinaryVerifier for AllowVerifier {
    fn verify_service_executable(&self, _exe: &Path) -> Result<(), PathBoundaryError> {
        Ok(())
    }
}

#[test]
fn service_install_rejects_unprotected_binary_before_scm_calls() {
    let temp = TempDir::new("svc-bin");
    let exe = temp.path.join("gpui-proxy-service.exe");
    let bytes = b"fake service binary";
    std::fs::write(&exe, bytes).unwrap();

    let paths = ServicePaths::from_roots(
        &temp.path.join("ProgramFiles"),
        &temp.path.join("ProgramData"),
    )
    .unwrap();
    std::fs::create_dir_all(&paths.install_dir).unwrap();
    std::fs::write(&paths.service_exe, bytes).unwrap();
    let verifier = ProtectedBinaryVerifier {
        paths: paths.clone(),
        expected_sha256: sha256_hex(bytes),
    };
    let backend = FakeScmBackend::default();

    // Fixed install path inside a user-writable root is rejected by real validation.
    let fixed_request = ServiceInstallRequest::fixed(paths.service_exe.clone(), sha256_hex(bytes));
    let result = install_service_with(&backend, &verifier, &fixed_request);
    assert!(
        matches!(
            result,
            Err(ServiceError::BinaryRejected(
                PathBoundaryError::UserWritableLocation(_)
            ))
        ),
        "got {result:?}"
    );

    // Non-fixed arbitrary exe path is also rejected with zero SCM calls.
    let mut custom_request = fixed_request.clone();
    custom_request.exe = exe;
    let result = install_service_with(&backend, &verifier, &custom_request);
    assert!(matches!(
        result,
        Err(ServiceError::BinaryRejected(
            PathBoundaryError::PathMismatch { .. }
        ))
    ));
    assert_eq!(
        backend.total_calls(),
        0,
        "SCM must never be touched for rejected binary"
    );
}

#[test]
fn service_wrappers_quote_bin_path_and_map_scm_outcomes() {
    let backend = FakeScmBackend::default();
    let exe = PathBuf::from(r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe");
    let mut request = ServiceInstallRequest::fixed(exe, "a".repeat(64));
    request.arguments = vec!["--run".into(), "value with space".into()];
    request.start_type = ServiceStartType::Manual;

    let outcome = install_service_with(&backend, &AllowVerifier, &request).unwrap();
    assert_eq!(outcome, InstallOutcome::Installed);
    {
        let state = backend.state.borrow();
        assert_eq!(state.creates.len(), 1);
        let created = &state.creates[0];
        assert_eq!(
            created.binary_path_quoted,
            "\"C:\\Program Files\\gpui-proxy\\service\\gpui-proxy-service.exe\" --run \"value with space\""
        );
        assert_eq!(created.start_type, SERVICE_DEMAND_START);
    }

    *backend.create_err.borrow_mut() = Some(1073); // ERROR_SERVICE_EXISTS
    assert_eq!(
        install_service_with(&backend, &AllowVerifier, &request).unwrap(),
        InstallOutcome::AlreadyInstalled
    );
    *backend.create_err.borrow_mut() = Some(5); // ERROR_ACCESS_DENIED
    assert_eq!(
        install_service_with(&backend, &AllowVerifier, &request),
        Err(ServiceError::Os {
            operation: "CreateServiceW",
            code: 5
        })
    );

    // Start outcomes (with verified matching registration config)
    let target = ServiceTargetSpec::from(&request);
    backend.set_matching_config_for(&target);
    assert_eq!(
        start_service_with(&backend, &AllowVerifier, SERVICE_NAME, &target).unwrap(),
        StartOutcome::Started
    );
    *backend.start_err.borrow_mut() = Some(1056); // ERROR_SERVICE_ALREADY_RUNNING
    assert_eq!(
        start_service_with(&backend, &AllowVerifier, SERVICE_NAME, &target).unwrap(),
        StartOutcome::AlreadyRunning
    );
    *backend.start_err.borrow_mut() = Some(1060); // StartServiceW race: ERROR_SERVICE_DOES_NOT_EXIST
    assert_eq!(
        start_service_with(&backend, &AllowVerifier, SERVICE_NAME, &target),
        Err(ServiceError::NotInstalled)
    );
    *backend.start_err.borrow_mut() = Some(5);
    assert!(matches!(
        start_service_with(&backend, &AllowVerifier, SERVICE_NAME, &target),
        Err(ServiceError::Os { code: 5, .. })
    ));

    // Stop outcomes
    *backend.stop_err.borrow_mut() = None;
    assert_eq!(
        stop_service_with(&backend, SERVICE_NAME).unwrap(),
        StopOutcome::StopRequested
    );
    *backend.stop_err.borrow_mut() = Some(1062); // ERROR_SERVICE_NOT_ACTIVE
    assert_eq!(
        stop_service_with(&backend, SERVICE_NAME).unwrap(),
        StopOutcome::AlreadyStopped
    );
    *backend.stop_err.borrow_mut() = Some(1061);
    assert_eq!(
        stop_service_with(&backend, SERVICE_NAME),
        Err(ServiceError::CannotAcceptControl)
    );
    *backend.stop_err.borrow_mut() = Some(1060);
    assert_eq!(
        stop_service_with(&backend, SERVICE_NAME),
        Err(ServiceError::NotInstalled)
    );

    // Status outcomes
    let info = ServiceStatusInfo {
        state: ServiceState::Running,
        process_id: 4321,
        win32_exit_code: 0,
        service_specific_exit_code: 0,
        controls_accepted: 1,
    };
    *backend.query_result.borrow_mut() = Ok(info);
    assert_eq!(
        query_service_status_with(&backend, SERVICE_NAME).unwrap(),
        Some(info)
    );
    *backend.query_result.borrow_mut() = Err(1060);
    assert_eq!(
        query_service_status_with(&backend, SERVICE_NAME).unwrap(),
        None
    );
    *backend.query_result.borrow_mut() = Err(5);
    assert!(query_service_status_with(&backend, SERVICE_NAME).is_err());

    // Invalid names never reach SCM.
    let calls_before = backend.total_calls();
    assert!(matches!(
        uninstall_service_with(&backend, r"bad\name"),
        Err(ServiceError::InvalidServiceName(_))
    ));
    assert!(matches!(
        start_service_with(&backend, &AllowVerifier, "", &target),
        Err(ServiceError::InvalidServiceName(_))
    ));
    assert_eq!(backend.total_calls(), calls_before);

    assert_eq!(ServiceStartType::Automatic.as_win32(), SERVICE_AUTO_START);
    assert_eq!(
        ServiceState::from_raw(SERVICE_RUNNING),
        ServiceState::Running
    );
    assert_eq!(
        ServiceState::from_raw(SERVICE_STOPPED),
        ServiceState::Stopped
    );
    assert_eq!(ServiceState::from_raw(SERVICE_PAUSED), ServiceState::Paused);
    assert_eq!(ServiceState::from_raw(99), ServiceState::Other(99));
}

#[test]
fn service_pipe_sddl_and_policy_enforce_user_admin_protected_and_local_only() {
    let sddl = service_pipe_sddl(USER_SID).unwrap();
    assert_eq!(
        sddl,
        format!("D:P(A;;GA;;;{ADMINISTRATORS_SID})(A;;GA;;;{USER_SID})")
    );

    for bad_sid in [
        "",
        "BA",
        "S-1-",
        "S-1-5",
        "S-2-5-100",
        "S-1-5-abc",
        "S-1-5-01",
        "S-1-5-99999999999999999999",
    ] {
        assert!(
            service_pipe_sddl(bad_sid).is_err(),
            "expected invalid SID rejection for {bad_sid}"
        );
    }

    let sd = LocalSecurityDescriptor::from_sddl(&sddl).unwrap();
    let snapshot = sd.snapshot().unwrap();
    let report =
        evaluate_service_pipe_security(&snapshot, PIPE_REJECT_REMOTE_CLIENTS, USER_SID).unwrap();
    assert!(report.protected_dacl && report.rejects_remote_clients);
    assert_eq!(report.allow_ace_count, 2);

    // Remote clients allowed flag -> reject.
    assert_eq!(
        evaluate_service_pipe_security(&snapshot, 0, USER_SID),
        Err(PipeSecurityError::RemoteClientsNotRejected)
    );

    // Extra principal (Everyone WD) in DACL -> reject.
    let everyone_sd = LocalSecurityDescriptor::from_sddl(&format!(
        "D:P(A;;GA;;;S-1-5-32-544)(A;;GA;;;{USER_SID})(A;;GR;;;WD)"
    ))
    .unwrap();
    let ev_snap = everyone_sd.snapshot().unwrap();
    assert!(matches!(
        evaluate_service_pipe_security(&ev_snap, PIPE_REJECT_REMOTE_CLIENTS, USER_SID),
        Err(PipeSecurityError::UnauthorizedPrincipal { .. })
    ));

    // Unprotected DACL -> reject.
    let unprot_sd = LocalSecurityDescriptor::from_sddl(&format!(
        "D:(A;;GA;;;{ADMINISTRATORS_SID})(A;;GA;;;{USER_SID})"
    ))
    .unwrap();
    assert_eq!(
        evaluate_service_pipe_security(
            &unprot_sd.snapshot().unwrap(),
            PIPE_REJECT_REMOTE_CLIENTS,
            USER_SID
        ),
        Err(PipeSecurityError::DaclNotProtected)
    );

    // Missing Administrators or missing authorized user -> reject.
    let no_admin_sd =
        LocalSecurityDescriptor::from_sddl(&format!("D:P(A;;GA;;;{USER_SID})")).unwrap();
    assert_eq!(
        evaluate_service_pipe_security(
            &no_admin_sd.snapshot().unwrap(),
            PIPE_REJECT_REMOTE_CLIENTS,
            USER_SID
        ),
        Err(PipeSecurityError::MissingRequiredPrincipal(
            ADMINISTRATORS_SID
        ))
    );
    let no_user_sd =
        LocalSecurityDescriptor::from_sddl(&format!("D:P(A;;GA;;;{ADMINISTRATORS_SID})")).unwrap();
    assert!(matches!(
        evaluate_service_pipe_security(
            &no_user_sd.snapshot().unwrap(),
            PIPE_REJECT_REMOTE_CLIENTS,
            USER_SID
        ),
        Err(PipeSecurityError::MissingRequiredPrincipal(_))
    ));

    // Missing DACL -> reject.
    let mut null_dacl = snapshot.clone();
    null_dacl.dacl_present = false;
    assert_eq!(
        evaluate_service_pipe_security(&null_dacl, PIPE_REJECT_REMOTE_CLIENTS, USER_SID),
        Err(PipeSecurityError::DaclMissing)
    );
}

#[test]
fn live_service_pipe_has_expected_acl_rejects_remote_and_accepts_local_authorized_user() {
    let sid = current_user_sid().expect("current user SID");
    assert!(is_strict_sid_string(&sid));
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let pipe_name = format!(r"\\.\pipe\gpui-proxy-svc-test-{}-{id}", std::process::id());

    // Non-overlapped local pipe for a simple live check.
    let options = ServicePipeOptions {
        overlapped: false,
        ..ServicePipeOptions::default()
    };
    let server = create_service_pipe_server(&pipe_name, &sid, &options).unwrap();
    let report = unsafe { inspect_service_pipe_security(server.handle(), &sid) }.unwrap();
    assert!(report.protected_dacl);
    assert!(report.rejects_remote_clients);
    assert!(
        report
            .granted_sids
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&sid))
    );

    // Authorized user can connect locally; handle is closed without exchanging frames.
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let client = CreateFileW(
            wide_name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        );
        assert!(
            !client.is_null() && client != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
        );
        let _ = CloseHandle(client);
    }

    // Remote pipe names rejected before creation.
    assert!(matches!(
        create_service_pipe_server(
            r"\\remote-host\pipe\gpui-proxy-test",
            &sid,
            &ServicePipeOptions::default()
        ),
        Err(PipeSecurityError::InvalidPipeName(_))
    ));

    // Live negative check: a pipe created with an Everyone DACL and without remote rejection fails inspection.
    let other_name = format!(r"\\.\pipe\gpui-proxy-svc-neg-{}-{id}", std::process::id());
    let insecure_sd =
        LocalSecurityDescriptor::from_sddl("D:(A;;GA;;;WD)(A;;GA;;;S-1-5-32-544)").unwrap();
    let sa = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: insecure_sd.as_ptr(),
        bInheritHandle: 0,
    };
    let other_wide: Vec<u16> = other_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let raw_pipe = windows_sys::Win32::System::Pipes::CreateNamedPipeW(
            other_wide.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            4096,
            4096,
            1000,
            &sa,
        );
        assert!(
            !raw_pipe.is_null() && raw_pipe != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
        );
        let err = inspect_service_pipe_security(raw_pipe, &sid).unwrap_err();
        assert_eq!(err, PipeSecurityError::RemoteClientsNotRejected);
        let _ = CloseHandle(raw_pipe);
    }
}

#[test]
fn scm_registration_identity_and_hash_enforced_before_already_installed_or_start() {
    let exe = PathBuf::from(r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe");
    let expected_hash = "b".repeat(64);
    let target = ServiceTargetSpec::new(exe.clone(), expected_hash.clone());
    let expected_quoted = target.expected_bin_path_quoted().unwrap();

    struct HashCheckingVerifier {
        calls: RefCell<usize>,
        hash_ok: bool,
    }
    impl ServiceBinaryVerifier for HashCheckingVerifier {
        fn verify_service_executable(&self, exe: &Path) -> Result<(), PathBoundaryError> {
            *self.calls.borrow_mut() += 1;
            assert_eq!(
                exe,
                Path::new(r"C:\Program Files\gpui-proxy\service\gpui-proxy-service.exe")
            );
            if self.hash_ok {
                Ok(())
            } else {
                Err(PathBoundaryError::HashMismatch {
                    expected: "b".repeat(64),
                    actual: "0".repeat(64),
                })
            }
        }
    }
    let good_verifier = HashCheckingVerifier {
        calls: RefCell::new(0),
        hash_ok: true,
    };

    // Already-installed (ERROR_SERVICE_EXISTS) must reject mismatched lpBinaryPathName variants.
    let bad_paths = [
        exe.to_string_lossy().to_string(), // unquoted path (SCM space hijack)
        format!("{expected_quoted} --evil"), // extra appended args
        r#""C:\Users\Public\evil.exe""#.to_string(), // user-writable binary
        expected_quoted.to_ascii_lowercase(), // different case is also rejected as non-exact
    ];
    for bad in &bad_paths {
        let backend = FakeScmBackend::default();
        *backend.create_err.borrow_mut() = Some(1073); // ERROR_SERVICE_EXISTS
        backend.set_config(Ok(ServiceConfigInfo {
            binary_path: bad.clone(),
            service_type: SERVICE_WIN32_OWN_PROCESS,
            start_type: SERVICE_AUTO_START,
            display_name: SERVICE_DISPLAY_NAME.to_string(),
        }));
        let req = ServiceInstallRequest::fixed(exe.clone(), expected_hash.clone());
        let res = install_service_with(&backend, &good_verifier, &req);
        assert!(
            matches!(res, Err(ServiceError::RegistrationMismatch { .. })),
            "install accepted bad existing config {bad:?}: {res:?}"
        );

        // Start must also refuse and NEVER call StartServiceW.
        let starts_before = backend.state.borrow().starts;
        let start_res = start_service_with(&backend, &good_verifier, SERVICE_NAME, &target);
        assert!(
            matches!(start_res, Err(ServiceError::RegistrationMismatch { .. })),
            "start accepted bad existing config {bad:?}: {start_res:?}"
        );
        assert_eq!(backend.state.borrow().starts, starts_before);
    }

    // Matching path string but wrong service type must not start.
    let backend = FakeScmBackend::default();
    backend.set_config(Ok(ServiceConfigInfo {
        binary_path: expected_quoted.clone(),
        service_type: 32, // SERVICE_WIN32_SHARE_PROCESS
        start_type: SERVICE_AUTO_START,
        display_name: SERVICE_DISPLAY_NAME.to_string(),
    }));
    assert!(matches!(
        start_service_with(&backend, &good_verifier, SERVICE_NAME, &target),
        Err(ServiceError::InvalidServiceConfig(_))
    ));
    assert_eq!(backend.state.borrow().starts, 0);

    // Hash mismatch on matching quoted path must block both AlreadyInstalled and StartServiceW.
    let bad_hash_verifier = HashCheckingVerifier {
        calls: RefCell::new(0),
        hash_ok: false,
    };
    let backend = FakeScmBackend::default();
    backend.set_matching_config_for(&target);
    assert!(matches!(
        start_service_with(&backend, &bad_hash_verifier, SERVICE_NAME, &target),
        Err(ServiceError::BinaryRejected(
            PathBoundaryError::HashMismatch { .. }
        ))
    ));
    assert_eq!(backend.state.borrow().starts, 0);
    assert!(
        *bad_hash_verifier.calls.borrow() > 0,
        "hash verifier must run before start"
    );

    let backend = FakeScmBackend::default();
    *backend.create_err.borrow_mut() = Some(1073);
    backend.set_matching_config_for(&target);
    let req = ServiceInstallRequest::fixed(exe.clone(), expected_hash.clone());
    assert!(matches!(
        install_service_with(&backend, &bad_hash_verifier, &req),
        Err(ServiceError::BinaryRejected(
            PathBoundaryError::HashMismatch { .. }
        ))
    ));

    // Config query returns not installed -> NotInstalled without calling start.
    let backend = FakeScmBackend::default();
    backend.set_config(Err(1060));
    assert_eq!(
        start_service_with(&backend, &good_verifier, SERVICE_NAME, &target),
        Err(ServiceError::NotInstalled)
    );
    assert_eq!(backend.state.borrow().starts, 0);

    // Happy path: exact quoted path + hash-verified binary reaches StartServiceW.
    let backend = FakeScmBackend::default();
    backend.set_matching_config_for(&target);
    assert_eq!(
        start_service_with(&backend, &good_verifier, SERVICE_NAME, &target).unwrap(),
        StartOutcome::Started
    );
    assert_eq!(backend.state.borrow().starts, 1);
}

#[test]
fn ancestor_acl_policy_rejects_untrusted_write_and_delete_child_on_all_ancestors() {
    let root = PathBuf::from(r"C:\");
    let pf = PathBuf::from(r"C:\Program Files");
    let app = PathBuf::from(r"C:\Program Files\gpui-proxy");
    let install = PathBuf::from(r"C:\Program Files\gpui-proxy\service");

    let stock_c_root = AclSnapshot {
        owner_sid: Some(TRUSTED_INSTALLER_SID.to_string()),
        dacl_present: true,
        dacl_protected: false,
        dacl_defaulted: false,
        entries: vec![
            AceEntry::allowed(USERS_SID, 0x1200A9),
            // Authenticated Users AD (append subdirectory on C:\ root) does not allow replacing subtrees.
            AceEntry {
                sid: "S-1-5-11".into(),
                access_mask: 0x4,
                ace_type: 0,
                ace_flags: 0,
            },
            // Inherit-only Modify on C:\ applies only to newly created children, not C:\ itself.
            AceEntry {
                sid: "S-1-5-11".into(),
                access_mask: 0xE001_0000,
                ace_type: 0,
                ace_flags: 0x8, // INHERIT_ONLY_ACE
            },
            AceEntry::allowed(SYSTEM_SID, 0x1F01FF),
            AceEntry::allowed(ADMINISTRATORS_SID, 0x1F01FF),
        ],
    };
    assert!(evaluate_os_ancestor_acl(&stock_c_root).is_ok());

    let strict_dir_acl = clean_acl(
        ADMINISTRATORS_SID,
        vec![
            AceEntry::allowed(ADMINISTRATORS_SID, 0x1F01FF),
            AceEntry::allowed(SYSTEM_SID, 0x1F01FF),
            AceEntry::allowed(USERS_SID, 0x1200A9),
        ],
    );
    let pf_stock = AclSnapshot {
        owner_sid: Some(TRUSTED_INSTALLER_SID.to_string()),
        dacl_present: true,
        dacl_protected: false,
        dacl_defaulted: false,
        entries: vec![
            AceEntry {
                sid: CREATOR_OWNER_SID.to_string(),
                access_mask: 0x1000_0000,
                ace_type: 0,
                ace_flags: 3,
            },
            AceEntry::allowed(ADMINISTRATORS_SID, 0x1F01FF),
            AceEntry::allowed(USERS_SID, 0x1200A9),
        ],
    };
    let base_chain = vec![
        (root.clone(), stock_c_root.clone()),
        (pf.clone(), pf_stock.clone()),
        (app.clone(), strict_dir_acl.clone()),
        (install.clone(), strict_dir_acl.clone()),
    ];
    assert_eq!(
        ancestor_paths_through(&install).unwrap(),
        vec![root, pf.clone(), app.clone(), install.clone()]
    );
    assert!(evaluate_ancestor_chain(&base_chain, &pf).is_ok());

    // Untrusted write / delete-child on OS root ancestor (C:\Program Files) -> reject.
    for mask in [
        0x40u32,
        0x10000,
        0x40000,
        0x80000,
        0x2,
        0x4000_0000,
        0x1000_0000,
    ] {
        let mut chain = base_chain.clone();
        chain[1].1.entries.push(AceEntry::allowed(USERS_SID, mask));
        assert!(
            evaluate_ancestor_chain(&chain, &pf).is_err(),
            "OS root mask {mask:#x} for Users must be rejected"
        );
    }

    // Drive root granting DELETE on the root itself (non-inherit-only) to non-system principal -> reject.
    let mut chain = base_chain.clone();
    chain[0]
        .1
        .entries
        .push(AceEntry::allowed("S-1-5-11", 0x10000));
    assert!(evaluate_ancestor_chain(&chain, &pf).is_err());

    // OS root owned by an ordinary user -> implicit WRITE_DAC -> reject.
    let mut chain = base_chain.clone();
    chain[1].1.owner_sid = Some(USER_SID.to_string());
    assert_eq!(
        evaluate_ancestor_chain(&chain, &pf),
        Err(PathBoundaryError::AclViolation(
            AclViolation::UntrustedOwner {
                owner_sid: USER_SID.to_string()
            }
        ))
    );

    // app_dir / install_dir strict checks: unprotected DACL (allows CREATOR OWNER inheritance) or any writer -> reject.
    let mut chain = base_chain.clone();
    chain[2].1.dacl_protected = false;
    assert!(evaluate_ancestor_chain(&chain, &pf).is_err());

    let mut chain = base_chain.clone();
    chain[3].1.entries.push(AceEntry::allowed(USER_SID, 0x40));
    assert!(evaluate_ancestor_chain(&chain, &pf).is_err());

    // Read-only live check: stock Windows C:\ and C:\Program Files pass OS root policy, and pinned file handle ACL works.
    let live_c = read_path_acl(Path::new(r"C:\")).unwrap();
    evaluate_os_ancestor_acl(&live_c).unwrap();
    let live_pf = read_path_acl(Path::new(r"C:\Program Files")).unwrap();
    evaluate_os_ancestor_acl(&live_pf).unwrap();

    let temp = TempDir::new("pinned-acl");
    let f = temp.path.join("sample.exe");
    std::fs::write(&f, b"abc").unwrap();
    let w: Vec<u16> = f
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let h = CreateFileW(
            w.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        );
        assert!(!h.is_null() && h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE);
        let by_handle = read_file_handle_acl(h).unwrap();
        let by_path = read_path_acl(&f).unwrap();
        let _ = CloseHandle(h);
        assert_eq!(by_handle.owner_sid, by_path.owner_sid);
        assert_eq!(by_handle.entries.len(), by_path.entries.len());
    }
}

#[test]
fn uninstall_reports_deletion_pending_until_removal_is_confirmed() {
    let status = |state: ServiceState, pid: u32| ServiceStatusInfo {
        state,
        process_id: pid,
        win32_exit_code: 0,
        service_specific_exit_code: 0,
        controls_accepted: 0,
    };

    // 1) DeleteService succeeds, but service still running -> pending with Running state.
    let backend = FakeScmBackend::default();
    *backend.query_result.borrow_mut() = Ok(status(ServiceState::Running, 777));
    assert_eq!(
        uninstall_service_with(&backend, SERVICE_NAME).unwrap(),
        UninstallOutcome::DeletionPending {
            state: Some(ServiceState::Running),
            process_id: 777
        }
    );

    // 2) DeleteService succeeds, service stopped but open handles still keep entry -> still pending, NOT Removed.
    let backend = FakeScmBackend::default();
    *backend.query_result.borrow_mut() = Ok(status(ServiceState::Stopped, 0));
    let out = uninstall_service_with(&backend, SERVICE_NAME).unwrap();
    assert_eq!(
        out,
        UninstallOutcome::DeletionPending {
            state: Some(ServiceState::Stopped),
            process_id: 0
        }
    );
    assert_ne!(out, UninstallOutcome::Removed);

    // 3) DeleteService succeeds and post-delete status query confirms entry is gone -> Removed.
    let backend = FakeScmBackend::default();
    *backend.query_result.borrow_mut() = Err(1060);
    assert_eq!(
        uninstall_service_with(&backend, SERVICE_NAME).unwrap(),
        UninstallOutcome::Removed
    );

    // 4) ERROR_SERVICE_MARKED_FOR_DELETE also reports pending unless status query confirms gone.
    let backend = FakeScmBackend::default();
    *backend.delete_err.borrow_mut() = Some(1072);
    *backend.query_result.borrow_mut() = Ok(status(ServiceState::Stopped, 0));
    assert!(matches!(
        uninstall_service_with(&backend, SERVICE_NAME).unwrap(),
        UninstallOutcome::DeletionPending { .. }
    ));
    *backend.query_result.borrow_mut() = Err(1060);
    assert_eq!(
        uninstall_service_with(&backend, SERVICE_NAME).unwrap(),
        UninstallOutcome::Removed
    );

    // 5) Already absent and genuine errors.
    let backend = FakeScmBackend::default();
    *backend.delete_err.borrow_mut() = Some(1060);
    assert_eq!(
        uninstall_service_with(&backend, SERVICE_NAME).unwrap(),
        UninstallOutcome::NotInstalled
    );
    *backend.delete_err.borrow_mut() = Some(5);
    assert!(matches!(
        uninstall_service_with(&backend, SERVICE_NAME),
        Err(ServiceError::Os { code: 5, .. })
    ));
}
