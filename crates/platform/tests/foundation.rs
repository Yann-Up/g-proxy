#![cfg(windows)]
// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui_proxy_platform::autolaunch::{AutoLaunchBackend, RegistryValueKind, RunValueEntry};
use gpui_proxy_platform::privilege::*;
use gpui_proxy_platform::sysproxy::ProxyBackend;
use gpui_proxy_platform::windows::{
    HandleGuard, LocalFreeGuard, ScHandleGuard, atomic_replace_file, final_path_for_handle,
    wide_null,
};
use gpui_proxy_platform::{
    APP_BINARY_NAME, CORE_BINARY_NAME, default_app_data_dir, default_auto_launch_backend,
    default_deep_link_backend, default_proxy_backend, default_service_manager, shell,
};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::System::Memory::LocalAlloc;
use windows_sys::Win32::System::Pipes::GetNamedPipeInfo;
use windows_sys::Win32::System::Services::{
    OpenSCManagerW, SC_MANAGER_CONNECT, SERVICE_AUTO_START, SERVICE_DEMAND_START,
};
use windows_sys::Win32::System::Threading::CreateEventW;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "gpui-proxy-foundation-{tag}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create test temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unique_pipe_name(tag: &str) -> String {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    format!(
        r"\\.\pipe\gpui-proxy-foundation-{tag}-{}-{id}",
        std::process::id()
    )
}

fn create_test_event() -> HANDLE {
    // SAFETY: null security attributes and null name create an unnamed manual-reset event; handle is
    // checked non-null/non-INVALID_HANDLE_VALUE before being wrapped in RAII by the caller.
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    assert!(!raw.is_null() && raw != INVALID_HANDLE_VALUE);
    raw
}

// SAFETY: helper asserts event handle validity via GetHandleInformation.
unsafe fn handle_is_open(handle: HANDLE) -> bool {
    let mut flags = 0u32;
    // SAFETY: handle is a kernel handle value; flags is a valid writable stack u32.
    let ok = unsafe { windows_sys::Win32::Foundation::GetHandleInformation(handle, &mut flags) };
    ok != 0
}

#[test]
fn guards_close_owned_handles_exactly_once_and_into_raw_transfers() {
    let raw = create_test_event();
    // SAFETY: Test owns this handle/allocation exclusively and closes/frees nothing else for it while guard is alive.
    let guard = unsafe { HandleGuard::from_raw_handle(raw) };
    assert!(guard.is_valid());
    assert_eq!(guard.as_raw(), raw);
    drop(guard);
    // SAFETY: raw was owned by guard which closed it; checking handle state is read-only.
    assert!(!unsafe { handle_is_open(raw) });

    let raw2 = create_test_event();
    // SAFETY: Test owns this handle/allocation exclusively and closes/frees nothing else for it while guard is alive.
    let guard2 = unsafe { HandleGuard::from_raw_handle(raw2) };
    let moved = guard2.into_raw();
    // SAFETY: into_raw transferred ownership to caller; raw2 is still open here.
    assert!(unsafe { handle_is_open(moved) });
    // SAFETY: caller owns moved after into_raw and closes it exactly once.
    unsafe {
        let _ = CloseHandle(moved);
    }
    // SAFETY: raw2 is closed; handle_is_open only queries kernel handle table state.
    assert!(!unsafe { handle_is_open(raw2) });

    // SAFETY: LocalAlloc returns fresh 64/32-byte blocks exclusively owned by these LocalFreeGuards;
    // mem is freed once via into_raw + explicit LocalFree, second block freed by guard Drop.
    unsafe {
        let mem = LocalAlloc(0, 64);
        assert!(!mem.is_null());
        let lg = LocalFreeGuard::from_raw_handle(mem);
        let raw_mem = lg.into_raw();
        assert_eq!(raw_mem, mem);
        assert!(LocalFree(raw_mem).is_null());
        drop(LocalFreeGuard::from_raw_handle(LocalAlloc(0, 32)));
    }

    // SAFETY: OpenSCManagerW with SC_MANAGER_CONNECT is read-only connection (no service mutation).
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if !scm.is_null() {
        // SAFETY: scm is a fresh non-null SCM handle exclusively owned by this ScHandleGuard.
        let sg = unsafe { ScHandleGuard::from_raw_handle(scm) };
        assert_eq!(sg.as_raw(), scm);
        let raw_scm = sg.into_raw();
        assert_eq!(raw_scm, scm);
        // SAFETY: raw_scm ownership returned via into_raw; closed once here.
        unsafe {
            windows_sys::Win32::System::Services::CloseServiceHandle(raw_scm);
        }
        // SAFETY: NULL ScHandleGuard is a documented no-op guard that never touches CloseServiceHandle.
        drop(unsafe { ScHandleGuard::from_raw_handle(ptr::null_mut()) });
    }
}

#[test]
fn wide_null_rejects_embedded_nul_and_handles_non_ascii() {
    assert_eq!(wide_null("abc").unwrap(), vec![97u16, 98, 99, 0]);
    assert_eq!(wide_null("").unwrap(), vec![0u16]);
    assert_eq!(wide_null("中文").unwrap().len(), 3);
    let err = wide_null("good\0bad").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(wide_null("trailing\0").is_err());
}

#[test]
fn final_path_for_handle_grows_beyond_1024_units() {
    let tmp = TestTempDir::new("deep");
    let mut dir = tmp.path().to_path_buf();
    // 24 segments of 50 chars -> >1250 UTF-16 units total path length, past the old 1024 buffer.
    for i in 0..24 {
        dir.push(format!("segment_{i:02}_{}", "x".repeat(42)));
    }
    fs::create_dir_all(&dir).expect("create deep directory chain");
    let file_path = dir.join("payload.bin");
    fs::write(&file_path, b"deep-file").expect("write deep file");
    assert!(file_path.to_string_lossy().len() > 1100);

    let file = fs::File::open(&file_path).expect("open deep file");
    // SAFETY: file handle stays open inside `file` for the duration of final_path_for_handle.
    let resolved =
        unsafe { final_path_for_handle(file.as_raw_handle()) }.expect("resolve deep path");
    assert!(!resolved.starts_with(r"\\?\"));
    assert!(resolved.len() > 1024, "resolved len = {}", resolved.len());
    assert!(
        resolved.ends_with(r"segment_23_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\payload.bin")
    );

    // SAFETY: null handle rejected before calling GetFinalPathNameByHandleW.
    assert!(unsafe { final_path_for_handle(ptr::null_mut()) }.is_err());
    // SAFETY: INVALID_HANDLE_VALUE rejected before calling GetFinalPathNameByHandleW.
    assert!(unsafe { final_path_for_handle(INVALID_HANDLE_VALUE) }.is_err());
    drop(file);
}

#[test]
fn atomic_replace_file_replaces_and_rejects_nul_paths() {
    let tmp = TestTempDir::new("atomic");
    let dst = tmp.path().join("state.json");
    let src = tmp.path().join("state.json.tmp");
    fs::write(&dst, b"old").unwrap();
    fs::write(&src, b"new-content").unwrap();

    atomic_replace_file(&src, &dst).expect("atomic replace");
    assert_eq!(fs::read(&dst).unwrap(), b"new-content");
    assert!(!src.exists());

    let bad_src = Path::new("C:\\bad\0src.tmp");
    let err = atomic_replace_file(bad_src, &dst).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(fs::read(&dst).unwrap(), b"new-content");
}

#[test]
fn sha256_uses_known_fips_vectors_and_streams_large_files() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let tmp = TestTempDir::new("sha");
    let payload: Vec<u8> = (0..(200 * 1024 + 37)).map(|i| (i % 251) as u8).collect();
    let fpath = tmp.path().join("blob.bin");
    fs::write(&fpath, &payload).unwrap();
    assert_eq!(sha256_file(&fpath).unwrap(), sha256_hex(&payload));
    assert!(verify_sha256_hex(&fpath, &sha256_hex(&payload).to_uppercase()).is_ok());
}

#[test]
fn shared_quoting_engine_preserves_both_public_policies() {
    use gpui_proxy_platform::autolaunch::quote_windows_arg as auto_quote;
    use gpui_proxy_platform::privilege::elevation::quote_windows_arg as elev_quote;

    assert_eq!(elev_quote("plain").unwrap(), "plain");
    assert_eq!(elev_quote(r#"a"b"#).unwrap(), r#""a\"b""#);
    assert!(elev_quote("x\0y").is_err());

    assert_eq!(
        auto_quote(r"C:\no-space\app.exe").unwrap(),
        r#""C:\no-space\app.exe""#
    );
    assert_eq!(
        auto_quote(r"C:\dir with space\trailing\\").unwrap(),
        r#""C:\dir with space\trailing\\\\""#
    );
    assert!(auto_quote(r#"C:\bad"name.exe"#).is_err());
    assert!(auto_quote("C:\\bad\nname.exe").is_err());
}

#[test]
fn elevate_runas_and_wait_preflight_rejects_before_uac_and_has_distinct_timed_out() {
    let args = vec!["--install".to_string()];
    let rel = elevate_runas_and_wait(
        Path::new("relative-setup.exe"),
        &args,
        None,
        None,
        Duration::from_secs(1),
    );
    assert!(matches!(rel, Err(ElevateAndWaitError::InvalidTarget(_))));

    let unc = elevate_runas_and_wait(
        Path::new(r"\\server\share\setup.exe"),
        &args,
        None,
        None,
        Duration::from_secs(1),
    );
    assert!(matches!(unc, Err(ElevateAndWaitError::InvalidTarget(_))));

    let missing = elevate_runas_and_wait(
        Path::new(r"C:\definitely-missing-gpui-proxy-dir-93847\setup.exe"),
        &args,
        None,
        None,
        Duration::from_secs(1),
    );
    assert!(matches!(
        missing,
        Err(ElevateAndWaitError::InvalidTarget(_))
    ));

    // Argument NUL rejection runs before path existence checks (never invokes ShellExecuteExW).
    let bad_arg = elevate_runas_and_wait(
        Path::new(r"C:\definitely-missing-gpui-proxy-dir-93847\setup.exe"),
        &["bad\0arg".to_string()],
        None,
        None,
        Duration::from_secs(1),
    );
    assert!(matches!(
        bad_arg,
        Err(ElevateAndWaitError::InvalidArgument(_))
    ));

    let bad_dir = elevate_runas_and_wait(
        Path::new(r"C:\definitely-missing-gpui-proxy-dir-93847\setup.exe"),
        &args,
        Some(Path::new("relative-dir")),
        None,
        Duration::from_secs(1),
    );
    assert!(matches!(
        bad_dir,
        Err(ElevateAndWaitError::InvalidTarget(_))
    ));

    assert_ne!(
        ElevateAndWaitError::TimedOut,
        ElevateAndWaitError::UserCancelled
    );
    assert!(!ElevateAndWaitError::TimedOut.to_string().is_empty());
    let legacy: ElevationError = ElevateAndWaitError::TimedOut.into();
    assert_eq!(
        legacy,
        ElevationError::Failed {
            shell_error: 0,
            os_error: 1460
        }
    );
    assert!(is_elevation_user_cancel(
        &ElevateAndWaitError::UserCancelled.into()
    ));
}

#[derive(Default)]
struct RecordingAutoLaunch {
    values: std::collections::BTreeMap<String, RunValueEntry>,
}

impl AutoLaunchBackend for RecordingAutoLaunch {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        Ok(self.values.get(value_name).cloned())
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.values.insert(
            value_name.to_string(),
            RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: data.to_string(),
            },
        );
        Ok(())
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.values.remove(value_name);
        Ok(())
    }
}

#[test]
fn autolaunch_restore_entry_preserves_exact_registry_type() {
    // Mock overrides restore_entry to verify trait object + Box forwarding preserves non-REG_SZ type.
    struct ExactBackend;
    impl AutoLaunchBackend for ExactBackend {
        fn read_entry(&mut self, _: &str) -> anyhow::Result<Option<RunValueEntry>> {
            Ok(None)
        }
        fn write_sz_entry(&mut self, _: &str, _: &str) -> anyhow::Result<()> {
            panic!("write_sz_entry must not be called when restore_entry is overridden")
        }
        fn delete_entry(&mut self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn restore_entry(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
            assert_eq!(value_name, "gpui-proxy");
            assert_eq!(entry.kind, RegistryValueKind::ExpandSz);
            assert_eq!(entry.data, r"%LOCALAPPDATA%\gpui-proxy.exe");
            Ok(())
        }
    }
    let mut boxed: Box<dyn AutoLaunchBackend + Send> = Box::new(ExactBackend);
    boxed
        .restore_entry(
            "gpui-proxy",
            &RunValueEntry {
                kind: RegistryValueKind::ExpandSz,
                data: r"%LOCALAPPDATA%\gpui-proxy.exe".to_string(),
            },
        )
        .unwrap();

    // Default trait method delegates to write_sz_entry (backward compatible with simple mocks).
    let mut plain = RecordingAutoLaunch::default();
    plain
        .restore_entry(
            "k",
            &RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: "cmd".to_string(),
            },
        )
        .unwrap();
    assert_eq!(
        plain.read_entry("k").unwrap().unwrap().kind,
        RegistryValueKind::Sz
    );
}

#[test]
fn os_neutral_factories_and_constants_are_constructible() {
    assert_eq!(CORE_BINARY_NAME, "mihomo.exe");
    assert_eq!(APP_BINARY_NAME, "gpui-proxy.exe");
    assert!(!default_app_data_dir().as_os_str().is_empty());

    let mut proxy = default_proxy_backend();
    let _: &mut dyn ProxyBackend = proxy.as_mut();
    let mut auto = default_auto_launch_backend();
    let _: &mut dyn AutoLaunchBackend = auto.as_mut();
    let mut dl = default_deep_link_backend();
    let _: &mut dyn gpui_proxy_platform::deeplink::DeepLinkBackend = dl.as_mut();

    let svc: Arc<dyn PrivilegedServiceManager> = default_service_manager();
    // Read-only SCM query of a guaranteed-absent service name returns Ok(None).
    let status = svc.query_status("gpui-proxy-absent-probe-7f31").unwrap();
    assert!(status.is_none());
    // Invalid service names are rejected before any SCM call.
    assert!(matches!(
        svc.query_status("bad service name"),
        Err(ServiceError::InvalidServiceName(_))
    ));
}

#[derive(Default)]
struct MockScmShared {
    calls: Mutex<Vec<(String, u32)>>,
    start_type_result: Mutex<Option<u32>>,
    start_err: Mutex<Option<u32>>,
}

impl ScmBackend for MockScmShared {
    fn create_service(&self, _: &CreateServiceParams) -> Result<(), u32> {
        Ok(())
    }
    fn query_service_config(&self, _: &str) -> Result<ServiceConfigInfo, u32> {
        Err(1060)
    }
    fn start_service(&self, _: &str) -> Result<(), u32> {
        match *self.start_err.lock().unwrap() {
            Some(code) => Err(code),
            None => Ok(()),
        }
    }
    fn stop_service(&self, _: &str) -> Result<(), u32> {
        Err(1062)
    }
    fn query_service_status(&self, _: &str) -> Result<ServiceStatusInfo, u32> {
        Err(1060)
    }
    fn delete_service(&self, _: &str) -> Result<(), u32> {
        Ok(())
    }
    fn set_service_start_type(&self, service_name: &str, start_type: u32) -> Result<(), u32> {
        self.calls
            .lock()
            .unwrap()
            .push((service_name.to_string(), start_type));
        match *self.start_type_result.lock().unwrap() {
            Some(code) => Err(code),
            None => Ok(()),
        }
    }
}

#[test]
fn privileged_service_manager_trait_and_change_start_type() {
    let mock = MockScmShared::default();
    change_service_start_type_with(&mock, SERVICE_NAME, ServiceStartType::Manual).unwrap();
    assert_eq!(
        mock.calls.lock().unwrap().as_slice(),
        &[(SERVICE_NAME.to_string(), SERVICE_DEMAND_START)]
    );

    change_service_start_type_with(&mock, SERVICE_NAME, ServiceStartType::Automatic).unwrap();
    assert_eq!(
        mock.calls.lock().unwrap().last().unwrap().1,
        SERVICE_AUTO_START
    );

    *mock.start_type_result.lock().unwrap() = Some(1060);
    assert_eq!(
        change_service_start_type_with(&mock, SERVICE_NAME, ServiceStartType::Manual),
        Err(ServiceError::NotInstalled)
    );
    *mock.start_type_result.lock().unwrap() = Some(5);
    assert_eq!(
        change_service_start_type_with(&mock, SERVICE_NAME, ServiceStartType::Manual),
        Err(ServiceError::Os {
            operation: "ChangeServiceConfigW(start_type)",
            code: 5
        })
    );

    // Default ScmBackend method returns ERROR_CALL_NOT_IMPLEMENTED (120) for legacy mocks.
    struct LegacyScm;
    impl ScmBackend for LegacyScm {
        fn create_service(&self, _: &CreateServiceParams) -> Result<(), u32> {
            Err(120)
        }
        fn query_service_config(&self, _: &str) -> Result<ServiceConfigInfo, u32> {
            Err(120)
        }
        fn start_service(&self, _: &str) -> Result<(), u32> {
            Err(120)
        }
        fn stop_service(&self, _: &str) -> Result<(), u32> {
            Err(120)
        }
        fn query_service_status(&self, _: &str) -> Result<ServiceStatusInfo, u32> {
            Err(120)
        }
        fn delete_service(&self, _: &str) -> Result<(), u32> {
            Err(120)
        }
    }
    assert_eq!(LegacyScm.set_service_start_type("x", 2), Err(120));

    // Blanket PrivilegedServiceManager impl via Arc<dyn PrivilegedServiceManager>.
    let dyn_mgr: Arc<dyn PrivilegedServiceManager> = Arc::new(MockScmShared {
        start_err: Mutex::new(Some(1056)),
        ..Default::default()
    });
    assert_eq!(
        dyn_mgr.start_service(SERVICE_NAME).unwrap(),
        StartOutcome::AlreadyRunning
    );
    assert_eq!(
        dyn_mgr.stop_service(SERVICE_NAME).unwrap(),
        StopOutcome::AlreadyStopped
    );
    assert_eq!(dyn_mgr.query_status(SERVICE_NAME).unwrap(), None);
    assert!(dyn_mgr.query_config(SERVICE_NAME).unwrap().is_none());
    assert!(matches!(
        dyn_mgr.change_service_start_type("bad name", ServiceStartType::Manual),
        Err(ServiceError::InvalidServiceName(_))
    ));
}

#[test]
fn shell_open_directory_rejects_files_and_missing_paths_without_launching() {
    assert!(shell::open_directory(Path::new("")).is_err());
    assert!(shell::open_directory(Path::new("relative-no-such-dir-4242")).is_err());
    let tmp = TestTempDir::new("shell");
    let file_path = tmp.path().join("not-a-dir.txt");
    fs::write(&file_path, b"text").unwrap();
    assert!(shell::open_directory(&file_path).is_err());
}

fn make_multi_test_server(tag: &str) -> (ServicePipeServer, String, String) {
    let sid = gpui_proxy_platform::current_user_sid().unwrap();
    let pipe_name = unique_pipe_name(tag);
    let sddl = format!("D:P(A;;GA;;;S-1-5-32-544)(A;;GA;;;{sid})");
    let server = create_service_pipe_server_with_sddl(
        &pipe_name,
        &sddl,
        &ServicePipeOptions {
            overlapped: true,
            ..ServicePipeOptions::default()
        },
    )
    .expect("create test pipe server");
    (server, pipe_name, sddl)
}

#[test]
fn service_pipe_into_raw_handle_and_overlapped_client_primitives() {
    // 1. into_raw_handle on server transfers ownership without closing or duplicating.
    let (server_a, _, _) = make_multi_test_server("raw");
    let server_raw = server_a.into_raw_handle();
    let mut flags = 0u32;
    // SAFETY: server_raw is still open because into_raw_handle transferred ownership without closing.
    let ok = unsafe {
        GetNamedPipeInfo(
            server_raw,
            &mut flags,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0);
    // SAFETY: server_raw is a valid open pipe handle owned by caller now; HandleGuard closes it once.
    drop(unsafe { HandleGuard::from_raw_handle(server_raw) });

    // 2. Async connect + IntoRawHandle trait transfer (keeps external callers source-compatible).
    let (server_b, pipe_b, _) = make_multi_test_server("async");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let client = rt
        .block_on(connect_service_pipe_client(&pipe_b, Duration::from_secs(5)))
        .expect("async connect to existing pipe instance");
    assert!(!client.as_raw_handle().is_null());
    let client_raw = client.into_raw_handle();
    // SAFETY: client_raw is a live pipe handle and flags2 is a valid stack u32.
    let ok2 = unsafe {
        GetNamedPipeInfo(
            client_raw,
            &mut 0u32,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_ne!(ok2, 0);
    // SAFETY: caller owns client_raw after into_raw_handle; wrap in HandleGuard to close once.
    drop(unsafe { HandleGuard::from_raw_handle(client_raw) });
    drop(server_b);

    // 3. Outside a runtime context, into_tokio_client returns Err (no panic) and closes handle.
    let (server_c, pipe_c, _) = make_multi_test_server("noruntime");
    let client_outside = open_service_pipe_client(&pipe_c).expect("open outside client");
    let outside_raw = client_outside.as_raw_handle();
    assert!(client_outside.into_tokio_client().is_err());
    // SAFETY: outside_raw was closed by client_outside's guard drop when into_tokio_client returned Err.
    assert!(!unsafe { handle_is_open(outside_raw) });
    drop(server_c);

    // 4. Inside a runtime context, into_tokio_client and try_from produce a tokio NamedPipeClient.
    let (server_d, pipe_d, _) = make_multi_test_server("tokio");
    let client2 = open_service_pipe_client(&pipe_d).expect("open overlapped client");
    let tokio_client = rt
        .block_on(async move { client2.into_tokio_client() })
        .expect("wrap into tokio client");
    drop(tokio_client);
    drop(server_d);

    // 5. Missing pipe fails within timeout and classifies retryable open errors cleanly.
    let missing_pipe = unique_pipe_name("missing");
    let started = Instant::now();
    let err = rt
        .block_on(connect_service_pipe_client(
            &missing_pipe,
            Duration::from_millis(150),
        ))
        .expect_err("connect to nonexistent pipe must fail");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(is_retryable_pipe_client_open_error(&err) || err.raw_os_error() == Some(2));
    assert!(is_retryable_pipe_client_open_error(
        &std::io::Error::from_raw_os_error(231)
    ));
    assert!(is_retryable_pipe_client_open_error(
        &std::io::Error::from_raw_os_error(2)
    ));
    assert!(!is_retryable_pipe_client_open_error(
        &std::io::Error::from_raw_os_error(5)
    ));

    let invalid = open_service_pipe_client_io(r"\\remote-host\pipe\nope");
    assert_eq!(
        invalid.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn guard_borrowed_view_and_into_raw_ownership_handoff() {
    // Borrowed view via AsRawHandle does not change ownership: handle stays open while guard lives
    // and closes once when guard drops.
    let raw = create_test_event();
    // SAFETY: create_test_event returned a fresh event handle exclusively owned by this guard.
    let guard = unsafe { HandleGuard::from_raw_handle(raw) };
    let borrowed = std::os::windows::io::AsRawHandle::as_raw_handle(&guard);
    assert_eq!(borrowed, raw);
    // SAFETY: borrowed is a valid open event handle borrowed from live `guard` (still alive).
    assert!(unsafe { handle_is_open(borrowed) });
    drop(guard);
    // SAFETY: handle_is_open only queries kernel handle table state for closed handle value.
    assert!(!unsafe { handle_is_open(borrowed) });

    // Explicit ownership handoff chain: guard -> into_raw -> fresh from_raw_handle -> drop closes once.
    let raw2 = create_test_event();
    // SAFETY: raw2 is a fresh open event handle exclusively owned by first_owner.
    let first_owner = unsafe { HandleGuard::from_raw_handle(raw2) };
    let raw_moved = first_owner.into_raw();
    // SAFETY: raw_moved is still open after into_raw transferred ownership out of first_owner.
    assert!(unsafe { handle_is_open(raw_moved) });
    // SAFETY: ownership of live raw_moved was transferred by into_raw and is exclusively passed here.
    let second_owner = unsafe { HandleGuard::from_raw_handle(raw_moved) };
    assert_eq!(second_owner.as_raw(), raw_moved);
    drop(second_owner);
    // SAFETY: handle_is_open only queries kernel handle table state for closed handle value.
    assert!(!unsafe { handle_is_open(raw_moved) });
}
