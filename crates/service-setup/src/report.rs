use crate::*;

#[derive(Debug, Clone)]
pub struct SetupReport {
    pub exit_code: u32,
    pub value: Value,
}

impl SetupReport {
    pub fn json_compact(&self) -> String {
        serde_json::to_string(&self.value)
            .unwrap_or_else(|_| "{\"status\":\"serialization_error\"}".to_string())
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.value.get(key).and_then(Value::as_str)
    }
}

pub fn is_path_at_or_under(path: &Path, root: &Path) -> bool {
    let p = normalized_path_key(path);
    let r = normalized_path_key(root);
    (!r.is_empty() && p == r) || path_is_strictly_inside(path, root)
}

/// Validates `--result-path` without writing anything: absolute local disk path, outside Windows,
/// Program Files and service protected roots, non-reparse target and reparse-free existing ancestors.
pub fn validate_result_path(path: &Path) -> Result<(), String> {
    validate_absolute_disk_path(path).map_err(|e| e.to_string())?;
    if path.parent().is_none() {
        return Err("result path cannot be a drive root".to_string());
    }
    let sp =
        ServicePaths::discover().map_err(|e| format!("discover protected roots failed: {e}"))?;
    if is_path_at_or_under(path, &sp.program_files_root) {
        return Err(format!(
            "result path must not be inside Program Files root {}",
            sp.program_files_root.display()
        ));
    }
    if let Some(pf_parent) = sp.program_files_root.parent() {
        let pf_x86 = pf_parent.join("Program Files (x86)");
        if is_path_at_or_under(path, &pf_x86) {
            return Err("result path must not be inside Program Files (x86)".to_string());
        }
    }
    let service_data_root = sp
        .program_data_root
        .join(gpui_proxy_platform::privilege::SERVICE_PRODUCT_DIR);
    if is_path_at_or_under(path, &service_data_root)
        || is_path_at_or_under(path, &sp.program_data_root)
    {
        return Err(format!(
            "result path must not be inside protected service/ProgramData root {}",
            service_data_root.display()
        ));
    }
    if let Some(drive_root) = sp.program_data_root.parent() {
        let windows_dir = drive_root.join("Windows");
        if is_path_at_or_under(path, &windows_dir) {
            return Err(format!(
                "result path must not be inside Windows directory {}",
                windows_dir.display()
            ));
        }
    }

    let wide = wide_null(path.as_os_str())
        .map_err(|e| format!("result path contains embedded NUL: {e}"))?;
    // SAFETY: wide is a valid NUL-terminated path string; GetFileAttributesW never follows symlinks
    // to write and only returns metadata attributes.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs != INVALID_FILE_ATTRIBUTES {
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("result path itself is a reparse point".to_string());
        }
        if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err("result path is an existing directory".to_string());
        }
    }

    let parent = path
        .parent()
        .ok_or_else(|| "result path has no parent directory".to_string())?;
    let chain = ancestor_paths_through(parent).map_err(|e| e.to_string())?;
    for anc in &chain {
        match open_pinned_directory(anc, 0) {
            Ok(_) => {}
            Err(PathBoundaryError::NotFound(_)) => continue,
            Err(e) => {
                return Err(format!(
                    "result path ancestor {} failed pinned reparse/path check: {e}",
                    anc.display()
                ));
            }
        }
    }
    Ok(())
}

/// RAII cleanup for a same-directory result temp file: removes the temp path on any failure
/// before atomic replacement, while never touching the destination file.
pub struct ResultTempCleanup {
    pub path: PathBuf,
    pub active: bool,
}

impl Drop for ResultTempCleanup {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultWriteStage {
    OpenedTemp,
    WroteTemp,
    SyncedTemp,
    BeforeReplace,
}

pub(crate) fn verify_result_handle(
    path: &Path,
    handle: std::os::windows::io::RawHandle,
) -> Result<(), String> {
    // SAFETY: zeroed BY_HANDLE_FILE_INFORMATION is valid output storage once filled by Win32.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: handle is a live, open file handle owned by the caller and kept open across this call;
    // info points to writable stack storage of matching size. Ownership is not taken.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(format!(
            "GetFileInformationByHandle failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err("result handle is a reparse point or directory".to_string());
    }
    // SAFETY: handle is a live open file handle owned by the caller and kept open for this call;
    // final_path_for_handle only borrows it and returns an owned normalized DOS path string.
    let clean = unsafe { final_path_for_handle(handle) }
        .map_err(|e| format!("GetFinalPathNameByHandleW failed for result handle: {e}"))?;
    if clean.starts_with(r"\\") || !paths_lexically_equal(Path::new(&clean), path) {
        return Err(format!("result handle final path mismatch: {clean}"));
    }
    Ok(())
}

/// Writes result JSON through an exclusive, same-directory pinned temp file, flushes/syncs and
/// verifies content/size/final path on pinned handles, then atomically replaces the destination and
/// re-verifies the final non-reparse object. Any failure before atomic replace preserves the prior
/// destination bytes intact and deletes the temp file (no partial/destructive overwrite).
pub fn write_result_json_pinned(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_result_json_inner(path, bytes, |_, _| Ok(()))
}

pub fn write_result_json_inner<F>(path: &Path, bytes: &[u8], mut on_stage: F) -> Result<(), String>
where
    F: FnMut(ResultWriteStage, &Path) -> Result<(), String>,
{
    validate_result_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| "result path has no parent directory".to_string())?;
    let chain = ancestor_paths_through(parent).map_err(|e| e.to_string())?;
    let mut pinned_dirs = Vec::new();
    for anc in &chain {
        match open_pinned_directory(anc, 0) {
            Ok(p) => pinned_dirs.push(p),
            Err(PathBoundaryError::NotFound(_)) => {
                fs::create_dir(anc)
                    .map_err(|e| format!("create single-level dir {}: {e}", anc.display()))?;
                let p = open_pinned_directory(anc, 0)
                    .map_err(|e| format!("pin newly created dir {}: {e}", anc.display()))?;
                pinned_dirs.push(p);
            }
            Err(e) => return Err(format!("pin parent {}: {e}", anc.display())),
        }
    }

    let tmp_path = parent.join(format!(".result-tmp-{}.tmp", Uuid::new_v4().simple()));
    // Declared before `file` so drop order closes the File handle before removing the temp path.
    let mut tmp_guard = ResultTempCleanup {
        path: tmp_path.clone(),
        active: true,
    };

    let wide_tmp = wide_null(tmp_path.as_os_str())
        .map_err(|e| format!("result temp path contains embedded NUL: {e}"))?;
    // SAFETY: wide_tmp is NUL-terminated; CREATE_NEW with FILE_FLAG_OPEN_REPARSE_POINT atomically
    // creates a brand-new regular file and fails if any object/link already exists. Sharing excludes
    // FILE_SHARE_WRITE and FILE_SHARE_DELETE so no other writer can modify or delete temp in flight.
    // File takes single RAII ownership of the returned handle.
    let raw = unsafe {
        CreateFileW(
            wide_tmp.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ,
            ptr::null(),
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateFileW(result temp) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: raw is a non-null, non-sentinel owned handle transferred exactly once to File.
    let mut file = unsafe { std::fs::File::from_raw_handle(raw) };
    verify_result_handle(&tmp_path, file.as_raw_handle())?;
    on_stage(ResultWriteStage::OpenedTemp, &tmp_path)?;

    file.write_all(bytes)
        .map_err(|e| format!("write result temp: {e}"))?;
    on_stage(ResultWriteStage::WroteTemp, &tmp_path)?;

    file.flush()
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("flush/sync result temp: {e}"))?;
    on_stage(ResultWriteStage::SyncedTemp, &tmp_path)?;

    // Verify size, non-reparse attributes and final path on the exact pinned write handle, then read
    // back through that same handle to confirm the synced content matches byte-for-byte.
    verify_result_handle(&tmp_path, file.as_raw_handle())?;
    let expected_len = u64::try_from(bytes.len()).map_err(|e| e.to_string())?;
    let actual_len = file
        .metadata()
        .map_err(|e| format!("stat result temp handle: {e}"))?
        .len();
    if actual_len != expected_len {
        return Err(format!(
            "result temp size mismatch after sync: expected {expected_len}, got {actual_len}"
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek result temp: {e}"))?;
    let mut read_back = Vec::with_capacity(bytes.len());
    file.read_to_end(&mut read_back)
        .map_err(|e| format!("read back result temp: {e}"))?;
    if read_back != bytes {
        return Err("result temp content mismatch after sync".to_string());
    }
    drop(file);

    on_stage(ResultWriteStage::BeforeReplace, &tmp_path)?;
    atomic_replace_file(&tmp_path, path)?;
    tmp_guard.active = false;

    // Re-open final destination through a pinned FILE_FLAG_OPEN_REPARSE_POINT handle (never follows
    // links) and verify handle final path and exact bytes of the replaced object.
    let final_pinned = open_pinned_file(path, GENERIC_READ)
        .map_err(|e| format!("pin replaced result file: {e}"))?;
    let mut final_file = final_pinned.into_file();
    verify_result_handle(path, final_file.as_raw_handle())?;
    let mut final_bytes = Vec::with_capacity(bytes.len());
    final_file
        .read_to_end(&mut final_bytes)
        .map_err(|e| format!("read back replaced result file: {e}"))?;
    if final_bytes != bytes {
        return Err("replaced result file content mismatch".to_string());
    }
    drop(pinned_dirs);
    Ok(())
}

pub fn emit_report(report: &SetupReport, result_path: Option<&Path>) {
    let json_text = report.json_compact();
    if let Some(p) = result_path
        && let Err(e) = write_result_json_pinned(p, json_text.as_bytes())
    {
        eprintln!(
            "gpui-proxy-service-setup: failed writing result file {}: {e}",
            p.display()
        );
    }
    println!("SERVICE_SETUP_RESULT {json_text}");
    let _ = std::io::stdout().flush();
}

pub fn base_report(
    action: SetupAction,
    exit_code: u32,
    status: &str,
    message: impl Into<String>,
    service_installed: bool,
    service_running: bool,
) -> SetupReport {
    let value = json!({
        "action": action.as_str(),
        "status": status,
        "exitCode": exit_code,
        "message": message.into(),
        "serviceInstalled": service_installed,
        "serviceRunning": service_running,
        "rolledBack": false,
        "partialInstall": false,
        "userDataPreserved": true,
        "serviceDataPreserved": true,
    });
    SetupReport { exit_code, value }
}

pub const AUDIT_REPORT_FILE_NAME: &str = "last-service-setup.json";
const MAX_AUDIT_JSON_BYTES: usize = 64 * 1024;

/// Fixed audit path `<ProgramData>/gpui-proxy/service/logs/last-service-setup.json` derived from
/// `ServicePaths`, refusing any `ServicePaths` whose `data_dir`/`logs_dir` were redirected elsewhere.
pub fn audit_report_path(paths: &ServicePaths) -> Result<PathBuf, String> {
    let expected_data_dir = paths
        .program_data_root
        .join(gpui_proxy_platform::privilege::SERVICE_PRODUCT_DIR)
        .join(gpui_proxy_platform::privilege::SERVICE_SUBDIR);
    let expected_logs = expected_data_dir.join("logs");
    if !paths_lexically_equal(&paths.data_dir, &expected_data_dir)
        || !paths_lexically_equal(&paths.logs_dir, &expected_logs)
        || !path_is_strictly_inside(&paths.logs_dir, &paths.program_data_root)
    {
        return Err(
            "service logs directory does not match protected ProgramData service root".to_string(),
        );
    }
    validate_absolute_disk_path(&paths.logs_dir).map_err(|e| e.to_string())?;
    Ok(paths.logs_dir.join(AUDIT_REPORT_FILE_NAME))
}

pub fn audit_report_value(report: &SetupReport) -> Value {
    let mut value = report.value.clone();
    redact_audit_strings(&mut value, 0);
    if let Some(obj) = value.as_object_mut() {
        obj.insert("exitCode".to_string(), json!(report.exit_code));
        obj.insert("timestampUtc".to_string(), Value::String(utc_now_rfc3339()));
    } else {
        value = json!({
            "exitCode": report.exit_code,
            "timestampUtc": utc_now_rfc3339(),
            "status": "failed",
            "message": clean_redacted(&report.json_compact()),
        });
    }
    value
}

fn redact_audit_strings(value: &mut Value, depth: usize) {
    if depth >= 16 {
        *value = Value::String("<max-depth>".to_string());
        return;
    }
    match value {
        Value::String(s) => *s = clean_redacted(s),
        Value::Array(items) => {
            items.truncate(256);
            for item in items.iter_mut() {
                redact_audit_strings(item, depth + 1);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_audit_strings(item, depth + 1);
            }
        }
        _ => {}
    }
}

fn utc_now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Atomically writes a redacted audit record under `paths.logs_dir` with the protected runtime DACL
/// (SYSTEM + Administrators only when `strict_acl`) through pinned directory/file primitives, then
/// verifies the replaced non-reparse destination via a pinned handle. Never touches `--result-path`.
pub fn write_audit_report(
    report: &SetupReport,
    paths: &ServicePaths,
    strict_acl: bool,
) -> Result<PathBuf, String> {
    let audit_path = audit_report_path(paths)?;
    apply_dir_acl(&paths.data_dir, false, strict_acl)?;
    apply_dir_acl(&paths.logs_dir, false, strict_acl)?;
    let bytes = serde_json::to_vec(&audit_report_value(report))
        .map_err(|e| format!("serialize audit report failed: {e}"))?;
    if bytes.len() > MAX_AUDIT_JSON_BYTES {
        return Err(format!(
            "audit report exceeds {MAX_AUDIT_JSON_BYTES} byte limit"
        ));
    }
    write_bytes_atomic_protected(&audit_path, &bytes, false, strict_acl)?;
    assert_acl(
        &audit_path,
        ProtectedAclPolicy::default(),
        AclTarget::File,
        strict_acl,
    )?;
    let pinned = open_pinned_file(&audit_path, GENERIC_READ)
        .map_err(|e| format!("pin audit report for verification: {e}"))?;
    let mut file = pinned.into_file();
    verify_result_handle(&audit_path, file.as_raw_handle())?;
    let mut read_back = Vec::with_capacity(bytes.len());
    file.read_to_end(&mut read_back)
        .map_err(|e| format!("read back audit report: {e}"))?;
    if read_back != bytes {
        return Err("audit report content mismatch after replace".to_string());
    }
    Ok(audit_path)
}

/// Elevated installation-context report emitter: preserves `--result-path` + stdout behavior and
/// attempts the protected `last-service-setup.json` audit record, warning on stderr without altering
/// exit codes. Never call for pre-elevation refusals such as `EXIT_NOT_ELEVATED`.
pub fn emit_report_with_audit(
    report: &SetupReport,
    result_path: Option<&Path>,
    paths: &ServicePaths,
    strict_acl: bool,
) {
    emit_report(report, result_path);
    if let Err(e) = write_audit_report(report, paths, strict_acl) {
        eprintln!(
            "gpui-proxy-service-setup: audit log write failed: {}",
            clean_redacted(&e)
        );
    }
}
