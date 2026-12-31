//! Safe detection of GProxy install mode and detached launching of verified NSIS installers.

use std::fs;
use std::path::{Component, Path, PathBuf, Prefix};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppInstallMode {
    NsisInstalled,
    #[default]
    PortableOrDev,
}

impl AppInstallMode {
    pub const fn is_nsis_installed(self) -> bool {
        matches!(self, Self::NsisInstalled)
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

pub fn detect_install_mode(current_exe: &Path) -> AppInstallMode {
    let Some(dir) = current_exe.parent() else {
        return AppInstallMode::PortableOrDev;
    };
    let uninstall = dir.join("Uninstall.exe");
    match fs::symlink_metadata(&uninstall) {
        Ok(meta) if meta.is_file() && !is_reparse_point(&meta) => AppInstallMode::NsisInstalled,
        _ => AppInstallMode::PortableOrDev,
    }
}

pub fn detect_current_install_mode() -> AppInstallMode {
    std::env::current_exe()
        .map(|exe| detect_install_mode(&exe))
        .unwrap_or(AppInstallMode::PortableOrDev)
}

fn validate_local_disk_path(path: &Path, label: &str) -> Result<()> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        bail!("{label}必须为本机绝对路径");
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => bail!("{label}不允许包含父目录跳转"),
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) => {}
                _ => bail!("{label}必须为本机常规盘符路径，不支持 UNC 或设备路径"),
            },
            _ => {}
        }
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && is_reparse_point(&meta)
        {
            bail!("{label}包含符号链接或重解析点，已拒绝执行");
        }
    }
    Ok(())
}

#[cfg(windows)]
fn strip_verbatim(path: &Path) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let verbatim: Vec<u16> = r"\\?\".encode_utf16().collect();
    if wide.starts_with(&verbatim) {
        PathBuf::from(OsString::from_wide(&wide[verbatim.len()..]))
    } else {
        path.to_path_buf()
    }
}

#[cfg(not(windows))]
fn strip_verbatim(path: &Path) -> PathBuf {
    path.to_path_buf()
}

pub fn validate_installer_path(
    installer_path: &Path,
    expected_staging_dir: &Path,
) -> Result<PathBuf> {
    validate_local_disk_path(expected_staging_dir, "更新暂存目录")?;
    validate_local_disk_path(installer_path, "安装包路径")?;

    let is_exe = installer_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    if !is_exe {
        bail!("待启动文件不是 .exe 安装包");
    }

    let meta = fs::symlink_metadata(installer_path).context("读取安装包元信息失败")?;
    if is_reparse_point(&meta) || !meta.is_file() || meta.len() == 0 {
        bail!("安装包必须是有效的非空普通文件");
    }

    let canon_dir =
        strip_verbatim(&fs::canonicalize(expected_staging_dir).context("解析更新暂存目录失败")?);
    let canon_exe =
        strip_verbatim(&fs::canonicalize(installer_path).context("解析安装包规范路径失败")?);
    if !canon_exe.starts_with(&canon_dir) {
        bail!("安装包路径位于受控更新暂存目录之外，已拒绝启动");
    }
    Ok(canon_exe)
}

pub fn launch_verified_installer(
    installer_path: &Path,
    expected_staging_dir: &Path,
    sandbox_mode: bool,
) -> Result<()> {
    let canon_exe = validate_installer_path(installer_path, expected_staging_dir)?;
    if sandbox_mode {
        bail!("沙箱开发模式已拦截外部安装器启动（安装包已校验就绪）");
    }
    launch_detached_exe(&canon_exe, expected_staging_dir)
}

#[cfg(windows)]
fn launch_detached_exe(exe_path: &Path, working_dir: &Path) -> Result<()> {
    use std::io;
    use std::ptr;

    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
    use windows_sys::Win32::System::Threading::{
        CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS,
        PROCESS_INFORMATION, STARTUPINFOW,
    };

    use crate::windows::{HandleGuard, wide_null};

    let app_w = wide_null(exe_path.as_os_str())?;
    let cwd_w = wide_null(working_dir.as_os_str())?;
    let quoted_cmd = format!("\"{}\"", exe_path.display());

    let spawn_with_flags = |flags: u32| -> io::Result<()> {
        let mut cmd_w = wide_null(&quoted_cmd).map_err(io::Error::other)?;
        // SAFETY: STARTUPINFOW and PROCESS_INFORMATION are plain-old-data Win32 structs; zeroed
        // initialization with `cb` set to struct size is required by CreateProcessW.
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        // SAFETY: PROCESS_INFORMATION receives output handles from CreateProcessW.
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        // SAFETY: app_w, cmd_w and cwd_w are NUL-terminated UTF-16 buffers alive for the duration
        // of CreateProcessW; cmd_w is mutable as required by Win32; bInheritHandles is 0 so no
        // parent handles leak into the installer process.
        let ok = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                flags,
                ptr::null(),
                cwd_w.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateProcessW succeeded and populated valid process/thread handles; RAII guards
        // close both immediately so the detached installer runs independently without handle leaks.
        unsafe {
            let _proc_guard = HandleGuard::from_raw_handle(pi.hProcess);
            let _thread_guard = HandleGuard::from_raw_handle(pi.hThread);
        }
        Ok(())
    };

    let primary_flags = CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    match spawn_with_flags(primary_flags) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            spawn_with_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
                .context("CreateProcessW 启动安装包失败")
        }
        Err(err) => Err(err).context("CreateProcessW 启动安装包失败"),
    }
}

#[cfg(not(windows))]
fn launch_detached_exe(_exe_path: &Path, _working_dir: &Path) -> Result<()> {
    bail!("launching Windows installer is only supported on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let dir = std::env::temp_dir().join(format!("gproxy-platform-{tag}-{pid}-{n}"));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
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

    #[test]
    fn detect_install_mode_distinguishes_nsis_and_portable() {
        let dir = TestTempDir::new("install-mode");
        let exe = dir.path().join("gpui-proxy.exe");
        fs::write(&exe, b"exe").unwrap();
        assert_eq!(detect_install_mode(&exe), AppInstallMode::PortableOrDev);

        fs::write(dir.path().join("Uninstall.exe"), b"uninst").unwrap();
        assert_eq!(detect_install_mode(&exe), AppInstallMode::NsisInstalled);
    }

    #[test]
    fn validate_installer_path_enforces_extension_containment_and_non_empty() {
        let staging = TestTempDir::new("staging");
        let outside = TestTempDir::new("outside");

        let good = staging.path().join("gpui-proxy-0.2.0-win-x64.exe");
        fs::write(&good, b"MZinstaller").unwrap();
        assert!(validate_installer_path(&good, staging.path()).is_ok());

        let non_exe = staging.path().join("bundle.zip");
        fs::write(&non_exe, b"PKzip").unwrap();
        assert!(validate_installer_path(&non_exe, staging.path()).is_err());

        let empty_exe = staging.path().join("empty.exe");
        fs::write(&empty_exe, b"").unwrap();
        assert!(validate_installer_path(&empty_exe, staging.path()).is_err());

        let escaped = outside.path().join("outside.exe");
        fs::write(&escaped, b"MZoutside").unwrap();
        assert!(validate_installer_path(&escaped, staging.path()).is_err());

        let sandbox_err = launch_verified_installer(&good, staging.path(), true).unwrap_err();
        assert!(sandbox_err.to_string().contains("沙箱"));
    }
}
