//! Current-user auto-launch (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).
//! Enabling or disabling is explicit caller opt-in only.

use std::env;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use windows_sys::Win32::System::Registry::{KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ};

use crate::win_reg;

pub const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const DEFAULT_AUTOLAUNCH_VALUE_NAME: &str = "gpui-proxy";
pub const LIVE_AUTOLAUNCH_TEST_ENV: &str = "GPUI_PROXY_LIVE_AUTOLAUNCH_TEST";

pub fn live_autolaunch_test_opted_in() -> bool {
    env::var(LIVE_AUTOLAUNCH_TEST_ENV)
        .map(|value| value.trim() == "1")
        .unwrap_or(false)
}

pub fn quote_windows_arg(arg: &str) -> Result<String> {
    crate::command_line::quote_windows_arg_inner(arg, true, true)
        .map_err(|reason| anyhow::anyhow!(reason))
}

pub fn format_autolaunch_command(exe_path: &Path) -> Result<String> {
    if exe_path.as_os_str().is_empty() {
        bail!("executable path must not be empty");
    }
    let text = exe_path
        .to_str()
        .context("executable path is not valid UTF-8")?;
    quote_windows_arg(text)
}

pub fn commands_point_to_same_exe(command: &str, expected_command: &str) -> bool {
    command.trim().eq_ignore_ascii_case(expected_command.trim())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunValueEntry {
    pub reg_type: u32,
    pub data: String,
}

pub trait AutoLaunchBackend {
    fn read_entry(&mut self, value_name: &str) -> Result<Option<RunValueEntry>>;
    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> Result<()>;
    fn delete_entry(&mut self, value_name: &str) -> Result<()>;

    /// Restores an exact prior entry (including non-`REG_SZ` value types when supported by the backend).
    fn restore_entry(&mut self, value_name: &str, entry: &RunValueEntry) -> Result<()> {
        self.write_sz_entry(value_name, &entry.data)
    }
}

impl<T: AutoLaunchBackend + ?Sized> AutoLaunchBackend for Box<T> {
    fn read_entry(&mut self, value_name: &str) -> Result<Option<RunValueEntry>> {
        (**self).read_entry(value_name)
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> Result<()> {
        (**self).write_sz_entry(value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> Result<()> {
        (**self).delete_entry(value_name)
    }

    fn restore_entry(&mut self, value_name: &str, entry: &RunValueEntry) -> Result<()> {
        (**self).restore_entry(value_name, entry)
    }
}

#[derive(Debug, Default)]
pub struct WindowsAutoLaunchBackend;

impl AutoLaunchBackend for WindowsAutoLaunchBackend {
    fn read_entry(&mut self, value_name: &str) -> Result<Option<RunValueEntry>> {
        let Some(key) = win_reg::open_hkcu(RUN_KEY_PATH, KEY_QUERY_VALUE)? else {
            return Ok(None);
        };
        Ok(win_reg::read_sz_value(key.as_raw(), value_name)?
            .map(|(reg_type, data)| RunValueEntry { reg_type, data }))
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> Result<()> {
        let key = win_reg::open_or_create_hkcu(RUN_KEY_PATH, KEY_SET_VALUE | KEY_QUERY_VALUE)?;
        win_reg::write_sz_value(key.as_raw(), value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> Result<()> {
        let Some(key) = win_reg::open_hkcu(RUN_KEY_PATH, KEY_SET_VALUE)? else {
            return Ok(());
        };
        win_reg::delete_value(key.as_raw(), value_name)
    }

    fn restore_entry(&mut self, value_name: &str, entry: &RunValueEntry) -> Result<()> {
        let key = win_reg::open_or_create_hkcu(RUN_KEY_PATH, KEY_SET_VALUE | KEY_QUERY_VALUE)?;
        win_reg::write_typed_string_value(key.as_raw(), value_name, entry.reg_type, &entry.data)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoLaunchStatus {
    pub entry_present: bool,
    pub enabled: bool,
    pub matches_current_exe: bool,
    pub reg_type: Option<u32>,
    pub command: Option<String>,
    pub expected_command: String,
}

pub struct AutoLaunchManager<B: AutoLaunchBackend> {
    backend: B,
    value_name: String,
    exe_path: PathBuf,
}

impl AutoLaunchManager<WindowsAutoLaunchBackend> {
    pub fn for_current_user() -> Result<Self> {
        let exe_path = env::current_exe().context("failed to resolve current executable")?;
        Self::with_backend(
            WindowsAutoLaunchBackend,
            exe_path,
            DEFAULT_AUTOLAUNCH_VALUE_NAME,
        )
    }
}

impl<B: AutoLaunchBackend> AutoLaunchManager<B> {
    pub fn with_backend(
        backend: B,
        exe_path: impl Into<PathBuf>,
        value_name: impl Into<String>,
    ) -> Result<Self> {
        let value_name = value_name.into();
        if value_name.is_empty() || value_name.contains('\0') {
            bail!("auto-launch value name must be non-empty and contain no NUL");
        }
        let exe_path = exe_path.into();
        format_autolaunch_command(&exe_path)?;
        Ok(Self {
            backend,
            value_name,
            exe_path,
        })
    }

    pub fn value_name(&self) -> &str {
        &self.value_name
    }

    pub fn exe_path(&self) -> &Path {
        &self.exe_path
    }

    pub fn expected_command(&self) -> Result<String> {
        format_autolaunch_command(&self.exe_path)
    }

    pub fn status(&mut self) -> Result<AutoLaunchStatus> {
        let expected_command = self.expected_command()?;
        let entry = self.backend.read_entry(&self.value_name)?;
        let entry_present = entry.is_some();
        let reg_type = entry.as_ref().map(|entry| entry.reg_type);
        let is_reg_sz = reg_type == Some(REG_SZ);
        let command = entry.map(|entry| entry.data);
        let enabled = is_reg_sz && command.as_ref().is_some_and(|cmd| !cmd.is_empty());
        let matches_current_exe = enabled
            && command
                .as_deref()
                .is_some_and(|cmd| commands_point_to_same_exe(cmd, &expected_command));
        Ok(AutoLaunchStatus {
            entry_present,
            enabled,
            matches_current_exe,
            reg_type,
            command,
            expected_command,
        })
    }

    pub fn enable(&mut self) -> Result<()> {
        let expected = self.expected_command()?;
        self.backend
            .write_sz_entry(&self.value_name, &expected)
            .context("failed to write current-user auto-launch entry")?;
        let status = self.status()?;
        if !status.matches_current_exe {
            bail!("auto-launch registry readback did not match expected command");
        }
        Ok(())
    }

    pub fn disable(&mut self) -> Result<()> {
        self.backend
            .delete_entry(&self.value_name)
            .context("failed to delete current-user auto-launch entry")?;
        let status = self.status()?;
        if status.entry_present {
            bail!("auto-launch entry still present after disable");
        }
        Ok(())
    }
}

pub fn ensure_live_autolaunch_opt_in() -> Result<()> {
    if !live_autolaunch_test_opted_in() {
        bail!("live auto-launch test not opted in; set {LIVE_AUTOLAUNCH_TEST_ENV}=1 explicitly");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveAutoLaunchReport {
    pub value_name: String,
    pub enabled_matched: bool,
    pub removed_after_disable: bool,
}

struct LiveEntryCleanup {
    value_name: String,
}

impl Drop for LiveEntryCleanup {
    fn drop(&mut self) {
        let mut backend = WindowsAutoLaunchBackend;
        let _ = backend.delete_entry(&self.value_name);
    }
}

pub fn ensure_live_autolaunch_value_name_safe(value_name: &str) -> Result<()> {
    if value_name.trim().is_empty()
        || value_name.eq_ignore_ascii_case(DEFAULT_AUTOLAUNCH_VALUE_NAME)
    {
        bail!("live test requires a non-default value name to protect the real launch entry");
    }
    Ok(())
}

pub fn run_live_autolaunch_roundtrip(value_name: &str) -> Result<LiveAutoLaunchReport> {
    ensure_live_autolaunch_opt_in()?;
    ensure_live_autolaunch_value_name_safe(value_name)?;

    let mut backend = WindowsAutoLaunchBackend;
    if backend.read_entry(value_name)?.is_some() {
        bail!("live test value name already exists; refusing to touch existing data");
    }

    let exe_path = env::current_exe().context("failed to resolve current executable")?;
    let _cleanup = LiveEntryCleanup {
        value_name: value_name.to_string(),
    };
    let mut manager = AutoLaunchManager::with_backend(backend, exe_path, value_name)?;

    manager.enable()?;
    let enabled_status = manager.status()?;
    let enabled_matched = enabled_status.enabled && enabled_status.matches_current_exe;
    manager.disable()?;
    let disabled_status = manager.status()?;
    let removed_after_disable = !disabled_status.entry_present;

    Ok(LiveAutoLaunchReport {
        value_name: value_name.to_string(),
        enabled_matched,
        removed_after_disable,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[derive(Default)]
    struct MemoryBackend {
        values: BTreeMap<String, RunValueEntry>,
        fail_write: bool,
        corrupt_on_write: bool,
    }

    impl AutoLaunchBackend for MemoryBackend {
        fn read_entry(&mut self, value_name: &str) -> Result<Option<RunValueEntry>> {
            Ok(self.values.get(value_name).cloned())
        }

        fn write_sz_entry(&mut self, value_name: &str, data: &str) -> Result<()> {
            if self.fail_write {
                bail!("simulated write failure");
            }
            let stored = if self.corrupt_on_write {
                "C:\\other\\app.exe".to_string()
            } else {
                data.to_string()
            };
            self.values.insert(
                value_name.to_string(),
                RunValueEntry {
                    reg_type: REG_SZ,
                    data: stored,
                },
            );
            Ok(())
        }

        fn delete_entry(&mut self, value_name: &str) -> Result<()> {
            self.values.remove(value_name);
            Ok(())
        }
    }

    fn manager_with_backend(backend: MemoryBackend) -> AutoLaunchManager<MemoryBackend> {
        AutoLaunchManager::with_backend(
            backend,
            PathBuf::from(r"C:\Program Files\gpui-proxy\gpui-proxy.exe"),
            "gpui-proxy",
        )
        .unwrap()
    }

    #[test]
    fn quotes_paths_with_spaces_and_trailing_backslash() {
        assert_eq!(
            format_autolaunch_command(Path::new(r"C:\Program Files\gpui-proxy\gpui-proxy.exe"))
                .unwrap(),
            r#""C:\Program Files\gpui-proxy\gpui-proxy.exe""#
        );
        assert_eq!(
            quote_windows_arg(r"C:\dir with space\trailing\\").unwrap(),
            r#""C:\dir with space\trailing\\\\""#
        );
        assert!(quote_windows_arg(r#"C:\bad"name.exe"#).is_err());
        assert!(quote_windows_arg("C:\\bad\nname.exe").is_err());
    }

    #[test]
    fn disabled_by_default_and_opt_in_enable_disable() {
        let mut backend = MemoryBackend::default();
        backend.values.insert(
            "OneDrive".to_string(),
            RunValueEntry {
                reg_type: REG_SZ,
                data: r#""C:\OneDrive\OneDrive.exe" /background"#.to_string(),
            },
        );
        let mut manager = manager_with_backend(backend);

        let initial = manager.status().unwrap();
        assert!(!initial.entry_present);
        assert!(!initial.enabled);

        manager.enable().unwrap();
        let enabled = manager.status().unwrap();
        assert!(enabled.enabled && enabled.matches_current_exe);

        manager.disable().unwrap();
        manager.disable().unwrap();
        assert!(!manager.status().unwrap().entry_present);
        assert_eq!(
            manager.backend.values.get("OneDrive").unwrap().data,
            r#""C:\OneDrive\OneDrive.exe" /background"#
        );
    }

    #[test]
    fn stale_or_foreign_command_reported_and_repaired() {
        let mut backend = MemoryBackend::default();
        backend.values.insert(
            "gpui-proxy".to_string(),
            RunValueEntry {
                reg_type: REG_SZ,
                data: r#""C:\Old\gpui-proxy.exe""#.to_string(),
            },
        );
        let mut manager = manager_with_backend(backend);
        let stale = manager.status().unwrap();
        assert!(stale.entry_present && stale.enabled && !stale.matches_current_exe);

        manager.enable().unwrap();
        assert!(manager.status().unwrap().matches_current_exe);
    }

    #[test]
    fn non_reg_sz_entry_is_not_reported_enabled() {
        let mut backend = MemoryBackend::default();
        backend.values.insert(
            "gpui-proxy".to_string(),
            RunValueEntry {
                reg_type: 2,
                data: r"C:\gpui-proxy.exe".to_string(),
            },
        );
        let mut manager = manager_with_backend(backend);
        let status = manager.status().unwrap();
        assert!(status.entry_present && !status.enabled);
    }

    #[test]
    fn enable_surfaces_write_and_readback_failures() {
        let mut failing = manager_with_backend(MemoryBackend {
            fail_write: true,
            ..Default::default()
        });
        assert!(failing.enable().is_err());

        let mut corrupt = manager_with_backend(MemoryBackend {
            corrupt_on_write: true,
            ..Default::default()
        });
        assert!(corrupt.enable().is_err());
    }

    #[test]
    fn live_roundtrip_requires_opt_in_and_rejects_real_value_name() {
        let report = run_live_autolaunch_roundtrip("gpui-proxy-test-only");
        assert!(report.is_err());
        assert!(run_live_autolaunch_roundtrip(DEFAULT_AUTOLAUNCH_VALUE_NAME).is_err());
    }

    #[test]
    fn live_value_name_safeguard_is_case_insensitive() {
        for variant in [
            DEFAULT_AUTOLAUNCH_VALUE_NAME,
            "GPUI-PROXY",
            "GpUi-PrOxY",
            "gpuI-pRoXy",
        ] {
            assert!(
                ensure_live_autolaunch_value_name_safe(variant).is_err(),
                "case variant {variant} must be rejected by live safeguard"
            );
        }
        for invalid in ["", "   ", "\t\n"] {
            assert!(ensure_live_autolaunch_value_name_safe(invalid).is_err());
        }
        assert!(ensure_live_autolaunch_value_name_safe("gpui-proxy-live-test-123").is_ok());
        assert!(ensure_live_autolaunch_value_name_safe("GPUI-PROXY-test").is_ok());
    }
}
