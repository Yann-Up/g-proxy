//! Current-user auto-launch OS-neutral backend traits, command formatting, and manager facade.
//! Registry access is implemented in `windows`.

#[cfg(test)]
mod tests;
pub(crate) mod windows;

use anyhow::{Context, Result, bail};
use std::env;
use std::path::{Path, PathBuf};

pub use windows::WindowsAutoLaunchBackend;

pub const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

pub const DEFAULT_AUTOLAUNCH_VALUE_NAME: &str = "gpui-proxy";

pub const SILENT_START_ARG: &str = "--silent-start-to-tray";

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
    format_autolaunch_command_with_args(exe_path, &[])
}

pub fn format_autolaunch_command_with_args(
    exe_path: &Path,
    extra_args: &[String],
) -> Result<String> {
    if exe_path.as_os_str().is_empty() {
        bail!("executable path must not be empty");
    }
    let text = exe_path
        .to_str()
        .context("executable path is not valid UTF-8")?;
    let mut command = quote_windows_arg(text)?;
    for arg in extra_args {
        if arg.is_empty() {
            bail!("auto-launch argument must not be empty");
        }
        let quoted = crate::command_line::quote_windows_arg_inner(arg, false, true)
            .map_err(|reason| anyhow::anyhow!(reason))?;
        command.push(' ');
        command.push_str(&quoted);
    }
    Ok(command)
}

pub fn commands_point_to_same_exe(command: &str, expected_command: &str) -> bool {
    command.trim().eq_ignore_ascii_case(expected_command.trim())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegistryValueKind {
    Sz,
    ExpandSz,
    Dword,
    Qword,
    Binary,
    /// Opaque preservation code for an unknown or less common value type.
    Other(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunValueEntry {
    pub kind: RegistryValueKind,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoLaunchStatus {
    pub entry_present: bool,
    pub enabled: bool,
    pub matches_current_exe: bool,
    pub value_kind: Option<RegistryValueKind>,
    pub command: Option<String>,
    pub expected_command: String,
}

pub struct AutoLaunchManager<B: AutoLaunchBackend> {
    backend: B,
    value_name: String,
    exe_path: PathBuf,
    extra_args: Vec<String>,
}

impl<B: AutoLaunchBackend> AutoLaunchManager<B> {
    pub fn with_backend(
        backend: B,
        exe_path: impl Into<PathBuf>,
        value_name: impl Into<String>,
    ) -> Result<Self> {
        Self::with_extra_args(backend, exe_path, value_name, Vec::new())
    }

    pub fn with_extra_args(
        backend: B,
        exe_path: impl Into<PathBuf>,
        value_name: impl Into<String>,
        extra_args: Vec<String>,
    ) -> Result<Self> {
        let value_name = value_name.into();
        if value_name.is_empty() || value_name.contains('\0') {
            bail!("auto-launch value name must be non-empty and contain no NUL");
        }
        let exe_path = exe_path.into();
        format_autolaunch_command_with_args(&exe_path, &extra_args)?;
        Ok(Self {
            backend,
            value_name,
            exe_path,
            extra_args,
        })
    }

    pub fn value_name(&self) -> &str {
        &self.value_name
    }

    pub fn exe_path(&self) -> &Path {
        &self.exe_path
    }

    pub fn extra_args(&self) -> &[String] {
        &self.extra_args
    }

    pub fn expected_command(&self) -> Result<String> {
        format_autolaunch_command_with_args(&self.exe_path, &self.extra_args)
    }

    pub fn status(&mut self) -> Result<AutoLaunchStatus> {
        let expected_command = self.expected_command()?;
        let entry = self.backend.read_entry(&self.value_name)?;
        let entry_present = entry.is_some();
        let value_kind = entry.as_ref().map(|entry| entry.kind);
        let is_sz = value_kind == Some(RegistryValueKind::Sz);
        let command = entry.map(|entry| entry.data);
        let enabled = is_sz && command.as_ref().is_some_and(|cmd| !cmd.is_empty());
        let matches_current_exe = enabled
            && command
                .as_deref()
                .is_some_and(|cmd| commands_point_to_same_exe(cmd, &expected_command));
        Ok(AutoLaunchStatus {
            entry_present,
            enabled,
            matches_current_exe,
            value_kind,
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
