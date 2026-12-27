use super::*;
use crate::win_reg;
use windows_sys::Win32::System::Registry::{
    KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SZ,
};

#[derive(Debug, Default)]
pub struct WindowsAutoLaunchBackend;

impl AutoLaunchBackend for WindowsAutoLaunchBackend {
    fn read_entry(&mut self, value_name: &str) -> Result<Option<RunValueEntry>> {
        let Some(key) = win_reg::open_hkcu(RUN_KEY_PATH, KEY_QUERY_VALUE)? else {
            return Ok(None);
        };
        Ok(
            win_reg::read_sz_value(key.as_raw(), value_name)?.map(|(reg_type, data)| {
                RunValueEntry {
                    kind: kind_from_reg_type(reg_type),
                    data,
                }
            }),
        )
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
        win_reg::write_typed_string_value(
            key.as_raw(),
            value_name,
            reg_type_from_kind(entry.kind),
            &entry.data,
        )
    }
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

pub(crate) fn kind_from_reg_type(reg_type: u32) -> RegistryValueKind {
    match reg_type {
        REG_SZ => RegistryValueKind::Sz,
        REG_EXPAND_SZ => RegistryValueKind::ExpandSz,
        REG_DWORD => RegistryValueKind::Dword,
        REG_QWORD => RegistryValueKind::Qword,
        REG_BINARY => RegistryValueKind::Binary,
        other => RegistryValueKind::Other(other),
    }
}

pub(crate) fn reg_type_from_kind(kind: RegistryValueKind) -> u32 {
    match kind {
        RegistryValueKind::Sz => REG_SZ,
        RegistryValueKind::ExpandSz => REG_EXPAND_SZ,
        RegistryValueKind::Dword => REG_DWORD,
        RegistryValueKind::Qword => REG_QWORD,
        RegistryValueKind::Binary => REG_BINARY,
        RegistryValueKind::Other(code) => code,
    }
}
