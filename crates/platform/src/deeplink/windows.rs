use super::*;
use crate::win_reg;
use windows_sys::Win32::System::Registry::{KEY_QUERY_VALUE, KEY_SET_VALUE};

#[derive(Debug, Default)]
pub struct WindowsDeepLinkBackend;

impl DeepLinkBackend for WindowsDeepLinkBackend {
    fn read_value(&mut self, subkey: &str, value_name: &str) -> Result<Option<DeepLinkValue>> {
        let Some(key) = win_reg::open_hkcu(subkey, KEY_QUERY_VALUE)? else {
            return Ok(None);
        };
        Ok(
            win_reg::read_sz_value(key.as_raw(), value_name)?.map(|(reg_type, data)| {
                DeepLinkValue {
                    kind: crate::autolaunch::windows::kind_from_reg_type(reg_type),
                    data,
                }
            }),
        )
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> Result<()> {
        let key = win_reg::open_or_create_hkcu(subkey, KEY_SET_VALUE | KEY_QUERY_VALUE)?;
        win_reg::write_sz_value(key.as_raw(), value_name, data)
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> Result<()> {
        let Some(key) = win_reg::open_hkcu(subkey, KEY_SET_VALUE)? else {
            return Ok(());
        };
        win_reg::delete_value(key.as_raw(), value_name)
    }

    fn delete_key_if_empty(&mut self, subkey: &str) -> Result<()> {
        win_reg::delete_hkcu_key_if_empty(subkey)
    }
}

impl DeepLinkRegistrar<WindowsDeepLinkBackend> {
    pub fn for_current_user() -> Result<Self> {
        Self::clash_for_current_user_with_exe(env::current_exe()?)
    }

    pub fn clash_for_current_user_with_exe(exe_path: impl Into<PathBuf>) -> Result<Self> {
        Self::for_scheme(WindowsDeepLinkBackend, CLASH_SCHEME, exe_path)
    }
}
