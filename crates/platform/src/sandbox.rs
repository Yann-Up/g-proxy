use std::collections::BTreeMap;

use anyhow::Result;

use crate::autolaunch::{AutoLaunchBackend, RegistryValueKind, RunValueEntry};
use crate::deeplink::{DeepLinkBackend, DeepLinkValue};
use crate::hotkey::{
    GlobalHotkeyRuntime, HotkeyActionStatus, HotkeyBinding, HotkeyEventCallback,
    HotkeyRegistrationState,
};
use crate::privilege::{
    PrivilegedServiceManager, ServiceConfigInfo, ServiceError, ServiceStartType, ServiceStatusInfo,
    StartOutcome, StopOutcome,
};
use crate::sysproxy::{ProxyBackend, ProxyField, ProxySnapshot, RegistryValue};

pub const GPUI_PROXY_SANDBOX_ENV: &str = "GPUI_PROXY_SANDBOX";
pub const SANDBOX_INSTANCE_NAMESPACE: &str = "sandbox";
pub const SANDBOX_HOTKEY_MESSAGE: &str = "沙箱开发模式未注册系统热键";

pub fn sandbox_flag_value(raw: &str) -> Option<bool> {
    let v = raw.trim();
    if v == "1"
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("on")
        || v.eq_ignore_ascii_case("yes")
    {
        Some(true)
    } else if v == "0"
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("off")
        || v.eq_ignore_ascii_case("no")
    {
        Some(false)
    } else {
        None
    }
}

#[derive(Debug, Default)]
pub struct SandboxProxyBackend {
    snapshot: ProxySnapshot,
}

impl ProxyBackend for SandboxProxyBackend {
    fn read_snapshot(&mut self) -> Result<ProxySnapshot> {
        Ok(self.snapshot.clone())
    }

    fn write_value(&mut self, key: ProxyField, value: &Option<RegistryValue>) -> Result<()> {
        self.snapshot.set(key, value.clone());
        Ok(())
    }

    fn refresh(&mut self) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct SandboxAutoLaunchBackend {
    entries: BTreeMap<String, RunValueEntry>,
}

impl AutoLaunchBackend for SandboxAutoLaunchBackend {
    fn read_entry(&mut self, value_name: &str) -> Result<Option<RunValueEntry>> {
        Ok(self.entries.get(value_name).cloned())
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> Result<()> {
        self.entries.insert(
            value_name.to_owned(),
            RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: data.to_owned(),
            },
        );
        Ok(())
    }

    fn delete_entry(&mut self, value_name: &str) -> Result<()> {
        self.entries.remove(value_name);
        Ok(())
    }

    fn restore_entry(&mut self, value_name: &str, entry: &RunValueEntry) -> Result<()> {
        self.entries.insert(value_name.to_owned(), entry.clone());
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct SandboxDeepLinkBackend {
    values: BTreeMap<(String, String), DeepLinkValue>,
}

impl DeepLinkBackend for SandboxDeepLinkBackend {
    fn read_value(&mut self, subkey: &str, value_name: &str) -> Result<Option<DeepLinkValue>> {
        Ok(self
            .values
            .get(&(subkey.to_owned(), value_name.to_owned()))
            .cloned())
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> Result<()> {
        self.values.insert(
            (subkey.to_owned(), value_name.to_owned()),
            DeepLinkValue {
                kind: RegistryValueKind::Sz,
                data: data.to_owned(),
            },
        );
        Ok(())
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> Result<()> {
        self.values
            .remove(&(subkey.to_owned(), value_name.to_owned()));
        Ok(())
    }

    fn delete_key_if_empty(&mut self, _subkey: &str) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
pub struct SandboxHotkeyRuntime;

impl GlobalHotkeyRuntime for SandboxHotkeyRuntime {
    fn set_event_callback(&self, _callback: HotkeyEventCallback) {}

    fn apply(
        &self,
        _generation: u64,
        bindings: Vec<HotkeyBinding>,
    ) -> std::result::Result<Vec<HotkeyActionStatus>, String> {
        Ok(bindings
            .into_iter()
            .map(|b| HotkeyActionStatus {
                action: b.action,
                desired: Some(b.chord.canonical()),
                state: HotkeyRegistrationState::Failed,
                message: Some(SANDBOX_HOTKEY_MESSAGE.to_owned()),
            })
            .collect())
    }

    fn shutdown(&self) -> std::result::Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SandboxServiceManager;

impl PrivilegedServiceManager for SandboxServiceManager {
    fn query_status(
        &self,
        _service_name: &str,
    ) -> std::result::Result<Option<ServiceStatusInfo>, ServiceError> {
        Ok(None)
    }

    fn query_config(
        &self,
        _service_name: &str,
    ) -> std::result::Result<Option<ServiceConfigInfo>, ServiceError> {
        Ok(None)
    }

    fn start_service(
        &self,
        _service_name: &str,
    ) -> std::result::Result<StartOutcome, ServiceError> {
        Err(ServiceError::NotInstalled)
    }

    fn stop_service(&self, _service_name: &str) -> std::result::Result<StopOutcome, ServiceError> {
        Err(ServiceError::NotInstalled)
    }

    fn change_service_start_type(
        &self,
        _service_name: &str,
        _start_type: ServiceStartType,
    ) -> std::result::Result<(), ServiceError> {
        Err(ServiceError::NotInstalled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hotkey::{HotkeyAction, HotkeyChord};

    #[test]
    fn sandbox_flag_value_parses_on_and_off_tokens() {
        for raw in ["1", "true", "ON", " yes "] {
            assert_eq!(sandbox_flag_value(raw), Some(true), "token {raw:?}");
        }
        for raw in ["0", "false", "OFF", " No "] {
            assert_eq!(sandbox_flag_value(raw), Some(false), "token {raw:?}");
        }
        assert_eq!(sandbox_flag_value(""), None);
        assert_eq!(sandbox_flag_value("maybe"), None);
    }

    #[test]
    fn sandbox_proxy_backend_mutates_only_in_memory_snapshot() {
        let mut backend = SandboxProxyBackend::default();
        assert_eq!(backend.read_snapshot().unwrap(), ProxySnapshot::default());
        backend
            .write_value(ProxyField::Enable, &Some(RegistryValue::Dword(1)))
            .unwrap();
        backend
            .write_value(
                ProxyField::Server,
                &Some(RegistryValue::RegSz("127.0.0.1:18080".to_owned())),
            )
            .unwrap();
        let snap = backend.read_snapshot().unwrap();
        assert_eq!(snap.proxy_enable, Some(RegistryValue::Dword(1)));
        backend.refresh().unwrap();
        assert_eq!(backend.read_snapshot().unwrap(), snap);
    }

    #[test]
    fn sandbox_auto_launch_and_deep_link_preserve_entries_without_registry() {
        let mut auto = SandboxAutoLaunchBackend::default();
        auto.write_sz_entry("gpui-proxy", r#""C:\dev\app.exe""#)
            .unwrap();
        let entry = RunValueEntry {
            kind: RegistryValueKind::ExpandSz,
            data: "%LOCALAPPDATA%\\app.exe".to_owned(),
        };
        auto.restore_entry("custom", &entry).unwrap();
        assert_eq!(auto.read_entry("custom").unwrap(), Some(entry.clone()));
        auto.restore_entry("custom", &entry).unwrap();
        assert_eq!(auto.read_entry("custom").unwrap(), Some(entry));
        auto.delete_entry("gpui-proxy").unwrap();
        assert!(auto.read_entry("gpui-proxy").unwrap().is_none());

        let mut dl = SandboxDeepLinkBackend::default();
        dl.write_sz_value("Software\\Classes\\clash", "", "dev")
            .unwrap();
        dl.delete_key_if_empty("Software\\Classes\\clash").unwrap();
        assert!(
            dl.read_value("Software\\Classes\\clash", "")
                .unwrap()
                .is_some()
        );
        dl.delete_value("Software\\Classes\\clash", "").unwrap();
        assert!(
            dl.read_value("Software\\Classes\\clash", "")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn sandbox_hotkey_and_service_backends_never_report_real_registration() {
        let rt = SandboxHotkeyRuntime;
        rt.set_event_callback(std::sync::Arc::new(|_| {}));
        let statuses = rt
            .apply(
                1,
                vec![HotkeyBinding {
                    action: HotkeyAction::ToggleSystemProxy,
                    chord: HotkeyChord::parse_canonical("Ctrl+Shift+P").unwrap(),
                }],
            )
            .unwrap();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, HotkeyRegistrationState::Failed);
        assert_eq!(statuses[0].message.as_deref(), Some(SANDBOX_HOTKEY_MESSAGE));
        rt.shutdown().unwrap();

        let mgr = SandboxServiceManager;
        assert!(mgr.query_status("gpui-proxy-service").unwrap().is_none());
        assert!(matches!(
            mgr.start_service("gpui-proxy-service"),
            Err(ServiceError::NotInstalled)
        ));
    }
}
