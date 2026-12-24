use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use core_api::{ConnectionsResponse, LocalTransport, ProxiesResponse, RulesResponse};
use core_manager::CoreStatus;
use core_manager::SupervisorError;
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreState, CoreSupervisor, DelayOutcome, SelectionOutcome,
    SupervisorOptions,
};
use gpui_proxy_platform::autolaunch::{AutoLaunchBackend, RunValueEntry, WindowsAutoLaunchBackend};
use gpui_proxy_platform::deeplink::{DeepLinkBackend, DeepLinkValue};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};
use uuid::Uuid;

use crate::error::{AppError, AppErrorKind};

pub(crate) type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub(crate) trait CoreBackend: Send + Sync {
    fn status(&self) -> CoreStatus;
    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent>;
    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>>;
    fn switch_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>>;
    fn delay_test<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>>;
    fn group_delay_test<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>>;
    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, AppError>>;
    fn connections<'a>(&'a self) -> BoxFut<'a, Result<ConnectionsResponse, AppError>> {
        Box::pin(async {
            Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "connections query is unavailable for this core backend",
            ))
        })
    }
    fn rules<'a>(&'a self) -> BoxFut<'a, Result<RulesResponse, AppError>> {
        Box::pin(async {
            Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "rules query is unavailable for this core backend",
            ))
        })
    }
    fn close_connection<'a>(&'a self, _id: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async {
            Err(AppError::new(
                AppErrorKind::ConnectionCloseFailed,
                "close connection is unavailable for this core backend",
            ))
        })
    }
    fn close_all_connections<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async {
            Err(AppError::new(
                AppErrorKind::ConnectionCloseFailed,
                "close all connections is unavailable for this core backend",
            ))
        })
    }
    fn realtime_transport(&self) -> Result<LocalTransport, AppError> {
        Err(AppError::new(
            AppErrorKind::CoreNotRunning,
            "realtime streams are unavailable for this core backend",
        ))
    }
}

struct CachedTransport {
    port: u16,
    generation: Uuid,
    transport: LocalTransport,
}

pub(crate) struct SupervisorCoreBackend {
    supervisor: CoreSupervisor,
    controller_secret: String,
    transport_cache: Mutex<Option<CachedTransport>>,
}

impl SupervisorCoreBackend {
    pub fn new(
        paths: &core_manager::AppPaths,
        options: SupervisorOptions,
    ) -> Result<Self, SupervisorError> {
        let controller_secret = options.settings.controller_secret.clone();
        let supervisor = CoreSupervisor::new(paths.clone(), options)?;
        Ok(Self {
            supervisor,
            controller_secret,
            transport_cache: Mutex::new(None),
        })
    }

    fn transport(&self) -> Result<LocalTransport, AppError> {
        let status = self.supervisor.status();
        let port = status.controller_port.ok_or_else(|| {
            AppError::new(
                AppErrorKind::CoreNotRunning,
                "mihomo controller port is not available because core is not running",
            )
        })?;
        let gen_str = match &status.state {
            CoreState::Running { core_generation }
            | CoreState::Starting { core_generation }
            | CoreState::Stopping { core_generation } => Some(core_generation.as_str()),
            CoreState::Restarting {
                core_generation, ..
            } => Some(core_generation.as_str()),
            _ => None,
        };
        let generation = gen_str
            .and_then(|s| Uuid::parse_str(s).ok())
            .unwrap_or_else(Uuid::new_v4);
        let mut cache = self
            .transport_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = cache.as_ref()
            && entry.port == port
            && entry.generation == generation
        {
            return Ok(entry.transport.clone());
        }
        let transport = LocalTransport::new(port, self.controller_secret.clone())
            .map_err(|e| {
                AppError::from_api(AppErrorKind::CoreLifecycle, &e, &self.controller_secret)
            })?
            .with_core_generation(generation);
        *cache = Some(CachedTransport {
            port,
            generation,
            transport: transport.clone(),
        });
        Ok(transport)
    }
}

impl CoreBackend for SupervisorCoreBackend {
    fn status(&self) -> CoreStatus {
        self.supervisor.status()
    }

    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.supervisor.events()
    }

    fn start<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.start(input))
    }

    fn apply<'a>(
        &'a self,
        input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.apply(input))
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.restart())
    }

    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.recover())
    }

    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.stop())
    }

    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(self.supervisor.shutdown())
    }

    fn switch_node<'a>(
        &'a self,
        group: &'a str,
        node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>> {
        Box::pin(self.supervisor.switch_node(group, node))
    }

    fn delay_test<'a>(
        &'a self,
        name: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        Box::pin(self.supervisor.delay_test(name, test_url, timeout_ms))
    }

    fn group_delay_test<'a>(
        &'a self,
        group: &'a str,
        test_url: &'a str,
        timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        Box::pin(
            self.supervisor
                .group_delay_test(group, test_url, timeout_ms),
        )
    }

    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.proxies().await.map_err(|e| {
                AppError::from_api(AppErrorKind::CoreLifecycle, &e, &self.controller_secret)
            })
        })
    }

    fn connections<'a>(&'a self) -> BoxFut<'a, Result<ConnectionsResponse, AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.connections().await.map_err(|e| {
                AppError::from_api(AppErrorKind::CoreQueryFailed, &e, &self.controller_secret)
            })
        })
    }

    fn rules<'a>(&'a self) -> BoxFut<'a, Result<RulesResponse, AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.rules().await.map_err(|e| {
                AppError::from_api(AppErrorKind::CoreQueryFailed, &e, &self.controller_secret)
            })
        })
    }

    fn close_connection<'a>(&'a self, id: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.close_connection(id).await.map_err(|e| {
                AppError::from_api(
                    AppErrorKind::ConnectionCloseFailed,
                    &e,
                    &self.controller_secret,
                )
            })
        })
    }

    fn close_all_connections<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let transport = self.transport()?;
            transport.close_all_connections().await.map_err(|e| {
                AppError::from_api(
                    AppErrorKind::ConnectionCloseFailed,
                    &e,
                    &self.controller_secret,
                )
            })
        })
    }

    fn realtime_transport(&self) -> Result<LocalTransport, AppError> {
        let status = self.supervisor.status();
        let CoreState::Running { core_generation } = &status.state else {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "realtime streams require a running mihomo core",
            ));
        };
        let gen_uuid = Uuid::parse_str(core_generation).map_err(|_| {
            AppError::new(
                AppErrorKind::CoreLifecycle,
                "running core generation is not a valid uuid",
            )
        })?;
        let transport = self.transport()?;
        Ok(transport.with_core_generation(gen_uuid))
    }
}

pub(crate) struct DynProxyBackend(pub Box<dyn ProxyBackend + Send>);

impl ProxyBackend for DynProxyBackend {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        self.0.read_snapshot()
    }

    fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> anyhow::Result<()> {
        self.0.write_value(key, value)
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        self.0.refresh()
    }
}

const REG_SZ_TYPE: u32 = 1;
const RUN_SUBKEY: &str = gpui_proxy_platform::autolaunch::RUN_KEY_PATH;

/// Extension of [`AutoLaunchBackend`] that can restore an exact prior `RunValueEntry` (including
/// its registry value type, not only REG_SZ) so post-mutation failures can roll back losslessly.
/// Plain `AutoLaunchBackend` backends passed to `with_auto_launch_backend` are adapted through
/// `write_sz_entry` (exact for REG_SZ and absence); implement and inject this trait via
/// `with_exact_auto_launch_backend` when non-REG_SZ mock restoration is needed.
pub trait AutoLaunchRestoreBackend: AutoLaunchBackend {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()>;
}

pub(crate) struct PlainAutoLaunchRestore(pub Box<dyn AutoLaunchBackend + Send>);

impl AutoLaunchBackend for PlainAutoLaunchRestore {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        self.0.read_entry(value_name)
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0.write_sz_entry(value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.0.delete_entry(value_name)
    }
}

impl AutoLaunchRestoreBackend for PlainAutoLaunchRestore {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        self.0.write_sz_entry(value_name, &entry.data)
    }
}

pub(crate) struct WindowsAutoLaunchRestoreBackend(pub WindowsAutoLaunchBackend);

impl AutoLaunchBackend for WindowsAutoLaunchRestoreBackend {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        self.0.read_entry(value_name)
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0.write_sz_entry(value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.0.delete_entry(value_name)
    }
}

impl AutoLaunchRestoreBackend for WindowsAutoLaunchRestoreBackend {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        if entry.reg_type == REG_SZ_TYPE {
            return self.0.write_sz_entry(value_name, &entry.data);
        }
        write_windows_typed_value(RUN_SUBKEY, value_name, entry)
    }
}

#[cfg(windows)]
fn write_windows_typed_value(
    subkey: &str,
    value_name: &str,
    entry: &RunValueEntry,
) -> anyhow::Result<()> {
    use std::ffi::c_void;
    use std::io;

    const KEY_SET_VALUE: u32 = 0x0002;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const HKEY_CURRENT_USER: *mut c_void = 0x8000_0001usize as *mut c_void;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: *mut c_void,
            sub_key: *const u16,
            options: u32,
            access: u32,
            result: *mut *mut c_void,
        ) -> i32;
        fn RegSetValueExW(
            hkey: *mut c_void,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            data_len: u32,
        ) -> i32;
        fn RegCloseKey(hkey: *mut c_void) -> i32;
    }

    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let name_w: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut units: Vec<u16> = entry.data.encode_utf16().collect();
    if units.last().copied() != Some(0) {
        units.push(0);
    }
    let mut bytes: Vec<u8> = Vec::with_capacity(units.len() * 2);
    for unit in &units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let data_len = u32::try_from(bytes.len())?;

    unsafe {
        let mut handle: *mut c_void = std::ptr::null_mut();
        let open_rc = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut handle,
        );
        if open_rc == ERROR_FILE_NOT_FOUND {
            return Err(anyhow::anyhow!(
                "HKCU auto-launch Run key does not exist for exact rollback"
            ));
        }
        if open_rc != ERROR_SUCCESS || handle.is_null() {
            return Err(io::Error::from_raw_os_error(open_rc).into());
        }
        let rc = RegSetValueExW(
            handle,
            name_w.as_ptr(),
            0,
            entry.reg_type,
            bytes.as_ptr(),
            data_len,
        );
        let _ = RegCloseKey(handle);
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc).into());
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn write_windows_typed_value(
    _subkey: &str,
    _value_name: &str,
    _entry: &RunValueEntry,
) -> anyhow::Result<()> {
    anyhow::bail!("typed registry rollback is only supported on Windows")
}

#[derive(Clone)]
pub(crate) struct SharedAutoLaunchBackend(pub Arc<Mutex<Box<dyn AutoLaunchRestoreBackend + Send>>>);

impl AutoLaunchBackend for SharedAutoLaunchBackend {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .read_entry(value_name)
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_sz_entry(value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delete_entry(value_name)
    }
}

#[derive(Clone)]
pub(crate) struct SharedDeepLinkBackend(pub Arc<Mutex<Box<dyn DeepLinkBackend + Send>>>);

impl DeepLinkBackend for SharedDeepLinkBackend {
    fn read_value(
        &mut self,
        subkey: &str,
        value_name: &str,
    ) -> anyhow::Result<Option<DeepLinkValue>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .read_value(subkey, value_name)
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_sz_value(subkey, value_name, data)
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delete_value(subkey, value_name)
    }

    fn delete_key_if_empty(&mut self, subkey: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delete_key_if_empty(subkey)
    }
}

pub(crate) fn status_core_generation(status: &CoreStatus) -> Option<String> {
    match &status.state {
        CoreState::Running { core_generation }
        | CoreState::Starting { core_generation }
        | CoreState::Stopping { core_generation } => Some(core_generation.clone()),
        CoreState::Restarting {
            core_generation, ..
        } => Some(core_generation.clone()),
        CoreState::Crashed {
            last_core_generation,
        } => last_core_generation.clone(),
        CoreState::Stopped => status.last_core_generation.clone(),
    }
}
