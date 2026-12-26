use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use gpui_proxy_app_service::{
    ActorPhase, AppSnapshot, AutoLaunchSnapshot, AutoUpdateSnapshot, BusySnapshot,
    ConnectionsSnapshot, CoreLifecycleState, CoreStatusSnapshot, DeepLinkSnapshot, HostKind,
    ProfilesSnapshot, ProxiesSnapshot, ProxyMode, RulesSnapshot, RunValueEntry, ServiceSnapshot,
    SettingsSnapshot, StreamsSnapshot, SystemProxyOwnership, SystemProxySnapshot, TunSnapshot,
    VisibilitySnapshot,
};
use gpui_proxy_platform::autolaunch::AutoLaunchBackend;
use gpui_proxy_platform::deeplink::{DeepLinkBackend, DeepLinkValue};
use gpui_proxy_platform::privilege::ElevationError;
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};

use crate::tun::elevation::{ElevationLauncher, ServiceElevationRequest};

const REG_SZ: u32 = 1;

#[derive(Default)]
pub(crate) struct MemoryAutoLaunchBackend {
    pub(crate) entries: HashMap<String, RunValueEntry>,
}

impl AutoLaunchBackend for MemoryAutoLaunchBackend {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        Ok(self.entries.get(value_name).cloned())
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.entries.insert(
            value_name.to_owned(),
            RunValueEntry {
                reg_type: REG_SZ,
                data: data.to_owned(),
            },
        );
        Ok(())
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.entries.remove(value_name);
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct MemoryDeepLinkBackend {
    pub(crate) keys: BTreeSet<String>,
    pub(crate) values: HashMap<(String, String), DeepLinkValue>,
}

impl DeepLinkBackend for MemoryDeepLinkBackend {
    fn read_value(
        &mut self,
        subkey: &str,
        value_name: &str,
    ) -> anyhow::Result<Option<DeepLinkValue>> {
        Ok(self
            .values
            .get(&(subkey.to_owned(), value_name.to_owned()))
            .cloned())
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.keys.insert(subkey.to_owned());
        self.values.insert(
            (subkey.to_owned(), value_name.to_owned()),
            DeepLinkValue {
                reg_type: REG_SZ,
                data: data.to_owned(),
            },
        );
        Ok(())
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> anyhow::Result<()> {
        self.values
            .remove(&(subkey.to_owned(), value_name.to_owned()));
        Ok(())
    }

    fn delete_key_if_empty(&mut self, subkey: &str) -> anyhow::Result<()> {
        let prefix = format!("{subkey}\\");
        let has_values = self.values.keys().any(|(key, _)| key == subkey);
        let has_children = self.keys.iter().any(|key| key.starts_with(&prefix));
        if !has_values && !has_children {
            self.keys.remove(subkey);
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct MemoryProxyBackend {
    pub(crate) snapshot: ProxySnapshot,
}

impl ProxyBackend for MemoryProxyBackend {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.snapshot.clone())
    }

    fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> anyhow::Result<()> {
        match key {
            ProxyKey::ProxyEnable => self.snapshot.proxy_enable = value.clone(),
            ProxyKey::ProxyServer => self.snapshot.proxy_server = value.clone(),
            ProxyKey::ProxyOverride => self.snapshot.proxy_override = value.clone(),
        }
        Ok(())
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

pub(crate) struct ScriptedElevationLauncher {
    queue: std::sync::Mutex<VecDeque<Result<u32, ElevationError>>>,
    last: Result<u32, ElevationError>,
    calls: std::sync::Mutex<Vec<ServiceElevationRequest>>,
}

impl ScriptedElevationLauncher {
    pub(crate) fn from_script(script: &str) -> Result<Self, String> {
        let mut outcomes = VecDeque::new();
        for raw in script.split(',') {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            let outcome = match token {
                "cancel" | "uac-cancel" => Err(ElevationError::UserCancelled),
                "fail" | "launch-fail" => Err(ElevationError::Failed {
                    shell_error: 2,
                    os_error: 2,
                }),
                "invalid-target" => Err(ElevationError::InvalidTarget(
                    "simulated invalid installer target",
                )),
                "ok" => Ok(0),
                other if other.starts_with("exit:") || other.starts_with("code:") => {
                    let code_text = other.split_once(':').map(|(_, v)| v).unwrap_or("");
                    let code = code_text
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| format!("invalid scripted installer exit code: {other}"))?;
                    Ok(code)
                }
                other => return Err(format!("unknown elevation script token: {other}")),
            };
            outcomes.push_back(outcome);
        }
        let last = outcomes
            .back()
            .cloned()
            .unwrap_or(Err(ElevationError::UserCancelled));
        Ok(Self {
            queue: std::sync::Mutex::new(outcomes),
            last,
            calls: std::sync::Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn calls(&self) -> Vec<ServiceElevationRequest> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn take_outcome(&self) -> Result<u32, ElevationError> {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.pop_front().unwrap_or_else(|| self.last.clone())
    }
}

impl ElevationLauncher for ScriptedElevationLauncher {
    fn run(&self, request: &ServiceElevationRequest) -> Result<u32, ElevationError> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(request.clone());
        self.take_outcome()
    }
}

const DEFAULT_BYPASS_FOR_OPTIONS: &str = "<local>;localhost;127.*;10.*;172.16.*;192.168.*;*.local";

pub(crate) fn default_app_snapshot() -> AppSnapshot {
    AppSnapshot {
        revision: 0,
        phase: ActorPhase::Starting,
        unclean_exit_detected: false,
        active_host: HostKind::Local,
        tun: TunSnapshot::default(),
        service: ServiceSnapshot::default(),
        host_switch: None,
        recoverable_error: None,
        core: CoreStatusSnapshot {
            state: CoreLifecycleState::Stopped,
            core_generation: None,
            last_core_generation: None,
            active_config_generation: None,
            desired_running: false,
            pid: None,
            mixed_port: None,
            controller_port: None,
            version: None,
            last_error: None,
        },
        profiles: Arc::new(ProfilesSnapshot::default()),
        proxies: Arc::new(ProxiesSnapshot::default()),
        settings: SettingsSnapshot {
            mixed_port: 7890,
            controller_port: 19090,
            actual_mixed_port: None,
            actual_controller_port: None,
            allow_lan: false,
            mode: ProxyMode::Rule,
            log_level: "info".to_string(),
            system_proxy_enabled: false,
            system_proxy_bypass: DEFAULT_BYPASS_FOR_OPTIONS.to_string(),
            disable_system_proxy_on_core_failure: true,
            test_url: "http://www.gstatic.com/generate_204".to_string(),
            test_timeout_ms: 5000,
            auto_update_subscriptions: true,
            close_to_tray: true,
            auto_launch: false,
            custom_core_path: None,
            tun_enabled: false,
            tun_stack: "mixed".to_string(),
        },
        system_proxy: SystemProxySnapshot {
            enabled: false,
            ownership: SystemProxyOwnership::Unowned,
            server: None,
        },
        busy: BusySnapshot::default(),
        last_notification: None,
        connections: Arc::new(ConnectionsSnapshot::default()),
        rules: Arc::new(RulesSnapshot::default()),
        visibility: VisibilitySnapshot::default(),
        streams: StreamsSnapshot::default(),
        auto_update: AutoUpdateSnapshot {
            enabled: true,
            ..AutoUpdateSnapshot::default()
        },
        auto_launch: AutoLaunchSnapshot::default(),
        deep_link: DeepLinkSnapshot::default(),
    }
}
