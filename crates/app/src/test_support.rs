use std::collections::{BTreeSet, HashMap, VecDeque};

use gpui_proxy_app_service::{AppSnapshot, RunValueEntry};
use gpui_proxy_platform::autolaunch::{AutoLaunchBackend, RegistryValueKind};
use gpui_proxy_platform::deeplink::{DeepLinkBackend, DeepLinkValue};
use gpui_proxy_platform::privilege::ElevationError;
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyField, ProxySnapshot, RegistryValue};

use crate::tun::elevation::{ElevationLauncher, ServiceElevationRequest};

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
                kind: RegistryValueKind::Sz,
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
                kind: RegistryValueKind::Sz,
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

    fn write_value(
        &mut self,
        key: ProxyField,
        value: &Option<RegistryValue>,
    ) -> anyhow::Result<()> {
        match key {
            ProxyField::Enable => self.snapshot.proxy_enable = value.clone(),
            ProxyField::Server => self.snapshot.proxy_server = value.clone(),
            ProxyField::Bypass => self.snapshot.proxy_override = value.clone(),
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

pub(crate) fn default_app_snapshot() -> AppSnapshot {
    AppSnapshot::default()
}
