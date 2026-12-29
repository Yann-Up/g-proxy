use std::path::PathBuf;
use std::sync::Arc;

use core_manager::atomic_write::atomic_write_bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::command::ProxyMode;
use crate::host_switch::HostKind;
use crate::snapshot::{AppSnapshot, CoreLifecycleState};

pub const AGENT_STATUS_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_AGENT_NO_PROXY: &str = "localhost,127.0.0.1,::1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatusSnapshot {
    pub schema_version: u32,
    pub running: bool,
    pub core_state: String,
    pub host: String,
    pub mode: String,
    pub mixed_port: u16,
    pub proxy_url: Option<String>,
    pub no_proxy: String,
    pub system_proxy: bool,
    pub tun: bool,
}

impl AgentStatusSnapshot {
    pub fn from_snapshot(snapshot: &AppSnapshot) -> Self {
        let mixed_port = snapshot
            .settings
            .actual_mixed_port
            .filter(|&port| port != 0)
            .unwrap_or(snapshot.settings.mixed_port);
        let proxy_url = (mixed_port != 0).then(|| format!("http://127.0.0.1:{mixed_port}"));
        let core_state = match snapshot.core.state {
            CoreLifecycleState::Running => "running",
            CoreLifecycleState::Starting => "starting",
            CoreLifecycleState::Restarting { .. } => "restarting",
            CoreLifecycleState::Stopping => "stopping",
            CoreLifecycleState::Crashed => "crashed",
            CoreLifecycleState::Stopped => "stopped",
        };
        let host = match snapshot.active_host {
            HostKind::Local => "local",
            HostKind::Service => "service",
        };
        let mode = match snapshot.settings.mode {
            ProxyMode::Rule => "rule",
            ProxyMode::Global => "global",
            ProxyMode::Direct => "direct",
        };
        Self {
            schema_version: AGENT_STATUS_SCHEMA_VERSION,
            running: snapshot.core.is_running(),
            core_state: core_state.to_owned(),
            host: host.to_owned(),
            mode: mode.to_owned(),
            mixed_port,
            proxy_url,
            no_proxy: DEFAULT_AGENT_NO_PROXY.to_owned(),
            system_proxy: snapshot.system_proxy.enabled,
            tun: snapshot.tun.active && snapshot.active_host == HostKind::Service,
        }
    }
}

pub(crate) struct AgentStatusWriter {
    path: PathBuf,
    last_published: Option<AgentStatusSnapshot>,
    write_lock: Arc<Mutex<()>>,
    tx: watch::Sender<Option<AgentStatusSnapshot>>,
    worker: JoinHandle<()>,
}

impl AgentStatusWriter {
    pub(crate) fn new(path: PathBuf) -> Self {
        let (tx, mut rx) = watch::channel::<Option<AgentStatusSnapshot>>(None);
        let write_lock = Arc::new(Mutex::new(()));
        let worker_path = path.clone();
        let worker_lock = write_lock.clone();
        let worker = tokio::spawn(async move {
            let mut last_written: Option<AgentStatusSnapshot> = None;
            loop {
                if rx.changed().await.is_err() {
                    break;
                }
                let _guard = worker_lock.lock().await;
                let latest = rx.borrow_and_update().clone();
                let Some(status) = latest else {
                    continue;
                };
                if last_written.as_ref() == Some(&status) {
                    continue;
                }
                if write_agent_status_file(worker_path.clone(), status.clone()).await {
                    last_written = Some(status);
                }
            }
        });
        Self {
            path,
            last_published: None,
            write_lock,
            tx,
            worker,
        }
    }

    pub(crate) fn publish_if_changed(&mut self, snapshot: &AppSnapshot) {
        let next = AgentStatusSnapshot::from_snapshot(snapshot);
        if self.last_published.as_ref() == Some(&next) {
            return;
        }
        self.last_published = Some(next.clone());
        let _ = self.tx.send_replace(Some(next));
    }

    pub(crate) async fn flush_snapshot(&mut self, snapshot: &AppSnapshot) {
        let next = AgentStatusSnapshot::from_snapshot(snapshot);
        self.last_published = Some(next.clone());
        let _ = self.tx.send_replace(Some(next.clone()));
        let _guard = self.write_lock.lock().await;
        let _ = write_agent_status_file(self.path.clone(), next).await;
    }
}

impl Drop for AgentStatusWriter {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

async fn write_agent_status_file(path: PathBuf, status: AgentStatusSnapshot) -> bool {
    let serialized = match serde_json::to_vec_pretty(&status) {
        Ok(mut bytes) => {
            bytes.push(b'\n');
            bytes
        }
        Err(_) => return false,
    };
    match tokio::task::spawn_blocking(move || atomic_write_bytes(&path, &serialized)).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) | Err(_) => {
            tracing::debug!("persisting runtime agent-status.json failed");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{AppSnapshot, CoreLifecycleState};

    #[test]
    fn agent_status_snapshot_is_redacted_and_truthful() {
        let mut snapshot = AppSnapshot::default();
        snapshot.core.state = CoreLifecycleState::Running;
        snapshot.active_host = HostKind::Local;
        snapshot.settings.mode = ProxyMode::Rule;
        snapshot.settings.mixed_port = 7890;
        snapshot.settings.actual_mixed_port = Some(17890);
        snapshot.settings.controller_port = 19090;
        snapshot.system_proxy.enabled = true;
        // Even if tun.active were unexpectedly true on Local host, agent status reports false.
        snapshot.tun.active = true;

        let status = AgentStatusSnapshot::from_snapshot(&snapshot);
        assert_eq!(status.schema_version, AGENT_STATUS_SCHEMA_VERSION);
        assert!(status.running);
        assert_eq!(status.core_state, "running");
        assert_eq!(status.host, "local");
        assert_eq!(status.mode, "rule");
        assert_eq!(status.mixed_port, 17890);
        assert_eq!(status.proxy_url.as_deref(), Some("http://127.0.0.1:17890"));
        assert_eq!(status.no_proxy, DEFAULT_AGENT_NO_PROXY);
        assert!(status.system_proxy);
        assert!(!status.tun);

        let json = serde_json::to_string(&status).unwrap();
        assert!(!json.contains("19090"));
        assert!(!json.contains("secret"));
        assert!(!json.contains("Authorization"));

        snapshot.active_host = HostKind::Service;
        snapshot.tun.active = true;
        snapshot.settings.mode = ProxyMode::Global;
        let service_status = AgentStatusSnapshot::from_snapshot(&snapshot);
        assert_eq!(service_status.host, "service");
        assert_eq!(service_status.mode, "global");
        assert!(service_status.tun);
    }

    #[tokio::test]
    async fn agent_status_writer_flushes_atomically_and_deduplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("runtime").join("agent-status.json");
        let mut writer = AgentStatusWriter::new(path.clone());

        let mut snapshot = AppSnapshot::default();
        snapshot.core.state = CoreLifecycleState::Running;
        snapshot.settings.mixed_port = 18080;
        snapshot.system_proxy.enabled = true;

        writer.flush_snapshot(&snapshot).await;
        let disk_first: AgentStatusSnapshot =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(disk_first.running);
        assert_eq!(disk_first.mixed_port, 18080);
        assert_eq!(
            disk_first.proxy_url.as_deref(),
            Some("http://127.0.0.1:18080")
        );

        // Unchanged traffic/revision updates must not trigger redundant writes.
        snapshot.revision = 42;
        writer.publish_if_changed(&snapshot);
        assert_eq!(writer.last_published.as_ref(), Some(&disk_first));

        // Transition to stopped and flush.
        snapshot.core.state = CoreLifecycleState::Stopped;
        snapshot.system_proxy.enabled = false;
        writer.flush_snapshot(&snapshot).await;
        let disk_second: AgentStatusSnapshot =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(!disk_second.running);
        assert_eq!(disk_second.core_state, "stopped");
        assert!(!disk_second.system_proxy);
    }
}
