use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use core_api::LocalTransport;
use core_manager::atomic_write::atomic_write_bytes;
use core_manager::job::JobObject;
use core_manager::logs::{LogBuffer, spawn_log_drain};
use core_manager::ports::{next_free_port, select_port_pair};
use core_manager::transaction::{
    OperationStatus as CmOperationStatus, PendingOperation as CmPending, RuntimeState, RuntimeStore,
};
use serde_json::Value;
use service_ipc::{
    ApplyConfigCommand, ApplyConfigResult, CoreMethod, CoreRequestCommand, CoreResponseResult,
    CoreSettingsSnapshot, GetLogTailCommand, LogTailResult, MAX_NORMAL_FRAME_BYTES,
    ServiceCoreState, ServiceError, ServiceErrorCode, ServiceStatus, StartCoreCommand,
    StartCoreResult,
};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, timeout};
use uuid::Uuid;

use crate::candidate::{CandidateCompileInput, compile_service_candidate};
use crate::config::HostOptions;
use crate::convert::{
    to_cm_snapshot, to_ipc_committed, to_ipc_last_operation, to_ipc_pending, to_ipc_snapshot,
};
use crate::error::HostError;
#[cfg(any(test, debug_assertions, feature = "test-faults"))]
use crate::faults::ServiceFaultHooks;
use crate::secret::ServiceSecret;
use crate::state::ServiceStateStore;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const CORE_RESPONSE_ENVELOPE_RESERVE: usize = 4 * 1024;
const MAX_CORE_HTTP_BODY_BYTES: usize =
    service_ipc::MAX_RESPONSE_FRAME_BYTES - CORE_RESPONSE_ENVELOPE_RESERVE;
const NON_JSON_PREVIEW_MAX_BYTES: usize = 16 * 1024;
const COMMAND_REPLY_TIMEOUT: Duration = Duration::from_secs(120);

struct RunningInstance {
    child: Child,
    job: JobObject,
    core_generation: Uuid,
    config_generation: String,
    pid: u32,
    mixed_port: u16,
    controller_port: u16,
    version: String,
    log_task: tokio::task::JoinHandle<()>,
}

impl fmt::Debug for RunningInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningInstance")
            .field("core_generation", &self.core_generation)
            .field("config_generation", &self.config_generation)
            .field("pid", &self.pid)
            .field("mixed_port", &self.mixed_port)
            .field("controller_port", &self.controller_port)
            .finish()
    }
}

#[derive(Clone)]
pub(crate) struct RunningEndpoint {
    pub core_generation: Uuid,
    pub controller_port: u16,
    pub mixed_port: u16,
    pub pid: u32,
}

impl fmt::Debug for RunningEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningEndpoint")
            .field("core_generation", &self.core_generation)
            .field("controller_port", &self.controller_port)
            .field("mixed_port", &self.mixed_port)
            .field("pid", &self.pid)
            .finish()
    }
}

struct LogSlot {
    core_generation: Option<Uuid>,
    buffer: Option<LogBuffer>,
}

enum CoreCmd {
    Start {
        cmd: StartCoreCommand,
        reply: oneshot::Sender<Result<StartCoreResult, ServiceError>>,
    },
    Apply {
        cmd: ApplyConfigCommand,
        reply: oneshot::Sender<Result<ApplyConfigResult, ServiceError>>,
    },
    Stop {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    Restart {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    RestoreActive {
        reply: oneshot::Sender<Result<(), ServiceError>>,
    },
    ShutdownForScm {
        reply: oneshot::Sender<Result<(), HostError>>,
    },
}

#[derive(Clone)]
pub(crate) struct CoreHandle {
    cmd_tx: mpsc::Sender<CoreCmd>,
    status_tx: watch::Sender<ServiceStatus>,
    endpoint: Arc<RwLock<Option<RunningEndpoint>>>,
    logs: Arc<Mutex<LogSlot>>,
    http: reqwest::Client,
    secret: Arc<ServiceSecret>,
    options: Arc<HostOptions>,
    state_store: Arc<ServiceStateStore>,
}

impl fmt::Debug for CoreHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreHandle")
            .field("status", &self.status())
            .finish()
    }
}

impl CoreHandle {
    pub fn spawn(
        options: Arc<HostOptions>,
        secret: Arc<ServiceSecret>,
        runtime_store: RuntimeStore,
        state_store: Arc<ServiceStateStore>,
    ) -> Result<(Self, tokio::task::JoinHandle<()>), HostError> {
        let initial_state = state_store.persisted();
        let runtime_state = runtime_store.load_state().map_err(|e| {
            tracing::error!(error = %e, "runtime/state.json failed validation in core spawn");
            HostError::State(format!("load runtime state.json failed: {e}"))
        })?;
        let status = ServiceStatus {
            state: ServiceCoreState::Stopped,
            desired_running: initial_state.desired_running,
            active_config_generation: runtime_state
                .active_config_generation
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok()),
            active_config_sha256: runtime_state.active_config_sha256.clone(),
            committed: runtime_state
                .committed_metadata
                .as_ref()
                .and_then(to_ipc_committed),
            pending: runtime_state.pending.as_ref().and_then(to_ipc_pending),
            last_operation: runtime_state
                .last_operation
                .as_ref()
                .and_then(|l| to_ipc_last_operation(l, secret.as_str())),
            highest_received_op_seq: state_store.journal_snapshot().highest_received_op_seq,
            last_completed_op_seq: state_store.journal_snapshot().last_completed_op_seq,
            ..ServiceStatus::default()
        };
        let (status_tx, _) = watch::channel(status);
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let endpoint = Arc::new(RwLock::new(None));
        let logs = Arc::new(Mutex::new(LogSlot {
            core_generation: None,
            buffer: None,
        }));
        let http = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|e| HostError::Core(format!("build no_proxy HTTP client failed: {e}")))?;

        let handle = Self {
            cmd_tx,
            status_tx: status_tx.clone(),
            endpoint: endpoint.clone(),
            logs: logs.clone(),
            http,
            secret: secret.clone(),
            options: options.clone(),
            state_store: state_store.clone(),
        };

        let actor = CoreActor {
            options,
            secret,
            runtime_store,
            state_store,
            status_tx,
            endpoint,
            logs,
            cmd_rx,
            running: None,
            desired_running: initial_state.desired_running,
            stopping: false,
            restart_times: VecDeque::new(),
            restart_at: None,
            restart_attempt: 0,
            last_core_generation: None,
        };
        let task = tokio::spawn(run_actor(actor));
        Ok((handle, task))
    }

    pub fn status(&self) -> ServiceStatus {
        self.status_tx.borrow().clone()
    }

    pub fn watch_status(&self) -> watch::Receiver<ServiceStatus> {
        self.status_tx.subscribe()
    }

    pub fn refresh_journal_watermarks(&self, highest: u64, completed: u64) {
        let mut st = self.status_tx.borrow().clone();
        st.highest_received_op_seq = highest;
        st.last_completed_op_seq = completed;
        self.status_tx.send_replace(st);
    }

    async fn call<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<T>) -> CoreCmd,
    ) -> Result<T, ServiceError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(build(tx)).await.map_err(|_| {
            ServiceError::new(ServiceErrorCode::ServiceStopping, "core actor stopped")
        })?;
        timeout(COMMAND_REPLY_TIMEOUT, rx)
            .await
            .map_err(|_| {
                ServiceError::new(ServiceErrorCode::Timeout, "core actor response timed out")
            })?
            .map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::ServiceStopping,
                    "core actor closed response",
                )
            })
    }

    pub async fn start_core(&self, cmd: StartCoreCommand) -> Result<StartCoreResult, ServiceError> {
        self.call(|reply| CoreCmd::Start { cmd, reply }).await?
    }

    pub async fn apply_config(
        &self,
        cmd: ApplyConfigCommand,
    ) -> Result<ApplyConfigResult, ServiceError> {
        self.call(|reply| CoreCmd::Apply { cmd, reply }).await?
    }

    pub async fn stop_core(&self) -> Result<(), ServiceError> {
        self.call(|reply| CoreCmd::Stop { reply }).await?
    }

    pub async fn restart_core(&self) -> Result<(), ServiceError> {
        self.call(|reply| CoreCmd::Restart { reply }).await?
    }

    pub async fn restore_active(&self) -> Result<(), ServiceError> {
        self.call(|reply| CoreCmd::RestoreActive { reply }).await?
    }

    pub async fn shutdown_for_scm(&self) -> Result<(), HostError> {
        self.call(|reply| CoreCmd::ShutdownForScm { reply })
            .await
            .map_err(|e| HostError::Core(e.to_string()))?
    }

    pub fn local_transport(&self, expected_gen: Uuid) -> Result<LocalTransport, ServiceError> {
        let ep = self
            .endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match ep {
            Some(ep) if ep.core_generation == expected_gen => {
                let url = url::Url::parse(&format!("http://127.0.0.1:{}", ep.controller_port))
                    .map_err(|_| {
                        ServiceError::new(
                            ServiceErrorCode::Internal,
                            "invalid local controller URL",
                        )
                    })?;
                LocalTransport::with_request_timeout(
                    url,
                    self.secret.as_str(),
                    self.options.request_timeout,
                )
                .map(|t| t.with_core_generation(expected_gen))
                .map_err(|_| {
                    ServiceError::new(
                        ServiceErrorCode::Internal,
                        "failed to build local transport",
                    )
                })
            }
            _ => Err(self.core_gen_error("core_generation is not running")),
        }
    }

    #[cfg(any(test, debug_assertions, feature = "test-faults"))]
    pub fn options_fault_hooks(&self) -> Arc<ServiceFaultHooks> {
        self.options.fault_hooks.clone()
    }

    pub fn log_secret_for_redaction(&self) -> String {
        self.secret.as_str().to_string()
    }

    pub fn mark_boot_restore_failed(&self, msg: &str) {
        let clean = self.redact_msg(msg);
        if let Err(e) = self.state_store.update_persisted(|s| {
            s.desired_running = false;
        }) {
            self.publish_persistence_warning(format!("persist desired_running=false failed: {e}"));
        }
        let mut st = self.status_tx.borrow().clone();
        st.state = ServiceCoreState::Crashed;
        st.desired_running = false;
        st.pid = None;
        st.core_generation = None;
        st.actual_mixed_port = None;
        st.actual_controller_port = None;
        st.last_error = Some(clean);
        self.status_tx.send_replace(st);
    }

    pub fn publish_persistence_warning(&self, msg: String) {
        let clean = self.redact_msg(&msg);
        let mut st = self.status_tx.borrow().clone();
        st.last_error = Some(clean);
        self.status_tx.send_replace(st);
    }

    fn redact_msg(&self, raw: &str) -> String {
        service_ipc::redact::redact_log_line(raw, &[self.secret.as_str()])
            .chars()
            .take(500)
            .collect()
    }

    fn core_gen_error(&self, msg: &str) -> ServiceError {
        ServiceError::new(ServiceErrorCode::CoreGenerationMismatch, msg).with_status(self.status())
    }

    pub async fn core_request(
        &self,
        cmd: &CoreRequestCommand,
    ) -> Result<CoreResponseResult, ServiceError> {
        let validated = cmd.validate()?;
        let ep = self
            .endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(ep) = ep.filter(|e| {
            e.core_generation == cmd.core_generation
                && self.status().state == ServiceCoreState::Running
        }) else {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreGenerationMismatch,
                "core_request core_generation is not the running instance",
            )
            .with_status(self.status()));
        };

        let url_str = format!(
            "http://127.0.0.1:{}{}",
            ep.controller_port,
            validated.path_and_query()
        );
        let url = url::Url::parse(&url_str).map_err(|_| {
            ServiceError::new(ServiceErrorCode::InvalidPath, "invalid core request URL")
        })?;
        let method = match cmd.method {
            CoreMethod::Get => reqwest::Method::GET,
            CoreMethod::Put => reqwest::Method::PUT,
            CoreMethod::Post => reqwest::Method::POST,
            CoreMethod::Patch => reqwest::Method::PATCH,
            CoreMethod::Delete => reqwest::Method::DELETE,
            CoreMethod::Head => reqwest::Method::HEAD,
            CoreMethod::Options => reqwest::Method::OPTIONS,
        };
        let req_timeout =
            timeout_from_query(&validated.query).unwrap_or(self.options.request_timeout);
        let mut req = self
            .http
            .request(method, url)
            .timeout(req_timeout)
            .bearer_auth(self.secret.as_str());
        if let Some(body) = validated.body.as_ref() {
            req = req.json(body);
        }
        let resp = req.send().await.map_err(|e| {
            let err = e.without_url();
            let code = if err.is_timeout() {
                ServiceErrorCode::Timeout
            } else {
                ServiceErrorCode::CoreNotRunning
            };
            ServiceError::new(code, format!("core HTTP request failed: {err}"))
        })?;
        let status = resp.status().as_u16();
        if resp
            .content_length()
            .is_some_and(|len| len > MAX_CORE_HTTP_BODY_BYTES as u64)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::Overloaded,
                "core response body exceeded size limit",
            ));
        }
        let mut resp = resp;
        let mut bytes = Vec::new();
        loop {
            match timeout(self.options.request_timeout, resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    if chunk.len() > MAX_CORE_HTTP_BODY_BYTES.saturating_sub(bytes.len()) {
                        return Err(ServiceError::new(
                            ServiceErrorCode::Overloaded,
                            "core response body exceeded size limit",
                        ));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    let err = e.without_url();
                    return Err(ServiceError::new(
                        ServiceErrorCode::CoreNotRunning,
                        format!("core response read failed: {err}"),
                    ));
                }
                Err(_) => {
                    return Err(ServiceError::new(
                        ServiceErrorCode::Timeout,
                        "core response body read timed out",
                    ));
                }
            }
        }

        let still_current = self
            .endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|cur| cur.core_generation == cmd.core_generation)
            .unwrap_or(false);
        if !still_current {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreGenerationMismatch,
                "core_generation changed during core_request",
            )
            .with_status(self.status()));
        }

        let body = if status == 204 || bytes.is_empty() {
            None
        } else if let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) {
            scrub_secret_value(&mut v, self.secret.as_str());
            Some(v)
        } else {
            let text = String::from_utf8_lossy(&bytes);
            // Replace the exact secret on the full body BEFORE truncating so a secret straddling
            // the preview boundary cannot leak a prefix fragment, then run full log redaction on
            // a bounded 16 KiB preview and cap the final output to 4,096 chars.
            let secret_safe = if self.secret.as_str().is_empty() {
                text.into_owned()
            } else {
                text.replace(self.secret.as_str(), "<redacted>")
            };
            let mut cut = NON_JSON_PREVIEW_MAX_BYTES.min(secret_safe.len());
            while !secret_safe.is_char_boundary(cut) {
                cut -= 1;
            }
            let clean: String =
                service_ipc::redact::redact_log_line(&secret_safe[..cut], &[self.secret.as_str()])
                    .chars()
                    .take(4096)
                    .collect();
            Some(Value::String(clean))
        };
        let result = CoreResponseResult { status, body };
        let result_json =
            serde_json::to_vec(&service_ipc::ServiceResult::CoreRequest(result.clone())).map_err(
                |_| ServiceError::new(ServiceErrorCode::Overloaded, "core response encode failed"),
            )?;
        if result_json.len() > service_ipc::MAX_RESPONSE_FRAME_BYTES - 1024 {
            return Err(ServiceError::new(
                ServiceErrorCode::Overloaded,
                "core response exceeds IPC response frame limit",
            ));
        }
        result.validate()?;
        Ok(result)
    }

    pub fn log_tail(&self, cmd: &GetLogTailCommand) -> Result<LogTailResult, ServiceError> {
        cmd.validate()?;
        let slot = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        let matches = slot.core_generation == Some(cmd.core_generation);
        if !matches {
            return Err(ServiceError::new(
                ServiceErrorCode::CoreGenerationMismatch,
                "log tail core_generation does not match current or last core instance",
            )
            .with_status(self.status()));
        }
        let raw: Vec<String> = slot
            .buffer
            .as_ref()
            .map(|b| b.tail(core_manager::logs::MAX_MEMORY_LOG_LINES))
            .unwrap_or_default();
        let mut res = LogTailResult::from_raw_lines(
            cmd.core_generation,
            raw,
            &[self.secret.as_str()],
            cmd.max_lines as usize,
        );
        let fits = |lines: &[String]| {
            serde_json::to_vec(&service_ipc::ServiceResult::GetLogTail(LogTailResult {
                core_generation: cmd.core_generation,
                lines: lines.to_vec(),
                truncated: true,
            }))
            .map(|b| b.len() <= MAX_NORMAL_FRAME_BYTES - 1024)
            .unwrap_or(false)
        };
        while res.lines.len() > 1 && !fits(&res.lines) {
            res.lines.remove(0);
            res.truncated = true;
        }
        if !fits(&res.lines) {
            res.lines.clear();
            res.truncated = true;
        }
        Ok(res)
    }
}

fn scrub_secret_value(v: &mut Value, secret: &str) {
    if secret.is_empty() {
        return;
    }
    match v {
        Value::String(s) => {
            if s.contains(secret) {
                *s = s.replace(secret, "<redacted>");
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scrub_secret_value(item, secret);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                scrub_secret_value(val, secret);
            }
        }
        _ => {}
    }
}

fn timeout_from_query(query: &str) -> Option<Duration> {
    for pair in query.trim_start_matches('?').split('&') {
        let mut kv = pair.splitn(2, '=');
        if kv.next() == Some("timeout")
            && let Some(raw) = kv.next()
            && let Ok(ms) = raw.parse::<u64>()
        {
            let dur = Duration::from_millis(ms).saturating_add(Duration::from_secs(10));
            return Some(dur.min(Duration::from_secs(130)));
        }
    }
    None
}

struct SemanticLaunchSpec {
    semantic_yaml: String,
    profile_id: Option<String>,
    source_revision: Option<String>,
    settings_revision: u64,
    snapshot: CoreSettingsSnapshot,
    operation_id: String,
    op_seq: u64,
}

struct CoreActor {
    options: Arc<HostOptions>,
    secret: Arc<ServiceSecret>,
    runtime_store: RuntimeStore,
    state_store: Arc<ServiceStateStore>,
    status_tx: watch::Sender<ServiceStatus>,
    endpoint: Arc<RwLock<Option<RunningEndpoint>>>,
    logs: Arc<Mutex<LogSlot>>,
    cmd_rx: mpsc::Receiver<CoreCmd>,
    running: Option<RunningInstance>,
    desired_running: bool,
    stopping: bool,
    restart_times: VecDeque<Instant>,
    restart_at: Option<Instant>,
    restart_attempt: u32,
    last_core_generation: Option<Uuid>,
}

enum LoopEvent {
    Cmd(Option<CoreCmd>),
    ChildExit(std::io::Result<std::process::ExitStatus>),
    BackoffElapsed,
}

async fn run_actor(mut actor: CoreActor) {
    loop {
        let event = if let Some(inst) = actor.running.as_mut() {
            let at = actor.restart_at;
            let cmd_rx = &mut actor.cmd_rx;
            let child = &mut inst.child;
            tokio::select! {
                cmd = cmd_rx.recv() => LoopEvent::Cmd(cmd),
                res = child.wait() => LoopEvent::ChildExit(res),
                _ = sleep_until_opt(at) => LoopEvent::BackoffElapsed,
            }
        } else {
            let at = actor.restart_at;
            tokio::select! {
                cmd = actor.cmd_rx.recv() => LoopEvent::Cmd(cmd),
                _ = sleep_until_opt(at) => LoopEvent::BackoffElapsed,
            }
        };
        match event {
            LoopEvent::Cmd(None) => {
                actor.stopping = true;
                let _ = actor.stop_running().await;
                break;
            }
            LoopEvent::Cmd(Some(cmd)) => {
                if actor.handle_cmd(cmd).await {
                    break;
                }
            }
            LoopEvent::ChildExit(res) => {
                actor.handle_unexpected_exit(res).await;
            }
            LoopEvent::BackoffElapsed => {
                actor.restart_at = None;
                if !actor.stopping && actor.desired_running {
                    match actor.launch_active_lkg().await {
                        Ok(()) => {
                            actor.restart_attempt = 0;
                        }
                        Err(e) => {
                            let se = actor.service_err(ServiceErrorCode::CoreNotRunning, &e);
                            actor.schedule_crash_backoff(Some(se));
                        }
                    }
                }
            }
        }
    }
    if let Some(mut inst) = actor.running.take() {
        let _ = kill_and_wait_child(
            &mut inst.child,
            &mut inst.log_task,
            actor.options.stop_timeout,
        )
        .await;
        drop(inst.job);
        actor
            .runtime_store
            .unprotect_generation(&inst.config_generation);
    }
    *actor.endpoint.write().unwrap_or_else(|e| e.into_inner()) = None;
    cleanup_launch_files(&actor.options.paths.runtime_dir.join("launch"));
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(t) => sleep_until(t).await,
        None => std::future::pending::<()>().await,
    }
}

async fn sleep_until(t: Instant) {
    tokio::time::sleep_until(t).await;
}

impl CoreActor {
    fn status(&self) -> ServiceStatus {
        self.status_tx.borrow().clone()
    }

    fn publish<F>(&self, f: F)
    where
        F: FnOnce(&mut ServiceStatus),
    {
        let mut st = self.status_tx.borrow().clone();
        f(&mut st);
        self.status_tx.send_replace(st);
    }

    fn redacted(&self, raw: &str) -> String {
        service_ipc::redact::redact_log_line(raw, &[self.secret.as_str()])
            .chars()
            .take(500)
            .collect()
    }

    fn service_err(&self, code: ServiceErrorCode, msg: &str) -> ServiceError {
        let clean = self.redacted(msg);
        ServiceError::new(code, clean).with_status(self.status())
    }

    fn sync_runtime_state(&self, state: &RuntimeState) {
        self.publish(|st| {
            st.active_config_generation = state
                .active_config_generation
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok());
            st.active_config_sha256 = state.active_config_sha256.clone();
            st.committed = state.committed_metadata.as_ref().and_then(to_ipc_committed);
            st.pending = state.pending.as_ref().and_then(to_ipc_pending);
            st.last_operation = state
                .last_operation
                .as_ref()
                .and_then(|l| to_ipc_last_operation(l, self.secret.as_str()));
        });
    }

    fn set_desired(&mut self, desired: bool) -> Result<(), HostError> {
        self.state_store.update_persisted(|s| {
            s.desired_running = desired;
            if desired {
                s.last_exit_clean = false;
            }
        })?;
        self.desired_running = desired;
        self.publish(|st| st.desired_running = desired);
        Ok(())
    }

    async fn handle_cmd(&mut self, cmd: CoreCmd) -> bool {
        match cmd {
            CoreCmd::Start { cmd, reply } => {
                let res = self.do_start_core(cmd).await;
                let _ = reply.send(res);
                false
            }
            CoreCmd::Apply { cmd, reply } => {
                let res = self.do_apply_config(cmd).await;
                let _ = reply.send(res);
                false
            }
            CoreCmd::Stop { reply } => {
                self.restart_at = None;
                self.restart_attempt = 0;
                self.restart_times.clear();
                let res = self.do_stop_core().await;
                let _ = reply.send(res);
                false
            }
            CoreCmd::Restart { reply } => {
                self.restart_at = None;
                self.restart_attempt = 0;
                let res = self.do_restart_core().await;
                let _ = reply.send(res);
                false
            }
            CoreCmd::RestoreActive { reply } => {
                let res = self.launch_active_lkg().await.map_err(|e| {
                    self.service_err(
                        ServiceErrorCode::CoreNotRunning,
                        &format!("restore active failed: {e}"),
                    )
                });
                if let Err(err) = &res {
                    self.restart_at = None;
                    self.restart_attempt = 0;
                    let _ = self.set_desired(false);
                    self.publish(|st| {
                        st.state = ServiceCoreState::Crashed;
                        st.desired_running = false;
                        st.pid = None;
                        st.core_generation = None;
                        st.actual_mixed_port = None;
                        st.actual_controller_port = None;
                        st.version = None;
                        st.last_error = Some(err.message.clone());
                    });
                }
                let _ = reply.send(res);
                false
            }
            CoreCmd::ShutdownForScm { reply } => {
                self.stopping = true;
                self.restart_at = None;
                self.restart_attempt = 0;
                self.restart_times.clear();
                let stop_res = self.stop_running().await;
                let _ = self.state_store.update_persisted(|s| {
                    s.last_exit_clean = stop_res.is_ok();
                });
                match stop_res {
                    Ok(()) => {
                        self.publish(|st| {
                            st.state = ServiceCoreState::Stopped;
                            st.pid = None;
                            st.core_generation = None;
                            st.actual_mixed_port = None;
                            st.actual_controller_port = None;
                            st.version = None;
                        });
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        self.publish(|st| {
                            st.state = ServiceCoreState::Crashed;
                            st.last_error = Some(self.redacted(&e.to_string()));
                        });
                        let _ = reply.send(Err(e));
                    }
                }
                true
            }
        }
    }

    fn is_running_healthy_generation(&mut self, generation: Uuid) -> bool {
        let alive = match self.running.as_mut() {
            Some(r) if r.core_generation == generation => matches!(r.child.try_wait(), Ok(None)),
            _ => false,
        };
        alive && self.status().state == ServiceCoreState::Running
    }

    async fn do_start_core(
        &mut self,
        cmd: StartCoreCommand,
    ) -> Result<StartCoreResult, ServiceError> {
        cmd.validate()?;
        self.restart_at = None;

        if self.running.is_some() {
            let probe = match self.running.as_mut() {
                Some(inst) => match inst.child.try_wait() {
                    Ok(None) => Some((inst.core_generation, inst.controller_port)),
                    _ => None,
                },
                None => None,
            };
            let mut healthy_same_meta = false;
            let mut alive_running = false;
            if let Some((generation, ctrl)) = probe {
                alive_running = true;
                if let Ok(client) = self.client_for(ctrl, generation)
                    && client.version().await.is_ok()
                {
                    healthy_same_meta = self
                        .runtime_store
                        .load_state()
                        .ok()
                        .and_then(|s| s.committed_metadata)
                        .map(|m| {
                            m.profile_id == cmd.profile_id
                                && m.source_revision == cmd.source_revision
                                && m.settings_revision == cmd.settings_revision
                                && to_ipc_snapshot(&m.core_settings_snapshot)
                                    == cmd.core_settings_snapshot
                        })
                        .unwrap_or(false);
                }
            }
            if healthy_same_meta {
                let st = self.status();
                let core_gen = self
                    .running
                    .as_ref()
                    .map(|r| r.core_generation)
                    .or(st.core_generation);
                if let (Some(core_generation), Some(config_generation)) =
                    (core_gen, st.active_config_generation)
                {
                    return Ok(StartCoreResult {
                        core_generation,
                        config_generation,
                        already_running: true,
                    });
                }
            }
            if alive_running {
                return Err(self.service_err(
                    ServiceErrorCode::AlreadyRunning,
                    "core is already running with a different configuration; use apply_config",
                ));
            }
            self.stop_running()
                .await
                .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;
        }

        self.set_desired(true)
            .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;

        let spec = SemanticLaunchSpec {
            semantic_yaml: cmd.semantic_yaml.clone(),
            profile_id: cmd.profile_id.clone(),
            source_revision: cmd.source_revision.clone(),
            settings_revision: cmd.settings_revision,
            snapshot: cmd.core_settings_snapshot.clone(),
            operation_id: cmd.operation_id.to_string(),
            op_seq: cmd.op_seq,
        };
        let launch_res = self.launch_semantic_candidate(&spec).await;
        match launch_res {
            Ok((core_gen, config_gen_str)) => {
                let config_gen = Uuid::parse_str(&config_gen_str).map_err(|_| {
                    self.service_err(ServiceErrorCode::Internal, "invalid config generation uuid")
                })?;
                Ok(StartCoreResult {
                    core_generation: core_gen,
                    config_generation: config_gen,
                    already_running: false,
                })
            }
            Err(err) => {
                let _ = self.set_desired(false);
                self.publish(|st| {
                    st.state = ServiceCoreState::Crashed;
                    st.last_error = Some(err.message.clone());
                    st.pid = None;
                    st.core_generation = None;
                });
                Err(self.service_err(err.code, &err.message))
            }
        }
    }

    async fn launch_semantic_candidate(
        &mut self,
        spec: &SemanticLaunchSpec,
    ) -> Result<(Uuid, String), ServiceError> {
        let semantic_yaml = &spec.semantic_yaml;
        let profile_id_for_compile = spec.profile_id.clone();
        let op_id = spec.operation_id.clone();
        let op_seq = spec.op_seq;
        let profile_id = spec.profile_id.clone();
        let snapshot = &spec.snapshot;
        let source_revision = spec.source_revision.clone();
        let settings_revision = spec.settings_revision;
        let max_attempts = self.options.max_port_attempts.clamp(1, 20);
        let mut excluded = HashSet::new();
        let prev_active = self
            .runtime_store
            .load_state()
            .ok()
            .and_then(|s| s.active_config_generation);
        let mut last_err: Option<ServiceError> = None;
        let mut last_gen: Option<String> = None;

        for attempt in 0..max_attempts {
            let req_mixed = shift_port(snapshot.mixed_port, attempt);
            let req_ctrl = shift_port(snapshot.controller_port, attempt);
            let (mixed, ctrl) = select_port_pair(req_mixed, req_ctrl, &excluded).map_err(|e| {
                self.service_err(
                    ServiceErrorCode::CoreNotRunning,
                    &format!("no free port pair: {e}"),
                )
            })?;
            excluded.insert(mixed);
            excluded.insert(ctrl);

            let compiled = match compile_service_candidate(&CandidateCompileInput {
                input_yaml: semantic_yaml,
                profile_id: profile_id_for_compile.as_deref(),
                snapshot,
                providers_root: &self.options.paths.providers_dir,
                secret: self.secret.as_str(),
                actual_controller_port: ctrl,
                actual_mixed_port: mixed,
                force_tun: self.options.force_tun,
            }) {
                Ok(c) => c,
                Err(e) => return Err(self.service_err(e.code, &e.message)),
            };
            let (config_gen_str, final_path, sha256) = self
                .runtime_store
                .prepare_generation_files(&compiled.semantic_yaml, &compiled.final_yaml)
                .map_err(|e| {
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("prepare generation: {e}"),
                    )
                })?;
            last_gen = Some(config_gen_str.clone());

            let pending = CmPending {
                operation_id: op_id.clone(),
                op_seq,
                config_generation: config_gen_str.clone(),
                previous_active: prev_active.clone(),
                config_sha256: sha256,
                profile_id: profile_id.clone(),
                source_revision: source_revision.clone(),
                settings_revision,
                core_settings_snapshot: to_cm_snapshot(snapshot),
                actual_mixed_port: mixed,
                actual_controller_port: ctrl,
                merge_hash: None,
                recovery_error: None,
            };
            if let Err(e) = self.runtime_store.begin_applying(pending) {
                return Err(
                    self.service_err(ServiceErrorCode::Internal, &format!("persist pending: {e}"))
                );
            }
            let pending_ipc = self
                .runtime_store
                .load_state()
                .ok()
                .and_then(|s| s.pending)
                .and_then(|p| to_ipc_pending(&p));
            self.publish(|st| {
                st.state = ServiceCoreState::Starting;
                st.pending = pending_ipc;
            });

            let core_gen = Uuid::new_v4();
            match self
                .spawn_and_verify(core_gen, &final_path, mixed, ctrl, snapshot)
                .await
            {
                Ok(inst) => match self.runtime_store.commit_active(&config_gen_str) {
                    Ok(committed_state) => {
                        self.install_running(inst, &committed_state);
                        return Ok((core_gen, config_gen_str));
                    }
                    Err(e) => {
                        let mut inst = inst;
                        let _ = kill_and_wait_child(
                            &mut inst.child,
                            &mut inst.log_task,
                            self.options.stop_timeout,
                        )
                        .await;
                        drop(inst.job);
                        self.runtime_store
                            .unprotect_generation(&inst.config_generation);
                        last_err = Some(self.service_err(
                            ServiceErrorCode::Internal,
                            &format!("commit active state failed: {e}"),
                        ));
                        break;
                    }
                },
                Err((err, retryable_port)) => {
                    let svc_err = self.service_err(err.code, &err.message);
                    last_err = Some(svc_err);
                    if !retryable_port {
                        break;
                    }
                }
            }
        }

        if let Err(err) = self.runtime_store.finish_without_commit(
            &op_id,
            last_gen.as_deref(),
            CmOperationStatus::Failed,
            last_err.as_ref().map(|e| e.message.clone()),
        ) {
            tracing::warn!(error = %err, "failed to clear failed candidate pending state");
        }
        if let Ok(state) = self.runtime_store.load_state() {
            self.sync_runtime_state(&state);
        }
        Err(last_err.unwrap_or_else(|| {
            self.service_err(ServiceErrorCode::Internal, "candidate launch failed")
        }))
    }

    async fn spawn_and_verify(
        &self,
        core_gen: Uuid,
        final_path: &Path,
        mixed_port: u16,
        controller_port: u16,
        expected: &CoreSettingsSnapshot,
    ) -> Result<RunningInstance, (ServiceError, bool)> {
        self.options
            .verify_runtime_core_boundary()
            .map_err(|e| {
                self.service_err(
                    ServiceErrorCode::CoreNotRunning,
                    &format!("core binary boundary verification before spawn failed: {e}"),
                )
            })
            .map_err(|e| (e, false))?;
        let core_home = &self.options.paths.core_home_dir;
        std::fs::create_dir_all(core_home).map_err(|e| {
            (
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("create core home: {e}"),
                ),
                false,
            )
        })?;

        let generations_dir = self.options.paths.runtime_dir.join("generations");
        let launch_dir = self.options.paths.runtime_dir.join("launch");
        std::fs::create_dir_all(&generations_dir)
            .and_then(|_| std::fs::create_dir_all(&launch_dir))
            .map_err(|e| {
                (
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("create generations/launch dir: {e}"),
                    ),
                    false,
                )
            })?;
        let safe_paths = format!(
            "{};{};{}",
            self.options.paths.providers_dir.display(),
            generations_dir.display(),
            launch_dir.display()
        );
        let mut cmd = Command::new(&self.options.core_exe);
        cmd.env("SAFE_PATHS", safe_paths)
            .arg("-d")
            .arg(core_home)
            .arg("-f")
            .arg(final_path)
            .current_dir(core_home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd.spawn().map_err(|e| {
            (
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("spawn core process failed: {e}"),
                ),
                false,
            )
        })?;
        let pid = child.id().unwrap_or(0);
        let job = match JobObject::create_kill_on_close() {
            Ok(j) => j,
            Err(e) => {
                let _ = kill_and_wait_plain(&mut child, self.options.stop_timeout).await;
                return Err((
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("create job failed: {e}"),
                    ),
                    false,
                ));
            }
        };
        let raw_handle = child.raw_handle().unwrap_or(std::ptr::null_mut());
        if let Err(e) = job.assign_process(raw_handle as usize) {
            let _ = kill_and_wait_plain(&mut child, self.options.stop_timeout).await;
            return Err((
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("assign job failed: {e}"),
                ),
                false,
            ));
        }

        let (stdout, stderr) = match (child.stdout.take(), child.stderr.take()) {
            (Some(o), Some(e)) => (o, e),
            _ => {
                let _ = kill_and_wait_plain(&mut child, self.options.stop_timeout).await;
                return Err((
                    self.service_err(
                        ServiceErrorCode::Internal,
                        "missing core stdout/stderr pipes",
                    ),
                    false,
                ));
            }
        };
        let log_tasks = spawn_log_drain(
            stdout,
            stderr,
            self.options.paths.logs_dir.clone(),
            vec![self.secret.as_str().to_string()],
            self.options.log_max_file_bytes,
            self.options.log_max_backups,
        );
        let log_buffer = log_tasks.buffer.clone();
        {
            let mut slot = self.logs.lock().unwrap_or_else(|e| e.into_inner());
            slot.core_generation = Some(core_gen);
            slot.buffer = Some(log_buffer.clone());
        }

        let client = self
            .client_for(controller_port, core_gen)
            .map_err(|e| (e, false))?;
        let deadline = Instant::now() + self.options.startup_timeout;
        let version = loop {
            if let Ok(Some(status)) = child.try_wait() {
                let mut log_task = log_tasks.task;
                let _ = timeout(Duration::from_millis(500), &mut log_task).await;
                let summary: String = log_buffer.summary(30).chars().take(1500).collect();
                drop(job);
                let lower = summary.to_ascii_lowercase();
                let port_related = lower.contains("bind")
                    || lower.contains("address already in use")
                    || lower.contains("listen tcp");
                return Err((
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("core exited early ({status}); logs: {summary}"),
                    ),
                    port_related,
                ));
            }
            if let Ok(v) = client.version().await {
                break v.version;
            }
            if Instant::now() >= deadline {
                let mut child = child;
                let mut log_task = log_tasks.task;
                let _ =
                    kill_and_wait_child(&mut child, &mut log_task, self.options.stop_timeout).await;
                let summary: String = log_buffer.summary(30).chars().take(1500).collect();
                drop(job);
                return Err((
                    self.service_err(
                        ServiceErrorCode::Internal,
                        &format!("core readiness probe timed out; logs: {summary}"),
                    ),
                    true,
                ));
            }
            sleep(self.options.readiness_interval).await;
        };

        if let Err(msg) = self
            .verify_runtime(
                &client,
                expected,
                mixed_port,
                self.options.force_tun,
                self.options.verify_timeout,
            )
            .await
        {
            let mut child = child;
            let mut log_task = log_tasks.task;
            let _ = kill_and_wait_child(&mut child, &mut log_task, self.options.stop_timeout).await;
            drop(job);
            return Err((self.service_err(ServiceErrorCode::Internal, &msg), false));
        }

        Ok(RunningInstance {
            child,
            job,
            core_generation: core_gen,
            config_generation: final_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string(),
            pid,
            mixed_port,
            controller_port,
            version,
            log_task: log_tasks.task,
        })
    }

    fn client_for(
        &self,
        controller_port: u16,
        core_gen: Uuid,
    ) -> Result<LocalTransport, ServiceError> {
        let url = url::Url::parse(&format!("http://127.0.0.1:{controller_port}")).map_err(|e| {
            self.service_err(
                ServiceErrorCode::Internal,
                &format!("invalid loopback URL: {e}"),
            )
        })?;
        LocalTransport::with_request_timeout(url, self.secret.as_str(), PROBE_TIMEOUT)
            .map(|t| t.with_core_generation(core_gen))
            .map_err(|e| {
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("build loopback client failed: {e}"),
                )
            })
    }

    async fn verify_runtime(
        &self,
        client: &LocalTransport,
        expected: &CoreSettingsSnapshot,
        mixed_port: u16,
        force_tun: bool,
        verify_timeout: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + verify_timeout;
        loop {
            let detail = match client.configs().await {
                Ok(cfg) => {
                    let mode_ok = cfg.mode.eq_ignore_ascii_case(&expected.mode);
                    let mixed_ok = cfg.mixed_port == mixed_port;
                    let lan_ok = cfg.allow_lan == expected.allow_lan;
                    let tun_ok = cfg.tun.enable == force_tun;
                    if mode_ok && mixed_ok && lan_ok && tun_ok {
                        return Ok(());
                    }
                    format!(
                        "runtime mismatch (mode={}, mixed_port={}, allow_lan={}, tun={})",
                        cfg.mode, cfg.mixed_port, cfg.allow_lan, cfg.tun.enable
                    )
                }
                Err(e) => self.redacted(&format!("GET /configs failed: {e}")),
            };
            if Instant::now() >= deadline {
                return Err(format!("runtime verify timed out: {detail}"));
            }
            sleep(Duration::from_millis(150)).await;
        }
    }

    fn install_running(&mut self, inst: RunningInstance, state: &RuntimeState) {
        self.runtime_store
            .protect_generation(&inst.config_generation);
        let core_gen = inst.core_generation;
        self.last_core_generation = Some(core_gen);
        *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = Some(RunningEndpoint {
            core_generation: core_gen,
            controller_port: inst.controller_port,
            mixed_port: inst.mixed_port,
            pid: inst.pid,
        });
        self.sync_runtime_state(state);
        let mut cfg_gen_uuid = None;
        if let Some(g) = state.active_config_generation.as_deref() {
            cfg_gen_uuid = Uuid::parse_str(g).ok();
        }
        self.publish(|st| {
            st.state = ServiceCoreState::Running;
            st.desired_running = self.desired_running;
            st.core_generation = Some(core_gen);
            st.active_config_generation = cfg_gen_uuid;
            st.pid = Some(inst.pid);
            st.actual_mixed_port = Some(inst.mixed_port);
            st.actual_controller_port = Some(inst.controller_port);
            st.version = Some(inst.version.clone());
            st.last_error = None;
        });
        self.running = Some(inst);
    }

    async fn stop_running(&mut self) -> Result<(), HostError> {
        *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = None;
        let Some(mut inst) = self.running.take() else {
            return Ok(());
        };
        self.publish(|st| st.state = ServiceCoreState::Stopping);
        self.last_core_generation = Some(inst.core_generation);
        let kill_res = kill_and_wait_child(
            &mut inst.child,
            &mut inst.log_task,
            self.options.stop_timeout,
        )
        .await;
        cleanup_launch_files(&self.options.paths.runtime_dir.join("launch"));
        drop(inst.job);
        self.runtime_store
            .unprotect_generation(&inst.config_generation);
        match kill_res {
            Ok(()) => {
                self.publish(|st| {
                    st.state = ServiceCoreState::Stopped;
                    st.pid = None;
                    st.core_generation = None;
                    st.actual_mixed_port = None;
                    st.actual_controller_port = None;
                    st.version = None;
                });
                Ok(())
            }
            Err(e) => {
                let clean = self.redacted(&e);
                self.publish(|st| {
                    st.state = ServiceCoreState::Crashed;
                    st.pid = None;
                    st.last_error = Some(clean.clone());
                });
                Err(HostError::Core(clean))
            }
        }
    }

    async fn do_stop_core(&mut self) -> Result<(), ServiceError> {
        self.set_desired(false)
            .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;
        self.stop_running()
            .await
            .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;
        Ok(())
    }

    async fn do_restart_core(&mut self) -> Result<(), ServiceError> {
        let has_active = self
            .runtime_store
            .active_generation_path()
            .map_err(|e| {
                self.service_err(ServiceErrorCode::Internal, &format!("verify active: {e}"))
            })?
            .is_some();
        if !has_active {
            return Err(self.service_err(
                ServiceErrorCode::CoreNotRunning,
                "no committed active config to restart",
            ));
        }
        self.restart_at = None;
        self.set_desired(true)
            .map_err(|e| self.service_err(ServiceErrorCode::Internal, &e.to_string()))?;
        if self.running.is_some() {
            self.publish(|st| st.state = ServiceCoreState::Restarting);
            self.stop_running().await.map_err(|e| {
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("stop before restart failed: {e}"),
                )
            })?;
        }
        match self.launch_active_lkg().await {
            Ok(()) => Ok(()),
            Err(detail) => {
                self.restart_at = None;
                self.restart_attempt = 0;
                let clean = self.redacted(&format!(
                    "manual restart failed to restore committed active config: {detail}"
                ));
                let _ = self.set_desired(false);
                self.publish(|st| {
                    st.state = ServiceCoreState::Crashed;
                    st.desired_running = false;
                    st.pid = None;
                    st.core_generation = None;
                    st.actual_mixed_port = None;
                    st.actual_controller_port = None;
                    st.version = None;
                    st.last_error = Some(clean.clone());
                });
                Err(self.service_err(ServiceErrorCode::Internal, &clean))
            }
        }
    }

    async fn launch_active_lkg(&mut self) -> Result<(), String> {
        let state = self.runtime_store.load_state().map_err(|e| e.to_string())?;
        let active_gen_str = state
            .active_config_generation
            .clone()
            .ok_or_else(|| "no committed active generation available".to_string())?;
        let active_sha = state
            .active_config_sha256
            .clone()
            .ok_or_else(|| "committed active config hash missing".to_string())?;
        let verified_path = self
            .runtime_store
            .verify_generation(&active_gen_str, &active_sha)
            .map_err(|e| format!("active generation verify failed: {e}"))?;
        let verified_final = std::fs::read(&verified_path)
            .map_err(|e| format!("read verified active final YAML: {e}"))?;
        if core_manager::merge::sha256_hex(&verified_final) != active_sha.to_ascii_lowercase() {
            return Err("verified active final hash mismatch".to_string());
        }
        let committed = state
            .committed_metadata
            .clone()
            .ok_or_else(|| "committed metadata missing for active generation".to_string())?;
        let expected_snap = to_ipc_snapshot(&committed.core_settings_snapshot);
        let max_attempts = self.options.max_port_attempts.clamp(1, 20);
        let mut excluded = HashSet::new();
        let mut last_err = String::new();

        for attempt in 0..max_attempts {
            #[cfg(any(test, debug_assertions, feature = "test-faults"))]
            if ServiceFaultHooks::take(&self.options.fault_hooks.fail_lkg_launch_attempts) {
                last_err = "injected LKG launch failure".to_string();
                self.publish(|st| {
                    st.state = ServiceCoreState::Restarting;
                    st.last_error = Some(last_err.clone());
                });
                continue;
            }
            let (mixed, ctrl) = match select_port_pair(
                shift_port(expected_snap.mixed_port, attempt),
                shift_port(expected_snap.controller_port, attempt),
                &excluded,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    last_err = format!("no free port pair: {e}");
                    continue;
                }
            };
            excluded.insert(mixed);
            excluded.insert(ctrl);
            // Derive recovery ONLY from verified active final bytes; never trust semantic candidates.
            let final_bytes = match core_manager::merge::rehost_final_yaml(
                &verified_final,
                ctrl,
                mixed,
                self.secret.as_str(),
            ) {
                Ok(b) => b,
                Err(e) => {
                    last_err = format!("rehost stored final YAML: {e}");
                    continue;
                }
            };

            let launch_dir = self.options.paths.runtime_dir.join("launch");
            if let Err(e) = std::fs::create_dir_all(&launch_dir) {
                last_err = format!("create launch dir: {e}");
                continue;
            }
            let core_gen = Uuid::new_v4();
            let launch_path = launch_dir.join(format!("{}.yaml", core_gen.simple()));
            if let Err(e) = atomic_write_bytes(&launch_path, &final_bytes) {
                last_err = format!("write launch YAML: {e}");
                continue;
            }

            self.publish(|st| {
                st.state = ServiceCoreState::Restarting;
                st.last_error = None;
            });
            match self
                .spawn_and_verify(core_gen, &launch_path, mixed, ctrl, &expected_snap)
                .await
            {
                Ok(inst) => {
                    let mut inst = inst;
                    inst.config_generation = active_gen_str.clone();
                    self.install_running(inst, &state);
                    cleanup_stale_launch_files(&launch_dir, core_gen.simple().to_string());
                    return Ok(());
                }
                Err((e, retryable_port)) => {
                    let _ = std::fs::remove_file(&launch_path);
                    last_err = e.message;
                    self.publish(|st| st.last_error = Some(last_err.clone()));
                    if !retryable_port {
                        break;
                    }
                }
            }
        }

        Err(format!("exhausted active LKG launch attempts: {last_err}"))
    }

    async fn do_apply_config(
        &mut self,
        cmd: ApplyConfigCommand,
    ) -> Result<ApplyConfigResult, ServiceError> {
        cmd.validate()?;
        if self.running.is_none() {
            return Err(self.service_err(ServiceErrorCode::CoreNotRunning, "core is not running"));
        }
        let (cur_gen, cur_ctrl, cur_mixed) = match self.running.as_ref() {
            Some(inst) => (inst.core_generation, inst.controller_port, inst.mixed_port),
            None => unreachable!(),
        };
        if cur_gen != cmd.expected_core_generation {
            return Err(self.service_err(
                ServiceErrorCode::CoreGenerationMismatch,
                "expected_core_generation does not match running core_generation",
            ));
        }
        if !self.is_running_healthy_generation(cur_gen) {
            return Err(self.service_err(
                ServiceErrorCode::CoreGenerationMismatch,
                "core is not healthy for apply_config",
            ));
        }

        let mixed_target = if cmd.core_settings_snapshot.mixed_port == cur_mixed {
            cur_mixed
        } else {
            let mut ex = HashSet::new();
            ex.insert(cur_mixed);
            match next_free_port(cmd.core_settings_snapshot.mixed_port, cur_ctrl, &ex) {
                Ok(port) => port,
                Err(e) => {
                    return Err(self.service_err(
                        ServiceErrorCode::CoreNotRunning,
                        &format!("no free mixed port: {e}"),
                    ));
                }
            }
        };
        let compiled = compile_service_candidate(&CandidateCompileInput {
            input_yaml: &cmd.semantic_yaml,
            profile_id: cmd.profile_id.as_deref(),
            snapshot: &cmd.core_settings_snapshot,
            providers_root: &self.options.paths.providers_dir,
            secret: self.secret.as_str(),
            actual_controller_port: cur_ctrl,
            actual_mixed_port: mixed_target,
            force_tun: self.options.force_tun,
        })
        .map_err(|e| self.service_err(e.code, &e.message))?;

        let prev_state = self.runtime_store.load_state().map_err(|e| {
            self.service_err(
                ServiceErrorCode::Internal,
                &format!("load runtime state: {e}"),
            )
        })?;
        let prev_active_gen = prev_state.active_config_generation.clone();
        let prev_committed = prev_state.committed_metadata.clone();

        let (config_gen_str, final_path, sha256) = self
            .runtime_store
            .prepare_generation_files(&compiled.semantic_yaml, &compiled.final_yaml)
            .map_err(|e| {
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("prepare generation: {e}"),
                )
            })?;
        let pending = CmPending {
            operation_id: cmd.operation_id.to_string(),
            op_seq: cmd.op_seq,
            config_generation: config_gen_str.clone(),
            previous_active: prev_active_gen.clone(),
            config_sha256: sha256,
            profile_id: cmd.profile_id.clone(),
            source_revision: cmd.source_revision.clone(),
            settings_revision: cmd.settings_revision,
            core_settings_snapshot: to_cm_snapshot(&cmd.core_settings_snapshot),
            actual_mixed_port: mixed_target,
            actual_controller_port: cur_ctrl,
            merge_hash: None,
            recovery_error: None,
        };
        self.runtime_store.begin_applying(pending).map_err(|e| {
            self.service_err(ServiceErrorCode::Internal, &format!("begin applying: {e}"))
        })?;
        if let Ok(st) = self.runtime_store.load_state() {
            self.sync_runtime_state(&st);
        }

        let client = self.client_for(cur_ctrl, cur_gen)?;
        let apply_outcome = timeout(
            self.options.verify_timeout.max(Duration::from_secs(5)),
            client.reload_configs(&final_path, true),
        )
        .await;

        let verify_result = match apply_outcome {
            Ok(Ok(())) => {
                self.verify_runtime(
                    &client,
                    &cmd.core_settings_snapshot,
                    mixed_target,
                    self.options.force_tun,
                    self.options.verify_timeout,
                )
                .await
            }
            Ok(Err(api_err)) => Err(format!(
                "PUT /configs returned error: {}",
                self.redacted(&api_err.to_string())
            )),
            Err(_) => Err("PUT /configs timed out".to_string()),
        };

        if verify_result.is_ok()
            && matches!(
                self.running.as_mut().map(|r| r.child.try_wait()),
                Some(Ok(None))
            )
        {
            match self.runtime_store.commit_active(&config_gen_str) {
                Ok(committed_state) => {
                    let cfg_gen = Uuid::parse_str(&config_gen_str).map_err(|_| {
                        self.service_err(ServiceErrorCode::Internal, "bad config gen")
                    })?;
                    self.sync_runtime_state(&committed_state);
                    self.publish(|st| {
                        st.actual_mixed_port = Some(mixed_target);
                        st.actual_controller_port = Some(cur_ctrl);
                        st.last_error = None;
                    });
                    let old_cfg_gen = if let Some(inst) = self.running.as_mut() {
                        let old =
                            std::mem::replace(&mut inst.config_generation, config_gen_str.clone());
                        inst.mixed_port = mixed_target;
                        Some(old)
                    } else {
                        None
                    };
                    self.runtime_store.protect_generation(&config_gen_str);
                    if let Some(old_id) = old_cfg_gen
                        && old_id != config_gen_str
                    {
                        self.runtime_store.unprotect_generation(&old_id);
                    }
                    *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) =
                        Some(RunningEndpoint {
                            core_generation: cur_gen,
                            controller_port: cur_ctrl,
                            mixed_port: mixed_target,
                            pid: self.running.as_ref().map(|r| r.pid).unwrap_or(0),
                        });
                    return Ok(ApplyConfigResult {
                        core_generation: cur_gen,
                        config_generation: cfg_gen,
                    });
                }
                Err(e) => {
                    return Err(self
                        .recover_failed_apply(
                            cmd.operation_id,
                            &config_gen_str,
                            format!("commit failed: {e}"),
                            prev_committed,
                        )
                        .await);
                }
            }
        }

        let detail = verify_result
            .err()
            .unwrap_or_else(|| "core exited during apply".to_string());
        Err(self
            .recover_failed_apply(cmd.operation_id, &config_gen_str, detail, prev_committed)
            .await)
    }

    async fn recover_failed_apply(
        &mut self,
        operation_id: Uuid,
        config_gen_str: &str,
        detail: String,
        prev_committed: Option<core_manager::transaction::CommittedMetadata>,
    ) -> ServiceError {
        let clean_detail = self.redacted(&detail);
        let mut recovered_inplace = false;

        let running_ctx = match self.running.as_mut() {
            Some(inst) => match inst.child.try_wait() {
                Ok(None) => Some((inst.controller_port, inst.core_generation, inst.mixed_port)),
                _ => None,
            },
            None => None,
        };
        if let Some((ctrl_port, core_gen, running_mixed)) = running_ctx
            && let Ok(client) = self.client_for(ctrl_port, core_gen)
        {
            let prev_verified = self
                .runtime_store
                .load_state()
                .ok()
                .and_then(|s| s.active_config_generation.zip(s.active_config_sha256))
                .and_then(|(prev_gen, prev_sha)| {
                    self.runtime_store
                        .verify_generation(&prev_gen, &prev_sha)
                        .map_err(|e| {
                            tracing::warn!(error = %e, "previous active generation SHA-256 verification failed; skipping in-place rollback reload");
                            e
                        })
                        .ok()
                });
            if let Some(prev_path) = prev_verified
                && matches!(
                    timeout(
                        Duration::from_secs(5),
                        client.reload_configs(&prev_path, true)
                    )
                    .await,
                    Ok(Ok(()))
                )
            {
                let snap = prev_committed
                    .as_ref()
                    .map(|c| to_ipc_snapshot(&c.core_settings_snapshot))
                    .unwrap_or_default();
                let mixed = prev_committed
                    .as_ref()
                    .map(|c| c.actual_mixed_port)
                    .unwrap_or(running_mixed);
                if self
                    .verify_runtime(
                        &client,
                        &snap,
                        mixed,
                        self.options.force_tun,
                        self.options.verify_timeout,
                    )
                    .await
                    .is_ok()
                {
                    recovered_inplace = true;
                }
            }
        }

        if recovered_inplace {
            let _ = self.runtime_store.finish_without_commit(
                &operation_id.to_string(),
                Some(config_gen_str),
                CmOperationStatus::RolledBack,
                Some(clean_detail.clone()),
            );
            if let Ok(state) = self.runtime_store.load_state() {
                self.sync_runtime_state(&state);
            }
            return self.service_err(
                ServiceErrorCode::InvalidRequest,
                &format!("apply_config candidate rejected; rolled back to last-known-good: {clean_detail}"),
            );
        }

        let _ = self.runtime_store.finish_without_commit(
            &operation_id.to_string(),
            Some(config_gen_str),
            CmOperationStatus::RolledBack,
            Some(clean_detail.clone()),
        );
        self.stop_running().await.ok();

        match self.launch_active_lkg().await {
            Ok(()) => {
                let state = self.runtime_store.load_state().ok();
                if let Some(state) = &state {
                    self.sync_runtime_state(state);
                }
                self.publish(|st| {
                    st.desired_running = true;
                    st.last_operation = Some(service_ipc::LastOperation {
                        operation_id,
                        op_seq: self
                            .state_store
                            .operation_status(operation_id)
                            .op_seq
                            .unwrap_or(0),
                        status: service_ipc::OperationState::RolledBack,
                        config_generation: st.active_config_generation,
                        error: Some(format!(
                            "candidate rolled back after restart: {clean_detail}"
                        )),
                    });
                });
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("apply_config failed and was rolled back via restart to last-known-good: {clean_detail}"),
                )
            }
            Err(rec_err) => {
                let _ = self.set_desired(false);
                self.runtime_store
                    .ensure_pending_recovery_error(&clean_detail)
                    .ok();
                if let Ok(state) = self.runtime_store.load_state() {
                    self.sync_runtime_state(&state);
                }
                self.publish(|st| {
                    st.state = ServiceCoreState::Crashed;
                    st.last_error = Some(self.redacted(&rec_err));
                });
                self.service_err(
                    ServiceErrorCode::Internal,
                    &format!("apply_config failed and LKG recovery failed: {rec_err}"),
                )
            }
        }
    }

    async fn handle_unexpected_exit(&mut self, res: std::io::Result<std::process::ExitStatus>) {
        let Some(inst) = self.running.take() else {
            return;
        };
        let exited_core_gen = inst.core_generation;
        *self.endpoint.write().unwrap_or_else(|e| e.into_inner()) = None;
        let mut log_task = inst.log_task;
        let _ = timeout(Duration::from_secs(1), &mut log_task).await;
        drop(inst.job);
        self.runtime_store
            .unprotect_generation(&inst.config_generation);
        cleanup_launch_files(&self.options.paths.runtime_dir.join("launch"));
        self.last_core_generation = Some(exited_core_gen);

        let msg = match &res {
            Ok(status) => format!("mihomo exited unexpectedly with status {status}"),
            Err(e) => format!("mihomo wait failed: {e}"),
        };
        let clean_msg = self.redacted(&msg);
        self.publish(|st| {
            st.pid = None;
            st.core_generation = None;
            st.last_error = Some(clean_msg.clone());
        });

        if self.stopping || !self.desired_running || !self.options.auto_restart {
            self.publish(|st| {
                st.state = ServiceCoreState::Stopped;
                st.last_error = Some(clean_msg.clone());
            });
            return;
        }

        self.schedule_crash_backoff(Some(
            self.service_err(ServiceErrorCode::CoreNotRunning, &clean_msg),
        ));
    }

    fn schedule_crash_backoff(&mut self, last_err: Option<ServiceError>) {
        let now = Instant::now();
        while self
            .restart_times
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
        {
            self.restart_times.pop_front();
        }
        if self.restart_times.len() >= self.options.max_restarts_per_minute.max(1) {
            let _ = self.set_desired(false);
            self.restart_at = None;
            self.publish(|st| {
                st.state = ServiceCoreState::Crashed;
                st.last_error = Some("core exceeded maximum crash restarts within 60s".to_string());
            });
            return;
        }
        self.restart_times.push_back(now);
        let backoffs = if self.options.restart_backoffs.is_empty() {
            vec![Duration::from_secs(1)]
        } else {
            self.options.restart_backoffs.clone()
        };
        let idx = (self.restart_attempt as usize).min(backoffs.len() - 1);
        let backoff = backoffs[idx];
        self.restart_attempt = self.restart_attempt.saturating_add(1);
        self.restart_at = Some(Instant::now() + backoff);
        self.publish(|st| {
            st.state = ServiceCoreState::Restarting;
            if let Some(e) = last_err {
                st.last_error = Some(e.message);
            }
        });
    }
}

fn shift_port(port: u16, attempt: usize) -> u16 {
    let base = u32::from(port.clamp(1024, 65535));
    let shifted = (base - 1024 + attempt as u32) % (65535 - 1024 + 1);
    (1024 + shifted) as u16
}

fn cleanup_launch_files(launch_dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(launch_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("yaml") {
                continue;
            }
            let is_uuid_file = p.file_stem().and_then(|s| s.to_str()).is_some_and(|stem| {
                let h = stem.strip_prefix("launch-").unwrap_or(stem);
                h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit())
            });
            if is_uuid_file && p.is_file() {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

fn cleanup_stale_launch_files(launch_dir: &Path, keep_stem: String) {
    if let Ok(entries) = std::fs::read_dir(launch_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("yaml") {
                continue;
            }
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let keep = stem
                .strip_prefix("launch-")
                .map(|s| s == keep_stem)
                .unwrap_or(stem == keep_stem);
            if !keep {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

async fn kill_and_wait_plain(child: &mut Child, timeout_dur: Duration) -> Result<(), String> {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Ok(());
    }
    let _ = child.start_kill();
    match timeout(timeout_dur, child.wait()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("child wait error: {e}")),
        Err(_) => {
            let _ = child.start_kill();
            Err("child did not exit within stop timeout".to_string())
        }
    }
}

async fn kill_and_wait_child(
    child: &mut Child,
    log_task: &mut tokio::task::JoinHandle<()>,
    timeout_dur: Duration,
) -> Result<(), String> {
    let res = kill_and_wait_plain(child, timeout_dur).await;
    if timeout(Duration::from_secs(1), &mut *log_task)
        .await
        .is_err()
    {
        log_task.abort();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn build_test_handle(
        tmp: &Path,
        controller_port: u16,
        secret_hex: &str,
        core_gen: Uuid,
    ) -> CoreHandle {
        let secret_path = tmp.join("secret");
        std::fs::write(&secret_path, secret_hex.as_bytes()).unwrap();
        let secret = Arc::new(ServiceSecret::load_or_create(&secret_path, false).unwrap());
        let mut opts = HostOptions::for_testing(
            tmp,
            tmp.join("mihomo.exe"),
            "gpui-proxy-core-unit-test-pipe",
            "S-1-5-18",
        );
        opts.request_timeout = Duration::from_secs(5);
        let state_store =
            Arc::new(ServiceStateStore::open(&tmp.join("state.json"), false).unwrap());
        let (status_tx, _) = watch::channel(ServiceStatus {
            state: ServiceCoreState::Running,
            core_generation: Some(core_gen),
            ..ServiceStatus::default()
        });
        let (cmd_tx, _cmd_rx) = mpsc::channel(1);
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        CoreHandle {
            cmd_tx,
            status_tx,
            endpoint: Arc::new(RwLock::new(Some(RunningEndpoint {
                core_generation: core_gen,
                controller_port,
                mixed_port: controller_port,
                pid: std::process::id(),
            }))),
            logs: Arc::new(Mutex::new(LogSlot {
                core_generation: None,
                buffer: None,
            })),
            http,
            secret,
            options: Arc::new(opts),
            state_store,
        }
    }

    fn version_request(core_gen: Uuid) -> CoreRequestCommand {
        CoreRequestCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 1,
            core_generation: core_gen,
            method: CoreMethod::Get,
            path: "/version".to_string(),
            query: String::new(),
            body: None,
        }
    }

    async fn drain_request_headers(stream: &mut TcpStream) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 32 * 1024 {
            if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                break;
            }
            head.push(byte[0]);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn core_request_streaming_response_over_budget_aborts_early() {
        let tmp = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target_total = MAX_CORE_HTTP_BODY_BYTES * 4;

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drain_request_headers(&mut stream).await;
            let headers = b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            stream.write_all(headers).await.unwrap();
            let chunk = vec![b'z'; 64 * 1024];
            let frame_head = format!("{:x}\r\n", chunk.len());
            let mut sent = 0usize;
            while sent < target_total {
                if stream.write_all(frame_head.as_bytes()).await.is_err()
                    || stream.write_all(&chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
                sent += chunk.len();
            }
            let _ = stream.shutdown().await;
            sent
        });

        let core_gen = Uuid::new_v4();
        let handle = build_test_handle(tmp.path(), port, &"ab".repeat(32), core_gen);
        let res = timeout(
            Duration::from_secs(10),
            handle.core_request(&version_request(core_gen)),
        )
        .await
        .expect("over-budget request must not hang until timeout");
        let err = res.expect_err("over-budget body must be rejected");
        assert_eq!(err.code, ServiceErrorCode::Overloaded, "{err:?}");
        let sent = server.await.unwrap();
        assert!(
            sent < target_total,
            "client should abort stream before consuming full declared body: sent {sent} of {target_total}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn core_request_non_json_preview_bounds_and_redacts_secret() {
        let tmp = tempfile::tempdir().unwrap();
        let secret_hex = "0123456789abcdef".repeat(4);
        // Secret sits inside the final 4,096-char window after password redaction shrinks the prefix;
        // multibyte chars cross the 16 KiB preview cut to exercise boundary-safe slicing.
        let mut body = b"password=hunter2-secret-value; ".to_vec();
        body.resize(4040, b'a');
        body.extend_from_slice(secret_hex.as_bytes());
        body.resize(NON_JSON_PREVIEW_MAX_BYTES - 8, b'b');
        body.extend_from_slice("中文测试".as_bytes());
        body.extend_from_slice(&vec![b'q'; 4096]);

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_len = body.len();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drain_request_headers(&mut stream).await;
            let headers = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {expected_len}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(headers.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            let _ = stream.shutdown().await;
        });

        let core_gen = Uuid::new_v4();
        let handle = build_test_handle(tmp.path(), port, &secret_hex, core_gen);
        let res = handle
            .core_request(&version_request(core_gen))
            .await
            .expect("non-json error preview should succeed");
        server.await.unwrap();
        assert_eq!(res.status, 400);
        let Value::String(text) = res.body.unwrap() else {
            panic!("expected string body");
        };
        assert!(text.chars().count() <= 4096);
        assert!(text.contains("<redacted>"), "{text}");
        assert!(!text.contains(&secret_hex), "full secret leaked");
        assert!(!text.contains(&secret_hex[..16]), "secret prefix leaked");
        assert!(!text.contains(&secret_hex[48..]), "secret suffix leaked");
        assert!(!text.contains("hunter2-secret-value"), "credential leaked");
    }
}
