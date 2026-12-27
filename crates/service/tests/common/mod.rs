#![allow(dead_code)]

use std::collections::VecDeque;
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use service_ipc::{
    CoreSettingsSnapshot, EventEnvelope, ResponseEnvelope, ServerFrame, ServiceCommand,
    ServiceRequest, read_server_frame, write_request,
};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::NamedPipeClient;

fn open_minimal_pipe_client(pipe_name: &str) -> std::io::Result<NamedPipeClient> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    const ACCESS_ALLOWED_USER_PIPE_MASK: u32 = 0x0012_0083;
    const SECURITY_IDENTIFICATION_SQOS: u32 = 0x0003_0000;
    let wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: wide is NUL-terminated and alive for the call; CreateFileW returns a fresh owned handle
    // (null/INVALID rejected) whose exclusive ownership transfers once to NamedPipeClient, which then
    // owns closing it (h is never closed manually on this path).
    unsafe {
        let h = CreateFileW(
            wide.as_ptr(),
            ACCESS_ALLOWED_USER_PIPE_MASK,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_IDENTIFICATION_SQOS,
            std::ptr::null_mut(),
        );
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        NamedPipeClient::from_raw_handle(h)
    }
}
use uuid::Uuid;

pub fn workspace_core_path() -> Option<PathBuf> {
    for var in ["GPUI_PROXY_TEST_CORE", "GPUI_PROXY_TEST_CORE_PATH"] {
        if let Some(p) = std::env::var_os(var).filter(|s| !s.is_empty()) {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let local = manifest_dir
        .parent()?
        .parent()?
        .join("resources/core/mihomo.exe");
    local.is_file().then_some(local)
}

pub fn test_sid() -> String {
    gpui_proxy_platform::current_user_sid().expect("current user sid")
}

pub fn unique_pipe_name(tag: &str) -> String {
    format!(
        r"\\.\pipe\gpui-proxy-svc-test-{tag}-{}",
        Uuid::new_v4().simple()
    )
}

pub fn free_ports(n: usize) -> Vec<u16> {
    let mut out = Vec::new();
    let mut listeners = Vec::new();
    while out.len() < n {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let p = l.local_addr().unwrap().port();
        if p >= 1024 && !out.contains(&p) {
            out.push(p);
        }
        listeners.push(l);
    }
    drop(listeners);
    out
}

pub fn core_snapshot(mixed_port: u16, controller_port: u16) -> CoreSettingsSnapshot {
    CoreSettingsSnapshot {
        mixed_port,
        controller_port,
        allow_lan: false,
        mode: "rule".to_string(),
        log_level: "info".to_string(),
        ..Default::default()
    }
}

pub fn basic_semantic_yaml() -> String {
    r#"proxies: []
proxy-groups:
  - name: SelectGroup
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - MATCH,SelectGroup
"#
    .to_string()
}

pub fn basic_tun_semantic_yaml() -> String {
    format!(
        "{}\ntun:\n  enable: false\n  stack: mixed\n",
        basic_semantic_yaml()
    )
}

pub struct PipeTestClient {
    read_half: ReadHalf<NamedPipeClient>,
    write_half: WriteHalf<NamedPipeClient>,
    pending: VecDeque<ServerFrame>,
    pub events: Vec<EventEnvelope>,
    pub io_timeout: Duration,
}

impl PipeTestClient {
    pub async fn connect(pipe_name: &str) -> std::io::Result<Self> {
        Self::connect_timeout(pipe_name, Duration::from_secs(5)).await
    }

    pub async fn connect_timeout(pipe_name: &str, max_wait: Duration) -> std::io::Result<Self> {
        let start = Instant::now();
        loop {
            match open_minimal_pipe_client(pipe_name) {
                Ok(client) => {
                    let (r, w) = tokio::io::split(client);
                    return Ok(Self {
                        read_half: r,
                        write_half: w,
                        pending: VecDeque::new(),
                        events: Vec::new(),
                        io_timeout: Duration::from_secs(15),
                    });
                }
                Err(e) => {
                    if Instant::now().duration_since(start) >= max_wait {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    pub async fn try_open_once(pipe_name: &str) -> std::io::Result<NamedPipeClient> {
        open_minimal_pipe_client(pipe_name)
    }

    pub async fn send_request(&mut self, request: &ServiceRequest) {
        write_request(&mut self.write_half, request, self.io_timeout)
            .await
            .expect("write request frame");
    }

    pub async fn send_raw(&mut self, frame: &[u8]) {
        use tokio::io::AsyncWriteExt;
        tokio::time::timeout(self.io_timeout, self.write_half.write_all(frame))
            .await
            .expect("raw write timeout")
            .expect("raw write");
        self.write_half.flush().await.expect("raw flush");
    }

    pub async fn read_frame(&mut self, timeout_dur: Duration) -> Option<ServerFrame> {
        tokio::time::timeout(
            timeout_dur,
            read_server_frame(&mut self.read_half, timeout_dur),
        )
        .await
        .ok()?
        .ok()
    }

    pub async fn next_matching_response(
        &mut self,
        request_id: Uuid,
        timeout_dur: Duration,
    ) -> Option<ResponseEnvelope> {
        for _ in 0..200 {
            for idx in 0..self.pending.len() {
                if matches!(self.pending.get(idx), Some(ServerFrame::Response(r)) if r.request_id == Some(request_id))
                    && let Some(ServerFrame::Response(r)) = self.pending.remove(idx)
                {
                    return Some(r);
                }
            }
            let frame = self.read_frame(timeout_dur).await?;
            match frame {
                ServerFrame::Response(r) if r.request_id == Some(request_id) => return Some(r),
                other => self.pending.push_back(other),
            }
        }
        None
    }

    pub async fn call(&mut self, command: ServiceCommand) -> ResponseEnvelope {
        let request = ServiceRequest::new(command);
        self.send_request(&request).await;
        self.next_matching_response(request.request_id, self.io_timeout)
            .await
            .expect("response within timeout")
    }

    pub fn drain_events(&mut self) -> Vec<EventEnvelope> {
        let mut out: Vec<EventEnvelope> = self
            .pending
            .iter()
            .filter_map(|f| match f {
                ServerFrame::Event(e) => Some(e.clone()),
                _ => None,
            })
            .collect();
        self.pending
            .retain(|f| matches!(f, ServerFrame::Response(_)));
        out.append(&mut self.events);
        out
    }
}

use service_ipc::{
    ApplyConfigCommand, CoreMethod, CoreRequestCommand, GetLogTailCommand, StartCoreCommand,
    SubscribeEventsCommand, UnsubscribeEventsCommand,
};

pub fn start_cmd(
    op_id: Uuid,
    op_seq: u64,
    yaml: &str,
    profile_id: &str,
    source_revision: &str,
    settings_revision: u64,
    snapshot: CoreSettingsSnapshot,
) -> ServiceCommand {
    ServiceCommand::StartCore(StartCoreCommand {
        operation_id: op_id,
        op_seq,
        semantic_yaml: yaml.to_string(),
        profile_id: Some(profile_id.to_string()),
        source_revision: Some(source_revision.to_string()),
        settings_revision,
        core_settings_snapshot: snapshot,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn apply_cmd(
    op_id: Uuid,
    op_seq: u64,
    expected_gen: Uuid,
    yaml: &str,
    profile_id: &str,
    source_revision: &str,
    settings_revision: u64,
    snapshot: CoreSettingsSnapshot,
) -> ServiceCommand {
    ServiceCommand::ApplyConfig(ApplyConfigCommand {
        operation_id: op_id,
        op_seq,
        expected_core_generation: expected_gen,
        semantic_yaml: yaml.to_string(),
        profile_id: Some(profile_id.to_string()),
        source_revision: Some(source_revision.to_string()),
        settings_revision,
        core_settings_snapshot: snapshot,
    })
}

pub fn core_req_cmd(
    op_id: Uuid,
    op_seq: u64,
    core_gen: Uuid,
    method: CoreMethod,
    path: &str,
    query: &str,
    body: Option<serde_json::Value>,
) -> ServiceCommand {
    ServiceCommand::CoreRequest(CoreRequestCommand {
        operation_id: op_id,
        op_seq,
        core_generation: core_gen,
        method,
        path: path.to_string(),
        query: query.to_string(),
        body,
    })
}

pub fn log_tail_cmd(core_gen: Uuid, max_lines: u32) -> ServiceCommand {
    ServiceCommand::GetLogTail(GetLogTailCommand {
        core_generation: core_gen,
        max_lines,
    })
}

pub fn subscribe_cmd(op_id: Uuid, op_seq: u64, core_gen: Uuid) -> ServiceCommand {
    use service_ipc::{EventStreamKind, EventStreamSpec};
    ServiceCommand::SubscribeEvents(SubscribeEventsCommand {
        operation_id: op_id,
        op_seq,
        core_generation: core_gen,
        streams: vec![
            EventStreamSpec {
                kind: EventStreamKind::Traffic,
                level: None,
            },
            EventStreamSpec {
                kind: EventStreamKind::Memory,
                level: None,
            },
            EventStreamSpec {
                kind: EventStreamKind::Logs,
                level: Some(service_ipc::LogLevel::Info),
            },
        ],
    })
}

pub fn unsubscribe_cmd(op_id: Uuid, op_seq: u64, stream_id: Uuid) -> ServiceCommand {
    ServiceCommand::UnsubscribeEvents(UnsubscribeEventsCommand {
        operation_id: op_id,
        op_seq,
        stream_id,
    })
}

pub fn process_is_running(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: OpenProcess with limited query access returns an owned handle or null (checked); code
    // points to a valid stack u32 and CloseHandle closes h exactly once before return.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        ok != 0 && code == 259
    }
}

impl PipeTestClient {
    pub async fn wait_for_event<F>(
        &mut self,
        timeout_dur: Duration,
        mut pred: F,
    ) -> Option<EventEnvelope>
    where
        F: FnMut(&EventEnvelope) -> bool,
    {
        for list in [&mut self.events as &mut Vec<EventEnvelope>, &mut Vec::new()] {
            let _ = list;
        }
        if let Some(pos) = self.events.iter().position(&mut pred) {
            return self.events.remove(pos).into();
        }
        let mut idx = 0;
        while idx < self.pending.len() {
            let is_match = matches!(self.pending.get(idx), Some(ServerFrame::Event(e)) if pred(e));
            if is_match && let Some(ServerFrame::Event(e)) = self.pending.remove(idx) {
                return Some(e);
            }
            idx += 1;
        }
        let deadline = Instant::now() + timeout_dur;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let frame = self.read_frame(remaining).await?;
            match frame {
                ServerFrame::Event(e) if pred(&e) => return Some(e),
                ServerFrame::Event(e) => self.events.push(e),
                other => self.pending.push_back(other),
            }
        }
        None
    }

    pub fn pending_push(&mut self, f: ServerFrame) {
        self.pending.push_back(f);
    }
}
