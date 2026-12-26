use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_api::{
    ConnectionsResponse, LocalTransport, ProxiesResponse, RulesResponse, StreamOptions,
};
use core_manager::settings::{AppSettings, SettingsStore};
use core_manager::supervisor::{
    CandidateInput, CoreRuntimeEvent, CoreRuntimeEventKind, CoreState, CoreStatus, DelayOutcome,
    SelectionOutcome,
};
use core_manager::{AppPaths, SupervisorError};
use gpui_proxy_platform::autolaunch::{AutoLaunchBackend, RunValueEntry};
use gpui_proxy_platform::deeplink::{DeepLinkBackend, DeepLinkValue};
use gpui_proxy_platform::sysproxy::{ProxyBackend, ProxyKey, ProxySnapshot, RegistryValue};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::backend::{BoxFut, CoreBackend};
use crate::*;

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn websocket_handshake_sha1_base64_matches_rfc6455_vector() {
    let accept = base64_encode(&sha1_digest(
        b"dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
    ));
    assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

pub(crate) enum WsControl {
    Text(String),
    CloseNow,
}

struct WsConnRecord {
    uri: String,
    tx: mpsc::UnboundedSender<WsControl>,
}

#[derive(Default)]
struct WsServerShared {
    accepted: usize,
    closed: usize,
    handshakes: Vec<String>,
    conns: Vec<WsConnRecord>,
}

pub(crate) struct WsTestServer {
    pub(crate) port: u16,
    shared: Arc<Mutex<WsServerShared>>,
    task: tokio::task::JoinHandle<()>,
}

impl WsTestServer {
    pub(crate) async fn spawn(secret: &str, reject_auth: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Mutex::new(WsServerShared::default()));
        let state = Arc::clone(&shared);
        let expected_secret = secret.to_string();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state);
                let secret_clone = expected_secret.clone();
                tokio::spawn(async move {
                    handle_ws_client(stream, secret_clone, reject_auth, st).await;
                });
            }
        });
        Self { port, shared, task }
    }

    pub(crate) fn conns_for(&self, path_prefix: &str) -> Vec<mpsc::UnboundedSender<WsControl>> {
        self.shared
            .lock()
            .unwrap()
            .conns
            .iter()
            .filter(|c| c.uri.starts_with(path_prefix))
            .map(|c| c.tx.clone())
            .collect()
    }

    fn accepted_count(&self) -> usize {
        self.shared.lock().unwrap().accepted
    }

    fn closed_count(&self) -> usize {
        self.shared.lock().unwrap().closed
    }
}

impl Drop for WsTestServer {
    fn drop(&mut self) {
        self.task.abort();
        let conns: Vec<_> = self
            .shared
            .lock()
            .unwrap()
            .conns
            .iter()
            .map(|c| c.tx.clone())
            .collect();
        for tx in conns {
            let _ = tx.send(WsControl::CloseNow);
        }
    }
}

async fn handle_ws_client(
    stream: TcpStream,
    expected_secret: String,
    reject_auth: bool,
    shared: Arc<Mutex<WsServerShared>>,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), reader.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if buf.len() > 16 * 1024 {
                    return;
                }
            }
            _ => return,
        }
    }
    let req_text = String::from_utf8_lossy(&buf).to_string();
    let mut lines = req_text.lines();
    let first_line = lines.next().unwrap_or("").to_string();
    let uri = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let mut key = String::new();
    let mut auth = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("sec-websocket-key") {
                key = value.trim().to_string();
            } else if name.eq_ignore_ascii_case("authorization") {
                auth = value.trim().to_string();
            }
        }
    }
    if reject_auth || auth != format!("Bearer {expected_secret}") {
        let _ = writer
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = writer.shutdown().await;
        return;
    }
    let accept = base64_encode(&sha1_digest(
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    ));
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if writer.write_all(resp.as_bytes()).await.is_err() {
        return;
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<WsControl>();
    {
        let mut g = shared.lock().unwrap();
        g.accepted += 1;
        g.handshakes.push(uri.clone());
        g.conns.push(WsConnRecord { uri, tx });
    }

    let mut read_buf = [0u8; 1024];
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Some(WsControl::Text(text)) => {
                        let payload = text.as_bytes();
                        let mut frame = Vec::with_capacity(payload.len() + 10);
                        frame.push(0x81);
                        if payload.len() < 126 {
                            frame.push(payload.len() as u8);
                        } else if payload.len() <= u16::MAX as usize {
                            frame.push(126);
                            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                        } else {
                            frame.push(127);
                            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
                        }
                        frame.extend_from_slice(payload);
                        if writer.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                    Some(WsControl::CloseNow) | None => break,
                }
            }
            read = reader.read(&mut read_buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
    let _ = writer.shutdown().await;
    shared.lock().unwrap().closed += 1;
}

pub(crate) async fn ws_send(tx: &mpsc::UnboundedSender<WsControl>, text: String) {
    tx.send(WsControl::Text(text)).unwrap();
}

async fn wait_for<F: Fn() -> bool>(desc: &str, timeout: Duration, pred: F) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {desc}");
}

async fn assert_condition_never<F: Fn() -> bool>(desc: &str, window: Duration, pred: F) {
    let deadline = tokio::time::Instant::now() + window;
    while tokio::time::Instant::now() < deadline {
        assert!(!pred(), "condition became true during window: {desc}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!pred(), "condition became true at window end: {desc}");
}

#[derive(Clone)]
struct MemSysproxy {
    current: Arc<Mutex<ProxySnapshot>>,
}

impl ProxyBackend for MemSysproxy {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        Ok(self.current.lock().unwrap().clone())
    }

    fn write_value(&mut self, key: ProxyKey, value: &Option<RegistryValue>) -> anyhow::Result<()> {
        self.current.lock().unwrap().set(key, value.clone());
        Ok(())
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Default)]
struct MockAutoLaunch {
    inner: Arc<Mutex<MockAutoLaunchState>>,
}

#[derive(Default)]
struct MockAutoLaunchState {
    entries: HashMap<String, RunValueEntry>,
    fail_writes: bool,
    writes: usize,
}

impl AutoLaunchRestoreBackend for MockAutoLaunch {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected auto-launch restore failure");
        }
        g.entries.insert(value_name.to_string(), entry.clone());
        Ok(())
    }
}

impl AutoLaunchBackend for MockAutoLaunch {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        Ok(self.inner.lock().unwrap().entries.get(value_name).cloned())
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected auto-launch write failure");
        }
        g.writes += 1;
        g.entries.insert(
            value_name.to_string(),
            RunValueEntry {
                reg_type: 1,
                data: data.to_string(),
            },
        );
        Ok(())
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected auto-launch delete failure");
        }
        g.writes += 1;
        g.entries.remove(value_name);
        Ok(())
    }
}

#[derive(Clone, Default)]
struct MockDeepLink {
    inner: Arc<Mutex<MockDeepLinkState>>,
}

#[derive(Default)]
struct MockDeepLinkState {
    values: HashMap<(String, String), DeepLinkValue>,
    fail_writes: bool,
}

impl DeepLinkBackend for MockDeepLink {
    fn read_value(
        &mut self,
        subkey: &str,
        value_name: &str,
    ) -> anyhow::Result<Option<DeepLinkValue>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .values
            .get(&(subkey.to_string(), value_name.to_string()))
            .cloned())
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected deep-link write failure");
        }
        g.values.insert(
            (subkey.to_string(), value_name.to_string()),
            DeepLinkValue {
                reg_type: 1,
                data: data.to_string(),
            },
        );
        Ok(())
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_writes {
            anyhow::bail!("injected deep-link delete failure");
        }
        g.values
            .remove(&(subkey.to_string(), value_name.to_string()));
        Ok(())
    }

    fn delete_key_if_empty(&mut self, _subkey: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

struct P2CoreShared {
    status: CoreStatus,
    event_tx: async_channel::Sender<CoreRuntimeEvent>,
    event_rx: async_channel::Receiver<CoreRuntimeEvent>,
    connections: ConnectionsResponse,
    rules: RulesResponse,
    conn_calls: usize,
    conn_gate: Option<Arc<ConnGate>>,
    rule_calls: usize,
    delay_calls: usize,
    closed_ids: Vec<String>,
    close_all_calls: usize,
    conn_delay_ms: u64,
    close_delay_ms: u64,
    fail_connections: Option<String>,
    fail_rules: Option<String>,
    fail_close: bool,
    apply_fail: bool,
    ws_port: Option<u16>,
}

struct ConnGate {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl ConnGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }

    async fn wait_started(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.started.notified())
            .await
            .expect("connection poll started");
    }

    fn release(&self) {
        self.release.notify_one();
    }
}

#[derive(Clone)]
struct P2Core {
    shared: Arc<Mutex<P2CoreShared>>,
}

impl P2Core {
    fn new(gen_id: Uuid, running: bool) -> Self {
        let (event_tx, event_rx) = async_channel::bounded(256);
        let mut status = CoreStatus {
            mixed_port: Some(7890),
            controller_port: Some(19090),
            version: Some("mock-p2".to_string()),
            pid: Some(1234),
            ..CoreStatus::default()
        };
        if running {
            status.state = CoreState::Running {
                core_generation: gen_id.to_string(),
            };
            status.desired_running = true;
        }
        Self {
            shared: Arc::new(Mutex::new(P2CoreShared {
                status,
                event_tx,
                event_rx,
                connections: ConnectionsResponse {
                    download_total: 100,
                    upload_total: 50,
                    connections: vec![sample_conn("c1")],
                    extra: Default::default(),
                },
                rules: sample_rules(5),
                conn_calls: 0,
                conn_gate: None,
                rule_calls: 0,
                delay_calls: 0,
                closed_ids: Vec::new(),
                close_all_calls: 0,
                conn_delay_ms: 0,
                close_delay_ms: 0,
                fail_connections: None,
                fail_rules: None,
                fail_close: false,
                apply_fail: false,
                ws_port: None,
            })),
        }
    }

    fn gen_uuid(&self) -> Uuid {
        match &self.shared.lock().unwrap().status.state {
            CoreState::Running { core_generation } => Uuid::parse_str(core_generation).unwrap(),
            _ => Uuid::nil(),
        }
    }

    fn set_running(&self, gen_id: Uuid, emit_event: bool) {
        let (tx, old_gen) = {
            let mut g = self.shared.lock().unwrap();
            let old = match &g.status.state {
                CoreState::Running { core_generation } => Uuid::parse_str(core_generation).ok(),
                _ => None,
            };
            g.status.state = CoreState::Running {
                core_generation: gen_id.to_string(),
            };
            g.status.last_core_generation = Some(gen_id.to_string());
            g.status.desired_running = true;
            (g.event_tx.clone(), old)
        };
        if emit_event {
            if let Some(old) = old_gen.filter(|o| *o != gen_id) {
                let _ = tx.try_send(CoreRuntimeEvent {
                    core_generation: old,
                    kind: CoreRuntimeEventKind::Stopped,
                });
            }
            let _ = tx.try_send(CoreRuntimeEvent {
                core_generation: gen_id,
                kind: CoreRuntimeEventKind::StateChanged(CoreState::Running {
                    core_generation: gen_id.to_string(),
                }),
            });
        }
    }

    fn set_stopped(&self) {
        let (tx, old_gen) = {
            let mut g = self.shared.lock().unwrap();
            let old = match &g.status.state {
                CoreState::Running { core_generation } => {
                    Uuid::parse_str(core_generation).unwrap_or_else(|_| Uuid::nil())
                }
                _ => Uuid::nil(),
            };
            g.status.state = CoreState::Stopped;
            g.status.desired_running = false;
            g.status.pid = None;
            (g.event_tx.clone(), old)
        };
        if !old_gen.is_nil() {
            let _ = tx.try_send(CoreRuntimeEvent {
                core_generation: old_gen,
                kind: CoreRuntimeEventKind::Stopped,
            });
        }
    }

    fn connections_response_with_count(count: usize) -> ConnectionsResponse {
        let items = (0..count)
            .map(|i| sample_conn(&format!("conn-{i:04}")))
            .collect();
        ConnectionsResponse {
            download_total: 10_000,
            upload_total: 5_000,
            connections: items,
            extra: Default::default(),
        }
    }
}

fn sample_conn(id: &str) -> core_api::ConnectionInfo {
    serde_json::from_value(json!({
        "id": id,
        "metadata": {
            "network": "tcp",
            "type": "HTTP",
            "sourceIP": "127.0.0.1",
            "destinationIP": "127.0.0.1",
            "destinationPort": "8080",
            "host": format!("{id}.example.test"),
            "process": "browser.exe"
        },
        "upload": 123,
        "download": 456,
        "start": "2026-12-24T00:00:00Z",
        "chains": ["NodeA", "Proxy"],
        "rule": "Match",
        "rulePayload": ""
    }))
    .unwrap()
}

fn sample_rules(count: usize) -> RulesResponse {
    let rules = (0..count)
        .map(|i| core_api::RuleInfo {
            rule_type: "DomainSuffix".to_string(),
            payload: format!("domain-{i}.example"),
            proxy: "Proxy".to_string(),
            index: Some(i as u64),
            size: None,
            extra: Default::default(),
        })
        .collect();
    RulesResponse { rules }
}

impl CoreBackend for P2Core {
    fn status(&self) -> CoreStatus {
        self.shared.lock().unwrap().status.clone()
    }

    fn events(&self) -> async_channel::Receiver<CoreRuntimeEvent> {
        self.shared.lock().unwrap().event_rx.clone()
    }

    fn start<'a>(
        &'a self,
        _input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            self.set_running(Uuid::new_v4(), true);
            Ok(self.status())
        })
    }

    fn apply<'a>(
        &'a self,
        _input: CandidateInput,
    ) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            if self.shared.lock().unwrap().apply_fail {
                return Err(SupervisorError::Cancelled);
            }
            Ok(self.status())
        })
    }

    fn restart<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            self.set_running(Uuid::new_v4(), true);
            Ok(self.status())
        })
    }

    fn recover<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move { Ok(self.status()) })
    }

    fn stop<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            self.set_stopped();
            Ok(self.status())
        })
    }

    fn shutdown<'a>(&'a self) -> BoxFut<'a, Result<CoreStatus, SupervisorError>> {
        Box::pin(async move {
            let mut g = self.shared.lock().unwrap();
            g.status.state = CoreState::Stopped;
            g.status.desired_running = false;
            Ok(g.status.clone())
        })
    }

    fn switch_node<'a>(
        &'a self,
        _group: &'a str,
        _node: &'a str,
    ) -> BoxFut<'a, Result<SelectionOutcome, SupervisorError>> {
        Box::pin(async { Err(SupervisorError::Cancelled) })
    }

    fn delay_test<'a>(
        &'a self,
        _name: &'a str,
        _test_url: &'a str,
        _timeout_ms: u32,
    ) -> BoxFut<'a, Result<DelayOutcome, SupervisorError>> {
        self.shared.lock().unwrap().delay_calls += 1;
        Box::pin(async { Err(SupervisorError::Cancelled) })
    }

    fn group_delay_test<'a>(
        &'a self,
        _group: &'a str,
        _url: &'a str,
        _timeout_ms: u32,
    ) -> BoxFut<'a, Result<BTreeMap<String, u32>, SupervisorError>> {
        self.shared.lock().unwrap().delay_calls += 1;
        Box::pin(async { Err(SupervisorError::Cancelled) })
    }

    fn proxies<'a>(&'a self) -> BoxFut<'a, Result<ProxiesResponse, AppError>> {
        Box::pin(async {
            Ok(ProxiesResponse {
                proxies: BTreeMap::new(),
            })
        })
    }

    fn connections<'a>(&'a self) -> BoxFut<'a, Result<ConnectionsResponse, AppError>> {
        Box::pin(async move {
            let (delay_ms, gate, fail, snapshot) = {
                let mut g = self.shared.lock().unwrap();
                g.conn_calls += 1;
                (
                    g.conn_delay_ms,
                    g.conn_gate.take(),
                    g.fail_connections.clone(),
                    g.connections.clone(),
                )
            };
            if let Some(gate) = gate {
                gate.started.notify_one();
                gate.release.notified().await;
            } else if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            if let Some(msg) = fail {
                return Err(AppError::new(AppErrorKind::CoreQueryFailed, msg));
            }
            Ok(snapshot)
        })
    }

    fn rules<'a>(&'a self) -> BoxFut<'a, Result<RulesResponse, AppError>> {
        Box::pin(async move {
            let (fail, snapshot) = {
                let mut g = self.shared.lock().unwrap();
                g.rule_calls += 1;
                (g.fail_rules.clone(), g.rules.clone())
            };
            if let Some(msg) = fail {
                return Err(AppError::new(AppErrorKind::CoreQueryFailed, msg));
            }
            Ok(snapshot)
        })
    }

    fn close_connection<'a>(&'a self, id: &'a str) -> BoxFut<'a, Result<(), AppError>> {
        let id_owned = id.to_string();
        Box::pin(async move {
            let delay = {
                let mut g = self.shared.lock().unwrap();
                g.closed_ids.push(id_owned);
                g.close_delay_ms
            };
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if self.shared.lock().unwrap().fail_close {
                return Err(AppError::new(
                    AppErrorKind::ConnectionCloseFailed,
                    "injected close failure",
                ));
            }
            Ok(())
        })
    }

    fn close_all_connections<'a>(&'a self) -> BoxFut<'a, Result<(), AppError>> {
        Box::pin(async move {
            let (delay, fail) = {
                let mut g = self.shared.lock().unwrap();
                g.close_all_calls += 1;
                (g.close_delay_ms, g.fail_close)
            };
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if fail {
                return Err(AppError::new(
                    AppErrorKind::ConnectionCloseFailed,
                    "injected close-all failure",
                ));
            }
            Ok(())
        })
    }

    fn realtime_transport(&self) -> Result<LocalTransport, AppError> {
        let g = self.shared.lock().unwrap();
        let port = g.ws_port.ok_or_else(|| {
            AppError::new(AppErrorKind::CoreNotRunning, "no realtime port configured")
        })?;
        let CoreState::Running { core_generation } = &g.status.state else {
            return Err(AppError::new(AppErrorKind::CoreNotRunning, "core stopped"));
        };
        let gen_uuid = Uuid::parse_str(core_generation).unwrap();
        LocalTransport::new(port, P2_SECRET)
            .map(|t| t.with_core_generation(gen_uuid))
            .map_err(|e| AppError::from_api(AppErrorKind::CoreLifecycle, &e, P2_SECRET))
    }
}

struct SubHttpState {
    hits: usize,
    in_flight: usize,
    max_in_flight: usize,
    delay_ms: u64,
    fail_status: Option<u16>,
}

struct SubHttpServer {
    port: u16,
    state: Arc<Mutex<SubHttpState>>,
    task: tokio::task::JoinHandle<()>,
}

impl SubHttpServer {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(SubHttpState {
            hits: 0,
            in_flight: 0,
            max_in_flight: 0,
            delay_ms: 0,
            fail_status: None,
        }));
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let s = Arc::clone(&st);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let (hit_idx, delay_ms, fail_status) = {
                        let mut g = s.lock().unwrap();
                        g.hits += 1;
                        g.in_flight += 1;
                        g.max_in_flight = g.max_in_flight.max(g.in_flight);
                        (g.hits, g.delay_ms, g.fail_status)
                    };
                    struct Guard(Arc<Mutex<SubHttpState>>);
                    impl Drop for Guard {
                        fn drop(&mut self) {
                            let mut g = self.0.lock().unwrap();
                            g.in_flight = g.in_flight.saturating_sub(1);
                        }
                    }
                    let _guard = Guard(Arc::clone(&s));

                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let (status, body) = match fail_status {
                        Some(code) => (code, "upstream subscription failure".to_string()),
                        None => (
                            200,
                            format!(
                                "proxies:\n  - {{name: AutoNode{hit_idx}, type: direct}}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [AutoNode{hit_idx}, DIRECT]\nrules:\n  - MATCH,Proxy\n"
                            ),
                        ),
                    };
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/yaml\r\nprofile-update-interval: 12\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { port, state, task }
    }

    fn url(&self, token: &str) -> String {
        format!("http://127.0.0.1:{}/sub?token={}", self.port, token)
    }

    fn hits(&self) -> usize {
        self.state.lock().unwrap().hits
    }

    fn max_in_flight(&self) -> usize {
        self.state.lock().unwrap().max_in_flight
    }

    fn set_delay(&self, ms: u64) {
        self.state.lock().unwrap().delay_ms = ms;
    }
}

impl Drop for SubHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct P2Env {
    _temp: tempfile::TempDir,
    paths: AppPaths,
    core: P2Core,
    sysproxy: MemSysproxy,
    auto_launch: MockAutoLaunch,
    deep_link: MockDeepLink,
    factory_paths: Arc<Mutex<Vec<PathBuf>>>,
    fail_settings_save: Arc<AtomicBool>,
}

fn run_rt<F, Fut>(f: F)
where
    F: FnOnce(RuntimeHandle) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let rt = AppRuntime::new(4).unwrap();
    let rt_handle = rt.handle();
    let inner_handle = rt_handle.clone();
    rt_handle.tokio_handle().block_on(async move {
        tokio::time::timeout(Duration::from_secs(30), f(inner_handle))
            .await
            .expect("P2 test timed out after 30s");
    });
}

const P2_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

impl P2Env {
    fn new(core_running: bool) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(temp.path().join("home"));
        let settings = AppSettings {
            controller_secret: P2_SECRET.to_string(),
            ..Default::default()
        };
        SettingsStore::from_paths(paths.clone())
            .save(&settings)
            .unwrap();
        std::fs::create_dir_all(paths.root().join("core-bin")).unwrap();
        let dummy_core = paths.root().join("core-bin").join("mihomo.exe");
        std::fs::write(&dummy_core, b"MZ-placeholder").unwrap();

        let gen_id = Uuid::new_v4();
        let core = P2Core::new(gen_id, core_running);
        let sysproxy = MemSysproxy {
            current: Arc::new(Mutex::new(ProxySnapshot {
                proxy_enable: Some(RegistryValue::Dword(0)),
                proxy_server: None,
                proxy_override: None,
            })),
        };
        Self {
            _temp: temp,
            paths,
            core,
            sysproxy,
            auto_launch: MockAutoLaunch::default(),
            deep_link: MockDeepLink::default(),
            factory_paths: Arc::new(Mutex::new(Vec::new())),
            fail_settings_save: Arc::new(AtomicBool::new(false)),
        }
    }

    fn options(&self) -> AppActorOptions {
        let core = self.core.clone();
        let paths_record = Arc::clone(&self.factory_paths);
        let mut opts = AppActorOptions::default()
            .with_paths(self.paths.clone())
            .with_core_path(self.paths.root().join("core-bin").join("mihomo.exe"))
            .with_sysproxy_backend(self.sysproxy.clone())
            .with_exact_auto_launch_backend(self.auto_launch.clone())
            .with_deep_link_backend(self.deep_link.clone())
            .with_platform_exe_path(r"C:\Program Files\gpui proxy\gpui-proxy.exe");
        opts.connection_poll_interval = Duration::from_millis(40);
        opts.log_flush_interval = Duration::from_millis(40);
        opts.auto_refresh_initial_delay = Duration::from_secs(30);
        opts.fail_next_settings_save = self.fail_settings_save.clone();
        opts.download_options.allow_private_addresses = true;
        opts.core_factory = Some(Arc::new(move |_paths, _settings, sup_opts| {
            paths_record
                .lock()
                .unwrap()
                .push(sup_opts.core_path.clone());
            Ok(Box::new(core.clone()) as Box<dyn CoreBackend>)
        }));
        opts
    }

    async fn spawn_with(
        &self,
        rt: &RuntimeHandle,
        mutate: impl FnOnce(&mut AppActorOptions),
    ) -> AppActorHandle {
        let mut opts = self.options();
        mutate(&mut opts);
        AppActor::spawn(rt, opts).unwrap()
    }

    fn profiles_file(&self) -> subscription::profile::ProfilesFile {
        subscription::profile::ProfileStore::new(self.paths.root())
            .load_profiles()
            .unwrap()
    }
}

fn backdate_last_updated(paths: &AppPaths, profile_id: &str, unix_secs: i64) {
    let path = paths.profiles_json();
    let raw = std::fs::read(&path).unwrap();
    let mut value: Value = serde_json::from_slice(&raw).unwrap();
    for p in value["profiles"].as_array_mut().unwrap() {
        if p["id"].as_str() == Some(profile_id) {
            p["last_updated_at"] = json!(unix_secs);
        }
    }
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    std::fs::write(&path, bytes).unwrap();
}

#[test]
fn visibility_gates_connection_polling_and_bounds_and_close() {
    run_rt(|rt| async move {
        let env = P2Env::new(true);
        {
            let mut g = env.core.shared.lock().unwrap();
            g.connections = P2Core::connections_response_with_count(12);
            g.rules = sample_rules(7);
        }
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.max_connections_snapshot = 5;
                opts.max_rules_snapshot = 3;
            })
            .await;

        assert_condition_never(
            "no polling while both hidden",
            Duration::from_millis(150),
            || {
                env.core.shared.lock().unwrap().conn_calls > 0
                    || handle.snapshot().visibility.connection_polling
            },
        )
        .await;

        handle.set_connections_page_visible(true).await.unwrap();
        assert_condition_never(
            "page visible alone must not poll while window hidden",
            Duration::from_millis(150),
            || {
                env.core.shared.lock().unwrap().conn_calls > 0
                    || handle.snapshot().visibility.connection_polling
            },
        )
        .await;

        let v = handle.set_window_visible(true).await.unwrap();
        assert!(v.connection_polling && v.window_visible && v.connections_page_visible);
        wait_for("three connection polls", Duration::from_secs(2), || {
            handle.snapshot().visibility.polls_completed >= 3
        })
        .await;

        let snap = handle.snapshot();
        assert_eq!(snap.connections.connections.len(), 5);
        assert_eq!(snap.connections.total_count, 12);
        assert!(snap.connections.truncated);
        assert_eq!(snap.connections.core_generation, snap.core.core_generation);
        assert_eq!(
            snap.connections.connections[0].target_display(),
            "conn-0000.example.test:8080"
        );

        let rules = handle.refresh_rules().await.unwrap();
        assert_eq!(rules.rules.len(), 3);
        assert_eq!(rules.total_count, 7);
        assert!(rules.truncated);
        assert!(rules.op_seq > 0);

        let fetched = handle.refresh_connections().await.unwrap();
        assert_eq!(fetched.connections.len(), 5);
        assert!(fetched.op_seq > 0);

        let closed = handle.close_connection("conn-0003").await.unwrap();
        assert_eq!(closed.id.as_deref(), Some("conn-0003"));
        assert!(closed.applied_to_current);
        assert_eq!(closed.core_generation, snap.core.core_generation.unwrap());
        assert!(
            env.core
                .shared
                .lock()
                .unwrap()
                .closed_ids
                .contains(&"conn-0003".to_string())
        );

        env.core.shared.lock().unwrap().fail_close = true;
        let err = handle.close_connection("conn-0001").await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::ConnectionCloseFailed);
        env.core.shared.lock().unwrap().fail_close = false;
        assert!(
            handle
                .close_all_connections()
                .await
                .unwrap()
                .applied_to_current
        );

        let v = handle.set_window_visible(false).await.unwrap();
        assert!(
            !v.connection_polling,
            "must stop polling immediately when window hidden"
        );
        let calls_hidden = env.core.shared.lock().unwrap().conn_calls;
        let polls_hidden = v.polls_completed;
        assert_condition_never(
            "no polls while window hidden",
            Duration::from_millis(180),
            || {
                env.core.shared.lock().unwrap().conn_calls != calls_hidden
                    || handle.snapshot().visibility.polls_completed != polls_hidden
            },
        )
        .await;

        handle.set_window_visible(true).await.unwrap();
        wait_for(
            "polling resumes on window show",
            Duration::from_secs(1),
            || handle.snapshot().visibility.polls_completed > polls_hidden,
        )
        .await;
        handle.set_connections_page_visible(false).await.unwrap();
        let calls_page_hidden = env.core.shared.lock().unwrap().conn_calls;
        assert_condition_never(
            "no polls while page hidden",
            Duration::from_millis(150),
            || env.core.shared.lock().unwrap().conn_calls != calls_page_hidden,
        )
        .await;

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn in_flight_query_and_close_results_are_generation_safe() {
    run_rt(|rt| async move {
        let env = P2Env::new(true);
        env.core.shared.lock().unwrap().conn_delay_ms = 250;
        let handle = env.spawn_with(&rt, |_| {}).await;
        let old_gen = env.core.gen_uuid();

        let h2 = handle.clone();
        let fetch = tokio::spawn(async move { h2.refresh_connections().await });
        wait_for("connection query started", Duration::from_secs(1), || {
            env.core.shared.lock().unwrap().conn_calls >= 1
        })
        .await;
        let gen_during_query = Uuid::new_v4();
        env.core.set_running(gen_during_query, true);
        let result = fetch.await.unwrap().unwrap();
        assert_eq!(
            result.core_generation.as_deref(),
            Some(old_gen.to_string().as_str())
        );

        env.core.shared.lock().unwrap().close_delay_ms = 200;
        let h3 = handle.clone();
        let close_task = tokio::spawn(async move { h3.close_connection("conn-0000").await });
        wait_for("connection close started", Duration::from_secs(2), || {
            !env.core.shared.lock().unwrap().closed_ids.is_empty()
        })
        .await;
        let newest_gen = Uuid::new_v4();
        env.core.set_running(newest_gen, true);
        let close_res = close_task.await.unwrap().unwrap();
        assert!(!close_res.applied_to_current);
        assert_eq!(close_res.core_generation, gen_during_query.to_string());

        wait_for(
            "actor observes newest generation",
            Duration::from_secs(2),
            || {
                handle.snapshot().core.core_generation.as_deref()
                    == Some(newest_gen.to_string().as_str())
            },
        )
        .await;
        let conn_snap_gen = handle.snapshot().connections.core_generation.clone();
        assert_ne!(conn_snap_gen.as_deref(), Some(old_gen.to_string().as_str()));
        assert!(
            conn_snap_gen.is_none()
                || conn_snap_gen.as_deref() == Some(newest_gen.to_string().as_str())
        );
        handle.shutdown().await.unwrap();
    });
}

#[test]
fn streams_coalesce_bound_logs_and_account_drops() {
    run_rt(|rt| async move {
        let env = P2Env::new(true);
        let ws = WsTestServer::spawn(P2_SECRET, false).await;
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.stream_options = StreamOptions::default().with_channel_capacity(4096);
            })
            .await;
        assert_eq!(handle.logs_snapshot().capacity, MAX_LOG_ENTRIES);

        let traffic_summary = handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        assert_eq!(traffic_summary.status, StreamConnectionStatus::Connected);
        let traffic_watch = handle.subscribe_traffic();
        wait_for(
            "server registered /traffic connection",
            Duration::from_secs(3),
            || ws.conns_for("/traffic").len() == 1,
        )
        .await;
        let t_conns = ws.conns_for("/traffic");
        let t_tx = &t_conns[0];
        for i in 0..80u32 {
            ws_send(t_tx, format!("{{\"up\": {i}, \"down\": {}}}", i * 2)).await;
            let expected_up = i as f64;
            wait_for(
                "traffic pump recorded frame sample",
                Duration::from_secs(3),
                || {
                    handle
                        .traffic_snapshot()
                        .samples
                        .last()
                        .is_some_and(|sample| sample.0 == expected_up)
                },
            )
            .await;
        }
        wait_for("traffic latest sample 79", Duration::from_secs(3), || {
            handle.traffic_snapshot().up == 79 && handle.traffic_snapshot().samples.len() == 60
        })
        .await;
        let traffic = handle.traffic_snapshot();
        assert_eq!(traffic.status, StreamConnectionStatus::Connected);
        assert_eq!(traffic.samples.len(), TRAFFIC_SAMPLE_CAPACITY);
        assert!(traffic.samples.windows(2).all(|w| w[1].0 >= w[0].0));
        assert_eq!(traffic.samples.last().copied(), Some((79.0, 158.0)));
        let mut tw = traffic_watch;
        assert!(tw.has_changed().unwrap());
        assert_eq!(tw.borrow_and_update().up, 79);

        let mem_summary = handle.start_stream(StreamKind::Memory, None).await.unwrap();
        assert_eq!(mem_summary.status, StreamConnectionStatus::Connected);
        wait_for(
            "server registered /memory connection",
            Duration::from_secs(3),
            || ws.conns_for("/memory").len() == 1,
        )
        .await;
        let m_conns = ws.conns_for("/memory");
        ws_send(
            &m_conns[0],
            "{\"inuse\": 1048576, \"oslimit\": 2097152}".to_string(),
        )
        .await;
        wait_for("memory sample", Duration::from_secs(2), || {
            handle.memory_snapshot().in_use == 1048576
        })
        .await;
        assert_eq!(handle.memory_snapshot().oslimit, 2097152);

        handle
            .start_stream(StreamKind::Logs, Some(LogLevel::Debug))
            .await
            .unwrap();
        wait_for(
            "logs debug handshake recorded",
            Duration::from_secs(3),
            || {
                ws.shared
                    .lock()
                    .unwrap()
                    .handshakes
                    .iter()
                    .any(|u| u.starts_with("/logs") && u.contains("level=debug"))
            },
        )
        .await;
        let l_conns = ws.conns_for("/logs");
        let l_tx = l_conns.last().unwrap();
        ws_send(l_tx, "this is not json{{{".to_string()).await;
        wait_for("invalid frame counted", Duration::from_secs(2), || {
            handle.logs_snapshot().invalid_frames >= 1
        })
        .await;

        for idx in 0..2300u32 {
            ws_send(
                l_tx,
                format!("{{\"type\":\"info\",\"payload\":\"log-entry-{idx}\"}}"),
            )
            .await;
        }
        wait_for("log ring filled to 2000", Duration::from_secs(4), || {
            let s = handle.logs_snapshot();
            s.received_total >= 2300 && s.entries.len() == 2000
        })
        .await;
        let logs = handle.logs_snapshot();
        assert_eq!(logs.entries.len(), 2000);
        assert_eq!(logs.evicted_oldest, 300);
        assert_eq!(logs.dropped_frames, 0);
        assert_eq!(logs.received_total, 2300);
        assert_eq!(
            logs.evicted_oldest + logs.entries.len() as u64,
            logs.received_total
        );
        assert_eq!(
            logs.total_dropped(),
            logs.evicted_oldest + logs.dropped_frames
        );
        assert_eq!(logs.core_generation, handle.snapshot().core.core_generation);
        assert!(logs.entries.windows(2).all(|w| w[1].seq > w[0].seq));
        assert_eq!(logs.entries.last().unwrap().payload, "log-entry-2299");

        wait_for("streams summary mirror", Duration::from_secs(1), || {
            handle.snapshot().streams.logs.status == StreamConnectionStatus::Connected
                && handle.snapshot().streams.traffic.status == StreamConnectionStatus::Connected
        })
        .await;

        handle.clear_logs().await.unwrap();
        assert!(handle.logs_snapshot().entries.is_empty());

        handle.stop_stream(StreamKind::Traffic).await.unwrap();
        handle.stop_stream(StreamKind::Memory).await.unwrap();
        handle.stop_stream(StreamKind::Logs).await.unwrap();
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Disabled
        );
        assert_eq!(
            handle.traffic_snapshot().status,
            StreamConnectionStatus::Disabled
        );
        assert!(handle.traffic_snapshot().samples.is_empty());
        wait_for(
            "client closed ws sockets after stop",
            Duration::from_secs(2),
            || ws.closed_count() >= 3,
        )
        .await;

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn streams_reconnect_and_rebind_on_generation_and_never_fake_success() {
    run_rt(|rt| async move {
        let env = P2Env::new(true);
        let ws = WsTestServer::spawn(P2_SECRET, false).await;
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.stream_options = StreamOptions::default();
            })
            .await;

        handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        wait_for(
            "first /traffic connection registered",
            Duration::from_secs(3),
            || !ws.conns_for("/traffic").is_empty(),
        )
        .await;
        let first_tx = ws.conns_for("/traffic").pop().unwrap();
        ws_send(&first_tx, "{\"up\": 11, \"down\": 22}".to_string()).await;
        wait_for("first traffic sample", Duration::from_secs(2), || {
            handle.traffic_snapshot().up == 11
        })
        .await;

        first_tx.send(WsControl::CloseNow).unwrap();
        drop(first_tx);
        wait_for(
            "stream status reports reconnecting",
            Duration::from_secs(2),
            || {
                matches!(
                    handle.traffic_snapshot().status,
                    StreamConnectionStatus::Reconnecting { .. }
                )
            },
        )
        .await;
        assert_ne!(
            handle.traffic_snapshot().status,
            StreamConnectionStatus::Connected
        );

        wait_for(
            "stream reconnects to ws server",
            Duration::from_secs(5),
            || ws.conns_for("/traffic").len() >= 2,
        )
        .await;
        let second_tx = ws.conns_for("/traffic").pop().unwrap();
        ws_send(&second_tx, "{\"up\": 33, \"down\": 44}".to_string()).await;
        wait_for(
            "post-reconnect traffic sample",
            Duration::from_secs(2),
            || {
                handle.traffic_snapshot().up == 33
                    && handle.traffic_snapshot().status == StreamConnectionStatus::Connected
            },
        )
        .await;

        let closed_before = ws.closed_count();
        let new_gen = Uuid::new_v4();
        env.core.set_running(new_gen, true);
        wait_for(
            "stream rebinds to new core generation",
            Duration::from_secs(3),
            || {
                handle.traffic_snapshot().core_generation.as_deref()
                    == Some(new_gen.to_string().as_str())
                    && handle.traffic_snapshot().status == StreamConnectionStatus::Connected
                    && handle.snapshot().streams.traffic.core_generation.as_deref()
                        == Some(new_gen.to_string().as_str())
            },
        )
        .await;
        assert!(ws.closed_count() > closed_before);

        let unused_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        env.core.shared.lock().unwrap().ws_port = Some(unused_port);
        let err = handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StreamFailed);
        assert!(matches!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Closed { .. }
        ));

        let auth_fail_ws = WsTestServer::spawn(P2_SECRET, true).await;
        env.core.shared.lock().unwrap().ws_port = Some(auth_fail_ws.port);
        let err = handle
            .start_stream(StreamKind::Memory, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StreamFailed);
        assert!(matches!(
            handle.memory_snapshot().status,
            StreamConnectionStatus::Closed { .. }
        ));

        env.core.set_stopped();
        let waiting = handle.start_stream(StreamKind::Logs, None).await.unwrap();
        assert_eq!(waiting.status, StreamConnectionStatus::WaitingForCore);
        assert_ne!(waiting.status, StreamConnectionStatus::Connected);

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn shutdown_stops_active_streams_and_polling_and_cancels_connections() {
    run_rt(|rt| async move {
        let env = P2Env::new(true);
        let ws = WsTestServer::spawn(P2_SECRET, false).await;
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.connection_poll_interval = Duration::from_millis(30);
            })
            .await;

        handle.set_connections_visibility(true, true).await.unwrap();
        handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        handle
            .start_stream(StreamKind::Logs, Some(LogLevel::Info))
            .await
            .unwrap();
        wait_for("logs connection registered", Duration::from_secs(3), || {
            !ws.conns_for("/logs").is_empty()
        })
        .await;
        let l_tx = ws.conns_for("/logs").pop().unwrap();
        ws_send(
            &l_tx,
            "{\"type\":\"info\",\"payload\":\"before-shutdown\"}".to_string(),
        )
        .await;
        wait_for("log before shutdown", Duration::from_secs(2), || {
            !handle.logs_snapshot().entries.is_empty()
                && handle.snapshot().visibility.polls_completed > 0
        })
        .await;

        let report = handle.shutdown().await.unwrap();
        assert!(report.clean_exit, "shutdown must be clean: {report:?}");
        let snap = handle.snapshot();
        assert!(!snap.visibility.connection_polling);
        assert!(!snap.streams.traffic.enabled);
        assert!(!snap.streams.logs.enabled);
        assert_eq!(
            snap.streams.traffic.status,
            StreamConnectionStatus::Cancelled
        );
        assert_eq!(snap.streams.logs.status, StreamConnectionStatus::Cancelled);
        let active_ws = ws.accepted_count();
        wait_for(
            "all ws sockets closed on shutdown",
            Duration::from_secs(3),
            || ws.closed_count() >= active_ws,
        )
        .await;

        let sub = handle.try_submit(AppCommand::FetchRules);
        assert_eq!(
            sub.await.result.unwrap_err().kind,
            AppErrorKind::ShuttingDown
        );
    });
}

#[test]
fn scheduler_uses_persisted_intervals_and_refreshes_due_profile_serially() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        sub_server.set_delay(30);
        let url = sub_server.url("local-scheduler-token");

        let env = P2Env::new(true);
        {
            let handle1 = env.spawn_with(&rt, |_| {}).await;
            let added = handle1
                .add_subscription(url.clone(), Some("Scheduled".to_string()), true)
                .await
                .unwrap();
            assert_eq!(sub_server.hits(), 1);

            let p = handle1
                .set_subscription_interval(&added.profile_id, Some(6))
                .await
                .unwrap();
            assert_eq!(p.interval_hours, Some(6));
            let err = handle1
                .set_subscription_interval(&added.profile_id, Some(0))
                .await
                .unwrap_err();
            assert_eq!(err.kind, AppErrorKind::SettingsInvalid);

            handle1
                .set_subscription_auto_update(&added.profile_id, false)
                .await
                .unwrap();
            assert!(!env.profiles_file().profiles[0].auto_update);
            handle1
                .set_subscription_auto_update(&added.profile_id, true)
                .await
                .unwrap();

            let report = handle1.shutdown().await.unwrap();
            assert!(report.clean_exit);
        }

        let store = subscription::profile::ProfileStore::new(env.paths.root());
        let file = store.load_profiles().unwrap();
        assert_eq!(file.profiles[0].interval_override_hours, Some(6));
        assert_eq!(file.profiles[0].interval_hours, Some(6));
        assert!(file.profiles[0].auto_update);
        let pid = file.profiles[0].id.clone();

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(&env.paths, &pid, now_secs - 7 * 3600);

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(40);
                opts.auto_refresh_tick_interval = Duration::from_millis(60);
            })
            .await;
        assert_eq!(
            handle
                .snapshot()
                .profiles
                .profiles
                .iter()
                .find(|p| p.id == pid)
                .unwrap()
                .interval_hours,
            Some(6)
        );

        wait_for(
            "auto refresh completes once due",
            Duration::from_secs(4),
            || {
                handle.snapshot().auto_update.completed_refreshes >= 1
                    && handle.snapshot().auto_update.running_profile_id.is_none()
            },
        )
        .await;
        let hits_after_first = sub_server.hits();
        assert_eq!(hits_after_first, 2, "initial add + one auto refresh");
        let file = store.load_profiles().unwrap();
        let entry = &file.profiles[0];
        assert!(entry.last_updated_at.unwrap() >= now_secs - 10);
        assert_eq!(
            entry.active_revision.as_deref(),
            handle
                .snapshot()
                .profiles
                .profiles
                .iter()
                .find(|p| p.id == pid)
                .unwrap()
                .active_revision
                .as_deref()
        );
        assert_condition_never(
            "no repeat refresh while interval not elapsed",
            Duration::from_millis(250),
            || sub_server.hits() != hits_after_first,
        )
        .await;
        assert_eq!(
            sub_server.max_in_flight(),
            1,
            "subscription refreshes must never overlap"
        );

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn scheduler_flags_active_revision_commit_failure_and_backoff() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("local-flags-token");
        let env = P2Env::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        let added = handle1
            .add_subscription(url, Some("FlagsSub".to_string()), true)
            .await
            .unwrap();
        let pid = added.profile_id.clone();
        let initial_rev = added.active_revision.clone().unwrap();

        handle1
            .set_subscription_auto_update(&pid, false)
            .await
            .unwrap();
        handle1.shutdown().await.unwrap();

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(&env.paths, &pid, now_secs - 48 * 3600);

        env.core.set_running(Uuid::new_v4(), false);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(30);
                opts.auto_refresh_tick_interval = Duration::from_millis(40);
            })
            .await;

        assert_condition_never(
            "auto_update=false profile must not auto refresh",
            Duration::from_millis(200),
            || sub_server.hits() != 1,
        )
        .await;

        handle
            .update_settings(SettingsPatch {
                auto_update_subscriptions: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();
        handle
            .set_subscription_auto_update(&pid, true)
            .await
            .unwrap();
        wait_for(
            "scheduler tick observed global auto_update disabled",
            Duration::from_secs(2),
            || !handle.snapshot().auto_update.enabled,
        )
        .await;
        assert_condition_never(
            "global auto_update_subscriptions=false must disable scheduler",
            Duration::from_millis(200),
            || sub_server.hits() != 1,
        )
        .await;
        assert!(!handle.snapshot().auto_update.enabled);

        env.core.shared.lock().unwrap().apply_fail = true;
        handle
            .update_settings(SettingsPatch {
                auto_update_subscriptions: Some(true),
                ..Default::default()
            })
            .await
            .unwrap();
        wait_for(
            "auto refresh failure recorded",
            Duration::from_secs(3),
            || handle.snapshot().auto_update.failed_refreshes >= 1,
        )
        .await;

        let hits_after_fail = sub_server.hits();
        assert_eq!(hits_after_fail, 2);
        assert_eq!(
            handle
                .snapshot()
                .profiles
                .active_profile()
                .unwrap()
                .active_revision
                .as_deref(),
            Some(initial_rev.as_str()),
            "active_revision must stay on the old committed revision when candidate commit fails"
        );
        assert!(handle.snapshot().busy.refreshing_profiles.is_empty());
        assert!(handle.snapshot().auto_update.last_error.is_some());

        assert_condition_never(
            "failure backoff must prevent retry storm across ticks",
            Duration::from_millis(120),
            || sub_server.hits() != hits_after_fail,
        )
        .await;

        env.core.shared.lock().unwrap().apply_fail = false;
        wait_for(
            "auto refresh succeeds after failure backoff",
            Duration::from_secs(3),
            || handle.snapshot().auto_update.completed_refreshes >= 1,
        )
        .await;
        let rev_after = handle
            .snapshot()
            .profiles
            .active_profile()
            .unwrap()
            .active_revision
            .clone();
        assert!(rev_after.is_some() && rev_after.as_deref() != Some(initial_rev.as_str()));
        assert_eq!(sub_server.max_in_flight(), 1);

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn duplicate_queued_profile_refreshes_coalesce_and_never_run_concurrently() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("local-coalesce-token");
        let env = P2Env::new(true);
        let handle = env.spawn_with(&rt, |_| {}).await;
        let added = handle
            .add_subscription(url, Some("CoalesceSub".to_string()), true)
            .await
            .unwrap();
        let pid = added.profile_id;
        let base_hits = sub_server.hits();

        env.core.shared.lock().unwrap().close_delay_ms = 300;
        let h_slow = handle.clone();
        let slow_cmd = tokio::spawn(async move { h_slow.close_all_connections().await });
        wait_for(
            "slow close_all command started on actor",
            Duration::from_secs(2),
            || env.core.shared.lock().unwrap().close_all_calls >= 1,
        )
        .await;

        let h_a = handle.clone();
        let pid_a = pid.clone();
        let task_a = tokio::spawn(async move { h_a.refresh_subscription(&pid_a).await });
        let h_b = handle.clone();
        let pid_b = pid.clone();
        let task_b = tokio::spawn(async move { h_b.refresh_subscription(&pid_b).await });
        let raw = handle.try_submit(AppCommand::RefreshSubscription {
            profile_id: pid.clone(),
        });
        let raw_completion = tokio::time::timeout(Duration::from_secs(5), raw)
            .await
            .unwrap();

        let (ra, rb) = tokio::join!(task_a, task_b);
        let ra = ra.unwrap().unwrap();
        let rb = rb.unwrap().unwrap();
        assert_eq!(ra.source_revision, rb.source_revision);
        assert_eq!(
            sub_server.hits(),
            base_hits + 1,
            "queued refreshes for the same profile must coalesce into one download"
        );
        assert_eq!(sub_server.max_in_flight(), 1);
        assert!(matches!(
            raw_completion.result,
            Ok(CommandOutcome::Coalesced { .. }) | Ok(CommandOutcome::SubscriptionRefreshed(_))
        ));
        slow_cmd.await.unwrap().unwrap();
        handle.shutdown().await.unwrap();
    });
}

#[test]
fn auto_launch_custom_core_path_and_deeplink_registration_commands() {
    run_rt(|rt| async move {
        let env = P2Env::new(true);
        let handle = env.spawn_with(&rt, |_| {}).await;

        let auto = handle.set_auto_launch(true).await.unwrap();
        assert!(auto.enabled && auto.matches_current_exe && auto.desired);
        assert!(
            auto.expected_command.starts_with('"') && auto.expected_command.contains("gpui proxy")
        );
        assert!(handle.snapshot().settings.auto_launch);
        let stored = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
        assert!(stored.auto_launch);

        env.auto_launch.inner.lock().unwrap().fail_writes = true;
        let err = handle.set_auto_launch(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::AutoLaunchFailed);
        assert!(
            handle.snapshot().settings.auto_launch,
            "failed registry write must not fake settings update"
        );
        assert_eq!(env.auto_launch.inner.lock().unwrap().entries.len(), 1);
        env.auto_launch.inner.lock().unwrap().fail_writes = false;

        let auto = handle.set_auto_launch(false).await.unwrap();
        assert!(!auto.enabled && !auto.entry_present && !auto.desired);
        assert!(!handle.snapshot().settings.auto_launch);

        let custom_exe = env.paths.root().join("core-bin").join("custom-mihomo.exe");
        std::fs::write(&custom_exe, b"MZ-custom").unwrap();
        let err = handle
            .set_custom_core_path(Some(custom_exe.clone()))
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            AppErrorKind::CoreLifecycle,
            "refuse path change while core running"
        );
        assert!(handle.snapshot().settings.custom_core_path.is_none());

        handle.stop_core().await.unwrap();
        handle
            .set_custom_core_path(Some(custom_exe.clone()))
            .await
            .unwrap();
        let expected_abs = std::path::absolute(&custom_exe).unwrap();
        assert_eq!(
            handle.snapshot().settings.custom_core_path.as_deref(),
            Some(expected_abs.as_path())
        );
        let stored = SettingsStore::from_paths(env.paths.clone()).load().unwrap();
        assert_eq!(
            stored.custom_core_path.as_deref(),
            Some(expected_abs.as_path())
        );
        assert_eq!(
            env.factory_paths.lock().unwrap().last().cloned(),
            Some(expected_abs.clone())
        );

        let missing = env.paths.root().join("missing-core.exe");
        let err = handle
            .set_custom_core_path(Some(missing))
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::CoreNotFound);
        assert_eq!(
            SettingsStore::from_paths(env.paths.clone())
                .load()
                .unwrap()
                .custom_core_path,
            Some(expected_abs.clone())
        );

        handle.set_custom_core_path(None).await.unwrap();
        assert!(handle.snapshot().settings.custom_core_path.is_none());
        let last_factory_path = env.factory_paths.lock().unwrap().last().cloned();
        assert_ne!(last_factory_path, Some(expected_abs));

        let reg = handle.set_deep_link_registration(true).await.unwrap();
        assert!(reg.registered && reg.matches_current_exe);
        assert!(handle.snapshot().deep_link.registered);
        {
            let values = &env.deep_link.inner.lock().unwrap().values;
            let cmd_key = (
                r"Software\Classes\clash\shell\open\command".to_string(),
                "".to_string(),
            );
            let cmd = &values.get(&cmd_key).unwrap().data;
            assert!(cmd.starts_with("\"C:\\Program Files\\gpui proxy\\gpui-proxy.exe\""));
            assert!(cmd.ends_with("\"%1\""));
        }
        env.deep_link.inner.lock().unwrap().fail_writes = true;
        let err = handle.set_deep_link_registration(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::DeepLinkRegistrationFailed);
        env.deep_link.inner.lock().unwrap().fail_writes = false;
        let reg = handle.set_deep_link_registration(false).await.unwrap();
        assert!(!reg.registered);
        assert!(env.deep_link.inner.lock().unwrap().values.is_empty());

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn deep_link_import_requires_confirmation_never_auto_downloads_and_redacts() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let token = "superSecretToken999888";
        let raw_url = sub_server.url(token);
        let encoded: String = url::form_urlencoded::byte_serialize(raw_url.as_bytes()).collect();
        let deep_link = format!("clash://install-config?url={encoded}");

        let env = P2Env::new(false);
        let handle = env.spawn_with(&rt, |_| {}).await;

        let prompt = handle.request_deep_link_import(&deep_link).await.unwrap();
        assert_eq!(
            sub_server.hits(),
            0,
            "deep link receipt must never trigger download"
        );
        assert!(!prompt.url_display.contains(token));
        assert!(prompt.url_display.starts_with("http://127.0.0.1"));
        assert_eq!(
            handle.snapshot().deep_link.pending_import.as_ref(),
            Some(&prompt)
        );
        assert!(!format!("{:?}", handle.snapshot()).contains(token));
        assert!(
            !format!(
                "{:?}",
                AppCommand::RequestDeepLinkImport {
                    deep_link: deep_link.clone()
                }
            )
            .contains(token)
        );
        assert!(
            !format!(
                "{:?}",
                AppCommand::RequestImportUrl {
                    url: raw_url.clone()
                }
            )
            .contains(token)
        );

        for bad in [
            "clash://other?url=https%3A%2F%2Fexample.test%2Fsub".to_string(),
            format!("clash://install-config?url={encoded}&url={encoded}"),
            "clash://install-config?url=https%3A%2F%2Fuser%3Apw%40example.test%2Fsub".to_string(),
            "file:///etc/passwd".to_string(),
        ] {
            let err = handle.request_deep_link_import(&bad).await.unwrap_err();
            assert_eq!(err.kind, AppErrorKind::DeepLinkInvalid);
        }
        for bad_url in ["ftp://example.test/sub", "https://u:p@example.test/s"] {
            let err = handle.request_import_url(bad_url).await.unwrap_err();
            assert_eq!(err.kind, AppErrorKind::DeepLinkInvalid);
        }

        let err = handle
            .confirm_deep_link_import("wrong-request-id", None, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::DeepLinkConfirmationMismatch);
        assert_eq!(sub_server.hits(), 0);

        let added = handle
            .confirm_deep_link_import(&prompt.request_id, Some("FromDeepLink".to_string()), false)
            .await
            .unwrap();
        assert_eq!(sub_server.hits(), 1, "confirmation triggers one download");
        assert_eq!(added.name, "FromDeepLink");
        assert!(handle.snapshot().deep_link.pending_import.is_none());
        assert!(
            handle
                .snapshot()
                .profiles
                .profiles
                .iter()
                .any(|p| p.id == added.profile_id)
        );

        let err = handle
            .confirm_deep_link_import(&prompt.request_id, None, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::DeepLinkConfirmationMismatch);
        assert_eq!(
            sub_server.hits(),
            1,
            "replayed confirmation must not download twice"
        );

        let p2 = handle.request_import_url(&raw_url).await.unwrap();
        handle
            .dismiss_deep_link_import(&p2.request_id)
            .await
            .unwrap();
        assert!(handle.snapshot().deep_link.pending_import.is_none());
        let err = handle
            .confirm_deep_link_import(&p2.request_id, None, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::DeepLinkConfirmationMismatch);
        assert_eq!(sub_server.hits(), 1);

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn delayed_poll_is_cancelled_immediately_on_hide_and_generation_change() {
    run_rt(|rt| async move {
        let env = P2Env::new(true);
        env.core.shared.lock().unwrap().conn_delay_ms = 700;
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.connection_poll_interval = Duration::from_millis(30);
            })
            .await;

        let window_gate = ConnGate::new();
        env.core.shared.lock().unwrap().conn_gate = Some(window_gate.clone());
        handle.set_connections_visibility(true, true).await.unwrap();
        window_gate.wait_started().await;

        let v = handle.set_window_visible(false).await.unwrap();
        assert!(!v.connection_polling);
        assert!(!handle.snapshot().visibility.connection_polling);
        let calls_at_window_hide = env.core.shared.lock().unwrap().conn_calls;
        window_gate.release();
        assert_condition_never(
            "cancelled window poll never publishes after release",
            Duration::from_millis(250),
            || {
                let s = handle.snapshot();
                env.core.shared.lock().unwrap().conn_calls != calls_at_window_hide
                    || s.visibility.polls_completed != 0
                    || !s.connections.connections.is_empty()
                    || s.connections.core_generation.is_some()
            },
        )
        .await;

        let page_gate = ConnGate::new();
        env.core.shared.lock().unwrap().conn_gate = Some(page_gate.clone());
        handle.set_connections_visibility(true, true).await.unwrap();
        page_gate.wait_started().await;

        handle.set_connections_page_visible(false).await.unwrap();
        assert!(!handle.snapshot().visibility.connection_polling);
        let calls_at_page_hide = env.core.shared.lock().unwrap().conn_calls;
        page_gate.release();
        assert_condition_never(
            "cancelled page poll never publishes after release",
            Duration::from_millis(250),
            || {
                env.core.shared.lock().unwrap().conn_calls != calls_at_page_hide
                    || handle.snapshot().visibility.polls_completed != 0
            },
        )
        .await;

        let gen_gate = ConnGate::new();
        env.core.shared.lock().unwrap().conn_gate = Some(gen_gate.clone());
        handle.set_connections_visibility(true, true).await.unwrap();
        gen_gate.wait_started().await;
        let new_gen = Uuid::new_v4();
        env.core.set_running(new_gen, true);
        wait_for(
            "core event handled promptly while poll delayed",
            Duration::from_secs(2),
            || {
                handle.snapshot().core.core_generation.as_deref()
                    == Some(new_gen.to_string().as_str())
            },
        )
        .await;
        handle.set_window_visible(false).await.unwrap();
        let calls_after_gen_hide = env.core.shared.lock().unwrap().conn_calls;
        gen_gate.release();
        assert_condition_never(
            "generation change and hide never publish poll results",
            Duration::from_millis(250),
            || {
                env.core.shared.lock().unwrap().conn_calls != calls_after_gen_hide
                    || handle.snapshot().visibility.polls_completed != 0
                    || !handle.snapshot().connections.connections.is_empty()
            },
        )
        .await;

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn stream_notice_epochs_and_queued_reconnect_notices_never_revive_stopped_stream() {
    run_rt(|rt| async move {
        use crate::streams::{StreamNotice, StreamsRuntime};

        let ws = WsTestServer::spawn(P2_SECRET, false).await;
        let gen_u = Uuid::new_v4();
        let transport = LocalTransport::new(ws.port, P2_SECRET)
            .unwrap()
            .with_core_generation(gen_u);

        let (mut rt_stream, _bus) = StreamsRuntime::new(Duration::from_millis(40));
        rt_stream
            .start_kind(
                StreamKind::Traffic,
                transport.clone(),
                StreamOptions::default(),
                P2_SECRET,
                None,
                true,
            )
            .await
            .unwrap();
        let e1 = rt_stream.current_epoch_for_test(StreamKind::Traffic);
        assert!(e1 > 0);

        let stale_notice = StreamNotice {
            kind: StreamKind::Traffic,
            epoch: e1,
            summary: StreamStateSummary {
                enabled: true,
                status: StreamConnectionStatus::Reconnecting {
                    attempt: 999,
                    error: Some("stale-session".to_string()),
                },
                core_generation: Some(gen_u.to_string()),
                dropped_frames: 0,
                invalid_frames: 0,
            },
        };
        rt_stream.set_enabled_off(StreamKind::Traffic);
        assert_eq!(rt_stream.pending_notice_count_for_test(), 0);
        assert_eq!(
            rt_stream.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Disabled
        );
        assert!(!rt_stream.apply_notice(stale_notice.clone()));
        assert_eq!(
            rt_stream.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Disabled
        );

        rt_stream
            .start_kind(
                StreamKind::Traffic,
                transport.clone(),
                StreamOptions::default(),
                P2_SECRET,
                None,
                true,
            )
            .await
            .unwrap();
        let e2 = rt_stream.current_epoch_for_test(StreamKind::Traffic);
        assert_ne!(e1, e2);
        rt_stream.push_test_notice(stale_notice);
        while let Some(notice) = rt_stream.take_next_notice_for_test() {
            rt_stream.apply_notice(notice);
        }
        assert!(!matches!(
            rt_stream.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Reconnecting { attempt: 999, .. }
                | StreamConnectionStatus::Disabled
        ));
        assert_eq!(rt_stream.traffic_snapshot_for_test().epoch, e2);

        let current_notice = StreamNotice {
            kind: StreamKind::Traffic,
            epoch: e2,
            summary: StreamStateSummary {
                enabled: true,
                status: StreamConnectionStatus::Reconnecting {
                    attempt: 1,
                    error: Some("current-session".to_string()),
                },
                core_generation: Some(gen_u.to_string()),
                dropped_frames: 0,
                invalid_frames: 0,
            },
        };
        assert!(rt_stream.apply_notice(current_notice));
        assert!(matches!(
            rt_stream.summary(StreamKind::Traffic).status,
            StreamConnectionStatus::Reconnecting { attempt: 1, .. }
        ));

        rt_stream.stop_all(StreamConnectionStatus::Disabled);
        assert_eq!(rt_stream.pending_notice_count_for_test(), 0);

        let env = P2Env::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env.spawn_with(&rt, |_| {}).await;
        handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        wait_for(
            "traffic connection before stop registered",
            Duration::from_secs(3),
            || !ws.conns_for("/traffic").is_empty(),
        )
        .await;
        let conns_before_stop = ws.conns_for("/traffic").len();
        let conns = ws.conns_for("/traffic");
        let tx = conns.last().unwrap().clone();
        tx.send(WsControl::CloseNow).unwrap();
        drop(tx);
        wait_for(
            "traffic stream reports reconnecting",
            Duration::from_secs(2),
            || {
                matches!(
                    handle.traffic_snapshot().status,
                    StreamConnectionStatus::Reconnecting { .. }
                )
            },
        )
        .await;
        handle.stop_stream(StreamKind::Traffic).await.unwrap();
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Disabled
        );
        assert_condition_never(
            "stopped stream must not reconnect",
            Duration::from_millis(1400),
            || {
                let snap = handle.snapshot();
                ws.conns_for("/traffic").len() > conns_before_stop
                    || snap.streams.traffic.status != StreamConnectionStatus::Disabled
                    || snap.streams.traffic.enabled
                    || handle.traffic_snapshot().status != StreamConnectionStatus::Disabled
            },
        )
        .await;
        handle.shutdown().await.unwrap();
    });
}

#[test]
fn auto_launch_settings_failure_restores_exact_prior_entry_type_and_data() {
    run_rt(|rt| async move {
        let env = P2Env::new(false);
        let handle = env.spawn_with(&rt, |_| {}).await;
        let key_name = "gpui-proxy".to_string();

        env.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle.set_auto_launch(true).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert!(
            !env.auto_launch
                .inner
                .lock()
                .unwrap()
                .entries
                .contains_key(&key_name)
        );
        assert!(!handle.snapshot().auto_launch.entry_present);
        assert!(!handle.snapshot().settings.auto_launch);

        let stale_sz = RunValueEntry {
            reg_type: 1,
            data: r#""C:\Old App\gpui-proxy-old.exe""#.to_string(),
        };
        env.auto_launch
            .inner
            .lock()
            .unwrap()
            .entries
            .insert(key_name.clone(), stale_sz.clone());
        env.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle.set_auto_launch(true).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert_eq!(
            env.auto_launch.inner.lock().unwrap().entries.get(&key_name),
            Some(&stale_sz)
        );
        assert!(!handle.snapshot().auto_launch.matches_current_exe);
        assert!(!handle.snapshot().settings.auto_launch);

        let non_sz = RunValueEntry {
            reg_type: 2,
            data: r"%LOCALAPPDATA%\old-proxy.exe".to_string(),
        };
        env.auto_launch
            .inner
            .lock()
            .unwrap()
            .entries
            .insert(key_name.clone(), non_sz.clone());
        env.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle.set_auto_launch(true).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert_eq!(
            env.auto_launch.inner.lock().unwrap().entries.get(&key_name),
            Some(&non_sz)
        );

        env.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle.set_auto_launch(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert_eq!(
            env.auto_launch.inner.lock().unwrap().entries.get(&key_name),
            Some(&non_sz)
        );

        let ok = handle.set_auto_launch(false).await.unwrap();
        assert!(!ok.enabled && !ok.entry_present);
        assert!(
            !env.auto_launch
                .inner
                .lock()
                .unwrap()
                .entries
                .contains_key(&key_name)
        );
        handle.shutdown().await.unwrap();

        let env_plain = P2Env::new(false);
        let handle_plain = env_plain
            .spawn_with(&rt, |opts| {
                opts.auto_launch_backend = Some(Box::new(crate::backend::PlainAutoLaunchRestore(
                    Box::new(MockAutoLaunch::default()),
                )));
            })
            .await;
        let _ = handle_plain.set_auto_launch(true).await.unwrap();
        env_plain.fail_settings_save.store(true, Ordering::SeqCst);
        let err = handle_plain.set_auto_launch(false).await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert!(handle_plain.snapshot().auto_launch.enabled);
        assert!(handle_plain.snapshot().auto_launch.matches_current_exe);
        handle_plain.shutdown().await.unwrap();
    });
}

#[test]
fn scheduler_rearms_after_retryable_failed_shutdown_for_due_profile() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("local-rearm-token");
        let env = P2Env::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        let added = handle1
            .add_subscription(url, Some("RearmSub".to_string()), false)
            .await
            .unwrap();
        assert_eq!(sub_server.hits(), 1);
        let report1 = handle1.shutdown().await.unwrap();
        assert!(report1.clean_exit);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(&env.paths, &added.profile_id, now_secs - 48 * 3600);
        env.core.set_running(Uuid::new_v4(), false);

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_secs(30);
                opts.auto_refresh_tick_interval = Duration::from_millis(60);
            })
            .await;
        handle.set_system_proxy(true).await.unwrap();
        {
            let mut external = env.sysproxy.current.lock().unwrap().clone();
            external.proxy_server = Some(RegistryValue::RegSz("10.9.8.7:3128".into()));
            *env.sysproxy.current.lock().unwrap() = external;
        }

        let failed_report = handle.shutdown().await.unwrap();
        assert!(!failed_report.clean_exit && !failed_report.sysproxy_restored);
        assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
        assert_eq!(
            sub_server.hits(),
            1,
            "initial delay had not fired before shutdown"
        );

        wait_for(
            "scheduler rearmed after failed shutdown",
            Duration::from_secs(3),
            || sub_server.hits() >= 2 && handle.snapshot().auto_update.completed_refreshes >= 1,
        )
        .await;
        assert_eq!(handle.snapshot().phase, ActorPhase::Ready);
        assert_eq!(sub_server.max_in_flight(), 1);
        assert!(handle.snapshot().auto_update.running_profile_id.is_none());

        let forced = handle.force_shutdown().await.unwrap();
        assert!(forced.clean_exit || handle.snapshot().phase == ActorPhase::Stopped);
    });
}

#[test]
fn background_auto_refresh_download_runs_off_actor_loop_and_cancels_on_shutdown() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("slow-auto-token");
        let env = P2Env::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        handle1
            .add_subscription(url, Some("SlowAuto".to_string()), true)
            .await
            .unwrap();
        assert_eq!(sub_server.hits(), 1);
        assert!(handle1.shutdown().await.unwrap().clean_exit);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(
            &env.paths,
            &env.profiles_file().profiles[0].id,
            now_secs - 48 * 3600,
        );
        env.core.set_running(Uuid::new_v4(), false);
        sub_server.set_delay(30_000);

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(40);
                opts.auto_refresh_tick_interval = Duration::from_millis(60);
            })
            .await;

        wait_for(
            "background auto refresh download started",
            Duration::from_secs(3),
            || sub_server.hits() >= 2 && handle.snapshot().auto_update.running_profile_id.is_some(),
        )
        .await;
        assert_eq!(
            handle.snapshot().busy.refreshing_profiles.len(),
            1,
            "background download is tracked as refreshing"
        );

        let ui_cmd = tokio::time::timeout(
            Duration::from_secs(3),
            handle.set_connections_visibility(true, true),
        )
        .await;
        assert!(
            ui_cmd.is_ok() && ui_cmd.unwrap().is_ok(),
            "UI command must not block behind 30s auto refresh download"
        );

        let report = tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
            .await
            .expect("shutdown must not block behind 30s download timeout")
            .unwrap();
        assert!(report.clean_exit, "shutdown should be clean: {report:?}");
        assert_eq!(
            handle.snapshot().auto_update.running_profile_id,
            None,
            "cancelled auto refresh must clear running_profile_id"
        );
        assert!(handle.snapshot().busy.refreshing_profiles.is_empty());
    });
}

#[test]
fn auto_refresh_tick_respects_persisted_host_switch_lock() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("locked-auto-token");
        let env = P2Env::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        handle1
            .add_subscription(url, Some("LockedAuto".to_string()), true)
            .await
            .unwrap();
        assert!(handle1.shutdown().await.unwrap().clean_exit);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(
            &env.paths,
            &env.profiles_file().profiles[0].id,
            now_secs - 48 * 3600,
        );
        let base_hits = sub_server.hits();

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(120);
                opts.auto_refresh_tick_interval = Duration::from_millis(40);
            })
            .await;

        let state_path = env.paths.root().join("ui-state.json");
        let mut map: serde_json::Map<String, Value> =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        map.insert(
            "host_switch".to_string(),
            json!({
                "operation_id": Uuid::new_v4().to_string(),
                "from_host": "local",
                "to_host": "service",
                "phase": "Prepared",
                "prev_system_proxy_enabled": false,
            }),
        );
        std::fs::write(
            &state_path,
            serde_json::to_vec_pretty(&Value::Object(map)).unwrap(),
        )
        .unwrap();

        assert_condition_never(
            "auto refresh must not run while persisted host_switch exists",
            Duration::from_millis(400),
            || {
                sub_server.hits() > base_hits
                    || handle.snapshot().auto_update.running_profile_id.is_some()
            },
        )
        .await;

        let mut map2: serde_json::Map<String, Value> =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        map2.insert("host_switch".to_string(), Value::Null);
        std::fs::write(
            &state_path,
            serde_json::to_vec_pretty(&Value::Object(map2)).unwrap(),
        )
        .unwrap();
        assert!(handle.shutdown().await.unwrap().clean_exit);
    });
}

#[test]
fn failed_exit_recovery_restores_enabled_live_streams() {
    run_rt(|rt| async move {
        let ws = WsTestServer::spawn(P2_SECRET, false).await;
        let env = P2Env::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env.spawn_with(&rt, |_| {}).await;

        handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .unwrap();
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Connected
        );

        handle.set_system_proxy(true).await.unwrap();
        {
            let mut external = env.sysproxy.current.lock().unwrap().clone();
            external.proxy_server = Some(RegistryValue::RegSz("10.9.8.7:3128".into()));
            *env.sysproxy.current.lock().unwrap() = external;
        }
        let failed = handle.shutdown().await.unwrap();
        assert!(!failed.clean_exit);
        assert_eq!(handle.snapshot().phase, ActorPhase::Ready);

        env.core.set_running(Uuid::new_v4(), true);
        wait_for(
            "enabled traffic stream reconnects after failed-exit recovery",
            Duration::from_secs(5),
            || {
                handle.snapshot().streams.traffic.status == StreamConnectionStatus::Connected
                    && handle.snapshot().streams.traffic.enabled
            },
        )
        .await;

        let _ = handle.force_shutdown().await.unwrap();
    });
}

#[test]
fn custom_core_path_change_clears_cached_local_core_backend() {
    run_rt(|rt| async move {
        let env = P2Env::new(true);
        let core_a = env.paths.root().join("custom-a-mihomo.exe");
        let core_b = env.paths.root().join("custom-b-mihomo.exe");
        std::fs::write(&core_a, b"exe-a").unwrap();
        std::fs::write(&core_b, b"exe-b").unwrap();
        let built_paths = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
        let bp = built_paths.clone();

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.core_path = Some(core_a.clone());
                opts.core_factory = Some(Arc::new(move |_paths, _settings, sup_opts| {
                    bp.lock().unwrap().push(sup_opts.core_path.clone());
                    let core = P2Core::new(Uuid::new_v4(), false);
                    core.shared.lock().unwrap().status.version =
                        Some(sup_opts.core_path.to_string_lossy().to_string());
                    Ok(Box::new(core) as Box<dyn CoreBackend>)
                }));
            })
            .await;

        handle.start_core().await.unwrap();
        assert!(
            handle
                .snapshot()
                .core
                .version
                .as_deref()
                .is_some_and(|v| v.contains("custom-a-mihomo.exe")),
            "initial core should use core_a: {:?}",
            handle.snapshot().core.version
        );
        handle.stop_core().await.unwrap();

        handle
            .set_custom_core_path(Some(core_b.clone()))
            .await
            .unwrap();
        handle.recover_startup().await.unwrap();
        handle.start_core().await.unwrap();
        assert!(
            handle
                .snapshot()
                .core
                .version
                .as_deref()
                .is_some_and(|v| v.contains("custom-b-mihomo.exe")),
            "after custom_core_path change and recover, core must be rebuilt backend for core_b, not stale local_core: {:?}",
            handle.snapshot().core.version
        );
        assert!(
            built_paths.lock().unwrap().iter().any(|p| p == &core_b),
            "new custom path must be used to construct backend"
        );

        handle.shutdown().await.unwrap();
    });
}

#[test]
fn idle_log_pump_produces_zero_watch_changes_over_500ms() {
    run_rt(|rt| async move {
        let env = P2Env::new(true);
        let ws = WsTestServer::spawn(P2_SECRET, false).await;
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env.spawn_with(&rt, |_opts| {}).await;

        handle
            .start_stream(StreamKind::Logs, Some(LogLevel::Info))
            .await
            .unwrap();
        wait_for("logs connection registered", Duration::from_secs(3), || {
            !ws.conns_for("/logs").is_empty()
        })
        .await;
        let l_tx = ws.conns_for("/logs").pop().unwrap();
        for i in 0..3u32 {
            ws_send(
                &l_tx,
                format!("{{\"type\":\"info\",\"payload\":\"idle-probe-{i}\"}}"),
            )
            .await;
        }
        wait_for("3 log entries flushed", Duration::from_secs(3), || {
            handle.logs_snapshot().received_total >= 3 && handle.logs_snapshot().entries.len() == 3
        })
        .await;

        let mut logs_rx = handle.subscribe_logs();
        assert_eq!(logs_rx.borrow_and_update().received_total, 3);
        assert!(!logs_rx.has_changed().unwrap());

        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !logs_rx.has_changed().unwrap(),
            "idle log pump must not emit watch updates during a quiet 500ms window"
        );
        assert_eq!(logs_rx.borrow().entries.len(), 3);

        handle.clear_logs().await.unwrap();
        wait_for(
            "clear_logs publishes emptied snapshot",
            Duration::from_secs(2),
            || handle.logs_snapshot().entries.is_empty(),
        )
        .await;

        handle.shutdown().await.unwrap();
    });
}

async fn inject_unresolved_switch_for_test(paths: &AppPaths, handle: &crate::AppActorHandle) {
    let record = crate::HostSwitchRecord {
        operation_id: Uuid::new_v4().to_string(),
        from_host: crate::HostKind::Local,
        to_host: crate::HostKind::Service,
        phase: crate::HostSwitchPhase::Prepared,
        prev_system_proxy_enabled: false,
    };
    let state_path = paths.root().join("ui-state.json");
    let mut map: serde_json::Map<String, Value> =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap_or_default();
    map.insert(
        "host_switch".to_string(),
        serde_json::to_value(&record).unwrap(),
    );
    std::fs::write(
        &state_path,
        serde_json::to_vec_pretty(&Value::Object(map)).unwrap(),
    )
    .unwrap();
    let err = handle.set_tun_enabled(true).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::HostSwitchInProgress);
    assert!(handle.snapshot().host_switch.is_some());
}

#[test]
fn background_all_variants_rejected_under_unresolved_switch_without_side_effects() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let ws = WsTestServer::spawn(P2_SECRET, false).await;
        let env = P2Env::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(ws.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.host_switch_timeout = Duration::from_millis(200);
                opts.host_switch_reconcile_timeout = Duration::from_millis(200);
                opts.service_status_timeout = Duration::from_millis(200);
            })
            .await;

        handle
            .add_subscription(
                sub_server.url("seed-token"),
                Some("SeedProfile".to_string()),
                false,
            )
            .await
            .unwrap();
        let files_before = env.profiles_file();
        assert_eq!(files_before.profiles.len(), 1);
        let existing_pid = files_before.profiles[0].id.clone();
        let active_rev_before = files_before.profiles[0].active_revision.clone();
        let prompt = handle
            .request_import_url(&sub_server.url("confirm-token"))
            .await
            .unwrap();
        assert!(handle.snapshot().deep_link.pending_import.is_some());
        let base_hits = sub_server.hits();
        let ws_before = ws.accepted_count();

        inject_unresolved_switch_for_test(&env.paths, &handle).await;

        let add_false_err = handle
            .add_subscription(sub_server.url("add-false"), Some("A".to_string()), false)
            .await
            .expect_err("non-activating add rejected during unresolved switch");
        assert_eq!(add_false_err.kind, AppErrorKind::HostSwitchInProgress);
        let add_true_err = handle
            .add_subscription(sub_server.url("add-true"), Some("B".to_string()), true)
            .await
            .expect_err("activating add rejected during unresolved switch");
        assert_eq!(add_true_err.kind, AppErrorKind::HostSwitchInProgress);
        let refresh_err = handle
            .refresh_subscription(&existing_pid)
            .await
            .expect_err("refresh rejected during unresolved switch");
        assert_eq!(refresh_err.kind, AppErrorKind::HostSwitchInProgress);
        let confirm_err = handle
            .confirm_deep_link_import(&prompt.request_id, None, false)
            .await
            .expect_err("confirm deep link rejected before consuming prompt");
        assert_eq!(confirm_err.kind, AppErrorKind::HostSwitchInProgress);
        assert!(
            handle.snapshot().deep_link.pending_import.is_some(),
            "pending deep-link prompt must not be consumed when guard rejects command"
        );

        let node_err = handle
            .test_node_delay("NodeA", None, Some(500))
            .await
            .expect_err("node delay rejected under host switch guard");
        assert_eq!(node_err.kind, AppErrorKind::HostSwitchInProgress);
        let group_err = handle
            .test_group_delay("Proxy", None, Some(500))
            .await
            .expect_err("group delay rejected under host switch guard");
        assert_eq!(group_err.kind, AppErrorKind::HostSwitchInProgress);

        let stream_err = handle
            .start_stream(StreamKind::Traffic, None)
            .await
            .expect_err("start_stream rejected under host switch guard");
        assert_eq!(stream_err.kind, AppErrorKind::HostSwitchInProgress);

        assert_eq!(
            sub_server.hits(),
            base_hits,
            "no subscription download may hit server while host switch unresolved"
        );
        assert_eq!(
            env.core.shared.lock().unwrap().delay_calls,
            0,
            "no delay probe may run while host switch unresolved"
        );
        assert_eq!(
            ws.accepted_count(),
            ws_before,
            "no websocket stream handshake may start while host switch unresolved"
        );
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Disabled
        );
        assert!(handle.snapshot().busy.testing_nodes.is_empty());
        assert!(handle.snapshot().busy.testing_groups.is_empty());
        let files_after = env.profiles_file();
        assert_eq!(files_after.profiles.len(), 1);
        assert_eq!(files_after.profiles[0].id, existing_pid);
        assert_eq!(files_after.profiles[0].active_revision, active_rev_before);

        let _ = tokio::time::timeout(Duration::from_secs(5), handle.force_shutdown()).await;
    });
}

#[test]
fn queued_background_task_revalidates_host_guard_on_promotion() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let env = P2Env::new(true);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.host_switch_timeout = Duration::from_millis(200);
                opts.host_switch_reconcile_timeout = Duration::from_millis(200);
                opts.service_status_timeout = Duration::from_millis(200);
            })
            .await;

        handle
            .add_subscription(
                sub_server.url("seed-refresh"),
                Some("RefreshTarget".to_string()),
                false,
            )
            .await
            .unwrap();
        let base_hits = sub_server.hits();
        let inflight_url = sub_server.url("inflight-add");
        let queued_url = sub_server.url("queued-add");

        sub_server.set_delay(600);
        let h1 = handle.clone();
        let first = tokio::spawn(async move {
            h1.add_subscription(inflight_url, Some("InFlight".to_string()), false)
                .await
        });
        wait_for(
            "first non-activating add request reached delayed server",
            Duration::from_secs(3),
            || sub_server.hits() > base_hits,
        )
        .await;

        inject_unresolved_switch_for_test(&env.paths, &handle).await;

        // Slot 0 is still busy with first in-flight download -> second add is queued in bg_pending.
        let h2 = handle.clone();
        let second = tokio::spawn(async move {
            h2.add_subscription(queued_url, Some("Queued".to_string()), false)
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !second.is_finished(),
            "second add should still be queued behind slot before first finishes"
        );

        let first_res = tokio::time::timeout(Duration::from_secs(4), first)
            .await
            .expect("first add completed")
            .unwrap()
            .expect_err("first non-activating add must not persist once switch became pending");
        assert_eq!(first_res.kind, AppErrorKind::HostSwitchInProgress);
        let second_err = tokio::time::timeout(Duration::from_secs(2), second)
            .await
            .expect("promoted second add completed without network wait")
            .unwrap()
            .expect_err("promoted queued add must fail host guard revalidation");
        assert_eq!(second_err.kind, AppErrorKind::HostSwitchInProgress);

        assert_eq!(
            sub_server.hits(),
            base_hits + 1,
            "promoted queued add must never start a network download after guard revalidation"
        );
        assert_eq!(
            env.profiles_file().profiles.len(),
            1,
            "neither in-flight nor promoted non-activating add may persist new profile metadata"
        );

        let _ = tokio::time::timeout(Duration::from_secs(5), handle.force_shutdown()).await;
    });
}

#[test]
fn manual_refresh_deleted_during_download_is_not_resurrected() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let env = P2Env::new(true);
        let handle = env.spawn_with(&rt, |_| {}).await;

        handle
            .add_subscription(
                sub_server.url("refresh-delete"),
                Some("ToBeDeleted".to_string()),
                false,
            )
            .await
            .unwrap();
        let pid = env.profiles_file().profiles[0].id.clone();
        let profile_dir = env.paths.profile_dir(&pid).unwrap();
        assert!(profile_dir.exists());

        sub_server.set_delay(1000);
        let base_hits = sub_server.hits();
        let h_refresh = handle.clone();
        let pid_r = pid.clone();
        let refresh_task =
            tokio::spawn(async move { h_refresh.refresh_subscription(&pid_r).await });
        wait_for(
            "refresh HTTP request reached server before delete",
            Duration::from_secs(3),
            || sub_server.hits() == base_hits + 1,
        )
        .await;

        tokio::time::timeout(Duration::from_secs(2), handle.delete_subscription(&pid))
            .await
            .expect("delete executes on actor while download in flight")
            .expect("delete succeeds");
        assert!(env.profiles_file().profiles.is_empty());
        assert!(
            !profile_dir.exists(),
            "delete removed profile directory before late download finished"
        );

        let err = tokio::time::timeout(Duration::from_secs(6), refresh_task)
            .await
            .expect("late download completed")
            .unwrap()
            .expect_err("refresh persist must fail when profile deleted mid-download");
        assert_eq!(
            err.kind,
            AppErrorKind::ProfileNotFound,
            "caller receives explicit profile-not-found/deleted error, got {err:?}"
        );
        assert!(!err.message.contains("token="));

        assert!(env.profiles_file().profiles.is_empty());
        assert!(
            !profile_dir.exists(),
            "late refresh must not recreate profile directory or revision files"
        );

        assert!(handle.shutdown().await.unwrap().clean_exit);
    });
}

#[test]
fn auto_refresh_fail_closed_on_corrupt_ui_state_and_recovers_after_restore() {
    run_rt(|rt| async move {
        let sub_server = SubHttpServer::spawn().await;
        let url = sub_server.url("corrupt-auto-token");
        let env = P2Env::new(true);

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        handle1
            .add_subscription(url, Some("AutoCorrupt".to_string()), true)
            .await
            .unwrap();
        assert!(handle1.shutdown().await.unwrap().clean_exit);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(
            &env.paths,
            &env.profiles_file().profiles[0].id,
            now_secs - 48 * 3600,
        );
        let base_hits = sub_server.hits();

        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(100);
                opts.auto_refresh_tick_interval = Duration::from_millis(40);
            })
            .await;

        let state_path = env.paths.root().join("ui-state.json");
        let bak_path = core_manager::atomic_write::backup_path(&state_path);
        let valid_bytes = std::fs::read(&state_path).unwrap();
        std::fs::write(&state_path, b"{ corrupt main").unwrap();
        std::fs::write(&bak_path, b"{ corrupt backup").unwrap();

        assert_condition_never(
            "auto refresh blocked when ui-state.json unreadable/corrupt",
            Duration::from_millis(500),
            || {
                sub_server.hits() > base_hits
                    || handle.snapshot().auto_update.running_profile_id.is_some()
                    || handle.snapshot().auto_update.completed_refreshes > 0
            },
        )
        .await;

        std::fs::write(&state_path, &valid_bytes).unwrap();
        std::fs::write(&bak_path, &valid_bytes).unwrap();
        wait_for(
            "auto refresh resumes once valid ui-state reload succeeds",
            Duration::from_secs(5),
            || sub_server.hits() > base_hits,
        )
        .await;

        let _ = handle.shutdown().await;
    });
}

struct StalledHandshakeServer {
    port: u16,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    request_read: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl StalledHandshakeServer {
    async fn spawn() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request_read = Arc::new(tokio::sync::Notify::new());
        let accepted_inner = accepted.clone();
        let notify_inner = request_read.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                accepted_inner.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let notify_conn = notify_inner.clone();
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buf = [0u8; 1024];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await
                        && n > 0
                    {
                        notify_conn.notify_one();
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                });
            }
        });
        Self {
            port,
            accepted,
            request_read,
            task,
        }
    }
}

#[test]
fn manual_stream_handshake_cancelled_immediately_on_stop_stream_and_slot_released() {
    run_rt(|rt| async move {
        let stalled = StalledHandshakeServer::spawn().await;
        let real_ws = WsTestServer::spawn(P2_SECRET, false).await;
        let env = P2Env::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(stalled.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.stream_options.handshake_timeout = Duration::from_secs(30);
            })
            .await;

        let h1 = handle.clone();
        let start1 = tokio::spawn(async move { h1.start_stream(StreamKind::Traffic, None).await });
        tokio::time::timeout(Duration::from_secs(3), stalled.request_read.notified())
            .await
            .expect("server received WS handshake bytes (in-flight handshake)");
        assert_eq!(
            stalled.accepted.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        tokio::time::timeout(
            Duration::from_millis(800),
            handle.stop_stream(StreamKind::Traffic),
        )
        .await
        .expect("stop_stream completes promptly")
        .unwrap();
        let res1 = tokio::time::timeout(Duration::from_millis(800), start1)
            .await
            .expect("in-flight start_stream resolved promptly after stop_stream")
            .unwrap();
        assert!(
            res1.is_err(),
            "cancelled manual handshake must not return Ok success"
        );
        assert_eq!(
            handle.snapshot().streams.traffic.status,
            StreamConnectionStatus::Disabled
        );

        env.core.shared.lock().unwrap().ws_port = Some(real_ws.port);
        let second = tokio::time::timeout(
            Duration::from_secs(3),
            handle.start_stream(StreamKind::Traffic, None),
        )
        .await
        .expect("subsequent start_stream must not queue behind cancelled stalled slot")
        .expect("subsequent start_stream succeeds on healthy server");
        assert_eq!(second.status, StreamConnectionStatus::Connected);

        assert!(handle.shutdown().await.unwrap().clean_exit);
        stalled.task.abort();
    });
}

#[test]
fn manual_stream_handshake_cancelled_on_core_generation_change() {
    run_rt(|rt| async move {
        let stalled = StalledHandshakeServer::spawn().await;
        let real_ws = WsTestServer::spawn(P2_SECRET, false).await;
        let env = P2Env::new(true);
        env.core.shared.lock().unwrap().ws_port = Some(stalled.port);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.stream_options.handshake_timeout = Duration::from_secs(30);
            })
            .await;

        let h1 = handle.clone();
        let start1 = tokio::spawn(async move { h1.start_stream(StreamKind::Memory, None).await });
        tokio::time::timeout(Duration::from_secs(3), stalled.request_read.notified())
            .await
            .expect("stalled handshake request reached server");

        env.core.shared.lock().unwrap().ws_port = Some(real_ws.port);
        env.core.set_running(Uuid::new_v4(), true);

        let res1 = tokio::time::timeout(Duration::from_secs(2), start1)
            .await
            .expect("generation change cancels stalled manual handshake promptly")
            .unwrap();
        assert!(
            res1.is_err(),
            "stale-generation manual handshake must not succeed"
        );

        let mem_summary = handle
            .start_stream(StreamKind::Memory, None)
            .await
            .expect("slot released after generation-change cancellation");
        assert_eq!(mem_summary.status, StreamConnectionStatus::Connected);

        assert!(handle.shutdown().await.unwrap().clean_exit);
        stalled.task.abort();
    });
}
