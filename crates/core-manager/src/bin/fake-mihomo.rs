//! Scripted loopback-only mihomo stand-in for deterministic supervisor fault-injection tests.
//! Reads `fake-behavior.json` from `-d` on each `PUT /configs` and writes `fake-stats.json`.
// Test-support mock binary: fixture setup and mock assertion paths intentionally use unwrap.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value as JsonValue, json};

struct FakeState {
    secret: String,
    loaded_file: String,
    mixed_port: u16,
    mode: String,
    allow_lan: bool,
    rules: Vec<String>,
    puts: u64,
    primary_used: HashMap<String, u64>,
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn load_behavior(dir: &Path) -> JsonValue {
    std::fs::read_to_string(dir.join("fake-behavior.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}))
}

fn yaml_str<'a>(v: &'a serde_norway::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(serde_norway::Value::as_str)
}

fn yaml_rules(v: &serde_norway::Value) -> Vec<String> {
    v.get("rules")
        .and_then(serde_norway::Value::as_sequence)
        .map(|seq| {
            seq.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn apply_yaml_file(state: &mut FakeState, path: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(value) = serde_norway::from_str::<serde_norway::Value>(&text) else {
        return false;
    };
    if let Some(p) = value
        .get("mixed-port")
        .and_then(serde_norway::Value::as_u64)
        && let Ok(port) = u16::try_from(p)
    {
        state.mixed_port = port;
    }
    if let Some(m) = yaml_str(&value, "mode") {
        state.mode = m.to_string();
    }
    if let Some(lan) = value
        .get("allow-lan")
        .and_then(serde_norway::Value::as_bool)
    {
        state.allow_lan = lan;
    }
    if let Some(name) = Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
    {
        state.loaded_file = name;
    }
    state.rules = yaml_rules(&value);
    true
}

fn write_stats(dir: &Path, state: &FakeState) {
    let body = json!({
        "puts": state.puts,
        "loaded_file": state.loaded_file,
        "mixed_port": state.mixed_port,
        "mode": state.mode,
        "allow_lan": state.allow_lan,
    });
    let tmp = dir.join("fake-stats.tmp");
    if std::fs::write(&tmp, serde_json::to_vec(&body).unwrap()).is_ok() {
        let _ = std::fs::rename(&tmp, dir.join("fake-stats.json"));
    }
}

fn respond(mut stream: TcpStream, status: u16, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn handle_conn(mut stream: TcpStream, dir: &Path, state: &Arc<Mutex<FakeState>>) {
    // Accepted sockets inherit nonblocking mode from listener on Windows; switch to blocking.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 128 * 1024 {
                    return;
                }
            }
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut auth = None;
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    while buf.len() < header_end + content_len {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = &buf[header_end..(header_end + content_len).min(buf.len())];

    let expected_secret = state.lock().unwrap().secret.clone();
    if auth.as_deref() != Some(&format!("Bearer {}", expected_secret)) {
        respond(stream, 401, br#"{"message":"unauthorized"}"#);
        return;
    }
    let path_only = target.split('?').next().unwrap_or("");
    match (method.as_str(), path_only) {
        ("GET", "/version") => respond(stream, 200, br#"{"version":"fake-v1.19.35"}"#),
        ("GET", "/configs") => {
            let b = {
                let s = state.lock().unwrap();
                json!({
                    "mixed-port": s.mixed_port,
                    "mode": s.mode,
                    "allow-lan": s.allow_lan,
                    "tun": { "enable": false },
                })
            };
            respond(stream, 200, b.to_string().as_bytes());
        }
        ("GET", "/proxies") => respond(stream, 200, br#"{"proxies":{}}"#),
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
            let b = load_behavior(dir);
            let delay_ms = b.get("delay_ms").and_then(JsonValue::as_u64).unwrap_or(0);
            if delay_ms > 0 {
                thread::sleep(Duration::from_millis(delay_ms));
            }
            if b.get("fail_delay").and_then(JsonValue::as_bool) == Some(true) {
                respond(stream, 503, br#"{"message":"injected delay failure"}"#);
            } else {
                let value = b
                    .get("delay_value")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(42);
                respond(stream, 200, json!({"delay": value}).to_string().as_bytes());
            }
        }
        ("GET", p) if p.starts_with("/group/") && p.ends_with("/delay") => {
            let b = load_behavior(dir);
            let delay_ms = b.get("delay_ms").and_then(JsonValue::as_u64).unwrap_or(0);
            if delay_ms > 0 {
                thread::sleep(Duration::from_millis(delay_ms));
            }
            if b.get("fail_delay").and_then(JsonValue::as_bool) == Some(true) {
                respond(
                    stream,
                    503,
                    br#"{"message":"injected group delay failure"}"#,
                );
            } else {
                respond(stream, 200, br#"{"A": 42}"#);
            }
        }
        ("GET", "/rules") => {
            let b = {
                let st = state.lock().unwrap();
                let items: Vec<JsonValue> = st
                    .rules
                    .iter()
                    .map(|r| json!({"type": "Raw", "payload": r, "proxy": ""}))
                    .collect();
                json!({ "rules": items })
            };
            respond(stream, 200, b.to_string().as_bytes());
        }
        ("PUT", "/configs") => {
            let pre_behavior = load_behavior(dir);
            let delay_ms = pre_behavior
                .get("delay_put_ms")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            if delay_ms > 0 {
                thread::sleep(Duration::from_millis(delay_ms));
            }
            let mut state = state.lock().unwrap();
            let path_str = serde_json::from_slice::<JsonValue>(body)
                .ok()
                .and_then(|v| {
                    v.get("path")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_default();
            state.puts += 1;
            let behavior = load_behavior(dir);
            let id = behavior
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("default")
                .to_string();
            let mode = behavior
                .get("mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("normal");
            let times = behavior
                .get("times")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let after = behavior
                .get("after")
                .and_then(JsonValue::as_str)
                .unwrap_or("normal");
            let used = state.primary_used.get(&id).copied().unwrap_or(0);
            let effective = if times > 0 && used >= times {
                after
            } else {
                state.primary_used.insert(id, used + 1);
                mode
            };

            let (status, payload): (u16, Vec<u8>) = match effective {
                "normal" => {
                    if apply_yaml_file(&mut state, &path_str) {
                        (204, Vec::new())
                    } else {
                        (400, br#"{"message":"invalid yaml path"}"#.to_vec())
                    }
                }
                "reject_unchanged" => (400, br#"{"message":"rejected without applying"}"#.to_vec()),
                "reject_partial" => {
                    apply_yaml_file(&mut state, &path_str);
                    (400, br#"{"message":"partial apply failure"}"#.to_vec())
                }
                "accept_noop" => (204, Vec::new()),
                "fail_500" => (500, br#"{"message":"injected reload failure"}"#.to_vec()),
                _ => (400, br#"{"message":"unknown fake mode"}"#.to_vec()),
            };
            write_stats(dir, &state);
            drop(state);
            respond(stream, status, &payload);
        }
        _ => respond(stream, 401, br#"{"message":"unknown route"}"#),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(arg_value(&args, "-d").expect("-d dir"));
    let config_file = arg_value(&args, "-f").expect("-f file");
    let _ = std::fs::create_dir_all(&dir);

    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("fake-spawns.log"))
    {
        let _ = writeln!(f, "{}", std::process::id());
    }

    let behavior = load_behavior(&dir);
    if behavior.get("fail_start").and_then(JsonValue::as_bool) == Some(true) {
        eprintln!("fake startup aborted by injected fail_start");
        std::process::exit(7);
    }
    let ready_delay_ms = behavior
        .get("ready_delay_ms")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    if ready_delay_ms > 0 {
        thread::sleep(Duration::from_millis(ready_delay_ms));
    }

    let text = std::fs::read_to_string(&config_file).expect("read -f yaml");
    let yaml: serde_norway::Value = serde_norway::from_str(&text).expect("parse -f yaml");
    let ext = yaml_str(&yaml, "external-controller").expect("external-controller");
    let ctrl_port: u16 = ext.rsplit(':').next().unwrap().parse().expect("ctrl port");
    let secret = yaml_str(&yaml, "secret").unwrap_or("").to_string();
    let mixed_port = yaml
        .get("mixed-port")
        .and_then(serde_norway::Value::as_u64)
        .unwrap_or(7890) as u16;
    let mode = yaml_str(&yaml, "mode").unwrap_or("rule").to_string();
    let allow_lan = yaml
        .get("allow-lan")
        .and_then(serde_norway::Value::as_bool)
        .unwrap_or(false);

    let listener = match TcpListener::bind(("127.0.0.1", ctrl_port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("fake mihomo bind failed: address already in use: {e}");
            std::process::exit(9);
        }
    };
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");

    let state = Arc::new(Mutex::new(FakeState {
        secret,
        loaded_file: Path::new(&config_file)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        mixed_port,
        mode,
        allow_lan,
        rules: yaml_rules(&yaml),
        puts: 0,
        primary_used: HashMap::new(),
    }));
    write_stats(&dir, &state.lock().unwrap());

    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let state_c = state.clone();
                let dir_c = dir.clone();
                thread::spawn(move || handle_conn(stream, &dir_c, &state_c));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}
