// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use core_api::realtime::{StreamOptions, StreamStatus};
use core_api::{CancellationToken, LocalTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

fn resolve_core_binary() -> Option<PathBuf> {
    for var in ["GPUI_PROXY_TEST_CORE", "GPUI_PROXY_TEST_CORE_PATH"] {
        if let Some(p) = std::env::var_os(var).filter(|s| !s.is_empty()) {
            let path = PathBuf::from(p);
            if path.is_absolute() && path.is_file() {
                return Some(path);
            }
        }
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    for dir in manifest.ancestors() {
        let candidate = dir.join("resources/core/mihomo.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct CoreGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for CoreGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for _ in 0..20 {
            if std::fs::remove_dir_all(&self.dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

async fn hold_proxy_connection(mut stream: TcpStream) {
    let mut buf = [0u8; 4096];
    let _ = stream.read(&mut buf).await;
    let _ = stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
        .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
}

#[tokio::test]
async fn real_local_mihomo_streams_and_control_endpoints() {
    if std::env::var_os("GPUI_PROXY_TEST_REAL_MIHOMO").as_deref() != Some(OsStr::new("1")) {
        eprintln!("skipping opt-in local mihomo stream test (set GPUI_PROXY_TEST_REAL_MIHOMO=1)");
        return;
    }
    let Some(binary) = resolve_core_binary() else {
        panic!("GPUI_PROXY_TEST_REAL_MIHOMO=1 set but mihomo.exe was not found");
    };

    let ctrl_port = free_port();
    let mixed_port = free_port();
    let secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let core_generation = Uuid::new_v4();
    let dir = std::env::temp_dir().join(format!("gp-core-api-live-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"mixed-port: {mixed_port}
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:{ctrl_port}
secret: "{secret}"
proxy-providers:
  local-inline:
    type: inline
    payload:
      - name: local-direct
        type: direct
rules:
  - DOMAIN-SUFFIX,example.invalid,DIRECT
  - MATCH,DIRECT
"#
        ),
    )
    .unwrap();

    let child = Command::new(binary)
        .arg("-d")
        .arg(&dir)
        .arg("-f")
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to start local mihomo");
    let mut guard = CoreGuard { child, dir };
    let transport = LocalTransport::new(ctrl_port, secret.clone())
        .unwrap()
        .with_core_generation(core_generation);

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if transport.version().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("local mihomo did not become ready");

    let rules = transport.rules().await.unwrap();
    assert!(rules.rules.iter().any(|r| r.rule_type == "DomainSuffix"));
    assert!(rules.rules.iter().any(|r| r.rule_type == "Match"));
    let providers = transport.proxy_providers().await.unwrap();
    assert!(providers.providers.contains_key("local-inline"));
    transport
        .update_proxy_provider("local-inline")
        .await
        .unwrap();

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = target_listener.accept().await else {
                break;
            };
            tokio::spawn(hold_proxy_connection(stream));
        }
    });

    let cancel = CancellationToken::new();
    let options = StreamOptions::default().with_cancellation(cancel.clone());
    let traffic = transport
        .traffic_stream_with_options(options.clone())
        .await
        .unwrap();
    let memory = transport
        .memory_stream_with_options(options.clone())
        .await
        .unwrap();
    let logs = transport
        .logs_stream_with_options(Some(core_api::LogLevel::Info), options.clone())
        .await
        .unwrap();

    let mut proxied_socket = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    proxied_socket
        .write_all(
            format!(
                "GET http://127.0.0.1:{target_port}/live-test HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let traffic_sample = tokio::time::timeout(Duration::from_secs(5), traffic.recv())
        .await
        .expect("timed out waiting for real mihomo /traffic")
        .expect("real mihomo /traffic closed");
    assert_eq!(traffic_sample.core_generation, core_generation);
    assert!(traffic_sample.payload.up > 0 || traffic_sample.payload.down > 0);

    let memory_sample = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = memory.recv().await.expect("real mihomo /memory closed");
            assert_eq!(event.core_generation, core_generation);
            if event.payload.in_use > 0 {
                break event.payload;
            }
        }
    })
    .await
    .expect("timed out waiting for real mihomo non-zero memory sample");
    assert!(memory_sample.in_use > 0);

    let log_batch = tokio::time::timeout(Duration::from_secs(5), async {
        let mut found = Vec::new();
        while found.is_empty() {
            match logs.recv().await {
                Some(event) => {
                    assert_eq!(event.core_generation, core_generation);
                    found.push(event.payload);
                }
                None => panic!("real mihomo /logs closed before delivering a log"),
            }
        }
        found
    })
    .await
    .expect("timed out waiting for real mihomo /logs");
    assert!(log_batch.iter().all(|l| !l.log_type.is_empty()));
    assert!(log_batch.iter().all(|l| !l.payload.contains(&secret)));

    let snapshot = transport.connections().await.unwrap();
    let active = snapshot
        .connections
        .iter()
        .find(|c| c.metadata.destination_port.as_deref() == Some(&target_port.to_string()))
        .expect("proxied loopback connection missing from /connections");
    transport.close_connection(&active.id).await.unwrap();
    transport.close_all_connections().await.unwrap();

    cancel.cancel();
    assert!(traffic.cancel_for_generation(core_generation));
    tokio::time::timeout(Duration::from_secs(2), async {
        while traffic.receiver().recv().await.is_ok() {}
    })
    .await
    .expect("traffic stream did not close on generation cancel");
    tokio::time::timeout(Duration::from_secs(2), async {
        while memory.receiver().recv().await.is_ok() {}
    })
    .await
    .expect("memory stream did not close on generation cancel");
    assert!(matches!(traffic.status(), StreamStatus::Cancelled));

    drop((proxied_socket, logs, memory, traffic));
    target_task.abort();
    assert!(guard.child.try_wait().unwrap().is_none());
    drop(guard);
}
