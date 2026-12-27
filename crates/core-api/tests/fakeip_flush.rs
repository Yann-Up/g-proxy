#![cfg(windows)]
// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_api::{LocalTransport, ServiceTransport, Transport};
use service_ipc::{
    CoreMethod, ServiceCommand, ServiceCoreState, ServiceError, ServiceErrorCode, ServiceResult,
    ServiceStatus,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ServerOptions;
use tokio::net::{TcpListener, TcpStream};
use url::Url;
use uuid::Uuid;

struct Recorded {
    method: String,
    target: String,
    auth: Option<String>,
    body: Vec<u8>,
}

async fn read_http(stream: &mut TcpStream) -> Recorded {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        assert!(
            n > 0 && buf.len() < 64 * 1024,
            "unexpected EOF/oversize request"
        );
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut req_line = lines.next().unwrap_or_default().split_whitespace();
    let method = req_line.next().unwrap_or_default().to_string();
    let target = req_line.next().unwrap_or_default().to_string();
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
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
    Recorded {
        method,
        target,
        auth,
        body,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_flush_sends_authenticated_exact_post_and_handles_errors_redacted() {
    let secret = "e1".repeat(32);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = recorded.clone();
    let secret_server = secret.clone();
    let task = tokio::spawn(async move {
        for status in [204u16, 404, 500] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let rec = read_http(&mut stream).await;
            rec_clone.lock().unwrap().push(rec);
            let body = if status == 204 {
                String::new()
            } else if status == 404 {
                "{\"message\":\"not found\"}".to_string()
            } else {
                format!("{{\"message\":\"flush failed secret={secret_server}\"}}")
            };
            let head = format!(
                "HTTP/1.1 {status} S\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body.as_bytes()).await.unwrap();
            let _ = stream.shutdown().await;
        }
    });

    let core_gen = Uuid::new_v4();
    let url = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let transport = LocalTransport::with_base_url(url, secret.clone())
        .unwrap()
        .with_core_generation(core_gen);

    Transport::flush_fake_ip_cache(&transport).await.unwrap();
    let err404 = transport.flush_fake_ip_cache().await.unwrap_err();
    assert_eq!(err404.status(), Some(404));
    assert_eq!(err404.core_generation, Some(core_gen));
    let err500 = transport.flush_fake_ip_cache().await.unwrap_err();
    assert_eq!(err500.status(), Some(500));
    let rendered = format!("{err500:?} {err500}");
    assert!(!rendered.contains(&secret), "secret leaked in {rendered}");

    task.await.unwrap();
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    for r in reqs.iter() {
        assert_eq!(r.method, "POST");
        assert_eq!(r.target, "/cache/fakeip/flush");
        assert!(!r.target.contains('?'));
        assert_eq!(r.auth.as_deref(), Some(format!("Bearer {secret}").as_str()));
        assert!(r.body.is_empty());
    }
    assert_eq!(core_api::rest::fakeip_flush_path(), "/cache/fakeip/flush");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_transport_flush_sends_exact_post_and_maps_errors_and_generation() {
    let pipe_name = format!(r"\\.\pipe\gpui-proxy-fakeip-st-{}", Uuid::new_v4().simple());
    let listener_pipe = ServerOptions::new()
        .reject_remote_clients(true)
        .first_pipe_instance(true)
        .create(&pipe_name)
        .unwrap();

    let core_gen = Uuid::new_v4();
    let server_task = tokio::spawn(async move {
        listener_pipe.connect().await.unwrap();
        let (mut r, mut w) = tokio::io::split(listener_pipe);

        // 1: exact 204 flush.
        let req = service_ipc::read_request(&mut r, Duration::from_secs(3))
            .await
            .unwrap();
        let ServiceCommand::CoreRequest(c) = &req.command else {
            panic!("expected CoreRequest");
        };
        assert_eq!(c.method, CoreMethod::Post);
        assert_eq!(c.path, "/cache/fakeip/flush");
        assert_eq!(c.query, "");
        assert!(c.body.is_none());
        assert_eq!(c.core_generation, core_gen);
        let ok204 = req.ok_response(ServiceResult::CoreRequest(
            service_ipc::CoreResponseResult {
                status: 204,
                body: None,
            },
        ));
        service_ipc::write_response(&mut w, &ok204, Duration::from_secs(3))
            .await
            .unwrap();

        // 2: HTTP 405 unsupported -> ApiError HttpStatus(405), not fake success.
        let req2 = service_ipc::read_request(&mut r, Duration::from_secs(3))
            .await
            .unwrap();
        let r405 = req2.ok_response(ServiceResult::CoreRequest(
            service_ipc::CoreResponseResult {
                status: 405,
                body: Some(serde_json::json!({"message":"method not allowed"})),
            },
        ));
        service_ipc::write_response(&mut w, &r405, Duration::from_secs(3))
            .await
            .unwrap();

        // 3: service CoreGenerationMismatch error envelope.
        let req3 = service_ipc::read_request(&mut r, Duration::from_secs(3))
            .await
            .unwrap();
        let svc_err = ServiceError::new(
            ServiceErrorCode::CoreGenerationMismatch,
            "core_generation mismatch",
        );
        service_ipc::write_response(
            &mut w,
            &req3.error_response(svc_err),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        // 4: after client generation cache cleared, Status resolves generation then POST runs.
        let req4 = service_ipc::read_request(&mut r, Duration::from_secs(3))
            .await
            .unwrap();
        assert!(matches!(req4.command, ServiceCommand::Status { .. }));
        let st = ServiceStatus {
            state: ServiceCoreState::Running,
            desired_running: true,
            core_generation: Some(core_gen),
            ..ServiceStatus::default()
        };
        service_ipc::write_response(
            &mut w,
            &req4.ok_response(ServiceResult::Status(Box::new(st))),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        let req5 = service_ipc::read_request(&mut r, Duration::from_secs(3))
            .await
            .unwrap();
        let ServiceCommand::CoreRequest(c5) = &req5.command else {
            panic!("expected CoreRequest on round 5");
        };
        assert_eq!(c5.core_generation, core_gen);
        assert_eq!(c5.path, "/cache/fakeip/flush");
        let ok5 = req5.ok_response(ServiceResult::CoreRequest(
            service_ipc::CoreResponseResult {
                status: 204,
                body: None,
            },
        ));
        service_ipc::write_response(&mut w, &ok5, Duration::from_secs(3))
            .await
            .unwrap();
    });

    let transport = ServiceTransport::connect_with_options(core_api::ServiceTransportOptions {
        pipe_name: pipe_name.clone(),
        request_timeout: Duration::from_secs(3),
        reconcile_timeout: Duration::from_secs(2),
        ..Default::default()
    })
    .await
    .unwrap()
    .with_core_generation(core_gen);

    Transport::flush_fake_ip_cache(&transport).await.unwrap();
    let err405 = transport.flush_fake_ip_cache().await.unwrap_err();
    assert_eq!(err405.status(), Some(405));
    assert_eq!(err405.core_generation, Some(core_gen));

    let err_gen = transport.flush_fake_ip_cache().await.unwrap_err();
    assert_eq!(
        err_gen.service_code(),
        Some(ServiceErrorCode::CoreGenerationMismatch)
    );

    transport.set_core_generation(None);
    transport.flush_fake_ip_cache().await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task finished in time")
        .unwrap();
    transport.close().await;
}
