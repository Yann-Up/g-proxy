use super::*;

fn unit_downloader(allow_private: bool) -> SubscriptionDownloader {
    SubscriptionDownloader::new(DownloadOptions {
        allow_private_addresses: allow_private,
        connect_timeout: Duration::from_millis(800),
        total_timeout: Duration::from_secs(3),
        ..DownloadOptions::default()
    })
    .unwrap()
}

#[tokio::test]
async fn blocks_private_loopback_linklocal_and_metadata_literals() {
    let dl = unit_downloader(false);
    for raw in [
        "http://127.0.0.1:8080/sub",
        "http://127.1/sub",
        "http://10.0.0.5/sub",
        "http://172.16.1.2/sub",
        "http://192.168.1.1/sub",
        "http://169.254.169.254/latest/meta-data",
        "http://100.64.1.2/sub",
        "http://0.0.0.0/sub",
        "http://[::]/sub",
        "http://[::1]/sub",
        "http://[::127.0.0.1]/sub",
        "http://[::127.0.0.2]/sub",
        "http://[::10.0.0.1]/sub",
        "http://[::192.168.1.1]/sub",
        "http://[::169.254.169.254]/sub",
        "http://[::ffff:127.0.0.1]/sub",
        "http://[::ffff:10.0.0.1]/sub",
        "http://[fd00:ec2::254]/latest/meta-data",
        "http://[fe80::1]/sub",
        "http://localhost:8080/sub",
    ] {
        let url = Url::parse(raw).unwrap();
        assert!(
            dl.validate_target(&url, true, false).await.is_err(),
            "expected block for {raw}"
        );
        assert!(
            dl.validate_target(&url, false, false).await.is_err(),
            "expected redirect block for {raw}"
        );
    }

    let allowed = unit_downloader(true);
    let url = Url::parse("http://127.0.0.1:8080/sub").unwrap();
    assert!(allowed.validate_target(&url, true, false).await.is_ok());
}

#[tokio::test]
async fn blocks_https_to_http_downgrade_on_redirect_only() {
    let dl = unit_downloader(false);
    let pub_http = Url::parse("http://93.184.216.34/sub").unwrap();
    assert!(dl.validate_target(&pub_http, true, false).await.is_ok());
    let err = dl
        .validate_target(&pub_http, false, true)
        .await
        .unwrap_err();
    assert!(matches!(err, DownloadError::BlockedAddress), "got {err:?}");
    let msg = err.to_string();
    assert!(!msg.contains("93.184.216.34"));
}

#[tokio::test]
async fn dns_loopback_resolution_is_blocked_and_default_download_hits_nothing() {
    let dl = unit_downloader(false);
    let url = Url::parse("http://localhost:9/sub").unwrap();
    assert!(matches!(
        dl.validate_target(&url, true, false).await,
        Err(DownloadError::BlockedAddress)
    ));

    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let default_dl = unit_downloader(false);
    let err = default_dl
        .download(&format!("http://127.0.0.1:{port}/secret-token"))
        .await
        .unwrap_err();
    assert!(matches!(err, DownloadError::BlockedAddress));
    assert!(!err.to_string().contains("secret-token"));
    assert!(!err.to_string().contains("127.0.0.1"));
}

#[tokio::test]
async fn dns_rebinding_public_then_loopback_never_connects_to_loopback() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let loopback_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = loopback_hits.clone();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            hits_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = b"rebound-ok";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = calls.clone();
    let mut dl = unit_downloader(false);
    dl.options.connect_timeout = Duration::from_millis(120);
    dl.options.total_timeout = Duration::from_millis(500);
    dl.target_lookup = Arc::new(move |_host, port| {
        let n = calls_clone.fetch_add(1, Ordering::SeqCst) + 1;
        Box::pin(async move {
            if n == 1 {
                Ok(vec![SocketAddr::from(([203, 0, 113, 10], port))])
            } else {
                Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
            }
        })
    });

    let result = dl
        .download(&format!("http://rebind.example.test:{port}/sub"))
        .await;
    server_task.abort();
    assert!(
        result.is_err(),
        "download must not succeed via rebinding to loopback server"
    );
    assert_eq!(
        loopback_hits.load(Ordering::SeqCst),
        0,
        "connector reached 127.0.0.1 despite first validated answer being public"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "connector must use pinned validated addresses without a second DNS lookup"
    );
}

#[tokio::test]
async fn pinned_addresses_and_host_header_survive_redirect_hops() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let seen_clone = seen.clone();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = seen_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut filled = 0usize;
                loop {
                    match stream.read(&mut buf[filled..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            filled += n;
                            if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf[..filled]).into_owned();
                let target = text.split_whitespace().nth(1).unwrap_or("").to_string();
                let host_hdr = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Host:").or_else(|| l.strip_prefix("host:")))
                    .map(|v| v.trim().to_string())
                    .unwrap_or_default();
                seen.lock().unwrap().push((target.clone(), host_hdr));
                if target == "/hop1" {
                    let head = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://second.example.test:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                } else {
                    let body = b"pinned-body-ok";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let per_domain_calls: Arc<std::sync::Mutex<HashMap<String, usize>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let calls_map = per_domain_calls.clone();
    let mut dl = unit_downloader(true);
    dl.target_lookup = Arc::new(move |host, port| {
        let key = normalize_domain(&host);
        let mut map = calls_map.lock().unwrap();
        let count = map.entry(key).or_insert(0);
        *count += 1;
        let n = *count;
        Box::pin(async move {
            let ip = if n == 1 {
                Ipv4Addr::LOCALHOST
            } else {
                Ipv4Addr::new(203, 0, 113, 99)
            };
            Ok(vec![SocketAddr::new(IpAddr::V4(ip), port)])
        })
    });

    let downloaded = dl
        .download(&format!("http://first.example.test:{port}/hop1"))
        .await
        .expect("redirect chain should succeed via pinned loopback addresses");
    server_task.abort();
    assert_eq!(downloaded.body(), b"pinned-body-ok");

    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.len(),
        2,
        "expected exactly hop1 and final requests: {seen:?}"
    );
    assert_eq!(seen[0].0, "/hop1");
    assert!(seen[0].1.starts_with("first.example.test:"));
    assert_eq!(seen[1].0, "/final");
    assert!(seen[1].1.starts_with("second.example.test:"));
    let map = per_domain_calls.lock().unwrap();
    assert_eq!(map.get("first.example.test").copied(), Some(1));
    assert_eq!(map.get("second.example.test").copied(), Some(1));
}

#[test]
fn ipv4_compatible_ipv6_literals_are_classified_by_embedded_v4() {
    let blocked = [
        "::",
        "::1",
        "::127.0.0.1",
        "::127.0.0.2",
        "::10.0.0.1",
        "::172.16.0.1",
        "::192.168.1.1",
        "::169.254.169.254",
        "::100.64.0.1",
        "::0.0.0.1",
        "::ffff:10.0.0.1",
    ];
    for s in blocked {
        let ip: Ipv6Addr = s.parse().unwrap();
        assert!(is_blocked_ipv6(ip), "expected blocked IPv6 for {s} ({ip})");
    }
    for s in [
        "::93.184.216.34",
        "::ffff:93.184.216.34",
        "2001:4860:4860::8888",
    ] {
        let ip: Ipv6Addr = s.parse().unwrap();
        assert!(
            !is_blocked_ipv6(ip),
            "public address must not be blocked: {s}"
        );
    }
}

#[test]
fn nat64_6to4_teredo_sitelocal_and_discard_ipv6_ranges_blocked() {
    for s in [
        "64:ff9b::1",
        "64:ff9b::7f00:1",
        "64:ff9b::808:808",
        "64:ff9b:1::1",
        "2002:7f00:1::1",
        "2002:808:808::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "2001::1",
        "fec0::1",
        "febf::1234:5678",
        "100::1",
        "100::ffff:ffff:ffff:ffff",
    ] {
        let ip: Ipv6Addr = s.parse().unwrap();
        assert!(is_blocked_ipv6(ip), "expected blocked IPv6 for {s}");
    }
    for s in [
        "64:ff9b:2::1",
        "2003::1",
        "2001:1::1",
        "2001:4860:4860::8888",
        "100:0:0:1::1",
        "2606:4700:4700::1111",
    ] {
        let ip: Ipv6Addr = s.parse().unwrap();
        assert!(!is_blocked_ipv6(ip), "expected public/non-listed {s}");
    }
}

#[tokio::test]
async fn dns_aaaa_ipv4_compatible_and_literal_urls_are_blocked() {
    let mut dl = unit_downloader(false);
    dl.target_lookup = Arc::new(|host, port| {
        let ip: Ipv6Addr = if host.starts_with("v4compat-loop") {
            "::127.0.0.1".parse().unwrap()
        } else {
            "::10.0.0.1".parse().unwrap()
        };
        Box::pin(async move { Ok(vec![SocketAddr::new(IpAddr::V6(ip), port)]) })
    });

    for url in [
        "http://v4compat-loop.example.test/sub",
        "http://v4compat-private.example.test:8080/sub",
        "http://[::127.0.0.1]:8080/sub",
        "http://[::10.0.0.1]:8080/sub",
    ] {
        let err = dl.download(url).await.unwrap_err();
        assert!(
            matches!(err, DownloadError::BlockedAddress),
            "{url} -> {err:?}"
        );
    }
    let aaaa_url = Url::parse("http://v4compat-loop.example.test/sub").unwrap();
    assert!(dl.validate_target(&aaaa_url, false, false).await.is_err());
}

#[test]
fn content_encoding_parser_handles_supported_and_unsupported_values() {
    use reqwest::header::{HeaderMap, HeaderValue};

    let parse = |vals: &[&str]| {
        let mut map = HeaderMap::new();
        for v in vals {
            map.append(CONTENT_ENCODING, HeaderValue::from_str(v).unwrap());
        }
        parse_content_encoding(&map)
    };

    assert_eq!(parse(&[]).ok(), Some(BodyEncoding::Identity));
    assert_eq!(parse(&["identity"]).ok(), Some(BodyEncoding::Identity));
    assert_eq!(parse(&[" Identity "]).ok(), Some(BodyEncoding::Identity));
    assert_eq!(parse(&["gzip"]).ok(), Some(BodyEncoding::Gzip));
    assert_eq!(parse(&["GZIP"]).ok(), Some(BodyEncoding::Gzip));
    assert_eq!(parse(&["br"]).ok(), Some(BodyEncoding::Brotli));
    assert_eq!(parse(&["zstd"]).ok(), Some(BodyEncoding::Zstd));
    for vals in [
        &["deflate"][..],
        &["x-gzip"][..],
        &["compress"][..],
        &["gzip, br"][..],
        &["gzip", "zstd"][..],
    ] {
        assert!(
            matches!(parse(vals), Err(DownloadError::UnsupportedEncoding { .. })),
            "expected UnsupportedEncoding for {vals:?}"
        );
    }

    let mut non_ascii = HeaderMap::new();
    non_ascii.append(CONTENT_ENCODING, HeaderValue::from_bytes(&[0xff]).unwrap());
    assert!(matches!(
        parse_content_encoding(&non_ascii),
        Err(DownloadError::UnsupportedEncoding { .. })
    ));
}
