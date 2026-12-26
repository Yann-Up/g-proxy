use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use url::{Host, Url};
use uuid::Uuid;

use crate::http1::is_valid_header_secret;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HANDSHAKE_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_HANDSHAKE_BODY_PREVIEW: usize = 4096;

#[derive(Debug)]
pub(crate) enum WsClientError {
    Http { status: u16, body: Vec<u8> },
    Capacity { limit: usize },
    Timeout,
    Closed,
    InvalidUrl,
    Io(String),
}

#[derive(Debug)]
pub(crate) enum WsEvent {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Close,
}

#[derive(Debug)]
pub(crate) struct WsClient {
    stream: TcpStream,
    left: Vec<u8>,
    max_message_bytes: usize,
}

pub(crate) async fn connect_ws(
    url: &Url,
    secret: &str,
    max_message_bytes: usize,
) -> Result<WsClient, WsClientError> {
    if url.scheme() != "ws" || !is_valid_header_secret(secret) {
        return Err(WsClientError::InvalidUrl);
    }
    let port = url.port_or_known_default().unwrap_or(80);
    let addrs = resolve_loopback(url, port).await?;
    let mut last_err = None;
    let mut connected = None;
    for addr in addrs {
        match timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                connected = Some(stream);
                break;
            }
            Ok(Err(e)) => last_err = Some(WsClientError::Io(format!("connect failed: {e}"))),
            Err(_) => last_err = Some(WsClientError::Timeout),
        }
    }
    let mut stream = connected.ok_or_else(|| last_err.unwrap_or(WsClientError::Closed))?;

    let nonce = Uuid::new_v4();
    let key = base64_encode(nonce.as_bytes());
    let expected_accept = websocket_accept(&key);
    let host_header = match url.host() {
        Some(Host::Ipv6(ip)) => format!("[{ip}]:{port}"),
        Some(Host::Ipv4(ip)) => format!("{ip}:{port}"),
        _ => format!("{}:{port}", url.host_str().unwrap_or("127.0.0.1")),
    };
    let path = url.path();
    let path_and_query = match url.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };
    let request = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {secret}\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| WsClientError::Io(format!("handshake write failed: {e}")))?;

    let mut buf = Vec::with_capacity(1024);
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HANDSHAKE_RESPONSE_BYTES {
            return Err(WsClientError::Io(
                "handshake response headers too large".to_string(),
            ));
        }
        let mut chunk = [0u8; 4096];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| WsClientError::Io(format!("handshake read failed: {e}")))?;
        if n == 0 {
            return Err(WsClientError::Io(
                "handshake closed before HTTP response".to_string(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| WsClientError::Io("non-UTF8 handshake response".to_string()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| WsClientError::Io("malformed handshake status line".to_string()))?;

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    let leftover = buf[header_end..].to_vec();
    if status != 101 {
        let mut body = leftover;
        let content_len = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse::<usize>().ok());
        if let Some(len) = content_len
            && body.len() < len
        {
            let target = len.min(MAX_HANDSHAKE_BODY_PREVIEW);
            let read_more = async {
                while body.len() < target {
                    let mut chunk = [0u8; 2048];
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
            };
            let _ = timeout(Duration::from_millis(250), read_more).await;
        }
        body.truncate(MAX_HANDSHAKE_BODY_PREVIEW);
        return Err(WsClientError::Http { status, body });
    }

    let accept = headers
        .iter()
        .find(|(k, _)| k == "sec-websocket-accept")
        .map(|(_, v)| v.as_str());
    if accept != Some(expected_accept.as_str()) {
        return Err(WsClientError::Io(
            "invalid Sec-WebSocket-Accept value".to_string(),
        ));
    }
    let upgrade_ok = headers
        .iter()
        .any(|(k, v)| k == "upgrade" && v.eq_ignore_ascii_case("websocket"));
    if !upgrade_ok {
        return Err(WsClientError::Io(
            "missing Upgrade websocket header".to_string(),
        ));
    }
    let connection_ok = headers.iter().any(|(k, v)| {
        k == "connection"
            && v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    });
    if !connection_ok {
        return Err(WsClientError::Io(
            "missing Connection Upgrade header token".to_string(),
        ));
    }

    Ok(WsClient {
        stream,
        left: leftover,
        max_message_bytes,
    })
}

async fn resolve_loopback(url: &Url, port: u16) -> Result<Vec<SocketAddr>, WsClientError> {
    match url.host() {
        Some(Host::Ipv4(ip)) if ip.is_loopback() => Ok(vec![SocketAddr::new(ip.into(), port)]),
        Some(Host::Ipv6(ip)) if ip.is_loopback() => Ok(vec![SocketAddr::new(ip.into(), port)]),
        Some(Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
            let resolved = tokio::net::lookup_host(("localhost", port))
                .await
                .map_err(|e| WsClientError::Io(format!("localhost lookup failed: {e}")))?;
            let loopback: Vec<SocketAddr> = resolved.filter(|a| a.ip().is_loopback()).collect();
            if loopback.is_empty() {
                Err(WsClientError::Io(
                    "localhost resolved to no loopback IPs".to_string(),
                ))
            } else {
                Ok(loopback)
            }
        }
        _ => Err(WsClientError::InvalidUrl),
    }
}

impl WsClient {
    pub(crate) async fn read_event(&mut self) -> Result<WsEvent, WsClientError> {
        let mut fragment: Option<(bool, Vec<u8>)> = None;
        loop {
            let (fin, opcode, payload) = self.read_frame().await?;
            match opcode {
                0x1 | 0x2 => {
                    if fragment.is_some() {
                        return Err(WsClientError::Io(
                            "unexpected new frame during fragmented message".to_string(),
                        ));
                    }
                    if fin {
                        if opcode == 0x1 {
                            return Ok(WsEvent::Text(payload));
                        }
                        return Ok(WsEvent::Binary(payload));
                    }
                    fragment = Some((opcode == 0x1, payload));
                }
                0x0 => {
                    let Some((is_text, mut acc)) = fragment.take() else {
                        return Err(WsClientError::Io(
                            "unexpected continuation frame".to_string(),
                        ));
                    };
                    if payload.len() > self.max_message_bytes.saturating_sub(acc.len()) {
                        return Err(WsClientError::Capacity {
                            limit: self.max_message_bytes,
                        });
                    }
                    acc.extend_from_slice(&payload);
                    if fin {
                        return Ok(if is_text {
                            WsEvent::Text(acc)
                        } else {
                            WsEvent::Binary(acc)
                        });
                    }
                    fragment = Some((is_text, acc));
                }
                0x8 => {
                    let _ =
                        timeout(Duration::from_millis(100), self.send_frame(0x8, &payload)).await;
                    return Ok(WsEvent::Close);
                }
                0x9 => {
                    timeout(Duration::from_secs(5), self.send_frame(0xA, &payload))
                        .await
                        .map_err(|_| WsClientError::Timeout)??;
                }
                0xA => {}
                _ => {
                    return Err(WsClientError::Io(format!(
                        "unsupported websocket opcode {opcode}"
                    )));
                }
            }
        }
    }

    async fn read_frame(&mut self) -> Result<(bool, u8, Vec<u8>), WsClientError> {
        self.fill(2).await?;
        let b0 = self.left[0];
        let b1 = self.left[1];
        let fin = (b0 & 0x80) != 0;
        if (b0 & 0x70) != 0 {
            return Err(WsClientError::Io(
                "unexpected websocket RSV bits".to_string(),
            ));
        }
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        if masked {
            return Err(WsClientError::Io(
                "masked server frame rejected: RFC 6455 server frames must be unmasked".to_string(),
            ));
        }
        let mut hdr_len = 2usize;
        let len7 = b1 & 0x7f;
        let payload_len: u64 = match len7 {
            126 => {
                hdr_len = 4;
                self.fill(4).await?;
                u64::from(u16::from_be_bytes([self.left[2], self.left[3]]))
            }
            127 => {
                hdr_len = 10;
                self.fill(10).await?;
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&self.left[2..10]);
                let v = u64::from_be_bytes(bytes);
                if (v >> 63) != 0 {
                    return Err(WsClientError::Io(
                        "invalid 64-bit websocket frame length".to_string(),
                    ));
                }
                v
            }
            n => u64::from(n),
        };
        if opcode >= 0x8 && (!fin || payload_len > 125) {
            return Err(WsClientError::Io("invalid control frame".to_string()));
        }
        let plen = usize::try_from(payload_len).map_err(|_| WsClientError::Capacity {
            limit: self.max_message_bytes,
        })?;
        if plen > self.max_message_bytes {
            return Err(WsClientError::Capacity {
                limit: self.max_message_bytes,
            });
        }
        self.fill(hdr_len + plen).await?;
        let payload = self.left[hdr_len..hdr_len + plen].to_vec();
        let consumed = hdr_len + plen;
        self.left.drain(..consumed);
        Ok((fin, opcode, payload))
    }

    async fn fill(&mut self, needed: usize) -> Result<(), WsClientError> {
        while self.left.len() < needed {
            let mut tmp = [0u8; 16 * 1024];
            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| WsClientError::Io(format!("websocket read failed: {e}")))?;
            if n == 0 {
                return Err(WsClientError::Closed);
            }
            self.left.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), WsClientError> {
        let mask_arr = Uuid::new_v4();
        let mask = &mask_arr.as_bytes()[..4];
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0f));
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream
            .write_all(&frame)
            .await
            .map_err(|e| WsClientError::Io(format!("websocket write failed: {e}")))
    }

    pub(crate) async fn close(&mut self) {
        let _ = self.send_frame(0x8, &[]).await;
        let _ = self.stream.shutdown().await;
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn websocket_accept(key: &str) -> String {
    let mut material = Vec::with_capacity(key.len() + WS_GUID.len());
    material.extend_from_slice(key.as_bytes());
    material.extend_from_slice(WS_GUID);
    base64_encode(&sha1_digest(&material))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 72) & !63);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = msg.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 80];
        let (words, _) = block.as_chunks::<4>();
        for (i, word) in words.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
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
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StreamStatus;

    fn hex_lower(bytes: &[u8]) -> String {
        let mut s = String::new();
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn base64_and_sha1_rfc_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(
            hex_lower(&sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex_lower(&sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_event_handles_ping_pong_and_64bit_extended_length() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                tokio::io::AsyncReadExt::read_exact(&mut stream, &mut byte)
                    .await
                    .unwrap();
                head.push(byte[0]);
            }
            let key_line = String::from_utf8_lossy(&head)
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key:"))
                .unwrap()
                .split_once(':')
                .unwrap()
                .1
                .trim()
                .to_string();
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                websocket_accept(&key_line)
            );
            tokio::io::AsyncWriteExt::write_all(&mut stream, resp.as_bytes())
                .await
                .unwrap();
            let mut wire = vec![0x89, 4, b'p', b'i', b'n', b'g'];
            wire.push(0x81);
            wire.push(127);
            wire.extend_from_slice(&(70_000u64).to_be_bytes());
            wire.extend(std::iter::repeat_n(b'a', 70_000));
            tokio::io::AsyncWriteExt::write_all(&mut stream, &wire)
                .await
                .unwrap();

            let mut pong_head = [0u8; 2];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut pong_head)
                .await
                .unwrap();
            assert_eq!(pong_head, [0x8a, 0x84]);
            let mut mask = [0u8; 4];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut mask)
                .await
                .unwrap();
            let mut pong_body = [0u8; 4];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut pong_body)
                .await
                .unwrap();
            let mut payload = Vec::new();
            for (i, b) in pong_body.iter().enumerate() {
                payload.push(b ^ mask[i % 4]);
            }
            assert_eq!(&payload, b"ping");
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let url = Url::parse(&format!("ws://127.0.0.1:{port}/logs")).unwrap();
        let mut client = connect_ws(&url, "secret", 100_000).await.unwrap();
        let ev = client.read_event().await.unwrap();
        match ev {
            WsEvent::Text(text) => {
                assert_eq!(text.len(), 70_000);
                assert!(text.iter().all(|b| *b == b'a'));
            }
            other => panic!("expected text event, got {other:?}"),
        }
        server.await.unwrap();
    }
    async fn raw_101_server(
        connection_header: Option<&'static str>,
        tail: Vec<u8>,
        drop_listener_immediately: bool,
        hold_after_ms: u64,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            if drop_listener_immediately {
                drop(listener);
            }
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                tokio::io::AsyncReadExt::read_exact(&mut stream, &mut byte)
                    .await
                    .unwrap();
                head.push(byte[0]);
            }
            let key_line = String::from_utf8_lossy(&head)
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key:"))
                .unwrap()
                .split_once(':')
                .unwrap()
                .1
                .trim()
                .to_string();
            let mut resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n",
                websocket_accept(&key_line)
            );
            if let Some(ch) = connection_header {
                resp.push_str(&format!("Connection: {ch}\r\n"));
            }
            resp.push_str("\r\n");
            let mut wire = resp.into_bytes();
            wire.extend_from_slice(&tail);
            tokio::io::AsyncWriteExt::write_all(&mut stream, &wire)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(hold_after_ms)).await;
        });
        (port, handle)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handshake_101_rejects_missing_or_non_upgrade_connection_token() {
        for conn in [None, Some("keep-alive, close"), Some("upgrades, close")] {
            let (port, server) = raw_101_server(conn, Vec::new(), false, 500).await;
            let ws_url = Url::parse(&format!("ws://127.0.0.1:{port}/traffic")).unwrap();
            let res = timeout(Duration::from_secs(2), connect_ws(&ws_url, "secret", 1024))
                .await
                .expect("101 response returned promptly");
            assert!(
                matches!(res, Err(WsClientError::Io(_))),
                "expected handshake rejection for {conn:?}, got {res:?}"
            );
            server.abort();
        }

        let (port, server) = raw_101_server(None, Vec::new(), true, 100).await;
        let base = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let transport = crate::LocalTransport::with_base_url(base, "secret").unwrap();
        let err = timeout(Duration::from_secs(2), transport.traffic_stream())
            .await
            .unwrap()
            .expect_err("traffic_stream must fail on 101 missing Connection: Upgrade");
        assert!(
            matches!(err.kind, crate::ApiErrorKind::Transport { .. }),
            "protocol handshake failure must keep original Transport mapping, got {err:?}"
        );
        assert!(err.core_generation.is_some());
        assert_eq!(err.status(), None);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handshake_101_accepts_connection_token_list_and_delivers_unmasked_text() {
        let tail = vec![0x81, 5, b'h', b'e', b'l', b'l', b'o'];
        let (port, server) = raw_101_server(
            Some("  keep-alive ,  UpGrAdE  , chunked "),
            tail,
            false,
            200,
        )
        .await;
        let ws_url = Url::parse(&format!("ws://127.0.0.1:{port}/traffic")).unwrap();
        let mut client = connect_ws(&ws_url, "secret", 1024).await.unwrap();
        let ev = timeout(Duration::from_secs(2), client.read_event())
            .await
            .expect("unmasked frame delivered promptly")
            .unwrap();
        match ev {
            WsEvent::Text(bytes) => assert_eq!(bytes, b"hello"),
            other => panic!("expected text event, got {other:?}"),
        }
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn masked_server_frame_rejected_before_length_mask_or_payload_allocation() {
        let mut frame_head = vec![0x81, 0xff];
        frame_head.extend_from_slice(&(512u64 * 1024 * 1024).to_be_bytes());
        let (port, server) = raw_101_server(Some("Upgrade"), frame_head, false, 2000).await;
        let ws_url = Url::parse(&format!("ws://127.0.0.1:{port}/traffic")).unwrap();
        let mut client = connect_ws(&ws_url, "secret", 1024).await.unwrap();
        let res = timeout(Duration::from_millis(500), client.read_event())
            .await
            .expect("masked frame must be rejected from the 2-byte header without reading length/mask/payload");
        assert!(
            matches!(res, Err(WsClientError::Io(_))),
            "expected immediate protocol rejection for masked server frame, got {res:?}"
        );
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn masked_valid_json_server_frame_is_never_delivered_and_enters_error_reconnect() {
        let plain = b"{\"up\":99,\"down\":1}";
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut wire = vec![0x81, 0x80 | (plain.len() as u8)];
        wire.extend_from_slice(&mask);
        for (i, b) in plain.iter().enumerate() {
            wire.push(b ^ mask[i % 4]);
        }
        let (port, server) = raw_101_server(Some("Upgrade"), wire, true, 300).await;
        let base = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let transport = crate::LocalTransport::with_base_url(base, "secret").unwrap();
        let options = crate::StreamOptions::default().with_max_message_bytes(4096);
        let stream = transport
            .traffic_stream_with_options(options)
            .await
            .unwrap();
        let mut status_rx = stream.watch_status();
        let status = timeout(
            Duration::from_secs(3),
            status_rx.wait_for(|s| {
                matches!(
                    s,
                    StreamStatus::Reconnecting { .. } | StreamStatus::Closed { .. }
                )
            }),
        )
        .await
        .expect("stream must surface protocol error status")
        .unwrap()
        .clone();
        match status {
            StreamStatus::Reconnecting { error, .. }
            | StreamStatus::Closed { error: Some(error) } => {
                assert!(
                    matches!(error.kind, crate::ApiErrorKind::Transport { .. }),
                    "expected Transport protocol error, got {error:?}"
                );
            }
            other => panic!("expected error status, got {other:?}"),
        }
        if let Ok(Some(ev)) = timeout(Duration::from_millis(200), stream.recv()).await {
            panic!("masked server payload must never be delivered as business data: {ev:?}");
        }
        server.abort();
    }
}
