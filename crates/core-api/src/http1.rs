use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use url::{Host, Url};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpClientError {
    Timeout,
    Transport(String),
}

#[derive(Debug, Clone)]
pub struct LoopbackHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub content_length: Option<u64>,
    pub body: Vec<u8>,
    pub exceeded_limit: bool,
}

impl LoopbackHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub fn is_valid_header_secret(secret: &str) -> bool {
    secret.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

#[derive(Debug, Clone, Copy)]
pub struct LoopbackRequest<'a> {
    pub url: &'a Url,
    pub method: &'a str,
    pub path_and_query: &'a str,
    pub bearer_secret: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub body: &'a [u8],
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
    pub success_max_bytes: usize,
    pub error_max_bytes: usize,
}

pub async fn send_loopback_request(
    req: LoopbackRequest<'_>,
) -> Result<LoopbackHttpResponse, HttpClientError> {
    if req.url.scheme() != "http" || req.total_timeout.is_zero() || req.connect_timeout.is_zero() {
        return Err(HttpClientError::Transport(
            "invalid loopback HTTP request parameters".to_string(),
        ));
    }
    if let Some(secret) = req.bearer_secret
        && !is_valid_header_secret(secret)
    {
        return Err(HttpClientError::Transport(
            "invalid authorization header value".to_string(),
        ));
    }
    if req.method.is_empty()
        || !req
            .method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-')
        || !req.path_and_query.starts_with('/')
        || req.path_and_query.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(HttpClientError::Transport(
            "invalid loopback HTTP method or request target".to_string(),
        ));
    }

    match timeout(
        req.total_timeout,
        run_request(LoopbackRequest {
            connect_timeout: req.connect_timeout.min(req.total_timeout),
            ..req
        }),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(HttpClientError::Timeout),
    }
}

fn transport_msg(msg: impl Into<String>) -> HttpClientError {
    HttpClientError::Transport(msg.into())
}

async fn connect_loopback(
    url: &Url,
    connect_timeout: Duration,
) -> Result<TcpStream, HttpClientError> {
    let port = url.port_or_known_default().unwrap_or(80);
    let mut addrs: Vec<SocketAddr> = match url.host() {
        Some(Host::Ipv4(ip)) if ip.is_loopback() => vec![SocketAddr::new(ip.into(), port)],
        Some(Host::Ipv6(ip)) if ip.is_loopback() => vec![SocketAddr::new(ip.into(), port)],
        Some(Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
            let resolved = tokio::net::lookup_host(("localhost", port))
                .await
                .map_err(|e| transport_msg(format!("localhost resolution failed: {e}")))?;
            resolved.filter(|a| a.ip().is_loopback()).collect()
        }
        _ => return Err(transport_msg("controller host is not loopback")),
    };
    if addrs.is_empty() {
        return Err(transport_msg("loopback host resolved to no addresses"));
    }
    addrs.dedup();
    let mut last_err: Option<HttpClientError> = None;
    for addr in addrs {
        match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(transport_msg(format!("loopback connect failed: {e}"))),
            Err(_) => last_err = Some(HttpClientError::Timeout),
        }
    }
    Err(last_err.unwrap_or_else(|| transport_msg("loopback connect failed")))
}

fn host_header_value(url: &Url, port: u16) -> String {
    match url.host() {
        Some(Host::Ipv6(ip)) => format!("[{ip}]:{port}"),
        Some(Host::Ipv4(ip)) => format!("{ip}:{port}"),
        _ => format!("{}:{port}", url.host_str().unwrap_or("127.0.0.1")),
    }
}

async fn run_request(req: LoopbackRequest<'_>) -> Result<LoopbackHttpResponse, HttpClientError> {
    let LoopbackRequest {
        url,
        method,
        path_and_query,
        bearer_secret,
        content_type,
        body,
        connect_timeout,
        success_max_bytes,
        error_max_bytes,
        ..
    } = req;
    let port = url.port_or_known_default().unwrap_or(80);
    let mut stream = connect_loopback(url, connect_timeout).await?;

    let mut req = String::with_capacity(256);
    req.push_str(method);
    req.push(' ');
    req.push_str(path_and_query);
    req.push_str(" HTTP/1.1\r\nHost: ");
    req.push_str(&host_header_value(url, port));
    req.push_str("\r\nConnection: close\r\nAccept: */*\r\n");
    if let Some(secret) = bearer_secret {
        req.push_str("Authorization: Bearer ");
        req.push_str(secret);
        req.push_str("\r\n");
    }
    if let Some(ct) = content_type {
        if ct.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(transport_msg("invalid content-type header"));
        }
        req.push_str("Content-Type: ");
        req.push_str(ct);
        req.push_str("\r\n");
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));

    let mut wire = req.into_bytes();
    wire.extend_from_slice(body);
    stream
        .write_all(&wire)
        .await
        .map_err(|e| transport_msg(format!("request write failed: {e}")))?;

    let mut reader = SocketReader {
        stream,
        buf: Vec::new(),
        pos: 0,
    };

    let mut header_block: Option<Vec<u8>> = None;
    for _ in 0..4 {
        let raw_head = reader.read_headers().await?;
        let status = parse_status(&raw_head)?;
        if (100..200).contains(&status) {
            continue;
        }
        header_block = Some(raw_head);
        break;
    }
    let raw_head =
        header_block.ok_or_else(|| transport_msg("unexpected informational response"))?;
    let headers = parse_headers(&raw_head)?;
    let status = parse_status(&raw_head)?;

    let content_length = {
        let values: Vec<&str> = headers
            .iter()
            .filter(|(k, _)| k == "content-length")
            .map(|(_, v)| v.as_str())
            .collect();
        if values.is_empty() {
            None
        } else {
            let parsed: Result<Vec<u64>, _> =
                values.iter().map(|v| v.trim().parse::<u64>()).collect();
            let parsed = parsed.map_err(|_| transport_msg("invalid Content-Length header"))?;
            if parsed.iter().any(|v| *v != parsed[0]) {
                return Err(transport_msg("conflicting Content-Length headers"));
            }
            Some(parsed[0])
        }
    };

    let chunked = headers.iter().any(|(k, v)| {
        k == "transfer-encoding"
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
    });
    let cap = if (200..300).contains(&status) {
        success_max_bytes
    } else {
        error_max_bytes
    };
    let head_only = method == "HEAD" || status == 204 || status == 304;

    let mut response = LoopbackHttpResponse {
        status,
        headers,
        content_length,
        body: Vec::new(),
        exceeded_limit: false,
    };

    if head_only {
        return Ok(response);
    }

    if chunked {
        loop {
            let line = reader.read_crlf_line(MAX_CHUNK_LINE_BYTES).await?;
            let size_str = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_str, 16)
                .map_err(|_| transport_msg("invalid chunk size"))?;
            if size == 0 {
                let mut trailer_bytes = 0usize;
                loop {
                    let trailer = reader.read_crlf_line(MAX_CHUNK_LINE_BYTES).await?;
                    if trailer.is_empty() {
                        break;
                    }
                    trailer_bytes += trailer.len();
                    if trailer_bytes > MAX_TRAILER_BYTES {
                        return Err(transport_msg("chunk trailers exceeded limit"));
                    }
                }
                break;
            }
            if size > cap.saturating_sub(response.body.len()) {
                response.exceeded_limit = true;
                response.body.clear();
                return Ok(response);
            }
            let mut chunk = vec![0u8; size];
            reader.read_exact_into(&mut chunk).await?;
            response.body.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            reader.read_exact_into(&mut crlf).await?;
            if &crlf != b"\r\n" {
                return Err(transport_msg("invalid chunk terminator"));
            }
        }
        return Ok(response);
    }

    if let Some(len) = content_length {
        if len > cap as u64 {
            response.exceeded_limit = true;
            return Ok(response);
        }
        let mut out = vec![0u8; len as usize];
        reader.read_exact_into(&mut out).await?;
        response.body = out;
        return Ok(response);
    }

    let mut tmp = [0u8; 16 * 1024];
    loop {
        let n = reader.read_some(&mut tmp).await?;
        if n == 0 {
            break;
        }
        if tmp[..n].len() > cap.saturating_sub(response.body.len()) {
            response.exceeded_limit = true;
            response.body.clear();
            return Ok(response);
        }
        response.body.extend_from_slice(&tmp[..n]);
    }
    Ok(response)
}

fn parse_status(raw_head: &[u8]) -> Result<u16, HttpClientError> {
    let text =
        std::str::from_utf8(raw_head).map_err(|_| transport_msg("non-UTF8 HTTP response head"))?;
    let first = text
        .split("\r\n")
        .next()
        .ok_or_else(|| transport_msg("missing HTTP status line"))?;
    let mut parts = first.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(transport_msg("unsupported HTTP status line"));
    }
    parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|code| (100..600).contains(code))
        .ok_or_else(|| transport_msg("invalid HTTP status code"))
}

fn parse_headers(raw_head: &[u8]) -> Result<Vec<(String, String)>, HttpClientError> {
    let text = std::str::from_utf8(raw_head).map_err(|_| transport_msg("non-UTF8 HTTP headers"))?;
    let mut out = Vec::new();
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(transport_msg("obsolete folded HTTP header rejected"));
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| transport_msg("malformed HTTP header line"))?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
            return Err(transport_msg("invalid HTTP header name"));
        }
        if v.bytes().any(|b| b < 0x20 && b != b'\t') {
            return Err(transport_msg("invalid HTTP header value"));
        }
        out.push((k.to_ascii_lowercase(), v.trim().to_string()));
    }
    Ok(out)
}

struct SocketReader {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl SocketReader {
    async fn read_some(&mut self, out: &mut [u8]) -> Result<usize, HttpClientError> {
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(out.len());
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Ok(n);
        }
        self.stream
            .read(out)
            .await
            .map_err(|e| transport_msg(format!("response read failed: {e}")))
    }

    async fn read_exact_into(&mut self, mut out: &mut [u8]) -> Result<(), HttpClientError> {
        while !out.is_empty() {
            let mut tmp = [0u8; 16 * 1024];
            let want = out.len().min(tmp.len());
            let n = self.read_some(&mut tmp[..want]).await?;
            if n == 0 {
                return Err(transport_msg("truncated HTTP response body"));
            }
            out[..n].copy_from_slice(&tmp[..n]);
            out = &mut out[n..];
        }
        Ok(())
    }

    async fn read_headers(&mut self) -> Result<Vec<u8>, HttpClientError> {
        let mut head = Vec::new();
        let mut tmp = [0u8; 8 * 1024];
        loop {
            if self.pos < self.buf.len() {
                let end = find_double_crlf(&self.buf, self.pos);
                let consume_end = match end {
                    Some(idx) => idx + 4,
                    None => self.buf.len(),
                };
                head.extend_from_slice(&self.buf[self.pos..consume_end]);
                self.pos = consume_end;
                if end.is_some() {
                    self.buf.drain(..self.pos);
                    self.pos = 0;
                    return Ok(head);
                }
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            if head.len() > MAX_HEADER_BYTES {
                return Err(transport_msg("HTTP response headers exceeded limit"));
            }
            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| transport_msg(format!("response header read failed: {e}")))?;
            if n == 0 {
                return Err(transport_msg(
                    "connection closed before HTTP response headers",
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_crlf_line(&mut self, max_line: usize) -> Result<String, HttpClientError> {
        let mut line: Vec<u8> = Vec::with_capacity(32);
        loop {
            if self.pos < self.buf.len() {
                if let Some(rel) = self.buf[self.pos..].windows(2).position(|w| w == b"\r\n") {
                    let end = self.pos + rel;
                    line.extend_from_slice(&self.buf[self.pos..end]);
                    self.pos = end + 2;
                    if line.len() > max_line {
                        return Err(transport_msg("HTTP line exceeded limit"));
                    }
                    self.buf.drain(..self.pos);
                    self.pos = 0;
                    return String::from_utf8(line)
                        .map_err(|_| transport_msg("non-ASCII chunk size line"));
                }
                line.extend_from_slice(&self.buf[self.pos..]);
                if line.len() > max_line {
                    return Err(transport_msg("HTTP line exceeded limit"));
                }
                self.buf.clear();
                self.pos = 0;
            }
            let mut tmp = [0u8; 4 * 1024];
            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| transport_msg(format!("response read failed: {e}")))?;
            if n == 0 {
                return Err(transport_msg("truncated HTTP chunked body"));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

fn find_double_crlf(haystack: &[u8], start: usize) -> Option<usize> {
    haystack
        .get(start..)?
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|rel| start + rel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chunked_response_decodes_and_preserves_initial_body_bytes() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let resp = send_loopback_request(LoopbackRequest {
            url: &url,
            method: "GET",
            path_and_query: "/x",
            bearer_secret: Some("s3cr3t"),
            content_type: None,
            body: b"",
            connect_timeout: Duration::from_secs(2),
            total_timeout: Duration::from_secs(3),
            success_max_bytes: 1024,
            error_max_bytes: 256,
        })
        .await
        .unwrap();
        assert_eq!(resp.status, 200);
        assert!(!resp.exceeded_limit);
        assert_eq!(&resp.body, b"hello world");
        server.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_content_length_aborts_before_reading_body() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            // Hold socket open: a client reading the body would time out instead of aborting early.
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let resp = send_loopback_request(LoopbackRequest {
            url: &url,
            method: "GET",
            path_and_query: "/big",
            bearer_secret: None,
            content_type: None,
            body: b"",
            connect_timeout: Duration::from_secs(2),
            total_timeout: Duration::from_millis(800),
            success_max_bytes: 1024,
            error_max_bytes: 512,
        })
        .await
        .unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.exceeded_limit);
        assert!(resp.body.is_empty());
        server.abort();
    }
}
