use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt};

pub const DEFAULT_CORE_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_CORE_LOG_BACKUPS: usize = 3;
pub const MAX_MEMORY_LOG_LINES: usize = 200;
const MAX_LINE_BYTES: usize = 8192;
const MAX_REDACTED_LINE_CHARS: usize = 2048;

const CREDENTIAL_KEYS: [&str; 11] = [
    "access_token",
    "authorization",
    "password",
    "api_key",
    "apikey",
    "secret",
    "passwd",
    "token",
    "cookie",
    "auth",
    "pwd",
];

/// Redacts explicit secrets, bearer tokens, embedded/quoted URLs (query + credential path), and
/// case-insensitive credential keys in `key=value`, JSON, and `Authorization:` forms (design §11.5).
pub fn redact_line(raw: &str, secrets: &[&str]) -> String {
    let mut text = raw.to_string();
    for secret in secrets.iter().filter(|s| s.len() >= 4) {
        if text.contains(secret) {
            text = text.replace(secret, "<redacted>");
        }
    }
    text = redact_embedded_urls(&text);
    text = redact_credential_keys_and_bearer(&text);

    let mut bounded: String = text.chars().take(MAX_REDACTED_LINE_CHARS).collect();
    if text.chars().count() > MAX_REDACTED_LINE_CHARS {
        bounded.push('…');
    }
    bounded
}

fn is_url_stop_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | ')' | '(')
}

fn is_trailing_url_punct(c: char) -> bool {
    matches!(c, ',' | '.' | ';' | ':' | '!' | '?' | ']' | '}' | ')')
}

fn find_ci(haystack: &str, needle_lower: &str, from: usize) -> Option<usize> {
    if from >= haystack.len() {
        return None;
    }
    let slice = &haystack[from..];
    let bytes = slice.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return None;
    }
    for i in 0..=(bytes.len() - needle.len()) {
        if bytes[i].is_ascii() && bytes[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            return Some(from + i);
        }
    }
    None
}

fn redact_url_token(token: &str) -> String {
    if let Ok(u) = url::Url::parse(token)
        && let Some(host) = u.host_str()
    {
        let host_clean = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let host_port = match u.port() {
            Some(p) => format!("{host_clean}:{p}"),
            None => host_clean,
        };
        if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
            return format!("{}://{}{}", u.scheme(), host_port, "/<redacted>");
        }
        return format!("{}://{}", u.scheme(), host_port);
    }
    "<redacted-url>".to_string()
}

fn redact_embedded_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while cursor < text.len() {
        let next_https = find_ci(text, "https://", cursor);
        let next_http = find_ci(text, "http://", cursor);
        let next = match (next_https, next_http) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(start) = next else {
            out.push_str(&text[cursor..]);
            break;
        };
        out.push_str(&text[cursor..start]);
        let mut end = start;
        for (offset, ch) in text[start..].char_indices() {
            if offset > 0 && is_url_stop_char(ch) {
                end = start + offset;
                break;
            }
            end = start + offset + ch.len_utf8();
        }
        if end == start {
            out.push_str("<redacted-url>");
            cursor = start + 1;
            continue;
        }
        let raw_url = &text[start..end];
        let trimmed = raw_url.trim_end_matches(is_trailing_url_punct);
        let trailing = &raw_url[trimmed.len()..];
        out.push_str(&redact_url_token(trimmed));
        out.push_str(trailing);
        cursor = end;
    }
    out
}

fn prev_is_boundary(s: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let before = &s[..idx];
    before
        .chars()
        .next_back()
        .map(|c| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(true)
}

fn redact_credential_keys_and_bearer(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let lower = text.to_ascii_lowercase();

    while i < text.len() {
        let mut handled = false;
        if prev_is_boundary(text, i) {
            // Bearer token form outside or after Authorization header.
            if lower[i..].starts_with("bearer")
                && lower[i + 6..]
                    .chars()
                    .next()
                    .is_some_and(char::is_whitespace)
            {
                let mut j = i + 6;
                while j < text.len() {
                    let ch = text[j..].chars().next().unwrap();
                    if !ch.is_whitespace() {
                        break;
                    }
                    j += ch.len_utf8();
                }
                let mut end = j;
                for (off, ch) in text[j..].char_indices() {
                    if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';') {
                        end = j + off;
                        break;
                    }
                    end = j + off + ch.len_utf8();
                }
                if end == j {
                    end = text.len();
                }
                out.push_str("Bearer <redacted>");
                i = end;
                continue;
            }

            'keys: for key in CREDENTIAL_KEYS {
                if !lower[i..].starts_with(key) {
                    continue;
                }
                let after_key = i + key.len();
                let mut j = after_key;
                // Optional closing quote from a JSON object key: "password": "..."
                if j < text.len() {
                    let ch = text[j..].chars().next().unwrap();
                    if ch == '"' || ch == '\'' {
                        j += 1;
                    }
                }
                while j < text.len() {
                    let ch = text[j..].chars().next().unwrap();
                    if ch.is_whitespace() {
                        j += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if j >= text.len() {
                    continue;
                }
                let sep = text[j..].chars().next().unwrap();
                if sep != '=' && sep != ':' {
                    continue 'keys;
                }
                let mut v = j + sep.len_utf8();
                while v < text.len() {
                    let ch = text[v..].chars().next().unwrap();
                    if ch.is_whitespace() {
                        v += ch.len_utf8();
                    } else {
                        break;
                    }
                }

                if lower[v..].starts_with("bearer")
                    && lower[v + 6..]
                        .chars()
                        .next()
                        .is_some_and(char::is_whitespace)
                {
                    out.push_str(&text[i..v]);
                    out.push_str("Bearer <redacted>");
                    let mut t = v + 6;
                    while t < text.len() {
                        let ch = text[t..].chars().next().unwrap();
                        if !ch.is_whitespace() {
                            break;
                        }
                        t += ch.len_utf8();
                    }
                    while t < text.len() {
                        let ch = text[t..].chars().next().unwrap();
                        if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';') {
                            break;
                        }
                        t += ch.len_utf8();
                    }
                    i = t;
                    handled = true;
                    break 'keys;
                }

                out.push_str(&text[i..v]);
                if v < text.len() {
                    let first = text[v..].chars().next().unwrap();
                    if first == '"' || first == '\'' {
                        let quote = first;
                        let content_start = v + 1;
                        let mut close = content_start;
                        while close < text.len() {
                            let ch = text[close..].chars().next().unwrap();
                            if ch == quote {
                                break;
                            }
                            close += ch.len_utf8();
                        }
                        if close == content_start {
                            // Empty value: keep quotes, no secret.
                            out.push(quote);
                            out.push(quote);
                        } else {
                            out.push('"');
                            out.push_str("<redacted>");
                            out.push('"');
                        }
                        i = if close < text.len() { close + 1 } else { close };
                    } else {
                        let mut end = v;
                        for (off, ch) in text[v..].char_indices() {
                            if ch.is_whitespace() || matches!(ch, '&' | '"' | '\'' | ',' | ';') {
                                end = v + off;
                                break;
                            }
                            end = v + off + ch.len_utf8();
                        }
                        if end == v {
                            end = text.len();
                        }
                        out.push_str("<redacted>");
                        i = end;
                    }
                } else {
                    i = v;
                }
                handled = true;
                break 'keys;
            }
        }

        if handled {
            continue;
        }

        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

#[derive(Debug, Clone, Default)]
pub struct LogBuffer {
    inner: Arc<Mutex<VecDeque<String>>>,
}

impl LogBuffer {
    pub fn push(&self, line: String) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_MEMORY_LOG_LINES {
            guard.pop_front();
        }
        guard.push_back(line);
    }

    pub fn tail(&self, max_lines: usize) -> Vec<String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let n = max_lines.min(MAX_MEMORY_LOG_LINES).min(guard.len());
        guard.iter().skip(guard.len() - n).cloned().collect()
    }

    pub fn summary(&self, max_lines: usize) -> String {
        self.tail(max_lines).join("\n")
    }
}

struct RotatingFile {
    path: PathBuf,
    max_bytes: u64,
    max_backups: usize,
    current_size: u64,
}

impl RotatingFile {
    fn new(dir: &Path, file_name: &str, max_bytes: u64, max_backups: usize) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join(file_name);
        let current_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            max_bytes: max_bytes.max(4096),
            max_backups,
            current_size,
        })
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        if self.current_size > 0 && self.current_size + bytes.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        let mut f = opts.open(&self.path)?;
        f.write_all(&bytes)?;
        self.current_size += bytes.len() as u64;
        Ok(())
    }

    fn rotated_name(&self, index: usize) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(format!(".{index}"));
        PathBuf::from(os)
    }

    fn rotate(&mut self) -> io::Result<()> {
        for idx in (1..self.max_backups).rev() {
            let from = self.rotated_name(idx);
            let to = self.rotated_name(idx + 1);
            if from.exists() {
                let _ = fs::remove_file(&to);
                fs::rename(&from, &to)?;
            }
        }
        if self.max_backups >= 1 {
            let first = self.rotated_name(1);
            if first.exists() {
                let _ = fs::remove_file(&first);
            }
            if self.path.exists() {
                fs::rename(&self.path, &first)?;
            }
        } else if self.path.exists() {
            fs::remove_file(&self.path)?;
        }
        self.current_size = 0;
        Ok(())
    }
}

struct LineFramer {
    pending: Vec<u8>,
    overflowing: bool,
}

impl LineFramer {
    fn new() -> Self {
        Self {
            pending: Vec::with_capacity(1024),
            overflowing: false,
        }
    }

    fn feed(&mut self, chunk: &[u8], out: &mut Vec<String>) {
        for &byte in chunk {
            if byte == b'\n' {
                self.flush_line(out);
            } else if !self.overflowing {
                if self.pending.len() >= MAX_LINE_BYTES {
                    self.overflowing = true;
                } else if byte != b'\r' {
                    self.pending.push(byte);
                }
            }
        }
    }

    fn finish(&mut self, out: &mut Vec<String>) {
        if !self.pending.is_empty() || self.overflowing {
            self.flush_line(out);
        }
    }

    fn flush_line(&mut self, out: &mut Vec<String>) {
        if self.pending.is_empty() && !self.overflowing {
            return;
        }
        let mut text = String::from_utf8_lossy(&self.pending).into_owned();
        if self.overflowing {
            text.push_str(" …[truncated]");
        }
        out.push(text);
        self.pending.clear();
        self.overflowing = false;
    }
}

pub struct LogTasks {
    pub buffer: LogBuffer,
    pub task: tokio::task::JoinHandle<()>,
}

/// Spawns a single bounded-memory reader task draining both stdout and stderr so the child can
/// never block on a full pipe. Every emitted line is redacted and bounded; files rotate by size.
pub fn spawn_log_drain<R1, R2>(
    mut stdout: R1,
    mut stderr: R2,
    log_dir: PathBuf,
    secrets: Vec<String>,
    max_file_bytes: u64,
    max_backups: usize,
) -> LogTasks
where
    R1: AsyncRead + Unpin + Send + 'static,
    R2: AsyncRead + Unpin + Send + 'static,
{
    let buffer = LogBuffer::default();
    let task_buffer = buffer.clone();
    let handle = tokio::spawn(async move {
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let mut rot = RotatingFile::new(&log_dir, "core.log", max_file_bytes, max_backups).ok();
        let mut out_f = LineFramer::new();
        let mut err_f = LineFramer::new();
        let mut buf_out = [0u8; 8192];
        let mut buf_err = [0u8; 8192];
        let mut out_open = true;
        let mut err_open = true;
        let mut file_failed = false;

        loop {
            if !out_open && !err_open {
                break;
            }
            let mut lines: Vec<String> = Vec::new();
            tokio::select! {
                res = stdout.read(&mut buf_out), if out_open => {
                    match res {
                        Ok(0) | Err(_) => {
                            out_open = false;
                            out_f.finish(&mut lines);
                        }
                        Ok(n) => out_f.feed(&buf_out[..n], &mut lines),
                    }
                }
                res = stderr.read(&mut buf_err), if err_open => {
                    match res {
                        Ok(0) | Err(_) => {
                            err_open = false;
                            err_f.finish(&mut lines);
                        }
                        Ok(n) => err_f.feed(&buf_err[..n], &mut lines),
                    }
                }
            }
            for raw in lines {
                let clean = redact_line(&raw, &secret_refs);
                if let Some(rot) = rot.as_mut()
                    && let Err(e) = rot.write_line(&clean)
                    && !file_failed
                {
                    tracing::warn!(error = %e.kind(), "core log file write failed; continuing to drain pipes");
                    file_failed = true;
                }
                task_buffer.push(clean);
            }
        }
    });
    let _ = task_buffer;
    LogTasks {
        buffer,
        task: handle,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_bearer_urls_and_passwords() {
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let line = format!(
            "connect via https://sub.example.com/token/path?token=abc123 failed secret={secret} Authorization: Bearer {secret} password=hunter2 token=tok999 Bearer abc.def.ghi"
        );
        let clean = redact_line(&line, &[secret]);
        assert!(!clean.contains(secret), "secret leaked: {clean}");
        assert!(!clean.contains("abc123"), "url query leaked: {clean}");
        assert!(
            !clean.contains("/token/path"),
            "url credential path leaked: {clean}"
        );
        assert!(!clean.contains("hunter2"), "password leaked: {clean}");
        assert!(!clean.contains("tok999"), "token leaked: {clean}");
        assert!(
            !clean.contains("abc.def.ghi"),
            "bearer token leaked: {clean}"
        );
        assert!(clean.contains("https://sub.example.com/<redacted>"));
    }

    #[test]
    fn embedded_urls_quotes_and_credential_key_variants_redacted() {
        let cases = [
            (
                "url=https://host/private?token=abc123",
                &["abc123", "/private", "token=abc123"][..],
            ),
            (
                "(https://sub.example.com/a%2Fb?token=xyz987)",
                &["xyz987", "a%2Fb", "/a%2Fb"],
            ),
            (
                "\"https://sub.example.com/secret-path?q=hidden42\",",
                &["hidden42", "secret-path", "q=hidden42"],
            ),
            ("Password=HunterPass123", &["HunterPass123"]),
            ("PASSWORD=UpperSecret987 next=1", &["UpperSecret987"]),
            ("password=\"quoted pw 123\" tail", &["quoted pw 123"]),
            (
                "{\"password\":\"json-pass-77\",\"token\":\"json-tok-88\"}",
                &["json-pass-77", "json-tok-88"],
            ),
            (
                "Authorization: Bearer header.token.123",
                &["header.token.123"],
            ),
            (
                "proxy connect failed url='https://node.example/p?secret=insideurl' end",
                &["insideurl"],
            ),
        ];
        for (input, secrets) in cases {
            let out = redact_line(input, &[]);
            for s in secrets {
                assert!(!out.contains(s), "leaked {s:?} from {input:?}: {out}");
            }
            assert!(
                out.contains("<redacted>"),
                "expected redaction marker in {out}"
            );
        }
        let b = prev_is_boundary("foo_bar", 4);
        assert!(!b);
    }

    #[tokio::test]
    async fn exact_bytes_in_ring_files_and_error_summaries_have_no_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let (mut w1, r1) = tokio::io::duplex(262_144);
        let (w2, r2) = tokio::io::duplex(1024);
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let tasks = spawn_log_drain(
            r1,
            r2,
            dir.path().to_path_buf(),
            vec![secret.to_string()],
            4096,
            4,
        );
        let template = format!(
            "url=https://sub.example.com/private/xyz?token=querysecret123 password=pwsecret456 Password=\"quoted secret 789\" \"Authorization\": \"Bearer tokensecret111\" rawsecret={secret}\n"
        );
        for i in 0..300 {
            let line = format!("{i:04}: {template}");
            tokio::io::AsyncWriteExt::write_all(&mut w1, line.as_bytes())
                .await
                .unwrap();
        }
        drop(w1);
        drop(w2);

        for _ in 0..40 {
            let total_files = fs::read_dir(dir.path()).unwrap().count();
            if total_files >= 2 && tasks.buffer.tail(10).len() == 10 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        drop(tasks.task);

        let summary = tasks.buffer.summary(200);
        let mut file_blobs = Vec::new();
        for entry in fs::read_dir(dir.path()).unwrap() {
            let p = entry.unwrap().path();
            if p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("core.log")
            {
                file_blobs.push(String::from_utf8(fs::read(&p).unwrap()).unwrap());
            }
        }
        assert!(!file_blobs.is_empty());
        let combined_files = file_blobs.join("\n");
        for bad in [
            "querysecret123",
            "pwsecret456",
            "quoted secret 789",
            "tokensecret111",
            secret,
            "/private/xyz",
        ] {
            assert!(
                !summary.contains(bad),
                "memory summary leaked {bad}: {summary}"
            );
            assert!(!combined_files.contains(bad), "rotated files leaked {bad}");
        }
        assert!(combined_files.contains("https://sub.example.com/<redacted>"));
        assert!(summary.contains("<redacted>"));

        // Error summary path uses the same redactor.
        let err_summary = crate::supervisor::redact_for_error(&template, secret);
        assert!(!err_summary.contains("querysecret123"));
        assert!(!err_summary.contains("pwsecret456"));
        assert!(!err_summary.contains(secret));
    }

    #[test]
    fn framer_caps_unbroken_lines() {
        let mut framer = LineFramer::new();
        let mut out = Vec::new();
        framer.feed(&vec![b'x'; 50_000], &mut out);
        assert_eq!(
            out.len(),
            0,
            "no newline yet but framer buffered without emitting"
        );
        framer.feed(b"\nok\n", &mut out);
        assert_eq!(out.len(), 2);
        assert!(out[0].ends_with("[truncated]"));
        assert!(out[0].starts_with(&"x".repeat(MAX_LINE_BYTES)));
        assert_eq!(out[1], "ok");
    }

    #[test]
    fn rotation_bounds_total_file_volume() {
        let dir = tempfile::tempdir().unwrap();
        let mut rot = RotatingFile::new(dir.path(), "core.log", 4096, 2).unwrap();
        for i in 0..200 {
            rot.write_line(&format!("line {i:04} {}", "a".repeat(100)))
                .unwrap();
        }
        let mut total = 0u64;
        let mut count = 0;
        for e in fs::read_dir(dir.path()).unwrap() {
            total += e.unwrap().metadata().unwrap().len();
            count += 1;
        }
        assert_eq!(count, 3, "expected base + 2 backups, found {count} files");
        assert!(total <= 3 * 5000, "total log volume not bounded: {total}");
    }

    #[tokio::test]
    async fn log_drain_bounds_memory_and_redacts_secret() {
        let dir = tempfile::tempdir().unwrap();
        let (tx1, rx1) = tokio::io::duplex(65536);
        let (tx2, rx2) = tokio::io::duplex(65536);
        let tasks = spawn_log_drain(
            rx1,
            rx2,
            dir.path().to_path_buf(),
            vec!["s3cr3t-value".into()],
            65536,
            1,
        );
        let mut w1 = tx1;
        for i in 0..1000 {
            tokio::io::AsyncWriteExt::write_all(
                &mut w1,
                format!("line {i} password=s3cr3t-value\n").as_bytes(),
            )
            .await
            .unwrap();
        }
        drop(w1);
        drop(tx2);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(tasks.buffer.tail(2000).len(), MAX_MEMORY_LOG_LINES);
        assert!(tasks.buffer.summary(200).contains("<redacted>"));
        assert!(!tasks.buffer.summary(200).contains("s3cr3t-value"));
    }
}
