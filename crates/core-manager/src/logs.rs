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

/// Redacts explicit secrets, bearer tokens, URL query/credential paths, and `key=value` secrets
/// (design §11.5). Never outputs full URLs with queries.
pub fn redact_line(raw: &str, secrets: &[&str]) -> String {
    let mut text = raw.to_string();
    for secret in secrets.iter().filter(|s| s.len() >= 4) {
        if text.contains(secret) {
            text = text.replace(secret, "<redacted>");
        }
    }

    let tokens: Vec<&str> = text.split_whitespace().collect();
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut skip = 0usize;
    for (i, token) in tokens.iter().enumerate() {
        if skip > 0 {
            skip -= 1;
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if lower == "bearer" || lower == "bearer:" {
            out.push("Bearer <redacted>".to_string());
            skip = 1;
            continue;
        }
        if lower.starts_with("authorization:") || lower == "authorization" {
            out.push("Authorization: <redacted>".to_string());
            skip = 1;
            if tokens
                .get(i + 1)
                .is_some_and(|t| t.eq_ignore_ascii_case("Bearer"))
            {
                skip = 2;
            }
            continue;
        }
        if let Some(rest) = lower.strip_prefix("bearer=") {
            let prefix = &token[..token.len() - rest.len()];
            out.push(format!("{prefix}<redacted>"));
            continue;
        }
        if token.starts_with("http://") || token.starts_with("https://") {
            out.push(redact_url_token(token));
            continue;
        }
        if let Some((k, _)) = token.split_once('=')
            && matches!(
                k.to_ascii_lowercase().as_str(),
                "password" | "secret" | "token" | "passwd" | "pwd" | "auth"
            )
        {
            out.push(format!("{k}=<redacted>"));
            continue;
        }
        out.push((*token).to_string());
    }

    let joined = out.join(" ");
    let mut bounded: String = joined.chars().take(MAX_REDACTED_LINE_CHARS).collect();
    if joined.chars().count() > MAX_REDACTED_LINE_CHARS {
        bounded.push('…');
    }
    bounded
}

fn redact_url_token(token: &str) -> String {
    if let Ok(u) = url::Url::parse(token)
        && let Some(host) = u.host_str()
    {
        let host_port = match u.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
            return format!("{}://{}{}", u.scheme(), host_port, "/<redacted>");
        }
        return format!("{}://{}", u.scheme(), host_port);
    }
    "<url>".to_string()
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
