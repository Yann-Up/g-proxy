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
/// Redacts explicit secrets, bearer tokens, share/http(s) URLs (userinfo, path, query, fragment),
/// and snake_case/kebab-case credential keys in `key=value`, JSON, and `Authorization:` forms.
/// Delegates to the single shared redactor in `service_ipc::redact` (design §11.5).
pub fn redact_line(raw: &str, secrets: &[&str]) -> String {
    service_ipc::redact::redact_log_line(raw, secrets)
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
    fn delegates_to_service_ipc_redactor_with_consistent_output() {
        let cases = [
            "trojan://trojanPassSecret@example.com:443?x=1 after",
            r#"password="outer "inner secret words" trailingsecret" tailmarker"#,
            r#"{"access_token":"at-secret","api_key":"ak-secret"}"#,
            "socks5://u:socksSecret@127.0.0.1:1080 socks://u:socksSecret2@127.0.0.1:1081",
            "wss://u:wssSecret@example.com/ws?token=tokSecret wss://example.com/<redacted>",
            "wg://wireguardSecret@example.com:51820 http://u:httpSecret@example.com/p?q=1",
        ];
        for input in cases {
            assert_eq!(
                redact_line(input, &[]),
                service_ipc::redact::redact_log_line(input, &[]),
                "drift from shared redactor for {input}"
            );
            assert_eq!(
                redact_line(input, &[]),
                service_ipc::redact::redact_text(
                    input,
                    &[],
                    service_ipc::redact::MAX_LOG_LINE_CHARS
                )
            );
        }
    }

    #[test]
    fn unicode_whitespace_and_non_matching_bearer_match_shared_redactor() {
        let cases = [
            "Bearer\u{00A0}UnicodeSpaceSecret",
            "Bearer\u{2003}EmSpaceSecret password\u{00A0}=\u{2003}AfterNbspSecret tail",
            "\"access_token\"\u{2003}:\u{00A0}\"TokenAfterUnicodeSpace\"",
            "prefix notbearer suffix embearer_token bearer_nope",
            "head notbearer keep Bearer\u{00A0}SecretInside\u{3000}tail-end",
            "password\u{3000}=\u{00A0}IdeographicSpaceSecret after",
        ];
        for input in cases {
            let clean = redact_line(input, &[]);
            assert_eq!(clean, service_ipc::redact::redact_log_line(input, &[]));
            assert_eq!(
                clean,
                service_ipc::redact::redact_text(
                    input,
                    &[],
                    service_ipc::redact::MAX_LOG_LINE_CHARS
                )
            );
            for bad in [
                "UnicodeSpaceSecret",
                "EmSpaceSecret",
                "AfterNbspSecret",
                "TokenAfterUnicodeSpace",
                "SecretInside",
                "IdeographicSpaceSecret",
            ] {
                assert!(!clean.contains(bad), "leaked {bad} in {clean}");
            }
        }
        assert_eq!(
            redact_line("prefix notbearer suffix", &[]),
            "prefix notbearer suffix"
        );
        let mixed = redact_line(
            "head notbearer Bearer\u{2003}SecretA end1 embearer end2",
            &[],
        );
        assert!(
            mixed.starts_with("head notbearer Bearer") && mixed.ends_with("end1 embearer end2"),
            "{mixed}"
        );
        assert!(!mixed.contains("SecretA"));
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
