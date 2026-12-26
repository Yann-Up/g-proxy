use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::atomic_write::retry_on_sharing;

const FILE_QUEUE_CAPACITY: usize = 2048;
const FILE_WRITE_BATCH_MAX: usize = 256;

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
    writer: Option<BufWriter<File>>,
}

impl RotatingFile {
    fn new(dir: &Path, file_name: &str, max_bytes: u64, max_backups: usize) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join(file_name);
        let current_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let writer = Self::open_writer(&path)?;
        Ok(Self {
            path,
            max_bytes: max_bytes.max(4096),
            max_backups,
            current_size,
            writer: Some(writer),
        })
    }

    fn open_writer(path: &Path) -> io::Result<BufWriter<File>> {
        retry_on_sharing(|| {
            let f = OpenOptions::new().create(true).append(true).open(path)?;
            Ok(BufWriter::new(f))
        })
    }

    fn close_writer(&mut self) {
        if let Some(mut writer) = self.writer.take() {
            let _ = writer.flush();
            drop(writer);
        }
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        if self.current_size > 0 && self.current_size + bytes.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        if self.writer.is_none() {
            self.writer = Some(Self::open_writer(&self.path)?);
        }
        if let Some(writer) = self.writer.as_mut()
            && let Err(err) = writer.write_all(&bytes)
        {
            self.close_writer();
            return Err(err);
        }
        self.current_size += bytes.len() as u64;
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(writer) = self.writer.as_mut() {
            writer.flush()
        } else {
            Ok(())
        }
    }

    fn rotated_name(&self, index: usize) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(format!(".{index}"));
        PathBuf::from(os)
    }

    fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
        retry_on_sharing(|| fs::rename(from, to))
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.close_writer();
        let rename_result = (|| -> io::Result<()> {
            for idx in (1..self.max_backups).rev() {
                let from = self.rotated_name(idx);
                let to = self.rotated_name(idx + 1);
                if from.exists() {
                    Self::rename_with_retry(&from, &to)?;
                }
            }
            if self.max_backups >= 1 {
                let first = self.rotated_name(1);
                if self.path.exists() {
                    Self::rename_with_retry(&self.path, &first)?;
                }
            } else if self.path.exists() {
                retry_on_sharing(|| match fs::remove_file(&self.path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                })?;
            }
            Ok(())
        })();
        if let Err(err) = rename_result {
            let on_disk = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
            self.current_size = self.current_size.max(on_disk);
            self.writer = Self::open_writer(&self.path).ok();
            return Err(err);
        }
        self.current_size = 0;
        self.writer = Some(Self::open_writer(&self.path)?);
        Ok(())
    }
}

fn run_blocking_file_writer(
    mut rx: tokio::sync::mpsc::Receiver<String>,
    log_dir: PathBuf,
    max_file_bytes: u64,
    max_backups: usize,
) {
    let mut rot = RotatingFile::new(&log_dir, "core.log", max_file_bytes, max_backups).ok();
    let mut write_failed = false;
    let mut batch: Vec<String> = Vec::with_capacity(FILE_WRITE_BATCH_MAX);
    while let Some(first) = rx.blocking_recv() {
        batch.clear();
        batch.push(first);
        while batch.len() < FILE_WRITE_BATCH_MAX {
            match rx.try_recv() {
                Ok(line) => batch.push(line),
                Err(_) => break,
            }
        }

        if rot.is_none() {
            rot = RotatingFile::new(&log_dir, "core.log", max_file_bytes, max_backups).ok();
        }
        if let Some(file) = rot.as_mut() {
            let mut batch_err: Option<io::Error> = None;
            for line in &batch {
                if let Err(err) = file.write_line(line) {
                    if batch_err.is_none() {
                        batch_err = Some(err);
                    }
                    file.close_writer();
                }
            }
            let flush_err = file.flush().err();
            if let Some(err) = batch_err.or(flush_err) {
                if !write_failed {
                    tracing::warn!(error = %err.kind(), "core log file write failed; will retry with reopen");
                    write_failed = true;
                }
            } else if write_failed {
                write_failed = false;
                tracing::debug!("core log file writer recovered");
            }
        }
    }
    if let Some(mut file) = rot.take() {
        let _ = file.flush();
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
/// never block on a full pipe. Every emitted line is redacted and bounded; file writes run on a
/// blocking writer task with a bounded queue and `BufWriter<File>`, rotating by size.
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
    let (file_tx, file_rx) = tokio::sync::mpsc::channel::<String>(FILE_QUEUE_CAPACITY);
    let writer_task = tokio::task::spawn_blocking(move || {
        run_blocking_file_writer(file_rx, log_dir, max_file_bytes, max_backups);
    });
    let handle = tokio::spawn(async move {
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let mut out_f = LineFramer::new();
        let mut err_f = LineFramer::new();
        let mut buf_out = [0u8; 8192];
        let mut buf_err = [0u8; 8192];
        let mut out_open = true;
        let mut err_open = true;
        let mut file_closed = false;
        let mut queue_full_warned = false;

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
                if !file_closed {
                    match file_tx.try_send(clean.clone()) {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            if !queue_full_warned {
                                tracing::warn!(
                                    "core log file queue full; dropping file lines while keeping pipe drain non-blocking"
                                );
                                queue_full_warned = true;
                            }
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                            file_closed = true;
                        }
                    }
                }
                task_buffer.push(clean);
            }
        }
        drop(file_tx);
        let _ = tokio::time::timeout(Duration::from_secs(3), writer_task).await;
    });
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
        let mut tasks = spawn_log_drain(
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

        tokio::time::timeout(std::time::Duration::from_secs(5), &mut tasks.task)
            .await
            .expect("log drain and file writer must finish after pipes close")
            .unwrap();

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

    #[cfg(windows)]
    #[test]
    fn failed_rotation_preserves_size_retries_next_write_and_bounds_disk() {
        use crate::atomic_write::is_sharing_or_lock_violation;

        let dir = tempfile::tempdir().unwrap();
        let mut rot = RotatingFile::new(dir.path(), "core.log", 4096, 1).unwrap();
        let line = format!("{}\n", "a".repeat(900));
        for _ in 0..4 {
            rot.write_line(line.trim_end_matches('\n')).unwrap();
        }
        rot.flush().unwrap();
        let base = dir.path().join("core.log");
        let size_before = fs::metadata(&base).unwrap().len();
        assert_eq!(size_before, rot.current_size);
        assert!(size_before > 0 && size_before < 4096);

        // Deny FILE_SHARE_DELETE while permitting read/write: rename of core.log fails with
        // ERROR_SHARING_VIOLATION / ERROR_ACCESS_DENIED while append remains possible.
        use std::os::windows::fs::OpenOptionsExt;
        let reader_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0x0000_0001 | 0x0000_0002)
            .open(&base)
            .unwrap();

        let next_line = format!("{}\n", "b".repeat(900));
        let next_line_no_nl = next_line.trim_end_matches('\n');
        for _ in 0..2 {
            let err = rot.write_line(next_line_no_nl).unwrap_err();
            assert!(
                is_sharing_or_lock_violation(&err) || err.kind() == io::ErrorKind::PermissionDenied,
                "unexpected rotation error: {err:?}"
            );
            assert!(
                rot.current_size >= size_before,
                "failed rotation must not reset size counter: {}",
                rot.current_size
            );
            assert_eq!(
                fs::metadata(&base).unwrap().len(),
                size_before,
                "core.log grew while rotation was failing"
            );
            assert!(!dir.path().join("core.log.1").exists());
        }

        drop(reader_lock);
        rot.write_line(next_line_no_nl).unwrap();
        rot.flush().unwrap();
        assert_eq!(
            fs::metadata(dir.path().join("core.log.1")).unwrap().len(),
            size_before
        );
        assert_eq!(fs::metadata(&base).unwrap().len(), next_line.len() as u64);
    }
}
