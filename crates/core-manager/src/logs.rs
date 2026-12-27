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
#[path = "logs_tests.rs"]
mod tests;
