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
/// credential keys, full `processPath`/`process_path` values, `PROCESS-PATH` rule payloads and the
/// current user's home/profile prefix (`<home>`).
pub fn redact_line(raw: &str, secrets: &[&str]) -> String {
    let path_masked = redact_process_path_payloads(raw);
    let home = current_user_home_dir();
    let home_masked = home
        .as_deref()
        .map(|h| redact_user_home_prefix(&path_masked, h))
        .unwrap_or(path_masked);
    service_ipc::redact::redact_log_line(&home_masked, secrets)
}

pub fn is_process_path_rule(rule: &str) -> bool {
    let lower = rule.trim().to_ascii_lowercase();
    lower == "process-path" || lower.starts_with("process-path-")
}

fn skip_hspace(bytes: &[u8], mut p: usize) -> usize {
    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
        p += 1;
    }
    p
}

fn key_prefix_boundary(text: &str, start: usize) -> bool {
    if start == 0 {
        return true;
    }
    text[..start]
        .chars()
        .next_back()
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_' && ch != '-')
}

pub(crate) fn redact_process_path_payloads(text: &str) -> String {
    let keyed = redact_process_key_values(text);
    redact_process_rule_payloads(&keyed)
}

fn line_end_from(bytes: &[u8], from: usize) -> usize {
    let mut k = from;
    while k < bytes.len() {
        if matches!(bytes[k], b'\n' | b'\r') {
            return k;
        }
        k += 1;
    }
    bytes.len()
}

fn enclosing_quote_state(text: &str, pos: usize) -> Option<u8> {
    let line_start = text[..pos].rfind('\n').map_or(0, |idx| idx + 1);
    let bytes = text.as_bytes();
    let mut state: Option<u8> = None;
    let mut k = line_start;
    while k < pos {
        if bytes[k] == b'\\' {
            k = (k + 2).min(pos);
            continue;
        }
        if bytes[k] == b'"' && state != Some(b'\'') {
            state = if state.is_some() { None } else { Some(b'"') };
        } else if bytes[k] == b'\'' && state != Some(b'"') {
            state = if state.is_some() { None } else { Some(b'\'') };
        }
        k += 1;
    }
    state
}

fn find_unescaped_quote(bytes: &[u8], from: usize, q: u8, limit: usize) -> usize {
    let mut k = from;
    while k < limit {
        if bytes[k] == b'\\' {
            k = (k + 2).min(limit);
            continue;
        }
        if bytes[k] == q {
            if q == b'\'' && bytes.get(k + 1) == Some(&b'\'') && k + 1 < limit {
                k += 2;
                continue;
            }
            return k;
        }
        k += 1;
    }
    limit
}

fn scalar_end(text: &str, from: usize) -> usize {
    let bytes = text.as_bytes();
    let limit = line_end_from(bytes, from);
    match enclosing_quote_state(text, from) {
        Some(q) => find_unescaped_quote(bytes, from, q, limit),
        None => limit,
    }
}

fn safe_policy_suffix(suffix: &str) -> bool {
    let trimmed = suffix.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 48
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn redact_process_key_values(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut i = 0;
    while i < bytes.len() {
        let rem = &bytes[i..];
        let key_len = if rem.len() >= 11 && rem[..11].eq_ignore_ascii_case(b"processpath") {
            Some(11)
        } else if rem.len() >= 12 && rem[..12].eq_ignore_ascii_case(b"process_path") {
            Some(12)
        } else {
            None
        };
        let Some(key_len) = key_len.filter(|_| key_prefix_boundary(text, i)) else {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        };

        let mut p = skip_hspace(bytes, i + key_len);
        if p < bytes.len() && matches!(bytes[p], b'"' | b'\'') {
            p = skip_hspace(bytes, p + 1);
        } else if bytes.get(p) == Some(&b'\\') && matches!(bytes.get(p + 1), Some(b'"' | b'\'')) {
            p = skip_hspace(bytes, p + 2);
        }
        if !matches!(bytes.get(p), Some(b':' | b'=')) {
            i += key_len;
            continue;
        }
        p = skip_hspace(bytes, p + 1);

        let (vstart, mut vend) = if let Some(&q @ (b'"' | b'\'')) = bytes.get(p) {
            let vstart = p + 1;
            let limit = line_end_from(bytes, vstart);
            (vstart, find_unescaped_quote(bytes, vstart, q, limit))
        } else {
            (p, scalar_end(text, p))
        };
        while vend > vstart && matches!(bytes[vend - 1], b'}' | b']') {
            vend -= 1;
        }

        if vend <= vstart || !text.is_char_boundary(vstart) || !text.is_char_boundary(vend) {
            i += key_len;
            continue;
        }
        out.push_str(&text[cursor..vstart]);
        out.push_str(service_ipc::redact::REDACTED_PLACEHOLDER);
        cursor = vend;
        i = vend.max(i + 1);
    }
    if cursor == 0 {
        return text.to_string();
    }
    out.push_str(&text[cursor..]);
    out
}

fn redact_process_rule_payloads(text: &str) -> String {
    const NEEDLE: &[u8] = b"process-path";
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut i = 0;
    while i + NEEDLE.len() < bytes.len() {
        if bytes[i..i + NEEDLE.len()].eq_ignore_ascii_case(NEEDLE) && key_prefix_boundary(text, i) {
            let mut p = i + NEEDLE.len();
            if bytes[p..].len() >= 9 && bytes[p..p + 9].eq_ignore_ascii_case(b"-wildcard") {
                p += 9;
            }
            p = skip_hspace(bytes, p);
            if bytes.get(p) == Some(&b',') {
                let vstart = skip_hspace(bytes, p + 1);
                let limit = scalar_end(text, vstart);
                let vend = match text[vstart..limit].rfind(',') {
                    Some(rel)
                        if vstart + rel > vstart
                            && safe_policy_suffix(&text[vstart + rel + 1..limit]) =>
                    {
                        vstart + rel
                    }
                    _ => limit,
                };
                if vend > vstart {
                    out.push_str(&text[cursor..vstart]);
                    out.push_str(service_ipc::redact::REDACTED_PLACEHOLDER);
                    cursor = vend;
                    i = vend.max(i + NEEDLE.len());
                    continue;
                }
            }
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    if cursor == 0 {
        return text.to_string();
    }
    out.push_str(&text[cursor..]);
    out
}

pub const DIAGNOSTIC_HOME_PLACEHOLDER: &str = "<home>";

pub fn current_user_home_dir() -> Option<PathBuf> {
    ["USERPROFILE", "HOME"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .find(|p| !p.as_os_str().is_empty())
}

pub fn redact_user_home_prefix(text: &str, home_dir: &Path) -> String {
    let raw_home = home_dir.to_string_lossy();
    let trimmed = raw_home.trim_end_matches(['\\', '/']);
    if trimmed.len() < 4 || trimmed.ends_with(':') || trimmed.is_empty() {
        return text.to_string();
    }
    let mut variants = vec![trimmed.replace('/', "\\"), trimmed.replace('\\', "/")];
    variants.sort_unstable_by_key(|v| std::cmp::Reverse(v.len()));
    variants.dedup();

    let mut out = text.to_string();
    for variant in variants {
        if variant.len() < 4 {
            continue;
        }
        out = replace_home_variant(&out, &variant);
    }
    out
}

fn replace_home_variant(text: &str, variant: &str) -> String {
    let bytes = text.as_bytes();
    let needle = variant.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].len() >= needle.len()
            && bytes[i..i + needle.len()].eq_ignore_ascii_case(needle)
            && home_prefix_before_ok(text, i)
            && home_prefix_after_ok(text, i + needle.len())
        {
            out.push_str(&text[cursor..i]);
            out.push_str(DIAGNOSTIC_HOME_PLACEHOLDER);
            i += needle.len();
            cursor = i;
            continue;
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    if cursor == 0 {
        return text.to_string();
    }
    out.push_str(&text[cursor..]);
    out
}

fn home_prefix_before_ok(text: &str, start: usize) -> bool {
    if start == 0 {
        return true;
    }
    text[..start]
        .chars()
        .next_back()
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_' && ch != '\\' && ch != '/')
}

fn home_prefix_after_ok(text: &str, end: usize) -> bool {
    let Some(ch) = text[end..].chars().next() else {
        return true;
    };
    ch == '\\'
        || ch == '/'
        || ch.is_whitespace()
        || (!ch.is_alphanumeric() && !matches!(ch, '.' | '-' | '_' | ':'))
}

pub fn redact_diagnostic_text(
    raw: &str,
    secrets: &[&str],
    home_dir: Option<&Path>,
    max_chars: usize,
) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let path_values_cleaned = redact_process_path_payloads(raw);
    let urls_summarized = redact_embedded_url_tokens(&path_values_cleaned);
    let home_cleaned = home_dir
        .map(|home| redact_user_home_prefix(&urls_summarized, home))
        .unwrap_or(urls_summarized);
    let inner_cap = max_chars.saturating_add(1024);
    let base = service_ipc::redact::redact_text(&home_cleaned, secrets, inner_cap);
    let cleaned = redact_bare_tokens(&base).replace(
        "<redacted><redacted>",
        service_ipc::redact::REDACTED_PLACEHOLDER,
    );
    let count = cleaned.chars().count();
    let mut out: String = cleaned.chars().take(max_chars).collect();
    if count > max_chars {
        out.push('…');
    }
    out
}

fn redact_embedded_url_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut search = 0;
    while search + 3 <= bytes.len() {
        let Some(rel) = text[search..].find("://") else {
            break;
        };
        let colon = search + rel;
        let mut start = colon;
        while start > 0 {
            let b = bytes[start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                start -= 1;
            } else {
                break;
            }
        }
        if start == colon || !bytes[start].is_ascii_alphabetic() {
            search = colon + 3;
            continue;
        }
        let scan_from = colon + 3;
        let mut end = scan_from;
        for (offset, ch) in text[scan_from..].char_indices() {
            if ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '\'' | '`' | '<' | '>') {
                break;
            }
            end = scan_from + offset + ch.len_utf8();
        }
        if end == colon + 3 {
            search = colon + 3;
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str(&service_ipc::redact::redact_url_summary(&text[start..end]));
        cursor = end;
        search = end;
    }
    out.push_str(&text[cursor..]);
    out
}

pub fn redact_diagnostic_log_line(
    raw: &str,
    secrets: &[&str],
    home_dir: Option<&Path>,
    max_chars: usize,
) -> String {
    redact_diagnostic_text(raw, secrets, home_dir, max_chars)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn redact_bare_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(end) = bare_uuid_end(bytes, i) {
            out.push_str(&text[cursor..i]);
            out.push_str(service_ipc::redact::REDACTED_PLACEHOLDER);
            i = end;
            cursor = i;
            continue;
        }
        if let Some(end) = jwt_end(bytes, i) {
            out.push_str(&text[cursor..i]);
            out.push_str(service_ipc::redact::REDACTED_PLACEHOLDER);
            i = end;
            cursor = i;
            continue;
        }
        if let Some(end) = long_hex_end(bytes, i) {
            out.push_str(&text[cursor..i]);
            out.push_str(service_ipc::redact::REDACTED_PLACEHOLDER);
            i = end;
            cursor = i;
            continue;
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    if cursor == 0 {
        return text.to_string();
    }
    out.push_str(&text[cursor..]);
    out
}

fn token_boundary_before(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_')
}

fn token_boundary_after(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_')
}

fn bare_uuid_end(bytes: &[u8], i: usize) -> Option<usize> {
    if i + 36 > bytes.len() || !token_boundary_before(bytes, i) {
        return None;
    }
    let slice = &bytes[i..i + 36];
    for (idx, b) in slice.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if *b != b'-' {
                return None;
            }
        } else if !b.is_ascii_hexdigit() {
            return None;
        }
    }
    if !token_boundary_after(bytes, i + 36) {
        return None;
    }
    Some(i + 36)
}

fn jwt_end(bytes: &[u8], i: usize) -> Option<usize> {
    if !bytes[i..].starts_with(b"eyJ") || !token_boundary_before(bytes, i) {
        return None;
    }
    let mut pos = i;
    let mut dots = 0;
    while pos < bytes.len() {
        let b = bytes[pos];
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') {
            pos += 1;
        } else if b == b'.' {
            dots += 1;
            pos += 1;
        } else {
            break;
        }
    }
    if dots >= 2 && pos.saturating_sub(i) >= 24 && token_boundary_after(bytes, pos) {
        Some(pos)
    } else {
        None
    }
}

fn long_hex_end(bytes: &[u8], i: usize) -> Option<usize> {
    if !bytes[i].is_ascii_hexdigit() || !token_boundary_before(bytes, i) {
        return None;
    }
    let mut pos = i;
    while pos < bytes.len() && bytes[pos].is_ascii_hexdigit() {
        pos += 1;
    }
    if pos.saturating_sub(i) >= 32 && token_boundary_after(bytes, pos) {
        Some(pos)
    } else {
        None
    }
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
