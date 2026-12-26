//! Bounded 4-byte little-endian u32 length-prefixed JSON UTF-8 framing (design §10.4).
//!
//! - Normal request frames: at most 64 KiB.
//! - Configuration request frames (`start_core` / `apply_config`): full JSON frame at most 32 MiB,
//!   and `semantic_yaml` raw UTF-8 bytes checked separately against 5 MiB.
//! - Response frames: at most 8 MiB; pushed event frames remain at most 64 KiB.
//! - Length prefixes are validated before any payload allocation.
//!
//! Canonical request field order: request payloads MUST be JSON objects whose first two members
//! are `"request_id"` and `"type"` (in that order, before any command-specific fields); optional
//! JSON whitespace is allowed around tokens. All request decoders enforce this order so the
//! 64 KiB normal vs 32 MiB config class is known before large allocations; violations return
//! `FrameError::NonCanonicalFieldOrder` rather than silently applying a guessed size class.
//! The canonical prefix (up to the end of the `type` value) is capped at
//! `MAX_CANONICAL_REQUEST_PREFIX_BYTES` (1024 bytes) identically in sync, async and incremental APIs.

use std::fmt;
use std::io;
use std::time::Duration;

use serde::Deserializer as _;
use serde::Serialize;
use serde::de::DeserializeOwned;
#[cfg(feature = "async-io")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(feature = "async-io")]
use tokio::time::timeout;

use crate::envelope::{
    EventEnvelope, ResponseEnvelope, ServerFrame, ServiceCommand, ServiceRequest,
};
use crate::error::{ServiceError, ServiceErrorCode};

pub const LENGTH_PREFIX_BYTES: usize = 4;
pub const MAX_NORMAL_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_EVENT_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SEMANTIC_YAML_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_CONFIG_FRAME_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, PartialEq)]
pub enum FrameError {
    EmptyFrame,
    FrameTooLarge {
        size: usize,
        limit: usize,
    },
    InvalidLengthPrefix,
    NonCanonicalFieldOrder(&'static str),
    LengthMismatch {
        declared: usize,
        actual: usize,
    },
    InvalidUtf8,
    MalformedJson {
        line: usize,
        column: usize,
    },
    InvalidSchema {
        line: usize,
        column: usize,
    },
    RequestValidation(ServiceError),
    Io {
        operation: &'static str,
        kind: io::ErrorKind,
    },
    Timeout(&'static str),
    Disconnected,
    TruncatedFrame,
}

impl fmt::Debug for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFrame => f.write_str("IPC frame is empty"),
            Self::FrameTooLarge { size, limit } => {
                write!(f, "IPC frame of {size} bytes exceeds {limit} byte limit")
            }
            Self::InvalidLengthPrefix => f.write_str("invalid 4-byte little-endian length prefix"),
            Self::NonCanonicalFieldOrder(reason) => {
                write!(f, "non-canonical request field order: {reason}")
            }
            Self::LengthMismatch { declared, actual } => write!(
                f,
                "frame length mismatch: prefix declares {declared} bytes, buffer holds {actual}"
            ),
            Self::InvalidUtf8 => f.write_str("IPC frame payload is not valid UTF-8"),
            Self::MalformedJson { line, column } => {
                write!(
                    f,
                    "IPC frame JSON syntax error at line {line} column {column}"
                )
            }
            Self::InvalidSchema { line, column } => {
                write!(
                    f,
                    "IPC frame schema/validation mismatch at line {line} column {column}"
                )
            }
            Self::RequestValidation(err) => write!(f, "request validation failed: {err}"),
            Self::Io { operation, kind } => write!(f, "IPC {operation} I/O error ({kind:?})"),
            Self::Timeout(op) => write!(f, "IPC {op} timed out"),
            Self::Disconnected => f.write_str("IPC peer closed connection before next frame"),
            Self::TruncatedFrame => f.write_str("IPC peer closed connection mid-frame"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<ServiceError> for FrameError {
    fn from(value: ServiceError) -> Self {
        Self::RequestValidation(value)
    }
}

pub fn request_max_frame_bytes(command: &ServiceCommand) -> usize {
    if command.is_config_command() {
        MAX_CONFIG_FRAME_BYTES
    } else {
        MAX_NORMAL_FRAME_BYTES
    }
}

pub fn encode_length_prefix(
    payload_len: usize,
    max_frame_bytes: usize,
) -> Result<[u8; 4], FrameError> {
    if payload_len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if payload_len > max_frame_bytes || payload_len > u32::MAX as usize {
        return Err(FrameError::FrameTooLarge {
            size: payload_len,
            limit: max_frame_bytes.min(u32::MAX as usize),
        });
    }
    Ok((payload_len as u32).to_le_bytes())
}

pub fn decode_length_prefix(prefix: &[u8], max_frame_bytes: usize) -> Result<usize, FrameError> {
    if prefix.len() != LENGTH_PREFIX_BYTES {
        return Err(FrameError::InvalidLengthPrefix);
    }
    let raw = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
    if raw == 0 {
        return Err(FrameError::EmptyFrame);
    }
    let len = raw as usize;
    if len > max_frame_bytes || len > MAX_CONFIG_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            size: len,
            limit: max_frame_bytes.min(MAX_CONFIG_FRAME_BYTES),
        });
    }
    Ok(len)
}

pub fn encode_json_payload<T: Serialize>(
    value: &T,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, FrameError> {
    let payload =
        serde_json::to_vec(value).map_err(|_| FrameError::InvalidSchema { line: 0, column: 0 })?;
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if payload.len() > max_frame_bytes {
        return Err(FrameError::FrameTooLarge {
            size: payload.len(),
            limit: max_frame_bytes,
        });
    }
    Ok(payload)
}

pub fn encode_frame<T: Serialize>(
    value: &T,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, FrameError> {
    let payload = encode_json_payload(value, max_frame_bytes)?;
    let prefix = encode_length_prefix(payload.len(), max_frame_bytes)?;
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_BYTES + payload.len());
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_json_payload<T: DeserializeOwned>(
    payload: &[u8],
    max_frame_bytes: usize,
) -> Result<T, FrameError> {
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if payload.len() > max_frame_bytes {
        return Err(FrameError::FrameTooLarge {
            size: payload.len(),
            limit: max_frame_bytes,
        });
    }
    std::str::from_utf8(payload).map_err(|_| FrameError::InvalidUtf8)?;
    crate::strict_json::check_no_duplicate_keys(payload).map_err(map_serde_error)?;
    serde_json::from_slice(payload).map_err(map_serde_error)
}

fn map_serde_error(err: serde_json::Error) -> FrameError {
    let pos = || FrameError::MalformedJson {
        line: err.line(),
        column: err.column(),
    };
    let data = || FrameError::InvalidSchema {
        line: err.line(),
        column: err.column(),
    };
    if err.is_syntax() || err.is_eof() {
        pos()
    } else {
        data()
    }
}

pub fn encode_request_payload(request: &ServiceRequest) -> Result<Vec<u8>, FrameError> {
    request.validate().map_err(FrameError::RequestValidation)?;
    encode_json_payload(request, request_max_frame_bytes(&request.command))
}

pub fn encode_request_frame(request: &ServiceRequest) -> Result<Vec<u8>, FrameError> {
    request.validate().map_err(FrameError::RequestValidation)?;
    encode_frame(request, request_max_frame_bytes(&request.command))
}

pub fn decode_request_payload(payload: &[u8]) -> Result<ServiceRequest, FrameError> {
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    let ty = match crate::strict_json::check_canonical_prefix(payload) {
        crate::strict_json::PrefixCheck::Complete(ty) => ty,
        crate::strict_json::PrefixCheck::NeedMore => {
            return Err(FrameError::NonCanonicalFieldOrder(
                "incomplete canonical prefix: expected request_id then type as first two fields",
            ));
        }
        crate::strict_json::PrefixCheck::Invalid(reason) => {
            return Err(FrameError::NonCanonicalFieldOrder(reason));
        }
    };
    let limit = command_type_frame_limit(&ty);
    if payload.len() > limit {
        return Err(FrameError::FrameTooLarge {
            size: payload.len(),
            limit,
        });
    }
    let request: ServiceRequest = decode_json_payload(payload, limit)?;
    if let ServiceCommand::StartCore(c) = &request.command
        && c.semantic_yaml.len() > MAX_SEMANTIC_YAML_BYTES
    {
        return Err(FrameError::RequestValidation(ServiceError::new(
            ServiceErrorCode::SemanticYamlTooLarge,
            "semantic_yaml exceeds 5 MiB raw UTF-8 limit",
        )));
    }
    if let ServiceCommand::ApplyConfig(c) = &request.command
        && c.semantic_yaml.len() > MAX_SEMANTIC_YAML_BYTES
    {
        return Err(FrameError::RequestValidation(ServiceError::new(
            ServiceErrorCode::SemanticYamlTooLarge,
            "semantic_yaml exceeds 5 MiB raw UTF-8 limit",
        )));
    }
    let command_limit = request_max_frame_bytes(&request.command);
    if payload.len() > command_limit {
        return Err(FrameError::FrameTooLarge {
            size: payload.len(),
            limit: command_limit,
        });
    }
    Ok(request)
}

pub fn decode_request_frame(frame: &[u8]) -> Result<ServiceRequest, FrameError> {
    if frame.len() < LENGTH_PREFIX_BYTES {
        return Err(FrameError::InvalidLengthPrefix);
    }
    let len = decode_length_prefix(&frame[..4], MAX_CONFIG_FRAME_BYTES)?;
    if frame.len() - LENGTH_PREFIX_BYTES != len {
        return Err(FrameError::LengthMismatch {
            declared: len,
            actual: frame.len() - LENGTH_PREFIX_BYTES,
        });
    }
    decode_request_payload(&frame[LENGTH_PREFIX_BYTES..])
}

pub fn encode_response_frame(envelope: &ResponseEnvelope) -> Result<Vec<u8>, FrameError> {
    envelope.validate().map_err(FrameError::RequestValidation)?;
    encode_frame(envelope, MAX_RESPONSE_FRAME_BYTES)
}

pub fn encode_event_frame(envelope: &EventEnvelope) -> Result<Vec<u8>, FrameError> {
    envelope.validate().map_err(FrameError::RequestValidation)?;
    encode_frame(envelope, MAX_EVENT_FRAME_BYTES)
}

pub fn encode_server_frame(frame: &ServerFrame) -> Result<Vec<u8>, FrameError> {
    match frame {
        ServerFrame::Response(r) => encode_response_frame(r),
        ServerFrame::Event(e) => encode_event_frame(e),
    }
}

pub fn decode_response_payload(payload: &[u8]) -> Result<ResponseEnvelope, FrameError> {
    decode_json_payload(payload, MAX_RESPONSE_FRAME_BYTES)
}

pub fn decode_event_payload(payload: &[u8]) -> Result<EventEnvelope, FrameError> {
    let env: EventEnvelope = decode_json_payload(payload, MAX_EVENT_FRAME_BYTES)?;
    env.validate().map_err(FrameError::RequestValidation)?;
    Ok(env)
}

pub fn decode_server_payload(payload: &[u8]) -> Result<ServerFrame, FrameError> {
    let frame: ServerFrame = decode_json_payload(payload, MAX_RESPONSE_FRAME_BYTES)?;
    if matches!(frame, ServerFrame::Event(_)) && payload.len() > MAX_EVENT_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            size: payload.len(),
            limit: MAX_EVENT_FRAME_BYTES,
        });
    }
    Ok(frame)
}

pub fn decode_response_frame(frame: &[u8]) -> Result<ResponseEnvelope, FrameError> {
    decode_framed_with_limit(frame, MAX_RESPONSE_FRAME_BYTES).and_then(decode_response_payload)
}

pub fn decode_event_frame(frame: &[u8]) -> Result<EventEnvelope, FrameError> {
    decode_framed_with_limit(frame, MAX_EVENT_FRAME_BYTES).and_then(decode_event_payload)
}

pub fn decode_server_frame(frame: &[u8]) -> Result<ServerFrame, FrameError> {
    decode_framed_with_limit(frame, MAX_RESPONSE_FRAME_BYTES).and_then(decode_server_payload)
}

fn decode_framed_with_limit(frame: &[u8], max_frame_bytes: usize) -> Result<&[u8], FrameError> {
    if frame.len() < LENGTH_PREFIX_BYTES {
        return Err(FrameError::InvalidLengthPrefix);
    }
    let len = decode_length_prefix(&frame[..4], max_frame_bytes)?;
    if frame.len() - LENGTH_PREFIX_BYTES != len {
        return Err(FrameError::LengthMismatch {
            declared: len,
            actual: frame.len() - LENGTH_PREFIX_BYTES,
        });
    }
    Ok(&frame[LENGTH_PREFIX_BYTES..])
}

fn utf8_probe_prefix(bytes: &[u8]) -> &[u8] {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes,
        Err(err) => &bytes[..err.valid_up_to()],
    }
}

// Duplicate top-level keys are rejected eagerly; syntax/EOF errors from slicing an incomplete
// trailing value or number are deferred to full-payload decoding once the frame is buffered.
fn scan_early_top_level(bytes: &[u8]) -> Result<(), FrameError> {
    struct ScanVisitor<'a>(&'a mut bool);

    impl<'de> serde::de::Visitor<'de> for ScanVisitor<'_> {
        type Value = ();

        fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt.write_str("JSON object")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
            let mut seen = std::collections::HashSet::new();
            loop {
                match map.next_key::<String>() {
                    Ok(None) => return Ok(()),
                    Ok(Some(key)) => {
                        if !seen.insert(key) {
                            *self.0 = true;
                            return Ok(());
                        }
                    }
                    Err(_) => return Ok(()),
                }
                if map.next_value::<serde::de::IgnoredAny>().is_err() {
                    return Ok(());
                }
            }
        }
    }

    let mut duplicate_key = false;
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let _ = de.deserialize_map(ScanVisitor(&mut duplicate_key));
    if duplicate_key {
        Err(FrameError::InvalidSchema { line: 0, column: 0 })
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartialRequestPrefix {
    Incomplete,
    Classified { limit: usize },
}

fn assess_partial_request_prefix(payload: &[u8]) -> Result<PartialRequestPrefix, FrameError> {
    let probe_end = payload.len().min(MAX_CANONICAL_REQUEST_PREFIX_BYTES);
    let probe = utf8_probe_prefix(&payload[..probe_end]);
    match crate::strict_json::check_canonical_prefix(probe) {
        crate::strict_json::PrefixCheck::Invalid(reason) => {
            Err(FrameError::NonCanonicalFieldOrder(reason))
        }
        crate::strict_json::PrefixCheck::NeedMore => Ok(PartialRequestPrefix::Incomplete),
        crate::strict_json::PrefixCheck::Complete(ty) => {
            scan_early_top_level(probe)?;
            Ok(PartialRequestPrefix::Classified {
                limit: command_type_frame_limit(&ty),
            })
        }
    }
}

/// Incremental length-prefixed frame decoder for requests with bounded buffer and fail-fast prefix
/// validation. `push` and `next_request` validate the canonical request_id/type prefix, per-class
/// frame limit and early duplicate keys within the small bounded probe before full body buffering
/// or cloning; once a frame's prefix is validated, body trickle pushes do not reparse it (linear per
/// byte). Every request-decoding failure (length prefix, capacity, prefix, class, or full-body
/// UTF-8/duplicate/schema validation) is recorded in sticky state so repeated `push` or
/// `next_request` calls return the error rather than `Ok` / `Ok(None)`. Create a fresh decoder for a
/// new connection. Use `for_server_frames` for raw response/event frames.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
    consumed: usize,
    max_frame_bytes: usize,
    max_buffered_bytes: usize,
    validate_requests: bool,
    sticky_error: Option<FrameError>,
    validated_front_declared: Option<usize>,
}

impl FrameDecoder {
    pub fn new(max_frame_bytes: usize) -> Self {
        let max_frame_bytes = max_frame_bytes.min(MAX_CONFIG_FRAME_BYTES);
        Self {
            buffer: Vec::new(),
            consumed: 0,
            max_frame_bytes,
            max_buffered_bytes: max_frame_bytes + LENGTH_PREFIX_BYTES,
            validate_requests: true,
            sticky_error: None,
            validated_front_declared: None,
        }
    }

    pub fn for_server_frames(max_frame_bytes: usize) -> Self {
        Self {
            validate_requests: false,
            ..Self::new(max_frame_bytes)
        }
    }

    pub fn with_buffer_capacity(max_frame_bytes: usize, max_buffered_bytes: usize) -> Self {
        let mut dec = Self::new(max_frame_bytes);
        let floor = dec.max_frame_bytes + LENGTH_PREFIX_BYTES;
        dec.max_buffered_bytes = max_buffered_bytes
            .max(floor)
            .min(MAX_CONFIG_FRAME_BYTES + LENGTH_PREFIX_BYTES);
        dec
    }

    pub fn normal() -> Self {
        Self::new(MAX_NORMAL_FRAME_BYTES)
    }

    pub fn config() -> Self {
        Self::new(MAX_CONFIG_FRAME_BYTES)
    }

    pub fn server_frames() -> Self {
        Self::for_server_frames(MAX_RESPONSE_FRAME_BYTES)
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffer.len() - self.consumed
    }

    pub fn max_buffered_bytes(&self) -> usize {
        self.max_buffered_bytes
    }

    fn fail<T>(&mut self, err: FrameError) -> Result<T, FrameError> {
        let stored = self.sticky_error.get_or_insert(err).clone();
        Err(stored)
    }

    fn check_front_request(&mut self) -> Result<(), FrameError> {
        if let Some(err) = &self.sticky_error {
            return Err(err.clone());
        }
        if !self.validate_requests {
            return Ok(());
        }
        if let Some(checked_len) = self.validated_front_declared {
            let unconsumed = &self.buffer[self.consumed..];
            if unconsumed.len() >= LENGTH_PREFIX_BYTES {
                let cur = u32::from_le_bytes([
                    unconsumed[0],
                    unconsumed[1],
                    unconsumed[2],
                    unconsumed[3],
                ]) as usize;
                if cur == checked_len {
                    return Ok(());
                }
            }
        }
        self.validated_front_declared = None;

        let check: Result<Option<usize>, FrameError> = (|| {
            let unconsumed = &self.buffer[self.consumed..];
            if unconsumed.len() < LENGTH_PREFIX_BYTES {
                return Ok(None);
            }
            let declared = decode_length_prefix(&unconsumed[..4], self.max_frame_bytes)?;
            let probe_end = unconsumed
                .len()
                .min(LENGTH_PREFIX_BYTES + MAX_CANONICAL_REQUEST_PREFIX_BYTES);
            let partial_probe = &unconsumed[LENGTH_PREFIX_BYTES..probe_end];
            match assess_partial_request_prefix(partial_probe)? {
                PartialRequestPrefix::Incomplete => Ok(None),
                PartialRequestPrefix::Classified { limit } => {
                    if declared > limit {
                        Err(FrameError::FrameTooLarge {
                            size: declared,
                            limit,
                        })
                    } else {
                        Ok(Some(declared))
                    }
                }
            }
        })();
        match check {
            Ok(Some(declared)) => {
                self.validated_front_declared = Some(declared);
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(err) => self.fail(err),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if let Some(err) = &self.sticky_error {
            return Err(err.clone());
        }
        if self.consumed == self.buffer.len() {
            self.buffer.clear();
            self.consumed = 0;
        } else if self.consumed > 0 {
            self.buffer.drain(..self.consumed);
            self.consumed = 0;
        }
        let incoming_total = self.buffer.len().saturating_add(bytes.len());
        if incoming_total > self.max_buffered_bytes {
            return self.fail(FrameError::FrameTooLarge {
                size: incoming_total,
                limit: self.max_buffered_bytes,
            });
        }
        let old_len = self.buffer.len();
        self.buffer.extend_from_slice(bytes);
        let unconsumed = self.buffer.len() - self.consumed;
        if unconsumed >= LENGTH_PREFIX_BYTES {
            let prefix_result = decode_length_prefix(
                &self.buffer[self.consumed..self.consumed + LENGTH_PREFIX_BYTES],
                self.max_frame_bytes,
            );
            if let Err(err) = prefix_result {
                self.buffer.truncate(old_len);
                return self.fail(err);
            }
        }
        if let Err(err) = self.check_front_request() {
            self.buffer.truncate(old_len);
            return Err(err);
        }
        Ok(())
    }

    pub fn next_payload(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if let Some(err) = &self.sticky_error {
            return Err(err.clone());
        }
        let result: Result<Option<Vec<u8>>, FrameError> = (|| {
            let remaining = &self.buffer[self.consumed..];
            if remaining.len() < LENGTH_PREFIX_BYTES {
                return Ok(None);
            }
            let len = decode_length_prefix(&remaining[..4], self.max_frame_bytes)?;
            if remaining.len() < LENGTH_PREFIX_BYTES + len {
                return Ok(None);
            }
            let payload = remaining[4..4 + len].to_vec();
            self.consumed += 4 + len;
            if self.consumed == self.buffer.len() {
                self.buffer.clear();
                self.consumed = 0;
            }
            Ok(Some(payload))
        })();
        match result {
            Ok(Some(payload)) => {
                self.validated_front_declared = None;
                Ok(Some(payload))
            }
            Ok(None) => Ok(None),
            Err(err) => self.fail(err),
        }
    }

    /// Extracts the next complete request after fail-fast partial prefix/class validation, then
    /// enforces full canonical prefix, duplicate-key and schema checks via `decode_request_payload`.
    /// Any failure is sticky across subsequent `next_request` and `push` calls.
    pub fn next_request(&mut self) -> Result<Option<ServiceRequest>, FrameError> {
        self.check_front_request()?;
        let payload = match self.next_payload() {
            Ok(Some(payload)) => payload,
            Ok(None) => return Ok(None),
            Err(err) => return Err(err),
        };
        match decode_request_payload(&payload) {
            Ok(request) => Ok(Some(request)),
            Err(err) => self.fail(err),
        }
    }

    pub fn next_server_frame(&mut self) -> Result<Option<ServerFrame>, FrameError> {
        match self.next_payload()? {
            Some(payload) => decode_server_payload(&payload).map(Some),
            None => Ok(None),
        }
    }
}

#[cfg(feature = "async-io")]
async fn read_length_prefix_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<[u8; 4], FrameError> {
    let mut first = [0u8; 1];
    loop {
        match reader.read(&mut first).await {
            Ok(0) => return Err(FrameError::Disconnected),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(FrameError::Io {
                    operation: "read",
                    kind: e.kind(),
                });
            }
        }
    }
    let mut prefix = [0u8; 4];
    prefix[0] = first[0];
    let _ = reader.read_exact(&mut prefix[1..]).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::TruncatedFrame
        } else {
            FrameError::Io {
                operation: "read_prefix",
                kind: e.kind(),
            }
        }
    })?;
    Ok(prefix)
}

pub const MAX_CANONICAL_REQUEST_PREFIX_BYTES: usize = 1024;

fn command_type_frame_limit(command_type: &str) -> usize {
    if matches!(command_type, "start_core" | "apply_config") {
        MAX_CONFIG_FRAME_BYTES
    } else {
        MAX_NORMAL_FRAME_BYTES
    }
}

#[cfg(feature = "async-io")]
pub async fn read_frame_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
    io_timeout: Duration,
) -> Result<Vec<u8>, FrameError> {
    let op = async {
        let prefix = read_length_prefix_bytes(reader).await?;
        let len = decode_length_prefix(&prefix, max_frame_bytes)?;
        let mut payload = vec![0u8; len];
        let _ = reader.read_exact(&mut payload).await.map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                FrameError::TruncatedFrame
            } else {
                FrameError::Io {
                    operation: "read_payload",
                    kind: e.kind(),
                }
            }
        })?;
        Ok(payload)
    };
    timeout(io_timeout, op)
        .await
        .unwrap_or(Err(FrameError::Timeout("read_frame")))
}

#[cfg(feature = "async-io")]
pub async fn write_frame_payload<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_frame_bytes: usize,
    io_timeout: Duration,
) -> Result<(), FrameError> {
    let prefix = encode_length_prefix(payload.len(), max_frame_bytes)?;
    let op = async {
        writer
            .write_all(&prefix)
            .await
            .map_err(|e| FrameError::Io {
                operation: "write_prefix",
                kind: e.kind(),
            })?;
        writer
            .write_all(payload)
            .await
            .map_err(|e| FrameError::Io {
                operation: "write_payload",
                kind: e.kind(),
            })?;
        writer.flush().await.map_err(|e| FrameError::Io {
            operation: "flush",
            kind: e.kind(),
        })?;
        Ok(())
    };
    timeout(io_timeout, op)
        .await
        .unwrap_or(Err(FrameError::Timeout("write_frame")))
}

#[cfg(feature = "async-io")]
async fn write_full_encoded<W: AsyncWrite + Unpin>(
    writer: &mut W,
    encoded_frame: &[u8],
    io_timeout: Duration,
) -> Result<(), FrameError> {
    if encoded_frame.len() < LENGTH_PREFIX_BYTES {
        return Err(FrameError::InvalidLengthPrefix);
    }
    let op = async {
        writer
            .write_all(encoded_frame)
            .await
            .map_err(|e| FrameError::Io {
                operation: "write",
                kind: e.kind(),
            })?;
        writer.flush().await.map_err(|e| FrameError::Io {
            operation: "flush",
            kind: e.kind(),
        })?;
        Ok(())
    };
    timeout(io_timeout, op)
        .await
        .unwrap_or(Err(FrameError::Timeout("write_frame")))
}

#[cfg(feature = "async-io")]
pub async fn read_normal_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    io_timeout: Duration,
) -> Result<ServiceRequest, FrameError> {
    let payload = read_frame_payload(reader, MAX_NORMAL_FRAME_BYTES, io_timeout).await?;
    decode_request_payload(&payload)
}

#[cfg(feature = "async-io")]
pub async fn read_config_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    io_timeout: Duration,
) -> Result<ServiceRequest, FrameError> {
    let payload = read_frame_payload(reader, MAX_CONFIG_FRAME_BYTES, io_timeout).await?;
    decode_request_payload(&payload)
}

#[cfg(feature = "async-io")]
pub async fn read_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    io_timeout: Duration,
) -> Result<ResponseEnvelope, FrameError> {
    let payload = read_frame_payload(reader, MAX_RESPONSE_FRAME_BYTES, io_timeout).await?;
    decode_response_payload(&payload)
}

/// Canonical type-first request reader: validates `request_id` then `type` (within the shared
/// `MAX_CANONICAL_REQUEST_PREFIX_BYTES` bound) from a bounded probe to select the 64 KiB normal or
/// 32 MiB config limit before allocating or reading the full payload, and fails fast on early
/// duplicate keys visible in the probe. Non-canonical prefixes return `NonCanonicalFieldOrder`;
/// oversized frames for their class return `FrameTooLarge` after the small prefix probe only.
#[cfg(feature = "async-io")]
pub async fn read_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    io_timeout: Duration,
) -> Result<ServiceRequest, FrameError> {
    let op = async {
        let prefix = read_length_prefix_bytes(reader).await?;
        let declared = decode_length_prefix(&prefix, MAX_CONFIG_FRAME_BYTES)?;
        let mut probe: Vec<u8> = Vec::new();
        let limit = loop {
            match assess_partial_request_prefix(&probe)? {
                PartialRequestPrefix::Classified { limit } => break limit,
                PartialRequestPrefix::Incomplete => {
                    if probe.len() >= MAX_CANONICAL_REQUEST_PREFIX_BYTES
                        || probe.len() >= declared as usize
                    {
                        return Err(FrameError::NonCanonicalFieldOrder(
                            "canonical request_id/type prefix exceeds probe bound or frame length",
                        ));
                    }
                    let want = (MAX_CANONICAL_REQUEST_PREFIX_BYTES - probe.len())
                        .min(1024)
                        .min(declared as usize - probe.len());
                    let mut chunk = [0u8; 1024];
                    let n = reader.read(&mut chunk[..want]).await.map_err(|e| {
                        if e.kind() == io::ErrorKind::UnexpectedEof {
                            FrameError::TruncatedFrame
                        } else {
                            FrameError::Io {
                                operation: "read_probe",
                                kind: e.kind(),
                            }
                        }
                    })?;
                    if n == 0 {
                        return Err(FrameError::TruncatedFrame);
                    }
                    probe.extend_from_slice(&chunk[..n]);
                }
            }
        };

        if declared as usize > limit {
            return Err(FrameError::FrameTooLarge {
                size: declared as usize,
                limit,
            });
        }

        let mut payload = Vec::with_capacity(declared as usize);
        payload.extend_from_slice(&probe);
        let already = probe.len();
        payload.resize(declared as usize, 0);
        let _ = reader
            .read_exact(&mut payload[already..])
            .await
            .map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    FrameError::TruncatedFrame
                } else {
                    FrameError::Io {
                        operation: "read_payload",
                        kind: e.kind(),
                    }
                }
            })?;
        Ok(payload)
    };
    let payload = timeout(io_timeout, op)
        .await
        .unwrap_or(Err(FrameError::Timeout("read_frame")))?;
    decode_request_payload(&payload)
}

#[cfg(feature = "async-io")]
pub async fn write_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    request: &ServiceRequest,
    io_timeout: Duration,
) -> Result<(), FrameError> {
    let frame = encode_request_frame(request)?;
    write_full_encoded(writer, &frame, io_timeout).await
}

#[cfg(feature = "async-io")]
pub async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    envelope: &ResponseEnvelope,
    io_timeout: Duration,
) -> Result<(), FrameError> {
    let frame = encode_response_frame(envelope)?;
    write_full_encoded(writer, &frame, io_timeout).await
}

#[cfg(feature = "async-io")]
pub async fn write_event<W: AsyncWrite + Unpin>(
    writer: &mut W,
    envelope: &EventEnvelope,
    io_timeout: Duration,
) -> Result<(), FrameError> {
    let frame = encode_event_frame(envelope)?;
    write_full_encoded(writer, &frame, io_timeout).await
}

#[cfg(feature = "async-io")]
pub async fn write_server_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ServerFrame,
    io_timeout: Duration,
) -> Result<(), FrameError> {
    let encoded = encode_server_frame(frame)?;
    write_full_encoded(writer, &encoded, io_timeout).await
}

#[cfg(feature = "async-io")]
pub async fn read_server_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    io_timeout: Duration,
) -> Result<ServerFrame, FrameError> {
    let payload = read_frame_payload(reader, MAX_RESPONSE_FRAME_BYTES, io_timeout).await?;
    decode_server_payload(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CoreResponseResult, LogLevel, ServiceEvent};
    use serde_json::json;
    use uuid::Uuid;

    fn large_response() -> ResponseEnvelope {
        let mut nodes = serde_json::Map::new();
        for i in 0..40 {
            nodes.insert(
                format!("node-{i}"),
                json!({ "type": "Shadowsocks", "history": [], "udp": true }),
            );
        }
        ResponseEnvelope::ok(
            Some(Uuid::new_v4()),
            Some(Uuid::new_v4()),
            Some(7),
            crate::types::ServiceResult::CoreRequest(CoreResponseResult {
                status: 200,
                body: Some(json!({ "proxies": nodes, "pad": "p".repeat(160 * 1024) })),
            }),
        )
    }

    #[cfg(feature = "async-io")]
    #[tokio::test]
    async fn response_frames_over_128kib_roundtrip_and_enforce_8mib_limit() {
        assert_eq!(MAX_NORMAL_FRAME_BYTES, 64 * 1024);
        assert_eq!(MAX_CONFIG_FRAME_BYTES, 32 * 1024 * 1024);
        assert_eq!(MAX_EVENT_FRAME_BYTES, 64 * 1024);
        assert_eq!(MAX_RESPONSE_FRAME_BYTES, 8 * 1024 * 1024);

        let env = large_response();
        let frame = encode_response_frame(&env).unwrap();
        assert!(frame.len() - LENGTH_PREFIX_BYTES > 128 * 1024);
        assert_eq!(decode_response_frame(&frame).unwrap(), env);
        assert_eq!(
            decode_response_payload(&frame[LENGTH_PREFIX_BYTES..]).unwrap(),
            env
        );

        let server = ServerFrame::Response(env.clone());
        let sframe = encode_server_frame(&server).unwrap();
        assert_eq!(decode_server_frame(&sframe).unwrap(), server);
        assert_eq!(
            decode_server_payload(&sframe[LENGTH_PREFIX_BYTES..]).unwrap(),
            server
        );

        let (mut tx, mut rx) = tokio::io::duplex(256 * 1024);
        let writer_env = env.clone();
        let task = tokio::spawn(async move {
            write_response(&mut tx, &writer_env, DEFAULT_IO_TIMEOUT).await?;
            write_server_frame(
                &mut tx,
                &ServerFrame::Response(writer_env),
                DEFAULT_IO_TIMEOUT,
            )
            .await
        });
        let got1 = read_server_frame(&mut rx, DEFAULT_IO_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(got1, ServerFrame::Response(env.clone()));
        let got2 = read_response(&mut rx, DEFAULT_IO_TIMEOUT).await.unwrap();
        assert_eq!(got2, env);
        task.await.unwrap().unwrap();

        let mut oversized = frame.clone();
        let too_big = (MAX_RESPONSE_FRAME_BYTES + 1) as u32;
        oversized[..4].copy_from_slice(&too_big.to_le_bytes());
        assert_eq!(
            decode_response_frame(&oversized),
            Err(FrameError::FrameTooLarge {
                size: MAX_RESPONSE_FRAME_BYTES + 1,
                limit: MAX_RESPONSE_FRAME_BYTES,
            })
        );
        assert_eq!(
            decode_response_payload(&vec![b' '; MAX_RESPONSE_FRAME_BYTES + 1]),
            Err(FrameError::FrameTooLarge {
                size: MAX_RESPONSE_FRAME_BYTES + 1,
                limit: MAX_RESPONSE_FRAME_BYTES,
            })
        );
    }

    #[cfg(feature = "async-io")]
    #[tokio::test]
    async fn server_frame_paths_keep_events_at_64kib() {
        let ev = EventEnvelope::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            ServiceEvent::Log {
                level: LogLevel::Info,
                payload: "l".repeat(MAX_EVENT_FRAME_BYTES + 1024),
            },
        );
        assert_eq!(
            encode_event_frame(&ev).unwrap_err(),
            FrameError::FrameTooLarge {
                size: serde_json::to_vec(&ev).unwrap().len(),
                limit: MAX_EVENT_FRAME_BYTES,
            }
        );
        assert_eq!(
            encode_server_frame(&ServerFrame::Event(ev.clone())).unwrap_err(),
            FrameError::FrameTooLarge {
                size: serde_json::to_vec(&ev).unwrap().len(),
                limit: MAX_EVENT_FRAME_BYTES,
            }
        );

        let raw_payload = serde_json::to_vec(&ev).unwrap();
        assert!(raw_payload.len() > MAX_EVENT_FRAME_BYTES);
        assert_eq!(
            decode_server_payload(&raw_payload),
            Err(FrameError::FrameTooLarge {
                size: raw_payload.len(),
                limit: MAX_EVENT_FRAME_BYTES,
            })
        );

        let mut framed = Vec::new();
        framed.extend_from_slice(&(raw_payload.len() as u32).to_le_bytes());
        framed.extend_from_slice(&raw_payload);
        assert_eq!(
            decode_server_frame(&framed),
            Err(FrameError::FrameTooLarge {
                size: raw_payload.len(),
                limit: MAX_EVENT_FRAME_BYTES,
            })
        );

        let (mut tx, mut rx) = tokio::io::duplex(MAX_EVENT_FRAME_BYTES * 4);
        let bytes = framed.clone();
        let writer = tokio::spawn(async move { tx.write_all(&bytes).await.unwrap() });
        assert_eq!(
            read_server_frame(&mut rx, DEFAULT_IO_TIMEOUT).await,
            Err(FrameError::FrameTooLarge {
                size: raw_payload.len(),
                limit: MAX_EVENT_FRAME_BYTES,
            })
        );
        writer.await.unwrap();

        let mut dec = FrameDecoder::server_frames();
        dec.push(&framed).unwrap();
        assert_eq!(
            dec.next_server_frame(),
            Err(FrameError::FrameTooLarge {
                size: raw_payload.len(),
                limit: MAX_EVENT_FRAME_BYTES,
            })
        );
    }
}
