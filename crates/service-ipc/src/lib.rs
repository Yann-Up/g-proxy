//! Shared platform-agnostic UI/service IPC protocol for P3 (design §10.4).
//!
//! This crate contains wire envelopes, typed commands/results/events/status/errors with redacted
//! `Debug`, bounded 4-byte little-endian JSON framing (64 KiB normal request, 32 MiB config request,
//! 8 MiB response, 64 KiB event, 5 MiB raw semantic YAML checked separately), strict `core_request`
//! route/method/path/query/body whitelist validation, and monotonic high-water + 64-entry idempotency journal semantics. It performs no
//! Windows SCM, elevation, pipe ACL or installation operations and never accepts `exe_path`,
//! `config_dir` or `config_path` from IPC. Request wire objects use a canonical type-first layout:
//! `"request_id"` then `"type"` as their first two fields (JSON whitespace tolerated) before all
//! command-specific fields; non-canonical order is rejected with `FrameError::NonCanonicalFieldOrder`. After an IPC timeout or disconnect, callers must reconcile
//! via `operation_status` / `status` before retrying an operation.

pub mod config;
pub mod envelope;
pub mod error;
pub mod framing;
pub mod geo;
pub mod idempotency;
pub mod redact;
pub mod route;
pub mod stream;
mod strict_json;
pub mod tun_dns;
pub mod types;
pub mod uwp;

pub use config::{SERVICE_CONFIG_VERSION, ServiceConfigFile};
pub use envelope::{
    Envelope, EventEnvelope, EventFrame, ResponseEnvelope, ServerFrame, ServiceCommand,
    ServiceRequest, sha256_hex,
};
pub use error::{ServiceError, ServiceErrorCode};
pub use framing::{
    DEFAULT_IO_TIMEOUT, FrameDecoder, FrameError, LENGTH_PREFIX_BYTES,
    MAX_CANONICAL_REQUEST_PREFIX_BYTES, MAX_CONFIG_FRAME_BYTES, MAX_EVENT_FRAME_BYTES,
    MAX_NORMAL_FRAME_BYTES, MAX_RESPONSE_FRAME_BYTES, MAX_SEMANTIC_YAML_BYTES, decode_event_frame,
    decode_event_payload, decode_json_payload, decode_length_prefix, decode_request_frame,
    decode_request_payload, decode_response_frame, decode_response_payload, decode_server_frame,
    decode_server_payload, encode_event_frame, encode_frame, encode_json_payload,
    encode_length_prefix, encode_request_frame, encode_request_payload, encode_response_frame,
    encode_server_frame, request_max_frame_bytes,
};
#[cfg(feature = "async-io")]
pub use framing::{
    read_config_request, read_frame_payload, read_normal_request, read_request, read_response,
    read_server_frame, write_event, write_frame_payload, write_request, write_response,
    write_server_frame,
};

pub use geo::{
    ApplyGeoUpdateCommand, ApplyGeoUpdateResult, GeoFileStatusEntry, GeoStatusResult,
    GeoUpdateFileSpec,
};
pub use idempotency::{
    AdmissionDecision, AdmissionError, MAX_STORED_RESULT_BYTES, MAX_TRACKED_OPERATIONS,
    OperationJournal, OperationJournalSnapshot, OperationRecord, RestartRecovery,
};
pub use route::{CoreRoute, ValidatedCoreRequest, validate_core_request};
pub use stream::EventStreamBuffer;
pub use tun_dns::{
    DEFAULT_DNS_ENHANCED_MODE, DEFAULT_FAKE_IP_FILTER, MAX_COMPOSED_FAKE_IP_FILTER,
    MAX_FAKE_IP_FILTER_APPEND, MAX_UPSTREAM_DNS, validate_fake_ip_filter_entry,
    validate_tun_dns_fields, validate_upstream_dns_entry,
};
pub use types::{
    ApplyConfigCommand, ApplyConfigResult, CommittedMetadata, CoreMethod, CoreRequestCommand,
    CoreResponseResult, CoreSettingsSnapshot, EventStreamKind, EventStreamSpec, GetLogTailCommand,
    LastOperation, LogLevel, LogTailResult, OperationState, OperationStatusReport,
    PendingOperation, ServiceCoreState, ServiceEvent, ServiceResult, ServiceStatus,
    StartCoreCommand, StartCoreResult, StreamEndReason, StreamSpec, SubscribeEventsCommand,
    SubscribeEventsResult, SubscribedStream, UnsubscribeEventsCommand, UnsubscribeEventsResult,
};
pub use uwp::{
    ListUwpLoopbackResult, MAX_UWP_CONFIGURED_SIDS, MAX_UWP_CONTAINERS, SetUwpLoopbackCommand,
    SetUwpLoopbackResult, UwpLoopbackContainer, is_valid_uwp_app_container_sid,
};

pub const SERVICE_PIPE_NAME: &str = r"\\.\pipe\gpui-proxy-service";
