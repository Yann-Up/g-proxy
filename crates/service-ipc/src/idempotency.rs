//! Monotonic operation high-water and bounded 64-entry idempotency journal (design §10.4).
//!
//! Admission order: known `operation_id` is resolved before sequence comparison (same hash replays
//! stored result / InProgress / Interrupted; different hash is `IdempotencyConflict`). Unknown IDs
//! require `op_seq > highest_received_op_seq` and atomically raise the watermark; older or evicted
//! sequence numbers return `StaleOperation`. Restart marks ordinary `InProgress` records as
//! `Interrupted` while preserving config-pending operations for §5.4 recovery. Capacity pressure
//! evicts terminal entries first and non-`InProgress` entries (such as `Interrupted`) second, so
//! reconciliation records are kept longer than completed results; when all 64 slots are held
//! by in-progress operations, new admissions are rejected with `AdmissionError::Overloaded` without
//! mutating watermarks or entries, so every running operation can still finish and be queried.

use std::collections::{HashSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::envelope::ServiceRequest;
use crate::error::{ServiceError, ServiceErrorCode};
use crate::types::{OperationState, OperationStatusReport};

pub const MAX_TRACKED_OPERATIONS: usize = 64;
pub const OPERATION_JOURNAL_VERSION: u32 = 1;
pub const MAX_STORED_RESULT_BYTES: usize = 1024 * 1024;
const MAX_REQUEST_HASH_CHARS: usize = 128;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "OperationRecordWire")]
pub struct OperationRecord {
    pub operation_id: Uuid,
    pub op_seq: u64,
    pub request_hash: String,
    pub state: OperationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ServiceError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationRecordWire {
    operation_id: Uuid,
    op_seq: u64,
    request_hash: String,
    state: OperationState,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<ServiceError>,
}

impl TryFrom<OperationRecordWire> for OperationRecord {
    type Error = ServiceError;

    fn try_from(w: OperationRecordWire) -> Result<Self, Self::Error> {
        let record = Self {
            operation_id: w.operation_id,
            op_seq: w.op_seq,
            request_hash: w.request_hash,
            state: w.state,
            result: w.result,
            error: w.error,
        };
        record.validate()?;
        Ok(record)
    }
}

impl OperationRecord {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if validate_request_hash(&self.request_hash).is_err() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "request_hash must be non-empty and bounded",
            ));
        }
        validate_state_payload(self.state, &self.result, &self.error)
    }
}

pub(crate) fn validate_state_payload(
    state: OperationState,
    result: &Option<Value>,
    error: &Option<ServiceError>,
) -> Result<(), ServiceError> {
    if result.is_some() && error.is_some() {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            "operation record cannot contain both result and error",
        ));
    }
    let valid = match state {
        OperationState::InProgress | OperationState::NotFound => {
            result.is_none() && error.is_none()
        }
        OperationState::Completed | OperationState::Committed => error.is_none(),
        OperationState::Interrupted
        | OperationState::Failed
        | OperationState::Rejected
        | OperationState::RolledBack => result.is_none(),
    };
    if valid {
        Ok(())
    } else {
        Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            "operation state is inconsistent with result/error payload",
        ))
    }
}

impl fmt::Debug for OperationRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationRecord")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("request_hash", &self.request_hash)
            .field("state", &self.state)
            .field("has_result", &self.result.is_some())
            .field("error", &self.error)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationJournalSnapshot {
    #[serde(default = "default_journal_version")]
    pub version: u32,
    #[serde(default)]
    pub highest_received_op_seq: u64,
    #[serde(default)]
    pub last_completed_op_seq: u64,
    #[serde(default)]
    pub entries: Vec<OperationRecord>,
}

fn default_journal_version() -> u32 {
    OPERATION_JOURNAL_VERSION
}

impl Default for OperationJournalSnapshot {
    fn default() -> Self {
        Self {
            version: OPERATION_JOURNAL_VERSION,
            highest_received_op_seq: 0,
            last_completed_op_seq: 0,
            entries: Vec::new(),
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum AdmissionDecision {
    Execute,
    Replay(OperationRecord),
    InProgress(OperationRecord),
    Interrupted(OperationRecord),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    StaleOperation {
        operation_id: Uuid,
        op_seq: u64,
        highest_received_op_seq: u64,
        last_completed_op_seq: u64,
    },
    IdempotencyConflict {
        operation_id: Uuid,
        recorded_op_seq: u64,
        incoming_op_seq: u64,
    },
    InvalidRequestHash,
    Overloaded,
}

impl AdmissionError {
    pub fn to_service_error(&self, status: Option<crate::types::ServiceStatus>) -> ServiceError {
        let err = ServiceError::new(self.code(), self.to_string());
        match status {
            Some(s) => err.with_status(s),
            None => err,
        }
    }

    pub fn code(&self) -> ServiceErrorCode {
        match self {
            Self::StaleOperation { .. } => ServiceErrorCode::StaleOperation,
            Self::IdempotencyConflict { .. } => ServiceErrorCode::IdempotencyConflict,
            Self::InvalidRequestHash => ServiceErrorCode::InvalidRequest,
            Self::Overloaded => ServiceErrorCode::Overloaded,
        }
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleOperation {
                op_seq,
                highest_received_op_seq,
                ..
            } => write!(
                f,
                "stale operation op_seq {op_seq} <= highest_received_op_seq {highest_received_op_seq}"
            ),
            Self::IdempotencyConflict {
                recorded_op_seq,
                incoming_op_seq,
                ..
            } => write!(
                f,
                "operation idempotency conflict (recorded op_seq {recorded_op_seq}, incoming op_seq {incoming_op_seq})"
            ),
            Self::InvalidRequestHash => f.write_str("request_hash must be non-empty and bounded"),
            Self::Overloaded => f.write_str(
                "operation journal is full of in-progress operations; retry after completion",
            ),
        }
    }
}

impl std::error::Error for AdmissionError {}

impl From<AdmissionError> for ServiceError {
    fn from(err: AdmissionError) -> Self {
        ServiceError::new(err.code(), err.to_string())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestartRecovery {
    pub interrupted_operation_ids: Vec<Uuid>,
    pub pending_config_operation_ids: Vec<Uuid>,
}

#[derive(Clone, Debug, Default)]
pub struct OperationJournal {
    highest_received_op_seq: u64,
    last_completed_op_seq: u64,
    entries: VecDeque<OperationRecord>,
}

impl OperationJournal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_snapshot(snapshot: OperationJournalSnapshot) -> Result<Self, ServiceError> {
        if snapshot.version != OPERATION_JOURNAL_VERSION {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "unsupported operation journal version",
            ));
        }
        if snapshot.entries.len() > MAX_TRACKED_OPERATIONS {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "operation journal snapshot exceeds 64 entries",
            ));
        }
        let mut seen_ids = HashSet::with_capacity(snapshot.entries.len());
        for entry in &snapshot.entries {
            if !seen_ids.insert(entry.operation_id) {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidRequest,
                    "operation journal snapshot contains duplicate operation_id",
                ));
            }
            entry.validate()?;
        }
        let mut highest = snapshot.highest_received_op_seq;
        let mut completed = snapshot.last_completed_op_seq;
        for entry in &snapshot.entries {
            highest = highest.max(entry.op_seq);
            if entry.state.is_terminal() {
                completed = completed.max(entry.op_seq);
            }
        }
        Ok(Self {
            highest_received_op_seq: highest,
            last_completed_op_seq: completed,
            entries: snapshot.entries.into(),
        })
    }

    pub fn snapshot(&self) -> OperationJournalSnapshot {
        OperationJournalSnapshot {
            version: OPERATION_JOURNAL_VERSION,
            highest_received_op_seq: self.highest_received_op_seq,
            last_completed_op_seq: self.last_completed_op_seq,
            entries: self.entries.iter().cloned().collect(),
        }
    }

    pub fn highest_received_op_seq(&self) -> u64 {
        self.highest_received_op_seq
    }

    pub fn last_completed_op_seq(&self) -> u64 {
        self.last_completed_op_seq
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, operation_id: Uuid) -> Option<&OperationRecord> {
        self.entries.iter().find(|r| r.operation_id == operation_id)
    }

    pub fn records(&self) -> impl Iterator<Item = &OperationRecord> {
        self.entries.iter()
    }

    pub fn admit(
        &mut self,
        operation_id: Uuid,
        op_seq: u64,
        request_hash: &str,
    ) -> Result<AdmissionDecision, AdmissionError> {
        validate_request_hash(request_hash)?;

        if let Some(existing) = self.get(operation_id) {
            if existing.request_hash != request_hash {
                return Err(AdmissionError::IdempotencyConflict {
                    operation_id,
                    recorded_op_seq: existing.op_seq,
                    incoming_op_seq: op_seq,
                });
            }
            let decision = match existing.state {
                OperationState::InProgress => AdmissionDecision::InProgress(existing.clone()),
                OperationState::Interrupted => AdmissionDecision::Interrupted(existing.clone()),
                _ => AdmissionDecision::Replay(existing.clone()),
            };
            return Ok(decision);
        }

        if op_seq <= self.highest_received_op_seq {
            return Err(AdmissionError::StaleOperation {
                operation_id,
                op_seq,
                highest_received_op_seq: self.highest_received_op_seq,
                last_completed_op_seq: self.last_completed_op_seq,
            });
        }

        if self.entries.len() >= MAX_TRACKED_OPERATIONS {
            let victim = self
                .entries
                .iter()
                .position(|r| r.state.is_terminal())
                .or_else(|| {
                    self.entries
                        .iter()
                        .position(|r| r.state != OperationState::InProgress)
                });
            if let Some(idx) = victim {
                self.entries.remove(idx);
            } else {
                return Err(AdmissionError::Overloaded);
            }
        }

        self.highest_received_op_seq = op_seq;
        self.entries.push_back(OperationRecord {
            operation_id,
            op_seq,
            request_hash: request_hash.to_string(),
            state: OperationState::InProgress,
            result: None,
            error: None,
        });
        Ok(AdmissionDecision::Execute)
    }

    pub fn admit_request(
        &mut self,
        request: &ServiceRequest,
    ) -> Result<Option<AdmissionDecision>, AdmissionError> {
        let (Some(operation_id), Some(op_seq)) = (request.operation_id(), request.op_seq()) else {
            return Ok(None);
        };
        let hash = request
            .request_hash()
            .map_err(|_| AdmissionError::InvalidRequestHash)?;
        self.admit(operation_id, op_seq, &hash).map(Some)
    }

    pub fn complete(
        &mut self,
        operation_id: Uuid,
        result: Option<Value>,
    ) -> Result<(), ServiceError> {
        self.finish(operation_id, OperationState::Completed, result, None)
    }

    pub fn fail(&mut self, operation_id: Uuid, error: ServiceError) -> Result<(), ServiceError> {
        self.finish(operation_id, OperationState::Failed, None, Some(error))
    }

    pub fn finish(
        &mut self,
        operation_id: Uuid,
        state: OperationState,
        result: Option<Value>,
        error: Option<ServiceError>,
    ) -> Result<(), ServiceError> {
        if !state.is_terminal() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "finish state must be a terminal completion state",
            ));
        }
        validate_state_payload(state, &result, &error)?;
        let mut effective_result = result;
        let mut effective_error = error;
        let mut effective_state = state;
        if let Some(ref value) = effective_result {
            let too_large = serde_json::to_vec(value)
                .map(|v| v.len() > MAX_STORED_RESULT_BYTES)
                .unwrap_or(true);
            if too_large {
                effective_result = None;
                effective_error = Some(ServiceError::new(
                    ServiceErrorCode::Overloaded,
                    "operation result exceeded stored result size limit",
                ));
                effective_state = OperationState::Failed;
            }
        }

        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|r| r.operation_id == operation_id)
        else {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "cannot finish unknown operation_id",
            ));
        };
        if entry.state.is_terminal() {
            if entry.state == effective_state
                && entry.result == effective_result
                && entry.error == effective_error
            {
                return Ok(());
            }
            return Err(ServiceError::new(
                ServiceErrorCode::IdempotencyConflict,
                "terminal operation record is immutable and cannot be overwritten",
            ));
        }
        entry.state = effective_state;
        entry.result = effective_result;
        entry.error = effective_error;
        self.last_completed_op_seq = self.last_completed_op_seq.max(entry.op_seq);
        Ok(())
    }

    pub fn recover_after_restart(&mut self, pending_config_ids: &[Uuid]) -> RestartRecovery {
        let mut report = RestartRecovery::default();
        for entry in self.entries.iter_mut() {
            if entry.state != OperationState::InProgress {
                continue;
            }
            if pending_config_ids.contains(&entry.operation_id) {
                report.pending_config_operation_ids.push(entry.operation_id);
            } else {
                entry.state = OperationState::Interrupted;
                report.interrupted_operation_ids.push(entry.operation_id);
            }
        }
        report
    }

    pub fn mark_all_in_progress_interrupted(&mut self) -> Vec<Uuid> {
        self.recover_after_restart(&[]).interrupted_operation_ids
    }

    pub fn operation_status(&self, operation_id: Uuid) -> OperationStatusReport {
        match self.get(operation_id) {
            Some(entry) => OperationStatusReport {
                operation_id,
                op_seq: Some(entry.op_seq),
                state: entry.state,
                result: entry.result.clone(),
                error: entry.error.clone(),
                highest_received_op_seq: self.highest_received_op_seq,
                last_completed_op_seq: self.last_completed_op_seq,
            },
            None => OperationStatusReport {
                operation_id,
                op_seq: None,
                state: OperationState::NotFound,
                result: None,
                error: None,
                highest_received_op_seq: self.highest_received_op_seq,
                last_completed_op_seq: self.last_completed_op_seq,
            },
        }
    }
}

fn validate_request_hash(hash: &str) -> Result<(), AdmissionError> {
    if hash.is_empty() || hash.chars().count() > MAX_REQUEST_HASH_CHARS {
        Err(AdmissionError::InvalidRequestHash)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::ResponseEnvelope;
    use crate::framing::{MAX_RESPONSE_FRAME_BYTES, decode_response_frame, encode_response_frame};
    use serde_json::json;

    fn record(op_seq: u64, state: OperationState) -> OperationRecord {
        OperationRecord {
            operation_id: Uuid::new_v4(),
            op_seq,
            request_hash: format!("hash-{op_seq}"),
            state,
            result: if matches!(state, OperationState::Completed | OperationState::Committed) {
                Some(json!({ "seq": op_seq }))
            } else {
                None
            },
            error: None,
        }
    }

    #[test]
    fn snapshot_rejects_duplicate_operation_ids() {
        let entry = record(1, OperationState::InProgress);
        let mut dup = record(2, OperationState::InProgress);
        dup.operation_id = entry.operation_id;
        let snap = OperationJournalSnapshot {
            entries: vec![entry, dup],
            ..OperationJournalSnapshot::default()
        };
        let err = OperationJournal::from_snapshot(snap).unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::InvalidRequest);
    }

    #[test]
    fn admit_evicts_completed_before_interrupted_then_non_in_progress() {
        let interrupted_id = Uuid::new_v4();
        let completed_id = Uuid::new_v4();
        let mut entries = Vec::new();
        let mut first = record(1, OperationState::Interrupted);
        first.operation_id = interrupted_id;
        entries.push(first);
        for seq in 2..MAX_TRACKED_OPERATIONS as u64 {
            entries.push(record(seq, OperationState::InProgress));
        }
        let mut last = record(MAX_TRACKED_OPERATIONS as u64, OperationState::Completed);
        last.operation_id = completed_id;
        entries.push(last);

        let mut journal = OperationJournal::from_snapshot(OperationJournalSnapshot {
            entries,
            ..OperationJournalSnapshot::default()
        })
        .unwrap();

        let new_id = Uuid::new_v4();
        journal.admit(new_id, 65, "hash-65").unwrap();
        assert!(journal.get(completed_id).is_none());
        assert!(journal.get(interrupted_id).is_some());
        assert!(journal.get(new_id).is_some());

        let after_terminal = journal.admit(Uuid::new_v4(), 66, "hash-66");
        assert!(after_terminal.is_ok());
        assert!(journal.get(interrupted_id).is_none());
    }

    #[test]
    fn overload_only_when_all_in_progress() {
        let mut snapshot = OperationJournalSnapshot::default();
        for seq in 1..=MAX_TRACKED_OPERATIONS as u64 {
            snapshot
                .entries
                .push(record(seq, OperationState::InProgress));
        }
        let mut journal = OperationJournal::from_snapshot(snapshot).unwrap();
        let high = journal.highest_received_op_seq();
        assert_eq!(
            journal.admit(Uuid::new_v4(), high + 1, "hash-next"),
            Err(AdmissionError::Overloaded)
        );
        assert_eq!(journal.highest_received_op_seq(), high);
    }

    #[test]
    fn stored_512kib_result_replay_and_status_fit_response_frame() {
        assert_eq!(MAX_STORED_RESULT_BYTES, 1024 * 1024);
        let id = Uuid::new_v4();
        let mut journal = OperationJournal::new();
        journal.admit(id, 1, "hash-big").unwrap();
        let big = json!({ "blob": "z".repeat(512 * 1024) });
        journal.complete(id, Some(big.clone())).unwrap();

        let decision = journal.admit(id, 1, "hash-big").unwrap();
        let AdmissionDecision::Replay(replayed) = decision else {
            panic!("expected replay");
        };
        assert_eq!(replayed.result.as_ref(), Some(&big));

        let report = journal.operation_status(id);
        assert_eq!(report.result.as_ref(), Some(&big));
        let env = ResponseEnvelope::ok(
            Some(Uuid::new_v4()),
            Some(id),
            None,
            crate::types::ServiceResult::OperationStatus(report),
        );
        let frame = encode_response_frame(&env).unwrap();
        assert!(frame.len() > 512 * 1024 && frame.len() < MAX_RESPONSE_FRAME_BYTES);
        let decoded = decode_response_frame(&frame).unwrap();
        assert_eq!(decoded, env);
    }
}
