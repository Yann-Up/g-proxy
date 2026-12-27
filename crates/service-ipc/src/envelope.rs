use std::collections::HashSet;
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::ser::{SerializeMap, SerializeStruct};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::ServiceError;
use crate::route::ValidatedCoreRequest;
use crate::types::{
    ApplyConfigCommand, CoreRequestCommand, CoreSettingsSnapshot, GetLogTailCommand, ServiceEvent,
    ServiceResult, ServiceStatus, StartCoreCommand, SubscribeEventsCommand,
    UnsubscribeEventsCommand,
};

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceCommand {
    StartCore(StartCoreCommand),
    ApplyConfig(ApplyConfigCommand),
    ApplyGeoUpdate(crate::geo::ApplyGeoUpdateCommand),
    GetGeoStatus {},
    StopCore {
        operation_id: Uuid,
        op_seq: u64,
    },
    RestartCore {
        operation_id: Uuid,
        op_seq: u64,
    },
    Status {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<Uuid>,
    },
    OperationStatus {
        operation_id: Uuid,
    },
    CoreRequest(CoreRequestCommand),
    SubscribeEvents(SubscribeEventsCommand),
    UnsubscribeEvents(UnsubscribeEventsCommand),
    GetLogTail(GetLogTailCommand),
    ListUwpLoopback {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<Uuid>,
    },
    SetUwpLoopback(crate::uwp::SetUwpLoopbackCommand),
}

impl ServiceCommand {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::StartCore(_) => "start_core",
            Self::ApplyConfig(_) => "apply_config",
            Self::ApplyGeoUpdate(_) => "apply_geo_update",
            Self::GetGeoStatus {} => "get_geo_status",
            Self::StopCore { .. } => "stop_core",
            Self::RestartCore { .. } => "restart_core",
            Self::Status { .. } => "status",
            Self::OperationStatus { .. } => "operation_status",
            Self::CoreRequest(_) => "core_request",
            Self::SubscribeEvents(_) => "subscribe_events",
            Self::UnsubscribeEvents(_) => "unsubscribe_events",
            Self::GetLogTail(_) => "get_log_tail",
            Self::ListUwpLoopback { .. } => "list_uwp_loopback",
            Self::SetUwpLoopback(_) => "set_uwp_loopback",
        }
    }

    pub fn operation_id(&self) -> Option<Uuid> {
        match self {
            Self::StartCore(c) => Some(c.operation_id),
            Self::ApplyConfig(c) => Some(c.operation_id),
            Self::ApplyGeoUpdate(c) => Some(c.operation_id),
            Self::StopCore { operation_id, .. }
            | Self::RestartCore { operation_id, .. }
            | Self::OperationStatus { operation_id }
            | Self::UnsubscribeEvents(UnsubscribeEventsCommand { operation_id, .. }) => {
                Some(*operation_id)
            }
            Self::Status { operation_id } | Self::ListUwpLoopback { operation_id } => *operation_id,
            Self::CoreRequest(c) => Some(c.operation_id),
            Self::SubscribeEvents(c) => Some(c.operation_id),
            Self::SetUwpLoopback(c) => Some(c.operation_id),
            Self::GetLogTail(_) | Self::GetGeoStatus {} => None,
        }
    }

    pub fn op_seq(&self) -> Option<u64> {
        match self {
            Self::StartCore(c) => Some(c.op_seq),
            Self::ApplyConfig(c) => Some(c.op_seq),
            Self::StopCore { op_seq, .. }
            | Self::RestartCore { op_seq, .. }
            | Self::UnsubscribeEvents(UnsubscribeEventsCommand { op_seq, .. }) => Some(*op_seq),
            Self::CoreRequest(c) => Some(c.op_seq),
            Self::SubscribeEvents(c) => Some(c.op_seq),
            Self::ApplyGeoUpdate(c) => Some(c.op_seq),
            Self::SetUwpLoopback(c) => Some(c.op_seq),
            Self::Status { .. }
            | Self::OperationStatus { .. }
            | Self::GetLogTail(_)
            | Self::GetGeoStatus {}
            | Self::ListUwpLoopback { .. } => None,
        }
    }

    pub fn is_config_command(&self) -> bool {
        matches!(self, Self::StartCore(_) | Self::ApplyConfig(_))
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        match self {
            Self::StartCore(c) => c.validate(),
            Self::ApplyConfig(c) => c.validate(),
            Self::ApplyGeoUpdate(c) => c.validate(),
            Self::CoreRequest(c) => c.validate().map(|_| ()),
            Self::SubscribeEvents(c) => c.validate(),
            Self::GetLogTail(c) => c.validate(),
            Self::SetUwpLoopback(c) => c.validate(),
            Self::ListUwpLoopback { .. } => Ok(()),
            Self::StopCore { .. }
            | Self::RestartCore { .. }
            | Self::Status { .. }
            | Self::OperationStatus { .. }
            | Self::UnsubscribeEvents(_)
            | Self::GetGeoStatus {} => Ok(()),
        }
    }

    pub fn request_hash(&self) -> Result<String, ServiceError> {
        let bytes = serde_json::to_vec(self).map_err(|_| {
            ServiceError::new(
                crate::error::ServiceErrorCode::Internal,
                "request hash serialization failed",
            )
        })?;
        Ok(sha256_hex(&bytes))
    }
}

impl fmt::Debug for ServiceCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartCore(c) => fmt::Debug::fmt(c, f),
            Self::ApplyConfig(c) => fmt::Debug::fmt(c, f),
            Self::ApplyGeoUpdate(c) => fmt::Debug::fmt(c, f),
            Self::GetGeoStatus {} => f.debug_struct("GetGeoStatus").finish(),
            Self::StopCore {
                operation_id,
                op_seq,
            } => f
                .debug_struct("StopCore")
                .field("operation_id", operation_id)
                .field("op_seq", op_seq)
                .finish(),
            Self::RestartCore {
                operation_id,
                op_seq,
            } => f
                .debug_struct("RestartCore")
                .field("operation_id", operation_id)
                .field("op_seq", op_seq)
                .finish(),
            Self::Status { operation_id } => f
                .debug_struct("Status")
                .field("operation_id", operation_id)
                .finish(),
            Self::OperationStatus { operation_id } => f
                .debug_struct("OperationStatus")
                .field("operation_id", operation_id)
                .finish(),
            Self::CoreRequest(c) => fmt::Debug::fmt(c, f),
            Self::SubscribeEvents(c) => fmt::Debug::fmt(c, f),
            Self::UnsubscribeEvents(u) => f
                .debug_struct("UnsubscribeEvents")
                .field("operation_id", &u.operation_id)
                .field("op_seq", &u.op_seq)
                .field("stream_id", &u.stream_id)
                .finish(),
            Self::GetLogTail(g) => f
                .debug_struct("GetLogTail")
                .field("core_generation", &g.core_generation)
                .field("max_lines", &g.max_lines)
                .finish(),
            Self::ListUwpLoopback { operation_id } => f
                .debug_struct("ListUwpLoopback")
                .field("operation_id", operation_id)
                .finish(),
            Self::SetUwpLoopback(c) => fmt::Debug::fmt(c, f),
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct ServiceRequest {
    pub request_id: Uuid,
    pub command: ServiceCommand,
}

impl ServiceRequest {
    pub fn new(command: ServiceCommand) -> Self {
        Self {
            request_id: Uuid::new_v4(),
            command,
        }
    }

    pub fn with_request_id(request_id: Uuid, command: ServiceCommand) -> Self {
        Self {
            request_id,
            command,
        }
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        self.command.validate()
    }

    pub fn operation_id(&self) -> Option<Uuid> {
        self.command.operation_id()
    }

    pub fn op_seq(&self) -> Option<u64> {
        self.command.op_seq()
    }

    pub fn request_hash(&self) -> Result<String, ServiceError> {
        self.command.request_hash()
    }

    pub fn as_core_request(&self) -> Option<&CoreRequestCommand> {
        match &self.command {
            ServiceCommand::CoreRequest(c) => Some(c),
            _ => None,
        }
    }

    pub fn ok_response(&self, result: ServiceResult) -> ResponseEnvelope {
        ResponseEnvelope::ok(
            Some(self.request_id),
            self.operation_id(),
            self.op_seq(),
            result,
        )
    }

    pub fn error_response(&self, error: ServiceError) -> ResponseEnvelope {
        ResponseEnvelope {
            request_id: Some(self.request_id),
            operation_id: self.operation_id(),
            op_seq: self.op_seq(),
            result: None,
            error: Some(error),
        }
    }
}

struct CanonicalSettingsSnapshot<'a>(&'a CoreSettingsSnapshot);

impl Serialize for CanonicalSettingsSnapshot<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("CoreSettingsSnapshot", 5)?;
        st.serialize_field("allow_lan", &self.0.allow_lan)?;
        st.serialize_field("controller_port", &self.0.controller_port)?;
        st.serialize_field("log_level", &self.0.log_level)?;
        st.serialize_field("mixed_port", &self.0.mixed_port)?;
        st.serialize_field("mode", &self.0.mode)?;
        st.end()
    }
}

impl Serialize for ServiceRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("request_id", &self.request_id)?;
        map.serialize_entry("type", self.command.kind_str())?;
        match &self.command {
            ServiceCommand::StartCore(c) => {
                map.serialize_entry(
                    "core_settings_snapshot",
                    &CanonicalSettingsSnapshot(&c.core_settings_snapshot),
                )?;
                map.serialize_entry("op_seq", &c.op_seq)?;
                map.serialize_entry("operation_id", &c.operation_id)?;
                map.serialize_entry("profile_id", &c.profile_id)?;
                map.serialize_entry("semantic_yaml", &c.semantic_yaml)?;
                map.serialize_entry("settings_revision", &c.settings_revision)?;
                map.serialize_entry("source_revision", &c.source_revision)?;
            }
            ServiceCommand::ApplyGeoUpdate(c) => {
                map.serialize_entry("asset_ids", &c.asset_ids)?;
                map.serialize_entry("commit_sha", &c.commit_sha)?;
                if let Some(core_gen) = &c.expected_core_generation {
                    map.serialize_entry("expected_core_generation", core_gen)?;
                }
                map.serialize_entry("files", &c.files)?;
                map.serialize_entry("op_seq", &c.op_seq)?;
                map.serialize_entry("operation_id", &c.operation_id)?;
                map.serialize_entry("release_id", &c.release_id)?;
                map.serialize_entry("staging_dir", &c.staging_dir)?;
            }
            ServiceCommand::GetGeoStatus {} => {}
            ServiceCommand::ApplyConfig(c) => {
                map.serialize_entry(
                    "core_settings_snapshot",
                    &CanonicalSettingsSnapshot(&c.core_settings_snapshot),
                )?;
                map.serialize_entry("expected_core_generation", &c.expected_core_generation)?;
                map.serialize_entry("op_seq", &c.op_seq)?;
                map.serialize_entry("operation_id", &c.operation_id)?;
                map.serialize_entry("profile_id", &c.profile_id)?;
                map.serialize_entry("semantic_yaml", &c.semantic_yaml)?;
                map.serialize_entry("settings_revision", &c.settings_revision)?;
                map.serialize_entry("source_revision", &c.source_revision)?;
            }
            ServiceCommand::StopCore {
                operation_id,
                op_seq,
            }
            | ServiceCommand::RestartCore {
                operation_id,
                op_seq,
            } => {
                map.serialize_entry("op_seq", op_seq)?;
                map.serialize_entry("operation_id", operation_id)?;
            }
            ServiceCommand::Status { operation_id } => {
                if let Some(operation_id) = operation_id {
                    map.serialize_entry("operation_id", operation_id)?;
                }
            }
            ServiceCommand::OperationStatus { operation_id } => {
                map.serialize_entry("operation_id", operation_id)?;
            }
            ServiceCommand::CoreRequest(c) => {
                if let Some(body) = &c.body {
                    map.serialize_entry("body", body)?;
                }
                map.serialize_entry("core_generation", &c.core_generation)?;
                map.serialize_entry("method", &c.method)?;
                map.serialize_entry("op_seq", &c.op_seq)?;
                map.serialize_entry("operation_id", &c.operation_id)?;
                map.serialize_entry("path", &c.path)?;
                map.serialize_entry("query", &c.query)?;
            }
            ServiceCommand::SubscribeEvents(c) => {
                map.serialize_entry("core_generation", &c.core_generation)?;
                map.serialize_entry("op_seq", &c.op_seq)?;
                map.serialize_entry("operation_id", &c.operation_id)?;
                map.serialize_entry("streams", &c.streams)?;
            }
            ServiceCommand::UnsubscribeEvents(u) => {
                map.serialize_entry("op_seq", &u.op_seq)?;
                map.serialize_entry("operation_id", &u.operation_id)?;
                map.serialize_entry("stream_id", &u.stream_id)?;
            }
            ServiceCommand::GetLogTail(g) => {
                map.serialize_entry("core_generation", &g.core_generation)?;
                map.serialize_entry("max_lines", &g.max_lines)?;
            }
            ServiceCommand::ListUwpLoopback { operation_id } => {
                if let Some(operation_id) = operation_id {
                    map.serialize_entry("operation_id", operation_id)?;
                }
            }
            ServiceCommand::SetUwpLoopback(c) => {
                map.serialize_entry("app_container_sid", &c.app_container_sid)?;
                map.serialize_entry("enabled", &c.enabled)?;
                map.serialize_entry("op_seq", &c.op_seq)?;
                map.serialize_entry("operation_id", &c.operation_id)?;
            }
        }
        map.end()
    }
}

struct ServiceRequestVisitor;

impl<'de> Visitor<'de> for ServiceRequestVisitor {
    type Value = ServiceRequest;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a flat JSON service command object with request_id and type")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut request_id: Option<Uuid> = None;
        let mut seen = HashSet::new();
        let mut command_map = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate field in service request"));
            }
            if key == "request_id" {
                let raw = map.next_value::<String>()?;
                let parsed = Uuid::parse_str(&raw)
                    .map_err(|_| de::Error::custom("request_id must be a valid UUID"))?;
                request_id = Some(parsed);
            } else {
                let value = map.next_value_seed(crate::strict_json::NoDupValueSeed)?;
                command_map.insert(key, value);
            }
        }
        let request_id = request_id.ok_or_else(|| de::Error::missing_field("request_id"))?;
        let command: ServiceCommand =
            serde_json::from_value(Value::Object(command_map)).map_err(|e| {
                de::Error::custom(format!(
                    "command schema mismatch (line {}, column {})",
                    e.line(),
                    e.column()
                ))
            })?;
        let request = ServiceRequest {
            request_id,
            command,
        };
        request
            .validate()
            .map_err(|e| de::Error::custom(e.to_string()))?;
        Ok(request)
    }
}

impl<'de> Deserialize<'de> for ServiceRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ServiceRequestVisitor)
    }
}

impl fmt::Debug for ServiceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceRequest")
            .field("request_id", &self.request_id)
            .field("command", &self.command)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseEnvelopeWire {
    pub request_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ServiceResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ServiceError>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ResponseEnvelopeWire")]
pub struct ResponseEnvelope {
    pub request_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ServiceResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ServiceError>,
}

impl TryFrom<ResponseEnvelopeWire> for ResponseEnvelope {
    type Error = String;

    fn try_from(w: ResponseEnvelopeWire) -> Result<Self, Self::Error> {
        let env = Self {
            request_id: w.request_id,
            operation_id: w.operation_id,
            op_seq: w.op_seq,
            result: w.result,
            error: w.error,
        };
        env.validate().map_err(|e| e.to_string())?;
        Ok(env)
    }
}

impl ResponseEnvelope {
    pub fn ok(
        request_id: Option<Uuid>,
        operation_id: Option<Uuid>,
        op_seq: Option<u64>,
        result: ServiceResult,
    ) -> Self {
        Self {
            request_id,
            operation_id,
            op_seq,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(request_id: Option<Uuid>, error: ServiceError) -> Self {
        Self {
            request_id,
            operation_id: None,
            op_seq: None,
            result: None,
            error: Some(error),
        }
    }

    pub fn error_for_request(request_id: Option<Uuid>, error: ServiceError) -> Self {
        Self::err(request_id, error)
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        match (&self.result, &self.error) {
            (Some(r), None) => r.validate(),
            (None, Some(_)) => Ok(()),
            _ => Err(ServiceError::new(
                crate::error::ServiceErrorCode::InvalidRequest,
                "envelope must contain exactly one of result or error",
            )),
        }
    }

    pub fn into_result(self) -> Result<ServiceResult, ServiceError> {
        match (self.result, self.error) {
            (Some(r), None) => Ok(r),
            (None, Some(e)) => Err(e),
            _ => Err(ServiceError::new(
                crate::error::ServiceErrorCode::InvalidRequest,
                "invalid envelope without result or error",
            )),
        }
    }
}

impl fmt::Debug for ResponseEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseEnvelope")
            .field("request_id", &self.request_id)
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("result", &self.result)
            .field("error", &self.error)
            .finish()
    }
}

pub type Envelope = ResponseEnvelope;
pub type EventFrame = EventEnvelope;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_seq: Option<u64>,
    pub core_generation: Uuid,
    pub stream_id: Uuid,
    pub event: ServiceEvent,
}

impl EventEnvelope {
    pub fn new(core_generation: Uuid, stream_id: Uuid, event: ServiceEvent) -> Self {
        Self {
            request_id: None,
            operation_id: None,
            op_seq: None,
            core_generation,
            stream_id,
            event,
        }
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        self.event.validate()
    }
}

impl fmt::Debug for EventEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventEnvelope")
            .field("request_id", &self.request_id)
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("core_generation", &self.core_generation)
            .field("stream_id", &self.stream_id)
            .field("event", &self.event)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub enum ServerFrame {
    Response(ResponseEnvelope),
    Event(EventEnvelope),
}

impl Serialize for ServerFrame {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Response(r) => r.serialize(serializer),
            Self::Event(e) => e.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ServerFrame {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        if !value.is_object() {
            return Err(de::Error::custom("server frame must be a JSON object"));
        }
        if value.get("event").is_some() {
            let env: EventEnvelope = serde_json::from_value(value)
                .map_err(|_| de::Error::custom("invalid event envelope"))?;
            env.validate()
                .map_err(|e| de::Error::custom(e.to_string()))?;
            Ok(Self::Event(env))
        } else {
            let env: ResponseEnvelope = serde_json::from_value(value)
                .map_err(|_| de::Error::custom("invalid response envelope"))?;
            Ok(Self::Response(env))
        }
    }
}

impl fmt::Debug for ServerFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Response(r) => fmt::Debug::fmt(r, f),
            Self::Event(e) => fmt::Debug::fmt(e, f),
        }
    }
}

pub fn status_result(status: ServiceStatus) -> ServiceResult {
    ServiceResult::status(status)
}

pub type ValidatedCore = ValidatedCoreRequest;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::{decode_request_payload, encode_request_payload};
    use crate::types::CoreMethod;

    fn canonical_string(value: &Value) -> String {
        let obj = value.as_object().expect("object value");
        let rid = obj.get("request_id").unwrap();
        let ty = obj.get("type").unwrap();
        let mut out = format!(
            "{{\"request_id\":{},\"type\":{}",
            serde_json::to_string(rid).unwrap(),
            serde_json::to_string(ty).unwrap()
        );
        for (k, v) in obj
            .iter()
            .filter(|(k, _)| k.as_str() != "request_id" && k.as_str() != "type")
        {
            out.push(',');
            out.push_str(&serde_json::to_string(k).unwrap());
            out.push(':');
            out.push_str(&serde_json::to_string(v).unwrap());
        }
        out.push('}');
        out
    }

    #[test]
    fn streaming_service_request_serialization_is_canonical_and_roundtrips_all_variants() {
        let core_gen = Uuid::new_v4();
        let geo_op_id = Uuid::new_v4();
        let commands = vec![
            ServiceCommand::StartCore(StartCoreCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 3,
                semantic_yaml: "proxies: []\n".repeat(20_000),
                profile_id: Some("prof-1".to_string()),
                source_revision: None,
                settings_revision: 7,
                core_settings_snapshot: CoreSettingsSnapshot::default(),
            }),
            ServiceCommand::ApplyConfig(ApplyConfigCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 4,
                expected_core_generation: core_gen,
                semantic_yaml: "rules: []\n".to_string(),
                profile_id: None,
                source_revision: Some("rev".to_string()),
                settings_revision: 8,
                core_settings_snapshot: CoreSettingsSnapshot::default(),
            }),
            ServiceCommand::StopCore {
                operation_id: Uuid::new_v4(),
                op_seq: 5,
            },
            ServiceCommand::RestartCore {
                operation_id: Uuid::new_v4(),
                op_seq: 6,
            },
            ServiceCommand::Status { operation_id: None },
            ServiceCommand::Status {
                operation_id: Some(Uuid::new_v4()),
            },
            ServiceCommand::OperationStatus {
                operation_id: Uuid::new_v4(),
            },
            ServiceCommand::CoreRequest(CoreRequestCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 7,
                core_generation: core_gen,
                method: CoreMethod::Put,
                path: "/proxies/G".to_string(),
                query: String::new(),
                body: Some(serde_json::json!({"name": "node-a"})),
            }),
            ServiceCommand::CoreRequest(CoreRequestCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 8,
                core_generation: core_gen,
                method: CoreMethod::Get,
                path: "/proxies".to_string(),
                query: String::new(),
                body: None,
            }),
            ServiceCommand::SubscribeEvents(SubscribeEventsCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 9,
                core_generation: core_gen,
                streams: vec![crate::types::EventStreamSpec {
                    kind: crate::types::EventStreamKind::Logs,
                    level: Some(crate::types::LogLevel::Info),
                }],
            }),
            ServiceCommand::UnsubscribeEvents(UnsubscribeEventsCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 10,
                stream_id: Uuid::new_v4(),
            }),
            ServiceCommand::GetLogTail(GetLogTailCommand {
                core_generation: core_gen,
                max_lines: 50,
            }),
            ServiceCommand::GetGeoStatus {},
            ServiceCommand::ApplyGeoUpdate(crate::geo::ApplyGeoUpdateCommand {
                operation_id: geo_op_id,
                op_seq: 11,
                expected_core_generation: Some(core_gen),
                staging_dir: format!(r"C:\Users\u\geo-update-staging\{}", geo_op_id.simple()),
                commit_sha: "4f81db400b04d08fc61fe1c525f1cc432fc00fb7".to_string(),
                release_id: 700,
                asset_ids: vec![1000, 1001, 1002],
                files: crate::geo::GEO_FILE_NAMES
                    .iter()
                    .map(|name| crate::geo::GeoUpdateFileSpec {
                        name: (*name).to_string(),
                        sha256: "a".repeat(64),
                        size: 8192,
                    })
                    .collect(),
            }),
            ServiceCommand::ListUwpLoopback { operation_id: None },
            ServiceCommand::ListUwpLoopback {
                operation_id: Some(Uuid::new_v4()),
            },
            ServiceCommand::SetUwpLoopback(crate::uwp::SetUwpLoopbackCommand {
                operation_id: Uuid::new_v4(),
                op_seq: 12,
                app_container_sid:
                    "S-1-15-2-101010101-202020202-303030303-404040404-505050505-606060606-707070707"
                        .to_string(),
                enabled: true,
            }),
        ];
        for command in commands {
            let req = ServiceRequest::new(command);
            let bytes = encode_request_payload(&req).unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(bytes, canonical_string(&value).into_bytes());
            let decoded = decode_request_payload(&bytes).unwrap();
            assert_eq!(decoded, req);
        }
    }
}
