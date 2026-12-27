//! Wire types for privileged UWP AppContainer loopback-exemption operations.
//!
//! `list_uwp_loopback` is a bounded read-only query (like `status` / `get_log_tail`): it is never
//! journaled and never triggers a local elevation prompt. `set_uwp_loopback` is a journaled,
//! idempotent selective exemption update (`operation_id` + non-zero `op_seq`) that only targets
//! `S-1-15-2-...` AppContainer SIDs verified by the service against fresh enumeration. No secrets,
//! HKCU paths or executable paths exist in these payloads.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ServiceError, ServiceErrorCode};

pub const MAX_UWP_CONTAINERS: usize = 4096;
pub const MAX_UWP_CONFIGURED_SIDS: u32 = 8192;
pub const MAX_UWP_SID_CHARS: usize = 128;
pub const MAX_UWP_NAME_CHARS: usize = 256;
pub const MAX_UWP_DISPLAY_NAME_CHARS: usize = 256;
pub const MAX_UWP_CAPABILITY_FLAGS_BITS: u32 = 0x7;

fn invalid(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidRequest, msg)
}

fn is_strict_numeric_subauth(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_digit())
        && (part.len() == 1 || !part.starts_with('0'))
        && part.parse::<u32>().is_ok()
}

/// Strict canonical AppContainer SID (`S-1-15-2-...`) wire validator without platform dependency.
pub fn is_valid_uwp_app_container_sid(sid: &str) -> bool {
    if sid.len() > MAX_UWP_SID_CHARS || !sid.starts_with("S-1-15-2-") {
        return false;
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let authority_ok = parts.next().is_some_and(|a| a == "15");
    authority_ok && {
        let subauths: Vec<&str> = parts.collect();
        subauths.len() >= 2 && subauths.iter().all(|p| is_strict_numeric_subauth(p))
    }
}

fn has_no_control(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UwpLoopbackContainer {
    pub sid: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub exempt: bool,
    pub capability_flags: u32,
}

impl UwpLoopbackContainer {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if !is_valid_uwp_app_container_sid(&self.sid) {
            return Err(invalid(
                "container sid must be a canonical S-1-15-2- AppContainer SID",
            ));
        }
        if self.name.is_empty()
            || self.name.chars().count() > MAX_UWP_NAME_CHARS
            || !has_no_control(&self.name)
        {
            return Err(invalid(
                "container name is empty, overlong or has control characters",
            ));
        }
        if let Some(ref display) = self.display_name
            && (display.is_empty()
                || display.chars().count() > MAX_UWP_DISPLAY_NAME_CHARS
                || !has_no_control(display))
        {
            return Err(invalid(
                "container display_name is empty, overlong or has control characters",
            ));
        }
        if self.capability_flags & !MAX_UWP_CAPABILITY_FLAGS_BITS != 0 {
            return Err(invalid("container capability_flags contains unknown bits"));
        }
        Ok(())
    }
}

impl fmt::Debug for UwpLoopbackContainer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UwpLoopbackContainer")
            .field("sid", &self.sid)
            .field("name_chars", &self.name.chars().count())
            .field(
                "display_name_chars",
                &self.display_name.as_ref().map(|d| d.chars().count()),
            )
            .field("exempt", &self.exempt)
            .field("capability_flags", &self.capability_flags)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetUwpLoopbackCommand {
    pub operation_id: Uuid,
    pub op_seq: u64,
    pub app_container_sid: String,
    pub enabled: bool,
}

impl SetUwpLoopbackCommand {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.op_seq == 0 {
            return Err(invalid("set_uwp_loopback requires non-zero op_seq"));
        }
        if !is_valid_uwp_app_container_sid(&self.app_container_sid) {
            return Err(invalid(
                "app_container_sid must be a canonical S-1-15-2- AppContainer SID",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for SetUwpLoopbackCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetUwpLoopbackCommand")
            .field("operation_id", &self.operation_id)
            .field("op_seq", &self.op_seq)
            .field("app_container_sid", &self.app_container_sid)
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListUwpLoopbackResult {
    pub containers: Vec<UwpLoopbackContainer>,
    pub configured_exempt_sid_count: u32,
    pub elevated: bool,
}

impl ListUwpLoopbackResult {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.containers.len() > MAX_UWP_CONTAINERS {
            return Err(invalid("uwp loopback container count exceeds limit"));
        }
        if self.configured_exempt_sid_count > MAX_UWP_CONFIGURED_SIDS {
            return Err(invalid("configured_exempt_sid_count exceeds limit"));
        }
        for c in &self.containers {
            c.validate()?;
        }
        Ok(())
    }
}

impl fmt::Debug for ListUwpLoopbackResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListUwpLoopbackResult")
            .field("container_count", &self.containers.len())
            .field(
                "configured_exempt_sid_count",
                &self.configured_exempt_sid_count,
            )
            .field("elevated", &self.elevated)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetUwpLoopbackResult {
    pub container: UwpLoopbackContainer,
    pub configured_exempt_sid_count: u32,
}

impl SetUwpLoopbackResult {
    pub fn validate(&self) -> Result<(), ServiceError> {
        self.container.validate()?;
        if self.configured_exempt_sid_count > MAX_UWP_CONFIGURED_SIDS {
            return Err(invalid("configured_exempt_sid_count exceeds limit"));
        }
        Ok(())
    }
}

impl fmt::Debug for SetUwpLoopbackResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetUwpLoopbackResult")
            .field("container", &self.container)
            .field(
                "configured_exempt_sid_count",
                &self.configured_exempt_sid_count,
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{ServiceCommand, ServiceRequest};
    use crate::framing::{
        FrameError, decode_request_payload, decode_response_payload, encode_request_frame,
        encode_response_frame,
    };
    use crate::types::ServiceResult;
    use serde_json::json;

    const APP_A: &str =
        "S-1-15-2-101010101-202020202-303030303-404040404-505050505-606060606-707070707";

    #[test]
    fn sid_validation_accepts_only_canonical_app_container_sids() {
        assert!(is_valid_uwp_app_container_sid(APP_A));
        assert!(!is_valid_uwp_app_container_sid("S-1-5-18"));
        assert!(!is_valid_uwp_app_container_sid("S-1-15-3-1"));
        assert!(!is_valid_uwp_app_container_sid("s-1-15-2-1-2"));
        assert!(!is_valid_uwp_app_container_sid("S-1-15-2-01-2"));
        assert!(!is_valid_uwp_app_container_sid("S-1-15-2"));
        assert!(!is_valid_uwp_app_container_sid("S-1-15-2-"));
        assert!(!is_valid_uwp_app_container_sid(&format!(
            "S-1-15-2-{}",
            "1".repeat(130)
        )));
    }

    #[test]
    fn set_command_canonical_roundtrip_and_validation() {
        let cmd = SetUwpLoopbackCommand {
            operation_id: Uuid::new_v4(),
            op_seq: 42,
            app_container_sid: APP_A.to_string(),
            enabled: true,
        };
        let req = ServiceRequest::new(ServiceCommand::SetUwpLoopback(cmd));
        let payload_bytes = crate::framing::encode_request_payload(&req).unwrap();
        let frame = encode_request_frame(&req).unwrap();
        let decoded = crate::framing::decode_request_frame(&frame).unwrap();
        assert_eq!(decoded, req);

        let payload = serde_json::from_slice::<serde_json::Value>(&payload_bytes).unwrap();
        assert_eq!(payload["type"], "set_uwp_loopback");
        assert!(payload.get("app_container_sid").is_some());

        let mut zero_seq = req.clone();
        if let ServiceCommand::SetUwpLoopback(ref mut c) = zero_seq.command {
            c.op_seq = 0;
        }
        assert!(zero_seq.validate().is_err());

        let mut bad_sid = req.clone();
        if let ServiceCommand::SetUwpLoopback(ref mut c) = bad_sid.command {
            c.app_container_sid = "S-1-5-18".to_string();
        }
        assert!(bad_sid.validate().is_err());

        // Non-canonical field order and unknown fields are rejected.
        let raw = serde_json::to_string(&req).unwrap();
        let reordered = format!("{{\"type\":\"set_uwp_loopback\",{}", &raw[1..]);
        assert!(matches!(
            decode_request_payload(reordered.as_bytes()),
            Err(FrameError::NonCanonicalFieldOrder(_))
        ));

        let with_extra = json!({
            "request_id": req.request_id.to_string(),
            "type": "set_uwp_loopback",
            "app_container_sid": APP_A,
            "enabled": true,
            "op_seq": 42,
            "operation_id": req.operation_id().unwrap().to_string(),
            "exe_path": "C:\\evil.exe",
        });
        assert!(decode_request_payload(&serde_json::to_vec(&with_extra).unwrap()).is_err());
    }

    #[test]
    fn list_struct_variant_rejects_unknown_fields_and_bad_results() {
        let list_ok = json!({
            "request_id": Uuid::new_v4().to_string(),
            "type": "list_uwp_loopback",
        });
        let decoded = decode_request_payload(&serde_json::to_vec(&list_ok).unwrap()).unwrap();
        assert!(matches!(
            decoded.command,
            ServiceCommand::ListUwpLoopback { .. }
        ));
        assert_eq!(decoded.operation_id(), None);

        let list_extra = json!({
            "request_id": Uuid::new_v4().to_string(),
            "type": "list_uwp_loopback",
            "sid": APP_A,
        });
        assert!(decode_request_payload(&serde_json::to_vec(&list_extra).unwrap()).is_err());

        let env = crate::ResponseEnvelope::ok(
            Some(Uuid::new_v4()),
            None,
            None,
            ServiceResult::ListUwpLoopback(ListUwpLoopbackResult {
                containers: vec![UwpLoopbackContainer {
                    sid: APP_A.to_string(),
                    name: "Contoso.Store".to_string(),
                    display_name: Some("Store".to_string()),
                    exempt: true,
                    capability_flags: 1,
                }],
                configured_exempt_sid_count: 1,
                elevated: true,
            }),
        );
        let bytes = serde_json::to_vec(&env).unwrap();
        assert!(encode_response_frame(&env).is_ok());
        let back = decode_response_payload(&bytes).unwrap();
        assert_eq!(back, env);
        let dbg = format!("{:?}", back);
        assert!(!dbg.contains("Contoso.Store"));
        assert!(!dbg.contains("Store\""));

        let bad_env = ResponseEnvelopeForTest::with_bad_container();
        assert!(encode_response_frame(&bad_env).is_err());
        let bad_json = json!({
            "request_id": Uuid::new_v4().to_string(),
            "result": {
                "type": "list_uwp_loopback",
                "containers": [{
                    "sid": "S-1-5-18",
                    "name": "Bad",
                    "exempt": true,
                    "capability_flags": 0
                }],
                "configured_exempt_sid_count": 1,
                "elevated": true
            }
        });
        assert!(decode_response_payload(&serde_json::to_vec(&bad_json).unwrap()).is_err());
    }

    struct ResponseEnvelopeForTest;
    impl ResponseEnvelopeForTest {
        fn with_bad_container() -> crate::ResponseEnvelope {
            crate::ResponseEnvelope::ok(
                None,
                None,
                None,
                ServiceResult::SetUwpLoopback(SetUwpLoopbackResult {
                    container: UwpLoopbackContainer {
                        sid: "S-1-5-18".to_string(),
                        name: "X".to_string(),
                        display_name: None,
                        exempt: false,
                        capability_flags: 0,
                    },
                    configured_exempt_sid_count: 0,
                }),
            )
        }
    }
}
