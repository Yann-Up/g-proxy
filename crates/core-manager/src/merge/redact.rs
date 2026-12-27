use serde_norway::Value;

use super::{MAX_SEMANTIC_CANDIDATE_BYTES, parse_yaml_value_bounded};
use crate::error::{ConfigError, ParseError};
use crate::subscription::ParseLimits;

const REDACTED_PLACEHOLDER: &str = "<redacted>";

fn sensitive_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('_', "-");
    matches!(
        normalized.as_str(),
        "secret"
            | "password"
            | "passwd"
            | "passphrase"
            | "private-key-passphrase"
            | "uuid"
            | "token"
            | "access-token"
            | "refresh-token"
            | "id-token"
            | "private-key"
            | "client-key"
            | "client-secret"
            | "authorization"
            | "proxy-authorization"
            | "auth"
            | "auth-str"
            | "psk"
            | "api-key"
            | "x-api-key"
            | "cookie"
            | "cookies"
            | "credential"
            | "credentials"
            | "username"
    )
}

fn url_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower == "url" || lower == "urls" || lower.ends_with("-url") || lower.ends_with("_url")
}

fn redact_url_string(raw: &str) -> Value {
    Value::String(service_ipc::redact::redact_url_summary(raw))
}

fn redact_scalar_string(value: &str) -> Option<Value> {
    if value.contains("://") {
        return Some(redact_url_string(value));
    }
    if uuid::Uuid::parse_str(value).is_ok() {
        return Some(Value::String(REDACTED_PLACEHOLDER.to_string()));
    }
    None
}

fn redact_config_value(value: &mut Value) {
    match value {
        Value::Mapping(map) => {
            let keys: Vec<Value> = map.keys().cloned().collect();
            for key in keys {
                let Some(child) = map.get_mut(&key) else {
                    continue;
                };
                let key_str = key.as_str().unwrap_or("");
                if sensitive_key(key_str) {
                    *child = Value::String(REDACTED_PLACEHOLDER.to_string());
                } else if url_key(key_str) {
                    match child {
                        Value::String(raw) => *child = redact_url_string(raw),
                        Value::Sequence(items) => {
                            for item in items.iter_mut() {
                                if item.is_string()
                                    && let Some(raw) = item.as_str()
                                {
                                    *item = redact_url_string(raw);
                                }
                            }
                        }
                        _ => redact_config_value(child),
                    }
                } else {
                    redact_config_value(child);
                }
            }
        }
        Value::Sequence(seq) => {
            for item in seq.iter_mut() {
                redact_config_value(item);
            }
        }
        Value::String(raw) => {
            if let Some(redacted) = redact_scalar_string(raw) {
                *value = redacted;
            }
        }
        _ => {}
    }
}

pub fn redact_effective_config_yaml(semantic_yaml: &str) -> Result<String, ConfigError> {
    let mut value = parse_yaml_value_bounded(semantic_yaml, &ParseLimits::default())?;
    redact_config_value(&mut value);
    let yaml = serde_norway::to_string(&value).map_err(|err| ParseError::InvalidYaml {
        line: err.location().map(|l| l.line()),
        column: err.location().map(|l| l.column()),
    })?;
    if yaml.len() > MAX_SEMANTIC_CANDIDATE_BYTES {
        return Err(ConfigError::CandidateTooLarge {
            size: yaml.len(),
            limit: MAX_SEMANTIC_CANDIDATE_BYTES,
        });
    }
    Ok(yaml)
}
