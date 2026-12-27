use serde_norway::Value;

use super::{MAX_SEMANTIC_CANDIDATE_BYTES, parse_yaml_value_bounded};
use crate::error::{ConfigError, ParseError};
use crate::subscription::ParseLimits;

const REDACTED_PLACEHOLDER: &str = "<redacted>";

fn sensitive_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('_', "-");
    matches!(
        normalized.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "secret"
            | "token"
            | "access-token"
            | "refresh-token"
            | "id-token"
            | "client-secret"
            | "client-key"
            | "private-key"
            | "api-key"
            | "apikey"
            | "x-api-key"
            | "secret-key"
            | "shared-secret"
            | "controller-secret"
            | "uuid"
            | "psk"
            | "authorization"
            | "proxy-authorization"
            | "auth"
            | "auth-str"
            | "cookie"
            | "cookies"
            | "passphrase"
            | "private-key-passphrase"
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

fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn is_url_terminator(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b.is_ascii_control()
        || matches!(
            b,
            b',' | b';' | b'\'' | b'"' | b'`' | b'<' | b'>' | b')' | b'}'
        )
}

fn redact_embedded_urls(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        if bytes[i] == b':' && bytes[i + 1] == b'/' && bytes[i + 2] == b'/' {
            let mut start = i;
            while start > cursor && is_scheme_byte(bytes[start - 1]) {
                start -= 1;
            }
            if start < i
                && bytes[start].is_ascii_alphabetic()
                && (start == 0
                    || !matches!(
                        bytes[start - 1],
                        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'+' | b'-' | b'.'
                    ))
            {
                let mut end = i + 3;
                while end < bytes.len() && !is_url_terminator(bytes[end]) {
                    end += 1;
                }
                if end > i + 3 {
                    out.push_str(&raw[cursor..start]);
                    out.push_str(&service_ipc::redact::redact_url_summary(&raw[start..end]));
                    cursor = end;
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&raw[cursor..]);
    out
}

fn redact_scalar_string(value: &str) -> Option<Value> {
    if value.contains("://") {
        return Some(Value::String(redact_embedded_urls(value)));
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
