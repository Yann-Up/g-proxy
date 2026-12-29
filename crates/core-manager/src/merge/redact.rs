use serde_norway::Value;

use super::{MAX_SEMANTIC_CANDIDATE_BYTES, parse_yaml_value_bounded};
use crate::error::{ConfigError, ParseError};
use crate::subscription::ParseLimits;

const REDACTED_PLACEHOLDER: &str = "<redacted>";

pub(crate) fn sensitive_key(key: &str) -> bool {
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
            | "pre-shared-key"
            | "preshared-key"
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
            | "authentication"
            | "auth-token"
            | "process-path"
            | "processpath"
    ) || [
        "-password",
        "-passwd",
        "-token",
        "-secret",
        "-credential",
        "-private-key",
        "-api-key",
    ]
    .iter()
    .any(|suffix| normalized.ends_with(suffix))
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

fn starts_with_url_scheme(value: &str) -> bool {
    let Some(idx) = value.find("://") else {
        return false;
    };
    let bytes = value.as_bytes();
    !bytes[..idx].is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes[..idx].iter().all(|b| is_scheme_byte(*b))
}

fn redact_rule_set_url_rule(value: &str) -> Option<Value> {
    let trimmed = value.trim();
    let head = trimmed.get(..9)?;
    if !head.eq_ignore_ascii_case("rule-set,") {
        return None;
    }
    const NO_RESOLVE_SUFFIX: &str = ",no-resolve";
    let (body, trailing) = match trimmed
        .len()
        .checked_sub(NO_RESOLVE_SUFFIX.len())
        .and_then(|i| trimmed.get(i..).map(|s| (i, s)))
    {
        Some((i, tail)) if tail.eq_ignore_ascii_case(",no-resolve") => {
            (&trimmed[..i], &trimmed[i..])
        }
        _ => (trimmed, ""),
    };
    let first_comma = body.find(',')?;
    let last_comma = body.rfind(',')?;
    if last_comma <= first_comma {
        return None;
    }
    let prefix = &body[..first_comma];
    let url_field = &body[first_comma + 1..last_comma];
    let policy = &body[last_comma + 1..];
    if url_field.is_empty()
        || policy.is_empty()
        || policy.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '?' | '#'
                        | '&'
                        | '='
                        | ';'
                        | '\''
                        | '"'
                        | '`'
                        | '%'
                        | '@'
                        | '/'
                        | '\\'
                        | '<'
                        | '>'
                        | ':'
                )
        })
    {
        return None;
    }
    let summary = service_ipc::redact::redact_url_summary(url_field);
    Some(Value::String(format!(
        "{prefix},{summary},{policy}{trailing}"
    )))
}

fn redact_scalar_string(value: &str) -> Option<Value> {
    if value
        .split(',')
        .next()
        .is_some_and(crate::logs::is_process_path_rule)
    {
        return Some(Value::String(crate::logs::redact_process_path_payloads(
            value,
        )));
    }
    if !value.contains("://") {
        if uuid::Uuid::parse_str(value).is_ok() {
            return Some(Value::String(REDACTED_PLACEHOLDER.to_string()));
        }
        return None;
    }
    if let Some(redacted_rule) = redact_rule_set_url_rule(value) {
        return Some(redacted_rule);
    }
    let trimmed = value.trim();
    if starts_with_url_scheme(trimmed) {
        return Some(redact_url_string(trimmed));
    }
    Some(Value::String(REDACTED_PLACEHOLDER.to_string()))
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
