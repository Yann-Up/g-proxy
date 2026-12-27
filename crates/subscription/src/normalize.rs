use std::fmt;

use core_manager::error::ParseError;
use serde_norway::{Mapping, Value};

pub use core_manager::subscription::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_NORMALIZED_BYTES, DEFAULT_MAX_YAML_DEPTH,
    DEFAULT_MAX_YAML_NODES, ParseLimits, check_value_bounds, direct_only_template,
};

use crate::link_parse::{
    SkippedEntry, decode_base64_flexible, is_share_link_line, parse_share_links,
    share_links_to_config,
};
use core_manager::yaml_bounds::parse_yaml_value_bounded;

const MIHOMO_PROFILE_KEYS: [&str; 4] = ["proxies", "proxy-providers", "proxy-groups", "rules"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    MihomoYaml,
    ShareLinks,
}

pub struct NormalizedSubscription {
    yaml: String,
    value: Value,
    format: SourceFormat,
    proxy_count: usize,
    skipped: Vec<SkippedEntry>,
}

impl fmt::Debug for NormalizedSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedSubscription")
            .field("format", &self.format)
            .field("proxy_count", &self.proxy_count)
            .field("skipped_count", &self.skipped.len())
            .field("yaml_bytes", &self.yaml.len())
            .finish()
    }
}

impl Clone for NormalizedSubscription {
    fn clone(&self) -> Self {
        Self {
            yaml: self.yaml.clone(),
            value: self.value.clone(),
            format: self.format,
            proxy_count: self.proxy_count,
            skipped: self.skipped.clone(),
        }
    }
}

impl NormalizedSubscription {
    pub fn yaml(&self) -> &str {
        &self.yaml
    }

    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn format(&self) -> SourceFormat {
        self.format
    }

    pub fn imported_count(&self) -> usize {
        self.proxy_count
    }

    pub fn proxy_count(&self) -> usize {
        self.proxy_count
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    pub fn skipped(&self) -> &[SkippedEntry] {
        &self.skipped
    }

    pub fn into_yaml(self) -> String {
        self.yaml
    }
}

pub fn parse_subscription(
    bytes: &[u8],
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(ParseError::InputTooLarge {
            limit: limits.max_input_bytes,
        });
    }
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(ParseError::EmptyResponse);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ParseError::InvalidUtf8)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ParseError::EmptyResponse);
    }

    if looks_like_share_link_text(trimmed) {
        return try_share_links_text(trimmed, limits);
    }

    let mut yaml_error: Option<ParseError> = None;
    match parse_yaml_value_bounded(text, limits) {
        Ok(Value::Mapping(map)) if has_mihomo_keys(&map) => {
            return normalize_yaml_map(Value::Mapping(map), SourceFormat::MihomoYaml, limits);
        }
        Ok(Value::Mapping(_)) => {
            yaml_error = Some(ParseError::InvalidStructure {
                reason: "top-level YAML mapping lacks mihomo keys (proxies, proxy-providers, proxy-groups, rules)",
                entry_index: None,
            });
        }
        Ok(Value::Sequence(_)) => {
            yaml_error = Some(ParseError::InvalidStructure {
                reason: "top-level YAML sequence is not a mihomo profile mapping",
                entry_index: None,
            });
        }
        Ok(Value::String(s)) => {
            return try_non_yaml_text(&s, text, limits);
        }
        Ok(_) => {}
        Err(err @ ParseError::InvalidYaml { .. }) => {
            yaml_error = Some(err);
        }
        Err(err) => return Err(err),
    }

    if is_share_link_line(trimmed) || looks_like_share_link_text(trimmed) {
        return try_share_links_text(trimmed, limits);
    }

    if let Some(bytes) = decode_base64_flexible(trimmed) {
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(ParseError::EmptyResponse);
        }
        let decoded = std::str::from_utf8(&bytes).map_err(|_| ParseError::InvalidSubscription)?;
        return try_decoded_text(decoded, limits);
    }

    if let Some(err) = yaml_error {
        return Err(err);
    }
    Err(ParseError::InvalidSubscription)
}

fn looks_like_share_link_text(text: &str) -> bool {
    let mut saw_link = false;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !is_share_link_line(line) {
            return false;
        }
        saw_link = true;
    }
    saw_link
}

fn try_non_yaml_text(
    scalar: &str,
    raw_text: &str,
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    let scalar_trimmed = scalar.trim();
    if scalar_trimmed.is_empty() {
        return Err(ParseError::EmptyResponse);
    }

    let raw_trimmed = raw_text.trim();
    if raw_trimmed != scalar_trimmed
        && (is_share_link_line(raw_trimmed)
            || raw_trimmed.lines().any(|l| is_share_link_line(l.trim())))
    {
        return try_share_links_text(raw_trimmed, limits);
    }

    if is_share_link_line(scalar_trimmed)
        || scalar_trimmed.lines().any(|l| is_share_link_line(l.trim()))
    {
        return try_share_links_text(scalar_trimmed, limits);
    }

    for candidate in [scalar_trimmed, raw_trimmed] {
        if let Some(bytes) = decode_base64_flexible(candidate) {
            if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                return Err(ParseError::EmptyResponse);
            }
            let decoded =
                std::str::from_utf8(&bytes).map_err(|_| ParseError::InvalidSubscription)?;
            return try_decoded_text(decoded, limits);
        }
    }

    Err(ParseError::InvalidSubscription)
}

fn try_decoded_text(
    decoded: &str,
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    match parse_yaml_value_bounded(decoded, limits) {
        Ok(Value::Mapping(map)) if has_mihomo_keys(&map) => {
            return normalize_yaml_map(Value::Mapping(map), SourceFormat::MihomoYaml, limits);
        }
        Err(err) if !matches!(err, ParseError::InvalidYaml { .. }) => return Err(err),
        _ => {}
    }
    try_share_links_text(decoded, limits)
}

fn try_share_links_text(
    text: &str,
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    let batch = parse_share_links(text);
    if batch.imported_count() == 0 {
        return Err(ParseError::NoUsableNodes {
            skipped_count: batch.skipped_count(),
            skipped: batch.skipped,
        });
    }
    let skipped = batch.skipped.clone();
    let value = share_links_to_config(batch.proxies);
    normalize_yaml_map(value, SourceFormat::ShareLinks, limits).map(|mut normalized| {
        normalized.skipped = skipped;
        normalized
    })
}

fn has_mihomo_keys(map: &Mapping) -> bool {
    MIHOMO_PROFILE_KEYS.iter().any(|key| map.contains_key(*key))
}

fn normalize_yaml_map(
    value: Value,
    format: SourceFormat,
    limits: &ParseLimits,
) -> Result<NormalizedSubscription, ParseError> {
    let map = value.as_mapping().ok_or(ParseError::InvalidStructure {
        reason: "mihomo profile root must be a mapping",
        entry_index: None,
    })?;
    validate_mihomo_fields(map)?;
    check_value_bounds(&value, limits.max_yaml_depth, limits.max_yaml_nodes)?;

    let proxy_count = map
        .get("proxies")
        .and_then(Value::as_sequence)
        .map(Vec::len)
        .unwrap_or(0);

    let yaml = serde_norway::to_string(&value).map_err(|err| ParseError::InvalidYaml {
        line: err.location().map(|l| l.line()),
        column: err.location().map(|l| l.column()),
    })?;
    if yaml.len() > limits.max_normalized_bytes {
        return Err(ParseError::NormalizedTooLarge {
            limit: limits.max_normalized_bytes,
        });
    }

    Ok(NormalizedSubscription {
        yaml,
        value,
        format,
        proxy_count,
        skipped: Vec::new(),
    })
}

fn validate_mihomo_fields(map: &Mapping) -> Result<(), ParseError> {
    if let Some(proxies) = map.get("proxies") {
        let seq = proxies.as_sequence().ok_or(ParseError::InvalidStructure {
            reason: "'proxies' must be a sequence",
            entry_index: None,
        })?;
        for (idx, item) in seq.iter().enumerate() {
            let valid = item
                .as_mapping()
                .map(|m| {
                    let name_ok = m
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    let type_ok = m
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    name_ok && type_ok
                })
                .unwrap_or(false);
            if !valid {
                return Err(ParseError::InvalidStructure {
                    reason: "each 'proxies' item must be a mapping with non-empty string 'name' and 'type'",
                    entry_index: Some(idx),
                });
            }
        }
    }
    if let Some(providers) = map.get("proxy-providers")
        && !providers.is_mapping()
    {
        return Err(ParseError::InvalidStructure {
            reason: "'proxy-providers' must be a mapping",
            entry_index: None,
        });
    }
    for key in ["proxy-groups", "rules"] {
        if let Some(field) = map.get(key)
            && !field.is_sequence()
        {
            return Err(ParseError::InvalidStructure {
                reason: "'proxy-groups' and 'rules' must be sequences when present",
                entry_index: None,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
