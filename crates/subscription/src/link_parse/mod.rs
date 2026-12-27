use std::collections::HashSet;

use serde_norway::{Mapping, Value};

mod hysteria2;
mod socks5;
mod ss;
mod trojan;
mod tuic;
mod vless;
mod vmess;

pub mod common;

pub use crate::preview::{
    ShareLinkPreview, ShareLinkPreviewItem, ShareLinkSkipItem, preview_share_links,
};
pub use common::decode_base64_flexible;
pub use core_manager::error::SkippedEntry;

use hysteria2::parse_hysteria2;
use socks5::parse_socks5;
use ss::parse_ss;
use trojan::parse_trojan;
use tuic::parse_tuic;
use vless::parse_vless;
use vmess::parse_vmess;

#[derive(Clone, PartialEq)]
pub struct ShareLinkBatch {
    pub proxies: Vec<Value>,
    pub skipped: Vec<SkippedEntry>,
}

impl std::fmt::Debug for ShareLinkBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareLinkBatch")
            .field("imported_count", &self.imported_count())
            .field("skipped_count", &self.skipped_count())
            .field("skipped", &self.skipped)
            .finish()
    }
}

impl ShareLinkBatch {
    pub fn imported_count(&self) -> usize {
        self.proxies.len()
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    pub fn into_normalized_value(self) -> Value {
        share_links_to_config(self.proxies)
    }
}

const RESERVED_BUILTIN_NAMES: [&str; 4] = ["DIRECT", "REJECT", "GLOBAL", "Proxy"];

pub(crate) fn initial_used_names() -> HashSet<String> {
    RESERVED_BUILTIN_NAMES
        .iter()
        .map(|s| s.to_string())
        .collect()
}

pub fn share_links_to_config(proxies: Vec<Value>) -> Value {
    let mut group_targets: Vec<Value> = Vec::new();
    for name in proxies.iter().filter_map(|p| p.get("name").cloned()) {
        if name.as_str() != Some("DIRECT") && !group_targets.contains(&name) {
            group_targets.push(name);
        }
    }
    group_targets.push(Value::String("DIRECT".to_string()));

    let mut group = Mapping::new();
    group.insert(Value::String("name".into()), Value::String("Proxy".into()));
    group.insert(Value::String("type".into()), Value::String("select".into()));
    group.insert(
        Value::String("proxies".into()),
        Value::Sequence(group_targets),
    );

    let mut root = Mapping::new();
    root.insert(Value::String("proxies".into()), Value::Sequence(proxies));
    root.insert(
        Value::String("proxy-groups".into()),
        Value::Sequence(vec![Value::Mapping(group)]),
    );
    root.insert(
        Value::String("rules".into()),
        Value::Sequence(vec![Value::String("MATCH,Proxy".into())]),
    );
    Value::Mapping(root)
}

pub fn is_share_link_line(line: &str) -> bool {
    let trimmed = line.trim();
    let Some((scheme, _)) = trimmed.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

pub fn extract_scheme(line: &str) -> Option<String> {
    if !is_share_link_line(line) {
        return None;
    }
    line.trim()
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
}

pub fn parse_share_links(text: &str) -> ShareLinkBatch {
    let mut proxies = Vec::new();
    let mut skipped = Vec::new();
    let mut used_names = initial_used_names();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let scheme = extract_scheme(line);
        match parse_single_link(line) {
            Ok(mut mapping) => {
                let raw_name = mapping
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("proxy")
                    .to_string();
                let unique = dedup_name(&raw_name, &mut used_names);
                mapping.insert(Value::String("name".into()), Value::String(unique));
                proxies.push(Value::Mapping(mapping));
            }
            Err(reason) => skipped.push(SkippedEntry {
                line: line_no,
                scheme,
                reason,
            }),
        }
    }

    ShareLinkBatch { proxies, skipped }
}

pub(crate) fn dedup_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    for suffix in 2u32..=100_000 {
        let candidate = format!("{base} {suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    loop {
        let candidate = format!("{base} {}", uuid::Uuid::new_v4().simple());
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
}

pub(crate) fn parse_single_link(line: &str) -> Result<Mapping, String> {
    if !is_share_link_line(line) {
        return Err("line is not a scheme:// share link".to_string());
    }
    match extract_scheme(line).as_deref() {
        Some("ss") => parse_ss(line),
        Some("trojan") => parse_trojan(line),
        Some("vmess") => parse_vmess(line),
        Some("vless") => parse_vless(line),
        Some("hysteria2") | Some("hy2") => parse_hysteria2(line),
        Some("tuic") => parse_tuic(line),
        Some("socks5") => parse_socks5(line),
        Some("wireguard") => Err(
            "unsupported share-link scheme 'wireguard' (wireguard import is not supported)"
                .to_string(),
        ),
        Some(other) => Err(format!("unsupported share-link scheme '{other}'")),
        None => Err("line is not a scheme:// share link".to_string()),
    }
}

#[cfg(test)]
mod tests;
