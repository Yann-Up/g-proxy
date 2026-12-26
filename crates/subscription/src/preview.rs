use serde_norway::Value;

use crate::link_parse::{dedup_name, extract_scheme, initial_used_names, parse_single_link};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLinkPreviewItem {
    pub line: usize,
    pub scheme: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLinkSkipItem {
    pub line: usize,
    pub scheme: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareLinkPreview {
    pub items: Vec<ShareLinkPreviewItem>,
    pub skipped: Vec<ShareLinkSkipItem>,
}

/// Lightweight, bounded share-link preview using the real share-link parser so supported
/// transports and skip reasons match import semantics without YAML generation.
pub fn preview_share_links(text: &str) -> ShareLinkPreview {
    let max_bytes = core_manager::subscription::ParseLimits::default().max_input_bytes;
    let bounded_text = if text.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };

    let mut preview = ShareLinkPreview::default();
    let mut used_names = initial_used_names();
    for (idx, raw_line) in bounded_text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let scheme = extract_scheme(line);
        match parse_single_link(line) {
            Ok(mapping) => {
                let scheme_label = scheme.unwrap_or_else(|| {
                    mapping
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("proxy")
                        .to_string()
                });
                let fallback = format!("{} 节点 {line_no}", scheme_label.to_ascii_uppercase());
                let display_name =
                    preview_display_name(mapping.get("name").and_then(Value::as_str), fallback);
                let display_name = dedup_name(&display_name, &mut used_names);
                preview.items.push(ShareLinkPreviewItem {
                    line: line_no,
                    scheme: scheme_label,
                    display_name,
                });
            }
            Err(reason) => {
                preview.skipped.push(ShareLinkSkipItem {
                    line: line_no,
                    scheme: scheme.unwrap_or_else(|| "—".to_string()),
                    reason,
                });
            }
        }
    }
    preview
}

fn preview_display_name(raw: Option<&str>, fallback: String) -> String {
    let trimmed = raw.unwrap_or("").trim();
    if trimmed.is_empty() {
        return fallback;
    }
    let safe: String = trimmed
        .chars()
        .filter(|c| !c.is_control() && *c != '@')
        .take(48)
        .collect();
    if safe.is_empty() { fallback } else { safe }
}
