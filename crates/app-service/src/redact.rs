const NON_HTTP_SCHEMES: [&str; 9] = [
    "ss://",
    "ssr://",
    "vmess://",
    "vless://",
    "trojan://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "snell://",
];

const MAX_ERROR_CHARS: usize = 600;

pub(crate) fn redact_text(raw: &str, secrets: &[&str]) -> String {
    let mut filtered: Vec<&str> = secrets.iter().copied().filter(|s| s.len() >= 4).collect();
    filtered.sort_unstable();
    filtered.dedup();

    let mut text = core_manager::logs::redact_line(raw, &filtered);
    for scheme in NON_HTTP_SCHEMES {
        while let Some(start) = find_case_insensitive(&text, scheme, 0) {
            let after = start + scheme.len();
            let mut end = after;
            for (offset, ch) in text[after..].char_indices() {
                if is_token_stop(ch) {
                    end = after + offset;
                    break;
                }
                end = after + offset + ch.len_utf8();
            }
            text.replace_range(start..end.max(after), "<redacted-link>");
        }
    }

    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = collapsed.chars().count();
    let mut bounded: String = collapsed.chars().take(MAX_ERROR_CHARS).collect();
    if count > MAX_ERROR_CHARS {
        bounded.push('…');
    }
    bounded
}

fn is_token_stop(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>' | ')' | ']' | '}')
}

fn find_case_insensitive(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    if from >= haystack.len() {
        return None;
    }
    let bytes = &haystack.as_bytes()[from..];
    let target = needle.as_bytes();
    if target.is_empty() || bytes.len() < target.len() {
        return None;
    }
    (0..=(bytes.len() - target.len()))
        .find(|i| {
            bytes[*i..*i + target.len()]
                .iter()
                .zip(target)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
        .map(|offset| from + offset)
}

pub(crate) fn url_display(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(parsed) if parsed.host_str().is_some() => {
            let host = parsed.host_str().unwrap_or_default();
            let host_fmt = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_string()
            };
            let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            format!("{}://{}{}/<redacted>", parsed.scheme(), host_fmt, port)
        }
        _ => "<redacted>".to_string(),
    }
}

pub(crate) fn url_host_hint(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .filter(|h| !h.is_empty())
}
