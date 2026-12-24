//! Shared secret, bearer-token, credential-field and subscription/proxy URL redaction.
//! Used by wire error messages, `Debug` formatting, log events and `get_log_tail`.

use std::fmt;

const CREDENTIAL_KEYS: [&str; 11] = [
    "access_token",
    "authorization",
    "password",
    "api_key",
    "apikey",
    "secret",
    "passwd",
    "token",
    "cookie",
    "auth",
    "pwd",
];

const LINK_SCHEMES: [&str; 12] = [
    "ss://",
    "ssr://",
    "vmess://",
    "vless://",
    "trojan://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "snell://",
    "socks5://",
    "clash://",
    "http://",
];

pub const MAX_ERROR_MESSAGE_CHARS: usize = 512;
pub const MAX_LOG_LINE_CHARS: usize = 2048;
pub const REDACTED_PLACEHOLDER: &str = "<redacted>";

pub fn redact_error_message(raw: &str) -> String {
    let redacted = redact_text(raw, &[], MAX_ERROR_MESSAGE_CHARS);
    redacted.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn redact_log_line(raw: &str, secrets: &[&str]) -> String {
    redact_text(raw, secrets, MAX_LOG_LINE_CHARS)
}

pub fn redact_text(raw: &str, secrets: &[&str], max_chars: usize) -> String {
    let mut text = raw.to_string();
    for secret in secrets.iter().copied().filter(|s| s.len() >= 4) {
        if text.contains(secret) {
            text = text.replace(secret, REDACTED_PLACEHOLDER);
        }
    }
    text = redact_link_schemes(&text);
    text = redact_embedded_http_urls(&text);
    text = redact_credential_keys_and_bearer(&text);

    let mut bounded: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        bounded.push('…');
    }
    bounded
}

pub fn redact_url_summary(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) if u.host_str().is_some() => {
            let host = u.host_str().unwrap_or_default();
            let host_clean = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_string()
            };
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            format!("{}://{host_clean}{port}/<redacted>", u.scheme())
        }
        _ => "<redacted-url>".to_string(),
    }
}

fn redact_url_token(token: &str) -> String {
    if let Ok(u) = url::Url::parse(token)
        && let Some(host) = u.host_str()
    {
        let host_clean = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let host_port = match u.port() {
            Some(p) => format!("{host_clean}:{p}"),
            None => host_clean,
        };
        if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
            return format!("{}://{host_port}/<redacted>", u.scheme());
        }
        return format!("{}://{host_port}", u.scheme());
    }
    "<redacted-url>".to_string()
}

fn is_token_stop_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | ')' | ']' | '}')
}

fn is_url_stop_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | ')' | '(')
}

fn is_trailing_url_punct(c: char) -> bool {
    matches!(c, ',' | '.' | ';' | ':' | '!' | '?' | ']' | '}' | ')')
}

fn find_ci(haystack: &str, needle_lower: &str, from: usize) -> Option<usize> {
    if from >= haystack.len() {
        return None;
    }
    let slice = &haystack.as_bytes()[from..];
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || slice.len() < needle.len() {
        return None;
    }
    for i in 0..=(slice.len() - needle.len()) {
        if slice[i].is_ascii() && slice[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            return Some(from + i);
        }
    }
    None
}

fn redact_link_schemes(text: &str) -> String {
    let mut text = text.to_string();
    for scheme in LINK_SCHEMES {
        if scheme.starts_with("http") {
            continue;
        }
        while let Some(start) = find_ci(&text, scheme, 0) {
            let after = start + scheme.len();
            let mut end = text.len();
            for (offset, ch) in text[after..].char_indices() {
                if is_token_stop_char(ch) {
                    end = after + offset;
                    break;
                }
            }
            text.replace_range(start..end.max(after), "<redacted-link>");
        }
    }
    text
}

fn redact_embedded_http_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while cursor < text.len() {
        let next_https = find_ci(text, "https://", cursor);
        let next_http = find_ci(text, "http://", cursor);
        let next = match (next_https, next_http) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(start) = next else {
            out.push_str(&text[cursor..]);
            break;
        };
        out.push_str(&text[cursor..start]);
        let mut end = start;
        for (offset, ch) in text[start..].char_indices() {
            if offset > 0 && is_url_stop_char(ch) {
                end = start + offset;
                break;
            }
            end = start + offset + ch.len_utf8();
        }
        if end == start {
            out.push_str("<redacted-url>");
            cursor = start + 1;
            continue;
        }
        let raw_url = &text[start..end];
        let trimmed = raw_url.trim_end_matches(is_trailing_url_punct);
        let trailing = &raw_url[trimmed.len()..];
        out.push_str(&redact_url_token(trimmed));
        out.push_str(trailing);
        cursor = end;
    }
    out
}

fn prev_is_boundary(s: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    s[..idx]
        .chars()
        .next_back()
        .map(|c| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(true)
}

fn redact_credential_keys_and_bearer(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let lower = text.to_ascii_lowercase();

    while i < text.len() {
        let mut handled = false;
        if prev_is_boundary(text, i) {
            if lower[i..].starts_with("bearer")
                && lower[i + 6..]
                    .chars()
                    .next()
                    .is_some_and(char::is_whitespace)
            {
                let mut j = i + 6;
                while j < text.len() {
                    let ch = text[j..].chars().next().unwrap();
                    if !ch.is_whitespace() {
                        break;
                    }
                    j += ch.len_utf8();
                }
                let mut end = text.len();
                for (off, ch) in text[j..].char_indices() {
                    if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';') {
                        end = j + off;
                        break;
                    }
                    end = j + off + ch.len_utf8();
                }
                if end == j {
                    end = text.len();
                }
                out.push_str("Bearer <redacted>");
                i = end;
                continue;
            }

            'keys: for key in CREDENTIAL_KEYS {
                if !lower[i..].starts_with(key) {
                    continue;
                }
                let after_key = i + key.len();
                let mut j = after_key;
                if j < text.len() {
                    let ch = text[j..].chars().next().unwrap();
                    if ch == '"' || ch == '\'' {
                        j += 1;
                    }
                }
                while j < text.len() {
                    let ch = text[j..].chars().next().unwrap();
                    if ch.is_whitespace() {
                        j += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if j >= text.len() {
                    continue;
                }
                let sep = text[j..].chars().next().unwrap();
                if sep != '=' && sep != ':' {
                    continue 'keys;
                }
                let mut v = j + sep.len_utf8();
                while v < text.len() {
                    let ch = text[v..].chars().next().unwrap();
                    if ch.is_whitespace() {
                        v += ch.len_utf8();
                    } else {
                        break;
                    }
                }

                if lower[v..].starts_with("bearer")
                    && lower[v + 6..]
                        .chars()
                        .next()
                        .is_some_and(char::is_whitespace)
                {
                    out.push_str(&text[i..v]);
                    out.push_str("Bearer <redacted>");
                    let mut t = v + 6;
                    while t < text.len() {
                        let ch = text[t..].chars().next().unwrap();
                        if !ch.is_whitespace() {
                            break;
                        }
                        t += ch.len_utf8();
                    }
                    while t < text.len() {
                        let ch = text[t..].chars().next().unwrap();
                        if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';') {
                            break;
                        }
                        t += ch.len_utf8();
                    }
                    i = t;
                    handled = true;
                    break 'keys;
                }

                out.push_str(&text[i..v]);
                if v < text.len() {
                    let first = text[v..].chars().next().unwrap();
                    if first == '"' || first == '\'' {
                        let quote = first;
                        let content_start = v + 1;
                        let mut close = content_start;
                        while close < text.len() {
                            let ch = text[close..].chars().next().unwrap();
                            if ch == quote {
                                break;
                            }
                            close += ch.len_utf8();
                        }
                        if close == content_start {
                            out.push(quote);
                            out.push(quote);
                        } else {
                            out.push('"');
                            out.push_str(REDACTED_PLACEHOLDER);
                            out.push('"');
                        }
                        i = if close < text.len() { close + 1 } else { close };
                    } else {
                        let mut end = text.len();
                        for (off, ch) in text[v..].char_indices() {
                            if ch.is_whitespace() || matches!(ch, '&' | '"' | '\'' | ',' | ';') {
                                end = v + off;
                                break;
                            }
                            end = v + off + ch.len_utf8();
                        }
                        if end == v {
                            end = text.len();
                        }
                        out.push_str(REDACTED_PLACEHOLDER);
                        i = end;
                    }
                } else {
                    i = v;
                }
                handled = true;
                break 'keys;
            }
        }

        if handled {
            continue;
        }

        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

pub struct RedactedText<'a>(pub &'a str);

impl fmt::Debug for RedactedText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RedactedText")
            .field(&redact_log_line(self.0, &[]))
            .finish()
    }
}
