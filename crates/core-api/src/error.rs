use std::fmt;

use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq)]
pub enum ApiErrorKind {
    Timeout,
    Transport {
        detail: String,
    },
    HttpStatus {
        status: u16,
        message: Option<String>,
    },
    InvalidResponse {
        detail: String,
    },
    ResponseTooLarge {
        limit: usize,
    },
    InvalidControllerUrl,
    InvalidPathEncoding,
}

impl fmt::Debug for ApiErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for ApiErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("mihomo API request timed out"),
            Self::Transport { detail } => write!(f, "mihomo API transport error: {detail}"),
            Self::HttpStatus { status, message } => {
                write!(f, "mihomo API returned HTTP {status}")?;
                if let Some(msg) = message.as_deref().filter(|m| !m.trim().is_empty()) {
                    write!(f, ": {msg}")?;
                }
                Ok(())
            }
            Self::InvalidResponse { detail } => {
                write!(f, "mihomo API response could not be decoded: {detail}")
            }
            Self::ResponseTooLarge { limit } => {
                write!(f, "mihomo API response exceeded {limit} bytes")
            }
            Self::InvalidControllerUrl => {
                f.write_str("mihomo external-controller URL must be http on a loopback host")
            }
            Self::InvalidPathEncoding => f.write_str(
                "mihomo config path cannot be represented as UTF-8 for the JSON reload request",
            ),
        }
    }
}

impl std::error::Error for ApiErrorKind {}

#[derive(Error, Clone, PartialEq, Eq)]
#[error("{kind}")]
pub struct ApiError {
    #[source]
    pub kind: ApiErrorKind,
    pub core_generation: Option<Uuid>,
}

impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ApiError({self})")
    }
}

impl ApiError {
    pub fn new(kind: ApiErrorKind) -> Self {
        Self {
            kind,
            core_generation: None,
        }
    }

    pub fn with_core_generation(mut self, generation: Uuid) -> Self {
        self.core_generation = Some(generation);
        self
    }

    pub fn status(&self) -> Option<u16> {
        match self.kind {
            ApiErrorKind::HttpStatus { status, .. } => Some(status),
            _ => None,
        }
    }

    pub fn is_timeout(&self) -> bool {
        matches!(self.kind, ApiErrorKind::Timeout)
    }
}

impl From<ApiErrorKind> for ApiError {
    fn from(kind: ApiErrorKind) -> Self {
        Self::new(kind)
    }
}

pub(crate) fn json_decode_detail(err: &serde_json::Error) -> String {
    format!(
        "invalid JSON at line {} column {}",
        err.line(),
        err.column()
    )
}

pub(crate) fn bounded_summary(raw: &[u8], max_chars: usize, secrets: &[&str]) -> String {
    redact_text(&String::from_utf8_lossy(raw), secrets, max_chars)
}

pub(crate) fn redact_text(raw: &str, secrets: &[&str], max_chars: usize) -> String {
    let mut text = raw.to_string();
    for secret in secrets.iter().filter(|s| s.chars().count() >= 4) {
        if text.contains(*secret) {
            text = text.replace(secret, "<redacted>");
        }
    }
    let text = redact_urls(&text);
    let text = redact_bearer_tokens(&text);
    let text = redact_assignments(&text);
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = collapsed.chars().count();
    let mut out: String = collapsed.chars().take(max_chars).collect();
    if count > max_chars {
        out.push('…');
    }
    out
}

fn redact_urls(text: &str) -> String {
    text.split_whitespace()
        .map(|token| {
            let Some(scheme_pos) = find_scheme(token) else {
                return token.to_string();
            };
            let after_scheme = scheme_pos + 3;
            let authority_end = token[after_scheme..]
                .find(['/', '?', '#', '\\', '"', '\'', ')', ']', '>'])
                .map(|i| after_scheme + i)
                .unwrap_or(token.len());
            let authority = &token[after_scheme..authority_end];
            let authority = authority
                .rsplit_once('@')
                .map(|(_, host)| host)
                .unwrap_or(authority);
            let has_tail = token[authority_end..]
                .chars()
                .any(|c| matches!(c, '/' | '?' | '#'));
            let mut out = format!(
                "{}{authority}{}",
                &token[scheme_pos..after_scheme],
                if has_tail { "/<redacted>" } else { "" }
            );
            if !has_tail {
                out.push_str(&token[authority_end..]);
            }
            out
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn find_scheme(token: &str) -> Option<usize> {
    for scheme in ["http://", "https://", "ws://", "wss://"] {
        if let Some(pos) = token.find(scheme)
            && (pos == 0 || !token.as_bytes()[pos - 1].is_ascii_alphanumeric())
        {
            return Some(pos);
        }
    }
    None
}

fn redact_bearer_tokens(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("bearer") {
        let bearer_pos = cursor + rel;
        let mut start = bearer_pos + 6;
        if start >= bytes.len() || !bytes[start].is_ascii_whitespace() {
            cursor = bearer_pos + 6;
            continue;
        }
        while start < bytes.len() && bytes[start].is_ascii_whitespace() {
            start += 1;
        }
        out.push_str(&text[cursor..start]);

        if bytes.get(start).is_some_and(|b| *b == b'"' || *b == b'\'') {
            let quote = bytes[start];
            out.push(quote as char);
            let close = quoted_close(bytes, start + 1, quote);
            out.push_str("<redacted>");
            if close < bytes.len() {
                out.push(quote as char);
                cursor = close + 1;
            } else {
                cursor = close;
            }
        } else {
            let mut end = start;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b',' | b')' | b']' | b'}' | b';' | b'"' | b'\'')
            {
                end += 1;
            }
            out.push_str("<redacted>");
            cursor = end;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

fn redact_assignments(text: &str) -> String {
    const KEYS: [&str; 14] = [
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "authorization",
        "private-key",
        "private_key",
        "api-key",
        "api_key",
        "apikey",
        "cookie",
        "auth",
        "pwd",
    ];
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while cursor < text.len() {
        let mut best: Option<(usize, usize)> = None;
        for key in KEYS {
            let mut search = cursor;
            while let Some(rel) = lower[search..].find(key) {
                let pos = search + rel;
                let boundary_ok =
                    pos == 0 || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_');
                let mut q = pos + key.len();
                if q < bytes.len() && (bytes[q] == b'"' || bytes[q] == b'\'') {
                    q += 1;
                }
                while q < bytes.len() && bytes[q].is_ascii_whitespace() {
                    q += 1;
                }
                if boundary_ok && q < bytes.len() && (bytes[q] == b'=' || bytes[q] == b':') {
                    q += 1;
                    while q < bytes.len() && bytes[q].is_ascii_whitespace() {
                        q += 1;
                    }
                    if best.is_none_or(|(b, _)| pos < b) {
                        best = Some((pos, q));
                    }
                    break;
                }
                search = pos + key.len();
            }
        }
        let Some((_, mut p)) = best else {
            break;
        };
        out.push_str(&text[cursor..p]);

        if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
            let quote = bytes[p];
            out.push(quote as char);
            p += 1;
            let close = quoted_close(bytes, p, quote);
            if close > p {
                out.push_str("<redacted>");
            }
            if close < bytes.len() {
                out.push(quote as char);
                p = close + 1;
            } else {
                p = close;
            }
            cursor = p;
        } else {
            let start_val = p;
            while p < bytes.len()
                && !bytes[p].is_ascii_whitespace()
                && !matches!(
                    bytes[p],
                    b'&' | b',' | b'}' | b'"' | b'\'' | b';' | b']' | b')'
                )
            {
                p += 1;
            }
            if p > start_val {
                out.push_str("<redacted>");
            }
            cursor = p;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

fn quoted_close(bytes: &[u8], mut pos: usize, quote: u8) -> usize {
    while pos < bytes.len() {
        if bytes[pos] == b'\\' {
            pos += 1;
            if pos < bytes.len() {
                pos += 1;
                while pos < bytes.len() && (bytes[pos] & 0xc0) == 0x80 {
                    pos += 1;
                }
            }
            continue;
        }
        if bytes[pos] == quote {
            break;
        }
        pos += 1;
    }
    pos
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secret_urls_and_credentials() {
        let secret = "0123456789abcdef-secret";
        let text = format!(
            "failed Bearer abc.def.ghi password=hunter2 token: tok123 secret={secret} \
             https://user:pass@example.com/sub/private-path?token=query-token password=\"quoted pass\""
        );
        let redacted = redact_text(&text, &[secret], 500);
        for leaked in [
            secret,
            "abc.def.ghi",
            "hunter2",
            "tok123",
            "user:pass",
            "private-path",
            "query-token",
            "quoted pass",
        ] {
            assert!(!redacted.contains(leaked), "{leaked} leaked in {redacted}");
        }
    }

    #[test]
    fn quoted_assignments_redact_through_matching_closing_quote() {
        let cases = [
            (
                r#"password="quoted pass phrase" tailmarker"#,
                &["quoted", "phrase", "quoted pass phrase"][..],
            ),
            (
                "token='single quote secret words' tailmarker",
                &["single", "words", "single quote secret words"][..],
            ),
            (
                r#"{"password" : "json secret phrase", "token":"another json secret"}"#,
                &["json secret phrase", "another json secret"][..],
            ),
            (
                r#"password="outer \"inner secret words\" trailingsecret" tailmarker"#,
                &["outer", "inner", "trailingsecret"][..],
            ),
            (
                "password='multi\nline password-phrase' tailmarker",
                &["multi", "password-phrase"][..],
            ),
            (
                "Authorization: \"Bearer bearerpart secondbearerpart\"",
                &[
                    "bearerpart",
                    "secondbearerpart",
                    "bearerpart secondbearerpart",
                ][..],
            ),
            (
                r#"password="unterminated secret words tailmarker"#,
                &["unterminated", "secret", "tailmarker"][..],
            ),
        ];
        for (input, forbidden) in cases {
            let redacted = redact_text(input, &[], 500);
            for word in forbidden {
                assert!(!redacted.contains(word), "{word:?} leaked in {redacted}");
            }
            if input.contains("tailmarker") && !input.starts_with("password=\"unterminated") {
                assert!(redacted.contains("tailmarker"), "tail lost in {redacted}");
            }
        }
    }
}
