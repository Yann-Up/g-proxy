use std::fmt;

use service_ipc::ServiceErrorCode;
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
    Service {
        code: ServiceErrorCode,
        message: String,
    },
    InvalidConfiguration {
        detail: String,
    },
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
            Self::Service { code, message } => {
                if message.is_empty() {
                    write!(f, "service IPC error ({})", code.as_str())
                } else {
                    write!(f, "service IPC error ({}): {message}", code.as_str())
                }
            }
            Self::InvalidConfiguration { detail } => {
                write!(f, "service transport configuration is invalid: {detail}")
            }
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

    pub fn service_code(&self) -> Option<ServiceErrorCode> {
        match self.kind {
            ApiErrorKind::Service { code, .. } => Some(code),
            _ => None,
        }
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
    let mut text = redact_urls(raw);
    for secret in secrets.iter().filter(|s| s.chars().count() >= 4) {
        if text.contains(*secret) {
            text = text.replace(secret, "<redacted>");
        }
    }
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

const URL_SCHEMES: [&str; 13] = [
    "http://",
    "https://",
    "ws://",
    "wss://",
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

fn redact_urls(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some((start, scheme)) = find_next_url_scheme(&lower, cursor) {
        let after_scheme = start + scheme.len();
        let end = url_token_end(text, after_scheme);
        out.push_str(&text[cursor..start]);

        let raw_link = &text[start..end];
        let summary = if matches!(scheme, "http://" | "https://" | "ws://" | "wss://") {
            safe_host_summary(raw_link, false)
        } else {
            share_host_summary(scheme, raw_link)
        };
        out.push_str(summary.as_deref().unwrap_or("<redacted-link>"));
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn find_next_url_scheme(lower: &str, from: usize) -> Option<(usize, &'static str)> {
    let mut best: Option<(usize, &'static str)> = None;
    for scheme in URL_SCHEMES {
        let mut search = from;
        while search <= lower.len() {
            let Some(rel) = lower[search..].find(scheme) else {
                break;
            };
            let pos = search + rel;
            let boundary_ok = pos == 0
                || !matches!(
                    lower.as_bytes()[pos - 1],
                    b'a'..=b'z' | b'0'..=b'9' | b'_' | b'+' | b'-' | b'.'
                );
            if boundary_ok && best.is_none_or(|(b, _)| pos < b) {
                best = Some((pos, scheme));
                break;
            }
            search = pos + scheme.len();
        }
    }
    best
}

fn url_token_end(text: &str, from: usize) -> usize {
    let mut end = from;
    for (offset, ch) in text[from..].char_indices() {
        if ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '\'' | '`' | '<' | '>') {
            break;
        }
        end = from + offset + ch.len_utf8();
    }
    end
}

fn share_host_summary(scheme: &str, raw_link: &str) -> Option<String> {
    if matches!(scheme, "ssr://" | "vmess://") {
        return None;
    }
    let after_scheme = &raw_link[scheme.len()..];
    let authority_end = after_scheme
        .find(['/', '?', '#', '\\'])
        .unwrap_or(after_scheme.len());
    let has_userinfo = after_scheme[..authority_end].contains('@');
    let require_port = if scheme == "snell://" && !has_userinfo {
        true
    } else if has_userinfo {
        false
    } else {
        return None;
    };
    safe_host_summary(raw_link, require_port)
}

fn safe_host_summary(raw_link: &str, require_port: bool) -> Option<String> {
    let parsed = url::Url::parse(raw_link).ok()?;
    if require_port && parsed.port().is_none() {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    Some(format!(
        "{}://{}{port}/<redacted>",
        parsed.scheme(),
        host_fmt
    ))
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

    fn sample_share_links() -> Vec<(&'static str, String, Vec<&'static str>)> {
        vec![
            (
                "ss-userinfo",
                "ss://method:ssuserpasssecret@example.com:8388?plugin=pluginsecret#frag".into(),
                vec!["ssuserpasssecret", "pluginsecret", "frag"],
            ),
            (
                "ss-base64-userinfo",
                "ss://bWV0aG9kOnBhc3M@example.com:8388#frag".into(),
                vec!["bWV0aG9kOnBhc3M"],
            ),
            (
                "ss-legacy",
                "ss://YWVzLTEyOC1nY206bGVnYWN5c2VjcmV0YmFzZTY0#legacyfrag".into(),
                vec!["YWVzLTEyOC1nY206bGVnYWN5c2VjcmV0YmFzZTY0", "legacyfrag"],
            ),
            (
                "ssr",
                "ssr://c3NyLW9wYXF1ZS1zZWNyZXQtdG9rZW4=".into(),
                vec!["c3NyLW9wYXF1ZS1zZWNyZXQtdG9rZW4="],
            ),
            (
                "vmess",
                "vmess://eyJhZGQiOiJleGFtcGxlLmNvbSIsInBhc3MiOiJ2bWVzcy1pZC1zZWNyZXQifQ==".into(),
                vec![
                    "eyJhZGQiOiJleGFtcGxlLmNvbSIsInBhc3MiOiJ2bWVzcy1pZC1zZWNyZXQifQ==",
                    "vmess-id-secret",
                ],
            ),
            (
                "vless",
                "vless://vlessuuidsecrettoken@example.com:443?pbk=pbksecretvalue#vlessfrag".into(),
                vec!["vlessuuidsecrettoken", "pbksecretvalue", "vlessfrag"],
            ),
            (
                "trojan",
                "trojan://trojanpasswordsecret@example.com:443?sni=example.com#trojanfrag".into(),
                vec!["trojanpasswordsecret", "trojanfrag"],
            ),
            (
                "hysteria2",
                "hysteria2://hy2longpasswordsecret@example.com:443?auth=hyauthsecret#hyfrag".into(),
                vec!["hy2longpasswordsecret", "hyauthsecret"],
            ),
            (
                "hy2",
                "hy2://hyshortpasswordsecret@example.com:443#hyshortfrag".into(),
                vec!["hyshortpasswordsecret", "hyshortfrag"],
            ),
            (
                "tuic",
                "tuic://tuicuuidsecret:tuicpasswordsecret@example.com:443?alpn=h3".into(),
                vec!["tuicuuidsecret", "tuicpasswordsecret"],
            ),
            (
                "snell-userinfo",
                "snell://snellpskcredsecret@example.com:443?version=4".into(),
                vec!["snellpskcredsecret"],
            ),
            (
                "snell-query",
                "snell://example.com:443?psk=snellquerypsksecret".into(),
                vec!["snellquerypsksecret"],
            ),
        ]
    }

    #[test]
    fn share_links_redact_userinfo_and_bodies_with_host_summaries() {
        let cases = sample_share_links();
        for (name, link, forbidden) in &cases {
            let redacted = redact_text(&format!("prefix {link} suffix"), &[], 600);
            for secret in forbidden {
                assert!(
                    !redacted.contains(secret),
                    "{name}: {secret} leaked in {redacted}"
                );
            }
            assert!(
                redacted.ends_with("suffix"),
                "{name}: tail lost in {redacted}"
            );
        }

        let trojan = redact_text("trojan://trojanpasswordsecret@example.com:443#x", &[], 600);
        assert_eq!(trojan, "trojan://example.com:443/<redacted>");
        let ss = redact_text("ss://method:ssuserpasssecret@example.com:8388", &[], 600);
        assert_eq!(ss, "ss://example.com:8388/<redacted>");
        assert!(redact_text("ss://bGVnYWN5YmFzZTY0", &[], 600).contains("<redacted-link>"));
        assert_eq!(
            redact_text("TROJAN://upperpasswordsecret@example.com:443", &[], 600),
            "trojan://example.com:443/<redacted>"
        );
        for malformed in [
            "trojan://onlycredentialtoken",
            "vless://onlycredentialtoken",
            "snell://onlycredentialtoken",
        ] {
            let out = redact_text(malformed, &[], 600);
            assert!(!out.contains("onlycredentialtoken"), "{out}");
        }

        let embedded = format!(
            "{{\"url\":\"{}\"}} (trojan://embeddedpassword@example.com:443)",
            cases[4].1
        );
        let embedded_out = redact_text(&embedded, &[], 600);
        assert!(
            !embedded_out
                .contains("eyJhZGQiOiJleGFtcGxlLmNvbSIsInBhc3MiOiJ2bWVzcy1pZC1zZWNyZXQifQ==")
        );
        assert!(!embedded_out.contains("vmess://"));
        assert!(!embedded_out.contains("embeddedpassword"));

        let all_joined = cases
            .iter()
            .map(|(_, link, _)| link.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let bounded = redact_text(&all_joined, &[], 80);
        assert!(bounded.chars().count() <= 81);
        for (_, _, forbidden) in &cases {
            for secret in forbidden {
                assert!(
                    !bounded.contains(secret),
                    "{secret} leaked after truncation"
                );
            }
        }
    }

    #[test]
    fn known_secret_inside_share_link_does_not_split_link_redaction() {
        let secret = "fake-controller-secret-0123456789abcdef";
        let mixed_links = [
            (
                format!("trojan://node-prefix-{secret}-nodepasswordtail@example.com:443"),
                "nodepasswordtail",
            ),
            (
                format!("vless://node-prefix-{secret}-uuidtailsecret@example.com:443"),
                "uuidtailsecret",
            ),
            (
                format!("ss://method-prefix-{secret}-sspasswordtail@example.com:8388"),
                "sspasswordtail",
            ),
            (
                format!("tuic://id-{secret}-uuidtail:{secret}-pass-tail@example.com:443"),
                "pass-tail",
            ),
            (
                format!("https://example.com/sub-{secret}-pathtailsecret?token={secret}-querytail"),
                "querytail",
            ),
        ];
        for (link, tail) in mixed_links {
            let redacted = redact_text(&format!("err {link} done"), &[secret], 600);
            for leaked in [secret, tail, "nodepassword", "node-prefix-"] {
                assert!(!redacted.contains(leaked), "{leaked} leaked in {redacted}");
            }
            assert!(redacted.contains("<redacted>") || redacted.contains("<redacted-link>"));
            assert!(redacted.ends_with("done"));
        }
        let exact = redact_text(
            &format!("trojan://node-prefix-{secret}-nodepasswordtail@example.com:443"),
            &[secret],
            600,
        );
        assert_eq!(exact, "trojan://example.com:443/<redacted>");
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
