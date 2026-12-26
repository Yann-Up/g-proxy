//! Shared secret, bearer-token, credential-field and subscription/proxy URL redaction.
//! Used by wire error messages, `Debug` formatting, log events and `get_log_tail`.
//!
//! Order matters: URLs/share links are summarized (or replaced) before explicit secret
//! replacement so a `<redacted>` placeholder is never spliced into the middle of a link.

use std::fmt;

pub const MAX_ERROR_MESSAGE_CHARS: usize = 512;
pub const MAX_LOG_LINE_CHARS: usize = 2048;
pub const REDACTED_PLACEHOLDER: &str = "<redacted>";

const URL_SCHEMES: [&str; 23] = [
    "http://",
    "https://",
    "ws://",
    "wss://",
    "socks://",
    "socks4://",
    "socks4a://",
    "socks5://",
    "socks5h://",
    "ss://",
    "ssr://",
    "vmess://",
    "vless://",
    "trojan://",
    "hysteria://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "anytls://",
    "snell://",
    "wg://",
    "wireguard://",
    "clash://",
];

const HTTP_FAMILY_SCHEMES: [&str; 9] = [
    "http://",
    "https://",
    "ws://",
    "wss://",
    "socks://",
    "socks4://",
    "socks4a://",
    "socks5://",
    "socks5h://",
];

const CREDENTIAL_KEYS: [&str; 23] = [
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "authorization",
    "proxy-authorization",
    "private-key",
    "private_key",
    "api-key",
    "api_key",
    "apikey",
    "x-api-key",
    "cookie",
    "auth",
    "pwd",
    "uuid",
    "psk",
    "secret_key",
    "shared_secret",
    "controller_secret",
];

const AUTH_SCHEMES: [&str; 7] = [
    "basic",
    "bearer",
    "digest",
    "token",
    "negotiate",
    "ntlm",
    "aws4-hmac-sha256",
];

pub fn redact_error_message(raw: &str) -> String {
    let redacted = redact_text(raw, &[], MAX_ERROR_MESSAGE_CHARS);
    redacted.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn redact_log_line(raw: &str, secrets: &[&str]) -> String {
    redact_text(raw, secrets, MAX_LOG_LINE_CHARS)
}

pub fn redact_text(raw: &str, secrets: &[&str], max_chars: usize) -> String {
    let mut text = redact_urls(raw);

    let mut filtered: Vec<&str> = secrets
        .iter()
        .copied()
        .filter(|s| s.chars().count() >= 4)
        .collect();
    filtered.sort_unstable_by_key(|s| std::cmp::Reverse(s.chars().count()));
    filtered.dedup();
    for secret in filtered {
        if text.contains(secret) {
            text = text.replace(secret, REDACTED_PLACEHOLDER);
        }
    }

    let text = redact_bearer_tokens(&text);
    let text = redact_assignments(&text);

    let count = text.chars().count();
    let mut out: String = text.chars().take(max_chars).collect();
    if count > max_chars {
        out.push('…');
    }
    out
}

pub fn redact_url_summary(url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    let summary = match URL_SCHEMES.iter().find(|s| lower.starts_with(**s)) {
        Some(scheme) if HTTP_FAMILY_SCHEMES.contains(scheme) => safe_host_summary(url, false),
        Some(scheme) => share_host_summary(scheme, url),
        None => safe_host_summary(url, false),
    };
    summary.unwrap_or_else(|| "<redacted-url>".to_string())
}

fn redact_urls(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some((start, scheme)) = find_next_url_scheme(&lower, cursor) {
        let after_scheme = start + scheme.len();
        let end = url_token_end(text, after_scheme);
        out.push_str(&text[cursor..start]);

        let raw_link = &text[start..end];
        let summary = if HTTP_FAMILY_SCHEMES.contains(&scheme) {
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
    if matches!(scheme, "ssr://" | "vmess://" | "wg://" | "clash://") {
        return None;
    }
    let after_scheme = &raw_link[scheme.len()..];
    let authority_end = after_scheme
        .find(['/', '?', '#', '\\'])
        .unwrap_or(after_scheme.len());
    let has_userinfo = after_scheme[..authority_end].contains('@');
    if scheme == "snell://" {
        return if has_userinfo {
            safe_host_summary(raw_link, false)
        } else {
            safe_host_summary(raw_link, true)
        };
    }
    if !has_userinfo {
        return None;
    }
    safe_host_summary(raw_link, false)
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

fn skip_ws(text: &str, mut i: usize) -> usize {
    while let Some(ch) = text.get(i..).and_then(|rest| rest.chars().next()) {
        if ch.is_whitespace() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    i
}

fn redact_bearer_tokens(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut search = 0;
    while search < text.len() {
        let Some(rel) = lower[search..].find("bearer") else {
            break;
        };
        let bearer_pos = search + rel;
        search = bearer_pos + 6;

        if bearer_pos > 0
            && text[..bearer_pos]
                .chars()
                .next_back()
                .is_some_and(|prev| prev.is_ascii_alphanumeric() || prev == '_')
        {
            continue;
        }
        let ws_start = bearer_pos + 6;
        if ws_start >= text.len() {
            continue;
        }
        if !text[ws_start..]
            .chars()
            .next()
            .is_some_and(char::is_whitespace)
        {
            continue;
        }
        let start = skip_ws(text, ws_start);
        if start >= text.len() {
            break;
        }
        out.push_str(&text[cursor..start]);

        if bytes[start] == b'"' || bytes[start] == b'\'' {
            let quote = bytes[start];
            out.push(quote as char);
            let close = quoted_close(bytes, start + 1, quote);
            out.push_str(REDACTED_PLACEHOLDER);
            if close < bytes.len() {
                out.push(quote as char);
                cursor = close + 1;
            } else {
                cursor = close;
            }
        } else {
            let mut end = start;
            for (off, ch) in text[start..].char_indices() {
                if ch.is_whitespace() || matches!(ch, ',' | ')' | ']' | '}' | ';' | '"' | '\'') {
                    end = start + off;
                    break;
                }
                end = start + off + ch.len_utf8();
            }
            out.push_str(REDACTED_PLACEHOLDER);
            cursor = end;
        }
        search = search.max(cursor);
    }
    out.push_str(&text[cursor..]);
    out
}

fn skip_horiz_ws(text: &str, mut i: usize) -> usize {
    while let Some(ch) = text.get(i..).and_then(|rest| rest.chars().next()) {
        if ch != '\n' && ch != '\r' && ch.is_whitespace() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    i
}

fn param_name_end(text: &str, mut i: usize) -> usize {
    while let Some(ch) = text.get(i..).and_then(|rest| rest.chars().next()) {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    i
}

fn param_value_start(text: &str, param_start: usize) -> Option<usize> {
    let name_end = param_name_end(text, param_start);
    if name_end == param_start {
        return None;
    }
    let eq_pos = skip_horiz_ws(text, name_end);
    if text.as_bytes().get(eq_pos) != Some(&b'=') {
        return None;
    }
    Some(skip_horiz_ws(text, eq_pos + 1))
}

fn escaped_quoted_end(text: &str, mut i: usize, quote: u8) -> usize {
    let bytes = text.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&quote) {
                return i + 2;
            }
            i += 1;
            if i < bytes.len() {
                i += 1;
                while i < bytes.len() && (bytes[i] & 0xc0) == 0x80 {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            return i;
        }
        i += 1;
    }
    i
}

fn quoted_value_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(start) == Some(&b'"') || bytes.get(start) == Some(&b'\'') {
        let quote = bytes[start];
        let close = quoted_close(bytes, start + 1, quote);
        let mut end = if close < bytes.len() {
            close + 1
        } else {
            close
        };
        while let Some(ch) = text.get(end..).and_then(|rest| rest.chars().next()) {
            if ch.is_whitespace() || matches!(ch, ',' | '&' | '}' | ']' | ')') {
                break;
            }
            end += ch.len_utf8();
        }
        return Some(end);
    }
    if bytes.get(start) == Some(&b'\\')
        && let Some(&q) = bytes.get(start + 1).filter(|q| **q == b'"' || **q == b'\'')
    {
        return Some(escaped_quoted_end(text, start + 2, q));
    }
    None
}

fn simple_credential_end(text: &str, start: usize) -> usize {
    let mut end = start;
    for (off, ch) in text[start..].char_indices() {
        if ch.is_whitespace() || matches!(ch, ',' | '&' | '}' | ']' | ')' | ';' | '"' | '\'') {
            break;
        }
        end = start + off + ch.len_utf8();
    }
    end
}

fn unquoted_param_value_end(text: &str, start: usize, allow_semicolon: bool) -> usize {
    let mut p = start;
    while let Some(ch) = text.get(p..).and_then(|rest| rest.chars().next()) {
        if ch == '\\' {
            let next_pos = p + 1;
            let Some(next) = text.get(next_pos..).and_then(|rest| rest.chars().next()) else {
                return text.len();
            };
            if next == '\n' || next == '\r' {
                return next_pos;
            }
            p = next_pos + next.len_utf8();
            continue;
        }
        if ch.is_whitespace() || matches!(ch, ',' | '&' | '}' | ']' | ')' | '"' | '\'') {
            break;
        }
        if ch == ';' && !allow_semicolon {
            break;
        }
        p += ch.len_utf8();
    }
    p
}

fn param_value_end(text: &str, value_start: usize, allow_semicolon: bool) -> usize {
    if let Some(end) = quoted_value_end(text, value_start) {
        return end;
    }
    unquoted_param_value_end(text, value_start, allow_semicolon)
}

fn structured_auth_end(text: &str, payload_start: usize) -> usize {
    let mut cur = payload_start;
    loop {
        let Some(vstart) = param_value_start(text, cur) else {
            return simple_credential_end(text, cur);
        };
        let name_end = param_name_end(text, cur);
        let allow_semicolon = text[cur..name_end].eq_ignore_ascii_case("signedheaders");
        let vend = param_value_end(text, vstart, allow_semicolon);
        let after_ws = skip_horiz_ws(text, vend);
        if text.as_bytes().get(after_ws) == Some(&b',') {
            let next_param = skip_horiz_ws(text, after_ws + 1);
            if param_value_start(text, next_param).is_some() {
                cur = next_param;
                continue;
            }
        }
        return vend;
    }
}

fn auth_value_end(text: &str, start: usize) -> Option<usize> {
    let mut token_end = start;
    for (off, ch) in text[start..].char_indices() {
        if ch.is_whitespace() || matches!(ch, '&' | ',' | '}' | '"' | '\'' | ';' | ']' | ')') {
            break;
        }
        token_end = start + off + ch.len_utf8();
    }
    if !AUTH_SCHEMES
        .iter()
        .any(|scheme| text[start..token_end].eq_ignore_ascii_case(scheme))
    {
        return None;
    }
    let payload_start = skip_horiz_ws(text, token_end);
    if payload_start >= text.len()
        || matches!(
            text.as_bytes()[payload_start],
            b',' | b'}' | b']' | b')' | b'&' | b';' | b'\n' | b'\r'
        )
    {
        return Some(token_end);
    }
    if let Some(end) = quoted_value_end(text, payload_start) {
        return Some(end.max(token_end));
    }
    let structured = text[start..token_end].eq_ignore_ascii_case("digest")
        || text[start..token_end].eq_ignore_ascii_case("aws4-hmac-sha256");
    let end = if structured {
        structured_auth_end(text, payload_start)
    } else {
        simple_credential_end(text, payload_start)
    };
    Some(end.max(token_end))
}

fn redact_assignments(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while cursor < text.len() {
        let mut best: Option<(usize, usize, bool)> = None;
        for key in CREDENTIAL_KEYS {
            let mut search = cursor;
            while search <= lower.len() {
                let Some(rel) = lower[search..].find(key) else {
                    break;
                };
                let pos = search + rel;
                let boundary_ok =
                    pos == 0 || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_');
                let mut q = pos + key.len();
                if q < bytes.len() && (bytes[q] == b'"' || bytes[q] == b'\'') {
                    q += 1;
                }
                q = skip_ws(text, q);
                if boundary_ok && q < bytes.len() && (bytes[q] == b'=' || bytes[q] == b':') {
                    q = skip_ws(text, q + 1);
                    if best.is_none_or(|(b, _, _)| pos < b) {
                        let is_auth = matches!(key, "authorization" | "proxy-authorization");
                        best = Some((pos, q, is_auth));
                    }
                    break;
                }
                search = pos + key.len();
            }
        }
        let Some((_, mut p, is_auth)) = best else {
            break;
        };
        out.push_str(&text[cursor..p]);

        if is_auth
            && !(p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\''))
            && let Some(end) = auth_value_end(text, p)
        {
            out.push_str(REDACTED_PLACEHOLDER);
            cursor = end;
            continue;
        }

        if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
            let quote = bytes[p];
            out.push(quote as char);
            p += 1;
            let close = quoted_close(bytes, p, quote);
            if close > p {
                out.push_str(REDACTED_PLACEHOLDER);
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
            for (off, ch) in text[p..].char_indices() {
                if ch.is_whitespace()
                    || matches!(ch, '&' | ',' | '}' | '"' | '\'' | ';' | ']' | ')')
                {
                    p = start_val + off;
                    break;
                }
                p = start_val + off + ch.len_utf8();
            }
            if p > start_val {
                out.push_str(REDACTED_PLACEHOLDER);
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

pub struct RedactedText<'a>(pub &'a str);

impl fmt::Debug for RedactedText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RedactedText")
            .field(&redact_log_line(self.0, &[]))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_all_mission_schemes_without_leaking_password_path_or_query() {
        let links = [
            (
                "http://user:httpPassSecret@example.com:8080/private?token=qtok#frag",
                "httpPassSecret",
            ),
            (
                "https://user:httpsPassSecret@example.com/private?token=qtok2",
                "httpsPassSecret",
            ),
            (
                "ss://method:ssPassSecret@example.com:8388?plugin=plugSecret#frag",
                "ssPassSecret",
            ),
            (
                "ssr://c3NyLW9wYXF1ZS1zZWNyZXQtdG9rZW4=",
                "c3NyLW9wYXF1ZS1zZWNyZXQtdG9rZW4",
            ),
            (
                "vmess://eyJhZGQiOiJleGFtcGxlLmNvbSIsInBhc3MiOiJ2bWVzcy1zZWNyZXQifQ==",
                "InBhc3MiOiJ2bWVzcy",
            ),
            (
                "vless://vlessUuidSecret@example.com:443?pbk=pbkSecret#frag",
                "vlessUuidSecret",
            ),
            (
                "trojan://trojanPassSecret@example.com:443?sni=x#frag",
                "trojanPassSecret",
            ),
            (
                "hysteria2://hy2PassSecret@example.com:443?auth=hyAuthSecret",
                "hy2PassSecret",
            ),
            ("hy2://hyPassSecret@example.com:443", "hyPassSecret"),
            (
                "socks://socksUser:socksPassSecret@127.0.0.1:1080",
                "socksPassSecret",
            ),
            (
                "socks5://socksUser:socks5PassSecret@127.0.0.1:1080",
                "socks5PassSecret",
            ),
            (
                "ws://user:wsPassSecret@example.com/socket?token=wsTokSecret",
                "wsPassSecret",
            ),
            (
                "wss://user:wssPassSecret@example.com/socket?token=wssTokSecret",
                "wssPassSecret",
            ),
            (
                "wg://wireguardPskSecret@example.com:51820",
                "wireguardPskSecret",
            ),
            (
                "wg://opaqueWireguardBase64BodySecret",
                "opaqueWireguardBase64BodySecret",
            ),
        ];
        for (link, secret_part) in links {
            let out = redact_text(&format!("before {link} after"), &[], 600);
            assert!(
                !out.contains(secret_part),
                "{link} leaked {secret_part}: {out}"
            );
            assert!(!out.contains("frag"), "{link} leaked fragment: {out}");
            assert!(out.starts_with("before "), "{out}");
            assert!(out.ends_with(" after"), "{link} lost suffix: {out}");
        }
        assert_eq!(
            redact_text("trojan://trojanPassSecret@example.com:443", &[], 600),
            "trojan://example.com:443/<redacted>"
        );
        assert_eq!(
            redact_text("ss://method:ssPassSecret@example.com:8388", &[], 600),
            "ss://example.com:8388/<redacted>"
        );
        assert_eq!(
            redact_text("SOCKS5://u:socksUpperSecret@127.0.0.1:1080", &[], 600),
            "socks5://127.0.0.1:1080/<redacted>"
        );
        let legacy = redact_text("ss://bGVnYWN5YmFzZTY0c2VjcmV0", &[], 600);
        assert!(!legacy.contains("bGVnYWN5YmFzZTY0"), "{legacy}");
        assert!(legacy.contains("<redacted-link>"));
    }

    #[test]
    fn secret_replacement_runs_after_urls_and_keeps_link_tail_intact() {
        let secret = "fake-controller-secret-0123456789abcdef";
        let cases = [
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
                format!("https://example.com/sub-{secret}-pathtailsecret?token={secret}-querytail"),
                "querytail",
            ),
            (
                format!("socks5://user:{secret}-sockspw@127.0.0.1:1080"),
                "sockspw",
            ),
        ];
        for (link, tail) in cases {
            let out = redact_text(&format!("err {link} done"), &[secret], 600);
            for bad in [secret, tail] {
                assert!(!out.contains(bad), "leaked {bad} in {out}");
            }
            assert!(out.ends_with("done"), "tail lost: {out}");
        }
        assert_eq!(
            redact_text(
                &format!("trojan://node-prefix-{secret}-nodepasswordtail@example.com:443"),
                &[secret],
                600
            ),
            "trojan://example.com:443/<redacted>"
        );
    }

    #[test]
    fn snake_case_keys_and_escaped_quotes_redact_without_tail_leak() {
        let out = redact_text(
            r#"{"access_token":"at-sec-1","api_key":"ak-sec-2","private_key":"pk-sec-3","refresh_token":"rt-sec-4"} api_key=plainkey99"#,
            &[],
            600,
        );
        for s in ["at-sec-1", "ak-sec-2", "pk-sec-3", "rt-sec-4", "plainkey99"] {
            assert!(!out.contains(s), "leaked {s}: {out}");
        }

        let escaped = redact_text(
            r#"password="outer \"inner secret words\" trailingsecret" tailmarker"#,
            &[],
            600,
        );
        for s in ["outer", "inner", "secret", "trailingsecret"] {
            assert!(!escaped.contains(s), "escaped quote leaked {s}: {escaped}");
        }
        assert!(escaped.contains("tailmarker"), "tail lost: {escaped}");

        let json_escaped = redact_text(
            r#"{"password":"jsonpass\"morepass\"endpass","token":"tokvalue\"tailend"}"#,
            &[],
            600,
        );
        for s in ["jsonpass", "morepass", "endpass", "tokvalue", "tailend"] {
            assert!(
                !json_escaped.contains(s),
                "json escaped leaked {s}: {json_escaped}"
            );
        }
        assert!(
            json_escaped.ends_with('}'),
            "json structure tail lost: {json_escaped}"
        );
    }

    #[test]
    fn unicode_whitespace_bearer_and_assignments_redact_secrets() {
        for ws in ["\u{00A0}", "\u{2003}", "\u{2028}", "\u{3000}", "\u{2009}"] {
            let bearer = format!("prefix Bearer{ws}UnicodeSpaceSecret tail");
            let out = redact_log_line(&bearer, &[]);
            assert!(
                !out.contains("UnicodeSpaceSecret"),
                "bearer leaked with {ws:?}: {out}"
            );
            assert!(
                out.starts_with("prefix ") && out.ends_with(" tail"),
                "context lost: {out}"
            );

            for key_form in [
                format!("password{ws}={ws}AssignSecret1"),
                format!("password{ws}:{ws}\"AssignSecret2\""),
                format!("access_token{ws}={ws}AssignSecret3"),
                format!("\"api_key\"{ws}:{ws}\"AssignSecret4\""),
            ] {
                let line = format!("before {key_form} after");
                let clean = redact_log_line(&line, &[]);
                for bad in [
                    "AssignSecret1",
                    "AssignSecret2",
                    "AssignSecret3",
                    "AssignSecret4",
                ] {
                    assert!(
                        !clean.contains(bad),
                        "assignment leaked {bad} with {ws:?}: {clean}"
                    );
                }
                assert!(
                    clean.starts_with("before ") && clean.ends_with(" after"),
                    "context lost: {clean}"
                );
            }
        }

        let nbsp_exact = redact_text("Bearer\u{00A0}UnicodeSpaceSecret", &[], 2048);
        assert_eq!(nbsp_exact, "Bearer\u{00A0}<redacted>");
        let assign_exact = redact_text("password\u{00A0}=UnicodeSpaceSecret", &[], 2048);
        assert_eq!(assign_exact, "password\u{00A0}=<redacted>");
    }

    #[test]
    fn non_matching_bearer_candidates_preserve_all_original_text() {
        for unchanged in [
            "prefix notbearer suffix",
            "prefix embearer_token suffix",
            "bearerized value and bearer_nope text",
            "start bearer123 mid bearer:end next",
            "standalone bearer",
            "trailing Bearer   ",
            "纯文本日志没有需要脱敏的内容",
        ] {
            assert_eq!(
                redact_log_line(unchanged, &[]),
                unchanged,
                "altered {unchanged}"
            );
            assert_eq!(redact_text(unchanged, &[], 2048), unchanged);
        }

        let mixed = "head notbearer keep1 bearer_nope keep2 Bearer\u{2003}RealSecretToken keep3 _bearer keep4 bearer";
        let out = redact_log_line(mixed, &[]);
        assert!(!out.contains("RealSecretToken"), "leaked token: {out}");
        for kept in [
            "head notbearer keep1 bearer_nope keep2",
            "keep3 _bearer keep4 bearer",
        ] {
            assert!(out.contains(kept), "lost segment {kept:?} in {out}");
        }

        let quoted = r#"pre notbearer Authorization: Bearer "quoted bearer words" post"#;
        let qout = redact_log_line(quoted, &[]);
        assert!(
            !qout.contains("quoted") && !qout.contains("words"),
            "quoted bearer leaked: {qout}"
        );
        assert!(
            qout.starts_with("pre notbearer ") && qout.ends_with(" post"),
            "quoted context lost: {qout}"
        );
    }

    #[test]
    fn authorization_schemes_and_payloads_redact_together() {
        for scheme in [
            "Basic",
            "bearer",
            "Digest",
            "TOKEN",
            "Negotiate",
            "ntlm",
            "AWS4-HMAC-SHA256",
        ] {
            for sep in [" ", "\t", "\u{00A0}", "\u{2003}"] {
                for key in [
                    "Authorization",
                    "proxy-authorization",
                    "PROXY-AUTHORIZATION",
                ] {
                    let input =
                        format!("before {key}:{sep}{scheme}{sep}CredentialPayloadSecret999 tail");
                    let out = redact_text(&input, &[], 2048);
                    assert!(
                        !out.contains("CredentialPayloadSecret999")
                            && !out.contains(scheme)
                            && !out.contains("AWS4-HMAC"),
                        "leaked credential/scheme in {out}"
                    );
                    assert_eq!(out, format!("before {key}:{sep}<redacted> tail"), "{input}");
                }
            }
        }

        let basic = redact_text("Authorization: Basic dXNlcjpwYXNz", &[], 600);
        assert_eq!(basic, "Authorization: <redacted>");
        let proxy = redact_text("Proxy-Authorization: Basic dXNlcjpwYXNz", &[], 600);
        assert_eq!(proxy, "Proxy-Authorization: <redacted>");
        let token = redact_text("Authorization: Token abc123xyz", &[], 600);
        assert_eq!(token, "Authorization: <redacted>");

        for key in ["uuid", "psk", "secret_key", "shared_secret", "x-api-key"] {
            let out = redact_text(
                &format!("{key}=550e8400-e29b-41d4-a716-446655440000 after"),
                &[],
                600,
            );
            assert_eq!(out, format!("{key}=<redacted> after"), "key {key}");
        }
    }

    #[test]
    fn new_url_schemes_never_leak_credentials_or_payloads() {
        for link in [
            "hysteria://hyPassSecret@example.com:443?auth=querySecret#frag",
            "wireguard://wireguardPskSecret@example.com:51820",
            "wireguard://opaqueWireguardBase64PayloadSecret",
            "socks4://user:socks4PassSecret@127.0.0.1:1080",
            "socks4a://user:socks4aPassSecret@127.0.0.1:1080",
            "socks5h://user:socks5hPassSecret@127.0.0.1:1080",
            "anytls://anyTlsPassSecret@example.com:8443?password=q#f",
        ] {
            let out = redact_text(&format!("pre {link} post"), &[], 600);
            assert!(out.starts_with("pre ") && out.ends_with(" post"), "{out}");
            for secret in [
                "Secret",
                "Pass",
                "Payload",
                "frag",
                "?auth=",
                "?password=",
                "opaqueWireguard",
            ] {
                assert!(!out.contains(secret), "{link} leaked {secret} in {out}");
            }
        }
    }

    #[test]
    fn structured_digest_and_aws4_payloads_redact_fully_and_preserve_outer_fields() {
        let exact_cases: &[(&str, &str, &[&str])] = &[
            (
                "Authorization: Digest username=\"alice\", response=\"deadbeef\"",
                "Authorization: <redacted>",
                &["Digest", "alice", "deadbeef", "username", "response"],
            ),
            (
                "Proxy-Authorization: digest username=\"alice\", realm=\"test realm\", nonce=\"n-123\", uri=\"/a,b\", response=\"deadbeef\", qop=auth, nc=00000001",
                "Proxy-Authorization: <redacted>",
                &[
                    "Digest",
                    "digest",
                    "alice",
                    "test realm",
                    "n-123",
                    "/a,b",
                    "deadbeef",
                    "00000001",
                ],
            ),
            (
                r#"Authorization: Digest username="ali\"ce", realm="r\\x", response="dead beef", cnonce="c\"nonce""#,
                "Authorization: <redacted>",
                &["ali", "ce", "dead", "beef", "nonce"],
            ),
            (
                "Authorization: Digest\u{00A0}username=\"a\", \u{2003}response=\"b\"",
                "Authorization: <redacted>",
                &["username", "response"],
            ),
            (
                "err Authorization: Digest username=\"alice\", response=\"deadbeef\" status=200 tail",
                "err Authorization: <redacted> status=200 tail",
                &["alice", "deadbeef"],
            ),
            (
                "Authorization: Digest username=\"alice\", response=\"deadbeef\") next=keep",
                "Authorization: <redacted>) next=keep",
                &["alice", "deadbeef"],
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261226/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date;x-amz-content-sha256, Signature=0123456789abcdef0123456789abcdef",
                "Authorization: <redacted>",
                &[
                    "AWS4-HMAC",
                    "Credential",
                    "AKIAIOSFODNN7EXAMPLE",
                    "us-east-1",
                    "SignedHeaders",
                    "x-amz-date",
                    "Signature",
                    "0123456789abcdef",
                ],
            ),
            (
                "Proxy-Authorization: aws4-hmac-sha256 Credential=credsecret/2026,SignedHeaders=host;x-amz-date,Signature=sigsecret tail",
                "Proxy-Authorization: <redacted> tail",
                &[
                    "Credential",
                    "credsecret",
                    "SignedHeaders",
                    "Signature",
                    "sigsecret",
                ],
            ),
            (
                "Authorization: Token \"tok part one\"",
                "Authorization: <redacted>",
                &["Token", "tok part one"],
            ),
        ];
        for (input, expected, forbidden) in exact_cases {
            let out = redact_text(input, &[], 4096);
            assert_eq!(&out, expected, "input: {input}");
            for secret in *forbidden {
                assert!(!out.contains(secret), "{secret} leaked in {out}");
            }
        }

        let raw_json = r#"{"ctx":"Authorization: Digest username=\"alice\", response=\"deadbeef\"", "keep": 42}"#;
        let out = redact_text(raw_json, &[], 4096);
        assert_eq!(out, r#"{"ctx":"Authorization: <redacted>", "keep": 42}"#);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["keep"], serde_json::json!(42));
        assert!(!out.contains("alice") && !out.contains("deadbeef"));
    }
}
