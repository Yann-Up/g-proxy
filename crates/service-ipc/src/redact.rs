//! Shared secret, bearer-token, credential-field and subscription/proxy URL redaction.
//! Used by wire error messages, `Debug` formatting, log events and `get_log_tail`.
//!
//! Order matters: URLs/share links are summarized (or replaced) before explicit secret
//! replacement so a `<redacted>` placeholder is never spliced into the middle of a link;
//! credential assignments/auth schemes are consumed before the standalone Bearer pass so
//! the two passes never partially replace the same credential value.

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

    let text = redact_assignments(&text);
    let text = redact_bearer_tokens(&text);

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

        let end = if let Some(end) = quoted_value_end(text, start) {
            end
        } else {
            simple_credential_end(text, start)
        };
        out.push_str(REDACTED_PLACEHOLDER);
        cursor = end.max(start);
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

fn extend_glued_value_tail(text: &str, end: usize) -> usize {
    let bytes = text.as_bytes();
    let mut p = end;
    while let Some(ch) = text.get(p..).and_then(|rest| rest.chars().next()) {
        if ch.is_whitespace() || matches!(ch, ',' | '&' | '}' | ']' | ')' | '"' | '\'') {
            break;
        }
        p += ch.len_utf8();
    }
    if p == end {
        return end;
    }
    if bytes.get(p) == Some(&b'"') || bytes.get(p) == Some(&b'\'') {
        return p + 1;
    }
    if bytes.get(p) == Some(&b'\\')
        && (bytes.get(p + 1) == Some(&b'"') || bytes.get(p + 1) == Some(&b'\''))
    {
        return p + 2;
    }
    p
}

fn escaped_quoted_end(text: &str, mut p: usize, quote: u8) -> (usize, bool) {
    let bytes = text.as_bytes();
    while let Some(ch) = text.get(p..).and_then(|rest| rest.chars().next()) {
        if ch == '\n' || ch == '\r' {
            return (p, true);
        }
        if ch == '\\' {
            let run_start = p;
            while bytes.get(p) == Some(&b'\\') {
                p += 1;
            }
            let run_len = p - run_start;
            if bytes.get(p) == Some(&quote) {
                if run_len.is_multiple_of(2) {
                    return (p, false);
                }
                let decoded_backslashes = (run_len - 1) / 2;
                if decoded_backslashes.is_multiple_of(2) {
                    return (p + 1, true);
                }
                p += 1;
                continue;
            }
            if let Some(next) = text.get(p..).and_then(|rest| rest.chars().next()) {
                if next == '\n' || next == '\r' {
                    return (p, true);
                }
                p += next.len_utf8();
            }
            continue;
        }
        p += ch.len_utf8();
    }
    (p, true)
}

fn quoted_value_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(start) == Some(&b'"') || bytes.get(start) == Some(&b'\'') {
        let quote = bytes[start];
        let close = quoted_close(bytes, start + 1, quote);
        let end = if close < bytes.len() {
            close + 1
        } else {
            close
        };
        return Some(extend_glued_value_tail(text, end));
    }
    if bytes.get(start) == Some(&b'\\')
        && let Some(&q) = bytes.get(start + 1).filter(|q| **q == b'"' || **q == b'\'')
    {
        let (end, closed_inner) = escaped_quoted_end(text, start + 2, q);
        return Some(if closed_inner {
            extend_glued_value_tail(text, end)
        } else {
            end
        });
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

fn scan_unquoted_value_raw(text: &str, start: usize, allow_semicolon: bool) -> usize {
    let bytes = text.as_bytes();
    let mut p = start;
    while let Some(ch) = text.get(p..).and_then(|rest| rest.chars().next()) {
        if ch == '\n' || ch == '\r' {
            return p;
        }
        if ch == '\\' {
            let run_start = p;
            while bytes.get(p) == Some(&b'\\') {
                p += 1;
            }
            let run_len = p - run_start;
            if bytes.get(p) == Some(&b'"') || bytes.get(p) == Some(&b'\'') {
                if run_len.is_multiple_of(2) {
                    return p;
                }
                p += 1;
            }
            continue;
        }
        if ch.is_whitespace() || matches!(ch, ',' | '&' | '}' | ']' | ')' | '"' | '\'') {
            return p;
        }
        if ch == ';' && !allow_semicolon {
            return p;
        }
        p += ch.len_utf8();
    }
    p
}

fn param_value_end(text: &str, value_start: usize, allow_semicolon: bool) -> usize {
    if let Some(end) = quoted_value_end(text, value_start) {
        return end;
    }
    scan_unquoted_value_raw(text, value_start, allow_semicolon)
}

fn is_key_colon_field(text: &str, pos: usize) -> bool {
    let bytes = text.as_bytes();
    if bytes.get(pos) == Some(&b'"') || bytes.get(pos) == Some(&b'\'') {
        let quote = bytes[pos];
        let close = quoted_close(bytes, pos + 1, quote);
        if close >= text.len() {
            return false;
        }
        let after = skip_horiz_ws(text, close + 1);
        return bytes.get(after) == Some(&b':');
    }
    if bytes.get(pos) == Some(&b'\\')
        && let Some(&q) = bytes.get(pos + 1).filter(|q| **q == b'"' || **q == b'\'')
    {
        let (end, _) = escaped_quoted_end(text, pos + 2, q);
        let after = skip_horiz_ws(text, end);
        return bytes.get(after) == Some(&b':');
    }
    let name_end = param_name_end(text, pos);
    if name_end == pos {
        return false;
    }
    let after = skip_horiz_ws(text, name_end);
    bytes.get(after) == Some(&b':')
}

fn scan_malformed_segment_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut p = start;
    while let Some(ch) = text.get(p..).and_then(|rest| rest.chars().next()) {
        if ch == '\n' || ch == '\r' {
            return p;
        }
        if ch == '\\' {
            let run_start = p;
            while bytes.get(p) == Some(&b'\\') {
                p += 1;
            }
            let run_len = p - run_start;
            if bytes.get(p) == Some(&b'"') || bytes.get(p) == Some(&b'\'') {
                if run_len.is_multiple_of(2) {
                    return p;
                }
                p += 1;
            }
            continue;
        }
        if ch.is_whitespace() {
            let after_ws = skip_horiz_ws(text, p);
            if after_ws >= text.len()
                || matches!(
                    bytes[after_ws],
                    b',' | b'}' | b']' | b')' | b'"' | b'\n' | b'\r'
                )
                || param_value_start(text, after_ws).is_some()
                || is_key_colon_field(text, after_ws)
            {
                return p;
            }
            p = after_ws;
            continue;
        }
        if matches!(ch, ',' | '&' | '}' | ']' | ')' | '"' | '\'') {
            return p;
        }
        p += ch.len_utf8();
    }
    p
}

fn next_char_boundary(text: &str, pos: usize) -> usize {
    text.get(pos..)
        .and_then(|rest| rest.chars().next())
        .map_or(text.len(), |ch| pos + ch.len_utf8())
}

fn structured_auth_end(text: &str, payload_start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut cur = payload_start;
    let mut first_segment = true;
    loop {
        let vend = if let Some(vstart) = param_value_start(text, cur) {
            let name_end = param_name_end(text, cur);
            let allow_semicolon = text[cur..name_end].eq_ignore_ascii_case("signedheaders");
            param_value_end(text, vstart, allow_semicolon)
        } else if first_segment {
            simple_credential_end(text, cur)
        } else {
            quoted_value_end(text, cur).unwrap_or_else(|| scan_malformed_segment_end(text, cur))
        };
        let vend = if vend > cur {
            vend
        } else {
            next_char_boundary(text, cur)
        };
        let after_ws = skip_horiz_ws(text, vend);
        if bytes.get(after_ws) != Some(&b',') {
            return vend;
        }
        let next_seg = skip_horiz_ws(text, after_ws + 1);
        if next_seg >= text.len() || matches!(bytes[next_seg], b'\n' | b'\r' | b'}' | b']' | b')') {
            return vend;
        }
        if param_value_start(text, next_seg).is_some() {
            cur = next_seg;
            first_segment = false;
            continue;
        }
        if is_key_colon_field(text, next_seg) {
            return vend;
        }
        cur = next_seg;
        first_segment = false;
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
        let mut best: Option<(usize, usize)> = None;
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

        if !(p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\''))
            && let Some(end) = auth_value_end(text, p).or_else(|| quoted_value_end(text, p))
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

    #[test]
    fn reviewer_exact_probes_nested_backslash_matrix_and_malformed_tails() {
        let probe1 = r#"{"ctx":"Authorization: Digest username=\"ali\\\"ce\", response=\"deadbeef\"", "keep":42}"#;
        assert_eq!(
            redact_text(probe1, &[], 8192),
            r#"{"ctx":"Authorization: <redacted>", "keep":42}"#
        );
        let probe2 =
            r#"Authorization: Digest username="alice", response=deadbeef, malformedSecret"#;
        assert_eq!(redact_text(probe2, &[], 8192), "Authorization: <redacted>");

        for backslashes in 0..=8usize {
            let bs = "\\".repeat(backslashes);
            for user_val in [
                format!("userAlpha{bs}userBeta"),
                format!("userAlpha{bs}\"userBeta"),
                format!("{bs}leadingSlashSecret"),
            ] {
                for key in ["Authorization", "Proxy-Authorization"] {
                    let header = format!(
                        "{key}: Digest username=\"{user_val}\", response=\"respMatrixSecret\""
                    );
                    let raw_json = format!(
                        "{{\"ctx\":{},\"keep\":42}}",
                        serde_json::to_string(&header).unwrap()
                    );
                    let parsed_in: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
                    assert_eq!(parsed_in["ctx"].as_str(), Some(header.as_str()));

                    let out = redact_text(&raw_json, &[], 8192);
                    let parsed_out: serde_json::Value =
                        serde_json::from_str(&out).unwrap_or_else(|e| {
                            panic!("invalid output JSON for {raw_json}: {out} ({e})")
                        });
                    assert_eq!(parsed_out["keep"], serde_json::json!(42));
                    let ctx = parsed_out["ctx"].as_str().unwrap_or("");
                    for secret in [
                        "userAlpha",
                        "userBeta",
                        "leadingSlashSecret",
                        "respMatrixSecret",
                    ] {
                        assert!(
                            !ctx.contains(secret),
                            "{secret} leaked for n={backslashes}: {out}"
                        );
                    }
                    if !user_val.contains('"') {
                        assert_eq!(ctx, format!("{key}: <redacted>"), "{out}");
                    }
                }
            }
        }

        for key in ["Authorization", "Proxy-Authorization"] {
            for scheme in ["Digest", "AWS4-HMAC-SHA256"] {
                for (tail, expected_tail) in [
                    (", malformedSecret", ""),
                    (", malformedSecret, anotherSecretTail", ""),
                    (", malformed extra secret words", ""),
                    (", \"quoted malformed secret\"", ""),
                    (", malformedSecret status=200 tail", " status=200 tail"),
                ] {
                    let input = if scheme == "Digest" {
                        format!("{key}: {scheme} username=\"uSecret\", response=\"rSecret\"{tail}")
                    } else {
                        format!("{key}: {scheme} Credential=cSecret/2026, Signature=sSecret{tail}")
                    };
                    let expected = format!("{key}: <redacted>{expected_tail}");
                    assert_eq!(redact_text(&input, &[], 8192), expected, "{input}");
                }

                for newline in ["\n", "\r\n"] {
                    let malformed = format!(
                        "{key}: {scheme} username=\"lineUserSecret\", malformedLineSecret{newline}keepField=42"
                    );
                    let out = redact_text(&malformed, &[], 8192);
                    assert!(out.contains(newline), "newline lost: {out:?}");
                    assert!(out.contains("keepField=42"), "next line lost: {out}");
                    for bad in ["lineUserSecret", "malformedLineSecret"] {
                        assert!(!out.contains(bad), "{bad} leaked in {out}");
                    }
                }
            }
        }

        let json_malformed_tail =
            r#"{"ctx":"Authorization: Digest username=\"uSec\", badTailSecret\"", "keep": 42}"#;
        let out = redact_text(json_malformed_tail, &[], 8192);
        assert_eq!(out, r#"{"ctx":"Authorization: <redacted>", "keep": 42}"#);
        assert!(!out.contains("badTailSecret") && !out.contains("uSec"));
    }

    #[test]
    fn quoted_bearer_raw_json_and_all_scheme_pipeline_matrix_never_interfere() {
        let probes = [
            (
                r#"{"ctx":"Authorization: Bearer \"nestedBearerSecret words\"", "keep":42}"#,
                "Authorization",
            ),
            (
                r#"{"ctx":"Proxy-Authorization: Bearer \"nestedProxyBearerSecret words\"", "keep":42}"#,
                "Proxy-Authorization",
            ),
        ];
        for (input, key) in probes {
            let out = redact_text(input, &[], 8192);
            let expected = format!(r#"{{"ctx":"{key}: <redacted>", "keep":42}}"#);
            assert_eq!(out, expected, "{input}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["keep"], serde_json::json!(42));
            assert_eq!(v["ctx"], format!("{key}: <redacted>"));
        }

        let schemes = [
            "Basic",
            "Bearer",
            "Digest",
            "Token",
            "Negotiate",
            "NTLM",
            "AWS4-HMAC-SHA256",
        ];
        for scheme in schemes {
            for key in ["Authorization", "Proxy-Authorization"] {
                for n in 0..=4usize {
                    let odd_bs_quote = format!("{}{}", "\\".repeat(2 * n + 1), '"');
                    let pure_bs = "\\".repeat(n);
                    let inner = format!(
                        "schemePartAlpha{}{scheme}{pure_bs}partBetaWords",
                        odd_bs_quote
                    );
                    let header = format!("{key}: {scheme} \"{inner}\"");

                    let plain_out = redact_text(&format!("pre {header} post"), &[], 8192);
                    assert_eq!(plain_out, format!("pre {key}: <redacted> post"), "{header}");
                    assert!(
                        !plain_out.contains("schemePartAlpha")
                            && !plain_out.contains("partBetaWords")
                    );

                    let raw_json = format!(
                        "{{\"ctx\":{},\"keep\":42}}",
                        serde_json::to_string(&header).unwrap()
                    );
                    let out = redact_text(&raw_json, &[], 8192);
                    let v: serde_json::Value = serde_json::from_str(&out)
                        .unwrap_or_else(|e| panic!("bad JSON {out}: {e}"));
                    assert_eq!(v["keep"], serde_json::json!(42));
                    assert_eq!(v["ctx"], format!("{key}: <redacted>"), "{header} -> {out}");
                }

                let lower = scheme.to_ascii_lowercase();
                let mixed = format!("{key}: {lower} plainSchemeSecret999 tailAfter");
                assert_eq!(
                    redact_text(&mixed, &[], 8192),
                    format!("{key}: <redacted> tailAfter")
                );
            }
        }

        let standalone_json =
            r#"{"ctx":"log Bearer \"standAloneRawSecret words\" done", "keep":42}"#;
        let out = redact_text(standalone_json, &[], 8192);
        assert_eq!(out, r#"{"ctx":"log Bearer <redacted> done", "keep":42}"#);
        assert!(!out.contains("standAloneRawSecret"));

        let plain_standalone = redact_text("log Bearer plainTokenSecret tail", &[], 8192);
        assert_eq!(plain_standalone, "log Bearer <redacted> tail");
        let password_bearer = redact_text("password=Bearer passBearerSecret tail", &[], 8192);
        assert_eq!(password_bearer, "password=<redacted> tail");
    }
}
