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

fn skip_json_hspace(text: &str, mut i: usize) -> usize {
    loop {
        i = skip_ws(text, i);
        let bytes = text.as_bytes();
        if bytes.get(i) != Some(&b'\\') {
            return i;
        }
        match bytes.get(i + 1) {
            Some(b't') => i += 2,
            Some(b'u') => {
                if let Some(ch) = hex4_char(bytes, i + 2)
                    && is_hspace_char(ch)
                {
                    i += 6;
                    continue;
                }
                return i;
            }
            _ => return i,
        }
    }
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

fn hex4(bytes: &[u8], at: usize) -> Option<u32> {
    let b0 = hex_val(*bytes.get(at)?)?;
    let b1 = hex_val(*bytes.get(at + 1)?)?;
    let b2 = hex_val(*bytes.get(at + 2)?)?;
    let b3 = hex_val(*bytes.get(at + 3)?)?;
    Some((b0 << 12) | (b1 << 8) | (b2 << 4) | b3)
}

fn hex4_char(bytes: &[u8], at: usize) -> Option<char> {
    char::from_u32(hex4(bytes, at)?)
}

fn is_line_break(ch: char) -> bool {
    ch == '\n' || ch == '\r'
}

fn is_hspace_char(ch: char) -> bool {
    ch != '\n' && ch != '\r' && ch.is_whitespace()
}

struct JsonStringState {
    pos: usize,
    in_json: bool,
}

impl JsonStringState {
    fn state_at(&mut self, bytes: &[u8], target: usize) -> bool {
        while self.pos < target {
            match bytes.get(self.pos) {
                Some(b'\\') if bytes.get(self.pos + 1) == Some(&b'\n') => {
                    self.in_json = false;
                    self.pos += 2;
                }
                Some(b'\\') => {
                    self.pos += 2;
                }
                Some(b'"') => {
                    self.in_json = !self.in_json;
                    self.pos += 1;
                }
                Some(b'\n') => {
                    self.in_json = false;
                    self.pos += 1;
                }
                Some(_) => self.pos += 1,
                None => break,
            }
        }
        self.in_json
    }
}

#[derive(Clone, Copy)]
struct RawUnit {
    ch: char,
    start: usize,
    end: usize,
    escaped: bool,
}

fn json_unicode_escape(bytes: &[u8], pos: usize) -> Option<(char, usize)> {
    if bytes.get(pos + 1) != Some(&b'u') {
        return None;
    }
    let code = hex4(bytes, pos + 2)?;
    if (0xD800..0xDC00).contains(&code)
        && bytes.get(pos + 6) == Some(&b'\\')
        && bytes.get(pos + 7) == Some(&b'u')
        && let Some(low) = hex4(bytes, pos + 8).filter(|l| (0xDC00..0xE000).contains(l))
    {
        let combined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
        return char::from_u32(combined).map(|ch| (ch, pos + 12));
    }
    char::from_u32(code).map(|ch| (ch, pos + 6))
}

fn raw_unit(text: &str, pos: usize, in_json: bool) -> Option<RawUnit> {
    let bytes = text.as_bytes();
    if pos >= bytes.len() {
        return None;
    }
    if bytes[pos] != b'\\' {
        let ch = text.get(pos..)?.chars().next()?;
        return Some(RawUnit {
            ch,
            start: pos,
            end: pos + ch.len_utf8(),
            escaped: false,
        });
    }
    if in_json && let Some(&next) = bytes.get(pos + 1) {
        let simple = match next {
            b't' => Some('\t'),
            b'n' => Some('\n'),
            b'r' => Some('\r'),
            b'b' => Some('\u{8}'),
            b'f' => Some('\u{c}'),
            b'\\' => Some('\\'),
            b'"' => Some('"'),
            b'\'' => Some('\''),
            b'/' => Some('/'),
            _ => None,
        };
        if let Some(ch) = simple {
            return Some(RawUnit {
                ch,
                start: pos,
                end: pos + 2,
                escaped: true,
            });
        }
        if next == b'u'
            && let Some((ch, end)) = json_unicode_escape(bytes, pos)
        {
            return Some(RawUnit {
                ch,
                start: pos,
                end,
                escaped: true,
            });
        }
    }
    Some(RawUnit {
        ch: '\\',
        start: pos,
        end: pos + 1,
        escaped: false,
    })
}

fn is_outer_json_quote(in_json: bool, u: RawUnit) -> bool {
    in_json && !u.escaped && u.ch == '"'
}

fn is_hard_boundary(in_json: bool, u: RawUnit) -> bool {
    is_line_break(u.ch) || is_outer_json_quote(in_json, u)
}

fn skip_hspace_from(text: &str, in_json: bool, mut pos: usize) -> usize {
    while let Some(u) = raw_unit(text, pos, in_json) {
        if is_hspace_char(u.ch) {
            pos = u.end;
        } else {
            break;
        }
    }
    pos
}

fn param_name_end(text: &str, in_json: bool, mut pos: usize) -> usize {
    while let Some(u) = raw_unit(text, pos, in_json) {
        if u.ch.is_ascii_alphanumeric() || u.ch == '_' || u.ch == '-' {
            pos = u.end;
        } else {
            break;
        }
    }
    pos
}

fn param_value_start(text: &str, in_json: bool, param_start: usize) -> Option<usize> {
    let name_end = param_name_end(text, in_json, param_start);
    if name_end == param_start {
        return None;
    }
    let eq_pos = skip_hspace_from(text, in_json, name_end);
    let eq_unit = raw_unit(text, eq_pos, in_json)?;
    if eq_unit.ch != '=' {
        return None;
    }
    Some(skip_hspace_from(text, in_json, eq_unit.end))
}

fn is_param_or_colon_field(text: &str, in_json: bool, pos: usize) -> bool {
    if param_value_start(text, in_json, pos).is_some() {
        return true;
    }
    is_colon_field(text, in_json, pos)
}

fn is_colon_field(text: &str, in_json: bool, pos: usize) -> bool {
    if let Some(u) = raw_unit(text, pos, in_json)
        && (u.ch == '"' || u.ch == '\'')
        && !is_outer_json_quote(in_json, u)
    {
        let (end, closed) = header_quoted_end(text, in_json, pos, false);
        if !closed {
            return false;
        }
        let after = skip_hspace_from(text, in_json, end);
        return raw_unit(text, after, in_json).is_some_and(|x| x.ch == ':');
    }
    let name_end = param_name_end(text, in_json, pos);
    if name_end == pos {
        return false;
    }
    let after = skip_hspace_from(text, in_json, name_end);
    raw_unit(text, after, in_json).is_some_and(|x| x.ch == ':')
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

fn header_quoted_end(
    text: &str,
    in_json: bool,
    start: usize,
    cross_escaped_nl: bool,
) -> (usize, bool) {
    let Some(open) = raw_unit(text, start, in_json) else {
        return (text.len(), false);
    };
    let quote = open.ch;
    let mut pos = open.end;
    while let Some(u) = raw_unit(text, pos, in_json) {
        if is_outer_json_quote(in_json, u)
            || (is_line_break(u.ch) && !(cross_escaped_nl && u.escaped))
        {
            return (u.start, false);
        }
        if u.ch == '\\' {
            pos = u.end;
            if let Some(next) = raw_unit(text, pos, in_json)
                && !is_hard_boundary(in_json, next)
            {
                pos = next.end;
            }
            continue;
        }
        if u.ch == quote {
            return (u.end, true);
        }
        pos = u.end;
    }
    (text.len(), false)
}

fn is_outer_close_delim(in_json: bool, ch: char) -> bool {
    !in_json && matches!(ch, '}' | ']' | ')')
}

fn is_value_stop_char(in_json: bool, ch: char) -> bool {
    ch == ',' || ch == '&' || ch == ';' || is_outer_close_delim(in_json, ch)
}

fn comma_is_outer_boundary(text: &str, in_json: bool, comma_pos: usize) -> bool {
    if in_json {
        return false;
    }
    let Some(comma) = raw_unit(text, comma_pos, false) else {
        return false;
    };
    let next = skip_hspace_from(text, false, comma.end);
    let Some(u) = raw_unit(text, next, false) else {
        return true;
    };
    is_line_break(u.ch) || is_outer_close_delim(false, u.ch) || is_colon_field(text, false, next)
}

fn fail_closed_tail_end(text: &str, in_json: bool, from: usize) -> usize {
    let mut pos = from;
    while let Some(u) = raw_unit(text, pos, in_json) {
        if is_hard_boundary(in_json, u) || is_outer_close_delim(in_json, u.ch) {
            return u.start;
        }
        pos = u.end;
    }
    text.len()
}

fn scan_unquoted_clean(
    text: &str,
    in_json: bool,
    start: usize,
    allow_semicolon: bool,
    stop_inner_quote: bool,
) -> (usize, bool) {
    let mut pos = start;
    let mut clean = true;
    while let Some(u) = raw_unit(text, pos, in_json) {
        if is_hard_boundary(in_json, u) || is_hspace_char(u.ch) {
            break;
        }
        if u.ch == ',' || u.ch == '&' || is_outer_close_delim(in_json, u.ch) {
            break;
        }
        if u.ch == ';' && !allow_semicolon {
            break;
        }
        if matches!(u.ch, '"' | '\'') {
            clean = false;
            if stop_inner_quote {
                break;
            }
        }
        if u.escaped || u.ch == '\\' {
            clean = false;
        }
        pos = u.end;
    }
    (pos, clean)
}

fn advance_after_value(text: &str, in_json: bool, start: usize, end: usize) -> usize {
    if end > start {
        return end;
    }
    raw_unit(text, start, in_json).map_or(text.len(), |u| u.end.max(end))
}

fn simple_value_end(text: &str, in_json: bool, payload_start: usize) -> usize {
    let Some(u0) = raw_unit(text, payload_start, in_json) else {
        return payload_start;
    };
    if (u0.ch == '"' || u0.ch == '\'') && !is_outer_json_quote(in_json, u0) {
        let (end_q, closed) = header_quoted_end(text, in_json, payload_start, false);
        if !closed {
            return end_q;
        }
        let after_ws = skip_hspace_from(text, in_json, end_q);
        let Some(ua) = raw_unit(text, after_ws, in_json) else {
            return end_q;
        };
        if is_hard_boundary(in_json, ua) || is_outer_close_delim(in_json, ua.ch) {
            return end_q;
        }
        if ua.ch == ',' {
            return if comma_is_outer_boundary(text, in_json, after_ws) {
                end_q
            } else {
                fail_closed_tail_end(text, in_json, end_q)
            };
        }
        if after_ws == end_q {
            return fail_closed_tail_end(text, in_json, end_q);
        }
        return end_q;
    }

    let (end_t, clean) = scan_unquoted_clean(text, in_json, payload_start, false, false);
    if !clean {
        return fail_closed_tail_end(text, in_json, payload_start);
    }
    let after_ws = skip_hspace_from(text, in_json, end_t);
    let Some(ua) = raw_unit(text, after_ws, in_json) else {
        return end_t;
    };
    if is_hard_boundary(in_json, ua) || is_outer_close_delim(in_json, ua.ch) {
        return end_t;
    }
    if ua.ch == ',' {
        return if comma_is_outer_boundary(text, in_json, after_ws) {
            end_t
        } else {
            fail_closed_tail_end(text, in_json, end_t)
        };
    }
    end_t
}

fn malformed_segment_end(text: &str, in_json: bool, start: usize) -> usize {
    let mut p = start;
    while let Some(u) = raw_unit(text, p, in_json) {
        if is_hard_boundary(in_json, u) || is_outer_close_delim(in_json, u.ch) || u.ch == '&' {
            return u.start;
        }
        if u.ch == ',' && comma_is_outer_boundary(text, in_json, p) {
            return u.start;
        }
        if is_hspace_char(u.ch) {
            let after_ws = skip_hspace_from(text, in_json, p);
            let boundary_next = raw_unit(text, after_ws, in_json).is_none_or(|nu| {
                is_hard_boundary(in_json, nu)
                    || is_outer_close_delim(in_json, nu.ch)
                    || nu.ch == ','
            });
            if boundary_next || (!in_json && is_param_or_colon_field(text, false, after_ws)) {
                return u.start;
            }
            p = after_ws;
            continue;
        }
        p = u.end;
    }
    p
}

fn structured_value_end(text: &str, in_json: bool, payload_start: usize) -> usize {
    let mut cur = payload_start;
    let mut first_segment = true;
    loop {
        if let Some(vstart) = param_value_start(text, in_json, cur) {
            let name_end = param_name_end(text, in_json, cur);
            let allow_semicolon = text
                .get(cur..name_end)
                .is_some_and(|name| name.eq_ignore_ascii_case("signedheaders"));
            let (vend, closed) = match raw_unit(text, vstart, in_json) {
                Some(u) if (u.ch == '"' || u.ch == '\'') && !is_outer_json_quote(in_json, u) => {
                    header_quoted_end(text, in_json, vstart, false)
                }
                _ => {
                    let (end_p, clean) =
                        scan_unquoted_clean(text, in_json, vstart, allow_semicolon, false);
                    if !clean {
                        return fail_closed_tail_end(text, in_json, vstart);
                    }
                    (end_p, true)
                }
            };
            if !closed {
                return vend;
            }
            let after_ws = skip_hspace_from(text, in_json, vend);
            let Some(ua) = raw_unit(text, after_ws, in_json) else {
                return vend;
            };
            if is_hard_boundary(in_json, ua) || is_outer_close_delim(in_json, ua.ch) {
                return vend;
            }
            if ua.ch == ',' {
                let next_seg = skip_hspace_from(text, in_json, ua.end);
                let at_end_boundary = raw_unit(text, next_seg, in_json).is_none_or(|nu| {
                    is_hard_boundary(in_json, nu) || is_outer_close_delim(in_json, nu.ch)
                });
                if at_end_boundary {
                    return vend;
                }
                if !in_json && is_colon_field(text, false, next_seg) {
                    return vend;
                }
                cur = next_seg;
                first_segment = false;
                continue;
            }
            if after_ws == vend {
                return fail_closed_tail_end(text, in_json, vend);
            }
            return vend;
        }

        if first_segment {
            return simple_value_end(text, in_json, cur);
        }

        return malformed_segment_end(text, in_json, cur).max(cur);
    }
}

const MAX_SCHEME_CHARS: usize = 32;

fn auth_value_end(text: &str, in_json: bool, start: usize) -> Option<usize> {
    let mut pos = start;
    let mut decoded = String::new();
    let mut overlong = false;
    let mut suspicious = false;
    while let Some(u) = raw_unit(text, pos, in_json) {
        if is_hard_boundary(in_json, u)
            || is_hspace_char(u.ch)
            || is_value_stop_char(in_json, u.ch)
            || u.ch == '"'
            || u.ch == '\''
        {
            break;
        }
        if u.ch == '\\' || u.ch.is_whitespace() || u.ch.is_control() || !u.ch.is_ascii() {
            suspicious = true;
        }
        if decoded.chars().count() < MAX_SCHEME_CHARS {
            decoded.push(u.ch);
        } else {
            overlong = true;
        }
        pos = u.end;
    }
    let scheme_end = pos;
    if overlong || suspicious || decoded.is_empty() {
        return None;
    }
    if !AUTH_SCHEMES
        .iter()
        .any(|scheme| scheme.eq_ignore_ascii_case(&decoded))
    {
        return None;
    }
    let payload_start = skip_hspace_from(text, in_json, scheme_end);
    let Some(u) = raw_unit(text, payload_start, in_json) else {
        return Some(scheme_end);
    };
    if is_hard_boundary(in_json, u) {
        return Some(scheme_end);
    }
    let structured =
        decoded.eq_ignore_ascii_case("digest") || decoded.eq_ignore_ascii_case("aws4-hmac-sha256");
    let end = if structured {
        structured_value_end(text, in_json, payload_start)
    } else {
        simple_value_end(text, in_json, payload_start)
    };
    Some(end.max(scheme_end))
}

const MAX_STREAM_LEVEL: usize = 7;

#[derive(Clone, Copy)]
struct UItem {
    ch: char,
    start: usize,
    end: usize,
}

const ZERO_ITEM: UItem = UItem {
    ch: '\0',
    start: 0,
    end: 0,
};

fn char_hex_val(ch: char) -> Option<u32> {
    match ch {
        '0'..='9' => Some(u32::from(ch as u8 - b'0')),
        'a'..='f' => Some(u32::from(ch as u8 - b'a' + 10)),
        'A'..='F' => Some(u32::from(ch as u8 - b'A' + 10)),
        _ => None,
    }
}

struct LayerReader<'a> {
    text: &'a str,
    base_pos: usize,
    in_json: bool,
    in_str: bool,
    pb: [[UItem; 12]; 10],
    pb_len: [usize; 10],
}

impl<'a> LayerReader<'a> {
    fn new(text: &'a str, start: usize, in_json: bool) -> Self {
        Self {
            text,
            base_pos: start,
            in_json,
            in_str: in_json,
            pb: [[ZERO_ITEM; 12]; 10],
            pb_len: [0; 10],
        }
    }

    fn reset(&mut self, start: usize, in_json: bool) {
        self.base_pos = start;
        self.in_json = in_json;
        self.in_str = in_json;
        self.pb_len = [0; 10];
    }

    fn base_item(&mut self) -> Option<UItem> {
        if self.in_json {
            let u = raw_unit(self.text, self.base_pos, true)?;
            if is_outer_json_quote(self.in_str, u) {
                return None;
            }
            if !u.escaped && u.ch == '"' {
                self.in_str = !self.in_str;
            }
            self.base_pos = u.end;
            Some(UItem {
                ch: u.ch,
                start: u.start,
                end: u.end,
            })
        } else {
            let ch = self.text.get(self.base_pos..)?.chars().next()?;
            let end = self.base_pos + ch.len_utf8();
            let it = UItem {
                ch,
                start: self.base_pos,
                end,
            };
            self.base_pos = end;
            Some(it)
        }
    }

    fn push_back(&mut self, level: usize, item: UItem) {
        if level < 10 && self.pb_len[level] < 12 {
            self.pb[level][self.pb_len[level]] = item;
            self.pb_len[level] += 1;
        }
    }

    fn pull(&mut self, level: usize) -> Option<UItem> {
        if level >= 10 {
            return None;
        }
        if self.pb_len[level] > 0 {
            self.pb_len[level] -= 1;
            return Some(self.pb[level][self.pb_len[level]]);
        }
        if level == 0 {
            return self.base_item();
        }

        let first = self.pull(level - 1)?;
        if first.ch != '\\' {
            return Some(first);
        }
        let Some(second) = self.pull(level - 1) else {
            return Some(first);
        };
        let simple = match second.ch {
            't' => Some('\t'),
            'n' => Some('\n'),
            'r' => Some('\r'),
            'b' => Some('\u{8}'),
            'f' => Some('\u{c}'),
            '\\' => Some('\\'),
            '"' => Some('"'),
            '\'' => Some('\''),
            '/' => Some('/'),
            _ => None,
        };
        if let Some(ch) = simple {
            return Some(UItem {
                ch,
                start: first.start,
                end: second.end,
            });
        }
        if second.ch != 'u' {
            self.push_back(level - 1, second);
            return Some(first);
        }

        let mut items = [ZERO_ITEM; 12];
        items[0] = first;
        items[1] = second;
        let mut count = 2usize;
        while count < 6 {
            match self.pull(level - 1) {
                Some(it) => {
                    items[count] = it;
                    count += 1;
                }
                None => break,
            }
        }
        let mut hex = [0u32; 4];
        let mut hex_ok = count == 6;
        for i in 0..4 {
            match char_hex_val(items[i + 2].ch) {
                Some(v) => hex[i] = v,
                None => hex_ok = false,
            }
        }
        if hex_ok {
            let code = (hex[0] << 12) | (hex[1] << 8) | (hex[2] << 4) | hex[3];
            if (0xD800..0xDC00).contains(&code) {
                while count < 12 {
                    match self.pull(level - 1) {
                        Some(it) => {
                            items[count] = it;
                            count += 1;
                        }
                        None => break,
                    }
                }
                if count == 12 && items[6].ch == '\\' && items[7].ch == 'u' {
                    let mut low = [0u32; 4];
                    let mut low_ok = true;
                    for i in 0..4 {
                        match char_hex_val(items[i + 8].ch) {
                            Some(v) => low[i] = v,
                            None => low_ok = false,
                        }
                    }
                    let low_code = (low[0] << 12) | (low[1] << 8) | (low[2] << 4) | low[3];
                    if low_ok && (0xDC00..0xE000).contains(&low_code) {
                        let combined = 0x10000 + ((code - 0xD800) << 10) + (low_code - 0xDC00);
                        if let Some(ch) = char::from_u32(combined) {
                            return Some(UItem {
                                ch,
                                start: first.start,
                                end: items[11].end,
                            });
                        }
                    }
                }
            } else if let Some(ch) = char::from_u32(code) {
                return Some(UItem {
                    ch,
                    start: first.start,
                    end: items[5].end,
                });
            }
        }

        let used = count;
        for i in (1..used).rev() {
            self.push_back(level - 1, items[i]);
        }
        Some(first)
    }
}

struct StreamScan<'a> {
    r: LayerReader<'a>,
    level: usize,
    peeked: Option<UItem>,
}

impl<'a> StreamScan<'a> {
    fn new(text: &'a str, start: usize, in_json: bool, level: usize) -> Self {
        Self {
            r: LayerReader::new(text, start, in_json),
            level,
            peeked: None,
        }
    }

    fn reset(&mut self, start: usize, in_json: bool, level: usize) {
        self.r.reset(start, in_json);
        self.level = level;
        self.peeked = None;
    }

    fn peek(&mut self) -> Option<UItem> {
        if self.peeked.is_none() {
            self.peeked = self.r.pull(self.level);
        }
        self.peeked
    }

    fn next(&mut self) -> Option<UItem> {
        if let Some(u) = self.peeked.take() {
            Some(u)
        } else {
            self.r.pull(self.level)
        }
    }

    fn pos(&mut self) -> usize {
        match self.peek() {
            Some(u) => u.start,
            None => self.r.base_pos,
        }
    }

    fn skip_hspace(&mut self) {
        while let Some(u) = self.peek() {
            if is_hspace_char(u.ch) {
                self.next();
            } else {
                break;
            }
        }
    }

    fn is_structural_quote_tail(&mut self) -> bool {
        loop {
            self.skip_hspace();
            let Some(u) = self.peek() else {
                return true;
            };
            if is_line_break(u.ch) || matches!(u.ch, ',' | ':' | '}' | ']') {
                return true;
            }
            if u.ch == '"' || u.ch == '\'' {
                self.next();
                continue;
            }
            return false;
        }
    }

    fn quoted_end(&mut self) -> (usize, bool) {
        let Some(open) = self.next() else {
            let p = self.pos();
            return (p, false);
        };
        let quote = open.ch;
        while let Some(u) = self.peek() {
            if is_line_break(u.ch) {
                return (u.start, false);
            }
            if u.ch == '\\' {
                self.next();
                if let Some(n) = self.peek()
                    && !is_line_break(n.ch)
                {
                    self.next();
                }
                continue;
            }
            if u.ch == quote {
                self.next();
                return (u.end, true);
            }
            self.next();
        }
        let p = self.pos();
        (p, false)
    }

    fn fail_closed_hard(&mut self, from: usize) -> usize {
        while let Some(u) = self.peek() {
            if is_line_break(u.ch) {
                return u.start.max(from);
            }
            self.next();
        }
        self.pos().max(from)
    }

    fn quoted_token_end(&mut self, hard_from: usize) -> usize {
        let (end_q, closed) = self.quoted_end();
        if !closed {
            return end_q.max(hard_from);
        }
        self.skip_hspace();
        let Some(ua) = self.peek() else {
            return end_q;
        };
        if is_line_break(ua.ch) || is_outer_close_delim(self.r.in_json, ua.ch) {
            return end_q;
        }
        if ua.ch == ',' {
            return if !self.r.in_json {
                end_q
            } else {
                self.fail_closed_hard(hard_from)
            };
        }
        if self.pos() == end_q {
            return self.fail_closed_hard(hard_from);
        }
        end_q
    }

    fn unquoted_clean(&mut self) -> (usize, bool) {
        let mut end = self.pos();
        let mut clean = true;
        while let Some(u) = self.peek() {
            if is_line_break(u.ch)
                || is_hspace_char(u.ch)
                || is_value_stop_char(self.r.in_json, u.ch)
            {
                break;
            }
            if matches!(u.ch, '"' | '\'') || u.ch == '\\' {
                clean = false;
            }
            self.next();
            end = u.end;
        }
        (end, clean)
    }
}

fn cheap_bearer_prefix(text: &str, pos: usize, in_json: bool) -> bool {
    let bytes = text.as_bytes();
    if !in_json {
        return text
            .get(pos..pos + 6)
            .is_some_and(|s| s.eq_ignore_ascii_case("bearer"));
    }
    if bytes.get(pos).is_some_and(|b| *b == b'b' || *b == b'B') {
        let Some(&b1) = bytes.get(pos + 1) else {
            return false;
        };
        if !(b1 == b'e' || b1 == b'E' || b1 == b'\\') {
            return false;
        }
    }

    let Some(u1) = raw_unit(text, pos, true) else {
        return false;
    };
    if u1.ch == '\\' {
        return true;
    }
    if u1.ch != 'b' && u1.ch != 'B' {
        return false;
    }

    let Some(u2) = raw_unit(text, u1.end, true) else {
        return false;
    };
    if u2.ch == '\\' {
        return true;
    }
    if u2.ch != 'e' && u2.ch != 'E' {
        return false;
    }
    let mut p = u2.end;
    for &expected in b"arer" {
        let Some(u) = raw_unit(text, p, true) else {
            return false;
        };
        if u.ch == '\\' {
            return true;
        }
        if !u.ch.eq_ignore_ascii_case(&char::from(expected)) {
            return false;
        }
        p = u.end;
    }
    true
}

fn try_standalone_bearer_match(
    text: &str,
    pos: usize,
    in_json: bool,
    scan: &mut StreamScan<'_>,
) -> Option<(usize, usize)> {
    if !cheap_bearer_prefix(text, pos, in_json) {
        return None;
    }
    const NEEDLE: [char; 6] = ['b', 'e', 'a', 'r', 'e', 'r'];
    let max_level = if in_json { MAX_STREAM_LEVEL } else { 0 };

    for level in 0..=max_level {
        scan.reset(pos, in_json, level);
        let mut matched = true;
        let mut last_end = pos;
        for expected in NEEDLE {
            let Some(u) = scan.next() else {
                matched = false;
                break;
            };
            if !u.ch.eq_ignore_ascii_case(&expected) {
                matched = false;
                break;
            }
            last_end = u.end;
        }
        if !matched {
            continue;
        }
        let ws_ok = scan.peek().is_some_and(|nu| is_hspace_char(nu.ch));
        if !ws_ok {
            if scan.peek().is_some_and(|nu| nu.ch == '\\') && level < max_level {
                continue;
            }
            return None;
        }

        for deeper in level..=max_level {
            scan.reset(last_end, in_json, deeper);
            scan.skip_hspace();
            let u0 = scan.peek()?;
            if is_line_break(u0.ch)
                || matches!(u0.ch, ',' | '&' | ';')
                || is_outer_close_delim(in_json, u0.ch)
            {
                return None;
            }
            if u0.ch == '"' || u0.ch == '\'' {
                scan.next();
                if scan.is_structural_quote_tail() {
                    return None;
                }
                scan.reset(u0.start, in_json, deeper);
                return Some((u0.start, scan.quoted_token_end(u0.start)));
            }
            if u0.ch == '\\' {
                if deeper < max_level {
                    continue;
                }
                return Some((u0.start, scan.fail_closed_hard(u0.start)));
            }
            let token_start = u0.start;
            let (end_t, clean) = scan.unquoted_clean();
            if !clean {
                if deeper < max_level {
                    continue;
                }
                return Some((token_start, scan.fail_closed_hard(token_start)));
            }
            scan.skip_hspace();
            let Some(ua) = scan.peek() else {
                return Some((token_start, end_t));
            };
            if is_line_break(ua.ch) || is_outer_close_delim(in_json, ua.ch) {
                return Some((token_start, end_t));
            }
            if ua.ch == ',' {
                let end = if !in_json || comma_is_outer_boundary(text, in_json, scan.pos()) {
                    end_t
                } else {
                    scan.fail_closed_hard(token_start)
                };
                return Some((token_start, end));
            }
            return Some((token_start, end_t));
        }
        return None;
    }

    if in_json {
        let bytes = text.as_bytes();
        let mut run_end = pos;
        while bytes.get(run_end) == Some(&b'\\') && run_end - pos <= 128 {
            run_end += 1;
        }
        if run_end - pos > 64 {
            let mut end_scan = StreamScan::new(text, pos, in_json, 0);
            let end = end_scan.fail_closed_hard(pos).max(pos);
            if end > pos {
                return Some((pos, end));
            }
        }
    }
    None
}

fn redact_bearer_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut pos = 0usize;
    let mut in_json = false;
    let mut prev_char: Option<char> = None;
    let mut scan = StreamScan::new(text, 0, false, 0);

    while pos < text.len() {
        let Some(u) = raw_unit(text, pos, in_json) else {
            break;
        };
        if !u.escaped && u.ch == '"' {
            in_json = !in_json;
        }
        if !u.escaped && u.ch == '\n' {
            in_json = false;
        }

        let is_candidate = (matches!(u.ch, 'b' | 'B') || (u.ch == '\\' && prev_char != Some('\\')))
            && prev_char.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));

        if is_candidate
            && let Some((token_start_raw, end_raw)) =
                try_standalone_bearer_match(text, u.start, in_json, &mut scan)
            && end_raw > token_start_raw
        {
            out.push_str(&text[cursor..token_start_raw]);
            out.push_str(REDACTED_PLACEHOLDER);
            cursor = end_raw;
            pos = end_raw;
            prev_char = Some(' ');
            continue;
        }

        prev_char = Some(u.ch);
        pos = u.end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn placeholder_value_end(text: &str, in_json: bool, p: usize) -> Option<usize> {
    let rest = text.get(p..)?;
    if !rest.starts_with(REDACTED_PLACEHOLDER) {
        return None;
    }
    let ph_end = p + REDACTED_PLACEHOLDER.len();
    let after_ws = skip_hspace_from(text, in_json, ph_end);
    let Some(ua) = raw_unit(text, after_ws, in_json) else {
        return Some(ph_end);
    };
    if is_hard_boundary(in_json, ua) || is_outer_close_delim(in_json, ua.ch) {
        return Some(ph_end);
    }
    if ua.ch == ',' {
        return if comma_is_outer_boundary(text, in_json, after_ws) {
            Some(ph_end)
        } else {
            Some(fail_closed_tail_end(text, in_json, ph_end))
        };
    }
    if after_ws == ph_end {
        return Some(fail_closed_tail_end(text, in_json, ph_end));
    }
    if let Some(auth_end) = auth_value_end(text, in_json, after_ws) {
        return Some(auth_end.max(ph_end));
    }
    if ua.ch == '\\' || ua.escaped || ua.ch == '"' || ua.ch == '\'' {
        let end = simple_value_end(text, in_json, after_ws).max(ph_end);
        return Some(end);
    }
    Some(ph_end)
}

#[derive(Clone, Copy)]
struct AssignmentHit {
    key_start: usize,
    key_end: usize,
    value_start: usize,
    is_auth: bool,
    plain_quoted_key: bool,
}

fn key_letters_end(text: &str, lower: &[u8], start: usize, key: &str) -> Option<usize> {
    if let Some(raw) = text.as_bytes().get(start..start + key.len())
        && raw.eq_ignore_ascii_case(key.as_bytes())
    {
        return Some(start + key.len());
    }
    lower.get(start..)?;
    let mut pos = start;
    for expected in key.chars() {
        let u = raw_unit(text, pos, true)?;
        if !u.ch.eq_ignore_ascii_case(&expected) {
            return None;
        }
        pos = u.end;
    }
    Some(pos)
}

fn assignment_hit_at(
    text: &str,
    lower: &[u8],
    key_start: usize,
    letters_start: usize,
    open: Option<RawUnit>,
) -> Option<AssignmentHit> {
    for key in CREDENTIAL_KEYS {
        let Some(key_end) = key_letters_end(text, lower, letters_start, key) else {
            continue;
        };
        let mut q = key_end;
        let mut close_quote: Option<RawUnit> = None;
        if let Some(uq) = raw_unit(text, q, true)
            && (uq.ch == '"' || uq.ch == '\'')
            && open.is_none_or(|o| o.ch == uq.ch)
        {
            close_quote = Some(uq);
            q = uq.end;
        }
        q = skip_json_hspace(text, q);
        if !matches!(text.as_bytes().get(q), Some(b'=') | Some(b':')) {
            continue;
        }
        let value_start = skip_json_hspace(text, q + 1);
        let is_auth = matches!(key, "authorization" | "proxy-authorization");
        let plain_quoted_key = open.is_some_and(|o| !o.escaped)
            && open.is_some_and(|o| o.ch == '"')
            && close_quote.is_some_and(|c| !c.escaped && c.ch == '"');
        return Some(AssignmentHit {
            key_start,
            key_end,
            value_start,
            is_auth,
            plain_quoted_key,
        });
    }
    None
}

fn collect_assignment_hits(text: &str) -> Vec<AssignmentHit> {
    let lower = text.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let bytes = text.as_bytes();
    let mut hits = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if let Some(u0) = raw_unit(text, pos, true)
            && (u0.ch == '"' || u0.ch == '\'')
            && let Some(hit) = assignment_hit_at(text, lower_bytes, pos, u0.end, Some(u0))
        {
            pos = hit.key_end;
            hits.push(hit);
            continue;
        }

        let boundary_ok =
            pos == 0 || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_');
        if (bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'\\')
            && boundary_ok
            && let Some(hit) = assignment_hit_at(text, lower_bytes, pos, pos, None)
        {
            pos = hit.key_end;
            hits.push(hit);
            continue;
        }
        pos += 1;
    }
    hits
}

fn redact_assignments(text: &str) -> String {
    let hits = collect_assignment_hits(text);
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut json_state = JsonStringState {
        pos: 0,
        in_json: false,
    };

    for hit in hits {
        if hit.key_start < cursor || hit.value_start < cursor {
            continue;
        }
        let p = hit.value_start;
        let in_json = json_state.state_at(bytes, p);
        let is_auth = hit.is_auth;
        out.push_str(&text[cursor..p]);

        if is_auth && let Some(ph_end) = placeholder_value_end(text, in_json, p) {
            out.push_str(REDACTED_PLACEHOLDER);
            cursor = advance_after_value(text, in_json, p, ph_end);
            continue;
        }

        if let Some(u0) = raw_unit(text, p, in_json) {
            let plain_value_quote = hit.plain_quoted_key && !u0.escaped && u0.ch == '"';
            if (u0.ch == '"' || u0.ch == '\'')
                && (!is_outer_json_quote(in_json, u0) || plain_value_quote)
            {
                if u0.escaped {
                    let (end_q, _) = header_quoted_end(text, in_json, p, true);
                    out.push_str(REDACTED_PLACEHOLDER);
                    cursor = advance_after_value(text, in_json, p, end_q);
                } else {
                    let mut content_pos = u0.end;
                    let close = quoted_close(bytes, content_pos, u0.ch as u8);
                    out.push(u0.ch);
                    if close > content_pos {
                        out.push_str(REDACTED_PLACEHOLDER);
                    }
                    if close < bytes.len() {
                        out.push(u0.ch);
                        content_pos = close + 1;
                    } else {
                        content_pos = close;
                    }
                    cursor = content_pos;
                }
                continue;
            }

            if let Some(end) = auth_value_end(text, in_json, p) {
                out.push_str(REDACTED_PLACEHOLDER);
                cursor = advance_after_value(text, in_json, p, end);
                continue;
            }

            if is_auth {
                let end = fail_closed_tail_end(text, in_json, p);
                out.push_str(REDACTED_PLACEHOLDER);
                cursor = advance_after_value(text, in_json, p, end);
                continue;
            }

            let end_u = scan_unquoted_clean(text, in_json, p, false, true).0;
            if end_u > p {
                out.push_str(REDACTED_PLACEHOLDER);
            }
            cursor = advance_after_value(text, in_json, p, end_u);
            continue;
        }

        cursor = advance_after_value(text, in_json, p, p);
    }
    out.push_str(&text[cursor..]);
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

    #[test]
    fn escaped_json_horizontal_whitespace_all_schemes_quoted_and_structured() {
        let probe = r#"{"ctx":"Authorization:\tBearer\t\"tabQuotedSecret words\"","keep":42}"#;
        assert_eq!(
            redact_text(probe, &[], 8192),
            r#"{"ctx":"Authorization:\t<redacted>","keep":42}"#
        );

        let schemes = [
            "Basic",
            "Bearer",
            "Digest",
            "Token",
            "Negotiate",
            "NTLM",
            "AWS4-HMAC-SHA256",
        ];
        let ws_forms = [
            r"\t", r"\u00a0", r"\u00A0", r"\u2003", " ", "\u{00A0}", "\u{2003}",
        ];
        for scheme in schemes {
            for key in ["Authorization", "Proxy-Authorization"] {
                for w in ws_forms {
                    let quoted_val = format!(r#"{scheme}{w}\"qAlphaSecret{w}qBetaSecret\""#);
                    let input = format!(r#"{{"ctx":"{key}:{w}{quoted_val}","keep":42}}"#);
                    assert!(
                        serde_json::from_str::<serde_json::Value>(&input).is_ok(),
                        "fixture: {input}"
                    );
                    let expected = format!(r#"{{"ctx":"{key}:{w}<redacted>","keep":42}}"#);
                    let out = redact_text(&input, &[], 8192);
                    assert_eq!(out, expected, "quoted input: {input}");
                    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                    assert_eq!(v["keep"], serde_json::json!(42));
                    for secret in ["qAlphaSecret", "qBetaSecret", "tabQuotedSecret"] {
                        assert!(!out.contains(secret), "{secret} leaked in {out}");
                    }

                    if scheme == "Digest" || scheme == "AWS4-HMAC-SHA256" {
                        let raw_struct = format!(
                            r#"{scheme}{w}username=\"uEscAlphaSecret\",{w}response=\"rEscBetaSecret\""#
                        );
                        let s_input = format!(r#"{{"ctx":"{key}:{w}{raw_struct}","keep":42}}"#);
                        assert!(serde_json::from_str::<serde_json::Value>(&s_input).is_ok());
                        let s_expected = format!(r#"{{"ctx":"{key}:{w}<redacted>","keep":42}}"#);
                        let s_out = redact_text(&s_input, &[], 8192);
                        assert_eq!(s_out, s_expected, "structured input: {s_input}");
                        assert!(
                            !s_out.contains("uEscAlphaSecret") && !s_out.contains("rEscBetaSecret")
                        );
                        let sv: serde_json::Value = serde_json::from_str(&s_out).unwrap();
                        assert_eq!(sv["keep"], serde_json::json!(42));
                    }
                }
            }
        }
    }

    #[test]
    fn glued_quotes_inner_quote_tails_and_wide_adversarial_matrix() {
        let p1 =
            r#"{"ctx":"Authorization: Bearer \"firstSecret\"glued\"secondSecret tail","keep":42}"#;
        let o1 = redact_text(p1, &[], 8192);
        let v1: serde_json::Value = serde_json::from_str(&o1).unwrap();
        assert_eq!(v1["keep"], serde_json::json!(42));
        for bad in ["firstSecret", "secondSecret", "glued"] {
            assert!(!o1.contains(bad), "{bad} in {o1}");
        }

        assert_eq!(
            redact_text(
                r#"Authorization: Digest username="alice", response=deadbeef, malformed"secondSecret"#,
                &[],
                8192
            ),
            "Authorization: <redacted>"
        );
        assert_eq!(
            redact_text(
                r#"Proxy-Authorization: AWS4-HMAC-SHA256 Credential=akSec/1, Signature=sgSec, malformed"secondAwsSecret"#,
                &[],
                8192
            ),
            "Proxy-Authorization: <redacted>"
        );

        let schemes = [
            "Basic",
            "Bearer",
            "Digest",
            "Token",
            "Negotiate",
            "NTLM",
            "AWS4-HMAC-SHA256",
        ];
        let mut checked = 0usize;
        for scheme in schemes {
            for key in ["Authorization", "Proxy-Authorization"] {
                for n in 0..=3usize {
                    let odd_esc = format!("{}{}", "\\".repeat(2 * n + 1), '"');
                    let shapes = [
                        format!("{key}: {scheme} \"AlphaCred{odd_esc}BetaCred words\""),
                        format!(
                            "{key}: {scheme} username=\"AlphaCred\", response=\"BetaCred\", extra=DeltaCred"
                        ),
                        format!("{key}: {scheme} \"AlphaCred\"gluedBetaCred\"DeltaCred"),
                        format!(
                            "{key}: {scheme} \"AlphaCred\", response=\"BetaCred\", malformed\"DeltaCred"
                        ),
                        format!("{key}: {scheme} \"AlphaCred\", malformedDeltaCred"),
                        format!("{key}: {scheme} AlphaCredOpaque"),
                    ];
                    for header in shapes {
                        let forbidden = [
                            "AlphaCred",
                            "BetaCred",
                            "DeltaCred",
                            "glued",
                            "malformed",
                            "username",
                            "response",
                            "Signature",
                        ];
                        for (input, is_json) in [
                            (format!("log {header} end"), false),
                            (
                                format!(
                                    "{{\"ctx\":{},\"keep\":42}}",
                                    serde_json::to_string(&header).unwrap()
                                ),
                                true,
                            ),
                        ] {
                            for known in [false, true] {
                                let secrets: &[&str] = if known { &["AlphaCred"] } else { &[] };
                                let out = redact_text(&input, secrets, 8192);
                                for bad in forbidden {
                                    assert!(
                                        !out.contains(bad),
                                        "{bad} leaked (json={is_json}, known={known}) in {input} -> {out}"
                                    );
                                }
                                if is_json {
                                    let v: serde_json::Value = serde_json::from_str(&out)
                                        .unwrap_or_else(|e| panic!("invalid JSON {out}: {e}"));
                                    assert_eq!(v["keep"], serde_json::json!(42));
                                    let again = redact_text(&out, secrets, 8192);
                                    assert_eq!(
                                        again, out,
                                        "non-idempotent second redaction: {out}"
                                    );
                                }
                                checked += 1;
                            }
                        }
                    }
                }

                for newline in ["\n", "\r\n"] {
                    let plain = format!(
                        "{key}: {scheme} \"LineAlphaSecret words\"{newline}NextLineField=keepMe"
                    );
                    let out = redact_text(&plain, &[], 8192);
                    assert!(
                        out.contains(newline) && out.contains("NextLineField=keepMe"),
                        "{out:?}"
                    );
                    assert!(!out.contains("LineAlphaSecret"));

                    let raw_input = format!(
                        r#"{{"ctx":"{key}: {scheme} \"RawEscLineAlphaSecret words\"{esc_nl}NextLineField=keepMe","keep":42}}"#,
                        esc_nl = if newline == "\n" { r"\n" } else { r"\r\n" }
                    );
                    let raw_out = redact_text(&raw_input, &[], 8192);
                    let rv: serde_json::Value = serde_json::from_str(&raw_out)
                        .unwrap_or_else(|e| panic!("escaped newline JSON broken: {raw_out}: {e}"));
                    assert_eq!(rv["keep"], serde_json::json!(42));
                    assert!(
                        rv["ctx"]
                            .as_str()
                            .unwrap_or("")
                            .contains("NextLineField=keepMe")
                    );
                    assert!(!raw_out.contains("RawEscLineAlphaSecret"));
                }
            }
        }
        assert!(checked >= 700, "matrix cases only {checked}");

        let indep = redact_text(
            r#"Authorization: Digest username="alice", response="deadbeef" status=200"#,
            &[],
            8192,
        );
        assert_eq!(indep, "Authorization: <redacted> status=200");
    }

    fn all_seven_schemes() -> [&'static str; 7] {
        [
            "Basic",
            "Bearer",
            "Digest",
            "Token",
            "Negotiate",
            "NTLM",
            "AWS4-HMAC-SHA256",
        ]
    }

    fn unicode_escape_ascii(s: &str, idx: usize) -> String {
        let mut out = String::new();
        for (i, ch) in s.chars().enumerate() {
            if i == idx {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            } else {
                out.push(ch);
            }
        }
        out
    }

    #[test]
    fn nested_multi_layer_json_and_fail_closed_suspicious_openings() {
        let exact =
            r#"{"ctx":"Authorization: Bearer \\\"NestedAlpha NestedBeta words\\\"","keep":42}"#;
        let out = redact_text(exact, &[], 8192);
        assert_eq!(out, r#"{"ctx":"Authorization: <redacted>","keep":42}"#);
        assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());

        for scheme in all_seven_schemes() {
            for key in ["Authorization", "Proxy-Authorization"] {
                for structured in [false, true] {
                    let header = if structured
                        && (scheme == "Digest" || scheme == "AWS4-HMAC-SHA256")
                    {
                        format!(
                            "{key}: {scheme} username=\"NestUserAlphaSec\", response=\"NestRespBetaSec\""
                        )
                    } else {
                        format!("{key}: {scheme} \"NestAlphaSec NestedBetaSec words\"")
                    };
                    let mut doc = serde_json::to_string(&header).unwrap();
                    for depth in 1..=4usize {
                        doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                        let out = redact_text(&doc, &[], 16384);
                        for bad in [
                            "NestAlphaSec",
                            "NestBetaSec",
                            "NestUserAlphaSec",
                            "NestRespBetaSec",
                        ] {
                            assert!(!out.contains(bad), "depth {depth} leaked {bad}: {out}");
                        }
                        let v: serde_json::Value = serde_json::from_str(&out)
                            .unwrap_or_else(|e| panic!("depth {depth} invalid JSON {out}: {e}"));
                        assert_eq!(v["keep"], serde_json::json!(42));
                        let again = redact_text(&out, &[], 16384);
                        assert_eq!(again, out, "depth {depth} non-idempotent");
                    }
                }
            }
        }
    }

    #[test]
    fn standalone_bearer_escaped_whitespace_and_spelling() {
        for w in [
            r"\t", r"\u00a0", r"\u00A0", r"\u2003", "\u{00A0}", "\u{2003}", " ",
        ] {
            let input =
                format!(r#"{{"ctx":"prefix Bearer{w}StandaloneEscapedSecret suffix","keep":42}}"#);
            assert!(serde_json::from_str::<serde_json::Value>(&input).is_ok());
            let out = redact_text(&input, &[], 8192);
            assert!(!out.contains("StandaloneEscapedSecret"), "{out}");
            assert!(out.contains("suffix"), "suffix lost: {out}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["keep"], serde_json::json!(42));
            assert_eq!(redact_text(&out, &[], 8192), out);
        }

        for spelling in [
            unicode_escape_ascii("Bearer", 2),
            "BEARER".to_string(),
            "bearer".to_string(),
            unicode_escape_ascii("Bearer", 5),
        ] {
            let input = format!(
                r#"{{"ctx":"log {spelling}\u00a0StandAloneEscLetterSec tailKeep","keep":42}}"#
            );
            let out = redact_text(&input, &[], 8192);
            assert!(!out.contains("StandAloneEscLetterSec"), "{out}");
            assert!(out.contains("tailKeep") && out.contains("keep"), "{out}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["keep"], serde_json::json!(42));
        }

        let plain = redact_text("log Bearer\tPlainTabBearerSec tailKeep", &[], 8192);
        assert_eq!(plain, "log Bearer\t<redacted> tailKeep");
    }

    #[test]
    fn unicode_escaped_scheme_spellings_all_schemes_and_fail_closed_unknown() {
        let exact = r#"{"ctx":"Authorization: Be\u0061rer EscapedSchemeSecret","keep":42}"#;
        assert_eq!(
            redact_text(exact, &[], 8192),
            r#"{"ctx":"Authorization: <redacted>","keep":42}"#
        );

        for scheme in all_seven_schemes() {
            for key in ["Authorization", "Proxy-Authorization"] {
                for idx in 0..scheme.chars().count() {
                    let sp = unicode_escape_ascii(scheme, idx);
                    for spelling in [sp.clone(), sp.to_uppercase()] {
                        let header = format!("{key}: {spelling} EscapedSchemePayloadSecret99");
                        let input = format!(
                            "{{\"ctx\":{},\"keep\":42}}",
                            serde_json::to_string(&header).unwrap()
                        );
                        let out = redact_text(&input, &[], 8192);
                        assert!(
                            !out.contains("EscapedSchemePayloadSecret99"),
                            "{header} leaked: {out}"
                        );
                        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                        assert_eq!(v["keep"], serde_json::json!(42));
                    }
                    // Raw \u escape form in raw JSON string (not JSON re-escaped backslash):
                    let raw_input =
                        format!(r#"{{"ctx":"{key}: {sp} EscapedRawSchemeSecret88","keep":42}}"#);
                    let raw_out = redact_text(&raw_input, &[], 8192);
                    assert!(
                        !raw_out.contains("EscapedRawSchemeSecret88"),
                        "{raw_input} -> {raw_out}"
                    );
                    let rv: serde_json::Value = serde_json::from_str(&raw_out).unwrap();
                    assert_eq!(rv["keep"], serde_json::json!(42));
                }

                let bad_scheme =
                    format!(r#"{{"ctx":"{key}: Be\tarer SuspiciousSchemeSecret77","keep":42}}"#);
                let bad_out = redact_text(&bad_scheme, &[], 8192);
                assert!(!bad_out.contains("SuspiciousSchemeSecret77"), "{bad_out}");
                let bv: serde_json::Value = serde_json::from_str(&bad_out).unwrap();
                assert_eq!(bv["keep"], serde_json::json!(42));
            }
        }
    }

    #[test]
    fn round7_nested_standalone_depth_2_to_6_no_token_and_idempotence() {
        let schemes_ws = [
            (r"\t", '\t'),
            (r"\u00a0", '\u{00A0}'),
            (r"\u2003", '\u{2003}'),
        ];
        for (w_esc, _w_char) in schemes_ws {
            for sp in ["Bearer", r"Be\u0061rer"] {
                for quoted in [false, true] {
                    let secret_core = if quoted {
                        r#"\"NestStandAlpha wordsBeta\""#
                    } else {
                        "NestStandAlphaPlain"
                    };
                    let doc1 = format!(
                        r#"{{"ctx":"prefix {sp}{w_esc}{secret_core} suffixKeep","keep":42}}"#
                    );
                    assert!(serde_json::from_str::<serde_json::Value>(&doc1).is_ok());
                    let mut doc = doc1;
                    for depth in 1..=6usize {
                        if depth > 1 {
                            doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                        }
                        let out = redact_text(&doc, &[], 32768);
                        assert!(
                            !out.contains("NestStandAlpha"),
                            "depth {depth} leaked token: {out}"
                        );
                        assert!(
                            !out.contains("wordsBeta"),
                            "depth {depth} leaked quoted tail: {out}"
                        );
                        assert!(
                            out.contains("suffixKeep"),
                            "depth {depth} lost suffix: {out}"
                        );
                        let v: serde_json::Value = serde_json::from_str(&out)
                            .unwrap_or_else(|e| panic!("depth {depth} bad JSON {out}: {e}"));
                        assert_eq!(v["keep"], serde_json::json!(42));
                        assert_eq!(
                            redact_text(&out, &[], 32768),
                            out,
                            "depth {depth} non-idempotent"
                        );
                    }
                }
            }
        }

        for plain in [
            "trailing Bearer ",
            "trailing Bearer\t",
            "trailing Bearer\u{00A0}",
            "trailing Bearer\u{2003}",
            r"trailing Be\u0061rer ",
            r"trailing Be\u0061rer\u00a0",
        ] {
            assert_eq!(
                redact_text(plain, &[], 8192),
                plain,
                "plain tokenless changed"
            );
        }

        for sp in ["Bearer", r"Be\u0061rer"] {
            for w_esc in [" ", r"\t", r"\u00a0", r"\u2003"] {
                let doc1 = format!(r#"{{"ctx":"trailing {sp}{w_esc}","keep":42}}"#);
                assert!(serde_json::from_str::<serde_json::Value>(&doc1).is_ok());
                let mut doc = doc1;
                for depth in 1..=6usize {
                    if depth > 1 {
                        doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                    }
                    let out = redact_text(&doc, &[], 16384);
                    assert_eq!(out, doc, "tokenless depth {depth} altered input");
                    assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
                }
            }
        }

        let exact_no_tok = r#"{"ctx":"trailing Bearer ","keep":42}"#;
        assert_eq!(redact_text(exact_no_tok, &[], 8192), exact_no_tok);
        let exact_nested = r#"{"ctx":"{\"ctx\":\"prefix Bearer\\tStandaloneNestedTabSecret suffix\",\"keep\":42}","keep":42}"#;
        let out_nested = redact_text(exact_nested, &[], 16384);
        assert!(!out_nested.contains("StandaloneNestedTabSecret"));
        assert!(out_nested.contains("suffix"));
        assert!(serde_json::from_str::<serde_json::Value>(&out_nested).is_ok());

        for scheme in all_seven_schemes() {
            for key in ["Authorization", "Proxy-Authorization"] {
                for tail in [" status=200 tailKeep", " keepField=42", " tailKeep", ""] {
                    let input = format!("{key}: {scheme} OpaqueCredSecretXYZ{tail}");
                    let once = redact_text(&input, &[], 8192);
                    assert!(!once.contains("OpaqueCredSecretXYZ"), "{once}");
                    assert_eq!(
                        redact_text(&once, &[], 8192),
                        once,
                        "twice mismatch: {input}"
                    );
                    assert_eq!(
                        redact_text(&once, &[], 8192),
                        redact_text(&redact_text(&once, &[], 8192), &[], 8192)
                    );
                    if tail.contains("status")
                        || tail.contains("keepField")
                        || tail.contains("tailKeep")
                    {
                        for field in ["status=200", "keepField=42", "tailKeep"] {
                            if tail.contains(field) {
                                assert!(once.contains(field), "{field} lost in {once}");
                            }
                        }
                    }
                }

                let json_input = format!(
                    "{{\"ctx\":{},\"keep\":42}}",
                    serde_json::to_string(&format!(
                        "{key}: {scheme} JsonCredSecret status=200 tailKeep"
                    ))
                    .unwrap()
                );
                let j_once = redact_text(&json_input, &[], 8192);
                assert!(
                    !j_once.contains("JsonCredSecret")
                        && j_once.contains("status=200")
                        && j_once.contains("tailKeep")
                );
                assert_eq!(redact_text(&j_once, &[], 8192), j_once);
                assert!(serde_json::from_str::<serde_json::Value>(&j_once).is_ok());
            }
        }

        let st1 = redact_text("prefix Bearer StandaloneIdemSecret suffix", &[], 8192);
        assert_eq!(redact_text(&st1, &[], 8192), st1);
        assert!(!st1.contains("StandaloneIdemSecret"));

        for bypass in [
            "Authorization: <redacted> Bearer fakeBypassBearerSec status=200",
            r#"Authorization: <redacted> "fakeBypassQuotedSec words" status=200"#,
            r#"Authorization: <redacted> \"fakeBypassEscSec words\" status=200"#,
        ] {
            let out = redact_text(bypass, &[], 8192);
            assert!(
                !out.contains("fakeBypass"),
                "placeholder bypass leaked: {out}"
            );
            assert!(out.contains("<redacted>"), "{out}");
        }
    }

    #[test]
    fn round8_window_boundaries_long_tokens_and_long_whitespace_no_leak() {
        let reviewer = format!("Bearer {}R7TailSecret", "A".repeat(16377));
        let r_out = redact_text(&reviewer, &[], 32768);
        assert!(!r_out.contains("R7TailSecret"), "{r_out}");
        let r_log = redact_log_line(&reviewer, &[]);
        assert!(
            !r_log.contains("R7TailSecret"),
            "redact_log_line leaked: {r_log}"
        );
        assert!(!r_log.contains("R7Tail"), "marker prefix leaked: {r_log}");

        for pad in [16370usize, 16377, 16383, 16384, 16385, 20000, 40000] {
            let tok = format!("{}MARKER_TAIL_SECRET_99", "B".repeat(pad));
            let plain = format!("Bearer {tok} suffixAfterLong");
            let p_out = redact_text(&plain, &[], 100_000);
            assert!(
                !p_out.contains("MARKER_TAIL_SECRET_99")
                    && !p_out.contains("B".repeat(200).as_str()),
                "{pad} plain leaked tail"
            );
            assert!(
                p_out.contains("suffixAfterLong"),
                "{pad} lost independent suffix"
            );

            let j_input = format!(
                "{{\"ctx\":\"Bearer {}MARKER_TAIL_SECRET_99 suffixAfterLong\",\"keep\":42}}",
                "B".repeat(pad)
            );
            let j_out = redact_text(&j_input, &[], 100_000);
            assert!(
                !j_out.contains("MARKER_TAIL_SECRET_99"),
                "{pad} JSON leaked marker"
            );
            let v: serde_json::Value = serde_json::from_str(&j_out).unwrap();
            assert_eq!(v["keep"], serde_json::json!(42));
            assert!(v["ctx"].as_str().unwrap_or("").contains("suffixAfterLong"));

            let header = format!("Bearer {}MARKER_TAIL_SECRET_99 suffixKeep", "B".repeat(pad));
            let mut nested = serde_json::to_string(&header).unwrap();
            for _depth in 2..=4usize {
                nested = serde_json::json!({"ctx": nested, "keep": 42}).to_string();
            }
            let n_out = redact_text(&nested, &[], 100_000);
            assert!(
                !n_out.contains("MARKER_TAIL_SECRET_99"),
                "nested depth 4 pad {pad} leaked"
            );
            assert!(n_out.contains("suffixKeep"), "nested suffix lost: {n_out}");
            let nv: serde_json::Value = serde_json::from_str(&n_out).unwrap();
            assert_eq!(nv["keep"], serde_json::json!(42));
        }

        for ws_pad in [16383usize, 16384, 16385, 20000] {
            let ws_long = format!(
                "{{\"ctx\":\"Bearer{}AfterLongWsSecret tailKeep\",\"keep\":42}}",
                " ".repeat(ws_pad)
            );
            let ws_out = redact_text(&ws_long, &[], 100_000);
            assert!(
                !ws_out.contains("AfterLongWsSecret"),
                "long ws leaked: {ws_out}"
            );
            assert!(ws_out.contains("tailKeep"));
            assert!(serde_json::from_str::<serde_json::Value>(&ws_out).is_ok());

            let long_tab = format!(
                "{{\"ctx\":\"Bearer{}AfterLongTabSecret\",\"keep\":42}}",
                r"\t".repeat(ws_pad / 2 + 1)
            );
            let tab_out = redact_text(&long_tab, &[], 100_000);
            assert!(
                !tab_out.contains("AfterLongTabSecret"),
                "long escaped tab leaked"
            );
            assert!(serde_json::from_str::<serde_json::Value>(&tab_out).is_ok());
        }
    }

    #[test]
    fn round8_nested_tokenless_exact_quote_depth_2_to_6_unchanged() {
        let reviewer = r#"{"ctx":"{\"ctx\":\"trailing Bearer \\\"\",\"keep\":42}","keep":42}"#;
        assert_eq!(redact_text(reviewer, &[], 8192), reviewer);
        assert!(serde_json::from_str::<serde_json::Value>(reviewer).is_ok());

        for doc1 in [
            r#"{"ctx":"trailing Bearer \"","keep":42}"#,
            r#"{"ctx":"trailing Be\u0061rer \u00a0\"","keep":42}"#,
            r#"{"ctx":"trailing Bearer \t\"","keep":42}"#,
            r#"{"ctx":"trailing Bearer \u2003\"","keep":42}"#,
        ] {
            assert!(serde_json::from_str::<serde_json::Value>(doc1).is_ok());
            let mut doc = doc1.to_string();
            for depth in 1..=6usize {
                if depth > 1 {
                    doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                }
                let out = redact_text(&doc, &[], 16384);
                assert_eq!(out, doc, "tokenless escaped quote altered at depth {depth}");
                assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
            }
        }

        for secret in ["OneWordSecret99", "\"QuotedWordsSecret99 extra\""] {
            let doc1 = format!(
                "{{\"ctx\":{},\"keep\":42}}",
                serde_json::to_string(&format!("real Bearer {secret}")).unwrap()
            );
            let mut doc = doc1.to_string();
            for depth in 1..=6usize {
                if depth > 1 {
                    doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                }
                let out = redact_text(&doc, &[], 16384);
                assert!(
                    !out.contains("OneWordSecret99") && !out.contains("QuotedWordsSecret99"),
                    "real credential not redacted at depth {depth}: {out}"
                );
                assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
            }
        }
    }

    #[test]
    fn round9_escaped_initial_bearer_spellings_and_nested_idempotency() {
        for (input, secret) in [
            (
                r#"{"ctx":"prefix \u0062earer FirstEscBearerSecret suffixKeep","keep":42}"#,
                "FirstEscBearerSecret",
            ),
            (
                r#"{"ctx":"prefix \u0042earer FirstEscUpperBearerSecret suffixKeep","keep":42}"#,
                "FirstEscUpperBearerSecret",
            ),
            (
                r#"{"ctx":"prefix \u0062\u0065\u0061\u0072\u0065\u0072 AllEscBearerSecret suffixKeep","keep":42}"#,
                "AllEscBearerSecret",
            ),
        ] {
            let out = redact_text(input, &[], 8192);
            assert!(!out.contains(secret), "{input} -> {out}");
            assert!(out.contains("suffixKeep"), "{out}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["keep"], serde_json::json!(42));
        }

        let spellings = [
            r"\u0062earer",
            r"\u0042earer",
            r"\u0062\u0065\u0061\u0072\u0065\u0072",
            r"b\u0065arer",
            r"\u0062e\u0061rer",
            "bearer",
        ];
        for sp in spellings {
            for w in [r"\t", r"\u00a0", r"\u2003"] {
                for tok in [
                    "EscInitPlainSecret99",
                    r#"\"EscInitQuotedAlpha99 wordsBeta99\""#,
                ] {
                    let inner = format!(r#"{{"ctx":"log {sp}{w}{tok} suffixKeep","keep":42}}"#);
                    let mut doc = inner;
                    for depth in 1..=6usize {
                        doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                        let out = redact_text(&doc, &[], 32768);
                        assert!(
                            !out.contains("EscInitPlainSecret99"),
                            "depth {depth} sp {sp} leak: {out}"
                        );
                        assert!(
                            !out.contains("EscInitQuotedAlpha99") && !out.contains("wordsBeta99"),
                            "depth {depth} quoted leak: {out}"
                        );
                        assert!(
                            out.contains("suffixKeep"),
                            "depth {depth} lost suffix: {out}"
                        );
                        let v: serde_json::Value = serde_json::from_str(&out)
                            .unwrap_or_else(|e| panic!("depth {depth} bad JSON {out}: {e}"));
                        assert_eq!(v["keep"], serde_json::json!(42));
                    }
                }
            }
        }

        for sp in [r"\u0062earer", r"\u0042earer"] {
            for w in [" ", r"\t", r"\u00a0", r"\u2003"] {
                let doc1 = format!(r#"{{"ctx":"trailing {sp}{w}","keep":42}}"#);
                assert!(serde_json::from_str::<serde_json::Value>(&doc1).is_ok());
                let mut doc = doc1;
                for depth in 1..=6usize {
                    if depth > 1 {
                        doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                    }
                    let out = redact_text(&doc, &[], 16384);
                    assert_eq!(
                        out, doc,
                        "tokenless escaped-initial altered at depth {depth}"
                    );
                    assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
                }
            }
        }

        for raw_unit_text in [r"\u0062 ", r"\\u0062 ", r"\u0042be", r"\u0062,next"] {
            let input = format!(r#"{{"ctx":"{}","keep":42}}"#, raw_unit_text.repeat(8_000));
            let out = redact_text(&input, &[], input.len() + 64);
            assert_eq!(
                out, input,
                "non-matching escaped-b unit altered: {raw_unit_text}"
            );
        }
    }

    #[test]
    fn round10_unicode_backslash_and_128_run_supported_boundaries() {
        for (input, secret) in [
            (
                r#"{"ctx":"prefix \u005cu0062earer UnicodeSlashSecret suffixKeep","keep":42}"#,
                "UnicodeSlashSecret",
            ),
            (
                r#"{"ctx":"prefix \u005Cu0062earer UpperUnicodeSlashSecret suffixKeep","keep":42}"#,
                "UpperUnicodeSlashSecret",
            ),
            (
                r#"{"ctx":"prefix \u005C\u0042earer MixedUnicodeSlashBearerSecret suffixKeep","keep":42}"#,
                "MixedUnicodeSlashBearerSecret",
            ),
        ] {
            let out = redact_text(input, &[], 8192);
            assert!(!out.contains(secret), "{input} leaked {secret}: {out}");
            assert!(out.contains("suffixKeep"), "{out}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["keep"], serde_json::json!(42));
            assert_eq!(redact_text(&out, &[], 8192), out);
        }

        for doc1 in [
            r#"{"ctx":"log \u005cu0062earer UnicodeChainSecretA words suffixKeep","keep":42}"#,
            r#"{"ctx":"log \u005c\u00750062earer UnicodeChainSecretB words suffixKeep","keep":42}"#,
        ] {
            let out1 = redact_text(doc1, &[], 8192);
            for bad in ["UnicodeChainSecretA", "UnicodeChainSecretB"] {
                assert!(!out1.contains(bad), "chain leaked {bad}: {out1}");
            }
            assert!(out1.contains("suffixKeep"));
            assert!(serde_json::from_str::<serde_json::Value>(&out1).is_ok());
        }

        // Exact 7 JSON wraps (8 decoding layers incl base JSON) around a \u0062-escaped Bearer header (128 raw backslashes before 'u'):
        // base inner string content holds literal characters backslash + u0062... then wrap 8 JSON encodings:
        for base in [
            "prefix \\u0062earer\\tLayerEightSecretToken suffixKeep",
            "prefix \\u0062earer\\t\"LayerEightQuotedSecret words\" suffixKeep",
        ] {
            let mut enc = base.to_string();
            for _ in 0..7 {
                enc = serde_json::to_string(&enc).unwrap();
            }
            // Verify raw backslash count right before 'u0062' equals 128:
            let u_rel = enc.find("u0062").expect("u0062 substring present");
            let bs_count = enc[..u_rel]
                .chars()
                .rev()
                .take_while(|c| *c == '\\')
                .count();
            assert_eq!(bs_count, 128, "expected 128 backslashes, got {bs_count}");
            let input = format!("{{\"ctx\":{enc},\"keep\":42}}");
            let out = redact_text(&input, &[], 2_000_000);
            assert!(
                !out.contains("LayerEightSecretToken") && !out.contains("LayerEightQuotedSecret"),
                "8-layer leaked: {out}"
            );
            assert!(
                !out.contains("words") || out.contains("suffixKeep"),
                "tail lost"
            );
            let v: serde_json::Value =
                serde_json::from_str(&out).unwrap_or_else(|e| panic!("bad outer JSON: {e}"));
            assert_eq!(v["keep"], serde_json::json!(42));
            assert!(
                v["ctx"].as_str().unwrap_or("").contains("suffixKeep"),
                "suffix lost"
            );
        }

        // Tokenless corresponding forms byte-for-byte unchanged across supported depths:
        for base in ["trailing \\u0062earer\\u00a0", "trailing \\u0062earer "] {
            let mut enc = serde_json::to_string(base).unwrap();
            for layer in 1..=7usize {
                if layer > 1 {
                    enc = serde_json::to_string(&enc).unwrap();
                }
                let input = format!("{{\"ctx\":{enc},\"keep\":42}}");
                let out = redact_text(&input, &[], 2_000_000);
                assert_eq!(out, input, "tokenless changed at layer {layer}");
                serde_json::from_str::<serde_json::Value>(&out).unwrap_or_else(|e| {
                    panic!(
                        "layer {layer} bad JSON: {e} in={} out={}",
                        input.len(),
                        out.len()
                    )
                });
            }
        }
    }

    #[test]
    fn round10_invalid_and_incomplete_escapes_safe_and_redacted() {
        for input in [
            r#"{"ctx":"prefix \u0062earer \\u00zzInvalidEscSecret suffixKeep","keep":42}"#,
            r#"{"ctx":"prefix \u0062earer \\u00IncompleteEscSecret suffixKeep","keep":42}"#,
            r#"{"ctx":"prefix Bearer trailingBackslash\\","keep":42}"#,
            r#"{"ctx":"prefix \u005cu0062earer \\u123UnterminatedEscSec","keep":42}"#,
        ] {
            assert!(
                serde_json::from_str::<serde_json::Value>(input).is_ok(),
                "fixture: {input}"
            );
            let out = redact_text(input, &[], 16384);
            assert!(
                serde_json::from_str::<serde_json::Value>(&out).is_ok(),
                "invalid output JSON: {out}"
            );
            for bad in [
                "InvalidEscSecret",
                "IncompleteEscSecret",
                "UnterminatedEscSec",
            ] {
                assert!(!out.contains(bad), "{bad} leaked in {out}");
            }
        }

        let run300 = "\\".repeat(300);
        let inner = format!("prefix {run300}u0062earer DeepBeyondSecretToken");
        let input = format!(
            "{{\"ctx\":{},\"keep\":42}}",
            serde_json::to_string(&inner).unwrap()
        );
        let out = redact_text(&input, &[], 100_000);
        assert!(
            !out.contains("DeepBeyondSecretToken"),
            "beyond-depth token leaked: {out}"
        );
        assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
    }

    #[test]
    fn nested_json_credential_objects_and_escaped_keys_redact_completely() {
        let literal = r#"{"msg":"{"authorization":"Basic dXNlcjpwYXNz","password":"hunter2","uuid":"550e8400-e29b-41d4-a716-446655440000"}"}"#;
        let out = redact_text(literal, &[], 8192);
        for secret in [
            "Basic",
            "dXNlcjpwYXNz",
            "hunter2",
            "550e8400-e29b-41d4-a716-446655440000",
        ] {
            assert!(
                !out.contains(secret),
                "literal nested leaked {secret}: {out}"
            );
        }
        assert_eq!(out.matches(REDACTED_PLACEHOLDER).count(), 3, "{out}");

        let inner = r#"{"authorization":"Basic dXNlcjpwYXNz","password":"hunter2","uuid":"550e8400-e29b-41d4-a716-446655440000"}"#;
        let outer = serde_json::json!({"msg": inner, "keep": 42}).to_string();
        let out_outer = redact_text(&outer, &[], 8192);
        for secret in [
            "Basic",
            "dXNlcjpwYXNz",
            "hunter2",
            "550e8400-e29b-41d4-a716-446655440000",
        ] {
            assert!(
                !out_outer.contains(secret),
                "outer nested leaked {secret}: {out_outer}"
            );
        }
        let parsed: serde_json::Value = serde_json::from_str(&out_outer).unwrap();
        assert_eq!(parsed["keep"], serde_json::json!(42));

        for key in [r#"\u0070assword"#, r#"\u0077ord"#] {
            let input = if key == r#"\u0077ord"# {
                format!(r#"{{"pass{key}":"hunter2","keep":42}}"#)
            } else {
                format!(r#"{{"{key}":"hunter2","keep":42}}"#)
            };
            let clean = redact_text(&input, &[], 8192);
            assert!(!clean.contains("hunter2"), "{input} -> {clean}");
            let v: serde_json::Value = serde_json::from_str(&clean).unwrap();
            assert_eq!(v["keep"], serde_json::json!(42));
        }

        let inner_ws = "{\t\"password\" \t:\t\"hunter2\" ,\t\"token\"\u{00A0}: \"tokSecret99\"\t}";
        let outer_ws = serde_json::json!({"msg": inner_ws, "keep": 7}).to_string();
        let out_ws = redact_text(&outer_ws, &[], 8192);
        for secret in ["hunter2", "tokSecret99"] {
            assert!(
                !out_ws.contains(secret),
                "ws nested leaked {secret}: {out_ws}"
            );
        }
        assert!(serde_json::from_str::<serde_json::Value>(&out_ws).is_ok());
    }

    #[test]
    fn assignment_redaction_is_linear_on_high_frequency_single_line() {
        use std::time::{Duration, Instant};

        let input = "pwd=1  ".repeat(16_000);
        assert!(input.len() >= 100 * 1024);
        let expected = "pwd=<redacted>  ".repeat(16_000);

        let start = Instant::now();
        let out = redact_text(&input, &[], expected.len() + 1024);
        let elapsed = start.elapsed();

        assert!(
            out == expected,
            "assignment output mismatch at first difference: {:?}",
            out.bytes().zip(expected.bytes()).position(|(a, b)| a != b)
        );
        assert!(!out.contains("pwd=1"));
        assert_eq!(out.matches(REDACTED_PLACEHOLDER).count(), 16_000);
        assert!(
            elapsed < Duration::from_millis(1500),
            "16k single-line assignments took {elapsed:?} (expected linear <1.5s)"
        );
    }

    #[test]
    fn round10_nonmatch_encoded_backslash_loads_unchanged() {
        for raw_unit_text in [r"\u005c ", r"\u005cabc", r"\u005cu005c", r"\u0062\u005c "] {
            let inner = format!("prefix {}", raw_unit_text.repeat(4_000));
            let input = serde_json::json!({"ctx": inner, "keep": 42}).to_string();
            let out = redact_text(&input, &[], input.len() * 2 + 64);
            assert_eq!(
                out, input,
                "non-matching encoded backslash load altered: {raw_unit_text}"
            );
        }
    }
}
