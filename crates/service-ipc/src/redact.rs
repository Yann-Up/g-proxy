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
#[path = "redact_tests.rs"]
mod tests;
