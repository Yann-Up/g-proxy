use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::link_parse::decode_base64_flexible;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UserInfo {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

impl UserInfo {
    pub fn is_total_unknown(&self) -> bool {
        self.total == 0
    }

    pub fn expire_unix_timestamp(&self) -> Option<i64> {
        if self.expire == 0 {
            None
        } else {
            i64::try_from(self.expire).ok()
        }
    }

    pub fn used_bytes(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubscriptionMetadata {
    pub userinfo: Option<UserInfo>,
    pub update_interval_hours: Option<u64>,
    pub title: Option<String>,
    pub filename: Option<String>,
}

impl SubscriptionMetadata {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        Self::from_lookup(|name| headers.get(name).and_then(|v| v.to_str().ok()))
    }

    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut collected: Vec<(String, String)> = Vec::new();
        for (k, v) in pairs {
            collected.push((k.as_ref().to_ascii_lowercase(), v.as_ref().to_string()));
        }
        Self::from_lookup(|name| {
            collected
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        })
    }

    fn from_lookup<'a, F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<&'a str>,
    {
        let userinfo = lookup("subscription-userinfo").and_then(parse_userinfo);
        let update_interval_hours = lookup("profile-update-interval")
            .map(str::trim)
            .and_then(|s| s.parse::<u64>().ok());
        let title = lookup("profile-title").and_then(parse_profile_title);
        let filename = lookup("content-disposition").and_then(parse_content_disposition_filename);
        Self {
            userinfo,
            update_interval_hours,
            title,
            filename,
        }
    }

    pub fn preferred_name(&self) -> Option<&str> {
        self.title.as_deref().or(self.filename.as_deref())
    }
}

fn parse_userinfo(raw: &str) -> Option<UserInfo> {
    let mut info = UserInfo::default();
    let mut found = false;
    for part in raw.split(';') {
        let Some((key, value)) = part.trim().split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match key.as_str() {
            "upload" | "download" | "total" | "expire" => {
                if let Ok(parsed) = value.parse::<u64>() {
                    match key.as_str() {
                        "upload" => info.upload = parsed,
                        "download" => info.download = parsed,
                        "total" => info.total = parsed,
                        "expire" => info.expire = parsed,
                        _ => {}
                    }
                    found = true;
                }
            }
            _ => {}
        }
    }
    found.then_some(info)
}

pub const MAX_METADATA_TEXT_CHARS: usize = 128;

fn sanitize_metadata_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_METADATA_TEXT_CHARS)
        .collect();
    cleaned.trim().to_string()
}

fn parse_profile_title(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(encoded) = trimmed
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("base64:"))
        .and_then(|_| trimmed.get(7..))
    {
        let bytes = decode_base64_flexible(encoded.trim())?;
        let decoded = String::from_utf8(bytes).ok()?;
        let title = sanitize_metadata_text(&decoded);
        if title.is_empty() { None } else { Some(title) }
    } else {
        let title = sanitize_metadata_text(trimmed);
        if title.is_empty() { None } else { Some(title) }
    }
}

fn parse_content_disposition_filename(raw: &str) -> Option<String> {
    let mut plain_fallback: Option<String> = None;
    for segment in raw.split(';').skip(1) {
        let Some((key, value)) = segment.trim().split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"');
        if key.eq_ignore_ascii_case("filename*") {
            let value = value
                .strip_prefix("UTF-8''")
                .or_else(|| value.strip_prefix("utf-8''"));
            if let Some(encoded) = value {
                let bytes = percent_encoding::percent_decode_str(encoded).collect::<Vec<u8>>();
                if let Ok(name) = String::from_utf8(bytes) {
                    let name = clean_filename(&name);
                    if !name.is_empty() {
                        return Some(name);
                    }
                }
            }
        } else if key.eq_ignore_ascii_case("filename") {
            let name = clean_filename(value);
            if !name.is_empty() {
                plain_fallback = Some(name);
            }
        }
    }
    plain_fallback
}

fn clean_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    sanitize_metadata_text(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use reqwest::header::{HeaderName, HeaderValue};

    #[test]
    fn headers_are_case_insensitive() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("subscription-userinfo"),
            HeaderValue::from_static(
                "upload=1048576; download=20971520; total=107374182400; expire=1735689600",
            ),
        );
        headers.insert(
            HeaderName::from_bytes(b"Profile-Update-Interval").unwrap(),
            HeaderValue::from_static("12"),
        );
        let meta = SubscriptionMetadata::from_headers(&headers);
        assert_eq!(
            meta.userinfo,
            Some(UserInfo {
                upload: 1048576,
                download: 20971520,
                total: 107374182400,
                expire: 1735689600,
            })
        );
        assert_eq!(meta.update_interval_hours, Some(12));
        assert_eq!(
            meta.userinfo.unwrap().expire_unix_timestamp(),
            Some(1735689600)
        );

        let lower = SubscriptionMetadata::from_pairs([("SUBSCRIPTION-USERINFO", "upload=1")]);
        assert_eq!(lower.userinfo.unwrap().upload, 1);
    }

    #[test]
    fn zero_values_mean_unknown_total_and_no_expiry() {
        let meta = SubscriptionMetadata::from_pairs([(
            "subscription-userinfo",
            "upload=0; download=0; total=0; expire=0",
        )]);
        let info = meta.userinfo.unwrap();
        assert_eq!(info.total, 0);
        assert!(info.is_total_unknown());
        assert_eq!(info.expire_unix_timestamp(), None);
        assert_eq!(info.used_bytes(), 0);

        let partial = SubscriptionMetadata::from_pairs([("subscription-userinfo", "upload=5")]);
        assert_eq!(partial.userinfo.unwrap().upload, 5);

        assert!(
            SubscriptionMetadata::from_pairs([("subscription-userinfo", "garbage")])
                .userinfo
                .is_none()
        );
    }

    #[test]
    fn title_supports_plain_and_base64_utf8_and_rejects_bad_base64() {
        let plain = SubscriptionMetadata::from_pairs([("profile-title", "  某机场A  ")]);
        assert_eq!(plain.title.as_deref(), Some("某机场A"));

        let encoded = base64::engine::general_purpose::STANDARD.encode("订阅标题".as_bytes());
        let b64 =
            SubscriptionMetadata::from_pairs([("Profile-Title", &format!("base64:{encoded}"))]);
        assert_eq!(b64.title.as_deref(), Some("订阅标题"));

        let bad_utf8 = base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe, 0xfd]);
        let bad =
            SubscriptionMetadata::from_pairs([("profile-title", &format!("base64:{bad_utf8}"))]);
        assert_eq!(bad.title, None);

        let garbage = SubscriptionMetadata::from_pairs([("profile-title", "base64:!!!!notbase64")]);
        assert_eq!(garbage.title, None);
    }

    #[test]
    fn content_disposition_utf8_filename_preferred_and_sanitized() {
        let cd = "attachment; filename=\"fallback.yaml\"; filename*=UTF-8''%E6%9F%90%E6%9C%BA%E5%9C%BA.yaml";
        let meta = SubscriptionMetadata::from_pairs([("Content-Disposition", cd)]);
        assert_eq!(meta.filename.as_deref(), Some("某机场.yaml"));
        assert_eq!(meta.preferred_name(), Some("某机场.yaml"));

        let meta2 = SubscriptionMetadata::from_pairs([(
            "content-disposition",
            "attachment; filename=\"..\\evil dir\\sub.yaml\"",
        )]);
        assert_eq!(meta2.filename.as_deref(), Some("sub.yaml"));

        let bad_utf8 = SubscriptionMetadata::from_pairs([(
            "content-disposition",
            "attachment; filename*=UTF-8''%FF%FE; filename=ok.yaml",
        )]);
        assert_eq!(bad_utf8.filename.as_deref(), Some("ok.yaml"));
    }

    #[test]
    fn title_and_filename_strip_controls_and_cap_length() {
        let dirty = "  机\r\n场\u{1b}[31m标题\u{0007}  ";
        let meta = SubscriptionMetadata::from_pairs([("profile-title", dirty)]);
        let title = meta.title.as_deref().unwrap();
        assert!(!title.chars().any(char::is_control), "{title:?}");
        assert!(title.contains("机场"), "{title}");

        let long = "长".repeat(300);
        let meta_long = SubscriptionMetadata::from_pairs([("profile-title", long.as_str())]);
        assert_eq!(
            meta_long.title.as_deref().map(|t| t.chars().count()),
            Some(MAX_METADATA_TEXT_CHARS)
        );

        let only_controls = SubscriptionMetadata::from_pairs([("profile-title", "\r\n\u{0000}\t")]);
        assert_eq!(only_controls.title, None);

        let b64_payload = base64::engine::general_purpose::STANDARD
            .encode(format!("  标题\x00\n{} ", "x".repeat(200)).as_bytes());
        let b64_meta =
            SubscriptionMetadata::from_pairs([("profile-title", &format!("BASE64:{b64_payload}"))]);
        let b64_title = b64_meta.title.unwrap();
        assert!(b64_title.starts_with("标题"));
        assert!(!b64_title.chars().any(char::is_control));
        assert!(b64_title.chars().count() <= MAX_METADATA_TEXT_CHARS);

        let cd = format!("attachment; filename=\"{}.yaml\"", "f".repeat(200));
        let file_meta = SubscriptionMetadata::from_pairs([("content-disposition", cd)]);
        assert!(file_meta.filename.unwrap().chars().count() <= MAX_METADATA_TEXT_CHARS);
    }
}
