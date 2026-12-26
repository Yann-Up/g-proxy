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
    let redacted = service_ipc::redact::redact_text(raw, secrets, max_chars);
    redacted.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_redactor_wrapper_covers_wp03_credentials_and_folds_lines() {
        let cases = [
            ("Authorization: Basic dXNlcjpwYXNz", &[][..]),
            ("Proxy-Authorization: Basic dXNlcjpwYXNz", &[][..]),
            ("Authorization: Token abc123Secret", &[][..]),
            ("uuid=550e8400-e29b-41d4-a716-446655440000", &[][..]),
            ("Bearer\u{00A0}UnicodeBearerSecret", &[][..]),
            ("Bearer\u{2003}UnicodeEmspaceSecret", &[][..]),
        ];
        for (input, secrets) in cases {
            let out = redact_text(input, secrets, 600);
            assert!(!out.contains('\n') && !out.contains('\r'), "{out}");
            assert_eq!(
                out,
                service_ipc::redact::redact_text(input, secrets, 600)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
        let all = cases.map(|(s, _)| s).join("  \n  ");
        let all_out = redact_text(&all, &[], 2048);
        for leaked in [
            "dXNlcjpwYXNz",
            "Basic",
            "abc123Secret",
            "550e8400-e29b-41d4-a716-446655440000",
            "UnicodeBearerSecret",
            "UnicodeEmspaceSecret",
        ] {
            assert!(!all_out.contains(leaked), "{leaked} leaked in {all_out}");
        }

        let known = "0123456789abcdef-secret";
        let folded = redact_text(
            &format!("failed\n  password=hunter2\tBearer abc.def.ghi  {known}"),
            &[known],
            500,
        );
        assert!(!folded.contains("hunter2") && !folded.contains("abc.def.ghi"));
        assert!(!folded.contains(known) && !folded.contains('\n'));
        assert!(!folded.contains("  ") && !folded.contains('\t'));
    }

    #[test]
    fn bounded_summary_truncates_on_char_boundaries_and_delegates() {
        for (raw, max_chars) in [
            ("plain status", 12usize),
            ("plain status", 11usize),
            ("错误前缀 password=topSecret99 后缀保持", 18usize),
            ("错误前缀 password=topSecret99 后缀保持", 17usize),
        ] {
            let summary = bounded_summary(raw.as_bytes(), max_chars, &[]);
            assert_eq!(
                summary,
                service_ipc::redact::redact_text(raw, &[], max_chars)
            );
            assert!(!summary.contains("topSecret99"), "{summary}");
            let base: String = summary.chars().take(max_chars).collect();
            if raw.chars().count() > max_chars {
                assert_eq!(summary.chars().count(), max_chars + 1);
                assert_eq!(summary, format!("{base}…"));
            } else {
                assert_eq!(summary, base);
            }
        }

        let secret = "knownSecret0123456789";
        let limited = bounded_summary(
            format!("prefix {secret} password=hunter2 tail").as_bytes(),
            24,
            &[secret],
        );
        assert!(!limited.contains(secret) && !limited.contains("hunter2"));
        assert_eq!(limited.chars().count(), 25);
        assert!(limited.ends_with('…'));
    }

    #[test]
    fn nested_json_and_escaped_keys_redact_through_core_api_helpers() {
        let literal = r#"{"msg":"{"authorization":"Basic dXNlcjpwYXNz","password":"hunter2","uuid":"550e8400-e29b-41d4-a716-446655440000"}"}"#;
        let inner = r#"{"authorization":"Basic dXNlcjpwYXNz","password":"hunter2","uuid":"550e8400-e29b-41d4-a716-446655440000"}"#;
        let valid_outer = serde_json::json!({"msg": inner, "keep": 42}).to_string();
        let escaped_key = r#"{"\u0070assword":"hunter2","keep":42}"#;

        for input in [literal, valid_outer.as_str(), escaped_key] {
            for out in [
                redact_text(input, &[], 8192),
                bounded_summary(input.as_bytes(), 8192, &[]),
            ] {
                for secret in [
                    "Basic",
                    "dXNlcjpwYXNz",
                    "hunter2",
                    "550e8400-e29b-41d4-a716-446655440000",
                ] {
                    assert!(!out.contains(secret), "{secret} leaked in {input} -> {out}");
                }
            }
        }

        for input in [valid_outer.as_str(), escaped_key] {
            let out = redact_text(input, &[], 8192);
            let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(parsed["keep"], serde_json::json!(42));
        }

        let entry = crate::LogEntry {
            log_type: "error".to_string(),
            payload: inner.to_string(),
        };
        let dbg = format!("{entry:?}");
        for secret in [
            "dXNlcjpwYXNz",
            "hunter2",
            "550e8400-e29b-41d4-a716-446655440000",
        ] {
            assert!(
                !dbg.contains(secret),
                "LogEntry Debug leaked {secret}: {dbg}"
            );
        }
    }

    #[test]
    fn representative_auth_regressions_delegate_in_both_helpers() {
        for (input, expected) in [
            (
                r#"{"ctx":"Authorization: Digest username=\"ali\\\"ce\", response=\"deadbeef\"", "keep":42}"#,
                r#"{"ctx":"Authorization: <redacted>", "keep":42}"#,
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=akSec/2026, Signature=sigSec tail",
                "Authorization: <redacted> tail",
            ),
            (
                r#"{"ctx":"prefix Be\u0061rer EscapedStandaloneSec suffixKeep","keep":42}"#,
                r#"{"ctx":"prefix Be\u0061rer <redacted> suffixKeep","keep":42}"#,
            ),
        ] {
            assert_eq!(redact_text(input, &[], 8192), expected);
            assert_eq!(bounded_summary(input.as_bytes(), 8192, &[]), expected);
        }
    }
}
