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
    fn structured_authorization_payloads_fully_redact_in_wrapper_and_bounded_summary() {
        let cases: &[(&str, &str, &[&str])] = &[
            (
                "Authorization: Digest username=\"aliceDigestUser\", response=\"digestResponseSecret\"",
                "Authorization: <redacted>",
                &["Digest", "aliceDigestUser", "digestResponseSecret"],
            ),
            (
                "Proxy-Authorization: Digest username=\"proxyUserSecret\", realm=\"proxyRealmSecret\", response=\"proxyRespSecret\"",
                "Proxy-Authorization: <redacted>",
                &["proxyUserSecret", "proxyRealmSecret", "proxyRespSecret"],
            ),
            (
                r#"Authorization: Digest username="ali\"ceSecret", response="resp\"moreSecret""#,
                "Authorization: <redacted>",
                &["ali", "ceSecret", "resp", "moreSecret"],
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIAWS4SecretKey/20261226/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=aws4SignatureSecretHex",
                "Authorization: <redacted>",
                &[
                    "AWS4-HMAC",
                    "AKIAWS4SecretKey",
                    "SignedHeaders",
                    "x-amz-date",
                    "Signature",
                    "aws4SignatureSecretHex",
                ],
            ),
            (
                "Proxy-Authorization: AWS4-HMAC-SHA256 Credential=proxyCredSecret/2026,SignedHeaders=host;sig-a, Signature=proxySigSecret next_field=keepme",
                "Proxy-Authorization: <redacted> next_field=keepme",
                &["proxyCredSecret", "proxySigSecret", "Signature"],
            ),
            (
                "prefix Authorization: Digest username=\"uSecret\", response=\"rSecret\" status=200 done",
                "prefix Authorization: <redacted> status=200 done",
                &["uSecret", "rSecret"],
            ),
        ];
        for (input, expected, forbidden) in cases {
            for out in [
                redact_text(input, &[], 2048),
                bounded_summary(input.as_bytes(), 2048, &[]),
            ] {
                assert_eq!(&out, expected, "input: {input}");
                for secret in *forbidden {
                    assert!(!out.contains(secret), "{secret} leaked in {out}");
                }
            }
        }

        let nbsp = redact_text(
            "Proxy-Authorization: Digest\u{00A0}username=\"nbSpaceUser\",\u{2003}response=\"nbSpaceResp\"",
            &[],
            2048,
        );
        assert_eq!(nbsp, "Proxy-Authorization: <redacted>");
    }

    #[test]
    fn nested_json_backslash_parity_and_malformed_tails_fail_closed_in_core_api() {
        let exact_cases = [
            (
                r#"{"ctx":"Authorization: Digest username=\"ali\\\"ce\", response=\"deadbeef\"", "keep":42}"#,
                r#"{"ctx":"Authorization: <redacted>", "keep":42}"#,
            ),
            (
                r#"Authorization: Digest username="alice", response=deadbeef, malformedSecret"#,
                "Authorization: <redacted>",
            ),
            (
                r#"Proxy-Authorization: Digest username="alice", response=deadbeef, malformed tail words"#,
                "Proxy-Authorization: <redacted>",
            ),
            (
                "Proxy-Authorization: AWS4-HMAC-SHA256 Credential=akSecret/2026, Signature=sigSecret, malformedAwsTail",
                "Proxy-Authorization: <redacted>",
            ),
            (
                "Authorization: Digest username=\"uSecret\", response=\"rSecret\", malformedSecret status=200 tail",
                "Authorization: <redacted> status=200 tail",
            ),
        ];
        for (input, expected) in exact_cases {
            for out in [
                redact_text(input, &[], 8192),
                bounded_summary(input.as_bytes(), 8192, &[]),
            ] {
                assert_eq!(out, expected, "input: {input}");
            }
        }

        for backslashes in 0..=8usize {
            let bs = "\\".repeat(backslashes);
            for user_val in [
                format!("coreUserAlpha{bs}coreUserBeta"),
                format!("coreUserAlpha{bs}\"coreUserBeta"),
            ] {
                for key in ["Authorization", "Proxy-Authorization"] {
                    let header = format!(
                        "{key}: Digest username=\"{user_val}\", response=\"coreRespMatrixSecret\""
                    );
                    let raw_json = format!(
                        "{{\"ctx\":{},\"keep\":42}}",
                        serde_json::to_string(&header).unwrap()
                    );
                    for out in [
                        redact_text(&raw_json, &[], 8192),
                        bounded_summary(raw_json.as_bytes(), 8192, &[]),
                    ] {
                        let v: serde_json::Value = serde_json::from_str(&out)
                            .unwrap_or_else(|e| panic!("bad JSON {out}: {e}"));
                        assert_eq!(v["keep"], serde_json::json!(42));
                        let ctx = v["ctx"].as_str().unwrap_or("");
                        for bad in ["coreUserAlpha", "coreUserBeta", "coreRespMatrixSecret"] {
                            assert!(!ctx.contains(bad), "{bad} leaked in {out}");
                        }
                    }
                }
            }
        }

        let crlf_input =
            "Authorization: Digest username=\"crlfUserSecret\", crlfTailSecret\r\nkeepLine=99";
        for out in [
            redact_text(crlf_input, &[], 8192),
            bounded_summary(crlf_input.as_bytes(), 8192, &[]),
        ] {
            assert!(!out.contains("crlfUserSecret") && !out.contains("crlfTailSecret"));
            assert!(out.contains("keepLine=99"), "next field lost: {out}");
        }
    }

    #[test]
    fn raw_json_quoted_bearer_and_seven_scheme_matrix_clean_in_core_api_both_helpers() {
        let probes = [
            (
                r#"{"ctx":"Authorization: Bearer \"nestedBearerSecret words\"", "keep":42}"#,
                "Authorization",
                "nestedBearerSecret",
            ),
            (
                r#"{"ctx":"Proxy-Authorization: Bearer \"nestedProxyBearerSecret words\"", "keep":42}"#,
                "Proxy-Authorization",
                "nestedProxyBearerSecret",
            ),
        ];
        for (input, key, secret) in probes {
            for out in [
                redact_text(input, &[], 8192),
                bounded_summary(input.as_bytes(), 8192, &[]),
            ] {
                assert_eq!(out, format!(r#"{{"ctx":"{key}: <redacted>", "keep":42}}"#));
                assert!(!out.contains(secret));
                let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(v["keep"], serde_json::json!(42));
            }
        }

        for scheme in [
            "Basic",
            "Bearer",
            "Digest",
            "Token",
            "Negotiate",
            "NTLM",
            "AWS4-HMAC-SHA256",
        ] {
            for key in ["Authorization", "Proxy-Authorization"] {
                for n in 0..=4usize {
                    let odd_bs_quote = format!("{}{}", "\\".repeat(2 * n + 1), '"');
                    let inner = format!(
                        "coreSchemeAlpha{}{scheme}{}{}coreBetaWords",
                        odd_bs_quote,
                        "\\".repeat(n),
                        "coreEndMarker"
                    );
                    let ctx_str = format!("{key}: {scheme} \"{inner}\"");
                    let raw_json = format!(
                        "{{\"ctx\":{},\"keep\":42}}",
                        serde_json::to_string(&ctx_str).unwrap()
                    );
                    for out in [
                        redact_text(&raw_json, &[], 8192),
                        bounded_summary(raw_json.as_bytes(), 8192, &[]),
                    ] {
                        let v: serde_json::Value = serde_json::from_str(&out)
                            .unwrap_or_else(|e| panic!("bad JSON {out}: {e}"));
                        assert_eq!(v["keep"], serde_json::json!(42));
                        assert_eq!(v["ctx"], format!("{key}: <redacted>"), "{ctx_str} -> {out}");
                    }
                    let plain = format!(
                        "{key}: {scheme} \"corePlainSecretA{odd_bs_quote}corePlainSecretB words\" after"
                    );
                    for out in [
                        redact_text(&plain, &[], 8192),
                        bounded_summary(plain.as_bytes(), 8192, &[]),
                    ] {
                        assert_eq!(out, format!("{key}: <redacted> after"), "{plain}");
                    }
                }
            }
        }

        for out in [
            redact_text(
                r#"{"ctx":"log Bearer \"standAloneCoreSecret words\" done", "keep":42}"#,
                &[],
                8192,
            ),
            bounded_summary(
                r#"{"ctx":"log Bearer \"standAloneCoreSecret words\" done", "keep":42}"#.as_bytes(),
                8192,
                &[],
            ),
        ] {
            assert!(!out.contains("standAloneCoreSecret") && out.contains("done"));
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["keep"], serde_json::json!(42));
        }
    }

    #[test]
    fn escaped_tab_whitespace_glued_and_inner_quote_matrix_in_both_helpers() {
        let probe_tab = r#"{"ctx":"Authorization:\tBearer\t\"tabQuotedSecret words\"","keep":42}"#;
        for out in [
            redact_text(probe_tab, &[], 8192),
            bounded_summary(probe_tab.as_bytes(), 8192, &[]),
        ] {
            assert_eq!(out, r#"{"ctx":"Authorization:\t<redacted>","keep":42}"#);
        }

        let probes = [
            (
                r#"{"ctx":"Authorization: Bearer \"firstSecret\"glued\"secondSecret tail","keep":42}"#,
                &["firstSecret", "secondSecret"][..],
            ),
            (
                r#"Authorization: Digest username="alice", response=deadbeef, malformed"secondSecret"#,
                &["alice", "deadbeef", "secondSecret"][..],
            ),
            (
                r#"Proxy-Authorization: AWS4-HMAC-SHA256 Credential=akSec/1, Signature=sgSec, malformed"secondAwsSecret"#,
                &["akSec", "sgSec", "secondAwsSecret"][..],
            ),
        ];
        for (input, forbidden) in probes {
            for out in [
                redact_text(input, &[], 8192),
                bounded_summary(input.as_bytes(), 8192, &[]),
            ] {
                for bad in forbidden {
                    assert!(!out.contains(bad), "{bad} leaked in {out}");
                }
                if input.starts_with('{') {
                    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                    assert_eq!(v["keep"], serde_json::json!(42));
                }
            }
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
                for w in [r"\t", r"\u00a0", r"\u2003"] {
                    for val in [
                        format!(r#"{scheme}{w}\"coreAlphaWsSecret{w}coreBetaWsSecret\""#),
                        format!(
                            r#"{scheme}{w}username=\"coreUserWsSecret\",{w}response=\"coreRespWsSecret\""#
                        ),
                    ] {
                        let input = format!(r#"{{"ctx":"{key}:{w}{val}","keep":42}}"#);
                        for out in [
                            redact_text(&input, &[], 8192),
                            bounded_summary(input.as_bytes(), 8192, &[]),
                        ] {
                            for bad in [
                                "coreAlphaWsSecret",
                                "coreBetaWsSecret",
                                "coreUserWsSecret",
                                "coreRespWsSecret",
                            ] {
                                assert!(!out.contains(bad), "{bad} leaked in {input} -> {out}");
                            }
                            let v: serde_json::Value = serde_json::from_str(&out)
                                .unwrap_or_else(|e| panic!("bad JSON {out}: {e}"));
                            assert_eq!(v["keep"], serde_json::json!(42));
                        }
                    }
                }

                for bad_header in [
                    format!("{key}: {scheme} \"coreG1Secret\"gluedCoreG2Secret\"coreG3Secret"),
                    format!("{key}: {scheme} \"coreG1Secret\", malformed\"coreG2Secret"),
                    format!("{key}: {scheme} \"coreG1Secret\"\"coreG2Secret"),
                ] {
                    for out in [
                        redact_text(&bad_header, &[], 8192),
                        bounded_summary(bad_header.as_bytes(), 8192, &[]),
                    ] {
                        assert!(
                            !out.contains("coreG1Secret")
                                && !out.contains("coreG2Secret")
                                && !out.contains("coreG3Secret"),
                            "{bad_header} -> {out}"
                        );
                    }
                }
            }
        }
    }

    fn seven_schemes_for_escape() -> [&'static str; 7] {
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

    #[test]
    fn round6_nested_standalone_ws_and_scheme_escapes_in_both_helpers() {
        let exact_cases = [
            (
                r#"{"ctx":"Authorization: Bearer \\\"NestedAlpha NestedBeta words\\\"","keep":42}"#,
                &["NestedAlpha", "NestedBeta"][..],
            ),
            (
                r#"{"ctx":"Authorization: Be\u0061rer EscapedSchemeSecret","keep":42}"#,
                &["EscapedSchemeSecret"][..],
            ),
        ];
        for (input, forbidden) in exact_cases {
            for out in [
                redact_text(input, &[], 16384),
                bounded_summary(input.as_bytes(), 16384, &[]),
            ] {
                for bad in forbidden {
                    assert!(!out.contains(bad), "{bad} leaked in {out}");
                }
                let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(v["keep"], serde_json::json!(42));
            }
        }

        for w in [r"\t", r"\u00a0", r"\u2003"] {
            let input =
                format!(r#"{{"ctx":"prefix Bearer{w}CoreStandaloneEscSec suffix","keep":42}}"#);
            for out in [
                redact_text(&input, &[], 8192),
                bounded_summary(input.as_bytes(), 8192, &[]),
            ] {
                assert!(
                    !out.contains("CoreStandaloneEscSec") && out.contains("suffix"),
                    "{out}"
                );
                let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(v["keep"], serde_json::json!(42));
            }
        }

        for scheme in seven_schemes_for_escape() {
            for key in ["Authorization", "Proxy-Authorization"] {
                // Double-escaped opening quote in valid outer JSON at 2..=3 layers:
                let header = format!("{key}: {scheme} \"CoreNestAlphaSecret CoreNestBetaSecret\"");
                let mut doc = serde_json::to_string(&header).unwrap();
                for depth in 1..=3usize {
                    doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                    for out in [
                        redact_text(&doc, &[], 16384),
                        bounded_summary(doc.as_bytes(), 16384, &[]),
                    ] {
                        assert!(
                            !out.contains("CoreNestAlphaSecret")
                                && !out.contains("CoreNestBetaSecret"),
                            "depth {depth} {out}"
                        );
                        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                        assert_eq!(v["keep"], serde_json::json!(42));
                    }
                }

                let esc_char = scheme.chars().nth(1).unwrap_or('e');
                // Build explicit \uXXXX for second character:
                let escaped_scheme: String = scheme
                    .chars()
                    .enumerate()
                    .map(|(i, c)| {
                        if i == 1 {
                            format!("\\u{:04x}", esc_char as u32)
                        } else {
                            c.to_string()
                        }
                    })
                    .collect();
                let raw_input =
                    format!(r#"{{"ctx":"{key}: {escaped_scheme} CoreEscSchemeSec99","keep":42}}"#);
                for out in [
                    redact_text(&raw_input, &[], 8192),
                    bounded_summary(raw_input.as_bytes(), 8192, &[]),
                ] {
                    assert!(!out.contains("CoreEscSchemeSec99"), "{out}");
                    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                    assert_eq!(v["keep"], serde_json::json!(42));
                }
            }
        }
    }

    #[test]
    fn round7_standalone_depth_no_token_and_idempotence_both_helpers() {
        for w_esc in [r"\t", r"\u00a0", r"\u2003"] {
            for sp in ["Bearer", r"Be\u0061rer"] {
                for quoted in [false, true] {
                    let secret_core = if quoted {
                        r#"\"CoreNestStandSec words\""#
                    } else {
                        "CoreNestStandPlainSec"
                    };
                    let doc1 =
                        format!(r#"{{"ctx":"pre {sp}{w_esc}{secret_core} suffixKeep","keep":42}}"#);
                    let mut doc = doc1;
                    for depth in 1..=6usize {
                        if depth > 1 {
                            doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                        }
                        for out in [
                            redact_text(&doc, &[], 32768),
                            bounded_summary(doc.as_bytes(), 32768, &[]),
                        ] {
                            assert!(!out.contains("CoreNestStand"), "depth {depth} leak: {out}");
                            assert!(!out.contains("words\""), "depth {depth} tail leak: {out}");
                            assert!(
                                out.contains("suffixKeep"),
                                "suffix lost depth {depth}: {out}"
                            );
                            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                            assert_eq!(v["keep"], serde_json::json!(42));
                        }
                    }
                }
            }

            for (sp, w2) in [
                ("Bearer", " "),
                ("Bearer", w_esc),
                (r"Bearer", " "),
                (r"Bearer", w_esc),
            ] {
                let doc1 = format!(r#"{{"ctx":"trailing {sp}{w2}","keep":42}}"#);
                let mut doc = doc1;
                for depth in 1..=6usize {
                    if depth > 1 {
                        doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                    }
                    for out in [
                        redact_text(&doc, &[], 16384),
                        bounded_summary(doc.as_bytes(), 16384, &[]),
                    ] {
                        assert_eq!(out, doc, "no-token altered input at depth {depth}");
                    }
                }
            }
        }

        let p1 = r#"{"ctx":"trailing Bearer ","keep":42}"#;
        assert_eq!(redact_text(p1, &[], 8192), p1);
        assert_eq!(bounded_summary(p1.as_bytes(), 8192, &[]), p1);

        let schemes = seven_schemes_for_escape();
        for scheme in schemes {
            for key in ["Authorization", "Proxy-Authorization"] {
                let input = format!("{key}: {scheme} Round7CredSecret status=200 tailKeep");
                let once = redact_text(&input, &[], 8192);
                assert!(!once.contains("Round7CredSecret"));
                assert!(once.contains("status=200") && once.contains("tailKeep"));
                assert_eq!(redact_text(&once, &[], 8192), once);
                assert_eq!(
                    bounded_summary(once.as_bytes(), 8192, &[]),
                    once,
                    "bounded_summary must also be idempotent on clean once output"
                );

                let j_input = format!(
                    "{{\"ctx\":{},\"keep\":42}}",
                    serde_json::to_string(&input).unwrap()
                );
                let j_once = redact_text(&j_input, &[], 8192);
                assert_eq!(redact_text(&j_once, &[], 8192), j_once);
                assert_eq!(bounded_summary(j_once.as_bytes(), 8192, &[]), j_once);
                assert!(!j_once.contains("Round7CredSecret") && j_once.contains("status=200"));
                let v: serde_json::Value = serde_json::from_str(&j_once).unwrap();
                assert_eq!(v["keep"], serde_json::json!(42));
            }
        }
    }

    #[test]
    fn round8_long_window_and_tokenless_both_helpers_and_nonmatch_work() {
        for pad in [16370usize, 16377, 16383, 16384, 16385, 32768] {
            let tok = format!("{}CoreWinMarkerSec88", "C".repeat(pad));
            for input in [
                format!("Bearer {tok} endKeep"),
                format!("{{\"ctx\":\"Bearer {tok} endKeep\",\"keep\":42}}"),
            ] {
                for out in [
                    redact_text(&input, &[], 100_000),
                    bounded_summary(input.as_bytes(), 100_000, &[]),
                ] {
                    assert!(
                        !out.contains("CoreWinMarkerSec88"),
                        "{pad} leaked marker in {out}"
                    );
                }
            }
            let j_out = redact_text(
                &format!("{{\"ctx\":\"Bearer {tok} endKeep\",\"keep\":42}}"),
                &[],
                100_000,
            );
            assert!(serde_json::from_str::<serde_json::Value>(&j_out).is_ok());
            let j_b = bounded_summary(
                format!("{{\"ctx\":\"Bearer {tok} endKeep\",\"keep\":42}}").as_bytes(),
                100_000,
                &[],
            );
            assert!(serde_json::from_str::<serde_json::Value>(&j_b).is_ok());

            let long_ws = format!(
                "{{\"ctx\":\"Bearer{}LongWsTokSecret\",\"keep\":42}}",
                " ".repeat(pad)
            );
            for out in [
                redact_text(&long_ws, &[], 100_000),
                bounded_summary(long_ws.as_bytes(), 100_000, &[]),
            ] {
                assert!(!out.contains("LongWsTokSecret"), "{pad} long ws leaked");
                assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
            }
        }

        for doc1 in [
            r#"{"ctx":"trailing Bearer \"","keep":42}"#,
            r#"{"ctx":"trailing Be\u0061rer \u2003\"","keep":42}"#,
        ] {
            let mut doc = doc1.to_string();
            for depth in 1..=6usize {
                if depth > 1 {
                    doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                }
                for out in [
                    redact_text(&doc, &[], 16384),
                    bounded_summary(doc.as_bytes(), 16384, &[]),
                ] {
                    assert_eq!(out, doc, "tokenless escaped quote altered depth {depth}");
                    assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
                }
            }
        }

        // Correctness (no timing threshold) on non-matching high-candidate-count inputs:
        for unit in ["b ", "bebe", "bearX", "beaz"] {
            let inner = unit.repeat(20_000);
            let input = format!("{{\"ctx\":\"{inner}\",\"keep\":42}}");
            assert_eq!(redact_text(&input, &[], input.len() + 64), input);
            assert_eq!(
                bounded_summary(input.as_bytes(), input.len() + 64, &[]),
                input
            );
        }
    }

    #[test]
    fn round9_escaped_initial_in_helpers_and_logentry_debug() {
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
            for out in [
                redact_text(input, &[], 8192),
                bounded_summary(input.as_bytes(), 8192, &[]),
            ] {
                assert!(!out.contains(secret), "{out}");
                assert!(out.contains("suffixKeep"));
                let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(v["keep"], serde_json::json!(42));
            }
            let entry = crate::LogEntry {
                log_type: "info".to_string(),
                payload: input.to_string(),
            };
            let dbg = format!("{entry:?}");
            assert!(
                !dbg.contains(secret),
                "LogEntry Debug leaked {secret}: {dbg}"
            );
        }

        for sp in [
            r"\u0062earer",
            r"b\u0065arer",
            r"\u0062\u0065\u0061\u0072\u0065\u0072",
        ] {
            let inner =
                format!(r#"{{"ctx":"log {sp}\tCoreEscInitSecret words suffixKeep","keep":42}}"#);
            let mut doc = inner;
            for depth in 1..=6usize {
                doc = serde_json::json!({"ctx": doc, "keep": 42}).to_string();
                for out in [
                    redact_text(&doc, &[], 32768),
                    bounded_summary(doc.as_bytes(), 32768, &[]),
                ] {
                    assert!(
                        !out.contains("CoreEscInitSecret"),
                        "depth {depth} leak: {out}"
                    );
                    assert!(out.contains("suffixKeep"));
                    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                    assert_eq!(v["keep"], serde_json::json!(42));
                }
            }

            let tok1 = format!(r#"{{"ctx":"trailing {sp}\u00a0","keep":42}}"#);
            let mut tdoc = tok1;
            for depth in 1..=6usize {
                if depth > 1 {
                    tdoc = serde_json::json!({"ctx": tdoc, "keep": 42}).to_string();
                }
                assert_eq!(redact_text(&tdoc, &[], 16384), tdoc);
                assert_eq!(bounded_summary(tdoc.as_bytes(), 16384, &[]), tdoc);
            }
        }

        for raw_u in [r"\u0062 ", r"\\u0062 ", r"\u0042be"] {
            let input = format!(r#"{{"ctx":"{}","keep":42}}"#, raw_u.repeat(8_000));
            assert_eq!(redact_text(&input, &[], input.len() + 64), input);
            assert_eq!(
                bounded_summary(input.as_bytes(), input.len() + 64, &[]),
                input
            );
        }
    }

    #[test]
    fn round10_unicode_backslash_in_helpers_logentry_and_tokenless() {
        for (input, secret) in [
            (
                r#"{"ctx":"prefix \u005cu0062earer UnicodeSlashSecret suffixKeep","keep":42}"#,
                "UnicodeSlashSecret",
            ),
            (
                r#"{"ctx":"prefix \u005Cu0062earer UpperUnicodeSlashSecret suffixKeep","keep":42}"#,
                "UpperUnicodeSlashSecret",
            ),
        ] {
            for out in [
                redact_text(input, &[], 8192),
                bounded_summary(input.as_bytes(), 8192, &[]),
            ] {
                assert!(!out.contains(secret), "{out}");
                assert!(out.contains("suffixKeep"));
                let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(v["keep"], serde_json::json!(42));
            }
            let entry = crate::LogEntry {
                log_type: "info".to_string(),
                payload: input.to_string(),
            };
            let dbg = format!("{entry:?}");
            assert!(
                !dbg.contains(secret),
                "LogEntry Debug leaked {secret}: {dbg}"
            );
        }

        let base = "prefix \\u0062earer\\u00a0Round10BsSecret99 suffixKeep";
        let mut enc = base.to_string();
        for _ in 0..7 {
            enc = serde_json::to_string(&enc).unwrap();
        }
        let u_rel = enc.find("u0062").unwrap();
        assert_eq!(
            enc[..u_rel]
                .chars()
                .rev()
                .take_while(|c| *c == '\\')
                .count(),
            128
        );
        let input = format!("{{\"ctx\":{enc},\"keep\":42}}");
        for out in [
            redact_text(&input, &[], 2_000_000),
            bounded_summary(input.as_bytes(), 2_000_000, &[]),
        ] {
            assert!(
                !out.contains("Round10BsSecret99"),
                "128-backslash token leaked: {out}"
            );
            assert!(out.contains("suffixKeep"));
        }

        let tok_base = "trailing \\u0062earer\\u00a0";
        let mut tenc = tok_base.to_string();
        for layer in 1..=7usize {
            if layer > 1 {
                tenc = serde_json::to_string(&tenc).unwrap();
            }
            let tinput = format!("{{\"ctx\":{tenc},\"keep\":42}}");
            assert_eq!(redact_text(&tinput, &[], 2_000_000), tinput);
            assert_eq!(bounded_summary(tinput.as_bytes(), 2_000_000, &[]), tinput);
        }

        for raw_u in [r"\u005c ", r"\u005cabc", r"\u005cu005c"] {
            let inner = format!("prefix {}", raw_u.repeat(4_000));
            let ninput = serde_json::json!({"ctx": inner, "keep": 42}).to_string();
            assert_eq!(redact_text(&ninput, &[], ninput.len() * 2 + 64), ninput);
            assert_eq!(
                bounded_summary(ninput.as_bytes(), ninput.len() * 2 + 64, &[]),
                ninput
            );
        }
    }
}
