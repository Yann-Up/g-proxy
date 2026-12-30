use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::*;

const ALL_SCHEMES: [&str; 7] = [
    "Basic",
    "Bearer",
    "Digest",
    "Token",
    "Negotiate",
    "NTLM",
    "AWS4-HMAC-SHA256",
];
const AUTH_KEYS: [&str; 2] = ["Authorization", "Proxy-Authorization"];
const ESCAPED_AND_RAW_WS: [&str; 7] = [
    r"\t", r"\u00a0", r"\u00A0", r"\u2003", " ", "\u{00A0}", "\u{2003}",
];

fn unicode_escape_ascii(s: &str, idx: usize) -> String {
    s.chars()
        .enumerate()
        .map(|(i, ch)| {
            if i == idx {
                format!("\\u{:04x}", ch as u32)
            } else {
                ch.to_string()
            }
        })
        .collect()
}

fn assert_no_leaks(out: &str, forbidden: &[&str], context: &str) {
    for bad in forbidden {
        assert!(!out.contains(bad), "{context}: leaked {bad:?} in {out}");
    }
}

fn assert_json_redacted_once(
    input: &str,
    secrets: &[&str],
    max_chars: usize,
    forbidden: &[&str],
    required: &[&str],
) -> (String, Value) {
    let out = redact_text(input, secrets, max_chars);
    assert_no_leaks(&out, forbidden, input);
    for req in required {
        assert!(out.contains(req), "{input}: lost {req:?} in {out}");
    }
    let parsed: Value = serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("invalid output JSON for {input}: {out} ({e})"));
    assert_eq!(parsed["keep"], json!(42), "keep field altered in {out}");
    (out, parsed)
}

fn assert_json_redacted(
    input: &str,
    secrets: &[&str],
    max_chars: usize,
    forbidden: &[&str],
    required: &[&str],
) -> Value {
    let (out, parsed) = assert_json_redacted_once(input, secrets, max_chars, forbidden, required);
    assert_eq!(
        redact_text(&out, secrets, max_chars),
        out,
        "non-idempotent redaction for {out}"
    );
    parsed
}

fn assert_nested_json_layers(
    doc1: &str,
    max_depth: usize,
    max_chars: usize,
    forbidden: &[&str],
    required: &[&str],
) {
    assert!(
        serde_json::from_str::<Value>(doc1).is_ok(),
        "invalid fixture: {doc1}"
    );
    let mut doc = doc1.to_string();
    for depth in 1..=max_depth {
        if depth > 1 {
            doc = json!({"ctx": doc, "keep": 42}).to_string();
        }
        assert_json_redacted(&doc, &[], max_chars, forbidden, required);
    }
}

fn assert_nested_json_unchanged(doc1: &str, max_depth: usize, max_chars: usize) {
    assert!(
        serde_json::from_str::<Value>(doc1).is_ok(),
        "invalid fixture: {doc1}"
    );
    let mut doc = doc1.to_string();
    for depth in 1..=max_depth {
        if depth > 1 {
            doc = json!({"ctx": doc, "keep": 42}).to_string();
        }
        let out = redact_text(&doc, &[], max_chars);
        assert_eq!(out, doc, "tokenless altered at depth {depth}");
        assert!(serde_json::from_str::<Value>(&out).is_ok());
    }
}

#[test]
fn url_and_proxy_link_schemes_redact_credentials_paths_and_queries() {
    let links: &[(&str, &[&str])] = &[
        (
            "http://user:httpPassSecret@example.com:8080/private?token=qtok#frag",
            &["httpPassSecret", "qtok", "frag"],
        ),
        (
            "https://user:httpsPassSecret@example.com/private?token=qtok2",
            &["httpsPassSecret", "qtok2"],
        ),
        (
            "ss://method:ssPassSecret@example.com:8388?plugin=plugSecret#frag",
            &["ssPassSecret", "plugSecret", "frag"],
        ),
        (
            "ssr://c3NyLW9wYXF1ZS1zZWNyZXQtdG9rZW4=",
            &["c3NyLW9wYXF1ZS1zZWNyZXQtdG9rZW4"],
        ),
        (
            "vmess://eyJhZGQiOiJleGFtcGxlLmNvbSIsInBhc3MiOiJ2bWVzcy1zZWNyZXQifQ==",
            &["InBhc3MiOiJ2bWVzcy"],
        ),
        (
            "vless://vlessUuidSecret@example.com:443?pbk=pbkSecret#frag",
            &["vlessUuidSecret", "pbkSecret", "frag"],
        ),
        (
            "trojan://trojanPassSecret@example.com:443?sni=x#frag",
            &["trojanPassSecret", "frag"],
        ),
        (
            "hysteria://hyPassSecret@example.com:443?auth=querySecret#frag",
            &["hyPassSecret", "querySecret", "frag"],
        ),
        (
            "hysteria2://hy2PassSecret@example.com:443?auth=hyAuthSecret",
            &["hy2PassSecret", "hyAuthSecret"],
        ),
        ("hy2://hyPassSecret@example.com:443", &["hyPassSecret"]),
        (
            "socks://socksUser:socksPassSecret@127.0.0.1:1080",
            &["socksPassSecret"],
        ),
        (
            "socks4://user:socks4PassSecret@127.0.0.1:1080",
            &["socks4PassSecret"],
        ),
        (
            "socks4a://user:socks4aPassSecret@127.0.0.1:1080",
            &["socks4aPassSecret"],
        ),
        (
            "socks5://socksUser:socks5PassSecret@127.0.0.1:1080",
            &["socks5PassSecret"],
        ),
        (
            "socks5h://user:socks5hPassSecret@127.0.0.1:1080",
            &["socks5hPassSecret"],
        ),
        (
            "ws://user:wsPassSecret@example.com/socket?token=wsTokSecret",
            &["wsPassSecret", "wsTokSecret"],
        ),
        (
            "wss://user:wssPassSecret@example.com/socket?token=wssTokSecret",
            &["wssPassSecret", "wssTokSecret"],
        ),
        (
            "wg://wireguardPskSecret@example.com:51820",
            &["wireguardPskSecret"],
        ),
        (
            "wg://opaqueWireguardBase64BodySecret",
            &["opaqueWireguardBase64BodySecret"],
        ),
        (
            "wireguard://wireguardPskSecret@example.com:51820",
            &["wireguardPskSecret"],
        ),
        (
            "wireguard://opaqueWireguardBase64PayloadSecret",
            &["opaqueWireguardBase64PayloadSecret"],
        ),
        (
            "anytls://anyTlsPassSecret@example.com:8443?password=q#f",
            &["anyTlsPassSecret", "?password="],
        ),
    ];

    for (link, forbidden) in links {
        let out = redact_text(&format!("before {link} after"), &[], 600);
        assert_no_leaks(&out, forbidden, link);
        assert!(
            out.starts_with("before ") && out.ends_with(" after"),
            "{out}"
        );
    }

    for (input, expected) in [
        (
            "trojan://trojanPassSecret@example.com:443",
            "trojan://example.com:443/<redacted>",
        ),
        (
            "ss://method:ssPassSecret@example.com:8388",
            "ss://example.com:8388/<redacted>",
        ),
        (
            "SOCKS5://u:socksUpperSecret@127.0.0.1:1080",
            "socks5://127.0.0.1:1080/<redacted>",
        ),
    ] {
        assert_eq!(redact_text(input, &[], 600), expected);
    }

    let legacy = redact_text("ss://bGVnYWN5YmFzZTY0c2VjcmV0", &[], 600);
    assert!(!legacy.contains("bGVnYWN5YmFzZTY0") && legacy.contains("<redacted-link>"));
}

#[test]
fn explicit_secret_replacement_runs_after_urls_without_breaking_tails() {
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
        assert_no_leaks(&out, &[secret, tail], &link);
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
fn key_value_assignments_escaped_quotes_and_unicode_whitespace_redact() {
    let snake = redact_text(
        r#"{"access_token":"at-sec-1","api_key":"ak-sec-2","private_key":"pk-sec-3","refresh_token":"rt-sec-4"} api_key=plainkey99"#,
        &[],
        600,
    );
    assert_no_leaks(
        &snake,
        &["at-sec-1", "ak-sec-2", "pk-sec-3", "rt-sec-4", "plainkey99"],
        "snake_case",
    );

    let escaped = redact_text(
        r#"password="outer \"inner secret words\" trailingsecret" tailmarker"#,
        &[],
        600,
    );
    assert_no_leaks(
        &escaped,
        &["outer", "inner", "secret", "trailingsecret"],
        "escaped quote",
    );
    assert!(escaped.contains("tailmarker"));

    let json_escaped = redact_text(
        r#"{"password":"jsonpass\"morepass\"endpass","token":"tokvalue\"tailend"}"#,
        &[],
        600,
    );
    assert_no_leaks(
        &json_escaped,
        &["jsonpass", "morepass", "endpass", "tokvalue", "tailend"],
        "json escaped",
    );
    assert!(json_escaped.ends_with('}'));

    for key in ["uuid", "psk", "secret_key", "shared_secret", "x-api-key"] {
        let out = redact_text(
            &format!("{key}=550e8400-e29b-41d4-a716-446655440000 after"),
            &[],
            600,
        );
        assert_eq!(out, format!("{key}=<redacted> after"));
    }

    for ws in ["\u{00A0}", "\u{2003}", "\u{2028}", "\u{3000}", "\u{2009}"] {
        let out = redact_log_line(&format!("prefix Bearer{ws}UnicodeSpaceSecret tail"), &[]);
        assert_no_leaks(&out, &["UnicodeSpaceSecret"], "unicode bearer");
        assert!(out.starts_with("prefix ") && out.ends_with(" tail"));

        for key_form in [
            format!("password{ws}={ws}AssignSecret1"),
            format!("password{ws}:{ws}\"AssignSecret2\""),
            format!("access_token{ws}={ws}AssignSecret3"),
            format!("\"api_key\"{ws}:{ws}\"AssignSecret4\""),
        ] {
            let clean = redact_log_line(&format!("before {key_form} after"), &[]);
            assert_no_leaks(
                &clean,
                &[
                    "AssignSecret1",
                    "AssignSecret2",
                    "AssignSecret3",
                    "AssignSecret4",
                ],
                "unicode assign",
            );
            assert!(clean.starts_with("before ") && clean.ends_with(" after"));
        }
    }

    assert_eq!(
        redact_text("Bearer\u{00A0}UnicodeSpaceSecret", &[], 2048),
        "Bearer\u{00A0}<redacted>"
    );
    assert_eq!(
        redact_text("password\u{00A0}=UnicodeSpaceSecret", &[], 2048),
        "password\u{00A0}=<redacted>"
    );
}

#[test]
fn non_matching_bearer_and_encoded_units_preserve_original_text() {
    for unchanged in [
        "prefix notbearer suffix",
        "prefix embearer_token suffix",
        "bearerized value and bearer_nope text",
        "start bearer123 mid bearer:end next",
        "standalone bearer",
        "trailing Bearer   ",
        "trailing Bearer ",
        "trailing Bearer\t",
        "trailing Bearer\u{00A0}",
        "trailing Bearer\u{2003}",
        r"trailing Be\u0061rer ",
        r"trailing Be\u0061rer\u00a0",
        r#"{"ctx":"trailing Bearer ","keep":42}"#,
        r#"{"ctx":"{\"ctx\":\"trailing Bearer \\\"\",\"keep\":42}","keep":42}"#,
        "纯文本日志没有需要脱敏的内容",
    ] {
        assert_eq!(redact_text(unchanged, &[], 8192), unchanged);
    }

    let mixed = "head notbearer keep1 bearer_nope keep2 Bearer\u{2003}RealSecretToken keep3 _bearer keep4 bearer";
    let out = redact_log_line(mixed, &[]);
    assert_no_leaks(&out, &["RealSecretToken"], "mixed bearer");
    assert!(out.contains("head notbearer keep1 bearer_nope keep2"));
    assert!(out.contains("keep3 _bearer keep4 bearer"));

    let qout = redact_log_line(
        r#"pre notbearer Authorization: Bearer "quoted bearer words" post"#,
        &[],
    );
    assert_no_leaks(&qout, &["quoted", "words"], "quoted bearer");
    assert!(qout.starts_with("pre notbearer ") && qout.ends_with(" post"));

    for unit in [r"\u0062 ", r"\\u0062 ", r"\u0042be", r"\u0062,next"] {
        let input = format!(r#"{{"ctx":"{}","keep":42}}"#, unit.repeat(8_000));
        assert_eq!(redact_text(&input, &[], input.len() + 64), input);
    }
    for unit in [r"\u005c ", r"\u005cabc", r"\u005cu005c", r"\u0062\u005c "] {
        let inner = format!("prefix {}", unit.repeat(4_000));
        let input = json!({"ctx": inner, "keep": 42}).to_string();
        assert_eq!(redact_text(&input, &[], input.len() * 2 + 64), input);
    }
}

#[test]
fn authorization_schemes_structured_headers_and_malformed_tails_redact() {
    for scheme in ALL_SCHEMES {
        for sep in [" ", "\t", "\u{00A0}", "\u{2003}"] {
            for key in [
                "Authorization",
                "proxy-authorization",
                "PROXY-AUTHORIZATION",
            ] {
                let input =
                    format!("before {key}:{sep}{scheme}{sep}CredentialPayloadSecret999 tail");
                let out = redact_text(&input, &[], 2048);
                assert_no_leaks(
                    &out,
                    &["CredentialPayloadSecret999", scheme, "AWS4-HMAC"],
                    &input,
                );
                assert_eq!(out, format!("before {key}:{sep}<redacted> tail"));
            }
        }
    }

    let exact_cases: &[(&str, &str, &[&str])] = &[
        (
            "Authorization: Basic dXNlcjpwYXNz",
            "Authorization: <redacted>",
            &["Basic", "dXNlcjpwYXNz"],
        ),
        (
            "Proxy-Authorization: Basic dXNlcjpwYXNz",
            "Proxy-Authorization: <redacted>",
            &["Basic", "dXNlcjpwYXNz"],
        ),
        (
            "Authorization: Token \"tok part one\"",
            "Authorization: <redacted>",
            &["Token", "tok part one"],
        ),
        (
            "Authorization: Digest username=\"alice\", response=\"deadbeef\"",
            "Authorization: <redacted>",
            &["Digest", "alice", "deadbeef"],
        ),
        (
            "Proxy-Authorization: digest username=\"alice\", realm=\"test realm\", nonce=\"n-123\", uri=\"/a,b\", response=\"deadbeef\", qop=auth, nc=00000001",
            "Proxy-Authorization: <redacted>",
            &[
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
            &["AWS4-HMAC", "AKIAIOSFODNN7EXAMPLE", "0123456789abcdef"],
        ),
        (
            "Proxy-Authorization: aws4-hmac-sha256 Credential=credsecret/2026,SignedHeaders=host;x-amz-date,Signature=sigsecret tail",
            "Proxy-Authorization: <redacted> tail",
            &["credsecret", "sigsecret"],
        ),
        (
            r#"Authorization: Digest username="alice", response=deadbeef, malformedSecret"#,
            "Authorization: <redacted>",
            &["alice", "deadbeef", "malformedSecret"],
        ),
        (
            r#"Authorization: Digest username="alice", response=deadbeef, malformed"secondSecret"#,
            "Authorization: <redacted>",
            &["alice", "secondSecret"],
        ),
        (
            r#"Proxy-Authorization: AWS4-HMAC-SHA256 Credential=akSec/1, Signature=sgSec, malformed"secondAwsSecret"#,
            "Proxy-Authorization: <redacted>",
            &["akSec", "sgSec", "secondAwsSecret"],
        ),
        (
            r#"{"ctx":"Authorization: Digest username=\"alice\", response=\"deadbeef\"", "keep": 42}"#,
            r#"{"ctx":"Authorization: <redacted>", "keep": 42}"#,
            &["alice", "deadbeef"],
        ),
        (
            r#"{"ctx":"Authorization: Digest username=\"ali\\\"ce\", response=\"deadbeef\"", "keep":42}"#,
            r#"{"ctx":"Authorization: <redacted>", "keep":42}"#,
            &["ali", "deadbeef"],
        ),
        (
            r#"{"ctx":"Authorization: Digest username=\"uSec\", badTailSecret\"", "keep": 42}"#,
            r#"{"ctx":"Authorization: <redacted>", "keep": 42}"#,
            &["uSec", "badTailSecret"],
        ),
        (
            r#"{"ctx":"Authorization: Bearer \"nestedBearerSecret words\"", "keep":42}"#,
            r#"{"ctx":"Authorization: <redacted>", "keep":42}"#,
            &["nestedBearerSecret"],
        ),
        (
            r#"{"ctx":"Proxy-Authorization: Bearer \"nestedProxyBearerSecret words\"", "keep":42}"#,
            r#"{"ctx":"Proxy-Authorization: <redacted>", "keep":42}"#,
            &["nestedProxyBearerSecret"],
        ),
        (
            r#"{"ctx":"Authorization:\tBearer\t\"tabQuotedSecret words\"","keep":42}"#,
            r#"{"ctx":"Authorization:\t<redacted>","keep":42}"#,
            &["tabQuotedSecret"],
        ),
        (
            r#"{"ctx":"Authorization: Bearer \\\"NestedAlpha NestedBeta words\\\"","keep":42}"#,
            r#"{"ctx":"Authorization: <redacted>","keep":42}"#,
            &["NestedAlpha", "NestedBeta"],
        ),
        (
            r#"{"ctx":"Authorization: Be\u0061rer EscapedSchemeSecret","keep":42}"#,
            r#"{"ctx":"Authorization: <redacted>","keep":42}"#,
            &["EscapedSchemeSecret"],
        ),
        (
            r#"{"ctx":"log Bearer \"standAloneRawSecret words\" done", "keep":42}"#,
            r#"{"ctx":"log Bearer <redacted> done", "keep":42}"#,
            &["standAloneRawSecret"],
        ),
        (
            "log Bearer plainTokenSecret tail",
            "log Bearer <redacted> tail",
            &["plainTokenSecret"],
        ),
        (
            "log Bearer\tPlainTabBearerSec tailKeep",
            "log Bearer\t<redacted> tailKeep",
            &["PlainTabBearerSec"],
        ),
        (
            "password=Bearer passBearerSecret tail",
            "password=<redacted> tail",
            &["passBearerSecret"],
        ),
    ];

    for (input, expected, forbidden) in exact_cases {
        let out = redact_text(input, &[], 8192);
        assert_eq!(&out, expected, "input: {input}");
        assert_no_leaks(&out, forbidden, input);
        assert_eq!(redact_text(&out, &[], 8192), out, "non-idempotent: {out}");
    }

    for key in AUTH_KEYS {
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
                assert_eq!(
                    redact_text(&input, &[], 8192),
                    format!("{key}: <redacted>{expected_tail}")
                );
            }

            for newline in ["\n", "\r\n"] {
                let malformed = format!(
                    "{key}: {scheme} username=\"lineUserSecret\", malformedLineSecret{newline}keepField=42"
                );
                let out = redact_text(&malformed, &[], 8192);
                assert!(out.contains(newline) && out.contains("keepField=42"));
                assert_no_leaks(&out, &["lineUserSecret", "malformedLineSecret"], &malformed);
            }
        }
    }

    for bypass in [
        "Authorization: <redacted> Bearer fakeBypassBearerSec status=200",
        r#"Authorization: <redacted> "fakeBypassQuotedSec words" status=200"#,
        r#"Authorization: <redacted> \"fakeBypassEscSec words\" status=200"#,
    ] {
        let out = redact_text(bypass, &[], 8192);
        assert_no_leaks(&out, &["fakeBypass"], bypass);
        assert!(out.contains("<redacted>"));
    }
}

#[test]
fn backslash_matrix_glued_quotes_and_escaped_whitespace_across_all_schemes() {
    // 0..=8 backslash parity matrix inside Digest username JSON.
    for backslashes in 0..=8usize {
        let bs = "\\".repeat(backslashes);
        for user_val in [
            format!("userAlpha{bs}userBeta"),
            format!("userAlpha{bs}\"userBeta"),
            format!("{bs}leadingSlashSecret"),
        ] {
            for key in AUTH_KEYS {
                let header =
                    format!("{key}: Digest username=\"{user_val}\", response=\"respMatrixSecret\"");
                let raw_json = json!({"ctx": header, "keep": 42}).to_string();
                let parsed = assert_json_redacted(
                    &raw_json,
                    &[],
                    8192,
                    &[
                        "userAlpha",
                        "userBeta",
                        "leadingSlashSecret",
                        "respMatrixSecret",
                    ],
                    &[],
                );
                if !user_val.contains('"') {
                    assert_eq!(parsed["ctx"], format!("{key}: <redacted>"));
                }
            }
        }
    }

    // Glued-quote probe.
    assert_json_redacted(
        r#"{"ctx":"Authorization: Bearer \"firstSecret\"glued\"secondSecret tail","keep":42}"#,
        &[],
        8192,
        &["firstSecret", "secondSecret", "glued"],
        &[],
    );

    // Wide adversarial matrix across all 7 schemes, 2 keys, raw/JSON, known/unknown secrets.
    let mut checked = 0usize;
    for scheme in ALL_SCHEMES {
        for key in AUTH_KEYS {
            for w in ESCAPED_AND_RAW_WS {
                let quoted = format!(
                    r#"{{"ctx":"{key}:{w}{scheme}{w}\"qAlphaSecret{w}qBetaSecret\"","keep":42}}"#
                );
                assert_json_redacted(&quoted, &[], 8192, &["qAlphaSecret", "qBetaSecret"], &[]);

                if scheme == "Digest" || scheme == "AWS4-HMAC-SHA256" {
                    let structured = format!(
                        r#"{{"ctx":"{key}:{w}{scheme}{w}username=\"uEscAlphaSecret\",{w}response=\"rEscBetaSecret\"","keep":42}}"#
                    );
                    assert_json_redacted(
                        &structured,
                        &[],
                        8192,
                        &["uEscAlphaSecret", "rEscBetaSecret"],
                        &[],
                    );
                }
            }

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
                for header in shapes {
                    for known in [false, true] {
                        let secrets: &[&str] = if known { &["AlphaCred"] } else { &[] };
                        let plain_out = redact_text(&format!("log {header} end"), secrets, 8192);
                        assert_no_leaks(&plain_out, &forbidden, &header);

                        let json_in = json!({"ctx": header, "keep": 42}).to_string();
                        assert_json_redacted(&json_in, secrets, 8192, &forbidden, &[]);
                        checked += 2;
                    }
                }
            }

            for newline in ["\n", "\r\n"] {
                let plain = format!(
                    "{key}: {scheme} \"LineAlphaSecret words\"{newline}NextLineField=keepMe"
                );
                let out = redact_text(&plain, &[], 8192);
                assert!(out.contains(newline) && out.contains("NextLineField=keepMe"));
                assert_no_leaks(&out, &["LineAlphaSecret"], &plain);

                let esc_nl = if newline == "\n" { r"\n" } else { r"\r\n" };
                let raw_in = format!(
                    r#"{{"ctx":"{key}: {scheme} \"RawEscLineAlphaSecret words\"{esc_nl}NextLineField=keepMe","keep":42}}"#
                );
                assert_json_redacted(
                    &raw_in,
                    &[],
                    8192,
                    &["RawEscLineAlphaSecret"],
                    &["NextLineField=keepMe"],
                );
            }

            for tail in [" status=200 tailKeep", " keepField=42", " tailKeep", ""] {
                let input = format!("{key}: {scheme} OpaqueCredSecretXYZ{tail}");
                let once = redact_text(&input, &[], 8192);
                assert_no_leaks(&once, &["OpaqueCredSecretXYZ"], &input);
                assert_eq!(redact_text(&once, &[], 8192), once);
                for field in ["status=200", "keepField=42", "tailKeep"] {
                    if tail.contains(field) {
                        assert!(once.contains(field), "{field} lost in {once}");
                    }
                }
            }
        }
    }
    assert!(checked >= 700, "matrix cases only {checked}");
}

#[test]
fn unicode_escaped_spellings_and_nested_json_layers_redact_safely() {
    // Escaped scheme letters & suspicious scheme fail-closed across all 7 schemes.
    for scheme in ALL_SCHEMES {
        for key in AUTH_KEYS {
            for idx in 0..scheme.chars().count() {
                let sp = unicode_escape_ascii(scheme, idx);
                for spelling in [sp.clone(), sp.to_uppercase()] {
                    let input =
                        json!({"ctx": format!("{key}: {spelling} EscapedSchemePayloadSecret99"), "keep": 42})
                            .to_string();
                    assert_json_redacted(&input, &[], 8192, &["EscapedSchemePayloadSecret99"], &[]);
                }
                let raw_in =
                    format!(r#"{{"ctx":"{key}: {sp} EscapedRawSchemeSecret88","keep":42}}"#);
                assert_json_redacted(&raw_in, &[], 8192, &["EscapedRawSchemeSecret88"], &[]);
            }
            let bad = format!(r#"{{"ctx":"{key}: Be\tarer SuspiciousSchemeSecret77","keep":42}}"#);
            assert_json_redacted(&bad, &[], 8192, &["SuspiciousSchemeSecret77"], &[]);
        }
    }

    // Standalone Bearer with escaped whitespace, escaped initial/all letters, and Unicode backslash.
    for w in ESCAPED_AND_RAW_WS {
        let input =
            format!(r#"{{"ctx":"prefix Bearer{w}StandaloneEscapedSecret suffix","keep":42}}"#);
        assert_json_redacted(&input, &[], 8192, &["StandaloneEscapedSecret"], &["suffix"]);
    }
    let escaped_bearer_cases = [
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
        (
            r#"{"ctx":"log \u005cu0062earer UnicodeChainSecretA words suffixKeep","keep":42}"#,
            "UnicodeChainSecretA",
        ),
        (
            r#"{"ctx":"log \u005c\u00750062earer UnicodeChainSecretB words suffixKeep","keep":42}"#,
            "UnicodeChainSecretB",
        ),
    ];
    for (input, secret) in escaped_bearer_cases {
        assert_json_redacted(input, &[], 8192, &[secret], &["suffixKeep"]);
    }

    // Multi-layer nested JSON (depths 1..=4 for auth headers, 1..=6 for standalone escaped Bearer).
    for scheme in ALL_SCHEMES {
        for key in AUTH_KEYS {
            for structured in [false, true] {
                let header = if structured && (scheme == "Digest" || scheme == "AWS4-HMAC-SHA256") {
                    format!(
                        "{key}: {scheme} username=\"NestUserAlphaSec\", response=\"NestRespBetaSec\""
                    )
                } else {
                    format!("{key}: {scheme} \"NestAlphaSec NestedBetaSec words\"")
                };
                let doc1 = json!({"ctx": header, "keep": 42}).to_string();
                assert_nested_json_layers(
                    &doc1,
                    4,
                    16384,
                    &[
                        "NestAlphaSec",
                        "NestBetaSec",
                        "NestUserAlphaSec",
                        "NestRespBetaSec",
                    ],
                    &[],
                );
            }
        }
    }

    for sp in [
        "Bearer",
        r"Be\u0061rer",
        r"\u0062earer",
        r"\u0042earer",
        r"\u0062\u0065\u0061\u0072\u0065\u0072",
    ] {
        for w in [r"\t", r"\u00a0", r"\u2003"] {
            for tok in ["NestStandAlphaPlain", r#"\"NestStandAlpha wordsBeta\""#] {
                let doc1 = format!(r#"{{"ctx":"prefix {sp}{w}{tok} suffixKeep","keep":42}}"#);
                assert_nested_json_layers(
                    &doc1,
                    6,
                    32768,
                    &["NestStandAlpha", "wordsBeta"],
                    &["suffixKeep"],
                );
            }
        }
    }

    // Tokenless forms (with or without trailing escaped quote) stay unchanged across depths 1..=6.
    for doc1 in [
        r#"{"ctx":"trailing Bearer ","keep":42}"#,
        r#"{"ctx":"trailing Bearer\t","keep":42}"#,
        r#"{"ctx":"trailing Be\u0061rer\u00a0","keep":42}"#,
        r#"{"ctx":"trailing \u0062earer\u2003","keep":42}"#,
        r#"{"ctx":"trailing \u0042earer ","keep":42}"#,
        r#"{"ctx":"trailing Bearer \"","keep":42}"#,
        r#"{"ctx":"trailing Be\u0061rer \u00a0\"","keep":42}"#,
        r#"{"ctx":"trailing Bearer \t\"","keep":42}"#,
        r#"{"ctx":"trailing Bearer \u2003\"","keep":42}"#,
    ] {
        assert_nested_json_unchanged(doc1, 6, 16384);
    }

    // 8-layer JSON wrap (128 consecutive backslashes before u0062) + tokenless parity.
    for base in [
        "prefix \\u0062earer\\tLayerEightSecretToken suffixKeep",
        "prefix \\u0062earer\\t\"LayerEightQuotedSecret words\" suffixKeep",
    ] {
        let mut enc = base.to_string();
        for _ in 0..7 {
            enc = serde_json::to_string(&enc).unwrap();
        }
        let u_rel = enc.find("u0062").expect("u0062 substring present");
        let bs_count = enc[..u_rel]
            .chars()
            .rev()
            .take_while(|c| *c == '\\')
            .count();
        assert_eq!(bs_count, 128);
        let input = format!("{{\"ctx\":{enc},\"keep\":42}}");
        let v = assert_json_redacted(
            &input,
            &[],
            2_000_000,
            &["LayerEightSecretToken", "LayerEightQuotedSecret"],
            &[],
        );
        assert!(v["ctx"].as_str().unwrap_or("").contains("suffixKeep"));
    }
    for base in ["trailing \\u0062earer\\u00a0", "trailing \\u0062earer "] {
        let mut enc = serde_json::to_string(base).unwrap();
        for layer in 1..=7usize {
            if layer > 1 {
                enc = serde_json::to_string(&enc).unwrap();
            }
            let input = format!("{{\"ctx\":{enc},\"keep\":42}}");
            assert_eq!(
                redact_text(&input, &[], 2_000_000),
                input,
                "tokenless changed at layer {layer}"
            );
        }
    }

    // Invalid/incomplete escapes and >128 backslash runs remain valid JSON without leaking.
    for input in [
        r#"{"ctx":"prefix \u0062earer \\u00zzInvalidEscSecret suffixKeep","keep":42}"#,
        r#"{"ctx":"prefix \u0062earer \\u00IncompleteEscSecret suffixKeep","keep":42}"#,
        r#"{"ctx":"prefix Bearer trailingBackslash\\","keep":42}"#,
        r#"{"ctx":"prefix \u005cu0062earer \\u123UnterminatedEscSec","keep":42}"#,
    ] {
        assert_json_redacted(
            input,
            &[],
            16384,
            &[
                "InvalidEscSecret",
                "IncompleteEscSecret",
                "UnterminatedEscSec",
            ],
            &[],
        );
    }
    let beyond = json!({
        "ctx": format!("prefix {}u0062earer DeepBeyondSecretToken", "\\".repeat(300)),
        "keep": 42
    })
    .to_string();
    assert_json_redacted(&beyond, &[], 100_000, &["DeepBeyondSecretToken"], &[]);
}

#[test]
fn window_boundaries_long_tokens_nested_objects_and_linear_performance() {
    // 16 KiB window boundaries and long tokens / whitespace.
    let boundary_tok = format!("Bearer {}R7TailSecret", "A".repeat(16377));
    assert_no_leaks(
        &redact_text(&boundary_tok, &[], 32768),
        &["R7TailSecret"],
        "16k redact_text",
    );
    assert_no_leaks(
        &redact_log_line(&boundary_tok, &[]),
        &["R7TailSecret", "R7Tail"],
        "16k redact_log_line",
    );

    for pad in [16370usize, 16377, 16383, 16384, 16385, 20000, 40000] {
        let plain = format!(
            "Bearer {}MARKER_TAIL_SECRET_99 suffixAfterLong",
            "B".repeat(pad)
        );
        let p_out = redact_text(&plain, &[], 100_000);
        assert_no_leaks(
            &p_out,
            &["MARKER_TAIL_SECRET_99", &"B".repeat(200)],
            "long plain",
        );
        assert!(p_out.contains("suffixAfterLong"));

        let j_in = format!(
            "{{\"ctx\":\"Bearer {}MARKER_TAIL_SECRET_99 suffixAfterLong\",\"keep\":42}}",
            "B".repeat(pad)
        );
        assert_json_redacted(
            &j_in,
            &[],
            100_000,
            &["MARKER_TAIL_SECRET_99"],
            &["suffixAfterLong"],
        );

        let mut nested = serde_json::to_string(&format!(
            "Bearer {}MARKER_TAIL_SECRET_99 suffixKeep",
            "B".repeat(pad)
        ))
        .unwrap();
        for _ in 2..=4 {
            nested = json!({"ctx": nested, "keep": 42}).to_string();
        }
        assert_json_redacted(
            &nested,
            &[],
            100_000,
            &["MARKER_TAIL_SECRET_99"],
            &["suffixKeep"],
        );
    }

    for ws_pad in [16383usize, 16384, 16385, 20000] {
        let ws_long = format!(
            "{{\"ctx\":\"Bearer{}AfterLongWsSecret tailKeep\",\"keep\":42}}",
            " ".repeat(ws_pad)
        );
        assert_json_redacted(
            &ws_long,
            &[],
            100_000,
            &["AfterLongWsSecret"],
            &["tailKeep"],
        );

        let tab_long = format!(
            "{{\"ctx\":\"Bearer{}AfterLongTabSecret\",\"keep\":42}}",
            r"\t".repeat(ws_pad / 2 + 1)
        );
        assert_json_redacted(&tab_long, &[], 100_000, &["AfterLongTabSecret"], &[]);
    }

    // Nested JSON credential objects & unicode-escaped keys.
    let inner_obj = r#"{"authorization":"Basic dXNlcjpwYXNz","password":"hunter2","uuid":"550e8400-e29b-41d4-a716-446655440000"}"#;
    let literal = format!(r#"{{"msg":"{inner_obj}"}}"#);
    let lit_out = redact_text(&literal, &[], 8192);
    assert_no_leaks(
        &lit_out,
        &[
            "Basic",
            "dXNlcjpwYXNz",
            "hunter2",
            "550e8400-e29b-41d4-a716-446655440000",
        ],
        "literal nested object",
    );
    assert_eq!(lit_out.matches(REDACTED_PLACEHOLDER).count(), 3);

    let outer = json!({"msg": inner_obj, "keep": 42}).to_string();
    assert_json_redacted_once(
        &outer,
        &[],
        8192,
        &[
            "Basic",
            "dXNlcjpwYXNz",
            "hunter2",
            "550e8400-e29b-41d4-a716-446655440000",
        ],
        &[],
    );

    for esc_input in [
        r#"{"\u0070assword":"hunter2","keep":42}"#,
        r#"{"pass\u0077ord":"hunter2","keep":42}"#,
    ] {
        assert_json_redacted(esc_input, &[], 8192, &["hunter2"], &[]);
    }
    let ws_nested = json!({
        "msg": "{\t\"password\" \t:\t\"hunter2\" ,\t\"token\"\u{00A0}: \"tokSecret99\"\t}",
        "keep": 42
    })
    .to_string();
    assert_json_redacted(&ws_nested, &[], 8192, &["hunter2", "tokSecret99"], &[]);

    // Linear performance on 16k single-line assignments.
    let input = "pwd=1  ".repeat(16_000);
    let expected = "pwd=<redacted>  ".repeat(16_000);
    let start = Instant::now();
    let out = redact_text(&input, &[], expected.len() + 1024);
    assert_eq!(out, expected);
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "16k single-line assignments took {:?} (expected linear <1.5s)",
        start.elapsed()
    );
}
