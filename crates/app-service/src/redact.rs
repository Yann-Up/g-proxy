const MAX_ERROR_CHARS: usize = 600;

pub(crate) fn redact_text(raw: &str, secrets: &[&str]) -> String {
    let redacted = service_ipc::redact::redact_text(raw, secrets, MAX_ERROR_CHARS);
    redacted.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn url_display(url: &str) -> String {
    service_ipc::redact::redact_url_summary(url)
}

pub(crate) fn url_host_hint(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .filter(|h| !h.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_text_delegates_to_shared_service_ipc_redactor() {
        let cases = [
            (
                "trojan://trojanPassSecret@example.com:443?x=1 done",
                &[][..],
                &["trojanPassSecret"][..],
            ),
            (
                r#"{"password":"outer \"inner secret words\" tailsecret","access_token":"tokSecret"}"#,
                &[][..],
                &["inner", "secret", "tailsecret", "tokSecret"][..],
            ),
            (
                "socks5://u:socksPwSecret@127.0.0.1:1080 wss://u:wssPwSecret@example.com/p?token=qs after",
                &[][..],
                &["socksPwSecret", "wssPwSecret", "qs"][..],
            ),
            (
                "https://example.com/sub-controllerSecret-value-tail@h done",
                &["controllerSecret"][..],
                &["controllerSecret"][..],
            ),
        ];
        for (input, secrets, forbidden) in cases {
            let out = redact_text(input, secrets);
            let expected = service_ipc::redact::redact_text(input, secrets, MAX_ERROR_CHARS)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(
                out, expected,
                "app-service redactor drifted from service-ipc"
            );
            assert_eq!(
                out,
                core_manager::logs::redact_line(input, secrets)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
                "app-service and core-manager redact_line disagree"
            );
            for f in forbidden {
                assert!(!out.contains(f), "leaked {f} from {input}: {out}");
            }
        }
    }

    #[test]
    fn unicode_whitespace_and_non_matching_bearer_consistent_across_modules() {
        let cases = [
            "Bearer\u{00A0}UnicodeSpaceSecret",
            "password\u{2003}=\u{00A0}AssignUnicodeSecret after",
            "prefix notbearer suffix embearer bearer_nope",
            "log notbearer keep Bearer\u{2003}RealToken keep password\u{00A0}=PwTail end",
        ];
        for input in cases {
            let out = redact_text(input, &[]);
            let collapsed = |s: String| s.split_whitespace().collect::<Vec<_>>().join(" ");
            assert_eq!(
                out,
                collapsed(service_ipc::redact::redact_text(
                    input,
                    &[],
                    MAX_ERROR_CHARS
                )),
                "service-ipc mismatch for {input}"
            );
            assert_eq!(
                out,
                collapsed(core_manager::logs::redact_line(input, &[])),
                "core-manager logs mismatch for {input}"
            );
            assert_eq!(
                core_manager::logs::redact_line(input, &[]),
                service_ipc::redact::redact_log_line(input, &[])
            );
            for bad in [
                "UnicodeSpaceSecret",
                "AssignUnicodeSecret",
                "RealToken",
                "PwTail",
            ] {
                assert!(!out.contains(bad), "leaked {bad} in {out}");
            }
        }
        assert_eq!(
            redact_text("prefix notbearer suffix", &[]),
            "prefix notbearer suffix"
        );
        let mixed = redact_text("a notbearer b Bearer\u{2003}TokSecret c", &[]);
        assert!(
            mixed.contains("a notbearer b ") && mixed.ends_with(" c"),
            "{mixed}"
        );
    }

    #[test]
    fn url_display_redacts_userinfo_path_query_and_fragment() {
        let d = url_display("trojan://passSecret@example.com:443/sub?q=secret#frag");
        assert!(!d.contains("passSecret") && !d.contains("q=secret"));
        assert_eq!(d, "trojan://example.com:443/<redacted>");
        assert_eq!(url_display("not a url"), "<redacted-url>");
        assert_eq!(
            url_host_hint("wss://example.com:8443/ws"),
            Some("example.com".to_string())
        );
    }
}
