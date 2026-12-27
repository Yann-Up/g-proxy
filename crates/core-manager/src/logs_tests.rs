use super::*;

#[test]
fn redacts_secrets_bearer_urls_and_passwords() {
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let line = format!(
        "connect via https://sub.example.com/token/path?token=abc123 failed secret={secret} Authorization: Bearer {secret} password=hunter2 token=tok999 Bearer abc.def.ghi"
    );
    let clean = redact_line(&line, &[secret]);
    assert!(!clean.contains(secret), "secret leaked: {clean}");
    assert!(!clean.contains("abc123"), "url query leaked: {clean}");
    assert!(
        !clean.contains("/token/path"),
        "url credential path leaked: {clean}"
    );
    assert!(!clean.contains("hunter2"), "password leaked: {clean}");
    assert!(!clean.contains("tok999"), "token leaked: {clean}");
    assert!(
        !clean.contains("abc.def.ghi"),
        "bearer token leaked: {clean}"
    );
    assert!(clean.contains("https://sub.example.com/<redacted>"));
}

#[test]
fn embedded_urls_quotes_and_credential_key_variants_redacted() {
    let cases = [
        (
            "url=https://host/private?token=abc123",
            &["abc123", "/private", "token=abc123"][..],
        ),
        (
            "(https://sub.example.com/a%2Fb?token=xyz987)",
            &["xyz987", "a%2Fb", "/a%2Fb"],
        ),
        (
            "\"https://sub.example.com/secret-path?q=hidden42\",",
            &["hidden42", "secret-path", "q=hidden42"],
        ),
        ("Password=HunterPass123", &["HunterPass123"]),
        ("PASSWORD=UpperSecret987 next=1", &["UpperSecret987"]),
        ("password=\"quoted pw 123\" tail", &["quoted pw 123"]),
        (
            "{\"password\":\"json-pass-77\",\"token\":\"json-tok-88\"}",
            &["json-pass-77", "json-tok-88"],
        ),
        (
            "Authorization: Bearer header.token.123",
            &["header.token.123"],
        ),
        (
            "proxy connect failed url='https://node.example/p?secret=insideurl' end",
            &["insideurl"],
        ),
    ];
    for (input, secrets) in cases {
        let out = redact_line(input, &[]);
        for s in secrets {
            assert!(!out.contains(s), "leaked {s:?} from {input:?}: {out}");
        }
        assert!(
            out.contains("<redacted>"),
            "expected redaction marker in {out}"
        );
    }
}

#[tokio::test]
async fn exact_bytes_in_ring_files_and_error_summaries_have_no_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let (mut w1, r1) = tokio::io::duplex(262_144);
    let (w2, r2) = tokio::io::duplex(1024);
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut tasks = spawn_log_drain(
        r1,
        r2,
        dir.path().to_path_buf(),
        vec![secret.to_string()],
        4096,
        4,
    );
    let template = format!(
        "url=https://sub.example.com/private/xyz?token=querysecret123 password=pwsecret456 Password=\"quoted secret 789\" \"Authorization\": \"Bearer tokensecret111\" rawsecret={secret}\n"
    );
    for i in 0..300 {
        let line = format!("{i:04}: {template}");
        tokio::io::AsyncWriteExt::write_all(&mut w1, line.as_bytes())
            .await
            .unwrap();
    }
    drop(w1);
    drop(w2);

    tokio::time::timeout(std::time::Duration::from_secs(5), &mut tasks.task)
        .await
        .expect("log drain and file writer must finish after pipes close")
        .unwrap();

    let summary = tasks.buffer.summary(200);
    let mut file_blobs = Vec::new();
    for entry in fs::read_dir(dir.path()).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("core.log")
        {
            file_blobs.push(String::from_utf8(fs::read(&p).unwrap()).unwrap());
        }
    }
    assert!(!file_blobs.is_empty());
    let combined_files = file_blobs.join("\n");
    for bad in [
        "querysecret123",
        "pwsecret456",
        "quoted secret 789",
        "tokensecret111",
        secret,
        "/private/xyz",
    ] {
        assert!(
            !summary.contains(bad),
            "memory summary leaked {bad}: {summary}"
        );
        assert!(!combined_files.contains(bad), "rotated files leaked {bad}");
    }
    assert!(combined_files.contains("https://sub.example.com/<redacted>"));
    assert!(summary.contains("<redacted>"));

    // Error summary path uses the same redactor.
    let err_summary = crate::supervisor::redact_for_error(&template, secret);
    assert!(!err_summary.contains("querysecret123"));
    assert!(!err_summary.contains("pwsecret456"));
    assert!(!err_summary.contains(secret));
}

#[test]
fn delegates_to_service_ipc_redactor_with_consistent_output() {
    let cases = [
        "trojan://trojanPassSecret@example.com:443?x=1 after",
        r#"password="outer "inner secret words" trailingsecret" tailmarker"#,
        r#"{"access_token":"at-secret","api_key":"ak-secret"}"#,
        "socks5://u:socksSecret@127.0.0.1:1080 socks://u:socksSecret2@127.0.0.1:1081",
        "wss://u:wssSecret@example.com/ws?token=tokSecret wss://example.com/<redacted>",
        "wg://wireguardSecret@example.com:51820 http://u:httpSecret@example.com/p?q=1",
    ];
    for input in cases {
        assert_eq!(
            redact_line(input, &[]),
            service_ipc::redact::redact_log_line(input, &[]),
            "drift from shared redactor for {input}"
        );
        assert_eq!(
            redact_line(input, &[]),
            service_ipc::redact::redact_text(input, &[], service_ipc::redact::MAX_LOG_LINE_CHARS)
        );
    }
}

#[test]
fn unicode_whitespace_and_non_matching_bearer_match_shared_redactor() {
    let cases = [
        "Bearer\u{00A0}UnicodeSpaceSecret",
        "Bearer\u{2003}EmSpaceSecret password\u{00A0}=\u{2003}AfterNbspSecret tail",
        "\"access_token\"\u{2003}:\u{00A0}\"TokenAfterUnicodeSpace\"",
        "prefix notbearer suffix embearer_token bearer_nope",
        "head notbearer keep Bearer\u{00A0}SecretInside\u{3000}tail-end",
        "password\u{3000}=\u{00A0}IdeographicSpaceSecret after",
    ];
    for input in cases {
        let clean = redact_line(input, &[]);
        assert_eq!(clean, service_ipc::redact::redact_log_line(input, &[]));
        assert_eq!(
            clean,
            service_ipc::redact::redact_text(input, &[], service_ipc::redact::MAX_LOG_LINE_CHARS)
        );
        for bad in [
            "UnicodeSpaceSecret",
            "EmSpaceSecret",
            "AfterNbspSecret",
            "TokenAfterUnicodeSpace",
            "SecretInside",
            "IdeographicSpaceSecret",
        ] {
            assert!(!clean.contains(bad), "leaked {bad} in {clean}");
        }
    }
    assert_eq!(
        redact_line("prefix notbearer suffix", &[]),
        "prefix notbearer suffix"
    );
    let mixed = redact_line(
        "head notbearer Bearer\u{2003}SecretA end1 embearer end2",
        &[],
    );
    assert!(
        mixed.starts_with("head notbearer Bearer") && mixed.ends_with("end1 embearer end2"),
        "{mixed}"
    );
    assert!(!mixed.contains("SecretA"));
}

#[test]
fn framer_caps_unbroken_lines() {
    let mut framer = LineFramer::new();
    let mut out = Vec::new();
    framer.feed(&vec![b'x'; 50_000], &mut out);
    assert_eq!(
        out.len(),
        0,
        "no newline yet but framer buffered without emitting"
    );
    framer.feed(b"\nok\n", &mut out);
    assert_eq!(out.len(), 2);
    assert!(out[0].ends_with("[truncated]"));
    assert!(out[0].starts_with(&"x".repeat(MAX_LINE_BYTES)));
    assert_eq!(out[1], "ok");
}

#[test]
fn rotation_bounds_total_file_volume() {
    let dir = tempfile::tempdir().unwrap();
    let mut rot = RotatingFile::new(dir.path(), "core.log", 4096, 2).unwrap();
    for i in 0..200 {
        rot.write_line(&format!("line {i:04} {}", "a".repeat(100)))
            .unwrap();
    }
    let mut total = 0u64;
    let mut count = 0;
    for e in fs::read_dir(dir.path()).unwrap() {
        total += e.unwrap().metadata().unwrap().len();
        count += 1;
    }
    assert_eq!(count, 3, "expected base + 2 backups, found {count} files");
    assert!(total <= 3 * 5000, "total log volume not bounded: {total}");
}

#[tokio::test]
async fn log_drain_bounds_memory_and_redacts_secret() {
    let dir = tempfile::tempdir().unwrap();
    let (tx1, rx1) = tokio::io::duplex(65536);
    let (tx2, rx2) = tokio::io::duplex(65536);
    let tasks = spawn_log_drain(
        rx1,
        rx2,
        dir.path().to_path_buf(),
        vec!["s3cr3t-value".into()],
        65536,
        1,
    );
    let mut w1 = tx1;
    for i in 0..1000 {
        tokio::io::AsyncWriteExt::write_all(
            &mut w1,
            format!("line {i} password=s3cr3t-value\n").as_bytes(),
        )
        .await
        .unwrap();
    }
    drop(w1);
    drop(tx2);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(tasks.buffer.tail(2000).len(), MAX_MEMORY_LOG_LINES);
    assert!(tasks.buffer.summary(200).contains("<redacted>"));
    assert!(!tasks.buffer.summary(200).contains("s3cr3t-value"));
}

#[cfg(windows)]
#[test]
fn failed_rotation_preserves_size_retries_next_write_and_bounds_disk() {
    use crate::atomic_write::is_sharing_or_lock_violation;

    let dir = tempfile::tempdir().unwrap();
    let mut rot = RotatingFile::new(dir.path(), "core.log", 4096, 1).unwrap();
    let line = format!("{}\n", "a".repeat(900));
    for _ in 0..4 {
        rot.write_line(line.trim_end_matches('\n')).unwrap();
    }
    rot.flush().unwrap();
    let base = dir.path().join("core.log");
    let size_before = fs::metadata(&base).unwrap().len();
    assert_eq!(size_before, rot.current_size);
    assert!(size_before > 0 && size_before < 4096);

    // Deny FILE_SHARE_DELETE while permitting read/write: rename of core.log fails with
    // ERROR_SHARING_VIOLATION / ERROR_ACCESS_DENIED while append remains possible.
    use std::os::windows::fs::OpenOptionsExt;
    let reader_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0x0000_0001 | 0x0000_0002)
        .open(&base)
        .unwrap();

    let next_line = format!("{}\n", "b".repeat(900));
    let next_line_no_nl = next_line.trim_end_matches('\n');
    for _ in 0..2 {
        let err = rot.write_line(next_line_no_nl).unwrap_err();
        assert!(
            is_sharing_or_lock_violation(&err) || err.kind() == io::ErrorKind::PermissionDenied,
            "unexpected rotation error: {err:?}"
        );
        assert!(
            rot.current_size >= size_before,
            "failed rotation must not reset size counter: {}",
            rot.current_size
        );
        assert_eq!(
            fs::metadata(&base).unwrap().len(),
            size_before,
            "core.log grew while rotation was failing"
        );
        assert!(!dir.path().join("core.log.1").exists());
    }

    drop(reader_lock);
    rot.write_line(next_line_no_nl).unwrap();
    rot.flush().unwrap();
    assert_eq!(
        fs::metadata(dir.path().join("core.log.1")).unwrap().len(),
        size_before
    );
    assert_eq!(fs::metadata(&base).unwrap().len(), next_line.len() as u64);
}

#[test]
fn diagnostic_redaction_masks_home_uuid_jwt_hex_urls_and_punctuation() {
    let home = Path::new(r"C:\Users\Victim.User");
    let jwt =
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzZWNyZXQifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let hex_tok = "0123456789abcdef0123456789abcdef0123456789abcdef";
    let raw = format!(
        r#"proc=C:\Users\Victim.User\AppData\Local\chrome.exe alt=c:/users/victim.user/bin.exe sibling=C:\Users\Victim.User2\keep.exe uuid=550e8400-e29b-41d4-a716-446655440000 bare 6ba7b810-9dad-11d1-80b4-00c04fd430c8 jwt={jwt} hex={hex_tok} url=https://user:UrlPass@sub.example.com/priv/path?token=QueryTok),"#
    ) + " password=PwdPunct! end Authorization: Bearer BearTok123";
    let out = redact_diagnostic_log_line(&raw, &["ExplicitSecret123"], Some(home), 4096);
    for bad in [
        r"Victim.User\AppData",
        "Victim.User/bin",
        "c:/users/victim.user",
        "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        jwt,
        hex_tok,
        "UrlPass",
        "QueryTok",
        "PwdPunct",
        "BearTok123",
    ] {
        assert!(!out.contains(bad), "leaked {bad} in {out}");
    }
    assert!(
        out.contains("<home>\\AppData\\Local\\chrome.exe") || out.contains("<home>/AppData"),
        "{out}"
    );
    assert!(
        out.contains(r"sibling=C:\Users\Victim.User2\keep.exe"),
        "{out}"
    );

    let unclean_home = redact_user_home_prefix(r"C:\Users\Victim.User2\a.txt", home);
    assert_eq!(unclean_home, r"C:\Users\Victim.User2\a.txt");
}

#[test]
fn diagnostic_redaction_covers_hyphen_prefixed_urls_and_custom_schemes() {
    for input in [
        "trailing-https://u:p@example.com/a/b?q=qsSecret done",
        "ctx:(wss://user:wsPass@example.com:8443/ws/path?auth=wssQuery).",
        "custom-vpn://user:customPass@node.example.com:443/cfg?key=customKey;",
    ] {
        let out = redact_diagnostic_log_line(input, &[], None, 1024);
        for bad in [
            "qsSecret",
            "wsPass",
            "wssQuery",
            "customPass",
            "customKey",
            "/a/b",
            "/ws/path",
        ] {
            assert!(!out.contains(bad), "leaked {bad} from {input} in {out}");
        }
    }
}

#[test]
fn diagnostic_redaction_enforces_char_bound_and_flattens_log_newlines() {
    let raw = "prefix\nline2 password=SecretPw123 ".to_string() + &"中文测试".repeat(200);
    let out = redact_diagnostic_log_line(&raw, &[], None, 80);
    assert!(!out.contains('\n'));
    assert!(!out.contains("SecretPw123"));
    assert!(out.chars().count() <= 81, "{}", out.chars().count());
}

#[test]
fn ordinary_redact_line_masks_process_path_rule_payloads_and_home_prefix() {
    let home = current_user_home_dir().unwrap_or_else(|| PathBuf::from(r"C:\Users\EnvHomeUser"));
    let fake_user_path = r"C:\Users\FakeProcVictim\SecretDir\Browser.exe";
    let other_path = r"D:\OtherRoot\HiddenTools\worker.exe";
    let rule_path = r"E:\RulePayloadDir\payload-name.exe";
    let raw = format!(
        "json={{\"processPath\":\"{fake_user_path}\"}}\nkv processPath={other_path}\nsnake process_path: {rule_path}\n\
         rule=PROCESS-PATH,{rule_path},Proxy\nlower=process-path,{other_path},DIRECT\nhome={}",
        home.join("AppData/Local/PrivateDir/under-home.exe")
            .display()
    );
    let out = redact_line(&raw, &[]);
    for bad in [
        "FakeProcVictim",
        "SecretDir",
        "Browser.exe",
        "HiddenTools",
        "worker.exe",
        "RulePayloadDir",
        "payload-name.exe",
        &format!(
            "{}\\AppData",
            home.to_string_lossy().trim_end_matches(['\\', '/'])
        ),
    ] {
        assert!(
            !out.contains(bad),
            "ordinary redact_line leaked {bad}: {out}"
        );
    }
    if let Some(user) = home.file_name().and_then(|s| s.to_str())
        && user.len() >= 3
    {
        assert!(!out.contains(user), "home username {user} leaked in {out}");
    }
    assert!(out.contains("PROCESS-PATH,<redacted>"), "{out}");
    assert!(!out.contains(",Proxy") && !out.contains("DIRECT"), "{out}");
    assert!(out.contains("<home>"), "{out}");

    let json_escaped = r#"{"processPath":"C:\\Users\\EscVictim\\Dir With No Spaces\\app.exe"}"#;
    let clean_json = redact_line(json_escaped, &[]);
    assert!(
        !clean_json.contains("EscVictim") && !clean_json.contains("app.exe"),
        "{clean_json}"
    );
    assert!(clean_json.contains("<redacted>"));

    let diag = redact_diagnostic_log_line(&raw, &[], home.parent(), 4096);
    assert!(
        !diag.contains("FakeProcVictim") && !diag.contains("RulePayloadDir"),
        "{diag}"
    );
}

#[test]
fn space_containing_process_paths_never_leave_fragments_in_logs_or_diagnostics() {
    let cases = [
        r"rule=PROCESS-PATH,C:\Program Files\PrivateApp\payload.exe,Proxy",
        r"rule=PROCESS-PATH,C:\Program Files\PrivateApp\payload.exe",
        r"rule=PROCESS-PATH,C:\Program Files\PrivateApp\A,B.exe",
        r#"msg="rule PROCESS-PATH,C:\Program Files\PrivateApp\payload.exe,Proxy""#,
        r#"msg="rule PROCESS-PATH,C:\Program Files\PrivateApp\payload.exe""#,
        r"processPath=C:\Program Files\PrivateApp\payload.exe",
        r"process_path=C:\Program Files\PrivateApp\payload.exe",
        r#"msg="processPath=C:\Program Files\PrivateApp\payload.exe""#,
        r#"msg='process_path=C:\Program Files\PrivateApp\payload.exe'"#,
        r"processPath=C:\Program Files\PrivateApp\payload.exe ambiguousTailWords",
        r"PROCESS-PATH,C:\Program Files\PrivateApp,Secret",
        r"PROCESS-PATH,C:\Program Files\PrivateApp,Release",
        r"PROCESS-PATH,C:\Program Files\PrivateApp\part,Secret",
        r"PROCESS-PATH,C:\Program Files\PrivateApp\part,Release",
        r#"msg="PROCESS-PATH,C:\Program Files\PrivateApp,Secret""#,
        r#"msg="PROCESS-PATH,C:\Program Files\PrivateApp,Release""#,
        r"PROCESS-PATH-WILDCARD,C:\Program Files\PrivateApp\*,Secret,Proxy",
    ];
    for input in cases {
        let line = redact_line(input, &[]);
        let diag_line = redact_diagnostic_log_line(input, &[], None, 4096);
        let diag_text = redact_diagnostic_text(input, &[], None, 4096);
        for out in [&line, &diag_line, &diag_text] {
            for bad in [
                "PrivateApp",
                "payload.exe",
                "Program Files",
                "Files\\",
                "ambiguousTailWords",
                ",Secret",
                ",Release",
                ",Proxy",
                "Secret,",
            ] {
                assert!(!out.contains(bad), "leaked {bad} from {input} in {out}");
            }
            assert!(out.contains("<redacted>"), "{out}");
            if input.starts_with("PROCESS-PATH") {
                assert!(
                    out.starts_with("PROCESS-PATH") && out.ends_with("<redacted>"),
                    "payload after rule-type prefix not fully redacted in {out}"
                );
            }
            if input.starts_with(r#"msg=""#) {
                assert!(out.ends_with('"'), "outer msg quote not preserved: {out}");
            }
            if input.starts_with(r#"msg='"#) {
                assert!(
                    out.ends_with('\''),
                    "outer msg single quote not preserved: {out}"
                );
            }
        }
    }

    assert_eq!(
        redact_line(r"PROCESS-PATH,C:\Program Files\PrivateApp,Secret", &[]),
        "PROCESS-PATH,<redacted>"
    );
    assert_eq!(
        redact_line(
            r#"msg="PROCESS-PATH,C:\Program Files\PrivateApp,Release""#,
            &[]
        ),
        r#"msg="PROCESS-PATH,<redacted>""#
    );
    assert_eq!(
        redact_line(
            r"PROCESS-PATH,C:\Program Files\PrivateApp,Proxy,DIRECT",
            &[]
        ),
        "PROCESS-PATH,<redacted>"
    );
    assert_eq!(
        redact_line(r"PROCESS-NAME,C:\Program Files\KeepApp\name.exe,Proxy", &[]),
        r"PROCESS-NAME,C:\Program Files\KeepApp\name.exe,Proxy"
    );

    let multi_line = "processPath=C:\\Program Files\\PrivateApp\\first.exe\nPROCESS-PATH,C:\\Program Files\\PrivateApp\\second.exe,Proxy\nnext-key=keep-sentinel";
    let clean_line = redact_line(multi_line, &[]);
    let clean_diag = redact_diagnostic_text(multi_line, &[], None, 4096);
    for out in [&clean_line, &clean_diag] {
        for bad in [
            "PrivateApp",
            "first.exe",
            "second.exe",
            "Program Files",
            ",Proxy",
        ] {
            assert!(!out.contains(bad), "leaked {bad} in {out}");
        }
        assert!(
            out.contains("next-key=keep-sentinel"),
            "line boundary crossed: {out}"
        );
    }
}

#[test]
fn diagnostic_text_redacts_unquoted_space_yaml_scalars_without_eating_next_key() {
    let yaml = "rules:\n  - PROCESS-PATH,C:\\Program Files\\PrivateApp\\payload.exe,Proxy\n  - PROCESS-PATH,C:\\Program Files\\PrivateApp\\no-policy.exe\n  - PROCESS-PATH,C:\\Program Files\\PrivateApp,Secret\n  - PROCESS-PATH,C:\\Program Files\\PrivateApp,Release\nnote: processPath=C:\\Program Files\\PrivateApp\\yaml-value.exe\nnext-key: keep-me";
    for out in [
        redact_diagnostic_text(yaml, &[], None, 16_384),
        redact_diagnostic_log_line(yaml, &[], None, 16_384),
    ] {
        for bad in [
            "PrivateApp",
            "payload.exe",
            "no-policy",
            "yaml-value",
            "Program Files",
            ",Proxy",
            ",Secret",
            ",Release",
        ] {
            assert!(!out.contains(bad), "leaked {bad} in {out}");
        }
    }
    let pretty = redact_diagnostic_text(yaml, &[], None, 16_384);
    assert!(pretty.contains("next-key: keep-me"), "{pretty}");
    assert!(pretty.contains("PROCESS-PATH,<redacted>"), "{pretty}");
}
