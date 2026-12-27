use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::harness::{fixture_env, seed_profile, spawn_opts};
use crate::{
    AppCommand, HostKind, LogLine, MAX_DIAGNOSTIC_BUNDLE_BYTES, MAX_DIAGNOSTIC_LOG_ENTRIES,
    default_diagnostic_file_name, redact_diagnostic_error_text, validate_diagnostic_destination,
};
use core_manager::settings::SettingsStore;

const CTRL_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn set_controller_secret(paths: &core_manager::AppPaths) {
    let store = SettingsStore::from_paths(paths.clone());
    let mut settings = store.load().unwrap();
    settings.controller_secret = CTRL_SECRET.to_string();
    store.save(&settings).unwrap();
}

fn seed_logs(count: usize, payload: impl Fn(usize) -> String) -> Vec<LogLine> {
    (0..count)
        .map(|i| LogLine {
            seq: i as u64,
            log_type: if i % 3 == 0 { "INFO" } else { "WARNING" }.to_string(),
            payload: payload(i),
        })
        .collect()
}

fn assert_clean_bundle(bytes: &[u8], forbidden: &[&str]) -> Value {
    let text = std::str::from_utf8(bytes).expect("bundle is valid UTF-8");
    for bad in forbidden {
        assert!(
            !text.contains(bad),
            "forbidden marker {bad} leaked in bundle"
        );
    }
    serde_json::from_str::<Value>(text).expect("bundle is valid JSON")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_and_service_app_actor_export_redacted_bounded_bundles() {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (pid, _rev) = seed_profile(&paths);
    let merge_path = paths.merge_yaml(&pid).unwrap();
    fs::write(
        &merge_path,
        "prepend-proxy-groups:\n  - name: MergeOnlyGroup\n    type: select\n    proxies: [DIRECT]\nprepend-rules:\n  - PROCESS-PATH,C:\\Program Files\\PrivateApp\\ExportRule.exe,Proxy\nsecret: MergeSecretShouldNotLeak77\ncustom-api-token: MergeTokenShouldNotLeak88\n",
    )
    .unwrap();
    let mut opts = super::harness::base_options(&paths, &local, &service, &world);
    set_controller_secret(&paths);
    opts.command_capacity = 64;
    let handle = spawn_opts(opts).await;

    let home = std::env::var("USERPROFILE")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\FixtureUser"));
    let home_text = home.to_string_lossy().to_string();
    let user_name = home
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    let mut log_specs = seed_logs(620, |i| {
        format!(
            "line {i} pid-path={} url=https://user:SubPassSecret@sub.example.com/cred/path?token=QuerySecret123 token=inlineToken{i:04} uuid=6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            home.join("AppData/Local/Browser/chrome.exe").display()
        )
    });
    if let Some(last) = log_specs.last_mut() {
        last.payload = format!(
            "Authorization: Bearer {CTRL_SECRET} password=PlainPwSecret {CTRL_SECRET} trailing-https://u:p@example.com/a/b?q=qsSecret msg=\"processPath=C:\\Program Files\\PrivateApp\\MsgPath.exe\""
        );
        log_specs[600].payload =
            r"rule=PROCESS-PATH,C:\Program Files\PrivateApp\RulePath.exe,Proxy".to_owned();
    }
    handle.test_seed_diagnostic_logs(log_specs).await;

    let start_calls_before = local.local.lock().unwrap().start_calls;
    let proxy_writes_before = world.lock().unwrap().proxy_writes;

    let default_name = default_diagnostic_file_name(1_700_000_000);
    assert!(default_name.ends_with(".json") && !default_name.contains('/'));
    assert!(!default_name.contains('\\') && !default_name.contains(' '));

    let dest = paths.root().join(&default_name);
    let cmd_dbg = format!(
        "{:?}",
        AppCommand::ExportDiagnostics {
            destination: dest.clone()
        }
    );
    assert!(!cmd_dbg.contains(&default_name) && !cmd_dbg.contains("ui-home"));

    let local_res = handle
        .export_diagnostics(&dest)
        .await
        .expect("local export");
    assert_eq!(local_res.path, dest);
    assert_eq!(
        local_res.bytes_written as usize,
        fs::metadata(&dest).unwrap().len() as usize
    );
    assert_eq!(local_res.log_entries, MAX_DIAGNOSTIC_LOG_ENTRIES);
    assert!(local_res.config_available);

    let local_bytes = fs::read(&dest).unwrap();
    assert!(local_bytes.len() <= MAX_DIAGNOSTIC_BUNDLE_BYTES);
    let mut forbidden = vec![
        CTRL_SECRET,
        "MergeSecretShouldNotLeak77",
        "MergeTokenShouldNotLeak88",
        "SubPassSecret",
        "QuerySecret123",
        "PlainPwSecret",
        "qsSecret",
        "/cred/path",
        "unit-test-only",
        "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        "/a/b",
        "qsSecret",
        "ExportRule",
        "MsgPath",
        "RulePath",
        "PrivateApp",
        home_text.as_str(),
    ];
    if user_name.len() >= 4 {
        forbidden.push(user_name.as_str());
    }
    let value = assert_clean_bundle(&local_bytes, &forbidden);
    assert_eq!(value["schema_version"], json!(1));
    assert_eq!(value["app_version"], json!(env!("CARGO_PKG_VERSION")));
    assert_eq!(value["system"]["os"], json!("windows"));
    assert_eq!(value["host"]["active_host"], json!("local"));
    assert_eq!(
        value["logs"]["entries"].as_array().unwrap().len(),
        MAX_DIAGNOSTIC_LOG_ENTRIES
    );
    assert_eq!(value["logs"]["truncated"], json!(true));
    assert_eq!(value["config"]["available"], json!(true));
    assert_eq!(value["config"]["mode"], json!("rule"));
    assert!(value["config"]["proxy_count"].as_u64().unwrap() >= 1);
    let redacted_yaml = value["config"]["redacted_yaml"].as_str().unwrap();
    assert!(redacted_yaml.contains("<redacted>"));
    assert!(value["config"].get("source_yaml").is_none());
    assert!(value["config"].get("merge_yaml").is_none());
    let last_msg = value["logs"]["entries"].as_array().unwrap().last().unwrap()["message"]
        .as_str()
        .unwrap();
    assert!(last_msg.contains("<redacted>"), "{last_msg}");

    assert_eq!(local.local.lock().unwrap().start_calls, start_calls_before);
    assert_eq!(world.lock().unwrap().proxy_writes, proxy_writes_before);

    // Switch to Service through the full mock host-switch state machine and export again.
    handle
        .set_tun_enabled(true)
        .await
        .expect("switch to service");
    assert_eq!(handle.snapshot().active_host, HostKind::Service);
    let svc_counts_before = {
        let s = sim.lock().unwrap();
        (s.start_count, s.stop_count, s.apply_count)
    };
    let svc_dest = paths.root().join("gproxy-service-diag.json");
    let svc_res = handle
        .export_diagnostics(&svc_dest)
        .await
        .expect("service export");
    let svc_bytes = fs::read(&svc_dest).unwrap();
    assert!(svc_bytes.len() <= MAX_DIAGNOSTIC_BUNDLE_BYTES);
    let svc_value = assert_clean_bundle(&svc_bytes, &forbidden);
    assert_eq!(svc_value["host"]["active_host"], json!("service"));
    assert_eq!(svc_value["config"]["available"], json!(true));
    assert_eq!(svc_res.bytes_written as usize, svc_bytes.len());
    {
        let s = sim.lock().unwrap();
        assert_eq!(
            (s.start_count, s.stop_count, s.apply_count),
            svc_counts_before
        );
    }

    let sample = json!({
        "schema_version": value["schema_version"].clone(),
        "generated_at_unix_ms": value["generated_at_unix_ms"].clone(),
        "app_version": value["app_version"].clone(),
        "system": value["system"].clone(),
        "host": value["host"].clone(),
        "core": value["core"].clone(),
        "logs": {
            "stream_status": value["logs"]["stream_status"].clone(),
            "received_total": value["logs"]["received_total"].clone(),
            "evicted_oldest": value["logs"]["evicted_oldest"].clone(),
            "dropped_frames": value["logs"]["dropped_frames"].clone(),
            "truncated": value["logs"]["truncated"].clone(),
            "entries": value["logs"]["entries"].as_array().map(|arr| arr.iter().take(1).cloned().collect::<Vec<_>>()).unwrap_or_default(),
        },
        "config": {
            "available": value["config"]["available"].clone(),
            "source": value["config"]["source"].clone(),
            "proxy_count": value["config"]["proxy_count"].clone(),
            "proxy_group_count": value["config"]["proxy_group_count"].clone(),
            "rule_count": value["config"]["rule_count"].clone(),
            "mode": value["config"]["mode"].clone(),
            "log_level": value["config"]["log_level"].clone(),
            "redacted_yaml": "mixed-port: 7890\nmode: rule\nsecret: <redacted>\n",
        },
    });
    println!(
        "M74_SAMPLE_BUNDLE_STRUCTURE={}",
        serde_json::to_string(&sample).unwrap()
    );

    handle.force_shutdown().await.ok();
}

#[test]
fn diagnostic_error_text_redacts_drive_paths_urls_and_bounds_length() {
    let input = r"C:\Users\Someone\private-sub-dir\file.yaml failed https://u:PassWord99@host.example/private?token=QsTok99 ".to_string()
        + &"tail".repeat(200);
    let clean = redact_diagnostic_error_text(&input);
    for bad in [
        "private-sub-dir",
        "Someone",
        "PassWord99",
        "QsTok99",
        "/private",
    ] {
        assert!(!clean.contains(bad), "leaked {bad} in {clean}");
    }
    assert!(clean.contains("<path>"));
    assert!(clean.chars().count() <= 241);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_never_clobbers_existing_and_rejects_invalid_targets_without_leaking_paths() {
    let (_tmp, paths, world, local, service, _sim) = fixture_env();
    let (_pid, _rev) = seed_profile(&paths);
    let opts = super::harness::base_options(&paths, &local, &service, &world);
    let handle = spawn_opts(opts).await;

    let marker = "secret-dir-Token98765";
    let secret_dir = paths.root().join(marker);
    fs::create_dir_all(&secret_dir).unwrap();

    // Existing regular file is preserved byte-for-byte.
    let existing = secret_dir.join("already.json");
    fs::write(&existing, b"ORIGINAL-USER-BYTES").unwrap();
    let err = handle.export_diagnostics(&existing).await.unwrap_err();
    assert_eq!(fs::read(&existing).unwrap(), b"ORIGINAL-USER-BYTES");
    assert!(!err.message.contains(marker) && !err.message.contains("already.json"));
    assert!(err.message.contains("已存在"));
    assert_eq!(
        fs::read_dir(&secret_dir).unwrap().count(),
        1,
        "no temp residue left after conflict"
    );

    // Non-json extension, relative path, missing parent, and directory target are all rejected.
    for bad in [
        secret_dir.join("report.txt"),
        PathBuf::from("relative-diag.json"),
        secret_dir.join("missing-parent").join("report.json"),
        secret_dir.join("dir.json"),
    ] {
        if bad.ends_with("dir.json") {
            fs::create_dir_all(&bad).unwrap();
        }
        let err = handle.export_diagnostics(&bad).await.unwrap_err();
        assert!(!err.message.contains(marker));
        assert!(!bad.exists() || bad.is_dir());
    }
    assert!(!secret_dir.join("missing-parent").exists());

    // Symlink target (including dangling symlink) is refused when the host permits creating links.
    let outside = secret_dir.join("outside.json");
    fs::write(&outside, b"OUTSIDE").unwrap();
    let link_path = secret_dir.join("linked.json");
    let link_created = std::os::windows::fs::symlink_file(&outside, &link_path).is_ok();
    if link_created {
        let err = handle.export_diagnostics(&link_path).await.unwrap_err();
        assert!(!err.message.contains(marker));
        assert_eq!(fs::read(&outside).unwrap(), b"OUTSIDE");
        assert!(
            fs::symlink_metadata(&link_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
    let dangling_link = secret_dir.join("dangling.json");
    if std::os::windows::fs::symlink_file(
        secret_dir.join("nonexistent-target.json"),
        &dangling_link,
    )
    .is_ok()
    {
        let err = handle.export_diagnostics(&dangling_link).await.unwrap_err();
        assert!(err.message.contains("符号链接") || err.message.contains("已存在"));
        assert!(!secret_dir.join("nonexistent-target.json").exists());
    }

    // A broken merge file degrades config summary truthfully without aborting or leaking raw input.
    let merge_path = paths.merge_yaml("profile-host-main").unwrap();
    fs::write(
        &merge_path,
        "proxies: [unclosed-bad-secret-ShardTokenValue\n  broken: 'unterminated",
    )
    .unwrap();
    let degraded_dest = secret_dir.join("degraded.json");
    let degraded = handle.export_diagnostics(&degraded_dest).await.unwrap();
    assert!(degraded.path.is_file() && !degraded.config_available);
    let text = fs::read_to_string(&degraded_dest).unwrap();
    assert!(!text.contains("ShardTokenValue"));
    let value: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["config"]["available"], json!(false));
    assert!(value["config"]["redacted_yaml"].is_null());

    // Pure validator is callable and consistent.
    assert!(validate_diagnostic_destination(&existing).is_err());
    assert!(validate_diagnostic_destination(Path::new("x.json")).is_err());

    handle.force_shutdown().await.ok();
}

#[test]
fn connection_entry_and_populated_app_snapshot_debug_mask_process_paths() {
    use std::sync::Arc;

    let payload = r"C:\Users\SnapVictim\DeepFolder\payload.exe";
    let proc_path = r"C:\Users\SnapVictim\DeepFolder\Browser.exe";
    let entry = crate::ConnectionEntry {
        id: "conn-debug".to_owned(),
        network: "tcp".to_owned(),
        connection_type: "HTTP".to_owned(),
        host: "example.com".to_owned(),
        destination_ip: "1.2.3.4".to_owned(),
        destination_port: Some("443".to_owned()),
        source_ip: "127.0.0.1".to_owned(),
        source_port: Some("40000".to_owned()),
        process: "Browser.exe".to_owned(),
        process_path: proc_path.to_owned(),
        rule: "PROCESS-PATH".to_owned(),
        rule_payload: payload.to_owned(),
        chains: vec!["NodeA".to_owned()],
        provider_chains: Vec::new(),
        upload: 1,
        download: 2,
        start: String::new(),
    };
    let entry_dbg = format!("{entry:?}");
    assert!(
        !entry_dbg.contains("SnapVictim") && !entry_dbg.contains("payload.exe"),
        "{entry_dbg}"
    );
    assert!(entry_dbg.contains("Browser.exe") && entry_dbg.contains("NodeA"));

    let snap = crate::AppSnapshot {
        connections: Arc::new(crate::ConnectionsSnapshot {
            connections: vec![entry],
            total_count: 1,
            ..Default::default()
        }),
        ..Default::default()
    };
    let snap_dbg = format!("{snap:?}");
    for bad in [
        "SnapVictim",
        "DeepFolder",
        "payload.exe",
        r"C:\Users\SnapVictim\DeepFolder\Browser.exe",
    ] {
        assert!(
            !snap_dbg.contains(bad),
            "AppSnapshot Debug leaked {bad}: {snap_dbg}"
        );
    }
}

#[test]
fn error_text_redaction_erases_unc_paths_without_server_share_or_filename_leak() {
    for raw in [
        r"write failed \\server01\private-share\report.json",
        r"write failed \\?\UNC\nas02\secret-share\out.json",
        r"write failed //nas03/share-name/diag.json",
        r"write failed C:\Program Files\ConfidentialApp\report.json",
    ] {
        let clean = redact_diagnostic_error_text(raw);
        for bad in [
            "server01",
            "private-share",
            "report.json",
            "nas02",
            "secret-share",
            "out.json",
            "nas03",
            "share-name",
            "diag.json",
        ] {
            assert!(!clean.contains(bad), "leaked {bad} in {clean} from {raw}");
        }
    }
}
