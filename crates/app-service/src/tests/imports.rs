use super::harness::*;
use crate::*;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn ua_recording_server() -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uas: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let uas_c = uas.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let uas_c = uas_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut total = 0usize;
                while total < buf.len() {
                    let n = match tokio::time::timeout(
                        Duration::from_secs(2),
                        stream.read(&mut buf[total..]),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => break,
                    };
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf[..total]).into_owned();
                let ua = text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("user-agent")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                uas_c.lock().unwrap().push(ua);
                let body = proxies_yaml("EditedNode");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });
    (format!("http://127.0.0.1:{}/sub", addr.port()), uas, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_actor_import_local_yaml_file_active_inactive_and_errors_redacted() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let yaml_file = dir.path().join("DroppedProfile.SecretDir.yaml");
    std::fs::write(
        &yaml_file,
        "proxies:\n  - {name: N1, type: direct}\n  - {name: N2, type: direct}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [N1, N2]}\nrules:\n  - MATCH,Proxy\n",
    )
    .unwrap();

    let imported_inactive = handle
        .import_local_yaml_file(&yaml_file, Some("Inactive YAML".to_string()), false)
        .await
        .unwrap();
    assert!(!imported_inactive.applied && !imported_inactive.is_active_profile);
    assert_eq!(imported_inactive.imported_count, 2);
    assert!(imported_inactive.active_revision.is_none());
    let file_after_inactive = env.core_profile_file();
    assert_eq!(file_after_inactive.profiles.len(), 1);
    assert_eq!(
        file_after_inactive.profiles[0].kind,
        subscription::profile::ProfileKind::Local
    );
    assert_eq!(file_after_inactive.profiles[0].name, "Inactive YAML");
    assert!(file_after_inactive.profiles[0].url.is_none());
    assert!(file_after_inactive.active_profile_id.is_none());

    let raw_completion = handle
        .try_submit(AppCommand::ImportLocalYamlFile {
            path: yaml_file.clone(),
            name: None,
            activate: true,
        })
        .await;
    let CommandOutcome::LocalYamlFileImported(imported_active) =
        raw_completion.result.expect("raw import command succeeds")
    else {
        panic!("expected LocalYamlFileImported outcome");
    };
    assert!(imported_active.applied && imported_active.is_active_profile);
    assert_eq!(imported_active.imported_count, 2);
    assert_eq!(
        imported_active.name,
        yaml_file.file_stem().unwrap().to_string_lossy()
    );
    assert_eq!(
        imported_active.active_revision.as_deref(),
        Some(imported_active.source_revision.as_str())
    );
    assert_ne!(
        imported_active.profile_id, imported_inactive.profile_id,
        "each local file import creates a new profile id"
    );

    let bad_txt = dir.path().join("DroppedProfile.SecretDir.txt");
    std::fs::write(&bad_txt, "proxies:\n  - {name: N1, type: direct}\n").unwrap();
    let missing = dir
        .path()
        .join("DroppedProfile.SecretDir")
        .join("missing.yaml");
    let file_url_path = PathBuf::from(format!(
        "file:///{}",
        yaml_file.display().to_string().replace('\\', "/")
    ));

    let bad_yaml = dir.path().join("BadSecretDir.yaml");
    std::fs::write(
        &bad_yaml,
        "proxies:\n  - name: NodeSecretCredential\n    name: DupName\n    type: trojan\n    password: SuperSecretYamlPassword123\n",
    )
    .unwrap();

    for (path, expect_kind) in [
        (bad_txt.clone(), AppErrorKind::SettingsInvalid),
        (missing.clone(), AppErrorKind::SettingsInvalid),
        (file_url_path.clone(), AppErrorKind::SettingsInvalid),
        (bad_yaml.clone(), AppErrorKind::ProfileParse),
    ] {
        let err = handle
            .import_local_yaml_file(&path, None, true)
            .await
            .unwrap_err();
        assert_eq!(err.kind, expect_kind, "unexpected kind for {err:?}");
        let dbg = format!("{err:?}");
        let disp = err.to_string();
        for forbidden in [
            "DroppedProfile.SecretDir",
            "BadSecretDir",
            "SuperSecretYamlPassword123",
            "NodeSecretCredential",
        ] {
            assert!(
                !disp.contains(forbidden),
                "error leaked {forbidden}: {disp}"
            );
            assert!(!dbg.contains(forbidden), "Debug leaked {forbidden}: {dbg}");
        }
    }
    assert_eq!(env.core_profile_file().profiles.len(), 2);

    let import_cmd_dbg = format!(
        "{:?}",
        AppCommand::ImportLocalYamlFile {
            path: bad_yaml.clone(),
            name: Some("n".into()),
            activate: false,
        }
    );
    assert!(!import_cmd_dbg.contains("BadSecretDir"));

    let _ = handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_actor_edit_subscription_persists_without_implicit_fetch_or_core_reload() {
    let env = make_env(original_proxy_snapshot(), true);
    let runtime = rt();
    let handle = AppActor::spawn(&runtime.handle(), actor_options(&env)).unwrap();
    let (base_url, uas, server_task) = ua_recording_server().await;

    let added = handle
        .add_subscription(
            &format!("{base_url}/one?token=InitialTokenSecret99"),
            Some("Original".to_string()),
            true,
        )
        .await
        .unwrap();
    assert!(added.is_active_profile && added.applied);
    assert_eq!(uas.lock().unwrap().len(), 1);

    let gen_before = handle.snapshot().core.active_config_generation.clone();
    let apply_count_before = env.core.shared.lock().unwrap().candidate_inputs.len();
    let req_count_before = uas.lock().unwrap().len();

    let edited = handle
        .edit_subscription(
            &added.profile_id,
            ProfileEditPatch {
                name: Some("Renamed Remote".to_string()),
                url: Some(format!("{base_url}/two?token=EditedTokenSecret88")),
                user_agent: Some("CustomEditUA/3.1".to_string()),
                update_policy: Some(SubscriptionUpdatePolicy::Direct),
            },
        )
        .await
        .unwrap();
    assert_eq!(edited.id, added.profile_id);
    assert_eq!(edited.name, "Renamed Remote");
    assert_eq!(edited.user_agent.as_deref(), Some("CustomEditUA/3.1"));
    assert_eq!(edited.update_policy, SubscriptionUpdatePolicy::Direct);
    assert!(edited.is_active);
    assert_eq!(edited.active_revision, added.active_revision);

    assert_eq!(
        uas.lock().unwrap().len(),
        req_count_before,
        "editing URL/UA/policy must not trigger an implicit network download"
    );
    assert_eq!(
        env.core.shared.lock().unwrap().candidate_inputs.len(),
        apply_count_before,
        "metadata-only edit must not re-apply core candidate"
    );
    assert_eq!(
        handle.snapshot().core.active_config_generation,
        gen_before,
        "core generation must stay unchanged until explicit refresh"
    );

    let disk_file = env.core_profile_file();
    let disk_entry = disk_file
        .profiles
        .iter()
        .find(|p| p.id == added.profile_id)
        .unwrap();
    assert_eq!(
        disk_entry.url.as_deref(),
        Some(format!("{base_url}/two?token=EditedTokenSecret88").as_str())
    );
    assert_eq!(disk_entry.user_agent.as_deref(), Some("CustomEditUA/3.1"));
    assert_eq!(disk_entry.update_policy, SubscriptionUpdatePolicy::Direct);
    assert!(
        handle
            .snapshot()
            .profiles
            .profiles
            .iter()
            .any(|p| p.id == added.profile_id && p.name == "Renamed Remote" && p.is_active)
    );

    let refreshed = handle
        .refresh_subscription(&added.profile_id)
        .await
        .unwrap();
    assert!(refreshed.applied && refreshed.is_active_profile);
    let uas_after = uas.lock().unwrap().clone();
    assert_eq!(uas_after.len(), req_count_before + 1);
    assert_eq!(
        uas_after.last().map(String::as_str),
        Some("CustomEditUA/3.1"),
        "explicit refresh after edit must send the custom User-Agent"
    );

    let before_failed_edit = env
        .core_profile_file()
        .profiles
        .into_iter()
        .find(|p| p.id == added.profile_id)
        .unwrap();
    for bad_patch in [
        ProfileEditPatch {
            name: Some("NameShouldNotApply".to_string()),
            url: Some("file:///C:/Windows/System32/drivers/etc/hosts.yaml".to_string()),
            ..ProfileEditPatch::default()
        },
        ProfileEditPatch {
            user_agent: Some("bad\r\nX-Evil: 1".to_string()),
            ..ProfileEditPatch::default()
        },
        ProfileEditPatch {
            url: Some("https://user:pass@example.com/sub".to_string()),
            ..ProfileEditPatch::default()
        },
    ] {
        let err = handle
            .edit_subscription(&added.profile_id, bad_patch)
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::SettingsInvalid);
        assert!(!err.message.contains("EditedTokenSecret88"));
        let after = env
            .core_profile_file()
            .profiles
            .into_iter()
            .find(|p| p.id == added.profile_id)
            .unwrap();
        assert_eq!(after, before_failed_edit);
    }

    let not_found = handle
        .edit_subscription(
            "00000000-0000-0000-0000-000000000000",
            ProfileEditPatch {
                name: Some("Nope".into()),
                ..ProfileEditPatch::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(not_found.kind, AppErrorKind::ProfileNotFound);

    let dir = tempfile::tempdir().unwrap();
    let local_yaml = dir.path().join("local-edit.yaml");
    std::fs::write(&local_yaml, proxies_yaml("LocalYaml")).unwrap();
    let local_import = handle
        .import_local_yaml_file(&local_yaml, None, false)
        .await
        .unwrap();
    let local_url_err = handle
        .edit_subscription(
            &local_import.profile_id,
            ProfileEditPatch {
                url: Some("https://example.com/sub".to_string()),
                ..ProfileEditPatch::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(local_url_err.kind, AppErrorKind::SettingsInvalid);
    let local_name_edit = handle
        .edit_subscription(
            &local_import.profile_id,
            ProfileEditPatch {
                name: Some("Local Renamed".to_string()),
                user_agent: Some("".to_string()),
                update_policy: Some(SubscriptionUpdatePolicy::Auto),
                ..ProfileEditPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(local_name_edit.name, "Local Renamed");
    assert_eq!(local_name_edit.user_agent, None);

    let cmd_dbg = format!(
        "{:?}",
        AppCommand::EditSubscription {
            profile_id: added.profile_id.clone(),
            patch: ProfileEditPatch {
                url: Some("https://example.com/?token=CmdUrlTokenSecret".to_string()),
                user_agent: Some("CmdUserAgentSecret".to_string()),
                ..ProfileEditPatch::default()
            },
        }
    );
    assert!(!cmd_dbg.contains("CmdUrlTokenSecret"));
    assert!(!cmd_dbg.contains("CmdUserAgentSecret"));
    assert!(!cmd_dbg.contains("example.com"));

    let _ = handle.force_shutdown().await;
    server_task.abort();
}
