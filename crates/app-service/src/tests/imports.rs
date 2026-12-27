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

type GatedTestRouteMap =
    Arc<Mutex<std::collections::HashMap<String, (String, tokio::sync::watch::Receiver<bool>)>>>;

struct GatedRouteServer {
    port: u16,
    hits: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    task: tokio::task::JoinHandle<()>,
}

impl GatedRouteServer {
    fn url(&self, path_and_query: &str) -> String {
        format!("http://127.0.0.1:{}{path_and_query}", self.port)
    }

    fn path_hits(&self, key: &str) -> usize {
        self.hits.lock().unwrap().get(key).copied().unwrap_or(0)
    }
}

impl Drop for GatedRouteServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn gated_route_server(
    specs: Vec<(&str, String, bool)>,
) -> (
    GatedRouteServer,
    std::collections::HashMap<String, tokio::sync::watch::Sender<bool>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits: Arc<Mutex<std::collections::HashMap<String, usize>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let mut routes_map = std::collections::HashMap::new();
    let mut senders = std::collections::HashMap::new();
    for (key, body, open) in specs {
        let (tx, rx) = tokio::sync::watch::channel(open);
        routes_map.insert(key.to_string(), (body, rx));
        senders.insert(key.to_string(), tx);
    }
    let routes: GatedTestRouteMap = Arc::new(Mutex::new(routes_map));
    let hits_c = hits.clone();
    let routes_c = routes.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits_c = hits_c.clone();
            let routes_c = routes_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut total = 0usize;
                while total < buf.len() {
                    let n = match tokio::time::timeout(
                        Duration::from_secs(3),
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
                let target = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let key = target.split('?').next().unwrap_or("/").to_string();
                *hits_c.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
                let found = routes_c.lock().unwrap().get(&key).cloned();
                if let Some((body, mut gate)) = found {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(10), gate.wait_for(|open| *open))
                            .await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/yaml\r\nContent-Length: {}\r\nConnection: close\r\nprofile-title: ServerHeaderTitle\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            });
        }
    });
    (GatedRouteServer { port, hits, task }, senders)
}

fn rev_yaml_count(env: &RealtimeTestEnv, profile_id: &str) -> usize {
    env.paths
        .revisions_dir(profile_id)
        .ok()
        .and_then(|d| std::fs::read_dir(d).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("yaml"))
        .count()
}

#[test]
fn actor_manual_refresh_edit_and_delete_races_discard_stale() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        let (server, gates) = gated_route_server(vec![
            ("/ma", proxies_yaml("ManualRouteA"), true),
            ("/mb", proxies_yaml("ManualRouteB"), true),
        ])
        .await;
        let handle = env.spawn_with(&rt, |_| {}).await;

        let url_a = server.url("/ma?token=ManualSecretTokenA");
        let url_b = server.url("/mb?token=ManualSecretTokenB");
        let added = handle
            .add_subscription(&url_a, Some("ManualInit".to_string()), true)
            .await
            .unwrap();
        let pid = added.profile_id.clone();
        let rev_initial = added.active_revision.clone().unwrap();

        let _ = gates.get("/ma").unwrap().send(false);
        let base_hits = server.path_hits("/ma");
        let h2 = handle.clone();
        let pid_c = pid.clone();
        let refresh_task = tokio::spawn(async move { h2.refresh_subscription(&pid_c).await });
        wait_for(
            "manual refresh A reached server",
            Duration::from_secs(5),
            || server.path_hits("/ma") > base_hits,
        )
        .await;

        handle
            .edit_subscription(
                &pid,
                ProfileEditPatch {
                    url: Some(url_b.clone()),
                    name: Some("UserEditedActive".to_string()),
                    user_agent: Some("ManualUA/1".to_string()),
                    update_policy: Some(SubscriptionUpdatePolicy::Direct),
                },
            )
            .await
            .unwrap();
        let after_edit_entry = env
            .profiles_file()
            .profiles
            .into_iter()
            .find(|p| p.id == pid)
            .unwrap();
        let after_edit_mr = after_edit_entry.metadata_revision;
        let rev_count_after_edit = rev_yaml_count(&env, &pid);
        let gen_after_edit = handle.snapshot().core.active_config_generation.clone();
        let active_id_after_edit = env.profiles_file().active_profile_id;

        let _ = gates.get("/ma").unwrap().send(true);
        let res = tokio::time::timeout(Duration::from_secs(5), refresh_task)
            .await
            .expect("manual refresh task resolves")
            .unwrap();
        let err = res.expect_err("stale manual refresh must return Err");
        assert_eq!(err.kind, AppErrorKind::ProfileDownload);
        assert!(
            err.message.contains("stale"),
            "unexpected message: {}",
            err.message
        );
        let dbg = format!("{err:?}");
        for forbidden in ["ManualSecretTokenA", "ManualSecretTokenB"] {
            assert!(!err.to_string().contains(forbidden));
            assert!(!dbg.contains(forbidden));
            assert!(!format!("{:?}", handle.snapshot().last_notification).contains(forbidden));
        }
        if let Some(note) = &handle.snapshot().last_notification {
            assert_ne!(note.level, NotificationLevel::Success);
        }

        let stored = env
            .profiles_file()
            .profiles
            .into_iter()
            .find(|p| p.id == pid)
            .unwrap();
        assert_eq!(stored.url.as_deref(), Some(url_b.as_str()));
        assert_eq!(stored.name, "UserEditedActive");
        assert_eq!(stored.user_agent.as_deref(), Some("ManualUA/1"));
        assert_eq!(stored.metadata_revision, after_edit_mr);
        assert_eq!(
            stored.active_revision.as_deref(),
            Some(rev_initial.as_str())
        );
        assert_eq!(rev_yaml_count(&env, &pid), rev_count_after_edit);
        assert_eq!(env.profiles_file().active_profile_id, active_id_after_edit);
        assert_eq!(
            handle.snapshot().core.active_config_generation,
            gen_after_edit
        );
        assert!(handle.snapshot().busy.refreshing_profiles.is_empty());
        assert!(
            handle
                .snapshot()
                .profiles
                .profiles
                .iter()
                .any(|p| p.id == pid && p.name == "UserEditedActive" && p.is_active)
        );

        // Inactive manual refresh + edit interleaving.
        let added2 = handle
            .add_subscription(
                &server.url("/ma?token=SecondInitSecretToken"),
                Some("SecondSub".to_string()),
                false,
            )
            .await
            .unwrap();
        assert!(!added2.is_active_profile);
        let pid2 = added2.profile_id.clone();
        assert!(added2.active_revision.is_none());
        let _ = gates.get("/ma").unwrap().send(false);
        let base_hits2 = server.path_hits("/ma");
        let h3 = handle.clone();
        let pid2_c = pid2.clone();
        let task2 = tokio::spawn(async move { h3.refresh_subscription(&pid2_c).await });
        wait_for(
            "second manual refresh reached server",
            Duration::from_secs(5),
            || server.path_hits("/ma") > base_hits2,
        )
        .await;
        let active_id_before2 = env.profiles_file().active_profile_id;
        handle
            .edit_subscription(
                &pid2,
                ProfileEditPatch {
                    url: Some(url_b.clone()),
                    name: Some("InactiveEdited".to_string()),
                    ..ProfileEditPatch::default()
                },
            )
            .await
            .unwrap();
        let mr2 = env
            .profiles_file()
            .profiles
            .into_iter()
            .find(|p| p.id == pid2)
            .unwrap()
            .metadata_revision;
        let rev_count2 = rev_yaml_count(&env, &pid2);
        let _ = gates.get("/ma").unwrap().send(true);
        let res2 = tokio::time::timeout(Duration::from_secs(5), task2)
            .await
            .expect("inactive manual refresh resolves")
            .unwrap();
        let err2 = res2.expect_err("inactive stale refresh must fail");
        assert_eq!(err2.kind, AppErrorKind::ProfileDownload);
        let entry2 = env
            .profiles_file()
            .profiles
            .into_iter()
            .find(|p| p.id == pid2)
            .unwrap();
        assert_eq!(entry2.url.as_deref(), Some(url_b.as_str()));
        assert_eq!(entry2.name, "InactiveEdited");
        assert!(entry2.active_revision.is_none());
        assert_eq!(entry2.metadata_revision, mr2);
        assert_eq!(rev_yaml_count(&env, &pid2), rev_count2);
        assert_eq!(env.profiles_file().active_profile_id, active_id_before2);

        // Deletion during in-flight manual refresh must never resurrect the profile.
        let added3 = handle
            .add_subscription(
                &server.url("/ma?token=ThirdInitSecretToken"),
                Some("ThirdSub".to_string()),
                false,
            )
            .await
            .unwrap();
        let pid3 = added3.profile_id;
        let _ = gates.get("/ma").unwrap().send(false);
        let base_hits3 = server.path_hits("/ma");
        let h4 = handle.clone();
        let pid3_c = pid3.clone();
        let task3 = tokio::spawn(async move { h4.refresh_subscription(&pid3_c).await });
        wait_for(
            "third manual refresh reached server",
            Duration::from_secs(5),
            || server.path_hits("/ma") > base_hits3,
        )
        .await;
        handle.delete_subscription(&pid3).await.unwrap();
        let _ = gates.get("/ma").unwrap().send(true);
        let res3 = tokio::time::timeout(Duration::from_secs(5), task3)
            .await
            .expect("delete-interleaved manual refresh resolves")
            .unwrap();
        let err3 = res3.expect_err("deleted profile refresh must fail");
        assert_eq!(err3.kind, AppErrorKind::ProfileNotFound);
        assert!(!env.profiles_file().profiles.iter().any(|p| p.id == pid3));
        assert!(
            !handle
                .snapshot()
                .profiles
                .profiles
                .iter()
                .any(|p| p.id == pid3)
        );
        assert_ne!(
            env.profiles_file().active_profile_id.as_deref(),
            Some(pid3.as_str())
        );

        let _ = handle.force_shutdown().await;
    });
}

#[test]
fn actor_auto_refresh_edit_race_drops_stale_without_fake_counts() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        let (server, gates) = gated_route_server(vec![
            ("/aa", proxies_yaml("AutoRouteA"), true),
            ("/ab", proxies_yaml("AutoRouteB"), false),
        ])
        .await;
        let url_a = server.url("/aa?token=AutoSecretTokenA");
        let url_b = server.url("/ab?token=AutoSecretTokenB");

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        let added = handle1
            .add_subscription(&url_a, Some("AutoInitial".to_string()), true)
            .await
            .unwrap();
        let pid = added.profile_id.clone();
        let initial_rev = added.active_revision.clone().unwrap();
        handle1
            .set_subscription_auto_update(&pid, true)
            .await
            .unwrap();
        assert!(handle1.shutdown().await.unwrap().clean_exit);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(&env.paths, &pid, now_secs - 48 * 3600);
        let _ = gates.get("/aa").unwrap().send(false);

        env.core.set_running(uuid::Uuid::new_v4(), false);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(60);
                opts.auto_refresh_tick_interval = Duration::from_millis(40);
            })
            .await;

        wait_for(
            "auto refresh A reached server",
            Duration::from_secs(5),
            || server.path_hits("/aa") >= 2,
        )
        .await;

        handle
            .edit_subscription(
                &pid,
                ProfileEditPatch {
                    url: Some(url_b.clone()),
                    name: Some("AutoEditedName".to_string()),
                    user_agent: Some("AutoEditedUA/1".to_string()),
                    update_policy: Some(SubscriptionUpdatePolicy::Direct),
                },
            )
            .await
            .unwrap();
        let after_edit_mr = env
            .profiles_file()
            .profiles
            .into_iter()
            .find(|p| p.id == pid)
            .unwrap()
            .metadata_revision;
        let rev_count_after_edit = rev_yaml_count(&env, &pid);
        let gen_after_edit = handle.snapshot().core.active_config_generation.clone();

        let _ = gates.get("/aa").unwrap().send(true);

        // Any subsequent auto-refresh of URL B blocks on the closed /ab gate, so only a stale
        // acceptance of A could write a revision, apply config, or advance counters here.
        assert_condition_never(
            "stale auto refresh result must not be persisted, applied, or counted",
            Duration::from_millis(600),
            || {
                let entry = env
                    .profiles_file()
                    .profiles
                    .into_iter()
                    .find(|p| p.id == pid)
                    .unwrap();
                handle.snapshot().auto_update.completed_refreshes != 0
                    || handle.snapshot().auto_update.failed_refreshes != 0
                    || handle.snapshot().core.active_config_generation != gen_after_edit
                    || entry.metadata_revision != after_edit_mr
                    || entry.active_revision.as_deref() != Some(initial_rev.as_str())
                    || entry.url.as_deref() != Some(url_b.as_str())
                    || entry.user_agent.as_deref() != Some("AutoEditedUA/1")
                    || rev_yaml_count(&env, &pid) != rev_count_after_edit
            },
        )
        .await;

        assert_eq!(handle.snapshot().auto_update.completed_refreshes, 0);
        assert_eq!(handle.snapshot().auto_update.failed_refreshes, 0);
        assert!(
            handle
                .snapshot()
                .profiles
                .profiles
                .iter()
                .any(|p| p.id == pid && p.name == "AutoEditedName" && p.is_active)
        );
        let _ = handle.force_shutdown().await;
    });
}

#[test]
fn actor_auto_refresh_delete_race_never_resurrects_profile() {
    run_rt(|rt| async move {
        let env = RealtimeTestEnv::new(true);
        let (server, gates) =
            gated_route_server(vec![("/da", proxies_yaml("AutoDelA"), true)]).await;
        let url_a = server.url("/da?token=AutoDelSecretToken");

        let handle1 = env.spawn_with(&rt, |_| {}).await;
        let added = handle1
            .add_subscription(&url_a, Some("AutoDelInit".to_string()), false)
            .await
            .unwrap();
        let pid = added.profile_id.clone();
        assert!(handle1.shutdown().await.unwrap().clean_exit);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        backdate_last_updated(&env.paths, &pid, now_secs - 48 * 3600);
        let _ = gates.get("/da").unwrap().send(false);

        env.core.set_running(uuid::Uuid::new_v4(), false);
        let handle = env
            .spawn_with(&rt, |opts| {
                opts.auto_refresh_initial_delay = Duration::from_millis(60);
                opts.auto_refresh_tick_interval = Duration::from_millis(40);
            })
            .await;

        wait_for(
            "auto refresh for delete target reached server",
            Duration::from_secs(5),
            || server.path_hits("/da") >= 2,
        )
        .await;

        handle.delete_subscription(&pid).await.unwrap();
        let _ = gates.get("/da").unwrap().send(true);

        assert_condition_never(
            "deleted profile must never be resurrected by an in-flight auto refresh",
            Duration::from_millis(500),
            || {
                env.profiles_file().profiles.iter().any(|p| p.id == pid)
                    || handle
                        .snapshot()
                        .profiles
                        .profiles
                        .iter()
                        .any(|p| p.id == pid)
                    || env.profiles_file().active_profile_id.as_deref() == Some(pid.as_str())
                    || handle.snapshot().auto_update.completed_refreshes != 0
            },
        )
        .await;
        assert!(env.profiles_file().profiles.iter().all(|p| p.id != pid));
        assert_ne!(
            env.profiles_file().active_profile_id.as_deref(),
            Some(pid.as_str())
        );
        let _ = handle.force_shutdown().await;
    });
}
