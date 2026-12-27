use super::harness::*;
use crate::*;
use core_manager::merge::sha256_hex;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use subscription::normalize::parse_subscription;
use subscription::profile::{ProfileKind, ProfileStore};

fn seed_secondary_profile(paths: &AppPaths) -> (String, String) {
    let store = ProfileStore::new(paths.root().to_path_buf());
    let pid = "profile-secondary".to_string();
    store
        .ensure_profile(Some(&pid), "Secondary", ProfileKind::Local)
        .unwrap();
    let source_yaml = "proxies: []\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [DIRECT]}\nrules: [MATCH,Proxy]\n";
    let normalized = parse_subscription(source_yaml.as_bytes(), &Default::default()).unwrap();
    let stored = store
        .save_source_revision(
            &pid,
            "Secondary",
            ProfileKind::Local,
            None,
            &normalized,
            &Default::default(),
        )
        .unwrap();
    store
        .commit_active_revision(&pid, &stored.source_revision, false)
        .unwrap();
    (pid, stored.source_revision)
}

fn candidate_count(env: &TestEnv) -> usize {
    env.core.shared.lock().unwrap().candidate_inputs.len()
}

fn active_generation(env: &TestEnv) -> Option<String> {
    env.core
        .shared
        .lock()
        .unwrap()
        .status
        .active_config_generation
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn merge_actor_full_flow() {
    let env = make_env(original_proxy_snapshot(), true);
    let (pid, _) = seed_profile(&env.paths);
    let profile_target = MergeTarget::Profile {
        profile_id: pid.clone(),
    };
    let handle = AppActor::spawn(&rt().handle(), actor_options(&env)).unwrap();

    let doc = handle.read_merge(profile_target.clone()).await.unwrap();
    assert!(doc.exists && doc.content.contains("MergeOnlyGroup"));
    assert_eq!(
        doc.content_sha256.as_deref(),
        Some(sha256_hex(doc.content.as_bytes()).as_str())
    );
    assert!(!format!("{doc:?}").contains("MergeOnlyGroup"));

    let cmd_dbg = format!(
        "{:?}",
        AppCommand::SaveMerge {
            target: profile_target.clone(),
            content: "password: CommandDebugSecret123".to_string(),
            apply: true,
            condition: MergeWriteCondition::Unconditional,
        }
    );
    assert!(!cmd_dbg.contains("CommandDebugSecret123"));

    let global_yaml = r#"append-proxies:
  - name: ExtraNode
    type: ss
    server: 127.0.0.1
    port: 8388
    password: MergePasswordSecret123
    uuid: 550e8400-e29b-41d4-a716-446655440000
proxy-providers:
  AirportP:
    type: http
    url: https://sub.example.com/secret-path?token=QuerySecretValue
    path: ./providers/p.yaml
prepend-rules:
  - DOMAIN-SUFFIX,global.example,DIRECT
"#;
    let before_validate = candidate_count(&env);
    let report = handle
        .validate_merge(MergeTarget::Global, global_yaml)
        .await
        .unwrap();
    assert!(report.valid, "expected valid merge: {:?}", report.error);
    assert_eq!(report.base_profile_id.as_deref(), Some(pid.as_str()));
    assert_eq!(candidate_count(&env), before_validate);
    let eff = report.effective_config_yaml.as_deref().unwrap();
    assert!(eff.contains("ExtraNode") && eff.contains("<redacted>"));
    for forbidden in [
        "MergePasswordSecret123",
        "550e8400-e29b-41d4-a716-446655440000",
        "QuerySecretValue",
        "secret-path",
        "unit-test-only",
    ] {
        assert!(
            !eff.contains(forbidden),
            "effective preview leaked {forbidden}"
        );
    }

    let saved = handle
        .save_merge(MergeTarget::Global, global_yaml)
        .await
        .unwrap();
    assert!(saved.applied_to_core && saved.validation.valid);
    assert!(saved.path.ends_with("global-merge.yaml"));
    assert_eq!(
        std::fs::read_to_string(env.paths.global_merge_yaml()).unwrap(),
        global_yaml,
        "merge.yaml file keeps exact user YAML"
    );
    assert!(
        !saved
            .validation
            .effective_config_yaml
            .as_deref()
            .unwrap()
            .contains("MergePasswordSecret123")
    );
    {
        let inputs = &env.core.shared.lock().unwrap().candidate_inputs;
        let last = inputs.last().expect("hot apply candidate recorded");
        assert_eq!(last.global_merge_yaml.as_deref(), Some(global_yaml));
        assert!(
            last.merge_yaml
                .as_deref()
                .is_some_and(|m| m.contains("MergeOnlyGroup"))
        );
    }

    let (pid2, _) = seed_secondary_profile(&env.paths);
    let calls_before_inactive = candidate_count(&env);
    let inactive_saved = handle
        .save_merge(
            MergeTarget::Profile {
                profile_id: pid2.clone(),
            },
            "prepend-rules:\n  - DOMAIN-SUFFIX,secondary.example,DIRECT\n",
        )
        .await
        .unwrap();
    assert!(
        !inactive_saved.applied_to_core,
        "saving merge for a non-active profile must not hot reload the running active profile"
    );
    assert_eq!(candidate_count(&env), calls_before_inactive);

    let not_found = handle
        .read_merge(MergeTarget::Profile {
            profile_id: "missing-profile".to_string(),
        })
        .await
        .unwrap_err();
    assert_eq!(not_found.kind, AppErrorKind::ProfileNotFound);

    let _ = handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_save_and_kernel_rejection_preserve_active_and_file() {
    let env = make_env(original_proxy_snapshot(), true);
    let (pid, _) = seed_profile(&env.paths);
    let target = MergeTarget::Profile {
        profile_id: pid.clone(),
    };
    let handle = AppActor::spawn(&rt().handle(), actor_options(&env)).unwrap();

    let baseline = "prepend-rules:\n  - DOMAIN-SUFFIX,baseline.example,DIRECT\n";
    let base_res = handle.save_merge(target.clone(), baseline).await.unwrap();
    assert!(base_res.applied_to_core);
    let base_gen = active_generation(&env).expect("baseline committed generation");
    let base_calls = candidate_count(&env);
    let merge_path = env.paths.merge_yaml(&pid).unwrap();

    let secret_uuid = "550e8400-e29b-41d4-a716-446655440000";
    let invalid_inputs = [
        "prepend-rules: not-a-sequence\n".to_string(),
        "proxy-groups: [unclosed\n".to_string(),
        format!(
            "prepend-proxies:\n  - {{name: {secret_uuid}, password: SuperMergePw12345}}\n  - {{name: {secret_uuid}, password: SuperMergePw12345}}\n"
        ),
    ];
    for bad in invalid_inputs {
        let err = handle
            .save_merge(target.clone(), bad.clone())
            .await
            .unwrap_err();
        assert_eq!(err.kind, AppErrorKind::CoreConfigRejected);
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains(secret_uuid), "error leaked uuid: {text}");
            assert!(!text.contains("SuperMergePw12345"));
        }
        let oversize = format!("# {}\n", "x".repeat(MAX_MERGE_YAML_BYTES));
        let limit_report = handle
            .validate_merge(target.clone(), oversize.clone())
            .await
            .unwrap();
        assert!(!limit_report.valid && limit_report.error.is_some());
        let limit_err = handle
            .save_merge(target.clone(), oversize)
            .await
            .unwrap_err();
        assert_eq!(limit_err.kind, AppErrorKind::CoreConfigRejected);
        assert_eq!(
            std::fs::read_to_string(&merge_path).unwrap(),
            baseline,
            "invalid candidate must never overwrite merge.yaml"
        );
    }
    assert_eq!(active_generation(&env), Some(base_gen.clone()));
    assert_eq!(candidate_count(&env), base_calls);

    env.core.shared.lock().unwrap().apply_queue.push_back(Err(
        core_manager::SupervisorError::Config(core_manager::ConfigError::InvalidSettings(
            "injected kernel rejection",
        )),
    ));
    let apply_reject = handle
        .save_merge(
            target.clone(),
            "prepend-rules:\n  - DOMAIN-SUFFIX,rejected.example,DIRECT\n",
        )
        .await
        .unwrap_err();
    assert_eq!(apply_reject.kind, AppErrorKind::CoreConfigRejected);
    assert_eq!(
        std::fs::read_to_string(&merge_path).unwrap(),
        baseline,
        "kernel-rejected save must roll merge.yaml back to previous content"
    );
    assert_eq!(active_generation(&env), Some(base_gen.clone()));

    env.core.force_stopped();
    let stopped_save = handle
        .save_merge(
            target,
            "prepend-rules:\n  - DOMAIN-SUFFIX,while-stopped.example,DIRECT\n",
        )
        .await
        .unwrap();
    assert!(!stopped_save.applied_to_core);
    assert!(stopped_save.validation.effective_config_yaml.is_some());

    let _ = handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_merge_reads_external_disk_edits_and_preserves_active_on_invalid() {
    let env = make_env(original_proxy_snapshot(), true);
    let (pid, _) = seed_profile(&env.paths);
    let target = MergeTarget::Profile {
        profile_id: pid.clone(),
    };
    let handle = AppActor::spawn(&rt().handle(), actor_options(&env)).unwrap();
    let merge_path = env.paths.merge_yaml(&pid).unwrap();

    let external_valid = r#"prepend-rules:
  - DOMAIN-SUFFIX,external-editor.example,DIRECT
append-proxies:
  - name: ExternalNode
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: 123e4567-e89b-12d3-a456-426614174000
"#;
    std::fs::write(&merge_path, external_valid).unwrap();
    let res = handle.reload_merge(target.clone()).await.unwrap();
    assert!(res.applied_to_core && res.validation.valid);
    assert_eq!(
        res.content_sha256.as_deref(),
        Some(sha256_hex(external_valid.as_bytes()).as_str())
    );
    let eff = res.validation.effective_config_yaml.as_deref().unwrap();
    assert!(eff.contains("external-editor.example"));
    assert!(!eff.contains("123e4567-e89b-12d3-a456-426614174000"));
    let last = env
        .core
        .shared
        .lock()
        .unwrap()
        .candidate_inputs
        .last()
        .cloned();
    assert_eq!(
        last.and_then(|i| i.merge_yaml).as_deref(),
        Some(external_valid)
    );

    let gen_before_invalid = active_generation(&env);
    let calls_before_invalid = candidate_count(&env);
    let external_invalid = "prepend-rules: 12345 # bad external edit\n";
    std::fs::write(&merge_path, external_invalid).unwrap();
    let err = handle.reload_merge(target).await.unwrap_err();
    assert_eq!(err.kind, AppErrorKind::CoreConfigRejected);
    assert_eq!(
        std::fs::read_to_string(&merge_path).unwrap(),
        external_invalid,
        "external editor file must remain untouched for the user to fix"
    );
    assert_eq!(active_generation(&env), gen_before_invalid);
    assert_eq!(candidate_count(&env), calls_before_invalid);

    let _ = handle.force_shutdown().await;
}

#[derive(Default)]
struct RecordingShell {
    dirs: Mutex<Vec<PathBuf>>,
    files: Mutex<Vec<PathBuf>>,
    allow_files: bool,
}

impl ConfigShellBackend for RecordingShell {
    fn open_directory(&self, path: &Path) -> anyhow::Result<()> {
        assert!(path.is_dir(), "open_directory called on non-directory");
        self.dirs.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }

    fn supports_open_file(&self) -> bool {
        self.allow_files
    }

    fn open_file(&self, path: &Path) -> anyhow::Result<()> {
        self.files.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_merge_directory_and_editor_boundaries() {
    let env = make_env(original_proxy_snapshot(), false);
    let (pid, _) = seed_profile(&env.paths);
    let profile_target = MergeTarget::Profile {
        profile_id: pid.clone(),
    };

    let shell = Arc::new(RecordingShell {
        allow_files: false,
        ..Default::default()
    });
    let mut opts = actor_options(&env);
    opts = opts.with_config_shell_backend(shell.clone());
    let handle = AppActor::spawn(&rt().handle(), opts).unwrap();

    let dir_res = handle
        .open_merge_directory(profile_target.clone())
        .await
        .unwrap();
    assert!(dir_res.launched && !dir_res.editor_deferred);
    assert_eq!(dir_res.directory, env.paths.profile_dir(&pid).unwrap());
    assert_eq!(
        &*shell.dirs.lock().unwrap(),
        std::slice::from_ref(&dir_res.directory)
    );

    let deferred = handle
        .open_merge_in_editor(profile_target.clone())
        .await
        .unwrap();
    assert!(!deferred.launched && deferred.editor_deferred);
    assert_eq!(deferred.file_path, env.paths.merge_yaml(&pid).unwrap());
    assert!(deferred.exists);
    assert!(shell.files.lock().unwrap().is_empty());

    let bad = MergeTarget::Profile {
        profile_id: "../outside".to_string(),
    };
    assert!(handle.open_merge_directory(bad).await.is_err());
    assert_eq!(shell.dirs.lock().unwrap().len(), 1);
    let _ = handle.force_shutdown().await;

    let default_opts = actor_options(&env);
    let default_handle = AppActor::spawn(&rt().handle(), default_opts).unwrap();
    let default_editor = default_handle
        .open_merge_in_editor(MergeTarget::Global)
        .await
        .unwrap();
    assert!(default_editor.editor_deferred && !default_editor.launched);
    assert_eq!(default_editor.file_path, env.paths.global_merge_yaml());
    let _ = default_handle.force_shutdown().await;

    let file_shell = Arc::new(RecordingShell {
        allow_files: true,
        ..Default::default()
    });
    let mut file_opts = actor_options(&env);
    file_opts = file_opts.with_config_shell_backend(file_shell.clone());
    let file_handle = AppActor::spawn(&rt().handle(), file_opts).unwrap();
    let opened = file_handle
        .open_merge_in_editor(profile_target)
        .await
        .unwrap();
    assert!(opened.launched && !opened.editor_deferred);
    assert_eq!(&*file_shell.files.lock().unwrap(), &[opened.file_path]);
    let _ = file_handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn merge_validation_report_redacts_credential_aliases_and_rule_set_urls() {
    let env = make_env(original_proxy_snapshot(), false);
    let (pid, _) = seed_profile(&env.paths);
    let handle = AppActor::spawn(&rt().handle(), actor_options(&env)).unwrap();
    let target = MergeTarget::Profile {
        profile_id: pid.clone(),
    };
    let merge = r#"prepend-rules:
  - RULE-SET,https://provider.example/private/rules.yaml?token=RuleQuerySecret,Proxy
append-proxies:
  - name: CredProbe
    type: ss
    server: 127.0.0.1
    port: 8388
    secret_key: SecretKeyUnder99
    secret-key: SecretKeyDash88
    shared_secret: SharedSecretUnder77
    shared-secret: SharedSecretDash66
    controller_secret: CtrlSecretUnder55
    controller-secret: CtrlSecretDash44
    apikey: ApiKeyPlain33
    pwd: PwdValue22
"#;
    let report = handle.validate_merge(target, merge).await.unwrap();
    assert!(report.valid, "{:?}", report.error);
    let eff = report.effective_config_yaml.as_deref().unwrap();
    for secret in [
        "SecretKeyUnder99",
        "SecretKeyDash88",
        "SharedSecretUnder77",
        "SharedSecretDash66",
        "CtrlSecretUnder55",
        "CtrlSecretDash44",
        "ApiKeyPlain33",
        "PwdValue22",
        "RuleQuerySecret",
        "/private/rules",
        "<redacted-url>",
    ] {
        assert!(!eff.contains(secret), "preview leaked {secret}: {eff}");
    }
    assert!(eff.contains("RULE-SET,https://provider.example/<redacted>,Proxy"));
    let _ = handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn save_merge_post_commit_reconcile_failure_keeps_committed_merge_bytes() {
    let env = make_env(original_proxy_snapshot(), true);
    let (pid, _) = seed_profile(&env.paths);
    let target = MergeTarget::Profile {
        profile_id: pid.clone(),
    };
    let opts = actor_options(&env);
    let fail_settings = opts.fail_next_settings_save.clone();
    let handle = AppActor::spawn(&rt().handle(), opts).unwrap();

    let baseline = "prepend-rules:\n  - DOMAIN-SUFFIX,baseline-commit.example,DIRECT\n";
    handle.save_merge(target.clone(), baseline).await.unwrap();
    let base_gen = active_generation(&env).expect("baseline active generation");

    fail_settings.store(true, std::sync::atomic::Ordering::SeqCst);
    let next_merge = "prepend-rules:\n  - DOMAIN-SUFFIX,committed-next.example,DIRECT\n";
    let err = handle
        .save_merge(target.clone(), next_merge)
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::StorageFailed);
    assert!(!fail_settings.load(std::sync::atomic::Ordering::SeqCst));

    let committed_gen = active_generation(&env);
    assert!(committed_gen.is_some() && committed_gen != Some(base_gen));
    assert_eq!(
        handle.snapshot().core.active_config_generation,
        committed_gen
    );
    assert_eq!(
        std::fs::read_to_string(env.paths.merge_yaml(&pid).unwrap()).unwrap(),
        next_merge,
        "merge.yaml must stay consistent with the already committed core generation"
    );
    let last_merge = env
        .core
        .shared
        .lock()
        .unwrap()
        .candidate_inputs
        .last()
        .and_then(|input| input.merge_yaml.clone());
    assert_eq!(last_merge.as_deref(), Some(next_merge));
    assert!(handle.snapshot().core.is_running());

    let _ = handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn save_merge_candidate_input_failure_rolls_back_written_merge_bytes() {
    let env = make_env(original_proxy_snapshot(), true);
    let store = ProfileStore::new(env.paths.root().to_path_buf());
    let pid = "profile-without-revision".to_string();
    store
        .ensure_profile(Some(&pid), "No Revision", ProfileKind::Local)
        .unwrap();
    store.reconcile_active_profile(Some(&pid), None).unwrap();
    assert_eq!(
        store.load_profiles().unwrap().active_profile_id.as_deref(),
        Some(pid.as_str())
    );
    let merge_path = env.paths.merge_yaml(&pid).unwrap();
    let baseline = "prepend-rules:\n  - DOMAIN-SUFFIX,preexisting-no-rev.example,DIRECT\n";
    std::fs::create_dir_all(merge_path.parent().unwrap()).unwrap();
    std::fs::write(&merge_path, baseline).unwrap();

    let handle = AppActor::spawn(&rt().handle(), actor_options(&env)).unwrap();
    assert!(handle.snapshot().core.is_running());
    let calls_before = candidate_count(&env);

    let proposed = "prepend-rules:\n  - DOMAIN-SUFFIX,uncommitted-no-rev.example,DIRECT\n";
    let err = handle
        .save_merge(
            MergeTarget::Profile {
                profile_id: pid.clone(),
            },
            proposed,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::ProfileParse);
    assert_eq!(std::fs::read_to_string(&merge_path).unwrap(), baseline);
    assert_eq!(candidate_count(&env), calls_before);

    std::fs::remove_file(&merge_path).unwrap();
    let err_second = handle
        .save_merge(
            MergeTarget::Profile {
                profile_id: pid.clone(),
            },
            proposed,
        )
        .await
        .unwrap_err();
    assert_eq!(err_second.kind, AppErrorKind::ProfileParse);
    assert!(
        !merge_path.exists(),
        "rollback removes a merge file that did not exist before the failed save"
    );

    let _ = handle.force_shutdown().await;
}

#[test]
fn preferred_groups_use_bounded_merge_reads_with_source_fallback() {
    use core_manager::merge::{
        MAX_MERGE_YAML_BYTES, extract_group_names, read_merge_file, write_merge_file_atomic,
    };
    use core_manager::settings::AppSettings;

    let temp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(temp.path().join("home"));
    let store = ProfileStore::new(paths.root().to_path_buf());
    let pid = "profile-pref-bounded".to_string();
    store
        .ensure_profile(Some(&pid), "Pref", ProfileKind::Local)
        .unwrap();
    let source_yaml = r#"proxies:
  - {name: N1, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-256-gcm, password: unit-test-only}
proxy-groups:
  - {name: SourceMain, type: select, proxies: [N1, DIRECT]}
  - {name: SourceSecond, type: select, proxies: [DIRECT]}
rules:
  - MATCH,SourceMain
"#;
    let normalized = parse_subscription(source_yaml.as_bytes(), &Default::default()).unwrap();
    let stored = store
        .save_source_revision(
            &pid,
            "Pref",
            ProfileKind::Local,
            None,
            &normalized,
            &Default::default(),
        )
        .unwrap();
    let rev = stored.source_revision.clone();
    let core_snap = AppSettings::default().core_settings_snapshot();
    let stored_source = store.read_source_revision(&pid, &rev).unwrap();
    let expected_source_groups = extract_group_names(&stored_source).unwrap();
    assert!(expected_source_groups.contains(&"SourceMain".to_string()));

    let global_target = MergeTarget::Global;
    let profile_target = MergeTarget::Profile {
        profile_id: pid.clone(),
    };
    write_merge_file_atomic(
        &paths,
        &global_target,
        "append-proxy-groups:\n  - {name: FromGlobal, type: select, proxies: [DIRECT]}\n",
    )
    .unwrap();
    write_merge_file_atomic(
        &paths,
        &profile_target,
        "append-proxy-groups:\n  - {name: FromProfile, type: select, proxies: [DIRECT]}\n",
    )
    .unwrap();

    let names =
        crate::actor::compute_preferred_groups(&store, &paths, &pid, Some(&rev), &core_snap);
    assert!(names.contains(&"FromGlobal".to_string()), "{names:?}");
    assert!(names.contains(&"FromProfile".to_string()), "{names:?}");

    let oversize_valid = format!("append-rules: []\n# {}\n", "x".repeat(MAX_MERGE_YAML_BYTES));
    assert!(oversize_valid.len() > MAX_MERGE_YAML_BYTES);
    std::fs::write(paths.global_merge_yaml(), &oversize_valid).unwrap();
    assert!(read_merge_file(&paths, &global_target).is_err());
    assert_eq!(
        crate::actor::compute_preferred_groups(&store, &paths, &pid, Some(&rev), &core_snap),
        expected_source_groups,
        "oversized global merge must hit source-group fallback"
    );

    write_merge_file_atomic(
        &paths,
        &global_target,
        "append-proxy-groups:\n  - {name: FromGlobal, type: select, proxies: [DIRECT]}\n",
    )
    .unwrap();
    std::fs::write(profile_target.merge_path(&paths).unwrap(), &oversize_valid).unwrap();
    assert!(read_merge_file(&paths, &profile_target).is_err());
    assert_eq!(
        crate::actor::compute_preferred_groups(&store, &paths, &pid, Some(&rev), &core_snap),
        expected_source_groups,
        "oversized profile merge must hit source-group fallback"
    );

    let profile_file = profile_target.merge_path(&paths).unwrap();
    std::fs::write(&profile_file, [0xff, 0xfe, 0xfd]).unwrap();
    assert_eq!(
        crate::actor::compute_preferred_groups(&store, &paths, &pid, Some(&rev), &core_snap),
        expected_source_groups,
        "non-UTF-8 external merge must hit source-group fallback"
    );
    std::fs::write(&profile_file, "append-proxy-groups: [unclosed\n").unwrap();
    assert_eq!(
        crate::actor::compute_preferred_groups(&store, &paths, &pid, Some(&rev), &core_snap),
        expected_source_groups,
        "invalid external merge YAML must hit source-group fallback"
    );
}

use crate::backend::{CandidateCommitState, CoreBackend, ServiceCoreBackend};
use core_manager::settings::AppSettings;
use service_ipc::ServiceErrorCode;
use std::time::Duration;

struct ServiceMergeActorEnv {
    _tmp: tempfile::TempDir,
    paths: AppPaths,
    handle: AppActorHandle,
    pid: String,
    sim: Arc<Mutex<ServiceSim>>,
}

async fn spawn_service_merge_actor() -> ServiceMergeActorEnv {
    let (_tmp, paths, world, local, service, sim) = fixture_env();
    let (pid, _) = seed_profile(&paths);
    let handle = spawn_opts(base_options(&paths, &local, &service, &world)).await;
    handle.set_tun_enabled(true).await.unwrap();
    assert_eq!(handle.snapshot().active_host, HostKind::Service);
    assert!(handle.snapshot().core.is_running());
    ServiceMergeActorEnv {
        _tmp,
        paths,
        handle,
        pid,
        sim,
    }
}

async fn save_service_baseline_merge(env: &ServiceMergeActorEnv) {
    let target = MergeTarget::Profile {
        profile_id: env.pid.clone(),
    };
    let base = env
        .handle
        .save_merge(
            target,
            "prepend-rules:\n  - DOMAIN-SUFFIX,svc-base.example,DIRECT\n",
        )
        .await
        .unwrap();
    assert!(base.applied_to_core);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_save_merge_apply_success_then_status_failure_keeps_merge_and_reconciles_gen() {
    let env = spawn_service_merge_actor().await;
    save_service_baseline_merge(&env).await;
    let base_gen = env
        .sim
        .lock()
        .unwrap()
        .status
        .active_config_generation
        .unwrap();
    let target = MergeTarget::Profile {
        profile_id: env.pid.clone(),
    };

    env.sim.lock().unwrap().status_failures_after_apply = 1;
    let next_merge = "prepend-rules:\n  - DOMAIN-SUFFIX,svc-committed.example,DIRECT\n";
    let err = env.handle.save_merge(target, next_merge).await.unwrap_err();
    assert_ne!(err.kind, AppErrorKind::CoreConfigRejected);

    let sim_gen = env
        .sim
        .lock()
        .unwrap()
        .status
        .active_config_generation
        .unwrap();
    assert_ne!(sim_gen, base_gen, "service committed a new generation");
    assert_eq!(env.sim.lock().unwrap().status_failures, 0);
    assert_eq!(
        std::fs::read_to_string(env.paths.merge_yaml(&env.pid).unwrap()).unwrap(),
        next_merge,
        "committed service config keeps matching merge.yaml"
    );
    assert_eq!(
        env.handle
            .snapshot()
            .core
            .active_config_generation
            .as_deref(),
        Some(sim_gen.to_string().as_str()),
        "published generation reconciled from real follow-up service status"
    );

    let _ = env.handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_save_merge_uncertain_apply_timeouts_preserve_merge_without_fabricating_gen() {
    let env = spawn_service_merge_actor().await;
    save_service_baseline_merge(&env).await;
    let target = MergeTarget::Profile {
        profile_id: env.pid.clone(),
    };

    env.sim.lock().unwrap().apply_timeout_after_commit = true;
    let after_timeout_merge = "prepend-rules:\n  - DOMAIN-SUFFIX,after-timeout.example,DIRECT\n";
    let err_after = env
        .handle
        .save_merge(target.clone(), after_timeout_merge)
        .await
        .unwrap_err();
    assert_ne!(err_after.kind, AppErrorKind::CoreConfigRejected);
    let sim_gen_after = env
        .sim
        .lock()
        .unwrap()
        .status
        .active_config_generation
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(env.paths.merge_yaml(&env.pid).unwrap()).unwrap(),
        after_timeout_merge,
        "uncertain timeout that actually committed must NOT restore old merge bytes"
    );
    assert_eq!(
        env.handle
            .snapshot()
            .core
            .active_config_generation
            .as_deref(),
        Some(sim_gen_after.to_string().as_str()),
        "snapshot reconciled to verified service generation after timeout"
    );

    let before_gen_uncommitted = sim_gen_after;
    env.sim.lock().unwrap().apply_timeout_before_commit = true;
    let before_timeout_merge = "prepend-rules:\n  - DOMAIN-SUFFIX,before-timeout.example,DIRECT\n";
    let err_before = env
        .handle
        .save_merge(target, before_timeout_merge)
        .await
        .unwrap_err();
    assert_ne!(err_before.kind, AppErrorKind::CoreConfigRejected);
    assert_eq!(
        env.sim.lock().unwrap().status.active_config_generation,
        Some(before_gen_uncommitted)
    );
    assert_eq!(
        std::fs::read_to_string(env.paths.merge_yaml(&env.pid).unwrap()).unwrap(),
        before_timeout_merge,
        "unknown transport outcome must NOT be misclassified as definite rejection"
    );
    assert_eq!(
        env.handle
            .snapshot()
            .core
            .active_config_generation
            .as_deref(),
        Some(before_gen_uncommitted.to_string().as_str()),
        "snapshot keeps verified previous service generation without fabricating commit"
    );

    let _ = env.handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_definite_apply_rejection_rolls_back_merge_via_save_merge() {
    let env = spawn_service_merge_actor().await;
    save_service_baseline_merge(&env).await;
    let baseline_bytes = std::fs::read_to_string(env.paths.merge_yaml(&env.pid).unwrap()).unwrap();
    let gen_before = env
        .sim
        .lock()
        .unwrap()
        .status
        .active_config_generation
        .unwrap();

    env.sim.lock().unwrap().apply_error_code = Some(ServiceErrorCode::InvalidBody);
    let rejected_text = "prepend-rules:\n  - DOMAIN-SUFFIX,svc-explicit-reject.example,DIRECT\n";
    let err = env
        .handle
        .save_merge(
            MergeTarget::Profile {
                profile_id: env.pid.clone(),
            },
            rejected_text,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, AppErrorKind::CoreConfigRejected);
    assert_eq!(
        std::fs::read_to_string(env.paths.merge_yaml(&env.pid).unwrap()).unwrap(),
        baseline_bytes
    );
    assert_eq!(
        env.sim.lock().unwrap().status.active_config_generation,
        Some(gen_before)
    );

    let _ = env.handle.force_shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_backend_and_actor_start_paths_track_commit_state_and_refresh_uncertainty() {
    use crate::streams::StreamsRuntime;

    let (_tmp, paths, world, local, service, sim) = fixture_env();
    seed_profile(&paths);
    let initial = service_ipc::ServiceStatus {
        state: service_ipc::ServiceCoreState::Stopped,
        desired_running: false,
        ..Default::default()
    };
    let backend = ServiceCoreBackend::new(
        Arc::new(service.clone()),
        initial.clone(),
        "mixed".to_string(),
        true,
    );
    let settings = AppSettings::default();
    let make_input = || {
        core_manager::supervisor::CandidateInput {
        source_yaml: Some(
            "proxies: []\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [DIRECT]}\nrules: [MATCH,Proxy]\n"
                .to_string(),
        ),
        global_merge_yaml: None,
        merge_yaml: None,
        settings: settings.core_settings_snapshot(),
        profile_id: None,
        source_revision: None,
        settings_revision: 1,
        op_seq: 1,
    }
    };

    sim.lock().unwrap().status_failures_after_start = 1;
    let err_post_start = backend.start(make_input()).await.unwrap_err();
    assert_eq!(err_post_start.commit, CandidateCommitState::Committed);
    let committed_after_start = sim.lock().unwrap().status.active_config_generation.unwrap();
    assert_eq!(
        backend.cached().active_config_generation,
        None,
        "failed status refresh must not fabricate a generation in backend cache"
    );
    backend.refresh().await.unwrap();
    assert_eq!(
        backend.cached().active_config_generation,
        Some(committed_after_start)
    );

    sim.lock().unwrap().start_timeout_once = true;
    let sim_gen_before_start_timeout = sim.lock().unwrap().status.active_config_generation;
    let err_start_timeout = backend.start(make_input()).await.unwrap_err();
    assert_eq!(err_start_timeout.commit, CandidateCommitState::Uncertain);
    assert_eq!(
        sim.lock().unwrap().status.active_config_generation,
        sim_gen_before_start_timeout
    );

    let mut opts = base_options(&paths, &local, &service, &world);
    opts.auto_recover_on_start = false;
    let (event_tx, _event_rx) = async_channel::bounded(64);
    let (snapshot_tx, _snapshot_rx) =
        tokio::sync::watch::channel(crate::actor::initial_placeholder_snapshot());
    let (streams_rt, stream_bus) = StreamsRuntime::new(Duration::from_millis(100));
    let mut state =
        crate::actor::ActorState::init(opts, event_tx, snapshot_tx, streams_rt, stream_bus.notices)
            .await
            .unwrap();
    let stopped_status = service_ipc::ServiceStatus {
        state: service_ipc::ServiceCoreState::Stopped,
        desired_running: false,
        ..Default::default()
    };
    state
        .install_service_backend(stopped_status.clone())
        .unwrap();
    sim.lock().unwrap().status = stopped_status;

    sim.lock().unwrap().status_failures_after_start = 1;
    let settings_snap = state
        .load_settings_from_disk()
        .await
        .unwrap()
        .core_settings_snapshot();
    let actor_input = state
        .candidate_input(
            crate::actor::CandidateTarget::ActiveProfileOrBootstrap,
            settings_snap,
            100,
        )
        .await
        .unwrap();
    let failure = state
        .apply_candidate_tracked(actor_input)
        .await
        .unwrap_err();
    assert_eq!(
        failure.commit,
        CandidateCommitState::Committed,
        "failure: {} ({:?})",
        failure.error.message,
        failure.error.kind
    );
    let real_sim_gen = sim.lock().unwrap().status.active_config_generation.unwrap();
    assert_eq!(
        state.snapshot.core.active_config_generation,
        Some(real_sim_gen.to_string()),
        "actor start branch reconciles snapshot generation from truthful status after refresh failure"
    );
    assert!(state.snapshot.core.is_running());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conditional_save_and_expected_absent_preserve_external_bytes_and_return_distinct_error() {
    let env = make_env(original_proxy_snapshot(), true);
    let (pid, _) = seed_profile(&env.paths);
    let target = MergeTarget::Profile {
        profile_id: pid.clone(),
    };
    let handle = AppActor::spawn(&rt().handle(), actor_options(&env)).unwrap();

    let initial_doc = handle.read_merge(target.clone()).await.unwrap();
    let initial_sha = initial_doc.content_sha256.clone().unwrap();
    let merge_path = env.paths.merge_yaml(&pid).unwrap();
    let before_candidates = candidate_count(&env);

    let external_text = "append-rules:\n  - DOMAIN-SUFFIX,external-wins.example,DIRECT\n# ExtToken=ExternalSecretToken777\n";
    std::fs::write(&merge_path, external_text).unwrap();

    let draft_secret = "DraftOnlySecret888";
    let draft =
        format!("append-rules:\n  - \"DOMAIN-SUFFIX,ui-draft.example,DIRECT,{draft_secret}\"\n");
    let err = handle
        .save_merge_expected(target.clone(), draft, true, Some(initial_sha))
        .await
        .expect_err("stale expected sha must fail with external change error");
    assert_eq!(err.kind, AppErrorKind::MergeExternalModified);
    assert_eq!(std::fs::read_to_string(&merge_path).unwrap(), external_text);
    for text in [err.message.clone(), format!("{err:?}")] {
        assert!(
            !text.contains(draft_secret),
            "AppError leaked draft secret: {text}"
        );
        assert!(
            !text.contains("ExternalSecretToken777"),
            "AppError leaked disk secret: {text}"
        );
    }
    assert_eq!(
        candidate_count(&env),
        before_candidates,
        "rejected conditional save must not hot-apply"
    );

    let create_err = handle
        .create_merge_if_absent(target.clone(), "")
        .await
        .expect_err("expected-absent create on existing file must not clobber");
    assert_eq!(create_err.kind, AppErrorKind::MergeExternalModified);
    assert_eq!(std::fs::read_to_string(&merge_path).unwrap(), external_text);

    let fresh_sha = handle
        .read_merge(target.clone())
        .await
        .unwrap()
        .content_sha256
        .unwrap();
    let saved = handle
        .save_merge_expected(target.clone(), "append-rules: []\n", false, Some(fresh_sha))
        .await
        .expect("matching sha conditional save succeeds");
    assert!(!saved.applied_to_core && saved.validation.valid);
    assert_eq!(
        std::fs::read_to_string(&merge_path).unwrap(),
        "append-rules: []\n"
    );

    let global_target = MergeTarget::Global;
    let created = handle
        .create_merge_if_absent(
            global_target.clone(),
            "append-rules:\n  - DOMAIN-SUFFIX,g.example,DIRECT\n",
        )
        .await
        .unwrap();
    assert!(!created.applied_to_core);
    assert!(created.content_sha256.is_some());
    let second_create = handle.create_merge_if_absent(global_target, "").await;
    assert!(matches!(second_create, Err(e) if e.kind == AppErrorKind::MergeExternalModified));
    assert!(
        std::fs::read_to_string(env.paths.global_merge_yaml())
            .unwrap()
            .contains("g.example")
    );

    let forced = handle
        .save_merge_with_apply(
            target.clone(),
            "append-rules:\n  - DOMAIN-SUFFIX,force.example,DIRECT\n",
            false,
        )
        .await
        .unwrap();
    assert!(!forced.applied_to_core);
    assert!(
        std::fs::read_to_string(&merge_path)
            .unwrap()
            .contains("force.example")
    );

    let _ = handle.force_shutdown().await;
}
