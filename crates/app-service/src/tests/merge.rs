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
