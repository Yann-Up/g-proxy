use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use core_manager::{
    ParseLimits, parse_subscription,
    profile::{ProfileKind, ProfileStore},
};
use gpui_proxy_app_service::{
    AppActor, AppActorOptions, AppError, AppErrorKind, AppPaths, AppRuntime, ConfigNotice,
    ConfigShellBackend, MAX_MERGE_YAML_BYTES, MergeApplyResult, MergeDocument, MergeTarget,
    MergeValidationReport, NotificationLevel, ProfileSummary,
};

use crate::pages::profiles::merge::templates::{
    MergeTemplateKind, apply_quick_template, has_top_level_key,
};
use crate::state::merge::{MergeBusyOp, MergeEditorSession};
use crate::state::merge_model::{
    MergeViewerSession, bounded_effective_preview, config_notice_label, merge_target_exists,
    merge_target_title,
};
use crate::test_support::{MemoryAutoLaunchBackend, MemoryDeepLinkBackend, MemoryProxyBackend};

fn target() -> MergeTarget {
    MergeTarget::Profile {
        profile_id: "profile-a".to_owned(),
    }
}

fn doc_for(target: MergeTarget, content: &str, sha: Option<&str>) -> MergeDocument {
    MergeDocument {
        target,
        path: PathBuf::from("C:/fixture/merge.yaml"),
        directory: PathBuf::from("C:/fixture"),
        exists: sha.is_some(),
        content: content.to_owned(),
        content_sha256: sha.map(str::to_owned),
    }
}

fn report_for(target: MergeTarget, valid: bool, effective: Option<&str>) -> MergeValidationReport {
    MergeValidationReport {
        target,
        base_profile_id: Some("profile-a".to_owned()),
        valid,
        error: if valid {
            None
        } else {
            Some("invalid field type".to_owned())
        },
        notices: Vec::new(),
        effective_config_yaml: effective.map(str::to_owned),
    }
}

fn result_for(
    target: MergeTarget,
    sha: &str,
    applied: bool,
    core_gen: Option<&str>,
) -> MergeApplyResult {
    MergeApplyResult {
        target: target.clone(),
        path: PathBuf::from("C:/fixture/merge.yaml"),
        content_sha256: Some(sha.to_owned()),
        applied_to_core: applied,
        active_config_generation: core_gen.map(str::to_owned),
        core_generation: core_gen.map(str::to_owned),
        validation: report_for(target, true, Some("rules: []\n")),
    }
}

fn profile_summary(id: &str, name: &str) -> ProfileSummary {
    ProfileSummary {
        id: id.to_owned(),
        name: name.to_owned(),
        kind: ProfileKind::Local,
        is_active: false,
        active_revision: Some("rev-1".to_owned()),
        has_url: false,
        url_display: None,
        auto_update: false,
        interval_hours: None,
        last_updated_at: None,
        userinfo: None,
        user_agent: None,
        update_policy: gpui_proxy_app_service::SubscriptionUpdatePolicy::Auto,
    }
}

#[test]
fn quick_templates_append_only_and_never_duplicate_top_level_keys() {
    for kind in [
        MergeTemplateKind::AppendDirectRules,
        MergeTemplateKind::AppendProxyRules,
        MergeTemplateKind::PrependDirectRules,
        MergeTemplateKind::PrependAiAgentRules,
        MergeTemplateKind::CustomDns,
    ] {
        let out = apply_quick_template("", kind, Some("SourceSelect")).expect("empty insert");
        assert!(has_top_level_key(&out, kind.top_level_key()), "{out}");
        assert!(out.len() < MAX_MERGE_YAML_BYTES);
    }

    let base = "rules:\n  - MATCH,SourceSelect\n";
    for kind in [
        MergeTemplateKind::AppendDirectRules,
        MergeTemplateKind::AppendProxyRules,
        MergeTemplateKind::PrependDirectRules,
        MergeTemplateKind::PrependAiAgentRules,
        MergeTemplateKind::CustomDns,
    ] {
        let out = apply_quick_template(base, kind, Some("SourceSelect")).expect("append insert");
        assert!(
            out.starts_with(base),
            "original prefix must stay byte-identical"
        );
        assert!(out.len() > base.len());
    }

    let ai_rules =
        apply_quick_template("", MergeTemplateKind::PrependAiAgentRules, Some("US-AI")).unwrap();
    assert!(ai_rules.contains("DOMAIN-SUFFIX,anthropic.com,US-AI"));
    assert!(ai_rules.contains("DOMAIN-SUFFIX,openai.com,US-AI"));
    assert!(ai_rules.contains("DOMAIN-SUFFIX,generativelanguage.googleapis.com,US-AI"));
    assert!(ai_rules.contains("DOMAIN-SUFFIX,githubcopilot.com,US-AI"));
    let err = apply_quick_template(&ai_rules, MergeTemplateKind::PrependDirectRules, None)
        .expect_err("second prepend-rules template must be refused");
    assert!(err.contains("prepend-rules"));
    assert!(err.contains("未插入模板"));

    let with_append =
        apply_quick_template(base, MergeTemplateKind::AppendDirectRules, None).unwrap();
    let err = apply_quick_template(&with_append, MergeTemplateKind::AppendProxyRules, None)
        .expect_err("second append-rules template must be refused, never overwrite");
    assert!(err.contains("append-rules"));
    assert!(err.contains("未插入模板"));

    let with_dns = apply_quick_template(base, MergeTemplateKind::CustomDns, None).unwrap();
    assert!(apply_quick_template(&with_dns, MergeTemplateKind::CustomDns, None).is_err());
    assert!(
        apply_quick_template(
            "dns:\n  enable: false\n",
            MergeTemplateKind::CustomDns,
            None
        )
        .is_err()
    );

    let weird_policy = "组\"名\\子";
    let proxied =
        apply_quick_template("", MergeTemplateKind::AppendProxyRules, Some(weird_policy)).unwrap();
    assert!(
        proxied.contains("\\\"名\\\\子\""),
        "policy must be YAML-quoted: {proxied}"
    );

    let near_limit = "#".repeat(MAX_MERGE_YAML_BYTES - 16);
    assert!(apply_quick_template(&near_limit, MergeTemplateKind::CustomDns, None).is_err());
    let over_limit = "x".repeat(MAX_MERGE_YAML_BYTES + 1);
    assert!(apply_quick_template(&over_limit, MergeTemplateKind::CustomDns, None).is_err());
}

#[test]
fn top_level_key_scanner_ignores_comments_nested_and_prefix_keys() {
    assert!(has_top_level_key(
        "append-rules:\n  - A,B,DIRECT\n",
        "append-rules"
    ));
    assert!(has_top_level_key("append-rules: []", "append-rules"));
    assert!(has_top_level_key("append-rules: # inline", "append-rules"));
    assert!(has_top_level_key("append-rules :\r\n", "append-rules"));
    assert!(!has_top_level_key("  append-rules:\n", "append-rules"));
    assert!(!has_top_level_key("# append-rules:\n", "append-rules"));
    assert!(!has_top_level_key(
        "append-rules-extra:\n  - A\n",
        "append-rules"
    ));
    assert!(!has_top_level_key(
        "prepend-rules:\n  - A\n",
        "append-rules"
    ));
}

#[test]
fn editor_load_dirty_close_and_stale_op_guards() {
    let t = target();
    let mut s = MergeEditorSession::new(t.clone(), "测试".to_owned());
    assert!(s.loading && s.is_mutation_busy());
    assert!(
        s.apply_load(doc_for(t.clone(), "a: 1\n", Some("sha1")), 99)
            .is_none()
    );

    let loaded = s.apply_load(doc_for(t.clone(), "a: 1\n", Some("sha1")), 1);
    assert_eq!(loaded.as_deref(), Some("a: 1\n"));
    assert!(!s.loading && !s.dirty && s.busy_op.is_none());
    assert_eq!(s.disk_sha256.as_deref(), Some("sha1"));

    s.note_user_edit();
    assert!(s.dirty && !s.preview_matches_editor);
    assert!(
        !s.request_close(),
        "first close on dirty editor must arm confirmation"
    );
    assert!(s.confirm_discard_close);
    s.note_user_edit();
    assert!(
        !s.confirm_discard_close,
        "typing again resets close confirmation"
    );
    assert!(!s.request_close());
    assert!(s.request_close(), "second close after arming is allowed");

    let op = s.begin_op(MergeBusyOp::Validate);
    let stale_report = report_for(t.clone(), true, Some("old"));
    assert!(!s.apply_validate_ok(stale_report, s.edit_seq, op.wrapping_add(1)));
    assert_eq!(s.busy_op, Some(MergeBusyOp::Validate));
}

#[test]
fn editor_validate_and_save_errors_keep_dirty_draft_and_prior_preview() {
    let t = target();
    let mut s = MergeEditorSession::new(t.clone(), "测试".to_owned());
    s.apply_load(doc_for(t.clone(), "a: 1\n", Some("sha1")), 1);
    let good_report = report_for(t.clone(), true, Some("redacted-good"));
    s.note_user_edit();
    let vop = s.begin_op(MergeBusyOp::Validate);
    assert!(s.apply_validate_ok(good_report, s.edit_seq, vop));
    assert!(s.preview_matches_editor && s.dirty);

    s.note_user_edit();
    let sop = s.begin_op(MergeBusyOp::SaveApply);
    let reject = AppError::new(
        AppErrorKind::CoreConfigRejected,
        "field rules must be sequence",
    );
    assert!(s.apply_action_error(&t, &reject, "保存 Merge 失败", sop));
    assert!(s.dirty, "CoreConfigRejected must not clear dirty flag");
    assert!(s.busy_op.is_none());
    assert!(
        s.error
            .as_deref()
            .is_some_and(|e| e.contains("配置校验未通过"))
    );
    assert_eq!(
        s.validation
            .as_ref()
            .and_then(|r| r.effective_config_yaml.as_deref()),
        Some("redacted-good"),
        "prior valid preview is kept for context"
    );
    assert!(!s.external_change_detected);

    let timeout_err = AppError::new(AppErrorKind::CoreLifecycle, "apply timed out");
    assert!(s.apply_action_error(&t, &timeout_err, "保存 Merge 失败", sop));
    assert!(
        s.external_change_detected,
        "uncertain non-rejected save failure pauses blind overwrite"
    );
    assert!(s.dirty);

    let mut s2 = MergeEditorSession::new(t.clone(), "测试".to_owned());
    s2.apply_load(doc_for(t.clone(), "a: 1\n", Some("sha1")), 1);
    let op_check = s2.begin_op(MergeBusyOp::Load);
    assert!(!s2.finish_disk_check(&t, Some("different".into()), op_check.wrapping_add(1)));
    assert!(s2.finish_disk_check(&t, Some("different".into()), op_check));
    assert!(s2.external_change_detected);
    let op_check2 = s2.begin_op(MergeBusyOp::Load);
    assert!(s2.finish_disk_check(&t, Some("sha1".into()), op_check2));
    assert!(!s2.external_change_detected);
}

#[test]
fn save_ok_uses_hash_and_generations_for_freshness() {
    let t = target();

    let mut s = MergeEditorSession::new(t.clone(), "测试".to_owned());
    s.apply_load(doc_for(t.clone(), "a: 1\n", Some("sha1")), 1);
    s.note_user_edit();
    let edit_at_submit = s.edit_seq;
    let op = s.begin_op(MergeBusyOp::SaveApply);
    let (msg, level) = s
        .apply_save_ok(
            result_for(t.clone(), "sha2", true, Some("core-2")),
            edit_at_submit,
            true,
            &Some("core-2".to_owned()),
            op,
        )
        .expect("fresh save applies");
    assert_eq!(level, NotificationLevel::Success);
    assert!(msg.contains("热重载"), "{msg}");
    assert!(!s.dirty && s.preview_matches_editor);
    assert_eq!(s.disk_sha256.as_deref(), Some("sha2"));

    let op2 = s.begin_op(MergeBusyOp::SaveApply);
    let (_, level_superseded) = s
        .apply_save_ok(
            result_for(t.clone(), "sha3", true, Some("core-2")),
            edit_at_submit,
            true,
            &Some("core-3".to_owned()),
            op2,
        )
        .expect("superseded save still tracked");
    assert_eq!(level_superseded, NotificationLevel::Warning);
    assert!(s.status_note.as_deref().unwrap_or("").contains("代次"));

    let mut s_only = MergeEditorSession::new(t.clone(), "测试".to_owned());
    s_only.apply_load(doc_for(t.clone(), "a: 1\n", Some("sha1")), 1);
    let op3 = s_only.begin_op(MergeBusyOp::SaveOnly);
    let (_, lvl) = s_only
        .apply_save_ok(
            result_for(t.clone(), "sha3", false, None),
            s_only.edit_seq,
            false,
            &None,
            op3,
        )
        .unwrap();
    assert_eq!(lvl, NotificationLevel::Success);
    assert!(
        s_only
            .status_note
            .unwrap_or_default()
            .contains("未触发热重载")
    );

    let mut s_concurrent = MergeEditorSession::new(t.clone(), "测试".to_owned());
    s_concurrent.apply_load(doc_for(t.clone(), "a: 1\n", Some("sha1")), 1);
    s_concurrent.note_user_edit();
    let submitted_seq = s_concurrent.edit_seq;
    let op4 = s_concurrent.begin_op(MergeBusyOp::SaveApply);
    s_concurrent.note_user_edit();
    s_concurrent.apply_save_ok(
        result_for(t.clone(), "sha4", true, Some("core-4")),
        submitted_seq,
        true,
        &Some("core-4".to_owned()),
        op4,
    );
    assert!(
        s_concurrent.dirty,
        "input typed during save stays unsaved/dirty"
    );
    assert!(
        s_concurrent
            .status_note
            .as_deref()
            .unwrap_or("")
            .contains("新输入")
    );
    assert_eq!(s_concurrent.disk_sha256.as_deref(), Some("sha4"));
    assert!(!s_concurrent.preview_matches_editor);

    assert!(
        s_concurrent
            .apply_save_ok(
                result_for(t.clone(), "sha5", true, Some("core-5")),
                submitted_seq,
                true,
                &Some("core-5".to_owned()),
                op4.wrapping_add(1),
            )
            .is_none()
    );
}

#[test]
fn reload_outcomes_keep_disk_and_editor_drafts_on_errors_or_dirty_drafts() {
    let t = target();

    let mut clean = MergeEditorSession::new(t.clone(), "测试".to_owned());
    clean.apply_load(doc_for(t.clone(), "old: 1\n", Some("sha1")), 1);
    let op = clean.begin_op(MergeBusyOp::Reload);
    let outcome = clean
        .apply_reload_ok(
            result_for(t.clone(), "sha2", true, Some("core-1")),
            doc_for(t.clone(), "new: 2\n", Some("sha2")),
            &Some("core-1".to_owned()),
            op,
        )
        .expect("fresh reload");
    assert_eq!(outcome.editor_content.as_deref(), Some("new: 2\n"));
    assert_eq!(outcome.level, NotificationLevel::Success);
    assert!(!clean.dirty && clean.preview_matches_editor);

    let mut dirty = MergeEditorSession::new(t.clone(), "测试".to_owned());
    dirty.apply_load(doc_for(t.clone(), "old: 1\n", Some("sha1")), 1);
    dirty.note_user_edit();
    let op_d = dirty.begin_op(MergeBusyOp::Reload);
    let outcome_d = dirty
        .apply_reload_ok(
            result_for(t.clone(), "sha2", true, Some("core-1")),
            doc_for(t.clone(), "new: 2\n", Some("sha2")),
            &Some("core-1".to_owned()),
            op_d,
        )
        .unwrap();
    assert!(
        outcome_d.editor_content.is_none(),
        "dirty editor buffer is not overwritten"
    );
    assert!(dirty.dirty && !dirty.preview_matches_editor);
    assert_eq!(dirty.disk_sha256.as_deref(), Some("sha2"));

    let op_d2 = dirty.begin_op(MergeBusyOp::Reload);
    let raced = dirty
        .apply_reload_ok(
            result_for(t.clone(), "sha-disk-a", true, Some("core-1")),
            doc_for(t.clone(), "again: 3\n", Some("sha-disk-b")),
            &Some("core-1".to_owned()),
            op_d2,
        )
        .unwrap();
    assert_eq!(raced.level, NotificationLevel::Warning);
    assert!(raced.editor_content.is_none() && dirty.external_change_detected);

    let op_err = dirty.begin_op(MergeBusyOp::Reload);
    let invalid_disk = AppError::new(AppErrorKind::CoreConfigRejected, "yaml parse failed");
    assert!(dirty.apply_action_error(&t, &invalid_disk, "重载磁盘配置失败", op_err));
    assert!(dirty.dirty, "failed reload keeps dirty draft");
    assert!(
        dirty
            .status_note
            .as_deref()
            .unwrap_or("")
            .contains("磁盘原文件")
    );
}

#[test]
fn preview_truncation_notice_labels_and_profile_pruning() {
    assert_eq!(bounded_effective_preview(None), (None, false));
    assert_eq!(
        bounded_effective_preview(Some("rules: []\n")),
        (Some("rules: []\n".to_owned()), false)
    );

    let mut big = "中".repeat(2 * MAX_MERGE_YAML_BYTES / 3 + 64);
    big.push_str("tail");
    let (truncated, was_truncated) = bounded_effective_preview(Some(&big));
    assert!(was_truncated);
    let text = truncated.unwrap();
    assert!(text.contains("已截断显示"));

    for notice in [
        ConfigNotice::IgnoredMergeOwnedField { field: "mode" },
        ConfigNotice::ForcedOrdinaryLoopbackController,
        ConfigNotice::ForcedOrdinaryNonTun,
        ConfigNotice::DisabledNonMixedPorts,
    ] {
        assert!(!config_notice_label(&notice).is_empty());
    }

    let profiles = vec![profile_summary("p1", "主订阅")];
    assert!(merge_target_exists(&MergeTarget::Global, &profiles));
    assert!(merge_target_exists(
        &MergeTarget::Profile {
            profile_id: "p1".into()
        },
        &profiles
    ));
    assert!(!merge_target_exists(
        &MergeTarget::Profile {
            profile_id: "gone".into()
        },
        &profiles
    ));
    assert!(
        merge_target_title(
            &MergeTarget::Profile {
                profile_id: "p1".into()
            },
            &profiles
        )
        .contains("主订阅")
    );
    assert!(merge_target_title(&MergeTarget::Global, &profiles).contains("全局"));

    let mut viewer = MergeViewerSession::new(target(), "预览".to_owned());
    let op1 = viewer.op_seq;
    viewer.apply_report(report_for(target(), true, Some("keep-me")), op1);
    assert!(viewer.report.is_some());
    let op2 = viewer.begin_refresh();
    assert!(op2 != op1 && viewer.loading);
    let err = AppError::new(AppErrorKind::StorageFailed, "read failed");
    assert!(!viewer.apply_error(&MergeTarget::Global, &err, op2));
    assert!(viewer.apply_error(&target(), &err, op2));
    assert_eq!(
        viewer
            .report
            .as_ref()
            .and_then(|r| r.effective_config_yaml.as_deref()),
        Some("keep-me"),
        "viewer error keeps last report available"
    );
}

#[test]
fn session_debug_never_prints_effective_yaml_or_secrets() {
    let t = target();
    let mut s = MergeEditorSession::new(t.clone(), "测试".to_owned());
    s.apply_load(doc_for(t.clone(), "a: 1\n", Some("sha1")), 1);
    let secret_yaml = "proxies:\n  - password: SuperSecretMergePass999\n";
    s.validation = Some(report_for(t, true, Some(secret_yaml)));
    let dbg = format!("{s:?}");
    assert!(
        !dbg.contains("SuperSecretMergePass999"),
        "Debug leaked secret: {dbg}"
    );
}

#[test]
fn editor_path_safety_check_never_launches_for_missing_relative_or_dir() {
    assert!(
        crate::platform_window::ensure_editor_file_openable(Path::new("relative/merge.yaml"))
            .is_err()
    );

    let root = temp_dir("merge-path-check");
    fs::create_dir_all(&root).unwrap();
    let missing = root.join("merge.yaml");
    assert!(crate::platform_window::ensure_editor_file_openable(&missing).is_err());
    assert!(crate::platform_window::ensure_editor_file_openable(&root).is_err());

    fs::write(&missing, b"append-rules: []\n").unwrap();
    assert!(crate::platform_window::ensure_editor_file_openable(&missing).is_ok());

    let _ = fs::remove_dir_all(&root);
}

#[derive(Default)]
struct MockConfigShell {
    supports_files: bool,
    dirs: Mutex<Vec<PathBuf>>,
    files: Mutex<Vec<PathBuf>>,
}

impl ConfigShellBackend for MockConfigShell {
    fn open_directory(&self, path: &Path) -> anyhow::Result<()> {
        self.dirs.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }

    fn supports_open_file(&self) -> bool {
        self.supports_files
    }

    fn open_file(&self, path: &Path) -> anyhow::Result<()> {
        self.files.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    std::env::temp_dir().join(format!("gpui-proxy-{label}-{}-{nanos}", std::process::id()))
}

fn seed_local_profile(paths: &AppPaths, id: &str, name: &str) -> String {
    let store = ProfileStore::new(paths.root().to_path_buf());
    store
        .ensure_profile(Some(id), name, ProfileKind::Local)
        .unwrap();
    let source_yaml = concat!(
        "proxies:\n",
        "  - name: NodeA\n",
        "    type: ss\n",
        "    server: 127.0.0.1\n",
        "    port: 8388\n",
        "    cipher: aes-256-gcm\n",
        "    password: unit-test-only\n",
        "proxy-groups:\n",
        "  - name: SourceSelect\n",
        "    type: select\n",
        "    proxies: [NodeA, DIRECT]\n",
        "rules:\n",
        "  - MATCH,SourceSelect\n",
    );
    let normalized = parse_subscription(source_yaml.as_bytes(), &ParseLimits::default()).unwrap();
    let stored = store
        .save_source_revision(
            id,
            name,
            ProfileKind::Local,
            None,
            &normalized,
            &Default::default(),
        )
        .unwrap();
    store
        .commit_active_revision(id, &stored.source_revision, true)
        .unwrap();
    stored.source_revision
}

fn actor_options_for(home: &Path, shell: Arc<dyn ConfigShellBackend>) -> AppActorOptions {
    AppActorOptions::default()
        .with_paths(AppPaths::new(home))
        .with_sysproxy_backend(MemoryProxyBackend::default())
        .with_auto_launch_backend(MemoryAutoLaunchBackend::default())
        .with_deep_link_backend(MemoryDeepLinkBackend::default())
        .with_config_shell_backend(shell)
}

#[test]
fn merge_ui_backend_contract_roundtrip_with_redaction_staleness_and_shell_deferral() {
    let runtime = AppRuntime::new(2).expect("create runtime");
    let handle = runtime.handle();
    let home = temp_dir("merge-ui-contract");
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();

    let app_paths = AppPaths::new(&home);
    let pid = "profile-merge-ui".to_owned();
    let pid2 = "profile-merge-secondary".to_owned();
    seed_local_profile(&app_paths, &pid, "合并主订阅");
    seed_local_profile(&app_paths, &pid2, "副订阅");
    let merge_path = app_paths.merge_yaml(&pid).unwrap();

    let shell = Arc::new(MockConfigShell::default());
    let options = actor_options_for(&home, shell.clone());

    handle.tokio_handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            let actor = AppActor::spawn(&handle, options).expect("spawn actor");

            let target = MergeTarget::Profile {
                profile_id: pid.clone(),
            };
            let initial = actor.read_merge(target.clone()).await.unwrap();
            assert!(!initial.exists && initial.content_sha256.is_none());

            for kind in [
                MergeTemplateKind::AppendDirectRules,
                MergeTemplateKind::AppendProxyRules,
                MergeTemplateKind::PrependDirectRules,
                MergeTemplateKind::CustomDns,
            ] {
                let snippet = apply_quick_template("", kind, Some("SourceSelect")).unwrap();
                let report = actor
                    .validate_merge(target.clone(), &snippet)
                    .await
                    .unwrap();
                assert!(
                    report.valid,
                    "template {kind:?} must pass backend validation: {:?}",
                    report.error
                );
                let eff = report.effective_config_yaml.as_deref().unwrap();
                assert!(
                    eff.contains("<redacted>"),
                    "backend masks fixture source password: {eff}"
                );
                assert!(
                    !eff.contains("unit-test-only"),
                    "effective preview leaked password"
                );
            }

            let chained = apply_quick_template("", MergeTemplateKind::AppendDirectRules, None)
                .and_then(|t| apply_quick_template(&t, MergeTemplateKind::CustomDns, None))
                .unwrap();
            let chain_report = actor
                .validate_merge(target.clone(), &chained)
                .await
                .unwrap();
            assert!(chain_report.valid);

            let secret_merge = concat!(
                "append-proxies:\n",
                "  - name: MergeNodeSecret\n",
                "    type: ss\n",
                "    server: 127.0.0.1\n",
                "    port: 8389\n",
                "    cipher: aes-256-gcm\n",
                "    password: MergeSuperSecretPass123\n",
                "append-rules:\n",
                "  - DOMAIN-SUFFIX,added.example,DIRECT\n",
            );
            let saved = actor
                .save_merge_with_apply(target.clone(), secret_merge, false)
                .await
                .unwrap();
            assert!(!saved.applied_to_core, "stopped core is never hot-applied");
            assert_eq!(
                fs::read_to_string(&merge_path).unwrap(),
                secret_merge,
                "disk keeps exact user YAML"
            );
            let doc_after_save = actor.read_merge(target.clone()).await.unwrap();
            assert_eq!(doc_after_save.content_sha256, saved.content_sha256);
            assert!(!format!("{saved:?}").contains("MergeSuperSecretPass123"));

            let dir_open = actor.open_merge_directory(target.clone()).await.unwrap();
            assert!(dir_open.launched && !dir_open.editor_deferred);
            assert_eq!(shell.dirs.lock().unwrap().len(), 1);

            let deferred = actor.open_merge_in_editor(target.clone()).await.unwrap();
            assert!(deferred.editor_deferred && !deferred.launched);
            assert!(deferred.exists && deferred.file_path == merge_path);
            assert!(
                shell.files.lock().unwrap().is_empty(),
                "deferred open must not launch anything itself"
            );
            assert!(
                crate::platform_window::ensure_editor_file_openable(&deferred.file_path).is_ok()
            );

            let nonexistent_editor = actor
                .open_merge_in_editor(MergeTarget::Profile {
                    profile_id: pid2.clone(),
                })
                .await
                .unwrap();
            assert!(nonexistent_editor.editor_deferred && !nonexistent_editor.exists);
            let created = actor
                .save_merge_with_apply(
                    MergeTarget::Profile {
                        profile_id: pid2.clone(),
                    },
                    "",
                    false,
                )
                .await
                .unwrap();
            assert!(created.content_sha256.is_some());
            assert!(
                crate::platform_window::ensure_editor_file_openable(&nonexistent_editor.file_path)
                    .is_ok()
            );

            let mut session = MergeEditorSession::new(target.clone(), "测试".to_owned());
            session.apply_load(doc_after_save.clone(), 1);

            let external_invalid = "append-rules: \"must-be-list\"\n";
            fs::write(&merge_path, external_invalid).unwrap();
            let doc_invalid_disk = actor.read_merge(target.clone()).await.unwrap();
            assert_ne!(doc_invalid_disk.content_sha256, session.disk_sha256);
            session.note_user_edit();
            let op_check = session.begin_op(MergeBusyOp::Load);
            session.finish_disk_check(&target, doc_invalid_disk.content_sha256.clone(), op_check);
            assert!(session.external_change_detected && session.dirty);

            let reload_err = actor
                .reload_merge(target.clone())
                .await
                .expect_err("invalid disk fails");
            assert_eq!(reload_err.kind, AppErrorKind::CoreConfigRejected);
            assert_eq!(
                fs::read_to_string(&merge_path).unwrap(),
                external_invalid,
                "failed reload_merge preserves invalid external file on disk"
            );
            let op_reload = session.begin_op(MergeBusyOp::Reload);
            session.apply_action_error(&target, &reload_err, "重载磁盘配置失败", op_reload);
            assert!(session.dirty, "failed reload keeps editor dirty draft");
            assert!(
                session
                    .status_note
                    .as_deref()
                    .unwrap_or("")
                    .contains("磁盘原文件")
            );

            let external_valid = "append-rules:\n  - DOMAIN-SUFFIX,external.example,DIRECT\n";
            fs::write(&merge_path, external_valid).unwrap();
            let reloaded = actor.reload_merge(target.clone()).await.unwrap();
            assert!(!reloaded.applied_to_core);
            let doc_external = actor.read_merge(target.clone()).await.unwrap();
            assert_eq!(doc_external.content_sha256, reloaded.content_sha256);
            let op_reload_ok = session.begin_op(MergeBusyOp::Reload);
            let outcome = session
                .apply_reload_ok(reloaded.clone(), doc_external.clone(), &None, op_reload_ok)
                .unwrap();
            assert!(
                outcome.editor_content.is_none(),
                "dirty draft still preserved on successful reload"
            );

            let disk_before_bad_save = fs::read_to_string(&merge_path).unwrap();
            let bad_save = actor
                .save_merge(target.clone(), "prepend-rules: \"oops\"\n")
                .await
                .expect_err("static invalid save fails");
            assert_eq!(bad_save.kind, AppErrorKind::CoreConfigRejected);
            assert_eq!(
                fs::read_to_string(&merge_path).unwrap(),
                disk_before_bad_save
            );

            let huge = "a".repeat(MAX_MERGE_YAML_BYTES + 1);
            let huge_report = actor.validate_merge(target.clone(), &huge).await.unwrap();
            assert!(!huge_report.valid);
            let huge_save = actor
                .save_merge_with_apply(target.clone(), &huge, false)
                .await;
            assert!(matches!(huge_save, Err(e) if e.kind == AppErrorKind::CoreConfigRejected));
            assert_eq!(
                fs::read_to_string(&merge_path).unwrap(),
                disk_before_bad_save
            );

            let global_saved = actor
                .save_merge(
                    MergeTarget::Global,
                    "append-rules:\n  - DOMAIN-SUFFIX,global.example,DIRECT\n",
                )
                .await
                .unwrap();
            assert!(global_saved.validation.valid);
            assert!(app_paths.global_merge_yaml().is_file());

            let missing = actor
                .read_merge(MergeTarget::Profile {
                    profile_id: "does-not-exist".into(),
                })
                .await;
            assert!(
                missing.is_err(),
                "missing profile returns error for modal inline display"
            );

            let _ = actor.force_shutdown().await;
        })
        .await
        .expect("merge contract roundtrip timed out");
    });

    drop(runtime);
    let _ = fs::remove_dir_all(&home);

    let _ = shell;
}

#[test]
fn custom_shell_supports_open_file_reports_launched_without_editor_deferral() {
    let runtime = AppRuntime::new(2).expect("create runtime");
    let handle = runtime.handle();
    let home = temp_dir("merge-ui-shell-open");
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();

    let shell = Arc::new(MockConfigShell {
        supports_files: true,
        ..Default::default()
    });
    let options = actor_options_for(&home, shell.clone());

    handle.tokio_handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            let actor = AppActor::spawn(&handle, options).expect("spawn actor");
            let opened = actor
                .open_merge_in_editor(MergeTarget::Global)
                .await
                .unwrap();
            assert!(opened.launched && !opened.editor_deferred);
            assert_eq!(shell.files.lock().unwrap().len(), 1);
            assert_eq!(shell.files.lock().unwrap()[0], opened.file_path);
            let _ = actor.force_shutdown().await;
        })
        .await
        .expect("custom shell test timed out");
    });

    drop(runtime);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn merge_ui_labels_accessibility_and_thread_boundaries_hold_in_sources() {
    let editor_view = include_str!("pages/profiles/merge/editor_view.rs");
    let modal_view = include_str!("pages/profiles/merge/view.rs");
    let card_src = include_str!("pages/profiles/card.rs");
    let actions_src = [
        include_str!("pages/profiles/merge/mod.rs"),
        include_str!("pages/profiles/merge/editor_ops.rs"),
        include_str!("pages/profiles/merge/shell_viewer.rs"),
    ]
    .concat();
    let state_src = [
        include_str!("state/merge.rs"),
        include_str!("state/merge_model.rs"),
    ]
    .concat();

    for view_src in [editor_view, modal_view] {
        assert_eq!(
            view_src.matches("Button::new(").count(),
            view_src.matches(".accessibility_label(").count(),
            "every merge Button must declare a Chinese accessibility_label"
        );
        assert!(view_src.contains(".aria_label("));
        assert!(view_src.contains(".role(Role::AlertDialog)"));
    }

    for button_src in [editor_view, modal_view, card_src] {
        for chunk in button_src.split("Button::new(").skip(1) {
            let chain = chunk.split(";").next().unwrap_or(chunk);
            assert!(
                chain.contains(".accessibility_label("),
                "button missing a11y label: {chain}"
            );
        }
    }

    assert!(card_src.contains("覆写配置（Merge）"));
    assert!(card_src.contains("查看脱敏生效配置"));
    assert!(modal_view.contains("编辑全局 Merge"));
    assert!(modal_view.contains("脱敏生效配置"));
    assert!(editor_view.contains("保存并热重载"));
    assert!(editor_view.contains("仅保存不热重载"));
    assert!(editor_view.contains("重载磁盘并应用"));
    assert!(editor_view.contains("脱敏"));

    for forbidden in ["block_on", "ShellExecute", "tracing::info!", "println!"] {
        assert!(
            !actions_src.contains(forbidden),
            "UI actions must not use {forbidden}"
        );
        assert!(
            !state_src.contains(forbidden),
            "UI reducers must not use {forbidden}"
        );
        assert!(
            !editor_view.contains(forbidden),
            "UI views must not use {forbidden}"
        );
        assert!(
            !modal_view.contains(forbidden),
            "UI views must not use {forbidden}"
        );
    }
}

#[test]
fn external_conflict_and_external_created_reducers_show_choices_not_success() {
    let t = target();
    let mut s = MergeEditorSession::new(t.clone(), "测试".to_owned());
    s.apply_load(doc_for(t.clone(), "a: 1\n", Some("sha1")), 1);
    s.note_user_edit();
    let op = s.begin_op(MergeBusyOp::SaveApply);

    let err = AppError::new(
        AppErrorKind::MergeExternalModified,
        "merge file changed on disk before save completed",
    );
    assert!(!s.apply_action_error(&t, &err, "保存 Merge 失败", op.wrapping_add(1)));
    assert!(
        s.is_mutation_busy(),
        "stale conflict response must not clear busy"
    );

    assert!(s.apply_action_error(&t, &err, "保存 Merge 失败", op));
    assert!(s.external_change_detected);
    assert!(s.dirty, "external conflict never clears dirty draft");
    assert!(s.busy_op.is_none());
    assert!(
        s.error.is_none(),
        "external conflict shows choice banner rather than red save error"
    );
    assert!(
        s.status_note
            .as_deref()
            .unwrap_or("")
            .contains("外部字节已保留")
    );
    assert!(!s.preview_matches_editor);

    let mut clean = MergeEditorSession::new(t.clone(), "测试".to_owned());
    let external_text = "append-rules:\n  - DOMAIN-SUFFIX,external-new.example,DIRECT\n";
    let ext_doc = MergeDocument {
        target: t.clone(),
        path: PathBuf::from("C:/fixture/merge.yaml"),
        directory: PathBuf::from("C:/fixture"),
        exists: true,
        content: external_text.to_owned(),
        content_sha256: Some("sha-ext".to_owned()),
    };
    assert_eq!(
        clean.apply_external_created_reload(&t, ext_doc.clone()),
        Some(Some(external_text.to_owned()))
    );
    assert!(!clean.dirty && !clean.external_change_detected);
    assert_eq!(clean.disk_sha256.as_deref(), Some("sha-ext"));

    let mut dirty = MergeEditorSession::new(t.clone(), "测试".to_owned());
    dirty.note_user_edit();
    assert_eq!(dirty.apply_external_created_reload(&t, ext_doc), Some(None));
    assert!(dirty.dirty && dirty.external_change_detected);
    assert_eq!(
        dirty.apply_external_created_reload(
            &MergeTarget::Global,
            doc_for(MergeTarget::Global, "", None)
        ),
        None
    );
}

#[test]
fn conditional_backend_race_and_deferred_create_race_preserve_external_bytes() {
    let runtime = AppRuntime::new(2).expect("create runtime");
    let handle = runtime.handle();
    let home = temp_dir("merge-ui-r1-race");
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();

    let app_paths = AppPaths::new(&home);
    let pid = "profile-race".to_owned();
    let pid_deferred = "profile-deferred-race".to_owned();
    seed_local_profile(&app_paths, &pid, "竞态订阅");
    seed_local_profile(&app_paths, &pid_deferred, "延迟创建订阅");
    let merge_path = app_paths.merge_yaml(&pid).unwrap();
    let deferred_path = app_paths.merge_yaml(&pid_deferred).unwrap();

    let shell = Arc::new(MockConfigShell::default());
    let options = actor_options_for(&home, shell);

    handle.tokio_handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            let actor = AppActor::spawn(&handle, options).expect("spawn actor");
            let target = MergeTarget::Profile { profile_id: pid.clone() };

            let initial = actor.read_merge(target.clone()).await.unwrap();
            assert!(!initial.exists && initial.content_sha256.is_none());
            let first_text = "append-rules:\n  - DOMAIN-SUFFIX,initial-race.example,DIRECT\n";
            let first = actor
                .save_merge_expected(target.clone(), first_text, false, None)
                .await
                .expect("expected-absent initial editor save creates file");
            assert_eq!(fs::read_to_string(&merge_path).unwrap(), first_text);

            let mut session = MergeEditorSession::new(target.clone(), "竞态".to_owned());
            let loaded_doc = actor.read_merge(target.clone()).await.unwrap();
            let op_load = session.op_seq;
            assert_eq!(session.apply_load(loaded_doc, op_load).as_deref(), Some(first_text));
            assert_eq!(first.content_sha256, session.disk_sha256);

            session.note_user_edit();
            let ui_draft = "append-rules:\n  - DOMAIN-SUFFIX,ui-draft-race.example,DIRECT\n# DraftSecretXYZ999\n";
            let external_race_text = "append-rules:\n  - DOMAIN-SUFFIX,external-between-pre-and-save.example,DIRECT\n# ExternalRaceTokenXYZ999\n";

            let external_tmp = merge_path.with_file_name("external-editor-write.tmp");
            fs::write(&external_tmp, external_race_text.as_bytes()).unwrap();
            fs::rename(&external_tmp, &merge_path).unwrap();

            let op_save = session.begin_op(MergeBusyOp::SaveOnly);
            let result = actor
                .save_merge_expected(
                    target.clone(),
                    ui_draft,
                    false,
                    session.disk_sha256.clone(),
                )
                .await;
            let err = result.expect_err("external write between load and backend save must block overwrite");
            assert_eq!(err.kind, AppErrorKind::MergeExternalModified);
            assert!(!err.message.contains("DraftSecretXYZ999") && !err.message.contains("ExternalRaceTokenXYZ999"));

            assert!(session.apply_action_error(&target, &err, "保存 Merge 失败", op_save));
            assert!(session.external_change_detected && session.dirty);
            assert!(session.error.is_none(), "UI must surface external-change choices rather than save error/success");
            assert_eq!(fs::read(&merge_path).unwrap(), external_race_text.as_bytes());

            let deferred_target = MergeTarget::Profile { profile_id: pid_deferred.clone() };
            let opened = actor.open_merge_in_editor(deferred_target.clone()).await.unwrap();
            assert!(opened.editor_deferred && !opened.exists);

            let external_created = "prepend-rules:\n  - DOMAIN-SUFFIX,external-created-wins.example,DIRECT\n";
            fs::write(&deferred_path, external_created.as_bytes()).unwrap();

            let create_result = actor.create_merge_if_absent(deferred_target.clone(), "").await;
            assert!(matches!(create_result, Err(e) if e.kind == AppErrorKind::MergeExternalModified));

            let doc_after_race = actor.read_merge(deferred_target.clone()).await.unwrap();
            assert_eq!(doc_after_race.content, external_created);
            assert_eq!(fs::read_to_string(&deferred_path).unwrap(), external_created);

            let mut clean_session = MergeEditorSession::new(deferred_target.clone(), "延迟创建".to_owned());
            assert_eq!(
                clean_session.apply_external_created_reload(&deferred_target, doc_after_race.clone()),
                Some(Some(external_created.to_owned()))
            );
            let mut dirty_session = MergeEditorSession::new(deferred_target.clone(), "延迟创建".to_owned());
            dirty_session.note_user_edit();
            assert_eq!(dirty_session.apply_external_created_reload(&deferred_target, doc_after_race), Some(None));
            assert!(dirty_session.dirty && dirty_session.external_change_detected);
            assert_eq!(fs::read_to_string(&deferred_path).unwrap(), external_created);

            let force_text = "append-rules: []\n# explicit-force\n";
            let forced = actor
                .save_merge_with_apply(target.clone(), force_text, false)
                .await
                .expect("explicit user force overwrite remains intentional and allowed");
            assert!(!forced.applied_to_core);
            assert_eq!(fs::read_to_string(&merge_path).unwrap(), force_text);

            let _ = actor.force_shutdown().await;
        })
        .await
        .expect("conditional race test timed out");
    });

    drop(runtime);
    let _ = fs::remove_dir_all(&home);
}
