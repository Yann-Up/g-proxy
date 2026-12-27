use super::*;
use crate::normalize::{ParseLimits, parse_subscription};
use core_manager::atomic_write::backup_path;
use std::path::Path;

fn sample_norm() -> NormalizedSubscription {
    parse_subscription(
        b"proxies:\n  - name: A\n    type: ss\n    server: s.example.com\n    port: 8388\n    cipher: aes-256-gcm\n    password: pw\n",
        &ParseLimits::default(),
    )
    .unwrap()
}

#[test]
fn source_revision_saved_immutable_until_explicit_commit() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let meta = SubscriptionMetadata {
        userinfo: Some(UserInfo {
            upload: 10,
            download: 20,
            total: 100,
            expire: 0,
        }),
        update_interval_hours: Some(6),
        title: Some("TitleFromHeader".to_string()),
        filename: None,
    };
    let stored = store
        .save_source_revision(
            "11111111-2222-3333-4444-555555555555",
            "Initial",
            ProfileKind::Remote,
            Some("https://example.invalid/sub?token=durable"),
            &sample_norm(),
            &meta,
        )
        .unwrap();
    let p = store.find_profile(&stored.profile_id).unwrap().unwrap();
    assert_eq!(p.active_revision, None);
    assert_eq!(p.name, "TitleFromHeader");
    assert_eq!(p.interval_hours, Some(6));
    assert_eq!(p.header_interval_hours, Some(6));
    assert_eq!(p.interval_override_hours, None);
    assert_eq!(p.userinfo.unwrap().upload, 10);
    assert_eq!(
        p.url.as_deref(),
        Some("https://example.invalid/sub?token=durable")
    );
    let debug = format!("{p:?}");
    assert!(!debug.contains("durable") && !debug.contains("example.invalid"));
    let local_id = "99999999-2222-3333-4444-555555555555";
    store
        .save_source_revision(
            local_id,
            "Local",
            ProfileKind::Local,
            Some("https://should-not-persist.invalid/x"),
            &sample_norm(),
            &SubscriptionMetadata::default(),
        )
        .unwrap();
    assert_eq!(store.find_profile(local_id).unwrap().unwrap().url, None);
    assert_eq!(store.active_source_yaml(&stored.profile_id).unwrap(), None);

    store
        .commit_active_revision(&stored.profile_id, &stored.source_revision, true)
        .unwrap();
    let (active_id, active_yaml) = store
        .active_source_yaml(&stored.profile_id)
        .unwrap()
        .unwrap();
    assert_eq!(active_id, stored.source_revision);
    assert_eq!(active_yaml, sample_norm().yaml());
    let profiles_json = fs::read_to_string(dir.path().join("profiles.json")).unwrap();
    assert!(profiles_json.contains("\"active_profile_id\""));
}

#[test]
fn header_interval_updates_until_user_override_then_reverts_on_clear() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let with_interval = |hours: Option<u64>| SubscriptionMetadata {
        update_interval_hours: hours,
        ..SubscriptionMetadata::default()
    };
    let stored = store
        .save_source_revision(
            id,
            "Name",
            ProfileKind::Remote,
            Some("https://example.invalid/a"),
            &sample_norm(),
            &with_interval(Some(12)),
        )
        .unwrap();

    let get = || store.find_profile(id).unwrap().unwrap();
    assert_eq!(get().interval_hours, Some(12));
    assert_eq!(get().header_interval_hours, Some(12));
    assert_eq!(get().interval_override_hours, None);

    store
        .save_source_revision(
            id,
            "Name",
            ProfileKind::Remote,
            None,
            &sample_norm(),
            &with_interval(Some(24)),
        )
        .unwrap();
    assert_eq!(get().interval_hours, Some(24));
    assert_eq!(get().header_interval_hours, Some(24));
    assert_eq!(
        get().url.as_deref(),
        Some("https://example.invalid/a"),
        "omitted remote_url must preserve stored URL"
    );

    store.set_user_interval(id, Some(48)).unwrap();
    assert_eq!(get().interval_hours, Some(48));
    assert_eq!(get().interval_override_hours, Some(48));

    store
        .save_source_revision(
            id,
            "Name",
            ProfileKind::Remote,
            None,
            &sample_norm(),
            &with_interval(Some(36)),
        )
        .unwrap();
    assert_eq!(get().interval_hours, Some(48));
    assert_eq!(get().interval_override_hours, Some(48));
    assert_eq!(get().header_interval_hours, Some(36));

    store
        .save_source_revision(
            id,
            "Name",
            ProfileKind::Remote,
            None,
            &sample_norm(),
            &with_interval(None),
        )
        .unwrap();
    assert_eq!(get().header_interval_hours, Some(36));

    store.set_user_interval(id, None).unwrap();
    assert_eq!(get().interval_hours, Some(36));
    assert_eq!(get().interval_override_hours, None);

    assert!(
        store
            .commit_active_revision(id, "nonexistent-revision", false)
            .is_err()
    );
    assert_eq!(get().active_revision, None);
    assert_eq!(stored.imported_count, 1);
}

#[test]
fn corrupt_main_recovers_from_bak_and_double_corruption_preserves_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    store
        .ensure_profile(None, "P1", ProfileKind::Remote)
        .unwrap();
    store
        .ensure_profile(None, "P2", ProfileKind::Remote)
        .unwrap();
    assert!(backup_path(&dir.path().join("profiles.json")).exists());

    let main = dir.path().join("profiles.json");
    fs::write(&main, b"{corrupt json").unwrap();
    let recovered = store.load_profiles().unwrap();
    assert_eq!(recovered.profiles.len(), 1);
    assert_eq!(recovered.profiles[0].name, "P1");
    let healed: ProfilesFile = serde_json::from_slice(&fs::read(&main).unwrap()).unwrap();
    assert_eq!(healed, recovered);

    fs::write(&main, b"still corrupt").unwrap();
    let bak = backup_path(&main);
    fs::write(&bak, b"also corrupt").unwrap();
    let err = store.load_profiles().unwrap_err();
    assert!(matches!(err, StoreError::CorruptProfiles));
    assert_eq!(fs::read(&main).unwrap(), b"still corrupt");
    assert_eq!(fs::read(&bak).unwrap(), b"also corrupt");
    let mut_err = store
        .ensure_profile(None, "P3", ProfileKind::Remote)
        .unwrap_err();
    assert!(matches!(mut_err, StoreError::CorruptProfiles));
    assert_eq!(fs::read(&main).unwrap(), b"still corrupt");
}

#[test]
fn concurrent_mutations_from_cloned_stores_do_not_lose_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let store = store.clone();
            std::thread::spawn(move || {
                store
                    .ensure_profile(None, &format!("profile-{i}"), ProfileKind::Remote)
                    .unwrap();
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let loaded = store.load_profiles().unwrap();
    assert_eq!(loaded.profiles.len(), 8);
    assert_no_leftover_temp(dir.path());
}

#[test]
fn concurrent_save_delete_and_auto_update_keep_locked_valid_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let keep_ids: Vec<String> = (0..4)
        .map(|i| format!("11111111-0000-4000-8000-{i:012}"))
        .collect();
    let update_id = "99999999-0000-4000-8000-000000000099";
    for id in &keep_ids {
        store
            .ensure_profile(Some(id), id, ProfileKind::Remote)
            .unwrap();
    }
    store
        .ensure_profile(Some(update_id), "update-target", ProfileKind::Remote)
        .unwrap();

    let mut handles = Vec::new();
    for (worker, keep_id) in keep_ids.iter().enumerate() {
        let store = store.clone();
        let id = keep_id.clone();
        handles.push(std::thread::spawn(move || {
            for round in 0..12 {
                store
                    .save_source_revision(
                        &id,
                        &format!("name-{worker}"),
                        ProfileKind::Remote,
                        Some("https://example.invalid/sub?token=concurrent"),
                        &sample_norm(),
                        &SubscriptionMetadata::default(),
                    )
                    .unwrap();
                store.set_auto_update(&id, round % 2 == 0).unwrap();
                let disposable = format!("22222222-0000-4000-8000-{:012}", worker * 100 + round);
                store
                    .ensure_profile(Some(&disposable), "temp", ProfileKind::Local)
                    .unwrap();
                store.set_auto_update(&disposable, false).unwrap();
                store.delete_profile(&disposable).unwrap();
                assert!(store.delete_profile(&disposable).is_err());
            }
        }));
    }
    let store_for_flag = store.clone();
    handles.push(std::thread::spawn(move || {
        for i in 0..40 {
            store_for_flag
                .set_auto_update(update_id, i % 2 == 0)
                .unwrap();
        }
    }));
    for h in handles {
        h.join().unwrap();
    }

    let loaded = store.load_profiles().unwrap();
    for id in &keep_ids {
        assert!(loaded.profiles.iter().any(|p| p.id == *id), "lost {id}");
    }
    assert!(
        loaded
            .profiles
            .iter()
            .all(|p| !p.id.starts_with("22222222-")),
        "disposable profiles leaked"
    );
    assert_eq!(
        loaded
            .profiles
            .iter()
            .find(|p| p.id == update_id)
            .map(|p| p.auto_update),
        Some(false)
    );
    let main_raw = fs::read(dir.path().join("profiles.json")).unwrap();
    let parsed: ProfilesFile = serde_json::from_slice(&main_raw).unwrap();
    assert_eq!(parsed, loaded);
    assert_no_leftover_temp(dir.path());
}

#[test]
fn save_if_present_refuses_deleted_profile_without_recreating_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let id = "11111111-0000-4000-8000-0000000000aa";
    store
        .save_source_revision(
            id,
            "initial",
            ProfileKind::Remote,
            Some("https://example.invalid/sub?token=one"),
            &sample_norm(),
            &SubscriptionMetadata::default(),
        )
        .unwrap();
    store.delete_profile(id).unwrap();
    let profile_dir = store.paths().profile_dir(id).unwrap();
    fs::remove_dir_all(&profile_dir).unwrap();
    let metadata_before = fs::read(store.paths().profiles_json()).unwrap();

    let err = store
        .save_source_revision_if_present(
            id,
            "late-refresh",
            ProfileKind::Remote,
            Some("https://example.invalid/sub?token=two"),
            &sample_norm(),
            &SubscriptionMetadata::default(),
        )
        .unwrap_err();
    assert!(matches!(err, StoreError::ProfileNotFound { .. }), "{err}");
    assert!(store.find_profile(id).unwrap().is_none());
    assert!(
        !profile_dir.exists(),
        "deleted revision dir must not be recreated"
    );
    assert_eq!(
        fs::read(store.paths().profiles_json()).unwrap(),
        metadata_before,
        "profiles.json must not be rewritten on rejected persist"
    );
    assert_no_leftover_temp(dir.path());
}

#[test]
fn concurrent_delete_and_save_if_present_never_resurrect_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let id = "22222222-0000-4000-8000-0000000000bb";

    for _ in 0..32 {
        store
            .ensure_profile(Some(id), "seed", ProfileKind::Remote)
            .unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let delete_store = store.clone();
        let delete_barrier = barrier.clone();
        let id_del = id.to_string();
        let deleter = std::thread::spawn(move || {
            delete_barrier.wait();
            delete_store.delete_profile(&id_del).unwrap();
        });
        let save_store = store.clone();
        let id_save = id.to_string();
        let saver = std::thread::spawn(move || {
            barrier.wait();
            for _ in 0..4 {
                let _ = save_store.save_source_revision_if_present(
                    &id_save,
                    "racer",
                    ProfileKind::Remote,
                    Some("https://example.invalid/sub?token=race"),
                    &sample_norm(),
                    &SubscriptionMetadata::default(),
                );
            }
        });
        deleter.join().unwrap();
        saver.join().unwrap();
        assert!(
            store.find_profile(id).unwrap().is_none(),
            "profile metadata resurrected after concurrent delete"
        );
    }
    assert_no_leftover_temp(dir.path());
}

fn assert_no_leftover_temp(root: &Path) {
    fn walk(dir: &Path) {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path);
            } else {
                assert_ne!(path.extension().and_then(|s| s.to_str()), Some("tmp"));
            }
        }
    }
    walk(root);
}

fn save_remote_fixture(store: &ProfileStore, url: &str) -> String {
    let id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let stored = store
        .save_source_revision(
            id,
            "OriginalName",
            ProfileKind::Remote,
            Some(url),
            &sample_norm(),
            &SubscriptionMetadata::default(),
        )
        .unwrap();
    store
        .commit_active_revision(id, &stored.source_revision, true)
        .unwrap();
    id.to_string()
}

#[test]
fn edit_profile_persists_atomically_and_preserves_identity_and_active_revision() {
    use super::{ProfileEditPatch, SubscriptionUpdatePolicy};
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let id = save_remote_fixture(&store, "https://old.example.com/sub?token=OldTokenSecret");

    let patch = ProfileEditPatch {
        name: Some("  新订阅名称  ".to_string()),
        url: Some("https://new.example.com/sub?token=NewTokenSecret".to_string()),
        user_agent: Some("custom-agent/1.0".to_string()),
        update_policy: Some(SubscriptionUpdatePolicy::Proxy),
    };
    let patch_dbg = format!("{patch:?}");
    assert!(!patch_dbg.contains("NewTokenSecret"));
    assert!(!patch_dbg.contains("custom-agent/1.0"));

    let edited = store.edit_profile(&id, &patch).unwrap();
    assert_eq!(edited.id, id);
    assert_eq!(edited.name, "新订阅名称");
    assert_eq!(
        edited.url.as_deref(),
        Some("https://new.example.com/sub?token=NewTokenSecret")
    );
    assert_eq!(edited.user_agent.as_deref(), Some("custom-agent/1.0"));
    assert_eq!(edited.update_policy, SubscriptionUpdatePolicy::Proxy);

    let reloaded = ProfileStore::new(dir.path());
    let loaded = reloaded.find_profile(&id).unwrap().unwrap();
    assert_eq!(loaded, edited);
    let file = reloaded.load_profiles().unwrap();
    assert_eq!(file.active_profile_id.as_deref(), Some(id.as_str()));
    let entry_after_edit = file.profiles.iter().find(|p| p.id == id).unwrap();
    assert_eq!(
        entry_after_edit.active_revision.as_deref(),
        edited.active_revision.as_deref()
    );

    store
        .save_source_revision(
            &id,
            "NameHint",
            ProfileKind::Remote,
            loaded.url.as_deref(),
            &sample_norm(),
            &SubscriptionMetadata::default(),
        )
        .unwrap();
    let after_refresh = store.find_profile(&id).unwrap().unwrap();
    assert_eq!(
        after_refresh.user_agent.as_deref(),
        Some("custom-agent/1.0")
    );
    assert_eq!(after_refresh.update_policy, SubscriptionUpdatePolicy::Proxy);

    let clear_ua = ProfileEditPatch {
        user_agent: Some("   ".to_string()),
        ..ProfileEditPatch::default()
    };
    let cleared = store.edit_profile(&id, &clear_ua).unwrap();
    assert_eq!(cleared.user_agent, None);

    let dbg = format!("{cleared:?}");
    assert!(!dbg.contains("NewTokenSecret"));
    assert!(!dbg.contains("custom-agent"));
}

#[test]
fn edit_profile_invalid_fields_rollback_whole_patch() {
    use super::{ProfileEditPatch, SubscriptionUpdatePolicy};
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let id = save_remote_fixture(&store, "https://old.example.com/sub");
    let before = store.find_profile(&id).unwrap().unwrap();

    let bad_urls = [
        "file:///C:/Users/test/profile.yaml",
        "ftp://example.com/sub",
        "https://user:pw@example.com/sub",
        "https://example.com/sub path",
        "",
        "   ",
    ];
    for bad in bad_urls {
        let patch = ProfileEditPatch {
            name: Some("ShouldNotStick".to_string()),
            url: Some(bad.to_string()),
            user_agent: Some("ua-ok".to_string()),
            update_policy: Some(SubscriptionUpdatePolicy::Direct),
        };
        let err = store.edit_profile(&id, &patch).unwrap_err();
        assert!(
            matches!(err, SubscriptionError::InvalidProfileEdit(_)),
            "{bad}"
        );
        assert_eq!(
            store.find_profile(&id).unwrap().unwrap(),
            before,
            "failed patch must not mutate any field ({bad})"
        );
    }

    for bad_name in ["", "   ", "bad\nname", &"x".repeat(129)] {
        let patch = ProfileEditPatch {
            name: Some(bad_name.to_string()),
            ..ProfileEditPatch::default()
        };
        assert!(store.edit_profile(&id, &patch).is_err());
        assert_eq!(store.find_profile(&id).unwrap().unwrap(), before);
    }

    for bad_ua in ["agent\r\nX-Injected: 1", "代理UA", &"a".repeat(257)] {
        let patch = ProfileEditPatch {
            user_agent: Some(bad_ua.to_string()),
            ..ProfileEditPatch::default()
        };
        assert!(store.edit_profile(&id, &patch).is_err());
        assert_eq!(store.find_profile(&id).unwrap().unwrap(), before);
    }

    let not_found = store.edit_profile(
        "00000000-0000-0000-0000-000000000000",
        &ProfileEditPatch {
            name: Some("X".to_string()),
            ..ProfileEditPatch::default()
        },
    );
    assert!(matches!(
        not_found,
        Err(SubscriptionError::Store(StoreError::ProfileNotFound { .. }))
    ));
}

#[test]
fn local_profile_rejects_url_change_and_legacy_json_loads_defaults() {
    use super::{ProfileEditPatch, SubscriptionUpdatePolicy};
    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(dir.path());
    let local_id = uuid::Uuid::new_v4().to_string();
    store
        .save_source_revision(
            &local_id,
            "LocalFile",
            ProfileKind::Local,
            None,
            &sample_norm(),
            &SubscriptionMetadata::default(),
        )
        .unwrap();

    let patch = ProfileEditPatch {
        name: Some("RenamedLocal".to_string()),
        url: Some("https://example.com/sub".to_string()),
        ..ProfileEditPatch::default()
    };
    let err = store.edit_profile(&local_id, &patch).unwrap_err();
    assert!(matches!(err, SubscriptionError::InvalidProfileEdit(_)));
    let unchanged = store.find_profile(&local_id).unwrap().unwrap();
    assert_eq!(unchanged.name, "LocalFile");
    assert!(unchanged.url.is_none());

    let ok_patch = ProfileEditPatch {
        name: Some("RenamedLocal".to_string()),
        user_agent: Some("local-ua/2".to_string()),
        update_policy: Some(SubscriptionUpdatePolicy::Direct),
        ..ProfileEditPatch::default()
    };
    let updated = store.edit_profile(&local_id, &ok_patch).unwrap();
    assert_eq!(updated.name, "RenamedLocal");
    assert_eq!(updated.user_agent.as_deref(), Some("local-ua/2"));
    assert_eq!(updated.update_policy, SubscriptionUpdatePolicy::Direct);

    let raw_json = serde_json::json!({
        "version": 1,
        "active_profile_id": null,
        "profiles": [{
            "id": "11111111-1111-1111-1111-111111111111",
            "name": "Legacy",
            "kind": "remote",
            "url": "https://legacy.example.com/sub"
        }]
    });
    let legacy_store = ProfileStore::new(dir.path().join("legacy"));
    fs::create_dir_all(legacy_store.paths().root()).unwrap();
    fs::write(
        legacy_store.paths().profiles_json(),
        serde_json::to_vec(&raw_json).unwrap(),
    )
    .unwrap();
    let legacy = legacy_store
        .find_profile("11111111-1111-1111-1111-111111111111")
        .unwrap()
        .unwrap();
    assert_eq!(legacy.user_agent, None);
    assert_eq!(legacy.update_policy, SubscriptionUpdatePolicy::Auto);
}
