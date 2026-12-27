use std::{
    fs,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use gpui_proxy_app_service::{
    AppActor, AppActorOptions, AppError, AppErrorKind, AppPaths, AppRuntime, UwpLoopbackCapability,
    UwpLoopbackSnapshot,
};

use crate::state::uwp_loopback::{
    ToggleAdmission, UWP_MAX_DISPLAY_ROWS, UWP_MAX_ERROR_CHARS, UWP_MAX_QUERY_CHARS, UwpActiveOp,
    UwpBackendView, UwpBannerTone, UwpContainerRow, UwpFeedbackKind, UwpLoopbackUiState,
    classify_uwp_error,
};
use crate::test_support::{MemoryAutoLaunchBackend, MemoryDeepLinkBackend, MemoryProxyBackend};

const APP_A: &str =
    "S-1-15-2-101010101-202020202-303030303-404040404-505050505-606060606-707070707";
const APP_B: &str =
    "S-1-15-2-111111111-222222222-333333333-444444444-555555555-666666666-777777777";

fn row(sid: &str, name: &str, display: Option<&str>, exempt: bool) -> UwpContainerRow {
    UwpContainerRow::new(sid, name, display, exempt, 1)
}

fn view_with(
    capability: UwpLoopbackCapability,
    containers: Vec<UwpContainerRow>,
    revision: u64,
) -> UwpBackendView {
    let exempt_count = containers.iter().filter(|c| c.exempt).count() as u32;
    UwpBackendView {
        capability,
        containers,
        configured_exempt_sid_count: exempt_count,
        in_flight: false,
        last_request_id: Some(format!("00000000-0000-0000-0000-{revision:012}")),
        request_seq: revision,
        revision,
        last_error: None,
    }
}

fn available_state(rows: Vec<UwpContainerRow>, revision: u64) -> UwpLoopbackUiState {
    let mut state = UwpLoopbackUiState::new();
    let view = view_with(UwpLoopbackCapability::Available, rows, revision);
    assert!(state.observe_view(&view));
    state
}

fn default_rows() -> Vec<UwpContainerRow> {
    vec![
        row(APP_A, "Contoso.XboxApp", Some("Xbox 游戏"), false),
        row(APP_B, "Microsoft.StorePurchaseApp", Some("微软商店"), true),
        row(
            "S-1-15-2-121212121-232323232-343434343-454545454-565656565-676767676-787878787",
            "Fabrikam.MediaPlayer",
            Some("媒体播放器"),
            false,
        ),
    ]
}

#[test]
fn uwp_search_is_case_insensitive_bounded_and_matches_package_or_display() {
    let rows = default_rows();
    let mut state = available_state(rows, 1);

    state.set_query("XBOX");
    assert_eq!(state.total_matches, 1);
    assert_eq!(state.filtered[0].title(), "Xbox 游戏");

    state.set_query("xbox");
    assert_eq!(state.total_matches, 1);

    state.set_query("微软");
    assert_eq!(state.total_matches, 1);
    assert_eq!(state.filtered[0].sid, APP_B);

    state.set_query("storepurchase");
    assert_eq!(state.total_matches, 1);

    state.set_query("媒体");
    assert_eq!(state.total_matches, 1);

    state.set_query("");
    assert_eq!(state.total_matches, 3);

    let long_query = format!("{}{}", "a".repeat(UWP_MAX_QUERY_CHARS), "b".repeat(50));
    state.set_query(&long_query);
    assert_eq!(state.query.chars().count(), UWP_MAX_QUERY_CHARS);

    state.set_query("x\nbox\t\r");
    assert_eq!(state.query, "xbox");

    let many_rows: Vec<UwpContainerRow> = (0..600)
        .map(|i| {
            row(
                &format!("S-1-15-2-{i}-2-3-4-5-6"),
                &format!("XboxFamily.App{i}"),
                Some("Xbox 通用标题"),
                false,
            )
        })
        .collect();
    let mut big = available_state(many_rows, 1);
    big.set_query("xbox");
    assert_eq!(big.total_matches, 600);
    assert_eq!(big.filtered.len(), UWP_MAX_DISPLAY_ROWS);
}

#[test]
fn uwp_capability_banners_are_distinct_truthful_and_gate_toggles() {
    let mut state = UwpLoopbackUiState::new();
    let not_queried = state.capability_banner();
    assert_eq!(not_queried.tone, UwpBannerTone::Info);
    assert!(!not_queried.show_service_guide);
    assert!(!state.is_busy());
    assert_eq!(
        state.begin_toggle(APP_A, true),
        ToggleAdmission::NotAvailable
    );

    let cases = [
        (
            UwpLoopbackCapability::ServiceRequired,
            UwpFeedbackKind::ServiceRequired,
        ),
        (
            UwpLoopbackCapability::ElevationRequired,
            UwpFeedbackKind::ElevationRequired,
        ),
        (
            UwpLoopbackCapability::AccessDenied,
            UwpFeedbackKind::AccessDenied,
        ),
        (
            UwpLoopbackCapability::Unavailable,
            UwpFeedbackKind::Unavailable,
        ),
    ];
    let mut banner_texts = Vec::new();
    for (cap, expected_kind) in cases {
        state.capability = cap;
        let banner = state.capability_banner();
        assert!(banner.show_service_guide, "service guide for {cap:?}");
        assert!(
            banner
                .text
                .chars()
                .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
        );
        banner_texts.push(banner.text.clone());

        let view = view_with(cap, default_rows(), 2);
        assert!(state.observe_view(&view));
        assert_eq!(
            state.begin_toggle(APP_A, false),
            ToggleAdmission::NotAvailable
        );
        let fb = state.last_feedback.as_ref().expect("feedback present");
        assert_eq!(fb.kind, expected_kind);
        assert!(!fb.message.contains("已启用"));
        assert!(state.active_op.is_none());
    }
    let distinct: std::collections::BTreeSet<&str> =
        banner_texts.iter().map(String::as_str).collect();
    assert_eq!(distinct.len(), 4);
}

#[test]
fn uwp_toggle_is_never_optimistic_and_only_succeeds_on_matching_readback() {
    let mut state = available_state(default_rows(), 1);
    assert!(!state.containers[0].exempt);

    let ToggleAdmission::Started(seq) = state.begin_toggle(APP_A, true) else {
        panic!("expected toggle to start");
    };
    assert_eq!(state.pending_sid(), Some(APP_A));
    assert_ne!(state.pending_sid(), Some(APP_B));
    assert!(
        !state
            .containers
            .iter()
            .find(|r| r.sid == APP_A)
            .expect("row A")
            .exempt,
        "row must keep prior readback exempt=false while pending"
    );
    let pending_text = state.pending_status_text().expect("pending text");
    assert!(pending_text.contains("等待服务提交并读回确认"));
    assert!(!pending_text.contains("已启用"));

    let unchanged_view = view_with(UwpLoopbackCapability::Available, default_rows(), 2);
    assert!(!state.complete_query(seq, Ok(unchanged_view.clone()), &unchanged_view));
    assert_eq!(state.pending_sid(), Some(APP_A));

    let mut readback_rows = default_rows();
    readback_rows[0].exempt = true;
    let readback_view = view_with(UwpLoopbackCapability::Available, readback_rows, 3);
    assert!(state.complete_set(seq, Ok(readback_view.clone()), &readback_view));
    assert!(state.active_op.is_none());
    assert!(state.containers[0].exempt);
    let fb = state.last_feedback.as_ref().expect("success feedback");
    assert_eq!(fb.kind, UwpFeedbackKind::Success);
    assert!(fb.message.contains("读回确认"));
    assert_eq!(state.last_completed_revision, Some(3));
    assert_eq!(
        state.last_completed_request_id.as_deref(),
        Some("00000000-0000-0000-0000-000000000003")
    );

    let ToggleAdmission::Started(seq2) = state.begin_toggle(APP_B, false) else {
        panic!("expected second toggle to start");
    };
    let mismatch_view = view_with(UwpLoopbackCapability::Available, default_rows(), 4);
    assert!(state.complete_set(seq2, Ok(mismatch_view.clone()), &mismatch_view));
    assert_eq!(
        state
            .last_feedback
            .as_ref()
            .expect("mismatch feedback")
            .kind,
        UwpFeedbackKind::Failure,
        "Ok with mismatched readback must not report success"
    );
}

#[test]
fn uwp_duplicate_and_concurrent_actions_are_handled_honestly() {
    let mut state = available_state(default_rows(), 1);
    assert_eq!(
        state.begin_toggle(APP_A, false),
        ToggleAdmission::AlreadyInRequestedState,
        "target equal to current readback is a no-op, not a write"
    );

    let ToggleAdmission::Started(seq1) = state.begin_toggle(APP_A, true) else {
        panic!("toggle started");
    };
    assert_eq!(
        state.begin_toggle(APP_A, true),
        ToggleAdmission::DuplicatePending
    );
    assert_eq!(
        state.active_op,
        Some(UwpActiveOp::Set {
            local_seq: seq1,
            sid: APP_A.to_owned(),
            target_enabled: true,
        })
    );
    assert_eq!(
        state.last_feedback.as_ref().map(|f| f.kind),
        Some(UwpFeedbackKind::DuplicateIgnored)
    );

    assert_eq!(
        state.begin_toggle(APP_B, false),
        ToggleAdmission::BusyOtherRequest
    );
    assert_eq!(
        state.begin_query(true),
        None,
        "refresh must not overlap an in-flight toggle and supersede it on actor"
    );

    assert_eq!(
        state.begin_toggle("S-1-15-2-9-9-9-9", true),
        ToggleAdmission::BusyOtherRequest
    );
    let seq_before_unknown = state.next_local_seq;
    state.active_op = None;
    assert_eq!(
        state.begin_toggle("S-1-15-2-9-9-9-9", true),
        ToggleAdmission::UnknownSid
    );
    assert_eq!(state.next_local_seq, seq_before_unknown);
}

#[test]
fn uwp_stale_completions_and_older_passive_snapshots_do_not_clobber_newer_state() {
    let mut state = available_state(default_rows(), 5);
    state.set_query("xbox");

    let seq_old = state.begin_query(false).expect("first query starts");
    let newer_seq = 999_u64;
    state.active_op = Some(UwpActiveOp::Set {
        local_seq: newer_seq,
        sid: APP_B.to_owned(),
        target_enabled: false,
    });
    let old_result = view_with(UwpLoopbackCapability::Available, default_rows(), 6);
    assert!(!state.complete_query(seq_old, Ok(old_result.clone()), &old_result));
    assert!(!state.complete_set(seq_old, Ok(old_result.clone()), &old_result));
    assert_eq!(
        state.active_op,
        Some(UwpActiveOp::Set {
            local_seq: newer_seq,
            sid: APP_B.to_owned(),
            target_enabled: false,
        })
    );
    assert_eq!(state.query, "xbox");

    let backend_snap = UwpLoopbackSnapshot {
        capability: UwpLoopbackCapability::Available,
        revision: 4,
        ..UwpLoopbackSnapshot::default()
    };
    assert!(!state.observe_backend(&backend_snap));
    assert_eq!(state.backend_revision, 5);
}

#[test]
fn uwp_failures_and_capability_errors_preserve_search_and_never_claim_success() {
    let mut state = available_state(default_rows(), 1);
    state.set_query("XBOX");

    let ToggleAdmission::Started(seq) = state.begin_toggle(APP_A, true) else {
        panic!("toggle started");
    };
    let secret_marker = "super-secret-token-9999";
    let long_tail = "x".repeat(600);
    let err = AppError::new(
        AppErrorKind::SystemProxyFailed,
        format!("denied Authorization: Bearer {secret_marker}\n{long_tail}"),
    );
    let current = view_with(UwpLoopbackCapability::Available, default_rows(), 2);
    assert!(state.complete_set(seq, Err(err), &current));
    assert!(
        !state
            .containers
            .iter()
            .find(|r| r.sid == APP_A)
            .expect("A")
            .exempt
    );
    assert_eq!(state.query, "XBOX");
    assert_eq!(state.filtered.len(), 1);
    let fb = state.last_feedback.as_ref().expect("failure feedback");
    assert_eq!(fb.kind, UwpFeedbackKind::Failure);
    assert!(fb.message.chars().count() <= UWP_MAX_ERROR_CHARS + 32);
    assert!(!fb.message.contains(secret_marker));

    let cases = [
        (
            AppErrorKind::ServiceNotInstalled,
            UwpLoopbackCapability::ServiceRequired,
            UwpFeedbackKind::ServiceRequired,
        ),
        (
            AppErrorKind::SystemProxyFailed,
            UwpLoopbackCapability::ElevationRequired,
            UwpFeedbackKind::ElevationRequired,
        ),
        (
            AppErrorKind::SystemProxyFailed,
            UwpLoopbackCapability::AccessDenied,
            UwpFeedbackKind::AccessDenied,
        ),
        (
            AppErrorKind::ServiceUnavailable,
            UwpLoopbackCapability::Unavailable,
            UwpFeedbackKind::Unavailable,
        ),
        (
            AppErrorKind::QueueFull,
            UwpLoopbackCapability::Available,
            UwpFeedbackKind::Busy,
        ),
    ];
    for (err_kind, cap, expected) in cases {
        let (kind, message) = classify_uwp_error(
            &AppError::new(err_kind, "原始失败详情\r\n请查看"),
            cap,
            Some("Xbox 游戏"),
        );
        assert_eq!(kind, expected);
        assert!(!message.contains("已启用"));
        assert!(!message.chars().any(char::is_control));
    }

    let superseded = AppError::new(
        AppErrorKind::SystemProxyFailed,
        "UWP loopback result was superseded by a newer request",
    );
    let (kind, _) = classify_uwp_error(&superseded, UwpLoopbackCapability::Available, None);
    assert_ne!(kind, UwpFeedbackKind::Success);
}

#[test]
fn uwp_search_is_preserved_across_refresh_and_errors() {
    let mut state = available_state(default_rows(), 1);
    state.set_query("store");
    assert_eq!(state.filtered.len(), 1);

    let seq = state.begin_query(true).expect("manual refresh starts");
    assert_eq!(
        state.begin_query(true),
        None,
        "duplicate refresh storm rejected"
    );
    let refreshed = view_with(UwpLoopbackCapability::Available, default_rows(), 2);
    assert!(state.complete_query(seq, Ok(refreshed.clone()), &refreshed));
    assert_eq!(state.query, "store");
    assert_eq!(state.filtered.len(), 1);

    let ToggleAdmission::Started(seq2) = state.begin_toggle(APP_A, true) else {
        panic!("toggle started");
    };
    let current = view_with(UwpLoopbackCapability::Available, default_rows(), 3);
    assert!(state.complete_set(
        seq2,
        Err(AppError::new(
            AppErrorKind::SystemProxyFailed,
            "pipe closed"
        )),
        &current,
    ));
    assert_eq!(state.query, "store");
    assert_eq!(state.filtered.len(), 1);
}

#[test]
fn uwp_from_snapshot_bounds_and_sanitizes_backend_fields() {
    let snap = UwpLoopbackSnapshot {
        capability: UwpLoopbackCapability::Available,
        revision: 7,
        last_error: Some(format!("line1\nAppActor {}", "错".repeat(500))),
        ..UwpLoopbackSnapshot::default()
    };
    let view = UwpBackendView::from_snapshot(&snap);
    let err_text = view.last_error.expect("last_error");
    assert!(err_text.chars().count() <= UWP_MAX_ERROR_CHARS);
    assert!(!err_text.contains('\n'));
    assert!(!err_text.contains("AppActor"));
}

#[test]
fn uwp_toggle_rev5_pending_rev6_passive_rev5_completion_is_stale_non_success() {
    let mut rows5 = default_rows();
    rows5[0].exempt = false;
    let mut state = available_state(rows5.clone(), 5);
    assert_eq!(state.backend_revision, 5);
    assert!(!state.containers[0].exempt);

    let ToggleAdmission::Started(seq) = state.begin_toggle(APP_A, true) else {
        panic!("toggle started");
    };
    assert_eq!(state.pending_sid(), Some(APP_A));

    let mut rows6 = default_rows();
    rows6[0].exempt = false;
    rows6[1].exempt = false;
    let rev6_view = view_with(UwpLoopbackCapability::Available, rows6, 6);
    assert!(state.observe_view(&rev6_view));
    assert_eq!(state.backend_revision, 6);

    let mut rev5_completion_rows = rows5.clone();
    rev5_completion_rows[0].exempt = true;
    let rev5_completion = view_with(UwpLoopbackCapability::Available, rev5_completion_rows, 5);
    assert!(state.complete_set(seq, Ok(rev5_completion), &rev6_view));

    assert!(state.active_op.is_none());
    assert_eq!(state.pending_sid(), None);
    assert_eq!(state.backend_revision, 6);
    assert!(!state.containers[0].exempt);
    assert!(!state.containers[1].exempt);
    assert_eq!(state.containers, rev6_view.containers);
    assert_eq!(state.last_request_id, rev6_view.last_request_id);
    assert_eq!(state.last_completed_revision, Some(6));
    assert_eq!(
        state.last_completed_request_id,
        rev6_view.last_request_id.clone()
    );
    let fb = state.last_feedback.as_ref().expect("stale feedback");
    assert_eq!(fb.kind, UwpFeedbackKind::Stale);
    assert_ne!(fb.kind, UwpFeedbackKind::Success);
    assert_eq!(fb.revision, 6);
    assert!(!fb.message.contains("已通过服务实际读回确认"));

    let ToggleAdmission::Started(seq_next) = state.begin_toggle(APP_A, true) else {
        panic!("subsequent toggle must still be admitted");
    };
    assert_ne!(seq_next, seq);
    let mut rows7 = default_rows();
    rows7[0].exempt = true;
    let rev7_view = view_with(UwpLoopbackCapability::Available, rows7, 7);
    assert!(state.complete_set(seq_next, Ok(rev7_view.clone()), &rev7_view));
    assert_eq!(state.backend_revision, 7);
    assert!(state.containers[0].exempt);
    assert_eq!(
        state.last_feedback.as_ref().map(|f| f.kind),
        Some(UwpFeedbackKind::Success)
    );
}

#[test]
fn uwp_query_rev5_pending_rev6_passive_rev5_completion_is_stale_non_success() {
    let rows5 = default_rows();
    let mut state = available_state(rows5.clone(), 5);
    state.set_query("xbox");
    assert_eq!(state.filtered.len(), 1);

    let seq = state.begin_query(false).expect("query starts");
    assert!(state.is_querying());

    let mut rows6 = default_rows();
    rows6[0].exempt = true;
    rows6.pop();
    let rev6_view = view_with(UwpLoopbackCapability::Available, rows6, 6);
    assert!(state.observe_view(&rev6_view));
    assert_eq!(state.backend_revision, 6);

    let rev5_query = view_with(UwpLoopbackCapability::Available, rows5, 5);
    assert!(state.complete_query(seq, Ok(rev5_query), &rev6_view));

    assert!(state.active_op.is_none());
    assert!(!state.is_querying());
    assert_eq!(state.backend_revision, 6);
    assert_eq!(state.containers, rev6_view.containers);
    assert_eq!(state.containers.len(), 2);
    assert!(state.containers[0].exempt);
    assert_eq!(state.last_request_id, rev6_view.last_request_id);
    assert_eq!(state.query, "xbox");
    assert_eq!(state.filtered.len(), 1);
    assert_eq!(state.filtered[0].title(), "Xbox 游戏");
    assert_eq!(state.last_completed_revision, Some(6));
    assert_eq!(
        state.last_completed_request_id,
        rev6_view.last_request_id.clone()
    );
    let fb = state.last_feedback.as_ref().expect("stale query feedback");
    assert_eq!(fb.kind, UwpFeedbackKind::Stale);
    assert_ne!(fb.kind, UwpFeedbackKind::QueryOk);
    assert_ne!(fb.kind, UwpFeedbackKind::Success);
    assert_eq!(fb.revision, 6);

    let seq_next = state.begin_query(true).expect("subsequent query admitted");
    assert_ne!(seq_next, seq);
    let rev7_view = view_with(UwpLoopbackCapability::Available, default_rows(), 7);
    assert!(state.complete_query(seq_next, Ok(rev7_view.clone()), &rev7_view));
    assert_eq!(state.backend_revision, 7);
    assert_eq!(state.containers.len(), 3);
    assert_eq!(state.query, "xbox");
    assert_eq!(
        state.last_feedback.as_ref().map(|f| f.kind),
        Some(UwpFeedbackKind::QueryOk)
    );
}

#[test]
fn uwp_completion_adopts_newer_current_revision_before_guard_and_checks_request_id() {
    let mut rows5 = default_rows();
    rows5[0].exempt = false;
    let mut state = available_state(rows5.clone(), 5);
    let ToggleAdmission::Started(seq) = state.begin_toggle(APP_A, true) else {
        panic!("toggle started");
    };

    let mut rows6 = default_rows();
    rows6[0].exempt = false;
    let rev6_current = view_with(UwpLoopbackCapability::Available, rows6, 6);
    let mut rows5_stale_ok = rows5.clone();
    rows5_stale_ok[0].exempt = true;
    let rev5_ok = view_with(UwpLoopbackCapability::Available, rows5_stale_ok, 5);
    assert!(state.complete_set(seq, Ok(rev5_ok), &rev6_current));
    assert_eq!(state.backend_revision, 6);
    assert!(!state.containers[0].exempt);
    assert_eq!(
        state.last_feedback.as_ref().map(|f| f.kind),
        Some(UwpFeedbackKind::Stale)
    );

    let mut same_rev_diff_req = state_to_view(&state);
    same_rev_diff_req.last_request_id = Some("different-request-id".to_owned());
    let ToggleAdmission::Started(seq2) = state.begin_toggle(APP_B, false) else {
        panic!("second toggle started");
    };
    assert!(state.complete_set(seq2, Ok(same_rev_diff_req), &rev6_current));
    assert_eq!(
        state.last_feedback.as_ref().map(|f| f.kind),
        Some(UwpFeedbackKind::Stale),
        "same revision with mismatched request identity must not report success"
    );

    let mut same_rev_same_req = state_to_view(&state);
    same_rev_same_req.containers[0].exempt = true;
    let mut state2 = available_state(default_rows(), 5);
    let ToggleAdmission::Started(seq3) = state2.begin_toggle(APP_A, true) else {
        panic!("third toggle started");
    };
    assert!(state2.observe_view(&same_rev_same_req));
    assert!(state2.complete_set(seq3, Ok(same_rev_same_req.clone()), &same_rev_same_req));
    assert_eq!(
        state2.last_feedback.as_ref().map(|f| f.kind),
        Some(UwpFeedbackKind::Success),
        "passive snapshot of the same committed request arriving first is idempotent, not stale"
    );
}

fn state_to_view(state: &UwpLoopbackUiState) -> UwpBackendView {
    UwpBackendView {
        capability: state.capability,
        containers: state.containers.clone(),
        configured_exempt_sid_count: state.configured_exempt_sid_count,
        in_flight: state.backend_in_flight,
        last_request_id: state.last_request_id.clone(),
        request_seq: state.backend_request_seq,
        revision: state.backend_revision,
        last_error: state.backend_last_error.clone(),
    }
}

fn uwp_temp_home() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    std::env::temp_dir().join(format!("gpui-proxy-uwp-ui-{}-{nanos}", std::process::id()))
}

#[test]
fn uwp_real_app_actor_local_mode_contract_has_no_host_writes_and_truthful_errors() {
    let runtime = AppRuntime::new(2).expect("create runtime");
    let handle = runtime.handle();
    let home = uwp_temp_home();
    let home_for_block = home.clone();

    handle.tokio_handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            let options = AppActorOptions::default()
                .with_paths(AppPaths::new(&home_for_block))
                .with_sysproxy_backend(MemoryProxyBackend::default())
                .with_auto_launch_backend(MemoryAutoLaunchBackend::default())
                .with_deep_link_backend(MemoryDeepLinkBackend::default())
                .with_service_installed(false);
            let mut options = options;
            options.core_path = Some(home_for_block.join("missing-mihomo.exe"));
            options.auto_recover_on_start = false;
            let actor = AppActor::spawn(&handle, options).expect("spawn local AppActor");

            let mut ui = UwpLoopbackUiState::new();
            assert!(ui.observe_backend(&actor.snapshot().uwp_loopback));
            assert_eq!(ui.capability, UwpLoopbackCapability::NotQueried);

            ui.queried_on_open = true;
            let seq_q = ui.begin_query(false).expect("auto query starts");
            let query_res = actor.query_uwp_loopback_exemptions().await;
            let snap_q = query_res.expect("local query resolves Ok");
            assert_eq!(snap_q.capability, UwpLoopbackCapability::ServiceRequired);
            assert!(snap_q.containers.is_empty());
            assert!(snap_q.last_request_id.is_some());
            let current_q = UwpBackendView::from_snapshot(&actor.snapshot().uwp_loopback);
            assert!(ui.complete_query(
                seq_q,
                Ok(UwpBackendView::from_snapshot(&snap_q)),
                &current_q,
            ));
            assert_eq!(ui.capability, UwpLoopbackCapability::ServiceRequired);
            assert!(ui.capability_banner().show_service_guide);
            assert_eq!(
                ui.last_completed_request_id,
                snap_q.last_request_id.as_ref().map(|id| id.to_string())
            );
            assert_eq!(ui.last_completed_revision, Some(snap_q.revision));

            let set_err = actor
                .set_uwp_loopback_exemption(APP_A, true)
                .await
                .expect_err("local mode toggle must fail without local write");
            assert_eq!(set_err.kind, AppErrorKind::ServiceNotInstalled);
            let after_err = actor.snapshot().uwp_loopback.clone();
            assert_eq!(after_err.capability, UwpLoopbackCapability::ServiceRequired);
            assert!(after_err.containers.is_empty());
            assert_ne!(after_err.last_request_id, snap_q.last_request_id);
            assert!(after_err.revision > snap_q.revision);
            assert!(!after_err.in_flight);

            let (kind, msg) = classify_uwp_error(&set_err, after_err.capability, Some("测试应用"));
            assert_eq!(kind, UwpFeedbackKind::ServiceRequired);
            assert!(!msg.contains("已启用"));
            let fb = ui.last_feedback.clone();
            assert!(fb.is_none() || fb.map(|f| f.kind) != Some(UwpFeedbackKind::Success));

            actor.force_shutdown().await.expect("force shutdown");
        })
        .await
        .expect("real AppActor UWP test timed out");
    });

    let _ = fs::remove_dir_all(&home);
}
