use gpui_proxy_platform::autolaunch::{
    LIVE_AUTOLAUNCH_TEST_ENV, live_autolaunch_test_opted_in, run_live_autolaunch_roundtrip,
};
use gpui_proxy_platform::deeplink::{LIVE_DEEPLINK_TEST_ENV, run_live_deeplink_roundtrip};

/// Manual live test against HKCU Run using a synthetic value name. Even when opted in, it
/// refuses the real `gpui-proxy` value name so user launch entries are never modified.
#[test]
#[ignore = "mutates HKCU Run test value; explicit opt-in only"]
fn live_autolaunch_isolated_roundtrip_opt_in() {
    if !live_autolaunch_test_opted_in() {
        eprintln!("skipping: set {LIVE_AUTOLAUNCH_TEST_ENV}=1 to opt in");
        return;
    }
    let value_name = format!("gpui-proxy-test-live-{}", std::process::id());
    let report =
        run_live_autolaunch_roundtrip(&value_name).expect("live auto-launch roundtrip failed");
    assert_eq!(report.value_name, value_name);
    assert!(report.enabled_matched && report.removed_after_disable);
}

/// Manual live test against a synthetic HKCU URL scheme. Refuses `clash` unconditionally so
/// the user's actual `clash://` URL handler is never touched.
#[test]
#[ignore = "mutates HKCU Classes test scheme; explicit opt-in only"]
fn live_deeplink_isolated_scheme_roundtrip_opt_in() {
    let scheme = format!("gpui-proxy-test-{}", std::process::id());
    match run_live_deeplink_roundtrip(&scheme) {
        Ok(status) => assert!(status.matches_current_exe),
        Err(err) => {
            assert!(
                std::env::var(LIVE_DEEPLINK_TEST_ENV)
                    .unwrap_or_default()
                    .trim()
                    != "1"
            );
            eprintln!("skipping live deep-link roundtrip: {err}");
        }
    }
}
