use gpui_proxy_platform::sysproxy::{
    LIVE_SYSPROXY_TEST_ENV, live_sysproxy_test_opted_in, run_live_roundtrip_from_env,
};

/// Manual live test against the real HKCU system proxy.
///
/// Requires BOTH `--ignored` selection and `GPUI_PROXY_LIVE_SYSPROXY_TEST=1` plus an
/// isolated `GPUI_PROXY_HOME` directory. Automated test runs never touch the registry.
#[test]
#[ignore = "mutates real HKCU proxy settings; explicit opt-in only"]
fn live_sysproxy_roundtrip_opt_in() {
    if !live_sysproxy_test_opted_in() {
        eprintln!(
            "skipping: set {LIVE_SYSPROXY_TEST_ENV}=1 and an isolated GPUI_PROXY_HOME to opt in"
        );
        return;
    }
    std::env::var_os("GPUI_PROXY_HOME")
        .filter(|value| !value.is_empty())
        .expect("GPUI_PROXY_HOME must be set to an isolated directory");

    let report = run_live_roundtrip_from_env(17891, "<local>;localhost;127.*")
        .expect("live system proxy roundtrip failed");
    assert!(report.applied_matched);
    assert!(
        report.restored_original,
        "original system proxy was not restored"
    );
}
