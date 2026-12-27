use crate::pages::settings::tun_dns::{
    FakeIpFlushUi, MAX_DNS_ENTRY_BYTES, MAX_TUN_DNS_FORM_BYTES, enhanced_mode_hint,
    fake_ip_flush_ui, parse_tun_dns_lines,
};
use crate::state::{SettingsPatchOrigin, resolve_settings_save};
use gpui_proxy_app_service::{AppSnapshot, NotificationLevel};

#[test]
fn parse_tun_dns_lines_trims_and_bounds_entries() {
    assert_eq!(
        parse_tun_dns_lines(
            "\n a.example.com \r\n\n+.b.example.org,c.example.com\n",
            10,
            253
        )
        .unwrap(),
        vec!["a.example.com", "+.b.example.org", "c.example.com"]
    );
    assert!(parse_tun_dns_lines("  \n\n ", 10, 253).unwrap().is_empty());
    assert!(parse_tun_dns_lines("a b.example.com", 10, 253).is_err());
    assert!(parse_tun_dns_lines("a.example.com\0", 10, 253).is_err());
    assert!(parse_tun_dns_lines("a.example.com", 1, 253).is_ok());
    assert!(parse_tun_dns_lines("a.example.com,b.example.com", 1, 253).is_err());
    assert!(parse_tun_dns_lines(&format!("{}.example.com", "a".repeat(250)), 10, 253).is_err());
    let over_bytes = "x".repeat(MAX_TUN_DNS_FORM_BYTES + 1);
    assert!(parse_tun_dns_lines(&over_bytes, 10, 253).is_err());
    let over_512 = "1".repeat(MAX_DNS_ENTRY_BYTES + 1);
    assert!(parse_tun_dns_lines(&over_512, 10, MAX_DNS_ENTRY_BYTES).is_err());
}

#[test]
fn fake_ip_flush_reducer_respects_mode_running_and_pending_states() {
    let gen_a = "11111111-1111-1111-1111-111111111111".to_string();
    let mut snap = AppSnapshot::default();
    snap.settings.dns_enhanced_mode = "fake-ip".into();
    snap.core.state = gpui_proxy_app_service::CoreLifecycleState::Running;
    snap.core.core_generation = Some(gen_a.clone());

    let ready = fake_ip_flush_ui(&snap, false, false);
    assert!(ready.enabled && !ready.pending);

    let local_p = fake_ip_flush_ui(&snap, true, false);
    assert!(!local_p.enabled && local_p.pending);
    snap.fake_ip_flush.in_flight = true;
    let snap_p = fake_ip_flush_ui(&snap, false, false);
    assert!(!snap_p.enabled && snap_p.pending);
    assert_eq!(snap_p.button_label, "清空中…");
    snap.fake_ip_flush.in_flight = false;

    let settings_busy = fake_ip_flush_ui(&snap, false, true);
    assert!(!settings_busy.enabled && !settings_busy.pending);

    snap.settings.dns_enhanced_mode = "redir-host".into();
    let redir = fake_ip_flush_ui(&snap, false, false);
    assert!(!redir.enabled);
    assert!(redir.hint.contains("Fake-IP"));
    snap.settings.dns_enhanced_mode = "fake-ip".into();

    snap.core.state = gpui_proxy_app_service::CoreLifecycleState::Stopped;
    let stopped = fake_ip_flush_ui(&snap, false, false);
    assert!(!stopped.enabled);
    assert!(stopped.hint.contains("内核未运行"));
    snap.core.state = gpui_proxy_app_service::CoreLifecycleState::Running;

    snap.fake_ip_flush.last_core_generation = Some(gen_a.clone());
    snap.fake_ip_flush.last_completed_at_unix = Some(1_700_000_000);
    let done = fake_ip_flush_ui(&snap, false, false);
    assert!(done.hint.contains("已清空成功"));

    // Old generation's success must not be displayed as success for a new generation.
    snap.core.core_generation = Some("22222222-2222-2222-2222-222222222222".to_string());
    let old_gen = fake_ip_flush_ui(&snap, false, false);
    assert!(!old_gen.hint.contains("已清空成功"));

    snap.fake_ip_flush.last_error = Some("route denied".into());
    let failed = fake_ip_flush_ui(&snap, false, false);
    assert!(failed.hint.contains("route denied"));
}

#[test]
fn fake_ip_flush_ui_type_and_dirty_preservation_reducers() {
    let _: fn(&AppSnapshot, bool, bool) -> FakeIpFlushUi = fake_ip_flush_ui;
    assert!(enhanced_mode_hint("fake-ip").contains("Fake-IP"));
    assert!(enhanced_mode_hint("redir-host").contains("Redir-Host"));

    // Preference toggle (strict-route/ipv6/enhanced-mode) preserves dirty textareas;
    // form errors preserve dirty state because resolve_settings_save is only called on Ok.
    let dirty_after_pref = resolve_settings_save(SettingsPatchOrigin::Preference, None, 9, true);
    assert!(dirty_after_pref.next_dirty && !dirty_after_pref.sync_inputs);
    let form_inflight_edits = resolve_settings_save(SettingsPatchOrigin::Form, Some(8), 9, true);
    assert!(form_inflight_edits.next_dirty && !form_inflight_edits.sync_inputs);
    let form_clean = resolve_settings_save(SettingsPatchOrigin::Form, Some(9), 9, true);
    assert!(!form_clean.next_dirty && form_clean.sync_inputs);
    assert_eq!(form_clean.level, NotificationLevel::Success);
}
