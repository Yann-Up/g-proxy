use std::collections::BTreeMap;

use super::*;

#[derive(Default)]
struct MemoryBackend {
    values: BTreeMap<String, RunValueEntry>,
    fail_write: bool,
    corrupt_on_write: bool,
}

impl AutoLaunchBackend for MemoryBackend {
    fn read_entry(&mut self, value_name: &str) -> Result<Option<RunValueEntry>> {
        Ok(self.values.get(value_name).cloned())
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> Result<()> {
        if self.fail_write {
            bail!("simulated write failure");
        }
        let stored = if self.corrupt_on_write {
            "C:\\other\\app.exe".to_string()
        } else {
            data.to_string()
        };
        self.values.insert(
            value_name.to_string(),
            RunValueEntry {
                kind: RegistryValueKind::Sz,
                data: stored,
            },
        );
        Ok(())
    }

    fn delete_entry(&mut self, value_name: &str) -> Result<()> {
        self.values.remove(value_name);
        Ok(())
    }
}

fn manager_with_backend(backend: MemoryBackend) -> AutoLaunchManager<MemoryBackend> {
    AutoLaunchManager::with_backend(
        backend,
        PathBuf::from(r"C:\Program Files\gpui-proxy\gpui-proxy.exe"),
        "gpui-proxy",
    )
    .unwrap()
}

#[test]
fn quotes_paths_with_spaces_and_trailing_backslash() {
    assert_eq!(
        format_autolaunch_command(Path::new(r"C:\Program Files\gpui-proxy\gpui-proxy.exe"))
            .unwrap(),
        r#""C:\Program Files\gpui-proxy\gpui-proxy.exe""#
    );
    assert_eq!(
        quote_windows_arg(r"C:\dir with space\trailing\\").unwrap(),
        r#""C:\dir with space\trailing\\\\""#
    );
    assert!(quote_windows_arg(r#"C:\bad"name.exe"#).is_err());
    assert!(quote_windows_arg("C:\\bad\nname.exe").is_err());
}

#[test]
fn disabled_by_default_and_opt_in_enable_disable() {
    let mut backend = MemoryBackend::default();
    backend.values.insert(
        "OneDrive".to_string(),
        RunValueEntry {
            kind: RegistryValueKind::Sz,
            data: r#""C:\OneDrive\OneDrive.exe" /background"#.to_string(),
        },
    );
    let mut manager = manager_with_backend(backend);

    let initial = manager.status().unwrap();
    assert!(!initial.entry_present);
    assert!(!initial.enabled);

    manager.enable().unwrap();
    let enabled = manager.status().unwrap();
    assert!(enabled.enabled && enabled.matches_current_exe);

    manager.disable().unwrap();
    manager.disable().unwrap();
    assert!(!manager.status().unwrap().entry_present);
    assert_eq!(
        manager.backend.values.get("OneDrive").unwrap().data,
        r#""C:\OneDrive\OneDrive.exe" /background"#
    );
}

#[test]
fn stale_or_foreign_command_reported_and_repaired() {
    let mut backend = MemoryBackend::default();
    backend.values.insert(
        "gpui-proxy".to_string(),
        RunValueEntry {
            kind: RegistryValueKind::Sz,
            data: r#""C:\Old\gpui-proxy.exe""#.to_string(),
        },
    );
    let mut manager = manager_with_backend(backend);
    let stale = manager.status().unwrap();
    assert!(stale.entry_present && stale.enabled && !stale.matches_current_exe);

    manager.enable().unwrap();
    assert!(manager.status().unwrap().matches_current_exe);
}

#[test]
fn non_reg_sz_entry_is_not_reported_enabled() {
    let mut backend = MemoryBackend::default();
    backend.values.insert(
        "gpui-proxy".to_string(),
        RunValueEntry {
            kind: RegistryValueKind::ExpandSz,
            data: r"C:\gpui-proxy.exe".to_string(),
        },
    );
    let mut manager = manager_with_backend(backend);
    let status = manager.status().unwrap();
    assert!(status.entry_present && !status.enabled);
}

#[test]
fn enable_surfaces_write_and_readback_failures() {
    let mut failing = manager_with_backend(MemoryBackend {
        fail_write: true,
        ..Default::default()
    });
    assert!(failing.enable().is_err());

    let mut corrupt = manager_with_backend(MemoryBackend {
        corrupt_on_write: true,
        ..Default::default()
    });
    assert!(corrupt.enable().is_err());
}

#[test]
fn live_roundtrip_requires_opt_in_and_rejects_real_value_name() {
    let report = run_live_autolaunch_roundtrip("gpui-proxy-test-only");
    assert!(report.is_err());
    assert!(run_live_autolaunch_roundtrip(DEFAULT_AUTOLAUNCH_VALUE_NAME).is_err());
}

#[test]
fn live_value_name_safeguard_is_case_insensitive() {
    for variant in [
        DEFAULT_AUTOLAUNCH_VALUE_NAME,
        "GPUI-PROXY",
        "GpUi-PrOxY",
        "gpuI-pRoXy",
    ] {
        assert!(
            ensure_live_autolaunch_value_name_safe(variant).is_err(),
            "case variant {variant} must be rejected by live safeguard"
        );
    }
    for invalid in ["", "   ", "\t\n"] {
        assert!(ensure_live_autolaunch_value_name_safe(invalid).is_err());
    }
    assert!(ensure_live_autolaunch_value_name_safe("gpui-proxy-live-test-123").is_ok());
    assert!(ensure_live_autolaunch_value_name_safe("GPUI-PROXY-test").is_ok());
}

#[test]
fn extra_args_append_to_expected_command_and_are_quoted_safely() {
    let exe = PathBuf::from(r"C:\Program Files\gpui-proxy\gpui-proxy.exe");
    assert_eq!(
        format_autolaunch_command(&exe).unwrap(),
        r#""C:\Program Files\gpui-proxy\gpui-proxy.exe""#
    );
    let args = vec![SILENT_START_ARG.to_string()];
    let cmd = format_autolaunch_command_with_args(&exe, &args).unwrap();
    assert_eq!(
        cmd,
        format!(r#""C:\Program Files\gpui-proxy\gpui-proxy.exe" {SILENT_START_ARG}"#)
    );
    let spaced =
        format_autolaunch_command_with_args(&exe, &["arg with space".to_string()]).unwrap();
    assert!(spaced.ends_with(r#""arg with space""#));

    for bad in ["", r#"bad"arg"#, "bad\narg"] {
        assert!(format_autolaunch_command_with_args(&exe, &[bad.to_string()]).is_err());
    }
}

#[test]
fn manager_with_extra_args_roundtrips_silent_registration() {
    let backend = MemoryBackend::default();
    let mut plain = manager_with_backend(backend);
    plain.enable().unwrap();
    assert_eq!(
        plain.status().unwrap().command.as_deref(),
        Some(r#""C:\Program Files\gpui-proxy\gpui-proxy.exe""#)
    );

    let mut silent_mgr = AutoLaunchManager::with_extra_args(
        plain.backend,
        r"C:\Program Files\gpui-proxy\gpui-proxy.exe",
        "gpui-proxy",
        vec![SILENT_START_ARG.to_string()],
    )
    .unwrap();
    assert!(!silent_mgr.status().unwrap().matches_current_exe);
    silent_mgr.enable().unwrap();
    let status = silent_mgr.status().unwrap();
    assert!(status.enabled && status.matches_current_exe);
    assert_eq!(
        status.command.as_deref(),
        Some(r#""C:\Program Files\gpui-proxy\gpui-proxy.exe" --silent-start-to-tray"#)
    );
}
