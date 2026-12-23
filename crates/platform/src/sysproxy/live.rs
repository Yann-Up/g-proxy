use std::env;
use std::path::Path;

use anyhow::{Result, bail};

use super::{
    ApplyOutcome, ProxyBackend, ProxySnapshot, RestoreOutcome, SysproxyManager, WindowsSystemProxy,
};

pub const LIVE_SYSPROXY_TEST_ENV: &str = "GPUI_PROXY_LIVE_SYSPROXY_TEST";
pub const GPUI_PROXY_HOME_ENV: &str = "GPUI_PROXY_HOME";

pub fn live_sysproxy_test_opted_in() -> bool {
    env::var(LIVE_SYSPROXY_TEST_ENV)
        .map(|value| value.trim() == "1")
        .unwrap_or(false)
}

pub(super) fn ensure_live_opt_in(opted_in: bool) -> Result<()> {
    if !opted_in {
        bail!("live system proxy test is not opted in; set {LIVE_SYSPROXY_TEST_ENV}=1 explicitly");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRoundtripReport {
    pub applied_matched: bool,
    pub restored_original: bool,
}

pub fn run_live_roundtrip_from_env(port: u16, bypass: &str) -> Result<LiveRoundtripReport> {
    let home = env::var_os(GPUI_PROXY_HOME_ENV)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{GPUI_PROXY_HOME_ENV} must be set to an isolated directory for the live test"
            )
        })?;
    run_live_roundtrip(Path::new(&home), port, bypass)
}

/// Explicitly opted-in live roundtrip against the real HKCU system proxy. Requires both
/// `GPUI_PROXY_LIVE_SYSPROXY_TEST=1` and an explicit caller-provided state directory.
/// Automated tests never call this function; a non-ignored test must use a mock backend.
pub fn run_live_roundtrip(
    app_home: impl AsRef<Path>,
    port: u16,
    bypass: &str,
) -> Result<LiveRoundtripReport> {
    ensure_live_opt_in(live_sysproxy_test_opted_in())?;
    if app_home.as_ref().as_os_str().is_empty() {
        bail!("live system proxy state directory must not be empty");
    }

    let mut backend = WindowsSystemProxy::new();
    let manager = SysproxyManager::under_home(app_home);

    let prior = manager.recover_startup(&mut backend)?;
    if let super::RecoveryOutcome::ExternalModification { .. } = prior {
        bail!("unresolved external system proxy modification blocks live test start");
    }

    let original = backend.read_snapshot()?;
    let target = ProxySnapshot::for_local_proxy(port, bypass)?;

    match manager.apply(&mut backend, target.clone())? {
        ApplyOutcome::Applied { .. } => {}
        ApplyOutcome::ExternalModification { .. } => {
            bail!("live apply stopped: system proxy changed externally before write");
        }
        ApplyOutcome::RecoveryRequired(_) => {
            bail!("live apply blocked by pending recovery state");
        }
    }

    let applied_now = backend.read_snapshot()?;
    let applied_matched = applied_now == target;
    if !applied_matched {
        let _ = manager.restore(&mut backend);
        bail!("live apply readback did not match target; attempted cleanup restore");
    }

    match manager.restore(&mut backend)? {
        RestoreOutcome::Restored { .. } => {}
        RestoreOutcome::AlreadyRestored { .. } => {}
        RestoreOutcome::ExternalModification { .. } => {
            bail!("live restore stopped: system proxy modified externally during live test");
        }
        RestoreOutcome::RecoveryRequired(_) => {
            bail!("live restore blocked by pending recovery state");
        }
    }

    let after = backend.read_snapshot()?;
    Ok(LiveRoundtripReport {
        applied_matched,
        restored_original: after == original,
    })
}
