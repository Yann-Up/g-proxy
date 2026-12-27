mod codec;
mod lifecycle;
mod recovery;

use super::live::ensure_live_opt_in;
use super::store::write_atomic_file;
use super::windows::{decode_value, encode_value};
use super::*;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use windows_sys::Win32::System::Registry::{
    REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SZ,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gpui-proxy-sysproxy-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Default)]
struct FakeBackend {
    current: ProxySnapshot,
    refreshes: usize,
    fail_refresh: bool,
    fail_refreshes_remaining: usize,
    write_calls: usize,
    write_order: Vec<ProxyField>,
    fail_before_write: Option<usize>,
    fail_after_write: Option<usize>,
    external_touch_on_write: Option<(ProxyField, Option<RegistryValue>)>,
    home_for_journal_check: Option<PathBuf>,
    states_seen_at_write: Vec<SysproxyRecoveryState>,
}

impl FakeBackend {
    fn new(current: ProxySnapshot) -> Self {
        Self {
            current,
            ..Self::default()
        }
    }

    fn with_journal_observation(mut self, home: &Path) -> Self {
        self.home_for_journal_check = Some(home.to_path_buf());
        self
    }

    fn set_external(&mut self, key: ProxyField, value: Option<RegistryValue>) {
        self.current.set(key, value);
    }
}

impl ProxyBackend for FakeBackend {
    fn read_snapshot(&mut self) -> Result<ProxySnapshot> {
        Ok(self.current.clone())
    }

    fn write_value(&mut self, key: ProxyField, value: &Option<RegistryValue>) -> Result<()> {
        self.write_calls += 1;
        self.write_order.push(key);
        let call = self.write_calls;
        if let Some(home) = &self.home_for_journal_check {
            let state = SysproxyStateStore::under_home(home).load()?;
            self.states_seen_at_write.push(state);
        }
        if self.fail_before_write == Some(call) {
            bail!("simulated failure before registry write #{call}");
        }
        self.current.set(key, value.clone());
        if let Some((touch_key, touch_value)) = &self.external_touch_on_write
            && *touch_key == key
        {
            self.current.set(*touch_key, touch_value.clone());
        }
        if self.fail_after_write == Some(call) {
            bail!("simulated crash after registry write #{call} before journal flush");
        }
        Ok(())
    }

    fn refresh(&mut self) -> Result<()> {
        self.refreshes += 1;
        if self.fail_refresh {
            bail!("simulated WinInet refresh failure");
        }
        if self.fail_refreshes_remaining > 0 {
            self.fail_refreshes_remaining -= 1;
            bail!("simulated transient WinInet refresh failure");
        }
        Ok(())
    }
}

fn original_snapshot() -> ProxySnapshot {
    ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: None,
        proxy_override: Some(RegistryValue::RegSz("<local>".to_string())),
    }
}

fn populated_original() -> ProxySnapshot {
    ProxySnapshot {
        proxy_enable: Some(RegistryValue::Dword(0)),
        proxy_server: Some(RegistryValue::RegSz("127.0.0.1:7897".to_string())),
        proxy_override: None,
    }
}
