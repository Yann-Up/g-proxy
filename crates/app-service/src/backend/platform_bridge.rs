use super::*;

pub struct DynProxyBackend(pub Box<dyn ProxyBackend + Send>);

impl ProxyBackend for DynProxyBackend {
    fn read_snapshot(&mut self) -> anyhow::Result<ProxySnapshot> {
        self.0.read_snapshot()
    }

    fn write_value(
        &mut self,
        key: ProxyField,
        value: &Option<RegistryValue>,
    ) -> anyhow::Result<()> {
        self.0.write_value(key, value)
    }

    fn refresh(&mut self) -> anyhow::Result<()> {
        self.0.refresh()
    }
}

/// Extension of [`AutoLaunchBackend`] that can restore an exact prior `RunValueEntry` (including
/// its registry value type, not only REG_SZ) so post-mutation failures can roll back losslessly.
/// Plain `AutoLaunchBackend` backends passed to `with_auto_launch_backend` delegate through
/// `AutoLaunchBackend::restore_entry`; implement and inject this trait via
/// `with_exact_auto_launch_backend` when specialized mock restoration is needed.
pub trait AutoLaunchRestoreBackend: AutoLaunchBackend {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()>;
}

pub struct PlainAutoLaunchRestore(pub Box<dyn AutoLaunchBackend + Send>);

impl AutoLaunchBackend for PlainAutoLaunchRestore {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        self.0.read_entry(value_name)
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0.write_sz_entry(value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.0.delete_entry(value_name)
    }

    fn restore_entry(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        self.0.restore_entry(value_name, entry)
    }
}

impl AutoLaunchRestoreBackend for PlainAutoLaunchRestore {
    fn restore_run_value(&mut self, value_name: &str, entry: &RunValueEntry) -> anyhow::Result<()> {
        self.0.restore_entry(value_name, entry)
    }
}

#[derive(Clone)]
pub struct SharedAutoLaunchBackend(pub Arc<Mutex<Box<dyn AutoLaunchRestoreBackend + Send>>>);

impl AutoLaunchBackend for SharedAutoLaunchBackend {
    fn read_entry(&mut self, value_name: &str) -> anyhow::Result<Option<RunValueEntry>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .read_entry(value_name)
    }

    fn write_sz_entry(&mut self, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_sz_entry(value_name, data)
    }

    fn delete_entry(&mut self, value_name: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delete_entry(value_name)
    }
}

#[derive(Clone)]
pub struct SharedDeepLinkBackend(pub Arc<Mutex<Box<dyn DeepLinkBackend + Send>>>);

impl DeepLinkBackend for SharedDeepLinkBackend {
    fn read_value(
        &mut self,
        subkey: &str,
        value_name: &str,
    ) -> anyhow::Result<Option<DeepLinkValue>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .read_value(subkey, value_name)
    }

    fn write_sz_value(&mut self, subkey: &str, value_name: &str, data: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_sz_value(subkey, value_name, data)
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delete_value(subkey, value_name)
    }

    fn delete_key_if_empty(&mut self, subkey: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delete_key_if_empty(subkey)
    }
}
