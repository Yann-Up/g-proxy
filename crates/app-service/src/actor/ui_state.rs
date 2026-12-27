use std::path::{Path, PathBuf};
use std::time::Duration;

use core_manager::atomic_write::{atomic_write_bytes_with_backup, backup_path};
use serde_json::{Map, Value};

use crate::error::{AppError, AppErrorKind};
use crate::host_switch::{HostSwitchRecord, parse_host_switch};

const MAX_CACHED_FIELDS: usize = 256;
const MAX_CACHED_BYTES: usize = 512 * 1024;
const MAX_WRITE_ATTEMPTS: usize = 4;
const RETRY_DELAY: Duration = Duration::from_millis(15);

pub(crate) struct UiStateStore {
    path: PathBuf,
    map: Map<String, Value>,
    poisoned: bool,
}

impl UiStateStore {
    pub async fn load(path: PathBuf) -> Result<Self, AppError> {
        let load_path = path.clone();
        let mut map = run_blocking(move || read_ui_state_map_sync(&load_path)).await?;
        enforce_bounds(&mut map);
        Ok(Self {
            path,
            map,
            poisoned: false,
        })
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.map.get(key)
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    pub fn host_switch(&self) -> Result<Option<HostSwitchRecord>, AppError> {
        parse_host_switch(&self.map)
    }

    pub async fn reload(&mut self) -> Result<(), AppError> {
        let path = self.path.clone();
        let loaded = run_blocking(move || read_ui_state_map_sync(&path)).await;
        match loaded {
            Ok(mut map) => {
                enforce_bounds(&mut map);
                self.map = map;
                self.poisoned = false;
                Ok(())
            }
            Err(err) => {
                self.poisoned = true;
                Err(err)
            }
        }
    }

    pub async fn write_fields(&mut self, updates: &[(&str, Value)]) -> Result<(), AppError> {
        let mut updates_map = Map::with_capacity(updates.len());
        for (key, value) in updates {
            updates_map.insert((*key).to_string(), (*value).clone());
        }

        let mut last_err: Option<AppError> = None;
        for attempt in 0..MAX_WRITE_ATTEMPTS {
            let path = self.path.clone();
            let batch = updates_map.clone();
            let result = tokio::task::spawn_blocking(move || write_updates_once(&path, &batch))
                .await
                .map_err(|err| {
                    AppError::new(
                        AppErrorKind::StorageFailed,
                        format!("ui-state write task failed: {err}"),
                    )
                });
            match result {
                Ok(Ok(())) => {
                    self.map
                        .entry("version".to_string())
                        .or_insert_with(|| Value::from(1u64));
                    for (key, value) in updates_map {
                        self.map.insert(key, value);
                    }
                    enforce_bounds(&mut self.map);
                    return Ok(());
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(err) => last_err = Some(err),
            }
            if attempt + 1 < MAX_WRITE_ATTEMPTS {
                tokio::time::sleep(RETRY_DELAY).await;
            }
        }

        let detail = last_err
            .map(|e| e.message)
            .unwrap_or_else(|| "unknown write error".to_string());
        Err(AppError::new(
            AppErrorKind::StorageFailed,
            format!("failed to update ui-state.json: {detail}"),
        ))
    }
}

async fn run_blocking<F>(task: F) -> Result<Map<String, Value>, AppError>
where
    F: FnOnce() -> Result<Map<String, Value>, AppError> + Send + 'static,
{
    tokio::task::spawn_blocking(task).await.map_err(|err| {
        AppError::new(
            AppErrorKind::StorageFailed,
            format!("ui-state task failed: {err}"),
        )
    })?
}

fn is_essential_key(key: &str) -> bool {
    matches!(
        key,
        "version" | "host_switch" | "next_op_seq" | "last_exit_clean"
    )
}

fn enforce_bounds(map: &mut Map<String, Value>) {
    if map.len() > MAX_CACHED_FIELDS || serialized_len(map) > MAX_CACHED_BYTES {
        let mut non_essential: Vec<String> = map
            .keys()
            .filter(|k| !is_essential_key(k))
            .cloned()
            .collect();
        non_essential.sort();
        for key in non_essential {
            if map.len() <= MAX_CACHED_FIELDS && serialized_len(map) <= MAX_CACHED_BYTES {
                break;
            }
            map.remove(&key);
        }
    }
}

fn serialized_len(map: &Map<String, Value>) -> usize {
    serde_json::to_vec(map)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
}

fn read_ui_state_map_sync(path: &Path) -> Result<Map<String, Value>, AppError> {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Map<String, Value>>(&bytes) {
            Ok(map) => Ok(map),
            Err(_) => {
                let bak_path = backup_path(path);
                if let Ok(bak_bytes) = std::fs::read(&bak_path)
                    && let Ok(map) = serde_json::from_slice::<Map<String, Value>>(&bak_bytes)
                {
                    return Ok(map);
                }
                Err(AppError::new(
                    AppErrorKind::StorageFailed,
                    "ui-state.json is corrupt and has no valid backup; files were preserved",
                ))
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let bak_path = backup_path(path);
            if let Ok(bak_bytes) = std::fs::read(&bak_path)
                && let Ok(map) = serde_json::from_slice::<Map<String, Value>>(&bak_bytes)
            {
                return Ok(map);
            }
            Ok(Map::new())
        }
        Err(err) => Err(AppError::new(
            AppErrorKind::StorageFailed,
            format!("failed to read ui-state.json: {err}"),
        )),
    }
}

fn write_updates_once(path: &Path, updates: &Map<String, Value>) -> Result<(), AppError> {
    let main_bytes = match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(AppError::new(
                AppErrorKind::StorageFailed,
                format!("failed to read ui-state.json: {err}"),
            ));
        }
    };
    let main_valid = main_bytes
        .as_deref()
        .filter(|b| serde_json::from_slice::<Map<String, Value>>(b).is_ok());
    if main_bytes.is_some() && main_valid.is_none() {
        let bak_ok = std::fs::read(backup_path(path))
            .ok()
            .is_some_and(|b| serde_json::from_slice::<Map<String, Value>>(&b).is_ok());
        if !bak_ok {
            return Err(AppError::new(
                AppErrorKind::StorageFailed,
                "ui-state.json is corrupt and has no valid backup; files were preserved",
            ));
        }
    }
    let mut map = read_ui_state_map_sync(path)?;
    map.entry("version").or_insert_with(|| Value::from(1u64));
    for (key, value) in updates {
        map.insert(key.clone(), value.clone());
    }
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(map))
        .map_err(|e| AppError::new(AppErrorKind::StorageFailed, e.to_string()))?;
    bytes.push(b'\n');
    atomic_write_bytes_with_backup(path, &bytes, main_valid).map_err(|e| {
        AppError::new(
            AppErrorKind::StorageFailed,
            format!("atomic ui-state replace failed: {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ui_state_store_caches_in_memory_and_preserves_external_fields_on_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-state.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "next_op_seq": 7,
                "sysproxy_external_marker": "keep-me",
            }))
            .unwrap(),
        )
        .unwrap();

        let mut store = UiStateStore::load(path.clone()).await.unwrap();
        assert_eq!(store.get("next_op_seq"), Some(&Value::from(7)));

        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "next_op_seq": 999,
                "host_switch": "not-valid-yet",
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            store.get("next_op_seq"),
            Some(&Value::from(7)),
            "cached reads must not hit disk"
        );

        store
            .write_fields(&[("next_op_seq", Value::from(8))])
            .await
            .unwrap();
        assert_eq!(store.get("next_op_seq"), Some(&Value::from(8)));

        store.reload().await.unwrap();
        assert_eq!(store.get("next_op_seq"), Some(&Value::from(8)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn ui_state_store_write_does_not_block_concurrent_tokio_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-state.json");
        let mut store = UiStateStore::load(path.clone()).await.unwrap();
        let tick_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let writes = async {
            for seq in 0..8u64 {
                let updates = [("next_op_seq", Value::from(seq))];
                store.write_fields(&updates).await.unwrap();
            }
        };
        let ticker_ticks = tick_count.clone();
        let ticker = async move {
            for _ in 0..8 {
                tokio::time::sleep(Duration::from_millis(1)).await;
                ticker_ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        };
        tokio::time::timeout(Duration::from_secs(15), async move {
            tokio::join!(writes, ticker);
        })
        .await
        .expect("writes and timer complete without worker thread starvation");

        assert_eq!(store.get("next_op_seq"), Some(&Value::from(7)));
        assert_eq!(tick_count.load(std::sync::atomic::Ordering::SeqCst), 8);
        let raw: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(raw["next_op_seq"], Value::from(7));

        let production = include_str!("ui_state.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert!(!production.contains("std::thread::sleep"));
        for actor_source in [
            include_str!("mod.rs"),
            include_str!("core_ops.rs"),
            include_str!("lifecycle.rs"),
            include_str!("settings.rs"),
            include_str!("host/mod.rs"),
            include_str!("host/switch.rs"),
        ] {
            assert!(!actor_source.contains("std::thread::sleep"));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_reload_poisons_store_until_valid_reload_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui-state.json");
        std::fs::write(&path, b"{\"version\":1,\"next_op_seq\":4}\n").unwrap();
        let mut store = UiStateStore::load(path.clone()).await.unwrap();
        assert!(!store.is_poisoned());

        std::fs::write(&path, b"{ broken json").unwrap();
        std::fs::write(backup_path(&path), b"also broken").unwrap();
        let err = store.reload().await.unwrap_err();
        assert_eq!(err.kind, AppErrorKind::StorageFailed);
        assert!(
            store.is_poisoned(),
            "failed reload must poison cached state"
        );
        assert_eq!(
            store.get("next_op_seq"),
            Some(&Value::from(4)),
            "poisoned cache retains prior map for diagnostics only"
        );

        std::fs::write(&path, b"{\"version\":1,\"next_op_seq\":9}\n").unwrap();
        store.reload().await.unwrap();
        assert!(!store.is_poisoned());
        assert_eq!(store.get("next_op_seq"), Some(&Value::from(9)));
    }

    #[test]
    fn ui_state_cache_bounds_drop_non_essential_fields_only() {
        let mut map = Map::new();
        map.insert("version".to_string(), Value::from(1));
        map.insert("next_op_seq".to_string(), Value::from(5));
        map.insert("host_switch".to_string(), Value::Null);
        for idx in 0..(MAX_CACHED_FIELDS * 2) {
            map.insert(format!("extra_{idx}"), Value::from(idx as u64));
        }
        enforce_bounds(&mut map);
        assert!(map.len() <= MAX_CACHED_FIELDS);
        assert_eq!(map.get("next_op_seq"), Some(&Value::from(5)));
        assert!(map.contains_key("host_switch"));
    }
}
