use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::error::StoreError;

const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_LOCK_VIOLATION: i32 = 33;
const RENAME_RETRY_BUDGET: Duration = Duration::from_millis(300);
const RENAME_RETRY_STEP: Duration = Duration::from_millis(20);

static TEMP_WRITE_MUTEX: Mutex<()> = Mutex::new(());

/// Process-wide lock covering every temp file's create..rename/hardlink/unlink lifetime, so
/// concurrent pruning in this process never unlinks an in-flight temporary file.
pub(crate) fn temp_write_lock() -> MutexGuard<'static, ()> {
    TEMP_WRITE_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn temp_sibling(path: &Path) -> PathBuf {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    dir.join(format!(".{name}.{}.tmp", Uuid::new_v4().simple()))
}

pub fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

pub(crate) fn is_sharing_or_lock_violation(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
    )
}

fn is_retryable_replace_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || is_sharing_or_lock_violation(err)
}

pub(crate) fn retry_on_sharing<T, F>(mut op: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let start = Instant::now();
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(err) if is_retryable_replace_error(&err) => {
                let elapsed = start.elapsed();
                if elapsed >= RENAME_RETRY_BUDGET {
                    return Err(err);
                }
                let remaining = RENAME_RETRY_BUDGET - elapsed;
                std::thread::sleep(RENAME_RETRY_STEP.min(remaining));
            }
            Err(err) => return Err(err),
        }
    }
}

pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    atomic_write_bytes_inner(path, bytes, false)
}

pub fn atomic_write_bytes_with_backup(
    path: &Path,
    bytes: &[u8],
    backup: Option<&[u8]>,
) -> io::Result<()> {
    if let Some(previous) = backup {
        let bak = backup_path(path);
        atomic_write_bytes(&bak, previous)?;
    }
    atomic_write_bytes_inner(path, bytes, false)
}

fn atomic_write_bytes_inner(
    path: &Path,
    bytes: &[u8],
    inject_rename_failure: bool,
) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let _temp_guard = temp_write_lock();
    let tmp = temp_sibling(path);

    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        if inject_rename_failure {
            return Err(io::Error::other("injected failure before atomic rename"));
        }
        retry_on_sharing(|| rename_replace(tmp.as_path(), path))
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

fn rename_replace(tmp: &Path, target: &Path) -> io::Result<()> {
    fs::rename(tmp, target)
}

/// Prepares and flushes a same-directory temp file first, then runs `check_before_replace` and
/// immediately performs the atomic rename replacement without yielding between them.
/// `temp_write_lock` is released around the callback so callers/tests may safely run other atomic
/// writers inside it. On any error the temp file is removed and `path` is left untouched.
pub fn atomic_write_bytes_checked<F>(
    path: &Path,
    bytes: &[u8],
    check_before_replace: F,
) -> io::Result<()>
where
    F: FnOnce() -> io::Result<()>,
{
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = temp_sibling(path);

    let write_result = (|| -> io::Result<()> {
        {
            let _temp_guard = temp_write_lock();
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
        }
        check_before_replace()?;
        let _temp_guard = temp_write_lock();
        retry_on_sharing(|| rename_replace(tmp.as_path(), path))
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

#[derive(Debug, Clone, PartialEq)]
pub enum BackedLoad<T> {
    Loaded(T),
    BothMissing,
}

/// Shared JSON persistence primitive with `.bak` fallback, main healing from a valid backup,
/// validation and an async-task-safe mutex. Clones share the same in-process write lock.
pub struct BackedJsonStore<T, E = StoreError> {
    path: PathBuf,
    write_lock: Arc<Mutex<()>>,
    validate: fn(&T) -> bool,
    corrupt_error: fn() -> E,
    read_operation: &'static str,
    _error: PhantomData<fn() -> E>,
}

impl<T, E> Clone for BackedJsonStore<T, E> {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            write_lock: Arc::clone(&self.write_lock),
            validate: self.validate,
            corrupt_error: self.corrupt_error,
            read_operation: self.read_operation,
            _error: PhantomData,
        }
    }
}

impl<T, E> fmt::Debug for BackedJsonStore<T, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackedJsonStore")
            .field("path", &self.path)
            .finish()
    }
}

impl<T, E> BackedJsonStore<T, E>
where
    T: Serialize + DeserializeOwned,
    E: From<StoreError>,
{
    pub fn new(
        path: PathBuf,
        validate: fn(&T) -> bool,
        corrupt_error: fn() -> E,
        read_operation: &'static str,
    ) -> Self {
        Self {
            path,
            write_lock: Arc::new(Mutex::new(())),
            validate,
            corrupt_error,
            read_operation,
            _error: PhantomData,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn backup(&self) -> PathBuf {
        backup_path(&self.path)
    }

    pub fn lock(&self) -> MutexGuard<'_, ()> {
        self.write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn is_valid_bytes(&self, bytes: &[u8]) -> bool {
        serde_json::from_slice::<T>(bytes)
            .ok()
            .is_some_and(|value| (self.validate)(&value))
    }

    fn read_state(&self, path: &Path) -> Result<BackedFileState<T>, E> {
        match fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<T>(&bytes) {
                Ok(value) if (self.validate)(&value) => Ok(BackedFileState::Valid(value)),
                _ => Ok(BackedFileState::Corrupt),
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(BackedFileState::Missing),
            Err(err) => Err(StoreError::io(self.read_operation, path, err).into()),
        }
    }

    pub fn pretty_bytes(&self, value: &T) -> Result<Vec<u8>, E> {
        let mut bytes = serde_json::to_vec_pretty(value).map_err(StoreError::SerializeJson)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Caller must hold `self.lock()`. Restores a valid `.bak` to `main` when `main` is missing/corrupt.
    pub fn load_locked(&self) -> Result<BackedLoad<T>, E> {
        let main_state = self.read_state(&self.path)?;
        if let BackedFileState::Valid(value) = main_state {
            return Ok(BackedLoad::Loaded(value));
        }
        let bak_path = self.backup();
        let bak_state = self.read_state(&bak_path)?;
        if let BackedFileState::Valid(value) = bak_state {
            let bytes = self.pretty_bytes(&value)?;
            atomic_write_bytes(&self.path, &bytes)
                .map_err(|e| StoreError::io("restore JSON metadata from backup", &self.path, e))?;
            return Ok(BackedLoad::Loaded(value));
        }
        if matches!(main_state, BackedFileState::Missing)
            && matches!(bak_state, BackedFileState::Missing)
        {
            Ok(BackedLoad::BothMissing)
        } else {
            Err((self.corrupt_error)())
        }
    }

    pub fn load(&self) -> Result<BackedLoad<T>, E> {
        let _guard = self.lock();
        self.load_locked()
    }

    /// Caller must hold `self.lock()`. Rotates only a previously valid `main` to `.bak`.
    pub fn save_validated_backup_locked(&self, value: &T) -> Result<(), E> {
        let bytes = self.pretty_bytes(value)?;
        let previous = fs::read(&self.path).ok();
        let valid_previous = previous.as_deref().filter(|prev| self.is_valid_bytes(prev));
        atomic_write_bytes_with_backup(&self.path, &bytes, valid_previous)
            .map_err(|e| StoreError::io("write JSON metadata", &self.path, e).into())
    }

    pub fn save_validated_backup(&self, value: &T) -> Result<(), E> {
        let _guard = self.lock();
        self.save_validated_backup_locked(value)
    }

    /// Caller must hold `self.lock()`. Writes an explicit prior snapshot to `.bak` first.
    pub fn save_before_backup_locked(&self, value: &T, before: &T) -> Result<(), E> {
        let bak_bytes = self.pretty_bytes(before)?;
        let new_bytes = self.pretty_bytes(value)?;
        let bak = self.backup();
        atomic_write_bytes(&bak, &bak_bytes)
            .map_err(|e| StoreError::io("write JSON backup", &bak, e))?;
        atomic_write_bytes(&self.path, &new_bytes)
            .map_err(|e| StoreError::io("write JSON metadata", &self.path, e).into())
    }
}

enum BackedFileState<T> {
    Missing,
    Valid(T),
    Corrupt,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn replaces_existing_file_without_deleting_first() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("profiles.json");
        atomic_write_bytes(&target, b"first-payload").unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let monitor_target = target.clone();
        let monitor_stop = stop.clone();
        let handle = std::thread::spawn(move || {
            let mut reads = 0usize;
            while !monitor_stop.load(Ordering::SeqCst) || reads < 50 {
                match fs::read(&monitor_target) {
                    Ok(bytes) => {
                        assert!(bytes == b"first-payload" || bytes.starts_with(b"payload-chunk-"));
                    }
                    Err(err) => panic!("target missing or unreadable during atomic replace: {err}"),
                }
                reads += 1;
            }
            reads
        });

        for i in 0..40 {
            let payload = format!("payload-chunk-{i}-{}", "x".repeat(64 * 1024));
            atomic_write_bytes(&target, payload.as_bytes()).unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        assert!(handle.join().unwrap() >= 50);

        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    #[test]
    fn injected_failure_preserves_old_target_and_cleans_temp() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("meta.json");
        atomic_write_bytes(&target, b"original").unwrap();
        let err = atomic_write_bytes_inner(&target, b"replacement", true).unwrap_err();
        assert!(err.to_string().contains("injected"));
        assert_eq!(fs::read(&target).unwrap(), b"original");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn backup_and_replace_works_on_new_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("profiles.json");
        atomic_write_bytes_with_backup(&target, b"v1", None).unwrap();
        assert!(!backup_path(&target).exists());
        atomic_write_bytes_with_backup(&target, b"v2", Some(b"v1")).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2");
        assert_eq!(fs::read(backup_path(&target)).unwrap(), b"v1");
    }

    #[cfg(windows)]
    #[test]
    fn sharing_violation_on_target_is_retried_until_handle_released() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("locked.json");
        atomic_write_bytes(&target, b"before").unwrap();

        // Open without FILE_SHARE_DELETE: rename replacement fails with sharing/access errors
        // until this handle is dropped 90ms later.
        use std::os::windows::fs::OpenOptionsExt;
        let blocking = OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001 | 0x0000_0002)
            .open(&target)
            .unwrap();
        let released = Arc::new(AtomicBool::new(false));
        let released_flag = Arc::clone(&released);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(90));
            drop(blocking);
            released_flag.store(true, Ordering::SeqCst);
        });

        atomic_write_bytes(&target, b"replacement").unwrap();
        handle.join().unwrap();
        assert!(
            released.load(Ordering::SeqCst),
            "rename must wait until lock handle is released"
        );
        assert_eq!(fs::read(&target).unwrap(), b"replacement");
    }

    #[test]
    fn backed_store_recovers_from_backup_and_rejects_double_corruption() {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
        struct Doc {
            value: u32,
        }
        fn valid(doc: &Doc) -> bool {
            doc.value > 0
        }
        let dir = tempfile::tempdir().unwrap();
        let store: BackedJsonStore<Doc> = BackedJsonStore::new(
            dir.path().join("doc.json"),
            valid,
            || StoreError::CorruptSettings,
            "read doc.json",
        );
        assert_eq!(store.load().unwrap(), BackedLoad::BothMissing);
        {
            let _guard = store.lock();
            store
                .save_before_backup_locked(&Doc { value: 1 }, &Doc { value: 0 })
                .unwrap();
        }
        store.save_validated_backup(&Doc { value: 2 }).unwrap();
        store.save_validated_backup(&Doc { value: 1 }).unwrap();
        store.save_validated_backup(&Doc { value: 2 }).unwrap();
        fs::write(store.path(), b"{broken").unwrap();
        assert_eq!(store.load().unwrap(), BackedLoad::Loaded(Doc { value: 1 }));
        assert_eq!(
            serde_json::from_slice::<Doc>(&fs::read(store.path()).unwrap()).unwrap(),
            Doc { value: 1 }
        );
        fs::write(store.path(), b"{broken").unwrap();
        fs::write(store.backup(), b"{broken too").unwrap();
        assert_eq!(
            store.load().unwrap_err().to_string(),
            StoreError::CorruptSettings.to_string()
        );
    }
}
