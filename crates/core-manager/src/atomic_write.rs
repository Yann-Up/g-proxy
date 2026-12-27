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

/// Atomic create-if-absent: write and flush a same-directory temp file, then commit it to `path`
/// without replacing an existing file. Unlike a hard-link commit, the temp directory entry is
/// renamed (never linked to a second name and unlinked), so `path` is never left as a multi-link
/// inode blocked from subsequent rename replacement by filter/AV handle semantics. On failure the
/// temp file is removed and any existing `path` is left byte-for-byte untouched. Filesystems that
/// cannot provide atomic no-clobber creation (`Unsupported`/`CrossesDevices`) fail closed without
/// ever writing the target directly.
pub(crate) fn atomic_create_bytes(
    path: &Path,
    bytes: &[u8],
    pre_commit: fn() -> io::Result<()>,
    link: fn(&Path, &Path) -> io::Result<()>,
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
        retry_on_sharing(|| commit_noclobber(&tmp, path, pre_commit, link))
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

fn map_no_clobber_error(e: io::Error) -> io::Error {
    if matches!(
        e.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::CrossesDevices
    ) {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "filesystem does not support atomic no-clobber create",
        )
    } else {
        e
    }
}

#[cfg(windows)]
fn commit_noclobber(
    tmp: &Path,
    target: &Path,
    pre_commit: fn() -> io::Result<()>,
    _link: fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

    fn wide_nul(path: &Path) -> io::Result<Vec<u16>> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains interior NUL",
            ));
        }
        Ok(wide.into_iter().chain(std::iter::once(0)).collect())
    }

    pre_commit().map_err(map_no_clobber_error)?;
    let from_w = wide_nul(tmp)?;
    let to_w = wide_nul(target)?;
    // SAFETY: `from_w` and `to_w` are NUL-terminated UTF-16 buffers with no interior NULs and stay
    // alive for the entire call; `MoveFileExW` does not retain the pointers. Omitting
    // MOVEFILE_REPLACE_EXISTING and MOVEFILE_COPY_ALLOWED makes the OS fail atomically with
    // ERROR_ALREADY_EXISTS if `target` exists, without copying or clobbering.
    let ok = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn commit_noclobber(
    tmp: &Path,
    target: &Path,
    _pre_commit: fn() -> io::Result<()>,
    link: fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    match link(tmp, target) {
        Ok(()) => {
            let _ = fs::remove_file(tmp);
            Ok(())
        }
        Err(e) => Err(map_no_clobber_error(e)),
    }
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

    fn create_new_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
        atomic_create_bytes(
            path,
            bytes,
            || Ok(()),
            |tmp: &Path, target: &Path| fs::hard_link(tmp, target),
        )
    }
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

    fn tmp_leftovers(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn atomic_create_bytes_fresh_create_writes_full_payload_and_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("nested").join("settings.json");
        let payload = "a".repeat(128 * 1024).into_bytes();
        create_new_atomic(&target, &payload).unwrap();
        assert_eq!(fs::read(&target).unwrap(), payload);
        assert!(tmp_leftovers(target.parent().unwrap()).is_empty());
        assert_eq!(fs::read_dir(target.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn atomic_create_bytes_external_preexisting_target_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("external.json");
        let external = b"{\"external\":true,\"owner\":\"other\"}";
        fs::write(&target, external).unwrap();

        let err = create_new_atomic(&target, b"{\"mine\":1}").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), external);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(tmp_leftovers(dir.path()).is_empty());

        let err = crate::transaction::write_new_immutable(&target, b"{\"mine\":2}").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), external);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn atomic_create_bytes_concurrent_creators_have_exactly_one_winner() {
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        for round in 0..24 {
            let target = Arc::new(dir.path().join(format!("race-{round}.json")));
            let wins = Arc::new(AtomicUsize::new(0));
            let mut handles = Vec::new();
            for worker in 0..8usize {
                let target = Arc::clone(&target);
                let wins = Arc::clone(&wins);
                handles.push(std::thread::spawn(move || {
                    let payload = format!("winner-{round}-{worker}-{}", "x".repeat(4096));
                    match create_new_atomic(target.as_path(), payload.as_bytes()) {
                        Ok(()) => {
                            wins.fetch_add(1, Ordering::SeqCst);
                            payload
                        }
                        Err(err) => {
                            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err:?}");
                            String::new()
                        }
                    }
                }));
            }
            let mut expected: Option<String> = None;
            for handle in handles {
                let outcome = handle.join().unwrap();
                if !outcome.is_empty() {
                    assert!(expected.is_none(), "more than one winner returned Ok");
                    expected = Some(outcome);
                }
            }
            assert_eq!(wins.load(Ordering::SeqCst), 1);
            assert_eq!(
                fs::read(target.as_path()).unwrap(),
                expected.unwrap().as_bytes()
            );
            assert!(tmp_leftovers(dir.path()).is_empty());
        }
    }

    #[test]
    fn atomic_create_bytes_concurrent_external_creator_survives() {
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        for round in 0..16 {
            let target = dir.path().join(format!("external-race-{round}.json"));
            let external_payload = format!("external-{round}");
            let ours_payload = format!("ours-{round}");
            let external_won = Arc::new(AtomicUsize::new(0));
            let flag = Arc::clone(&external_won);
            let ext_path = target.clone();
            let ext_bytes = external_payload.as_bytes().to_vec();
            let external = std::thread::spawn(move || {
                if let Ok(mut f) = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&ext_path)
                {
                    f.write_all(&ext_bytes).unwrap();
                    flag.store(1, Ordering::SeqCst);
                }
            });
            let result = create_new_atomic(&target, ours_payload.as_bytes());
            external.join().unwrap();

            if external_won.load(Ordering::SeqCst) == 1 {
                assert_eq!(
                    result.unwrap_err().kind(),
                    io::ErrorKind::AlreadyExists,
                    "losing against external create_new must report AlreadyExists"
                );
            }
            let final_bytes = fs::read(&target).unwrap();
            assert!(
                final_bytes == external_payload.as_bytes()
                    || final_bytes == ours_payload.as_bytes(),
                "target must hold one complete writer payload, got {} bytes",
                final_bytes.len()
            );
            assert!(tmp_leftovers(dir.path()).is_empty());
        }
    }

    #[test]
    fn immutable_created_target_supports_immediate_and_repeated_replace() {
        let dir = tempfile::tempdir().unwrap();
        for round in 0..80 {
            let target = dir.path().join(format!("settings-{round}.json"));
            crate::transaction::write_new_immutable(&target, b"default-settings").unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"default-settings");

            // atomic_write_bytes internally enforces RENAME_RETRY_BUDGET on sharing errors, so a
            // 12-14s AV block on the created inode fails here instead of stalling.
            atomic_write_bytes(&target, b"saved-right-after-create").unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"saved-right-after-create");

            atomic_write_bytes_checked(&target, b"checked-replacement", || Ok(())).unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"checked-replacement");
        }
        assert!(tmp_leftovers(dir.path()).is_empty());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 80);
    }

    #[test]
    fn atomic_create_bytes_commit_failure_cleans_temp_and_preserves_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("occupied");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("sentinel"), b"keep").unwrap();

        assert!(create_new_atomic(&target, b"payload").is_err());
        assert_eq!(fs::read(target.join("sentinel")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(tmp_leftovers(dir.path()).is_empty());
    }

    fn fail_closed_link_unsupported() -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "injected link unsupported",
        ))
    }

    fn fail_closed_cross_devices() -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::CrossesDevices,
            "injected cross-device link",
        ))
    }

    #[test]
    fn atomic_create_bytes_unsupported_or_cross_device_fails_closed_without_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let target_a = dir.path().join("unsupported.json");
        let err = atomic_create_bytes(
            &target_a,
            b"partial",
            fail_closed_link_unsupported,
            |tmp: &Path, target: &Path| fs::hard_link(tmp, target),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(!target_a.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        let target_b = dir.path().join("cross-device.json");
        let err = atomic_create_bytes(
            &target_b,
            b"partial",
            fail_closed_cross_devices,
            |tmp: &Path, target: &Path| fs::hard_link(tmp, target),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(!target_b.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        create_new_atomic(&target_a, b"committed-after-clear").unwrap();
        assert_eq!(fs::read(&target_a).unwrap(), b"committed-after-clear");
    }

    #[cfg(windows)]
    #[test]
    fn commit_noclobber_rejects_interior_nul_without_touching_disk() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join(".nul-test.tmp");
        fs::write(&tmp, b"payload").unwrap();
        let bad_target = dir.path().join("bad\0target");
        let err = commit_noclobber(&tmp, &bad_target, || Ok(()), |_, _| Ok(())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read(&tmp).unwrap(), b"payload");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
