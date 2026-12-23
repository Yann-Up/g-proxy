use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use uuid::Uuid;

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
    let tmp = temp_sibling(path);

    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        if inject_rename_failure {
            return Err(io::Error::other("injected failure before atomic rename"));
        }
        rename_replace(&tmp, path)
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

fn rename_replace(tmp: &Path, target: &Path) -> io::Result<()> {
    let mut attempt = 0;
    loop {
        match fs::rename(tmp, target) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied && attempt < 3 => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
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
}
