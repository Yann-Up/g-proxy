use std::fmt;
use std::io::Read;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use gpui_proxy_platform::privilege::{
    AclTarget, apply_protected_acl_by_handle, evaluate_protected_acl, paths_lexically_equal,
    read_file_handle_acl, service_runtime_dacl_sddl,
};
use gpui_proxy_platform::windows::{
    HandleGuard, atomic_replace_file, final_path_for_handle, wide_null,
};
use rand::RngCore;
use rand::rngs::OsRng;
use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, OPEN_EXISTING,
};

use crate::config::service_runtime_acl_policy;
use crate::error::HostError;

const MAX_SECRET_FILE_BYTES: u64 = 4096;

pub struct ServiceSecret(String);

impl ServiceSecret {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let out = hex_lower(&bytes);
        zero_slice(&mut bytes);
        Self(out)
    }

    pub fn load_or_create(path: &Path, apply_acl: bool) -> Result<Self, HostError> {
        match read_secret_via_pinned_handle(path, apply_acl) {
            Ok(raw) => {
                return parse_secret_hex(
                    raw.as_str(),
                    "protected service secret file is malformed; refusing to rotate silently",
                );
            }
            Err(PinnedSecretError::NotFound) => {}
            Err(PinnedSecretError::Host(err)) => return Err(err),
        }

        let secret = Self::generate();
        match persist_secret_bytes(path, &secret, apply_acl) {
            Ok(()) => Ok(secret),
            Err(e) => {
                // Another instance won creation; re-validate ACL/reparse on pinned handle before reading.
                let raw =
                    read_secret_via_pinned_handle(path, apply_acl).map_err(|err| match err {
                        PinnedSecretError::NotFound => HostError::ProtectedPath {
                            path: path.to_path_buf(),
                            detail: format!("persist secret ({e}) and winner vanished"),
                        },
                        PinnedSecretError::Host(h) => h,
                    })?;
                parse_secret_hex(raw.as_str(), "raced secret file malformed")
            }
        }
    }

    /// Securely migrates a legacy `runtime/secret` file into protected `control/secret` (preserving
    /// the existing secret value rather than rotating), then removes the legacy copy so mihomo can
    /// never read the secret via `runtime/`. Refuses reparse/ACL-invalid legacy files fail-closed.
    pub(crate) fn migrate_legacy_to_control(
        legacy_path: &Path,
        target_path: &Path,
        apply_acl: bool,
    ) -> Result<(), HostError> {
        match read_secret_via_pinned_handle(target_path, apply_acl) {
            Ok(existing) => {
                // A verified control/secret already exists: clean up any residual legacy copy from
                // an interrupted prior migration without following links.
                drop(existing);
                return remove_residual_legacy_secret(legacy_path);
            }
            Err(PinnedSecretError::NotFound) => {}
            Err(PinnedSecretError::Host(e)) => return Err(e),
        }
        let legacy_secret = {
            let raw = match read_secret_via_pinned_handle(legacy_path, apply_acl) {
                Ok(raw) => raw,
                Err(PinnedSecretError::NotFound) => return Ok(()),
                Err(PinnedSecretError::Host(e)) => return Err(e),
            };
            parse_secret_hex(raw.as_str(), "legacy secret file is malformed")
        }?;
        persist_secret_bytes(target_path, &legacy_secret, apply_acl)?;
        let persisted_secret = {
            let persisted = read_secret_via_pinned_handle(target_path, apply_acl)
                .map_err(pinned_err_to_host)?;
            parse_secret_hex(persisted.as_str(), "migrated secret malformed")
        }?;
        if persisted_secret.as_str() != legacy_secret.as_str() {
            return Err(HostError::State(
                "migrated control secret does not match legacy secret".to_string(),
            ));
        }
        // Remove legacy runtime/secret only after target write and pinned read-back verified.
        remove_residual_legacy_secret(legacy_path)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

enum PinnedSecretError {
    NotFound,
    Host(HostError),
}

fn remove_residual_legacy_secret(path: &Path) -> Result<(), HostError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("inspect residual legacy secret metadata: {e}"),
            });
        }
    };
    if meta.file_type().is_symlink() {
        if std::fs::remove_file(path).is_err() {
            std::fs::remove_dir(path).map_err(|e| HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("remove residual legacy secret symlink: {e}"),
            })?;
        }
        return Ok(());
    }
    if meta.is_dir() {
        return Err(HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: "legacy secret path is a directory; refusing removal".to_string(),
        });
    }
    std::fs::remove_file(path).map_err(|e| HostError::ProtectedPath {
        path: path.to_path_buf(),
        detail: format!("remove residual legacy runtime/secret: {e}"),
    })
}

fn pinned_err_to_host(err: PinnedSecretError) -> HostError {
    match err {
        PinnedSecretError::NotFound => HostError::ProtectedPath {
            path: PathBuf::from("<secret>"),
            detail: "persisted secret file vanished".to_string(),
        },
        PinnedSecretError::Host(h) => h,
    }
}

fn read_secret_via_pinned_handle(
    path: &Path,
    enforce_acl: bool,
) -> Result<ZeroizingString, PinnedSecretError> {
    let wide = wide_null(path.as_os_str()).map_err(|e| {
        PinnedSecretError::Host(HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("encode secret path as UTF-16 failed: {e}"),
        })
    })?;
    // SAFETY: `wide` is NUL-terminated and alive for the call; CreateFileW returns a fresh owned
    // handle (or null/INVALID on failure) with no ownership aliasing.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(if code == 2 || code == 3 {
            PinnedSecretError::NotFound
        } else {
            PinnedSecretError::Host(HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("open secret pinned handle failed (Win32 {code})"),
            })
        });
    }
    // SAFETY: handle is a fresh, non-null, non-sentinel file handle exclusively owned by us and
    // transferred into exactly one HandleGuard (closed once on drop).
    let guard = unsafe { HandleGuard::from_raw_handle(handle) };
    let raw_handle = guard.as_raw();

    let check_result = (|| {
        // SAFETY: zeroed BY_HANDLE_FILE_INFORMATION is fully overwritten by GetFileInformationByHandle
        // on success; raw_handle is a live open file handle borrowed from guard for this block.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: raw_handle is live and info points to valid writable stack storage of matching size.
        if unsafe { GetFileInformationByHandle(raw_handle, &mut info) } == 0 {
            return Err("GetFileInformationByHandle failed".to_string());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("secret file is a reparse point".to_string());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err("secret path is a directory".to_string());
        }
        if enforce_acl {
            // SAFETY: raw_handle is a live open file handle with READ_CONTROL access, borrowed read-only.
            let snapshot = unsafe { read_file_handle_acl(raw_handle) }
                .map_err(|e| format!("read secret handle ACL failed: {e}"))?;
            evaluate_protected_acl(&snapshot, service_runtime_acl_policy(), AclTarget::File)
                .map_err(|e| format!("secret handle ACL policy rejected: {e}"))?;
        }
        // SAFETY: raw_handle is a live open file/directory handle borrowed from guard and kept open
        // by guard for the duration of the call; final_path_for_handle only borrows it.
        let resolved_clean = unsafe { final_path_for_handle(raw_handle) }
            .map_err(|e| format!("GetFinalPathNameByHandleW failed: {e}"))?;
        if !paths_lexically_equal(Path::new(&resolved_clean), path) {
            return Err(format!(
                "secret final handle path mismatch: resolved {resolved_clean}"
            ));
        }
        Ok(())
    })();

    if let Err(detail) = check_result {
        return Err(PinnedSecretError::Host(HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail,
        }));
    }

    // Transfer handle ownership from guard into File so it is closed exactly once after reading.
    let file = {
        // SAFETY: guard.into_raw() moves ownership out without closing; File becomes sole owner.
        unsafe { std::fs::File::from_raw_handle(guard.into_raw()) }
    };
    let mut bytes = ZeroizingBytes::new();
    read_bytes_limited(file, &mut bytes).map_err(|e| {
        PinnedSecretError::Host(HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail: format!("read secret from verified handle: {e}"),
        })
    })?;
    decode_secret_utf8(bytes).map_err(|detail| {
        PinnedSecretError::Host(HostError::ProtectedPath {
            path: path.to_path_buf(),
            detail,
        })
    })
}

fn read_bytes_limited<R: Read>(reader: R, out: &mut ZeroizingBytes) -> std::io::Result<()> {
    reader
        .take(MAX_SECRET_FILE_BYTES)
        .read_to_end(&mut out.value)
        .map(|_| ())
}

fn decode_secret_utf8(bytes: ZeroizingBytes) -> Result<ZeroizingString, String> {
    // On invalid UTF-8, bytes drops here on early return and wipes every initialized byte read;
    // the error string is static and never embeds secret content.
    let text = std::str::from_utf8(bytes.as_slice())
        .map_err(|_| "secret file is not valid UTF-8".to_string())?;
    // Both buffers wipe on drop: `bytes` on scope exit below, returned ZeroizingString on its Drop.
    Ok(ZeroizingString::from_str(text))
}

fn move_file_replace(src: &Path, dst: &Path) -> Result<(), HostError> {
    atomic_replace_file(src, dst).map_err(|e| HostError::ProtectedPath {
        path: PathBuf::from(dst),
        detail: format!("atomic secret persist failed: {e}"),
    })
}

fn parse_secret_hex(raw: &str, malformed_msg: &str) -> Result<ServiceSecret, HostError> {
    let trimmed = raw.trim();
    if is_valid_secret_hex(trimmed) {
        Ok(ServiceSecret(trimmed.to_ascii_lowercase()))
    } else {
        Err(HostError::State(malformed_msg.to_string()))
    }
}

fn apply_secret_dacl(path: &Path) -> Result<(), HostError> {
    apply_protected_acl_by_handle(
        path,
        &service_runtime_dacl_sddl(),
        None,
        crate::config::service_runtime_acl_policy(),
        AclTarget::File,
    )
    .map_err(|e| HostError::Acl(format!("apply secret DACL: {e}")))
}

fn persist_secret_bytes(
    path: &Path,
    secret: &ServiceSecret,
    apply_acl: bool,
) -> Result<(), HostError> {
    let tmp = path.with_file_name(format!(".secret.{}.tmp", uuid::Uuid::new_v4().simple()));
    let write_result: Result<(), HostError> = (|| {
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            let mut file = opts.open(&tmp).map_err(|e| HostError::ProtectedPath {
                path: tmp.clone(),
                detail: format!("create secret temp file: {e}"),
            })?;
            file.write_all(secret.as_str().as_bytes())
                .and_then(|_| file.sync_all())
                .map_err(|e| HostError::ProtectedPath {
                    path: tmp.clone(),
                    detail: format!("write secret temp file: {e}"),
                })?;
        }
        if apply_acl {
            apply_secret_dacl(&tmp)?;
        }
        move_file_replace(&tmp, path)?;
        if apply_acl {
            drop(read_secret_via_pinned_handle(path, true).map_err(pinned_err_to_host)?);
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result
}

fn zero_slice(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: b is an exclusive mutable reference into live slice storage; volatile write ensures
        // the compiler cannot elide zeroization before the backing allocation is freed.
        unsafe { ptr::write_volatile(b, 0) };
    }
}

fn zero_string(s: &mut String) {
    // SAFETY: s is exclusively borrowed via &mut self/caller and zero bytes are valid UTF-8, so the
    // String length and UTF-8 invariant remain valid.
    zero_slice(unsafe { s.as_mut_vec() });
}

impl Drop for ServiceSecret {
    fn drop(&mut self) {
        zero_string(&mut self.0);
    }
}

// Owns a raw secret byte buffer and always wipes every initialized byte (the whole Vec length) on
// Drop, so error paths never rely on UTF-8-adjusted lengths. Never Clone and never exposes ownership
// extraction, so moving the wrapper cannot leave an unzeroized copy behind.
struct ZeroizingBytes {
    value: Vec<u8>,
    #[cfg(test)]
    drop_probe: Option<std::rc::Rc<std::cell::RefCell<Vec<u8>>>>,
}

impl ZeroizingBytes {
    fn new() -> Self {
        Self {
            value: Vec::new(),
            #[cfg(test)]
            drop_probe: None,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.value
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zero_slice(self.value.as_mut_slice());
        #[cfg(test)]
        if let Some(probe) = &self.drop_probe {
            probe.borrow_mut().extend_from_slice(self.value.as_slice());
        }
    }
}

// Owns a validated UTF-8 secret string and always wipes its bytes on Drop. Never Clone and never
// exposes ownership extraction, so moving the wrapper cannot leave an unzeroized copy behind.
struct ZeroizingString {
    value: String,
    #[cfg(test)]
    drop_probe: Option<std::rc::Rc<std::cell::RefCell<Vec<u8>>>>,
}

impl ZeroizingString {
    fn from_str(text: &str) -> Self {
        Self {
            value: text.to_owned(),
            #[cfg(test)]
            drop_probe: None,
        }
    }

    fn as_str(&self) -> &str {
        &self.value
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        zero_string(&mut self.value);
        #[cfg(test)]
        if let Some(probe) = &self.drop_probe {
            probe.borrow_mut().extend_from_slice(self.value.as_bytes());
        }
    }
}

impl fmt::Debug for ServiceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServiceSecret(<redacted>)")
    }
}

impl fmt::Display for ServiceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

fn is_valid_secret_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_secret_rejected_before_read() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target-secret");
        std::fs::write(
            &target,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let link = tmp.path().join("secret");
        let created = std::os::windows::fs::symlink_file(&target, &link);
        if created.is_err() {
            return; // Symlink privilege unavailable on unelevated CI shell; other paths tested in integration.
        }
        let err = ServiceSecret::load_or_create(&link, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("reparse") || err.contains("pinned"), "{err}");
    }

    #[test]
    fn secret_zeroization_overwrites_bytes_in_place() {
        let mut raw = String::from("0123456789abcdef0123456789abcdef");
        let ptr_before = raw.as_ptr();
        zero_string(&mut raw);
        assert_eq!(raw.len(), 32);
        assert_eq!(raw.as_ptr(), ptr_before);
        assert!(raw.bytes().all(|b| b == 0));
        assert!(std::str::from_utf8(raw.as_bytes()).is_ok());

        let mut buf = [0xABu8; 16];
        zero_slice(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));

        let secret = ServiceSecret::generate();
        assert_eq!(secret.as_str().len(), 64);
        drop(secret);
    }

    fn assert_probe_all_zero(
        probe: &std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
        expected_len: usize,
    ) {
        let bytes = probe.borrow();
        assert_eq!(bytes.len(), expected_len, "expected one zeroized drop");
        assert!(bytes.iter().all(|&b| b == 0), "buffer was not zeroed");
    }

    struct PartialFailReader {
        chunk: &'static [u8],
        sent: bool,
    }

    impl Read for PartialFailReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Err(std::io::Error::other("injected mid-read failure"));
            }
            self.sent = true;
            buf[..self.chunk.len()].copy_from_slice(self.chunk);
            Ok(self.chunk.len())
        }
    }

    #[test]
    fn zeroizing_wrapper_erases_success_discard_and_move_paths() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let byte_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let string_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut z = {
            let mut bytes = ZeroizingBytes {
                value: Vec::new(),
                drop_probe: Some(byte_probe.clone()),
            };
            read_bytes_limited(hex.as_bytes(), &mut bytes).unwrap();
            decode_secret_utf8(bytes).unwrap()
        };
        assert_eq!(z.as_str(), hex);
        z.drop_probe = Some(string_probe.clone());
        let moved = z;
        drop(moved);
        assert_probe_all_zero(&byte_probe, hex.len());
        assert_probe_all_zero(&string_probe, hex.len());

        let discard_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let read_result: Result<ZeroizingString, ()> = Ok(ZeroizingString {
            value: hex.to_string(),
            drop_probe: Some(discard_probe.clone()),
        });
        match read_result {
            Ok(existing) => drop(existing),
            Err(_) => panic!("expected successful read"),
        }
        assert_probe_all_zero(&discard_probe, hex.len());
    }

    #[test]
    fn zeroizing_wrapper_erases_partial_reads_on_error_and_early_return() {
        const PARTIAL: &str = "0123456789abcdef0123456789";

        let byte_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut bytes = ZeroizingBytes {
            value: Vec::new(),
            drop_probe: Some(byte_probe.clone()),
        };
        let res = read_bytes_limited(
            PartialFailReader {
                chunk: PARTIAL.as_bytes(),
                sent: false,
            },
            &mut bytes,
        );
        assert!(res.is_err());
        assert_eq!(
            bytes.as_slice(),
            PARTIAL.as_bytes(),
            "partial secret bytes present before drop"
        );
        drop(bytes);
        assert_probe_all_zero(&byte_probe, PARTIAL.len());

        let early_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let early: Result<(), ()> = (|| {
            let mut bytes = ZeroizingBytes {
                value: Vec::new(),
                drop_probe: Some(early_probe.clone()),
            };
            read_bytes_limited(
                PartialFailReader {
                    chunk: PARTIAL.as_bytes(),
                    sent: false,
                },
                &mut bytes,
            )
            .map_err(|_| ())?;
            Ok(())
        })();
        assert!(early.is_err());
        assert_probe_all_zero(&early_probe, PARTIAL.len());

        let parse_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let parse_result = {
            let mut z = decode_secret_utf8(ZeroizingBytes {
                value: b"not-hex-secret".to_vec(),
                drop_probe: None,
            })
            .unwrap();
            z.drop_probe = Some(parse_probe.clone());
            parse_secret_hex(z.as_str(), "malformed")
        };
        assert!(parse_result.is_err());
        assert_probe_all_zero(&parse_probe, "not-hex-secret".len());
    }

    #[test]
    fn invalid_utf8_byte_buffer_wipes_all_initialized_bytes() {
        let input = b"0123456789abcdef\xff\xfe";
        let byte_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut bytes = ZeroizingBytes {
            value: Vec::with_capacity(50),
            drop_probe: Some(byte_probe.clone()),
        };
        read_bytes_limited(&input[..], &mut bytes).unwrap();
        assert_eq!(bytes.as_slice(), input);
        assert_eq!(bytes.value.len(), 18);
        assert!(
            bytes.value.capacity() >= 50,
            "capacity stays allocated past original String-style length reset"
        );
        let decoded = decode_secret_utf8(bytes);
        let err = match decoded {
            Err(err) => err,
            Ok(_) => panic!("expected invalid UTF-8 rejection"),
        };
        assert_eq!(err, "secret file is not valid UTF-8");
        assert!(!err.contains("0123456789abcdef"));
        assert_probe_all_zero(&byte_probe, input.len());

        let drop_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        {
            let mut raw = ZeroizingBytes {
                value: Vec::with_capacity(50),
                drop_probe: Some(drop_probe.clone()),
            };
            read_bytes_limited(&input[..], &mut raw).unwrap();
        }
        assert_probe_all_zero(&drop_probe, input.len());
    }

    #[test]
    fn pinned_read_invalid_utf8_error_returns_err_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("secret");
        std::fs::write(&path, b"0123456789abcdef\xff\xfe").unwrap();
        match read_secret_via_pinned_handle(&path, false) {
            Err(PinnedSecretError::Host(err)) => {
                let msg = err.to_string();
                assert!(msg.contains("not valid UTF-8"), "{msg}");
                assert!(!msg.contains("0123456789abcdef"), "{msg}");
            }
            Err(_) => panic!("expected Host error"),
            Ok(_) => panic!("expected invalid UTF-8 rejection"),
        }
    }

    #[test]
    fn roundtrip_and_malformed_secret() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("secret");
        let s1 = ServiceSecret::load_or_create(&path, false).unwrap();
        let s2 = ServiceSecret::load_or_create(&path, false).unwrap();
        assert_eq!(s1.as_str(), s2.as_str());
        assert_eq!(s1.as_str().len(), 64);
        std::fs::write(&path, b"bad-secret").unwrap();
        assert!(ServiceSecret::load_or_create(&path, false).is_err());
    }
}
