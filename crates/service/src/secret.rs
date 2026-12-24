use std::fmt;
use std::io::Read;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use gpui_proxy_platform::privilege::{
    AclTarget, evaluate_protected_acl, paths_lexically_equal, read_file_handle_acl,
};
use rand::RngCore;
use rand::rngs::OsRng;
use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, GetFinalPathNameByHandleW, OPEN_EXISTING, VOLUME_NAME_DOS,
};

use crate::config::service_runtime_acl_policy;
use crate::error::HostError;

const MAX_SECRET_FILE_BYTES: u64 = 4096;

pub struct ServiceSecret(String);

impl ServiceSecret {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(hex_lower(&bytes))
    }

    pub fn load_or_create(path: &Path, apply_acl: bool) -> Result<Self, HostError> {
        match read_secret_via_pinned_handle(path, apply_acl) {
            Ok(raw) => {
                return parse_secret_hex(
                    &raw,
                    "protected service secret file is malformed; refusing to rotate silently",
                );
            }
            Err(PinnedSecretError::NotFound) => {}
            Err(PinnedSecretError::Host(err)) => return Err(err),
        }

        let secret = Self::generate();
        let tmp = path.with_file_name(format!(".secret.{}.tmp", uuid::Uuid::new_v4().simple()));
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
        if apply_acl && let Err(e) = apply_secret_dacl(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }

        match move_file_replace(&tmp, path) {
            Ok(()) => {
                if apply_acl {
                    // Confirm ACL and reparse on the persisted object through one pinned handle.
                    read_secret_via_pinned_handle(path, true).map_err(pinned_err_to_host)?;
                }
                Ok(secret)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                // Another instance won creation; re-validate ACL/reparse on pinned handle before reading.
                let raw =
                    read_secret_via_pinned_handle(path, apply_acl).map_err(|err| match err {
                        PinnedSecretError::NotFound => HostError::ProtectedPath {
                            path: path.to_path_buf(),
                            detail: format!("persist secret ({e}) and winner vanished"),
                        },
                        PinnedSecretError::Host(h) => h,
                    })?;
                parse_secret_hex(&raw, "raced secret file malformed")
            }
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

enum PinnedSecretError {
    NotFound,
    Host(HostError),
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
) -> Result<String, PinnedSecretError> {
    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        );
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

        let check_result = (|| {
            let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if GetFileInformationByHandle(handle, &mut info) == 0 {
                return Err("GetFileInformationByHandle failed".to_string());
            }
            if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err("secret file is a reparse point".to_string());
            }
            if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                return Err("secret path is a directory".to_string());
            }
            if enforce_acl {
                let snapshot = read_file_handle_acl(handle)
                    .map_err(|e| format!("read secret handle ACL failed: {e}"))?;
                evaluate_protected_acl(&snapshot, service_runtime_acl_policy(), AclTarget::File)
                    .map_err(|e| format!("secret handle ACL policy rejected: {e}"))?;
            }
            let mut buf = vec![0u16; 1024];
            let len = GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                VOLUME_NAME_DOS,
            );
            if len == 0 || len as usize >= buf.len() {
                return Err("GetFinalPathNameByHandleW failed".to_string());
            }
            let resolved = String::from_utf16_lossy(&buf[..len as usize]);
            let resolved_clean = resolved.strip_prefix(r"\\?\").unwrap_or(&resolved);
            if !paths_lexically_equal(Path::new(resolved_clean), path) {
                return Err(format!(
                    "secret final handle path mismatch: resolved {resolved_clean}"
                ));
            }
            Ok(())
        })();

        if let Err(detail) = check_result {
            CloseHandle(handle);
            return Err(PinnedSecretError::Host(HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail,
            }));
        }

        // Transfer handle ownership to File so it is closed exactly once after reading.
        let file = std::fs::File::from_raw_handle(handle);
        let mut raw = String::new();
        file.take(MAX_SECRET_FILE_BYTES)
            .read_to_string(&mut raw)
            .map_err(|e| {
                PinnedSecretError::Host(HostError::ProtectedPath {
                    path: path.to_path_buf(),
                    detail: format!("read secret from verified handle: {e}"),
                })
            })?;
        Ok(raw)
    }
}

fn move_file_replace(src: &Path, dst: &Path) -> Result<(), HostError> {
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let src_w: Vec<u16> = src
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = dst
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(HostError::ProtectedPath {
            path: PathBuf::from(dst),
            detail: format!(
                "atomic secret persist failed: {}",
                std::io::Error::last_os_error()
            ),
        })
    } else {
        Ok(())
    }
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
    gpui_proxy_platform::privilege::apply_protected_dacl(
        path,
        windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT,
        &gpui_proxy_platform::privilege::service_runtime_dacl_sddl(),
    )
    .map_err(|e| HostError::Acl(format!("apply secret DACL: {e}")))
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
