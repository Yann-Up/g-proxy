use std::fmt;
use std::path::Path;

use rand::RngCore;
use rand::rngs::OsRng;

use crate::error::HostError;

pub struct ServiceSecret(String);

impl ServiceSecret {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(hex_lower(&bytes))
    }

    pub fn load_or_create(path: &Path, apply_acl: bool) -> Result<Self, HostError> {
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                let trimmed = raw.trim();
                if is_valid_secret_hex(trimmed) {
                    Ok(Self(trimmed.to_ascii_lowercase()))
                } else {
                    Err(HostError::State(
                        "protected service secret file is malformed; refusing to rotate silently"
                            .to_string(),
                    ))
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let secret = Self::generate();
                let tmp =
                    path.with_file_name(format!(".secret.{}.tmp", uuid::Uuid::new_v4().simple()));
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
                    let _ = apply_secret_dacl(&tmp);
                }
                match std::fs::rename(&tmp, path) {
                    Ok(()) => {
                        if apply_acl {
                            apply_secret_dacl(path)?;
                        }
                        Ok(secret)
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp);
                        // Another instance may have created it first; re-read the winner.
                        let existing = std::fs::read_to_string(path).map_err(|re| {
                            HostError::ProtectedPath {
                                path: path.to_path_buf(),
                                detail: format!("persist secret ({e}) and reload ({re})"),
                            }
                        })?;
                        let trimmed = existing.trim();
                        if is_valid_secret_hex(trimmed) {
                            Ok(Self(trimmed.to_ascii_lowercase()))
                        } else {
                            Err(HostError::State("raced secret file malformed".to_string()))
                        }
                    }
                }
            }
            Err(e) => Err(HostError::ProtectedPath {
                path: path.to_path_buf(),
                detail: format!("read secret: {e}"),
            }),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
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
