use std::path::{Path, PathBuf};

use gpui_proxy_platform::privilege::{
    AclTarget, ProtectedAclPolicy, ProtectedRootKind, ServiceBinaryKind, ServicePaths,
    evaluate_protected_acl, is_user_writable_location, is_valid_sha256_hex, open_pinned_file,
    paths_lexically_equal, read_file_handle_acl, validate_absolute_disk_path,
    validate_ancestor_chain_by_handle, validate_service_binary, verify_no_reparse_points,
    verify_sha256_hex,
};
use windows_sys::Win32::Foundation::GENERIC_READ;

use crate::config::{HostOptions, service_runtime_acl_policy};
use crate::error::HostError;

impl HostOptions {
    /// Runtime core binary verification applied at host open and immediately before every spawn.
    ///
    /// Unlike the initial config-only check, protected mode (`enforce_protected_acl`) never skips
    /// binary ancestor ACL validation when `core_sha256` is absent or differs from discovery: a
    /// missing/invalid pin is a hard fail-closed error, and ancestor ACLs are always validated.
    pub fn verify_runtime_core_boundary(&self) -> Result<(), HostError> {
        if !self.enforce_binary_boundary && !self.enforce_protected_acl {
            if let Some(hash) = self.expected_core_sha256.as_deref() {
                if !is_valid_sha256_hex(hash) {
                    return Err(HostError::CoreBoundary(
                        "expected_core_sha256 must be 64 hex characters".to_string(),
                    ));
                }
                self.verify_core_hash()?;
            }
            return Ok(());
        }

        let protected_pin = if self.enforce_protected_acl {
            Some(
                self.expected_core_sha256
                    .as_deref()
                    .filter(|h| is_valid_sha256_hex(h))
                    .ok_or_else(|| {
                        HostError::CoreBoundary(
                            "core_sha256 is not configured in protected mode; refusing unpinned core launch"
                                .to_string(),
                        )
                    })?,
            )
        } else {
            None
        };

        if !self.core_exe.exists() {
            return Err(HostError::CoreBoundary(format!(
                "core executable not found: {}",
                self.core_exe.display()
            )));
        }
        validate_absolute_disk_path(&self.core_exe)
            .map_err(|e| HostError::CoreBoundary(format!("core path invalid: {e}")))?;
        verify_no_reparse_points(&self.core_exe)
            .map_err(|e| HostError::CoreBoundary(format!("core reparse check: {e}")))?;
        if is_user_writable_location(&self.core_exe) {
            return Err(HostError::CoreBoundary(
                "core executable is in a user-writable location".to_string(),
            ));
        }

        if !self.enforce_protected_acl {
            if let Some(hash) = self.expected_core_sha256.as_deref() {
                if !is_valid_sha256_hex(hash) {
                    return Err(HostError::CoreBoundary(
                        "expected_core_sha256 must be 64 hex characters".to_string(),
                    ));
                }
                self.verify_core_hash()?;
            }
            return Ok(());
        }

        let Some(hash) = protected_pin else {
            return Err(HostError::CoreBoundary(
                "protected core_sha256 pin missing after validation".to_string(),
            ));
        };

        if let Ok(sp) = ServicePaths::discover()
            && paths_lexically_equal(&self.core_exe, &sp.core_exe)
        {
            validate_service_binary(
                &sp,
                ServiceBinaryKind::CoreExecutable,
                &self.core_exe,
                hash,
            )
            .map_err(|e| HostError::CoreBoundary(format!("pinned core binary validation: {e}")))?;
            return Ok(());
        }

        verify_core_ancestor_acls(&self.core_exe)?;

        let pinned = open_pinned_file(&self.core_exe, GENERIC_READ)
            .map_err(|e| HostError::CoreBoundary(format!("pin core binary: {e}")))?;
        // SAFETY: pinned handle is a valid open file handle with READ_CONTROL access.
        let snapshot = unsafe { read_file_handle_acl(pinned.handle()) }
            .map_err(|e| HostError::CoreBoundary(format!("core handle ACL read: {e}")))?;
        evaluate_protected_acl(&snapshot, service_runtime_acl_policy(), AclTarget::File)
            .map_err(|e| HostError::CoreBoundary(format!("core ACL policy: {e}")))?;
        drop(pinned);

        verify_sha256_hex(&self.core_exe, hash)
            .map_err(|e| HostError::CoreBoundary(format!("core SHA-256 mismatch: {e}")))?;
        verify_no_reparse_points(&self.core_exe)
            .map_err(|e| HostError::CoreBoundary(format!("post-hash reparse check: {e}")))?;
        Ok(())
    }
}

/// Validates every ancestor directory of the protected binary from drive root through its parent
/// using pinned handles: OS-root policy at/above ProgramFiles, strict policy below.
pub fn verify_core_ancestor_acls(core_exe: &Path) -> Result<(), HostError> {
    let parent = core_exe.parent().ok_or_else(|| {
        HostError::CoreBoundary("core executable has no parent directory".to_string())
    })?;
    let pf_root = program_files_root_for(core_exe);
    validate_ancestor_chain_by_handle(
        parent,
        &pf_root,
        ProtectedRootKind::ProgramFiles,
        ProtectedAclPolicy::default(),
    )
    .map_err(|e| HostError::CoreBoundary(format!("core pinned ancestor chain ACL: {e}")))
}

fn program_files_root_for(core_exe: &Path) -> PathBuf {
    if let Ok(sp) = ServicePaths::discover()
        && is_under(&sp.program_files_root, core_exe)
    {
        return sp.program_files_root;
    }
    let raw = core_exe.to_string_lossy().replace('/', "\\");
    if raw.len() >= 3 {
        PathBuf::from(&raw[..3])
    } else {
        PathBuf::from(r"C:\")
    }
}

fn is_under(root: &Path, path: &Path) -> bool {
    let r = root.to_string_lossy().replace('/', "\\");
    let p = path.to_string_lossy().replace('/', "\\");
    let r_trim = r.trim_end_matches('\\');
    let prefix = format!("{r_trim}\\");
    p.len() > prefix.len()
        && p[..prefix.len()].eq_ignore_ascii_case(&prefix)
        && p.get(..3)
            .unwrap_or_default()
            .eq_ignore_ascii_case(&r[..r.len().min(3)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_proxy_platform::privilege::{
        ADMINISTRATORS_SID, AceEntry, AclSnapshot, SYSTEM_SID, ancestor_paths_through,
        evaluate_ancestor_chain,
    };

    #[test]
    fn missing_core_sha256_fails_closed_in_protected_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let core = tmp.path().join("mihomo.exe");
        std::fs::write(&core, b"not a real binary").unwrap();
        let opts = HostOptions::for_testing(
            tmp.path().join("data"),
            &core,
            r"\\.\pipe\test-pin",
            "S-1-5-18",
        )
        .with_expected_core_sha256(None);
        assert!(opts.verify_runtime_core_boundary().is_ok());
        let opts = opts
            .with_enforce_binary_boundary(true)
            .with_enforce_acl(true);
        let err = opts.verify_runtime_core_boundary().unwrap_err().to_string();
        assert!(err.contains("core_sha256 is not configured"), "{err}");
    }

    #[test]
    fn ancestor_chain_policy_rejects_untrusted_writer_even_when_hash_present() {
        let pf = PathBuf::from(r"C:\Program Files");
        let install = PathBuf::from(r"C:\Program Files\gpui-proxy\service");
        let mut chain = Vec::new();
        for dir in ancestor_paths_through(&install).unwrap() {
            chain.push((
                dir,
                AclSnapshot {
                    owner_sid: Some(SYSTEM_SID.to_string()),
                    dacl_present: true,
                    dacl_protected: true,
                    dacl_defaulted: false,
                    entries: vec![
                        AceEntry::allowed(SYSTEM_SID, 0x001F_FFFF),
                        AceEntry::allowed(ADMINISTRATORS_SID, 0x001F_FFFF),
                    ],
                },
            ));
        }
        assert!(evaluate_ancestor_chain(&chain, &pf).is_ok());
        let attacker = "S-1-5-21-1000-2000-3000-1001";
        chain[2]
            .1
            .entries
            .push(AceEntry::allowed(attacker, 0x0000_0002));
        assert!(evaluate_ancestor_chain(&chain, &pf).is_err());
    }
}
