use crate::*;

#[derive(Debug, Deserialize)]
pub struct ManifestFileEntry {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Deserialize)]
pub struct ServiceManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "serviceVersion")]
    pub service_version: String,
    #[serde(rename = "pinnedCoreSha256", default)]
    pub pinned_core_sha256: Option<String>,
    pub files: HashMap<String, ManifestFileEntry>,
}

pub struct ResolvedPayload {
    pub service_src: PathBuf,
    pub core_src: PathBuf,
    pub service_sha256: String,
    pub core_sha256: String,
    pub service_size: u64,
    pub core_size: u64,
    pub service_version: String,
}

pub fn file_sha_and_size(path: &Path) -> Result<(String, u64), String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    verify_no_reparse_points(path).map_err(|e| format!("reparse check {}: {e}", path.display()))?;
    let hash = sha256_file(path).map_err(|e| format!("sha256 {}: {e}", path.display()))?;
    Ok((hash.to_ascii_lowercase(), meta.len()))
}

pub fn assert_hash_and_size(
    path: &Path,
    expected_sha: &str,
    expected_size: u64,
) -> Result<(), String> {
    let (actual, size) = file_sha_and_size(path)?;
    if size != expected_size {
        return Err(format!(
            "size mismatch for {}: expected {expected_size}, got {size}",
            path.display()
        ));
    }
    if !actual.eq_ignore_ascii_case(expected_sha) {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {expected_sha}, got {actual}",
            path.display()
        ));
    }
    Ok(())
}

pub fn resolve_payload(
    opts: &SetupOptions,
    ctx: &SetupContext<'_>,
) -> Result<ResolvedPayload, String> {
    let mut payload_dirs = Vec::new();
    if let Some(pd) = &opts.payload_dir {
        payload_dirs.push(pd.clone());
    }
    payload_dirs.push(ctx.exe_dir.clone());

    let manifest_path = if let Some(mp) = &opts.manifest_path {
        Some(mp.clone())
    } else {
        payload_dirs
            .iter()
            .map(|d| d.join("service-manifest.json"))
            .find(|p| p.is_file())
    };

    let mut service_candidates = Vec::new();
    for d in &payload_dirs {
        service_candidates.push(d.join("gpui-proxy-service.exe"));
    }
    service_candidates.dedup();
    let service_src = service_candidates
        .iter()
        .find(|p| p.is_file())
        .cloned()
        .ok_or_else(|| {
            format!(
                "gpui-proxy-service.exe not found in payload candidates: {:?}",
                payload_dirs
            )
        })?;

    let mut core_candidates = Vec::new();
    for d in &payload_dirs {
        core_candidates.push(d.join("mihomo.exe"));
    }
    if let Some(csd) = &opts.core_source_dir {
        core_candidates.push(csd.join("mihomo.exe"));
        if let Some(parent) = csd.parent() {
            core_candidates.push(parent.join("mihomo.exe"));
        }
    }
    for d in &payload_dirs {
        core_candidates.push(d.join("resources").join("core").join("mihomo.exe"));
    }
    if let Some(parent) = ctx.exe_dir.parent() {
        core_candidates.push(parent.join("resources").join("core").join("mihomo.exe"));
    }
    core_candidates.dedup();

    if let Some(mpath) = manifest_path {
        if !mpath.is_file() {
            return Err(format!("service manifest not found: {}", mpath.display()));
        }
        let bytes =
            fs::read(&mpath).map_err(|e| format!("read manifest {}: {e}", mpath.display()))?;
        let m: ServiceManifest = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse service manifest failed: {e}"))?;
        if m.schema_version != 1 {
            return Err(format!(
                "unsupported service manifest schemaVersion {}",
                m.schema_version
            ));
        }
        if m.service_version.trim().is_empty() {
            return Err("manifest serviceVersion is empty".to_string());
        }
        let svc_entry = m
            .files
            .get("gpui-proxy-service.exe")
            .ok_or_else(|| "manifest files missing gpui-proxy-service.exe".to_string())?;
        let core_entry = m
            .files
            .get("mihomo.exe")
            .ok_or_else(|| "manifest files missing mihomo.exe".to_string())?;
        let svc_sha = svc_entry.sha256.to_ascii_lowercase();
        let core_sha = core_entry.sha256.to_ascii_lowercase();
        if !is_valid_sha256_hex(&svc_sha) || !is_valid_sha256_hex(&core_sha) {
            return Err("manifest binary sha256 format invalid".to_string());
        }
        if let Some(pin) = m.pinned_core_sha256.as_deref()
            && pin.to_ascii_lowercase() != core_sha
        {
            return Err("manifest mihomo.exe sha256 differs from pinnedCoreSha256".to_string());
        }
        if svc_entry.size == 0 || core_entry.size == 0 {
            return Err("manifest binary sizes must be positive".to_string());
        }

        assert_hash_and_size(&service_src, &svc_sha, svc_entry.size)?;
        let mut core_notes = Vec::new();
        let mut core_src = None;
        for cand in &core_candidates {
            if !cand.is_file() {
                continue;
            }
            match assert_hash_and_size(cand, &core_sha, core_entry.size) {
                Ok(()) => {
                    core_src = Some(cand.clone());
                    break;
                }
                Err(e) => core_notes.push(format!("{}: {e}", cand.display())),
            }
        }
        let core_src = core_src.ok_or_else(|| {
            format!(
                "no verified mihomo.exe matching manifest found ({})",
                core_notes.join("; ")
            )
        })?;
        Ok(ResolvedPayload {
            service_src,
            core_src,
            service_sha256: svc_sha,
            core_sha256: core_sha,
            service_size: svc_entry.size,
            core_size: core_entry.size,
            service_version: m.service_version,
        })
    } else {
        let (svc_sha, svc_size) = file_sha_and_size(&service_src)?;
        let core_src = core_candidates
            .into_iter()
            .find(|p| p.is_file())
            .ok_or_else(|| "mihomo.exe not found in payload/core-source candidates".to_string())?;
        let (core_sha, core_size) = file_sha_and_size(&core_src)?;
        Ok(ResolvedPayload {
            service_src,
            core_src,
            service_sha256: svc_sha,
            core_sha256: core_sha,
            service_size: svc_size,
            core_size,
            service_version: env!("CARGO_PKG_VERSION").to_string(),
        })
    }
}
