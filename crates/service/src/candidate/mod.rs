//! Service semantic candidate compilation: TUN/DNS defaults and forced fields, protected provider
//! cache path rewriting, unsupported file/listener semantics rejection, and host-only injection of
//! loopback `external-controller` and the service-owned mihomo secret (design §10.4, §11).

mod defaults;
mod sanitize;
#[cfg(test)]
mod tests;

use core_manager::download::{is_blocked_domain_name, is_blocked_ip};
use core_manager::merge::{
    MAX_FINAL_YAML_BYTES, MAX_SEMANTIC_CANDIDATE_BYTES, inject_host_runtime, parse_yaml_mapping,
    sanitize_dangerous_config_fields, validate_static_config,
};
use core_manager::subscription::{ParseLimits, check_value_bounds};
use serde_norway::{Mapping, Value};
use service_ipc::{CoreSettingsSnapshot, ServiceError, ServiceErrorCode, sha256_hex};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use url::{Host, Url};

pub use defaults::{DNS_DEFAULT_YAML, TUN_DEFAULT_YAML, canonical_provider_cache_hash};
use defaults::{apply_forced_fields, apply_tun_dns_defaults};
use sanitize::{
    reject_non_inline_certs, validate_http_provider_url, validate_no_arbitrary_listeners,
    validate_proxy_provider_payload,
};

pub struct CompiledCandidate {
    pub semantic_yaml: String,
    pub final_yaml: Vec<u8>,
    pub provider_cache_paths: Vec<PathBuf>,
}

impl std::fmt::Debug for CompiledCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledCandidate")
            .field("semantic_yaml_bytes", &self.semantic_yaml.len())
            .field("final_yaml_bytes", &self.final_yaml.len())
            .field(
                "provider_cache_path_count",
                &self.provider_cache_paths.len(),
            )
            .finish()
    }
}

pub struct CandidateCompileInput<'a> {
    pub input_yaml: &'a str,
    pub profile_id: Option<&'a str>,
    pub snapshot: &'a CoreSettingsSnapshot,
    pub providers_root: &'a Path,
    pub secret: &'a str,
    pub actual_controller_port: u16,
    pub actual_mixed_port: u16,
    pub force_tun: bool,
}

pub(super) fn invalid(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidRequest, msg)
}

pub(super) fn invalid_path(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidPath, msg)
}

pub(super) fn map_config_err(err: core_manager::ConfigError) -> ServiceError {
    invalid(format!("candidate validation failed: {err}"))
}

pub(super) fn map_parse_err(err: core_manager::ParseError) -> ServiceError {
    invalid(format!("candidate validation failed: {err}"))
}

pub fn compile_service_candidate(
    req: &CandidateCompileInput<'_>,
) -> Result<CompiledCandidate, ServiceError> {
    let input_yaml = req.input_yaml;
    let profile_id = req.profile_id;
    let snapshot = req.snapshot;
    let providers_root = req.providers_root;
    let secret = req.secret;
    let actual_controller_port = req.actual_controller_port;
    let actual_mixed_port = req.actual_mixed_port;
    let force_tun = req.force_tun;
    snapshot.validate()?;
    service_ipc::types::validate_semantic_yaml(input_yaml)?;
    if actual_controller_port < 1024 || actual_mixed_port < 1024 {
        return Err(invalid("controller and mixed ports must be >= 1024"));
    }
    let profile_seg = match profile_id {
        Some(pid) => {
            service_ipc::types::validate_id_string(pid, "profile_id")?;
            pid.to_string()
        }
        None => "default".to_string(),
    };
    if !providers_root.is_absolute() {
        return Err(invalid_path("providers root must be absolute"));
    }
    if providers_root.exists() {
        gpui_proxy_platform::privilege::verify_no_reparse_points(providers_root)
            .map_err(|e| invalid_path(format!("providers root reparse check: {e}")))?;
    }
    std::fs::create_dir_all(providers_root)
        .map_err(|_| invalid("failed to create providers root directory"))?;
    gpui_proxy_platform::privilege::verify_no_reparse_points(providers_root)
        .map_err(|e| invalid_path(format!("providers root reparse check: {e}")))?;

    let parsed = parse_yaml_mapping(input_yaml, "semantic", &ParseLimits::default())
        .map_err(map_config_err)?;
    let mut map = parsed
        .as_mapping()
        .cloned()
        .ok_or_else(|| invalid("semantic_yaml root must be a mapping"))?;

    let dns_existing = match map.get(Value::String("dns".to_string())) {
        None | Some(Value::Null) => None,
        Some(Value::Mapping(m)) => Some(m.clone()),
        Some(_) => return Err(invalid("dns must be a mapping")),
    };
    validate_no_arbitrary_listeners(&map, dns_existing.as_ref())?;
    reject_non_inline_certs(&map, "root")?;

    apply_forced_fields(&mut map, snapshot, actual_mixed_port);

    if let Some(proxies) = map.get(Value::String("proxies".to_string())) {
        let seq = proxies
            .as_sequence()
            .ok_or_else(|| invalid("proxies must be a sequence"))?;
        for item in seq {
            let item_map = item
                .as_mapping()
                .ok_or_else(|| invalid("each proxy entry must be a mapping"))?;
            reject_non_inline_certs(item_map, "proxies")?;
        }
    }

    let mut provider_cache_paths = Vec::new();
    for section in ["proxy-providers", "rule-providers"] {
        let section_key = Value::String(section.to_string());
        let Some(value) = map.get(&section_key).cloned() else {
            continue;
        };
        if value.is_null() {
            map.remove(&section_key);
            continue;
        }
        let section_map = value
            .as_mapping()
            .ok_or_else(|| invalid(format!("{section} must be a mapping")))?;
        let mut rewritten = Mapping::new();
        for (name_key, prov_val) in section_map {
            if name_key.as_str().is_none() {
                return Err(invalid(format!("{section} provider names must be strings")));
            }
            let prov_map = prov_val
                .as_mapping()
                .ok_or_else(|| invalid(format!("each {section} entry must be a mapping")))?;
            if let Some(p) = prov_map.get(Value::String("path".to_string()))
                && !p.is_string()
                && !p.is_null()
            {
                return Err(invalid_path(format!(
                    "{section} provider path must be a string when supplied"
                )));
            }
            if let Some(override_val) = prov_map.get(Value::String("override".to_string())) {
                let override_map = override_val.as_mapping().ok_or_else(|| {
                    invalid(format!("{section} provider override must be a mapping"))
                })?;
                reject_non_inline_certs(override_map, "provider override")?;
            }
            reject_non_inline_certs(prov_map, section)?;
            validate_http_provider_url(prov_map, section)?;
            if section == "proxy-providers" {
                validate_proxy_provider_payload(prov_map)?;
            }

            let hash = canonical_provider_cache_hash(prov_map)?;
            let profile_dir = providers_root.join(&profile_seg);
            let cache_path = profile_dir.join(format!("{hash}.dat"));
            if !cache_path.starts_with(providers_root) {
                return Err(invalid_path(
                    "rewritten provider path escaped providers root",
                ));
            }
            if profile_dir.exists() {
                gpui_proxy_platform::privilege::verify_no_reparse_points(&profile_dir).map_err(
                    |e| invalid_path(format!("provider profile directory reparse check: {e}")),
                )?;
            }
            std::fs::create_dir_all(&profile_dir)
                .map_err(|_| invalid("failed to create protected provider cache directory"))?;
            gpui_proxy_platform::privilege::verify_no_reparse_points(&profile_dir).map_err(
                |e| invalid_path(format!("provider profile directory reparse check: {e}")),
            )?;
            provider_cache_paths.push(cache_path.clone());

            let path_str = cache_path.to_string_lossy().replace('\\', "/");
            let mut new_prov = prov_map.clone();
            new_prov.insert(Value::String("path".to_string()), Value::String(path_str));
            rewritten.insert(name_key.clone(), Value::Mapping(new_prov));
        }
        map.insert(section_key, Value::Mapping(rewritten));
    }

    apply_tun_dns_defaults(&mut map, dns_existing, force_tun, snapshot)?;

    let value = Value::Mapping(map);
    validate_static_config(&value).map_err(map_config_err)?;
    check_value_bounds(&value, 64, 200_000).map_err(map_parse_err)?;
    let semantic_yaml = serde_norway::to_string(&value)
        .map_err(|_| invalid("failed to serialize semantic candidate"))?;
    if semantic_yaml.len() > MAX_SEMANTIC_CANDIDATE_BYTES {
        return Err(ServiceError::new(
            ServiceErrorCode::SemanticYamlTooLarge,
            "compiled semantic candidate exceeds 5 MiB limit",
        ));
    }
    let final_yaml = inject_host_runtime(&semantic_yaml, actual_controller_port, secret)
        .map_err(map_config_err)?;
    if final_yaml.len() > MAX_FINAL_YAML_BYTES {
        return Err(invalid("compiled final YAML exceeds size limit"));
    }
    Ok(CompiledCandidate {
        semantic_yaml,
        final_yaml,
        provider_cache_paths,
    })
}
