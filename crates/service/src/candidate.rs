//! Service semantic candidate compilation: TUN/DNS defaults and forced fields, protected provider
//! cache path rewriting, unsupported file/listener semantics rejection, and host-only injection of
//! loopback `external-controller` and the service-owned mihomo secret (design §10.4, §11).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use core_manager::merge::{
    MAX_FINAL_YAML_BYTES, MAX_SEMANTIC_CANDIDATE_BYTES, deep_merge, inject_host_runtime,
    parse_yaml_mapping, validate_static_config,
};
use core_manager::subscription::{ParseLimits, check_value_bounds};
use serde_norway::{Mapping, Value};
use service_ipc::{CoreSettingsSnapshot, ServiceError, ServiceErrorCode, sha256_hex};

pub const TUN_DEFAULT_YAML: &str = r#"tun:
  enable: true
  stack: mixed
  device: gpui-proxy-tun
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - any:53
  strict-route: false
"#;

pub const DNS_DEFAULT_YAML: &str = r#"dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - '*.lan'
    - '*.local'
    - localhost.ptlogin2.qq.com
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
"#;

const INLINE_PEM_KEYS: [&str; 4] = [
    "certificate",
    "private-key",
    "client-certificate",
    "client-private-key",
];
const MAX_INLINE_PEM_BYTES: usize = 256 * 1024;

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

pub fn canonical_provider_cache_hash(provider: &Mapping) -> Result<String, ServiceError> {
    let mut sorted = BTreeMap::new();
    for (k, v) in provider {
        let key = k
            .as_str()
            .ok_or_else(|| invalid("provider mapping keys must be strings"))?;
        if key != "path" {
            sorted.insert(key.to_string(), v.clone());
        }
    }
    let mut map = Mapping::new();
    for (k, v) in sorted {
        map.insert(Value::String(k), v);
    }
    let mut out = String::new();
    write_canonical_value(&Value::Mapping(map), &mut out)?;
    Ok(sha256_hex(out.as_bytes()))
}

fn write_canonical_value(value: &Value, out: &mut String) -> Result<(), ServiceError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let json_num: serde_json::Number = serde_json::to_value(n)
                .ok()
                .and_then(|v| v.as_number().cloned())
                .ok_or_else(|| invalid("provider contains non-JSON number"))?;
            out.push_str(&json_num.to_string());
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).map_err(|_| invalid("string encode failed"))?);
        }
        Value::Sequence(seq) => {
            out.push('[');
            for (idx, item) in seq.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
        }
        Value::Mapping(map) => {
            let mut entries = Vec::with_capacity(map.len());
            for (k, v) in map {
                let key = k
                    .as_str()
                    .ok_or_else(|| invalid("provider mapping keys must be strings"))?;
                entries.push((key.to_string(), v));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).map_err(|_| invalid("key encode failed"))?);
                out.push(':');
                write_canonical_value(v, out)?;
            }
            out.push('}');
        }
        _ => return Err(invalid("unsupported YAML value in provider config")),
    }
    Ok(())
}

fn invalid(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidRequest, msg)
}

fn invalid_path(msg: impl AsRef<str>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidPath, msg)
}

fn map_config_err(err: core_manager::ConfigError) -> ServiceError {
    invalid(format!("candidate validation failed: {err}"))
}

fn map_parse_err(err: core_manager::ParseError) -> ServiceError {
    invalid(format!("candidate validation failed: {err}"))
}

fn reject_non_inline_certs(item: &Mapping, context: &str) -> Result<(), ServiceError> {
    for key in INLINE_PEM_KEYS {
        if let Some(v) = item.get(Value::String(key.to_string())) {
            if v.is_null() {
                continue;
            }
            let ok = v
                .as_str()
                .map(|s| s.len() <= MAX_INLINE_PEM_BYTES && s.contains("-----BEGIN"))
                .unwrap_or(false);
            if !ok {
                return Err(invalid(format!(
                    "{key} in {context} must be inline PEM content in service mode; file paths are unsupported"
                )));
            }
        }
    }
    if let Some(plugin) = item.get(Value::String("plugin".to_string()))
        && !plugin.is_null()
    {
        return Err(invalid(format!(
            "external plugin executables in {context} are not supported in service mode"
        )));
    }
    Ok(())
}

fn validate_no_arbitrary_listeners(
    root: &Mapping,
    dns_map: Option<&Mapping>,
) -> Result<(), ServiceError> {
    if let Some(listeners) = root.get(Value::String("listeners".to_string()))
        && !listeners.is_null()
    {
        return Err(invalid(
            "top-level listeners are not supported in service mode",
        ));
    }
    if let Some(script) = root.get(Value::String("script".to_string()))
        && !script.is_null()
    {
        return Err(invalid(
            "top-level script file semantics are not supported in service mode",
        ));
    }
    if let Some(dns) = dns_map
        && let Some(listen) = dns.get(Value::String("listen".to_string()))
        && !listen.is_null()
        && listen.as_str().is_none_or(|s| !s.trim().is_empty())
    {
        return Err(invalid("dns.listen is not supported in service mode"));
    }
    Ok(())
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

    for key in [
        "external-controller",
        "external-controller-unix",
        "external-controller-pipe",
        "secret",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "listeners",
        "script",
    ] {
        map.remove(Value::String(key.to_string()));
    }
    map.insert(Value::String("port".into()), Value::Number(0.into()));
    map.insert(Value::String("socks-port".into()), Value::Number(0.into()));
    map.insert(Value::String("redir-port".into()), Value::Number(0.into()));
    map.insert(Value::String("tproxy-port".into()), Value::Number(0.into()));
    map.insert(
        Value::String("external-ui".into()),
        Value::String(String::new()),
    );
    map.insert(
        Value::String("mixed-port".into()),
        Value::Number(u64::from(actual_mixed_port).into()),
    );
    map.insert(
        Value::String("allow-lan".into()),
        Value::Bool(snapshot.allow_lan),
    );
    map.insert(
        Value::String("bind-address".into()),
        Value::String(if snapshot.allow_lan { "*" } else { "127.0.0.1" }.to_string()),
    );
    map.insert(
        Value::String("mode".into()),
        Value::String(snapshot.mode.clone()),
    );
    map.insert(
        Value::String("log-level".into()),
        Value::String(snapshot.log_level.clone()),
    );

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

            let hash = canonical_provider_cache_hash(prov_map)?;
            let profile_dir = providers_root.join(&profile_seg);
            let cache_path = profile_dir.join(format!("{hash}.dat"));
            if !cache_path.starts_with(providers_root) {
                return Err(invalid_path(
                    "rewritten provider path escaped providers root",
                ));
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

    let tun_defaults_doc: Value =
        serde_norway::from_str(TUN_DEFAULT_YAML).map_err(|_| invalid("invalid tun defaults"))?;
    let tun_defaults = tun_defaults_doc
        .get("tun")
        .cloned()
        .ok_or_else(|| invalid("invalid tun default body"))?;
    let incoming_tun = match map.get(Value::String("tun".to_string())) {
        None | Some(Value::Null) => Value::Mapping(Mapping::new()),
        Some(Value::Mapping(m)) => Value::Mapping(m.clone()),
        Some(_) => return Err(invalid("tun must be a mapping")),
    };
    let mut tun_merged = deep_merge(&tun_defaults, &incoming_tun)
        .as_mapping()
        .cloned()
        .ok_or_else(|| invalid("merged tun must be a mapping"))?;
    tun_merged.insert(Value::String("enable".to_string()), Value::Bool(force_tun));
    if tun_merged
        .get(Value::String("stack".to_string()))
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty())
    {
        tun_merged.insert(
            Value::String("stack".to_string()),
            Value::String("mixed".to_string()),
        );
    }
    let hijack_empty = tun_merged
        .get(Value::String("dns-hijack".to_string()))
        .and_then(Value::as_sequence)
        .map(|s| s.is_empty())
        .unwrap_or(true);
    if hijack_empty {
        tun_merged.insert(
            Value::String("dns-hijack".to_string()),
            serde_norway::from_str::<Value>("['any:53']")
                .map_err(|_| invalid("default dns-hijack"))?,
        );
    }
    map.insert(Value::String("tun".to_string()), Value::Mapping(tun_merged));

    let dns_defaults_doc: Value =
        serde_norway::from_str(DNS_DEFAULT_YAML).map_err(|_| invalid("invalid dns defaults"))?;
    let dns_defaults = dns_defaults_doc
        .get("dns")
        .cloned()
        .ok_or_else(|| invalid("invalid dns default body"))?;
    let dns_merged = deep_merge(
        &dns_defaults,
        &dns_existing
            .map(Value::Mapping)
            .unwrap_or_else(|| Value::Mapping(Mapping::new())),
    )
    .as_mapping()
    .cloned()
    .ok_or_else(|| invalid("merged dns must be a mapping"))?;
    let mut dns_map = dns_merged;
    dns_map.insert(Value::String("enable".to_string()), Value::Bool(true));
    map.insert(Value::String("dns".to_string()), Value::Mapping(dns_map));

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
