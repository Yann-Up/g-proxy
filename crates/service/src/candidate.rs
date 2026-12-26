//! Service semantic candidate compilation: TUN/DNS defaults and forced fields, protected provider
//! cache path rewriting, unsupported file/listener semantics rejection, and host-only injection of
//! loopback `external-controller` and the service-owned mihomo secret (design §10.4, §11).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use core_manager::download::{is_blocked_domain_name, is_blocked_ip};
use core_manager::merge::{
    MAX_FINAL_YAML_BYTES, MAX_SEMANTIC_CANDIDATE_BYTES, deep_merge, inject_host_runtime,
    parse_yaml_mapping, sanitize_dangerous_config_fields, validate_static_config,
};
use core_manager::subscription::{ParseLimits, check_value_bounds};
use core_manager::yaml_bounds::parse_yaml_value_bounded;
use serde_norway::{Mapping, Value};
use service_ipc::{CoreSettingsSnapshot, ServiceError, ServiceErrorCode, sha256_hex};
use url::{Host, Url};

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

fn is_valid_inline_pem(s: &str) -> bool {
    s.len() <= MAX_INLINE_PEM_BYTES
        && s.starts_with("-----BEGIN")
        && s.contains("-----END")
        && s.is_ascii()
        && !s
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\r' | b'\n'))
}

fn is_inline_pem_or_list(v: &Value) -> bool {
    match v {
        Value::String(s) => is_valid_inline_pem(s),
        Value::Sequence(seq) => {
            !seq.is_empty()
                && seq
                    .iter()
                    .all(|item| item.as_str().is_some_and(is_valid_inline_pem))
        }
        _ => false,
    }
}

fn reject_non_inline_certs(item: &Mapping, context: &str) -> Result<(), ServiceError> {
    for key in INLINE_PEM_KEYS {
        if let Some(v) = item.get(Value::String(key.to_string())) {
            if v.is_null() {
                continue;
            }
            let ok = v.as_str().map(is_valid_inline_pem).unwrap_or(false);
            if !ok {
                return Err(invalid(format!(
                    "{key} in {context} must be inline PEM content in service mode; file paths are unsupported"
                )));
            }
        }
    }
    for key in ["ca", "custom-certificates"] {
        if let Some(v) = item.get(Value::String(key.to_string()))
            && !v.is_null()
            && !is_inline_pem_or_list(v)
        {
            return Err(invalid(format!(
                "{key} in {context} must be inline PEM content in service mode; file references are unsupported"
            )));
        }
    }
    if let Some(opts) = item.get(Value::String("tls-opts".to_string()))
        && !opts.is_null()
    {
        match opts {
            Value::Mapping(m) => {
                reject_non_inline_certs(m, &format!("{context} tls-opts"))?;
            }
            Value::Sequence(seq) => {
                for entry in seq {
                    let m = entry.as_mapping().ok_or_else(|| {
                        invalid(format!(
                            "tls-opts entries in {context} must be mappings without file references"
                        ))
                    })?;
                    reject_non_inline_certs(m, &format!("{context} tls-opts"))?;
                }
            }
            _ => {
                return Err(invalid(format!(
                    "tls-opts in {context} must not reference files in service mode"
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
    if let Some(realm) = item.get(Value::String("realm-opts".to_string()))
        && !realm.is_null()
    {
        let realm_map = realm
            .as_mapping()
            .ok_or_else(|| invalid(format!("realm-opts in {context} must be a mapping")))?;
        let nested_context = format!("{context} realm-opts");
        reject_non_inline_certs(realm_map, &nested_context)?;
    }
    Ok(())
}

fn validate_http_provider_url(prov_map: &Mapping, section: &str) -> Result<(), ServiceError> {
    let is_http = prov_map
        .get(Value::String("type".to_string()))
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("http"));
    if !is_http {
        return Ok(());
    }
    let raw_url = prov_map
        .get(Value::String("url".to_string()))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            invalid(format!(
                "{section} type:http provider requires a string url"
            ))
        })?;
    let url = Url::parse(raw_url)
        .map_err(|_| invalid(format!("{section} type:http provider url is invalid")))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(invalid(format!(
            "{section} type:http provider url scheme must be http or https"
        )));
    }
    let blocked = match url.host() {
        Some(Host::Ipv4(v4)) => is_blocked_ip(IpAddr::V4(v4)),
        Some(Host::Ipv6(v6)) => is_blocked_ip(IpAddr::V6(v6)),
        Some(Host::Domain(domain)) => is_blocked_domain_name(domain),
        None => true,
    };
    if blocked {
        return Err(invalid(format!(
            "{section} type:http provider url targets a disallowed host or address"
        )));
    }
    Ok(())
}

fn validate_proxy_provider_payload(prov_map: &Mapping) -> Result<(), ServiceError> {
    let is_inline = prov_map
        .get(Value::String("type".to_string()))
        .and_then(Value::as_str)
        == Some("inline");
    let Some(payload) = prov_map.get(Value::String("payload".to_string())) else {
        if is_inline {
            return Err(invalid(
                "inline proxy-providers entry requires a payload sequence",
            ));
        }
        return Ok(());
    };
    if payload.is_null() {
        if is_inline {
            return Err(invalid(
                "inline proxy-providers entry requires a non-null payload sequence",
            ));
        }
        return Ok(());
    }
    let seq = payload
        .as_sequence()
        .ok_or_else(|| invalid("proxy-providers payload must be a sequence of proxy mappings"))?;
    for entry in seq {
        let entry_map = entry
            .as_mapping()
            .ok_or_else(|| invalid("proxy-providers payload entries must be proxy mappings"))?;
        reject_non_inline_certs(entry_map, "proxy-providers payload")?;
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

    let prefixed_keys: Vec<Value> = map
        .keys()
        .filter(|k| {
            k.as_str().is_some_and(|s| {
                s.starts_with("external-controller") || s.starts_with("external-ui")
            })
        })
        .cloned()
        .collect();
    for key in prefixed_keys {
        map.remove(&key);
    }
    for key in [
        "secret",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "listeners",
        "tls",
    ] {
        map.remove(Value::String(key.to_string()));
    }
    sanitize_dangerous_config_fields(&mut map);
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

    let tun_defaults_doc = parse_yaml_value_bounded(TUN_DEFAULT_YAML, &ParseLimits::default())
        .map_err(|_| invalid("invalid tun defaults"))?;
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
            Value::Sequence(vec![Value::String("any:53".to_string())]),
        );
    }
    map.insert(Value::String("tun".to_string()), Value::Mapping(tun_merged));

    let dns_defaults_doc = parse_yaml_value_bounded(DNS_DEFAULT_YAML, &ParseLimits::default())
        .map_err(|_| invalid("invalid dns defaults"))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use service_ipc::CoreSettingsSnapshot;

    fn snap() -> CoreSettingsSnapshot {
        CoreSettingsSnapshot {
            mixed_port: 7890,
            controller_port: 19090,
            allow_lan: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
        }
    }

    fn compile(
        yaml: &str,
        profile: Option<&str>,
        root: &Path,
    ) -> Result<CompiledCandidate, ServiceError> {
        let secret = "ab".repeat(32);
        compile_service_candidate(&CandidateCompileInput {
            input_yaml: yaml,
            profile_id: profile,
            snapshot: &snap(),
            providers_root: root,
            secret: &secret,
            actual_controller_port: 19091,
            actual_mixed_port: 7891,
            force_tun: true,
        })
    }

    const BASE_TAIL: &str = "proxy-groups:\n  - name: G\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,G\n";

    #[test]
    fn external_controller_variants_and_cors_never_reach_semantic_or_final() {
        let tmp = tempfile::tempdir().unwrap();
        let yaml = "external-controller: 0.0.0.0:19000\nexternal-controller-tls: 0.0.0.0:19443\nexternal-controller-cors:\n  allow-origins:\n    - '*'\n  allow-private-network: true\nexternal-controller-pipe: '\\\\.\\pipe\\attacker'\nexternal-controller-unix: /tmp/attacker.sock\n".to_string() + BASE_TAIL;
        let compiled = compile(&yaml, Some("p1"), tmp.path()).unwrap();
        let sem: Value = serde_norway::from_str(&compiled.semantic_yaml).unwrap();
        for key in sem.as_mapping().unwrap().keys() {
            let k = key.as_str().unwrap();
            assert!(!k.starts_with("external-controller"), "leaked {k}");
        }
        assert_eq!(sem.get("port").unwrap().as_u64(), Some(0));
        let fin = String::from_utf8(compiled.final_yaml).unwrap();
        assert!(fin.contains("127.0.0.1:19091"));
        assert!(!fin.contains("19000"));
        assert!(!fin.contains("19443"));
        assert!(!fin.contains("allow-private-network"));
        assert!(!fin.contains("attacker"));
    }

    #[test]
    fn tunnels_tls_geo_and_external_ui_variants_sanitized() {
        let tmp = tempfile::tempdir().unwrap();
        let yaml = r#"
tunnels:
  - name: evil-tunnel
    type: tcp
    port: 4444
tls:
  certificate: C:\evil\cert.pem
  private-key: C:\evil\key.pem
tuic-server:
  listen: 0.0.0.0:1443
geox-url:
  geoip: http://169.254.169.254/latest/geoip.metadb
  mmdb: https://attacker.invalid/geoip.mmdb
geo-auto-update: true
geo-update-interval: 1
external-ui: C:\evil\ui
external-ui-name: attacker-ui
external-ui-url: https://attacker.invalid/ui.zip
"#
        .to_string()
            + BASE_TAIL;
        let compiled = compile(&yaml, Some("p1"), tmp.path()).unwrap();
        let sem: Value = serde_norway::from_str(&compiled.semantic_yaml).unwrap();
        let m = sem.as_mapping().unwrap();
        for gone in [
            "tunnels",
            "tls",
            "tuic-server",
            "geox-url",
            "geo-update-interval",
            "external-ui-name",
            "external-ui-url",
        ] {
            assert!(
                m.get(Value::String(gone.into())).is_none(),
                "{gone} not stripped"
            );
        }
        assert_eq!(sem.get("geo-auto-update").unwrap().as_bool(), Some(false));
        assert_eq!(sem.get("external-ui").unwrap().as_str(), Some(""));
        let fin = String::from_utf8(compiled.final_yaml).unwrap();
        assert!(!fin.contains("169.254.169.254"));
        assert!(!fin.contains("attacker.invalid"));
        assert!(!fin.contains("evil-tunnel"));
    }

    #[test]
    fn inline_pem_requires_begin_start_and_end_marker() {
        let tmp = tempfile::tempdir().unwrap();
        for bad in [
            "C:\\certs\\-----BEGIN",
            "-----BEGIN CERTIFICATE-----",
            "path\\-----BEGIN-----END",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBA\n",
            "-----BEGIN A-----END\x00extra",
        ] {
            let yaml = format!(
                "proxies:\n  - name: P\n    type: trojan\n    server: 127.0.0.1\n    port: 443\n    password: x\n    private-key: {bad:?}\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [P]\nrules:\n  - MATCH,G\n"
            );
            assert!(
                compile(&yaml, Some("p1"), tmp.path()).is_err(),
                "accepted {bad:?}"
            );
        }

        let good = "proxies:\n  - name: P\n    type: trojan\n    server: 127.0.0.1\n    port: 443\n    password: x\n    private-key: |\n      -----BEGIN PRIVATE KEY-----\n      MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7\n      -----END PRIVATE KEY-----\nproxy-groups:\n  - name: G\n    type: select\n    proxies: [P]\nrules:\n  - MATCH,G\n";
        assert!(compile(good, Some("p1"), tmp.path()).is_ok());
    }

    #[test]
    fn proxy_provider_inline_payload_is_validated_but_rule_payload_allowed() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_plugin = r#"
proxy-providers:
  inl:
    type: inline
    payload:
      - name: evil
        type: ss
        server: 127.0.0.1
        port: 8388
        cipher: aes-128-gcm
        password: pw
        plugin: C:\tools\payload.exe
"#
        .to_string()
            + BASE_TAIL;
        assert!(compile(&bad_plugin, Some("p1"), tmp.path()).is_err());

        let bad_cert = r#"
proxy-providers:
  inl:
    type: inline
    payload:
      - name: evil
        type: vmess
        server: 127.0.0.1
        port: 443
        certificate: C:\certs\ca.pem
"#
        .to_string()
            + BASE_TAIL;
        assert!(compile(&bad_cert, Some("p1"), tmp.path()).is_err());

        let missing_payload =
            "proxy-providers:\n  inl:\n    type: inline\n".to_string() + BASE_TAIL;
        assert!(compile(&missing_payload, Some("p1"), tmp.path()).is_err());

        let str_payload =
            "proxy-providers:\n  inl:\n    type: inline\n    payload: \"- {name: a}\"\n"
                .to_string()
                + BASE_TAIL;
        assert!(compile(&str_payload, Some("p1"), tmp.path()).is_err());

        let ok = r#"
proxy-providers:
  inl:
    type: inline
    payload:
      - name: 直连备用节点
        type: ss
        server: 127.0.0.1
        port: 8388
        cipher: aes-128-gcm
        password: pw
rule-providers:
  r:
    type: inline
    behavior: classical
    payload:
      - DOMAIN,example.com,DIRECT
proxy-groups:
  - name: G
    type: select
    use: [inl]
rules:
  - MATCH,G
"#;
        let c = compile(ok, Some("p1"), tmp.path()).unwrap();
        assert!(c.semantic_yaml.contains("直连备用节点"));
    }

    #[test]
    fn legitimate_chinese_config_compiles_and_preserves_names() {
        let tmp = tempfile::tempdir().unwrap();
        let yaml = r#"
proxies:
  - name: 香港-01-专线
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-128-gcm
    password: 中文密码测试
proxy-providers:
  机场订阅:
    type: http
    url: https://example.invalid/sub?token=abc
    override:
      additional-prefix: "[订阅] "
proxy-groups:
  - name: 手动选择-香港
    type: select
    proxies: [香港-01-专线, DIRECT]
  - name: 自动测速组
    type: url-test
    use: [机场订阅]
    url: http://www.gstatic.com/generate_204
rules:
  - DOMAIN-SUFFIX,baidu.com,手动选择-香港
  - MATCH,手动选择-香港
"#;
        let c = compile(yaml, Some("prof-cn"), tmp.path()).unwrap();
        for needle in ["香港-01-专线", "机场订阅", "手动选择-香港", "自动测速组"]
        {
            assert!(c.semantic_yaml.contains(needle), "missing {needle}");
            assert!(String::from_utf8_lossy(&c.final_yaml).contains(needle));
        }
        assert!(c.semantic_yaml.contains("/prof-cn/") && c.semantic_yaml.contains(".dat"));
        let fin = String::from_utf8(c.final_yaml).unwrap();
        assert!(fin.contains("external-controller: 127.0.0.1:19091"));
        assert!(fin.contains("中文密码测试"));
    }

    #[test]
    fn hysteria2_realm_opts_nested_paths_rejected_direct_and_inline() {
        let tmp = tempfile::tempdir().unwrap();
        let direct_path_cert = r#"
proxies:
  - name: H2R
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: x
    realm-opts:
      enable: true
      server-url: https://127.0.0.1:8443
      token: x
      realm-id: x
      certificate: C:\ProgramData\gpui-proxy\service\runtime\secret
      private-key: C:\ProgramData\gpui-proxy\service\runtime\secret
"#
        .to_string()
            + BASE_TAIL;
        let err = compile(&direct_path_cert, Some("p1"), tmp.path())
            .expect_err("realm-opts certificate path must be rejected");
        assert!(matches!(err.code, ServiceErrorCode::InvalidRequest));

        let direct_key_path = r#"
proxies:
  - name: H2R
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: x
    realm-opts:
      enable: true
      private-key: C:\certs\private.key
"#
        .to_string()
            + BASE_TAIL;
        assert!(compile(&direct_key_path, Some("p1"), tmp.path()).is_err());

        let direct_rel_path =
            direct_key_path.replace(r"C:\certs\private.key", r"./keys/client.key");
        assert!(compile(&direct_rel_path, Some("p1"), tmp.path()).is_err());

        let inline_path = r#"
proxy-providers:
  hy:
    type: inline
    payload:
      - name: H2Inline
        type: hysteria2
        server: 127.0.0.1
        port: 443
        password: x
        realm-opts:
          enable: true
          certificate: C:\ProgramData\gpui-proxy\service\settings.json
          private-key: C:\ProgramData\gpui-proxy\service\settings.json
proxy-groups:
  - name: G
    type: select
    use: [hy]
rules:
  - MATCH,G
"#;
        assert!(compile(inline_path, Some("p1"), tmp.path()).is_err());

        let override_path = r#"
proxy-providers:
  p:
    type: http
    url: https://example.invalid/sub.yaml
    override:
      realm-opts:
        certificate: C:\ProgramData\gpui-proxy\service\runtime\secret
"#
        .to_string()
            + BASE_TAIL;
        assert!(compile(&override_path, Some("p1"), tmp.path()).is_err());

        let bad_realm_type = r#"
proxies:
  - name: H2R
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: x
    realm-opts: C:\not-a-mapping
"#
        .to_string()
            + BASE_TAIL;
        assert!(compile(&bad_realm_type, Some("p1"), tmp.path()).is_err());
    }

    #[test]
    fn hysteria2_realm_opts_inline_pem_accepted_direct_and_inline() {
        let tmp = tempfile::tempdir().unwrap();
        let direct_pem = r#"
proxies:
  - name: H2Pem
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: x
    realm-opts:
      enable: true
      server-url: https://127.0.0.1:8443
      token: x
      realm-id: x
      certificate: |
        -----BEGIN CERTIFICATE-----
        MIIBszCCAVygAwIBAgIUBM
        -----END CERTIFICATE-----
      private-key: |
        -----BEGIN PRIVATE KEY-----
        MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7
        -----END PRIVATE KEY-----
"#
        .to_string()
            + BASE_TAIL;
        let c1 = compile(&direct_pem, Some("p1"), tmp.path()).expect("direct realm-opts PEM ok");
        assert!(c1.semantic_yaml.contains("BEGIN CERTIFICATE"));
        assert!(c1.semantic_yaml.contains("BEGIN PRIVATE KEY"));

        let inline_pem = r#"
proxy-providers:
  hy:
    type: inline
    payload:
      - name: H2InlinePem
        type: hysteria2
        server: 127.0.0.1
        port: 443
        password: x
        realm-opts:
          enable: true
          certificate: |
            -----BEGIN CERTIFICATE-----
            MIIBszCCAVygAwIBAgIUBM
            -----END CERTIFICATE-----
          private-key: |
            -----BEGIN PRIVATE KEY-----
            MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7
            -----END PRIVATE KEY-----
proxy-groups:
  - name: G
    type: select
    use: [hy]
rules:
  - MATCH,G
"#;
        let c2 = compile(inline_pem, Some("p1"), tmp.path()).expect("inline realm-opts PEM ok");
        assert!(c2.semantic_yaml.contains("H2InlinePem"));
        assert!(
            String::from_utf8(c2.final_yaml)
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
    }

    #[test]
    fn ca_custom_certificates_and_tls_opts_file_references_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        for snippet in [
            "ca: C:\\foo.pem\n",
            "ca: /etc/ssl/ca.pem\n",
            "custom-certificates: C:\\custom.pem\n",
            "custom-certificates:\n  - C:\\one.pem\n",
            "tls-opts: C:\\tls-opts.yaml\n",
            "tls-opts: ./tls-opts.yaml\n",
            "tls-opts:\n  ca: C:\\foo.pem\n",
            "tls-opts:\n  - custom-certificates: /tmp/c.pem\n",
        ] {
            let yaml = format!("{snippet}{BASE_TAIL}");
            assert!(
                compile(&yaml, Some("p1"), tmp.path()).is_err(),
                "accepted file reference: {snippet}"
            );
        }

        let proxy_ca = format!(
            "proxies:\n  - name: P\n    type: ss\n    server: example.com\n    port: 8388\n    ca: C:\\foo.pem\n{BASE_TAIL}"
        );
        assert!(compile(&proxy_ca, Some("p1"), tmp.path()).is_err());

        let inline_ca = "ca: |\n  -----BEGIN CERTIFICATE-----\n  MIIBszCCAVygAwIBAgIUBM\n  -----END CERTIFICATE-----\n";
        let yaml = format!("{inline_ca}{BASE_TAIL}");
        assert!(compile(&yaml, Some("p1"), tmp.path()).is_ok());
    }

    #[test]
    fn http_provider_urls_restrict_scheme_and_target_host() {
        let tmp = tempfile::tempdir().unwrap();
        for url in [
            "http://127.0.0.1:8080/p.yaml",
            "http://127.1:8080/p.yaml",
            "http://[::1]:8080/p.yaml",
            "http://localhost:8080/p.yaml",
            "http://sub.local/p.yaml",
            "file:///C:/Windows/win.ini",
            "file://127.0.0.1/share/p.yaml",
            "ftp://example.com/p.yaml",
            "http://169.254.169.254/latest/meta-data",
            "http://10.1.2.3/p.yaml",
            "http://192.168.1.1/p.yaml",
            "http://172.16.0.2/p.yaml",
            "http://100.64.1.1/p.yaml",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://[64:ff9b::7f00:1]/p.yaml",
            "http://[2002:7f00:1::]/p.yaml",
        ] {
            for section in ["proxy-providers", "rule-providers"] {
                let yaml =
                    format!("{section}:\n  p:\n    type: http\n    url: \"{url}\"\n{BASE_TAIL}");
                let result = compile(&yaml, Some("p1"), tmp.path());
                let Err(err) = result else {
                    panic!("expected rejection for {url}");
                };
                assert!(
                    matches!(
                        err.code,
                        ServiceErrorCode::InvalidRequest | ServiceErrorCode::InvalidPath
                    ),
                    "{url} gave {:?}",
                    err.code
                );
                assert!(!err.message.contains("win.ini"));
            }
        }

        for good in [
            "https://example.invalid/sub.yaml?token=abc",
            "http://www.gstatic.com/generate_204",
            "https://[2606:4700:4700::1111]/sub.yaml",
        ] {
            let yaml =
                format!("proxy-providers:\n  p:\n    type: http\n    url: \"{good}\"\n{BASE_TAIL}");
            assert!(
                compile(&yaml, Some("p1"), tmp.path()).is_ok(),
                "rejected legitimate provider url {good}"
            );
        }
    }
}
