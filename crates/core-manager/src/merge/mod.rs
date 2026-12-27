mod layers;
mod redact;
mod store;

use crate::error::{ConfigError, ParseError};
use crate::settings::CoreSettingsSnapshot;
use crate::subscription::{ParseLimits, check_value_bounds, direct_only_template};
pub use crate::yaml_bounds::parse_yaml_value_bounded;
use serde_norway::{Mapping, Value};
use sha2::{Digest, Sha256};

pub use layers::{apply_merge_layer, validate_static_config};
pub use redact::redact_effective_config_yaml;
pub(crate) use redact::sensitive_key as is_sensitive_merge_key;
pub use store::{
    MAX_MERGE_YAML_BYTES, MergeTarget, MergeWriteCondition, ensure_merge_directory,
    is_merge_external_conflict, merge_parse_limits, read_merge_file, remove_merge_file_if_exists,
    validate_merge_syntax, write_merge_file_atomic, write_merge_file_conditional,
    write_merge_file_conditional_with_hook,
};

pub const MAX_SEMANTIC_CANDIDATE_BYTES: usize = 5 * 1024 * 1024;

pub const MAX_FINAL_YAML_BYTES: usize = 8 * 1024 * 1024;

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
    - '+.lan'
    - '+.local'
    - localhost
    - time.windows.com
    - pool.ntp.org
    - '+.pool.ntp.org'
    - dns.msftncsi.com
    - www.msftncsi.com
    - www.msftconnecttest.com
    - localhost.ptlogin2.qq.com
    - stun.l.google.com
    - stun.cloudflare.com
    - stun.qq.com
    - '+.stun.playstation.net'
    - '+.srv.nintendo.net'
    - '+.discord.media'
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
"#;

pub const EXTENSION_KEYS: [&str; 6] = [
    "prepend-rules",
    "append-rules",
    "prepend-proxies",
    "append-proxies",
    "prepend-proxy-groups",
    "append-proxy-groups",
];

pub const APP_OWNED_MERGE_FIELDS: [&str; 19] = [
    "mixed-port",
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "allow-lan",
    "bind-address",
    "mode",
    "log-level",
    "external-controller",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "external-ui-path",
    "listeners",
    "secret",
];

fn is_app_owned_merge_key(key: &str) -> bool {
    APP_OWNED_MERGE_FIELDS.contains(&key)
        || key.starts_with("external-ui")
        || key == "external-controller-cors"
}

pub const MANAGED_DANGEROUS_REMOVE_FIELDS: [&str; 7] = [
    "script",
    "tunnels",
    "tuic-server",
    "geox-url",
    "geo-update-interval",
    "external-controller-cors",
    "external-controller-tls",
];

pub fn sanitize_dangerous_config_fields(map: &mut Mapping) {
    for key in MANAGED_DANGEROUS_REMOVE_FIELDS {
        map.remove(Value::String(key.to_string()));
    }
    map.insert(Value::String("geo-auto-update".into()), Value::Bool(false));
}

const BUILTIN_POLICIES: [&str; 6] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "GLOBAL",
    "COMPATIBLE",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigNotice {
    IgnoredMergeOwnedField { field: &'static str },
    ForcedOrdinaryLoopbackController,
    ForcedOrdinaryNonTun,
    DisabledNonMixedPorts,
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

pub fn parse_yaml_mapping(
    text: &str,
    layer: &'static str,
    limits: &ParseLimits,
) -> Result<Value, ConfigError> {
    let value = parse_yaml_value_bounded(text, limits).map_err(ConfigError::Parse)?;
    if !value.is_mapping() {
        return Err(ConfigError::NotMapping { layer });
    }
    Ok(value)
}

pub fn deep_merge(low: &Value, high: &Value) -> Value {
    match (low, high) {
        (Value::Mapping(low_map), Value::Mapping(high_map)) => {
            let mut merged = low_map.clone();
            for (k, high_v) in high_map {
                match merged.get(k) {
                    Some(low_v) => {
                        let next = deep_merge(low_v, high_v);
                        merged.insert(k.clone(), next);
                    }
                    None => {
                        merged.insert(k.clone(), high_v.clone());
                    }
                }
            }
            Value::Mapping(merged)
        }
        _ => high.clone(),
    }
}

pub fn generate_semantic_candidate(
    source_yaml: Option<&str>,
    merge_yaml: Option<&str>,
    settings: &CoreSettingsSnapshot,
    limits: &ParseLimits,
) -> Result<(String, Vec<ConfigNotice>, Option<String>), ConfigError> {
    generate_semantic_candidate_with_layers(source_yaml, None, merge_yaml, settings, limits)
}

pub fn generate_semantic_candidate_with_layers(
    source_yaml: Option<&str>,
    global_merge_yaml: Option<&str>,
    merge_yaml: Option<&str>,
    settings: &CoreSettingsSnapshot,
    limits: &ParseLimits,
) -> Result<(String, Vec<ConfigNotice>, Option<String>), ConfigError> {
    settings.validate().map_err(ConfigError::InvalidSettings)?;
    let source_value = match source_yaml.map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => parse_yaml_mapping(text, "source", limits)?,
        None => direct_only_template(),
    };
    let mut notices = Vec::new();
    let (global_merged, global_present) =
        apply_optional_merge_layer(source_value, global_merge_yaml, limits, &mut notices)?;
    let (merged_value, profile_present) =
        apply_optional_merge_layer(global_merged, merge_yaml, limits, &mut notices)?;

    let forced = apply_app_owned_fields(merged_value, settings, &mut notices)?;
    validate_static_config(&forced)?;
    check_value_bounds(&forced, limits.max_yaml_depth, limits.max_yaml_nodes)
        .map_err(ConfigError::Parse)?;

    let yaml = serde_norway::to_string(&forced).map_err(|err| ParseError::InvalidYaml {
        line: err.location().map(|l| l.line()),
        column: err.location().map(|l| l.column()),
    })?;
    if yaml.len() > MAX_SEMANTIC_CANDIDATE_BYTES {
        return Err(ConfigError::CandidateTooLarge {
            size: yaml.len(),
            limit: MAX_SEMANTIC_CANDIDATE_BYTES,
        });
    }
    let merge_hash = if global_present || profile_present {
        store::combined_merge_hash(
            if global_present {
                global_merge_yaml
            } else {
                None
            },
            if profile_present { merge_yaml } else { None },
        )
    } else {
        None
    };
    Ok((yaml, notices, merge_hash))
}

fn apply_optional_merge_layer(
    base: Value,
    merge_yaml: Option<&str>,
    limits: &ParseLimits,
    notices: &mut Vec<ConfigNotice>,
) -> Result<(Value, bool), ConfigError> {
    match merge_yaml.map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => {
            let merge_value = parse_yaml_mapping(text, "merge", limits)?;
            let (merged, merge_notices) = apply_merge_layer(&base, &merge_value)?;
            notices.extend(merge_notices);
            Ok((merged, true))
        }
        None => Ok((base, false)),
    }
}

fn apply_app_owned_fields(
    value: Value,
    settings: &CoreSettingsSnapshot,
    notices: &mut Vec<ConfigNotice>,
) -> Result<Value, ConfigError> {
    let mut map = match value {
        Value::Mapping(m) => m,
        _ => return Err(ConfigError::NotMapping { layer: "merged" }),
    };
    sanitize_dangerous_config_fields(&mut map);
    let insert_str = |map: &mut Mapping, k: &str, v: &str| {
        map.insert(Value::String(k.to_string()), Value::String(v.to_string()));
    };

    map.insert(
        Value::String("mixed-port".into()),
        Value::Number(settings.mixed_port.into()),
    );
    map.insert(Value::String("port".into()), Value::Number(0.into()));
    map.insert(Value::String("socks-port".into()), Value::Number(0.into()));
    map.insert(Value::String("redir-port".into()), Value::Number(0.into()));
    map.insert(Value::String("tproxy-port".into()), Value::Number(0.into()));
    notices.push(ConfigNotice::DisabledNonMixedPorts);

    map.insert(
        Value::String("allow-lan".into()),
        Value::Bool(settings.allow_lan),
    );
    insert_str(
        &mut map,
        "bind-address",
        if settings.allow_lan { "*" } else { "127.0.0.1" },
    );
    insert_str(&mut map, "mode", &settings.mode);
    insert_str(&mut map, "log-level", &settings.log_level);

    for key in [
        "external-controller",
        "secret",
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
        "listeners",
    ] {
        map.remove(Value::String(key.to_string()));
    }
    let external_ui_keys: Vec<Value> = map
        .keys()
        .filter(|k| k.as_str().is_some_and(|s| s.starts_with("external-ui")))
        .cloned()
        .collect();
    for k in external_ui_keys {
        map.remove(k);
    }
    notices.push(ConfigNotice::ForcedOrdinaryLoopbackController);

    let mut tun = map
        .get(Value::String("tun".into()))
        .and_then(Value::as_mapping)
        .cloned()
        .unwrap_or_default();
    if tun.get("enable").and_then(Value::as_bool) == Some(true) {
        notices.push(ConfigNotice::ForcedOrdinaryNonTun);
    }
    tun.insert(Value::String("enable".into()), Value::Bool(false));
    map.insert(Value::String("tun".into()), Value::Mapping(tun));

    crate::tun_dns::apply_tun_dns_overrides(&mut map, settings)?;
    Ok(Value::Mapping(map))
}

fn host_injection_limits() -> ParseLimits {
    ParseLimits {
        max_input_bytes: MAX_FINAL_YAML_BYTES,
        max_yaml_depth: 64,
        max_yaml_nodes: 200_000,
        max_normalized_bytes: MAX_FINAL_YAML_BYTES,
    }
}

fn write_host_yaml(map: &Mapping) -> Result<Vec<u8>, ConfigError> {
    let text = serde_norway::to_string(&Value::Mapping(map.clone())).map_err(|err| {
        ParseError::InvalidYaml {
            line: err.location().map(|l| l.line()),
            column: err.location().map(|l| l.column()),
        }
    })?;
    let bytes = text.into_bytes();
    if bytes.len() > MAX_FINAL_YAML_BYTES {
        return Err(ConfigError::FinalTooLarge {
            size: bytes.len(),
            limit: MAX_FINAL_YAML_BYTES,
        });
    }
    Ok(bytes)
}

fn apply_controller_injection(map: &mut Mapping, controller_port: u16, local_secret: &str) {
    map.insert(
        Value::String("external-controller".into()),
        Value::String(format!("127.0.0.1:{controller_port}")),
    );
    map.insert(
        Value::String("secret".into()),
        Value::String(local_secret.to_string()),
    );
    map.remove(Value::String("external-controller-unix".into()));
    map.remove(Value::String("external-controller-pipe".into()));
    map.remove(Value::String("external-controller-cors".into()));
    map.remove(Value::String("external-controller-tls".into()));
}

/// Host-only layer: injects loopback `external-controller` and local secret after semantic merge.
pub fn inject_host_runtime(
    semantic_yaml: &str,
    controller_port: u16,
    local_secret: &str,
) -> Result<Vec<u8>, ConfigError> {
    if controller_port < 1024 {
        return Err(ConfigError::InvalidSettings(
            "controller_port must be >= 1024",
        ));
    }
    let limits = host_injection_limits();
    let mut value = parse_yaml_value_bounded(semantic_yaml, &limits).map_err(ConfigError::Parse)?;
    let map = value.as_mapping_mut().ok_or(ConfigError::NotMapping {
        layer: "semantic candidate",
    })?;
    apply_controller_injection(map, controller_port, local_secret);
    write_host_yaml(map)
}

/// Rehost an already verified final YAML byte blob onto new loopback/mixed ports and secret,
/// stripping controller TLS/unix/pipe/CORS leftovers. Shared API for service LKG recovery (WP-05).
pub fn rehost_final_yaml(
    final_yaml_bytes: &[u8],
    controller_port: u16,
    mixed_port: u16,
    local_secret: &str,
) -> Result<Vec<u8>, ConfigError> {
    if controller_port < 1024 || mixed_port < 1024 {
        return Err(ConfigError::InvalidSettings(
            "controller_port and mixed_port must be >= 1024",
        ));
    }
    let text = std::str::from_utf8(final_yaml_bytes).map_err(|_| ParseError::InvalidUtf8)?;
    let limits = host_injection_limits();
    let mut value = parse_yaml_value_bounded(text, &limits).map_err(ConfigError::Parse)?;
    let map = value.as_mapping_mut().ok_or(ConfigError::NotMapping {
        layer: "stored final YAML",
    })?;
    apply_controller_injection(map, controller_port, local_secret);
    map.insert(
        Value::String("mixed-port".into()),
        Value::Number(u64::from(mixed_port).into()),
    );
    write_host_yaml(map)
}

/// Builds the semantic candidate for a target host: ordinary local mode returns the base
/// semantic merge, while service mode merges TUN/DNS defaults and forces TUN enable/stack and
/// DNS enable without host-only controller or secret injection.
pub fn generate_forward_semantic_candidate(
    input: &crate::supervisor::CandidateInput,
    target: crate::transaction::CommittedMetadataHost,
    tun_stack: &str,
) -> Result<String, ConfigError> {
    let limits = ParseLimits::default();
    let (base_yaml, _, _) = generate_semantic_candidate_with_layers(
        input.source_yaml.as_deref(),
        input.global_merge_yaml.as_deref(),
        input.merge_yaml.as_deref(),
        &input.settings,
        &limits,
    )?;

    if target == crate::transaction::CommittedMetadataHost::Local {
        return Ok(base_yaml);
    }

    let mut root: Mapping = parse_yaml_mapping(&base_yaml, "semantic", &limits)?
        .as_mapping()
        .cloned()
        .ok_or(ConfigError::NotMapping { layer: "semantic" })?;

    let tun_defaults_doc = parse_yaml_value_bounded(TUN_DEFAULT_YAML, &limits)?;
    let dns_defaults_doc = parse_yaml_value_bounded(DNS_DEFAULT_YAML, &limits)?;
    let tun_key = Value::String("tun".to_string());
    let dns_key = Value::String("dns".to_string());

    let incoming_tun = match root.get(&tun_key) {
        None | Some(Value::Null) => Value::Mapping(Mapping::new()),
        Some(v @ Value::Mapping(_)) => v.clone(),
        Some(_) => return Err(ConfigError::InvalidFieldType { field: "tun" }),
    };
    let mut tun_map = deep_merge(
        tun_defaults_doc
            .get("tun")
            .unwrap_or(&Value::Mapping(Mapping::new())),
        &incoming_tun,
    )
    .as_mapping()
    .cloned()
    .unwrap_or_default();
    tun_map.insert(Value::String("enable".to_string()), Value::Bool(true));
    let stack = if tun_stack.trim().is_empty() {
        "mixed"
    } else {
        tun_stack
    };
    tun_map.insert(
        Value::String("stack".to_string()),
        Value::String(stack.to_string()),
    );
    let hijack_empty = tun_map
        .get(Value::String("dns-hijack".to_string()))
        .and_then(Value::as_sequence)
        .map(|seq| seq.is_empty())
        .unwrap_or(true);
    if hijack_empty {
        tun_map.insert(
            Value::String("dns-hijack".to_string()),
            Value::Sequence(vec![Value::String("any:53".to_string())]),
        );
    }

    let incoming_dns = match root.get(&dns_key) {
        None | Some(Value::Null) => Value::Mapping(Mapping::new()),
        Some(v @ Value::Mapping(_)) => v.clone(),
        Some(_) => return Err(ConfigError::InvalidFieldType { field: "dns" }),
    };
    let mut dns_map = deep_merge(
        dns_defaults_doc
            .get("dns")
            .unwrap_or(&Value::Mapping(Mapping::new())),
        &incoming_dns,
    )
    .as_mapping()
    .cloned()
    .unwrap_or_default();
    dns_map.insert(Value::String("enable".to_string()), Value::Bool(true));

    root.insert(tun_key, Value::Mapping(tun_map));
    root.insert(dns_key, Value::Mapping(dns_map));
    crate::tun_dns::apply_tun_dns_overrides(&mut root, &input.settings)?;
    let value = Value::Mapping(root);
    validate_static_config(&value)?;
    let yaml = serde_norway::to_string(&value).map_err(|err| ParseError::InvalidYaml {
        line: err.location().map(|l| l.line()),
        column: err.location().map(|l| l.column()),
    })?;
    if yaml.len() > MAX_SEMANTIC_CANDIDATE_BYTES {
        return Err(ConfigError::CandidateTooLarge {
            size: yaml.len(),
            limit: MAX_SEMANTIC_CANDIDATE_BYTES,
        });
    }
    Ok(yaml)
}

pub fn extract_group_names(yaml_text: &str) -> Option<Vec<String>> {
    let value = parse_yaml_mapping(yaml_text, "source", &ParseLimits::default()).ok()?;
    let seq = value.get("proxy-groups")?.as_sequence()?;
    let mut names = Vec::new();
    for item in seq {
        if let Some(name) = item.get("name").and_then(|n| n.as_str())
            && !names.iter().any(|existing: &String| existing == name)
        {
            names.push(name.to_string());
        }
    }
    Some(names)
}

#[cfg(test)]
mod tests;
